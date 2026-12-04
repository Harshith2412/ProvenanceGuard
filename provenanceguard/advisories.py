"""OSV advisory ingestion: normalization, aliases, updates, withdrawals, severity.

Advisory text (summary/details) is untrusted third-party content. It is stored as data
and never interpreted as instructions (see agent.py for how it is fenced for an LLM).
"""
from __future__ import annotations

import hashlib
import json
import math
from dataclasses import dataclass

from . import identity
from .store import Store, dumps, parse_iso


class AdvisoryError(ValueError):
    pass


_W = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC": {"L": 0.77, "H": 0.44},
    "UI": {"N": 0.85, "R": 0.62},
    "C": {"H": 0.56, "L": 0.22, "N": 0.0},
}


def _roundup(x: float) -> float:
    i = round(x * 100000)
    if i % 10000 == 0:
        return i / 100000.0
    return (math.floor(i / 10000) + 1) / 10.0


def cvss31_base_score(vector: str) -> float:
    """CVSS v3.0/v3.1 base score from a vector string (FIRST specification formula)."""
    parts = vector.split("/")
    if not parts[0].startswith("CVSS:3"):
        raise AdvisoryError(f"not a CVSS v3 vector: {vector!r}")
    m = dict(p.split(":", 1) for p in parts[1:])
    try:
        scope_changed = m["S"] == "C"
        pr = {"N": 0.85, "L": 0.68 if scope_changed else 0.62, "H": 0.5 if scope_changed else 0.27}[m["PR"]]
        c, i, a = (_W["C"][m[k]] for k in ("C", "I", "A"))
        iss = 1 - (1 - c) * (1 - i) * (1 - a)
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 if scope_changed else 6.42 * iss
        expl = 8.22 * _W["AV"][m["AV"]] * _W["AC"][m["AC"]] * pr * _W["UI"][m["UI"]]
    except KeyError as exc:
        raise AdvisoryError(f"incomplete CVSS vector {vector!r}: {exc}") from exc
    if impact <= 0:
        return 0.0
    if scope_changed:
        return _roundup(min(1.08 * (impact + expl), 10))
    return _roundup(min(impact + expl, 10))


_LABEL = {"CRITICAL": 9.5, "HIGH": 8.0, "MODERATE": 5.5, "MEDIUM": 5.5, "LOW": 2.0}


def severity_of(rec: dict) -> float | None:
    for s in rec.get("severity", []) or []:
        if s.get("type") in ("CVSS_V3",) and s.get("score", "").startswith("CVSS:3"):
            return cvss31_base_score(s["score"])
    label = str((rec.get("database_specific") or {}).get("severity", "")).upper()
    return _LABEL.get(label)


@dataclass
class AdvisoryResult:
    id: str
    status: str  # inserted | updated | unchanged | older_ignored | withdrawn


def normalize(rec: dict) -> dict:
    for key in ("id", "modified"):
        if not isinstance(rec.get(key), str):
            raise AdvisoryError(f"OSV record missing required string field {key!r}")
    parse_iso(rec["modified"])
    if rec.get("withdrawn"):
        parse_iso(rec["withdrawn"])
    affected = []
    for i, a in enumerate(rec.get("affected", []) or []):
        pkg = a.get("package") or {}
        eco, name = pkg.get("ecosystem"), pkg.get("name")
        if not eco or not name:
            raise AdvisoryError(f"affected[{i}] requires package.ecosystem and package.name")
        try:
            p = identity.purl_from_osv(eco, name)
        except identity.IdentityError as exc:
            raise AdvisoryError(f"affected[{i}]: {exc}") from exc
        ranges = []
        for r in a.get("ranges", []) or []:
            if r.get("type") not in ("ECOSYSTEM", "SEMVER", "GIT"):
                raise AdvisoryError(f"affected[{i}]: unknown range type {r.get('type')!r}")
            ranges.append({"type": r["type"], "events": r.get("events", [])})
        affected.append({
            "ecosystem": eco,
            "name": name,
            "identity_key": p.identity_key if p else None,
            "distro": p.distro if p else None,
            "ranges": ranges,
            "versions": list(a.get("versions", []) or []),
        })
    return {
        "id": rec["id"],
        "modified": rec["modified"],
        "withdrawn": rec.get("withdrawn"),
        "aliases": sorted(set(rec.get("aliases", []) or [])),
        "summary": rec.get("summary"),
        "severity": severity_of(rec),
        "affected": affected,
    }


def upsert(store: Store, rec: dict, actor: str = "system", correlation_id: str | None = None) -> AdvisoryResult:
    norm = normalize(rec)
    raw = json.dumps(rec, sort_keys=True)
    content_sha = hashlib.sha256(raw.encode()).hexdigest()
    with store.tx():
        cur = store.one("SELECT modified, content_sha256 FROM advisories WHERE id=?", (norm["id"],))
        if cur:
            if cur["content_sha256"] == content_sha:
                return AdvisoryResult(norm["id"], "unchanged")
            if parse_iso(cur["modified"]) > parse_iso(norm["modified"]):
                store.audit(actor, "advisory.upsert", norm["id"], "older_ignored", {}, correlation_id)
                return AdvisoryResult(norm["id"], "older_ignored")
            store.execute("UPDATE advisories SET modified=?, withdrawn=?, summary=?, severity=?, content_sha256=?, raw=? "
                          "WHERE id=?", (norm["modified"], norm["withdrawn"], norm["summary"], norm["severity"],
                                         content_sha, raw, norm["id"]))
            store.execute("DELETE FROM advisory_affected WHERE advisory_id=?", (norm["id"],))
            store.execute("DELETE FROM advisory_aliases WHERE advisory_id=?", (norm["id"],))
            status = "withdrawn" if norm["withdrawn"] else "updated"
        else:
            store.execute("INSERT INTO advisories(id, modified, withdrawn, summary, severity, content_sha256, raw) "
                          "VALUES (?,?,?,?,?,?,?)", (norm["id"], norm["modified"], norm["withdrawn"], norm["summary"],
                                                     norm["severity"], content_sha, raw))
            status = "withdrawn" if norm["withdrawn"] else "inserted"
        for alias in [norm["id"], *norm["aliases"]]:
            store.execute("INSERT INTO advisory_aliases(alias, advisory_id) VALUES (?,?) ON CONFLICT DO NOTHING",
                          (alias, norm["id"]))
        for a in norm["affected"]:
            store.execute("INSERT INTO advisory_affected(advisory_id, ecosystem, package_name, identity_key, ranges, versions) "
                          "VALUES (?,?,?,?,?,?)", (norm["id"], a["ecosystem"], a["name"], a["identity_key"],
                                                   dumps({"ranges": a["ranges"], "distro": a["distro"]}),
                                                   dumps(a["versions"])))
        store.audit(actor, "advisory.upsert", norm["id"], status, {"aliases": norm["aliases"]}, correlation_id)
    return AdvisoryResult(norm["id"], status)


def resolve(store: Store, any_id: str) -> list[str]:
    """All advisory records describing the same vulnerability (alias closure)."""
    seen: set[str] = set()
    frontier = {any_id}
    while frontier:
        x = frontier.pop()
        if x in seen:
            continue
        seen.add(x)
        for r in store.query("SELECT advisory_id FROM advisory_aliases WHERE alias=?", (x,)):
            frontier.add(r["advisory_id"])
        for r in store.query("SELECT alias FROM advisory_aliases WHERE advisory_id=?", (x,)):
            frontier.add(r["alias"])
    ids = {r["id"] for r in store.query(
        f"SELECT id FROM advisories WHERE id IN ({','.join('?' * len(seen))})", tuple(seen))}
    return sorted(ids)


def canonical_id(store: Store, any_id: str) -> str:
    """Prefer the CVE alias as the cluster name; otherwise the lexicographically first record id."""
    cluster = resolve(store, any_id)
    names = set(cluster)
    for aid in cluster:
        names.update(r["alias"] for r in store.query("SELECT alias FROM advisory_aliases WHERE advisory_id=?", (aid,)))
    cves = sorted(n for n in names if n.startswith("CVE-"))
    return cves[0] if cves else (sorted(names)[0] if names else any_id)


def get(store: Store, advisory_id: str) -> dict | None:
    row = store.one("SELECT * FROM advisories WHERE id=?", (advisory_id,))
    if not row:
        return None
    row["aliases"] = [r["alias"] for r in store.query("SELECT alias FROM advisory_aliases WHERE advisory_id=? AND alias<>?",
                                                       (advisory_id, advisory_id))]
    row["affected"] = []
    for a in store.query("SELECT * FROM advisory_affected WHERE advisory_id=?", (advisory_id,)):
        meta = json.loads(a["ranges"])
        row["affected"].append({"ecosystem": a["ecosystem"], "name": a["package_name"], "identity_key": a["identity_key"],
                                "distro": meta["distro"], "ranges": meta["ranges"], "versions": json.loads(a["versions"])})
    row.pop("raw")
    return row
