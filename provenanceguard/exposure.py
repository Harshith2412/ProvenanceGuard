"""Exposure determination: AFFECTED / NOT_AFFECTED / UNKNOWN with evidence.

An exposure conclusion means "the deployed artifact contains a package version inside
an affected range". It says nothing about runtime exploitability; every result carries
`exploitability: NOT_ASSESSED` unless a VEX-style statement is supplied in future work.

Decision order for (vulnerability, deployment):
 1. every advisory record in the alias cluster withdrawn         -> NOT_AFFECTED
 2. inventory record stale                                         -> UNKNOWN
 3. image not pinned to a digest                                   -> UNKNOWN
 4. no SBOM for the digest / authoritative SBOM too old            -> UNKNOWN
 5. policy requires a verified SBOM attestation and it is missing  -> UNKNOWN
 6. any matching component version inside an affected range        -> AFFECTED
 7. any matching component whose version cannot be evaluated       -> UNKNOWN
 8. matching components all outside ranges                         -> NOT_AFFECTED (fixed_version_present)
 9. no matching component, SBOM declared incomplete                -> UNKNOWN
10. no matching component, unresolved identity with same name      -> UNKNOWN
11. otherwise                                                      -> NOT_AFFECTED (package_absent)
"""
from __future__ import annotations

import datetime as dt
import functools
import json
from dataclasses import dataclass

from . import advisories, attest, identity, versions
from .store import Store, dumps, iso, parse_iso, utcnow

AFFECTED, NOT_AFFECTED, UNKNOWN = "AFFECTED", "NOT_AFFECTED", "UNKNOWN"


@dataclass
class Policy:
    inventory_max_age: dt.timedelta = dt.timedelta(hours=24)
    sbom_max_age: dt.timedelta = dt.timedelta(days=90)
    require_verified_sbom: bool = False

    def as_dict(self):
        return {"inventory_max_age_s": self.inventory_max_age.total_seconds(),
                "sbom_max_age_s": self.sbom_max_age.total_seconds(),
                "require_verified_sbom": self.require_verified_sbom}


def _load_cluster(store: Store, vuln_id: str) -> list[dict]:
    return [a for a in (advisories.get(store, i) for i in advisories.resolve(store, vuln_id)) if a]


def authoritative_sbom(store: Store, image_digest: str) -> dict | None:
    return store.one("SELECT id, sha256, format, document_created, ingested_at, complete FROM sbom_documents "
                     "WHERE image_digest=? ORDER BY COALESCE(document_created, ingested_at) DESC, id DESC LIMIT 1",
                     (image_digest,))


def _evaluate_component(comp: dict, entry: dict) -> dict:
    """Return {'affected': True|False|None, 'reason': str, ...}. None means undeterminable."""
    res = {"component": comp["purl"] or comp["name"], "version": comp["version"], "bom_ref": comp["bom_ref"],
           "dependency": {1: "direct", 0: "transitive", -1: "undetermined"}[comp["is_direct"]],
           "depth": comp["depth"], "advisory_package": f"{entry['ecosystem']}/{entry['name']}"}
    if entry.get("distro"):
        cdistro = identity.parse_purl(comp["purl"]).distro if comp["purl"] else None
        if cdistro is None:
            return {**res, "affected": None, "reason": "distro_undetermined"}
        if cdistro != entry["distro"]:
            return {**res, "affected": False, "reason": "different_distro", "skip": True}
    if not comp["version"]:
        return {**res, "affected": None, "reason": "version_missing"}
    eco = entry["ecosystem"]
    if comp["version"] in entry["versions"]:
        return {**res, "affected": True, "reason": "version_enumerated_in_advisory"}
    evaluable = [r for r in entry["ranges"] if r["type"] in ("ECOSYSTEM", "SEMVER")]
    if not evaluable:
        if entry["versions"]:
            return {**res, "affected": False, "reason": "version_not_enumerated"}
        return {**res, "affected": None, "reason": "no_evaluable_range"}
    try:
        for r in evaluable:
            # OSV SEMVER ranges omit Go's leading "v"; the Go comparator accepts both forms.
            range_eco = "SEMVER" if r["type"] == "SEMVER" and not eco.lower().startswith("go") else eco
            if versions.in_osv_range(range_eco, comp["version"], r["events"]):
                return {**res, "affected": True, "reason": "version_in_affected_range", "range": r["events"],
                        "fixed_versions": _fixed_after(eco, comp["version"], evaluable)}
    except versions.UnsupportedEcosystem:
        return {**res, "affected": None, "reason": "ecosystem_unsupported"}
    except versions.VersionError as exc:
        return {**res, "affected": None, "reason": "version_unparseable", "detail": str(exc)}
    return {**res, "affected": False, "reason": "version_outside_affected_ranges"}


def _fixed_after(eco: str, version: str, ranges: list[dict]) -> list[str]:
    fixed = []
    for r in ranges:
        for e in r["events"]:
            f = e.get("fixed")
            if f:
                try:
                    if versions.compare(eco, f, version) > 0:
                        fixed.append(f)
                except (versions.VersionError, versions.UnsupportedEcosystem):
                    pass
    try:
        return sorted(set(fixed), key=functools.cmp_to_key(lambda a, b: versions.compare(eco, a, b)))
    except (versions.VersionError, versions.UnsupportedEcosystem):
        return sorted(set(fixed))


def evaluate(store: Store, vuln_id: str, deployment: dict, policy: Policy | None = None,
             now: dt.datetime | None = None, cluster: list[dict] | None = None) -> dict:
    policy = policy or Policy()
    now = now or utcnow()
    cluster = cluster if cluster is not None else _load_cluster(store, vuln_id)
    ev: dict = {"vulnerability": vuln_id, "advisory_records": [a["id"] for a in cluster],
                "deployment": {"id": deployment["id"], "last_seen": deployment["last_seen"],
                               "image_ref": deployment["image_ref"], "image_digest": deployment["image_digest"]},
                "exploitability": "NOT_ASSESSED", "policy": policy.as_dict(), "evaluated_at": iso(now),
                "matches": [], "reasons": []}

    def done(state, *reasons):
        ev["state"] = state
        ev["reasons"].extend(reasons)
        return ev

    if not cluster:
        return done(UNKNOWN, "advisory_not_found")
    active = [a for a in cluster if not a["withdrawn"]]
    if not active:
        ev["withdrawn"] = [a["withdrawn"] for a in cluster]
        return done(NOT_AFFECTED, "advisory_withdrawn")
    age = now - parse_iso(deployment["last_seen"])
    ev["deployment"]["age_s"] = round(age.total_seconds())
    if age > policy.inventory_max_age:
        return done(UNKNOWN, "inventory_stale")
    digest = deployment["image_digest"]
    if not digest:
        return done(UNKNOWN, "image_not_pinned_to_digest")
    sb = authoritative_sbom(store, digest)
    if not sb:
        return done(UNKNOWN, "sbom_missing")
    ev["sbom"] = {"sha256": sb["sha256"], "format": sb["format"], "created": sb["document_created"],
                  "complete": bool(sb["complete"])}
    sbom_time = parse_iso(sb["document_created"] or sb["ingested_at"])
    if now - sbom_time > policy.sbom_max_age:
        return done(UNKNOWN, "sbom_stale")
    ev["attestations"] = {"provenance": attest.verification_status(store, digest, attest.PRED_SLSA_V1),
                          "sbom": max(attest.verification_status(store, digest, attest.PRED_SPDX),
                                      attest.verification_status(store, digest, attest.PRED_CDX),
                                      key=["UNVERIFIABLE", "VERIFIED", "INVALID"].index)}
    if ev["attestations"]["provenance"] == "INVALID" or ev["attestations"]["sbom"] == "INVALID":
        return done(UNKNOWN, "attestation_invalid")
    if policy.require_verified_sbom and ev["attestations"]["sbom"] != "VERIFIED":
        return done(UNKNOWN, "sbom_attestation_unverified")

    entries = [e for a in active for e in a["affected"]]
    keys = sorted({e["identity_key"] for e in entries if e["identity_key"]})
    comps = []
    if keys:
        comps = store.query(f"SELECT * FROM components WHERE sbom_id=? AND identity_key IN ({','.join('?' * len(keys))})",
                            (sb["id"], *keys))
    results = []
    for c in comps:
        for e in entries:
            if e["identity_key"] == c["identity_key"]:
                r = _evaluate_component(c, e)
                if not r.pop("skip", False):
                    results.append(r)
    ev["matches"] = results
    if any(r["affected"] is True for r in results):
        hits = [r for r in results if r["affected"]]
        ev["dependency_types"] = sorted({r["dependency"] for r in hits})
        return done(AFFECTED, "vulnerable_version_present")
    if any(r["affected"] is None for r in results):
        return done(UNKNOWN, *sorted({r["reason"] for r in results if r["affected"] is None}))
    if results:
        return done(NOT_AFFECTED, "fixed_version_present")
    if not sb["complete"]:
        return done(UNKNOWN, "sbom_declared_incomplete")
    names = {e["name"].split(":")[-1].split("/")[-1].lower() for e in entries}
    unresolved = store.query("SELECT name, cpes FROM components WHERE sbom_id=? AND identity_key IS NULL", (sb["id"],))
    for u in unresolved:
        cpe_products = set()
        for c in json.loads(u["cpes"]):
            try:
                cpe_products.add(identity.parse_cpe(c).product)
            except identity.IdentityError:
                pass
        if u["name"].lower() in names or cpe_products & names:
            ev["candidates"] = [{"name": u["name"], "cpe_products": sorted(cpe_products)}]
            return done(UNKNOWN, "unresolved_identity_name_or_cpe_match")
    return done(NOT_AFFECTED, "package_absent")


def compute(store: Store, vuln_id: str, policy: Policy | None = None, now: dt.datetime | None = None,
            persist: bool = True) -> list[dict]:
    cluster = _load_cluster(store, vuln_id)
    name = advisories.canonical_id(store, vuln_id) if cluster else vuln_id
    out = [evaluate(store, name, d, policy, now, cluster) for d in store.query("SELECT * FROM deployments ORDER BY id")]
    if persist:
        with store.tx():
            for e in out:
                store.execute(
                    "INSERT INTO exposures(advisory_id, deployment_id, state, explanation, computed_at) VALUES (?,?,?,?,?) "
                    "ON CONFLICT(advisory_id, deployment_id) DO UPDATE SET state=excluded.state, "
                    "explanation=excluded.explanation, computed_at=excluded.computed_at",
                    (name, e["deployment"]["id"], e["state"], dumps(e), e["evaluated_at"]))
    return out


# ---------------------------------------------------------------------------- inventory queries
def deployments_missing_sbom(store: Store) -> list[str]:
    return [r["id"] for r in store.query(
        "SELECT d.id FROM deployments d WHERE d.image_digest IS NULL OR NOT EXISTS "
        "(SELECT 1 FROM sbom_documents s WHERE s.image_digest = d.image_digest) ORDER BY d.id")]


def deployments_stale(store: Store, policy: Policy | None = None, now: dt.datetime | None = None) -> list[str]:
    policy, now = policy or Policy(), now or utcnow()
    return [r["id"] for r in store.query("SELECT id, last_seen FROM deployments ORDER BY id")
            if now - parse_iso(r["last_seen"]) > policy.inventory_max_age]


def deployments_unverified(store: Store) -> list[dict]:
    out = []
    for d in store.query("SELECT id, image_digest FROM deployments ORDER BY id"):
        if not d["image_digest"]:
            out.append({"id": d["id"], "provenance": "UNVERIFIABLE", "reason": "image_not_pinned_to_digest"})
            continue
        st = attest.verification_status(store, d["image_digest"], attest.PRED_SLSA_V1)
        if st != "VERIFIED":
            out.append({"id": d["id"], "provenance": st})
    return out


# ---------------------------------------------------------------------------- baseline
def baseline_evaluate(store: Store, vuln_id: str, deployment: dict) -> dict:
    """Naive dependency matcher used as the evaluation baseline.

    Deliberately mirrors common simple scanners: match on lower-cased package *name*
    across all ecosystems, compare versions as strings, take the first advisory record
    with that id, ignore withdrawal, staleness and evidence gaps (a missing SBOM simply
    yields no match = NOT_AFFECTED). It never returns UNKNOWN.
    """
    adv = advisories.get(store, vuln_id) or next(
        (advisories.get(store, i) for i in advisories.resolve(store, vuln_id)), None)
    if not adv or not deployment["image_digest"]:
        return {"state": NOT_AFFECTED}
    sb = authoritative_sbom(store, deployment["image_digest"])
    if not sb:
        return {"state": NOT_AFFECTED}
    for c in store.query("SELECT name, version FROM components WHERE sbom_id=?", (sb["id"],)):
        for e in adv["affected"]:
            short = e["name"].split(":")[-1].split("/")[-1].lower()
            if c["name"].lower() != short or not c["version"]:
                continue
            if c["version"] in e["versions"]:
                return {"state": AFFECTED}
            for r in e["ranges"]:
                intro = next((x["introduced"] for x in r["events"] if "introduced" in x), "0")
                fixed = next((x["fixed"] for x in r["events"] if "fixed" in x), None)
                if (intro == "0" or c["version"] >= intro) and (fixed is None or c["version"] < fixed):
                    return {"state": AFFECTED}
    return {"state": NOT_AFFECTED}


# ---------------------------------------------------------------------------- remediation verification
def verify_remediation(store: Store, remediation_id: str, policy: Policy | None = None,
                       now: dt.datetime | None = None) -> dict:
    """Independently re-derive exposure from current evidence; only NOT_AFFECTED with a
    fixed version actually present (or package removed) verifies the remediation."""
    rem = store.one("SELECT * FROM remediations WHERE id=?", (remediation_id,))
    if not rem:
        raise KeyError(remediation_id)
    dep = store.one("SELECT * FROM deployments WHERE id=?", (rem["deployment_id"],))
    result = evaluate(store, rem["advisory_id"], dep, policy, now)
    ok = result["state"] == NOT_AFFECTED and result["reasons"][0] in ("fixed_version_present", "package_absent")
    status = "VERIFIED" if ok else "VERIFICATION_FAILED"
    with store.tx():
        store.execute("UPDATE remediations SET status=?, evidence=?, updated_at=? WHERE id=?",
                      (status, dumps(result), iso(), remediation_id))
        store.audit("system", "remediation.verify", remediation_id, status, {"state": result["state"],
                                                                             "reasons": result["reasons"]})
    return {"remediation_id": remediation_id, "status": status, "evidence": result}
