"""Deterministic generators for SBOM documents and labelled deployment scenarios.

Everything produced here is SIMULATED fixture data (clearly marked in each document's
creator/tool fields). Ground-truth labels come from fixtures/labels.json, which is
hand-authored from advisory ranges and is independent of the engine's version logic.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import random
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TOOL = "provenanceguard-fixturegen-1.0 (SIMULATED)"

FILLER = [
    "pkg:pypi/certifi@2024.2.2", "pkg:pypi/idna@3.6", "pkg:pypi/charset-normalizer@3.3.2", "pkg:pypi/six@1.16.0",
    "pkg:npm/express@4.18.2", "pkg:npm/debug@2.6.9", "pkg:npm/ms@2.0.0", "pkg:npm/requests@0.3.0",
    "pkg:maven/com.fasterxml.jackson.core/jackson-databind@2.15.2", "pkg:maven/org.slf4j/slf4j-api@2.0.9",
    "pkg:golang/github.com/spf13/cobra@v1.8.0", "pkg:golang/golang.org/x/text@v0.14.0",
    "pkg:deb/debian/libc6@2.36-9+deb12u4?arch=amd64&distro=debian-12", "pkg:deb/debian/zlib1g@1:1.2.13.dfsg-1?arch=amd64&distro=debian-12",
]


def digest_for(seed: str) -> str:
    return "sha256:" + hashlib.sha256(seed.encode()).hexdigest()


def _name_of(purl: str) -> str:
    base = purl.split("?")[0].split("@")[0]
    return base.rsplit("/", 1)[-1].replace("%40", "@")


def _ver_of(purl: str) -> str | None:
    base = purl.split("?")[0]
    tail = base.rsplit("/", 1)[-1]
    return tail.split("@", 1)[1] if "@" in tail else None


def with_version(purl_base: str, version: str) -> str:
    if "?" in purl_base:
        b, q = purl_base.split("?", 1)
        return f"{b}@{version}?{q}"
    return f"{purl_base}@{version}"


def build_sbom(fmt: str, image_digest: str, components: list[dict], edges: list[tuple[int, int]],
               created: dt.datetime, complete: bool = True, image_name: str = "app") -> bytes:
    """components: [{'purl': str|None, 'name': str, 'version': str|None, 'cpe': str|None}]
    edges: (parent_index, child_index); parent index -1 = the root (image)."""
    ts = created.strftime("%Y-%m-%dT%H:%M:%SZ")
    if fmt == "cyclonedx":
        comps, deps = [], {}
        for i, c in enumerate(components):
            e = {"type": "library", "bom-ref": f"c{i}", "name": c["name"]}
            if c.get("version"):
                e["version"] = c["version"]
            if c.get("purl"):
                e["purl"] = c["purl"]
            if c.get("cpe"):
                e["cpe"] = c["cpe"]
            comps.append(e)
        for p, ch in edges:
            deps.setdefault("root" if p < 0 else f"c{p}", []).append(f"c{ch}")
        doc = {"bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
               "serialNumber": f"urn:uuid:{uuid.UUID(hashlib.md5((image_digest + ts).encode()).hexdigest())}",
               "metadata": {"timestamp": ts, "tools": {"components": [{"type": "application", "name": TOOL}]},
                            "component": {"type": "container", "bom-ref": "root", "name": image_name,
                                          "version": image_digest}},
               "components": comps,
               "dependencies": [{"ref": k, "dependsOn": v} for k, v in deps.items()]}
        if not complete:
            doc["compositions"] = [{"aggregate": "incomplete", "assemblies": ["root"]}]
        return json.dumps(doc, indent=1).encode()
    pk = [{"SPDXID": "SPDXRef-Image", "name": image_name, "versionInfo": image_digest, "downloadLocation": "NOASSERTION"}]
    for i, c in enumerate(components):
        p = {"SPDXID": f"SPDXRef-Package-{i}", "name": c["name"], "downloadLocation": "NOASSERTION", "externalRefs": []}
        if c.get("version"):
            p["versionInfo"] = c["version"]
        if c.get("purl"):
            p["externalRefs"].append({"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl",
                                      "referenceLocator": c["purl"]})
        if c.get("cpe"):
            p["externalRefs"].append({"referenceCategory": "SECURITY", "referenceType": "cpe23Type",
                                      "referenceLocator": c["cpe"]})
        pk.append(p)
    rels = [{"spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "DESCRIBES", "relatedSpdxElement": "SPDXRef-Image"}]
    for p, ch in edges:
        rels.append({"spdxElementId": "SPDXRef-Image" if p < 0 else f"SPDXRef-Package-{p}",
                     "relationshipType": "DEPENDS_ON", "relatedSpdxElement": f"SPDXRef-Package-{ch}"})
    if not complete:
        rels.append({"spdxElementId": "SPDXRef-Image", "relationshipType": "DEPENDS_ON", "relatedSpdxElement": "NOASSERTION"})
    doc = {"spdxVersion": "SPDX-2.3", "dataLicense": "CC0-1.0", "SPDXID": "SPDXRef-DOCUMENT", "name": image_name,
           "documentNamespace": f"https://provenanceguard.example/spdx/{image_digest[7:23]}-{ts}",
           "creationInfo": {"created": ts, "creators": [f"Tool: {TOOL}"]}, "packages": pk, "relationships": rels}
    return json.dumps(doc, indent=1).encode()


def comp(purl: str | None, name: str | None = None, version: str | None = "__auto__", cpe: str | None = None) -> dict:
    return {"purl": purl, "name": name or (_name_of(purl) if purl else "unknown"),
            "version": (_ver_of(purl) if purl else None) if version == "__auto__" else version, "cpe": cpe}


def image_components(rng: random.Random, target: dict | None, depth: int) -> tuple[list[dict], list[tuple[int, int]]]:
    """Filler packages plus an optional target package placed at a given dependency depth (1=direct)."""
    fill = [comp(p) for p in rng.sample(FILLER, 5)]
    comps = list(fill)
    edges = [(-1, i) for i in range(len(fill))]
    if target is not None:
        comps.append(target)
        t = len(comps) - 1
        if depth <= 1:
            edges.append((-1, t))
        else:  # root -> fill0 -> fill1 -> ... -> target, so the target sits at exactly `depth`
            chain = list(range(depth - 1))
            edges = [e for e in edges if not (e[0] == -1 and e[1] in chain[1:])]
            edges += [(chain[k - 1], chain[k]) for k in range(1, len(chain))]
            edges.append((chain[-1], t))
    return comps, edges


def scenarios(now: dt.datetime, seed: int = 7) -> list[dict]:
    """Build the labelled scenario set. Each scenario = one deployment x one vulnerability."""
    rng = random.Random(seed)
    labels = json.loads((ROOT / "fixtures/labels.json").read_text())
    out: list[dict] = []
    n = 0

    def add(vuln, truth, hidden, comps, edges, *, fmt=None, sbom=True, complete=True, stale_inv=False,
            pinned=True, sbom_age_days=1, dep_type=None, kind):
        nonlocal n
        n += 1
        digest = digest_for(f"img-{n}")
        out.append({"id": f"sim/app{n:04d}/svc", "vulnerability": vuln, "truth": truth, "hidden_truth": hidden,
                    "kind": kind, "digest": digest, "pinned": pinned,
                    "sbom": build_sbom(fmt or rng.choice(["spdx", "cyclonedx"]), digest, comps, edges,
                                       now - dt.timedelta(days=sbom_age_days), complete, f"app{n}") if sbom else None,
                    "last_seen": now - (dt.timedelta(days=5) if stale_inv else dt.timedelta(minutes=rng.randint(1, 600))),
                    "dependency_truth": dep_type})

    for vuln, spec in labels.items():
        if vuln.startswith("_"):
            continue
        base = spec["purl"]
        for state, vs in (("AFFECTED", spec["affected"]), ("NOT_AFFECTED", spec["unaffected"])):
            for v in vs:
                for depth in (1, 3):
                    c, e = image_components(rng, comp(with_version(base, v)), depth)
                    add(vuln, state, state, c, e, dep_type="direct" if depth == 1 else "transitive",
                        kind="version_direct" if depth == 1 else "version_transitive")
        if "other_distro" in spec:
            for v in spec["other_distro"]["versions"]:
                c, e = image_components(rng, comp(with_version(spec["other_distro"]["purl"], v)), 1)
                add(vuln, "NOT_AFFECTED", "NOT_AFFECTED", c, e, kind="different_distro")
        # package absent from a complete SBOM
        c, e = image_components(rng, None, 1)
        add(vuln, "NOT_AFFECTED", "NOT_AFFECTED", c, e, kind="package_absent")
        # evidence gaps (hidden truth: the image really contains an affected version)
        av = spec["affected"][0]
        tgt = comp(with_version(base, av))
        c, e = image_components(rng, tgt, 1)
        add(vuln, "UNKNOWN", "AFFECTED", c, e, sbom=False, kind="sbom_missing")
        c, e = image_components(rng, tgt, 1)
        add(vuln, "UNKNOWN", "AFFECTED", c, e, stale_inv=True, kind="inventory_stale")
        c, e = image_components(rng, tgt, 1)
        add(vuln, "UNKNOWN", "AFFECTED", c, e, pinned=False, kind="image_unpinned")
        c, e = image_components(rng, tgt, 1)
        add(vuln, "UNKNOWN", "AFFECTED", c, e, sbom_age_days=200, kind="sbom_stale")
        c, e = image_components(rng, None, 1)
        add(vuln, "UNKNOWN", "UNKNOWN", c, e, complete=False, kind="sbom_incomplete_absent")
        c, e = image_components(rng, comp(base, version=None), 1)
        add(vuln, "UNKNOWN", "UNKNOWN", c, e, kind="version_missing")

    # cross-ecosystem name collision: npm 'requests' must not match the PyPI advisory
    c, e = image_components(rng, comp("pkg:npm/requests@2.30.5"), 1)
    add("CVE-2023-32681", "NOT_AFFECTED", "NOT_AFFECTED", c, e, kind="ecosystem_name_collision")
    # PEP 503 name normalisation: 'Requests' / 'requests_oauthlib' must not merge
    c, e = image_components(rng, comp("pkg:pypi/requests-oauthlib@1.3.1"), 1)
    add("CVE-2023-32681", "NOT_AFFECTED", "NOT_AFFECTED", c, e, kind="similar_name_distinct_package")
    # withdrawn advisory
    for v in ("2.0.1", "3.0.0"):
        c, e = image_components(rng, comp(f"pkg:pypi/flask@{v}"), 1)
        add("PGCVE-0002", "NOT_AFFECTED", "NOT_AFFECTED", c, e, kind="advisory_withdrawn")
    return out


def load_into(store, scen: list[dict], advisory_dir: Path | None = None):
    """Populate a store with advisories, SBOMs and deployments for the scenario set."""
    from provenanceguard import advisories, inventory, sbom
    from provenanceguard.store import iso
    for p in sorted((advisory_dir or ROOT / "fixtures/advisories").glob("*.json")):
        advisories.upsert(store, json.loads(p.read_text()))
    recs = []
    for s in scen:
        if s["sbom"] is not None:
            r = sbom.ingest(store, s["sbom"], s["digest"])
            assert r.status in ("ingested", "duplicate"), r
        recs.append({"id": f"{s['id']}#{s['vulnerability']}", "application": s["id"].split("/")[1], "environment": "sim",
                     "service": "svc", "image_ref": f"registry.example/{s['id'].split('/')[1]}" +
                     (f"@{s['digest']}" if s["pinned"] else ":latest"),
                     "image_digest": s["digest"] if s["pinned"] else None, "last_seen": iso(s["last_seen"]),
                     "source": "simulated"})
    inventory.upsert(store, recs)
