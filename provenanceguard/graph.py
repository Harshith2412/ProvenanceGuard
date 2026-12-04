"""Provenance graph.

A property graph stored in two relational tables (graph_nodes, graph_edges) and
traversed with recursive CTEs. It is derived from the relational records by `sync`
(idempotent) and can be exported as Cypher for Neo4j (`to_cypher`).

This is NOT GUAC and is not GUAC-compatible. It models a subset of GUAC's concepts:
  GUAC Artifact            -> image:<digest>
  GUAC Package (+version)  -> pkgid:<identity> / pkg:<identity>@<version>
  GUAC Source / IsOccurrence -> repo:/commit: nodes with BUILT_FROM edges
  GUAC HasSBOM             -> image -DESCRIBED_BY-> sbom
  GUAC HasSLSA             -> image -ATTESTED_BY-> attestation (+ build)
  GUAC CertifyVuln         -> advisory -AFFECTS-> pkgid (version decision lives in exposure.py)
  GUAC IsDependency        -> pkg -DEPENDS_ON-> pkg
Deployments and remediation records have no GUAC equivalent.
"""
from __future__ import annotations

import json

from .store import Store, dumps

FORWARD_LINEAGE = ("RUNS", "DESCRIBED_BY", "CONTAINS", "DEPENDS_ON", "ATTESTED_BY", "BUILT_FROM", "AT_COMMIT", "VERSION_OF")


def _node(store: Store, nid: str, kind: str, **props):
    store.execute("INSERT INTO graph_nodes(id, kind, props) VALUES (?,?,?) ON CONFLICT(id) DO UPDATE SET props=excluded.props",
                  (nid, kind, dumps(props)))


def _edge(store: Store, src: str, rel: str, dst: str):
    store.execute("INSERT INTO graph_edges(src, rel, dst) VALUES (?,?,?) ON CONFLICT DO NOTHING", (src, rel, dst))


def sync(store: Store) -> dict:
    """Rebuild the graph from relational records. Safe to run repeatedly."""
    with store.tx():
        store.execute("DELETE FROM graph_edges")
        store.execute("DELETE FROM graph_nodes")
        for a in store.query("SELECT * FROM artifacts"):
            img = f"image:{a['image_digest']}"
            _node(store, img, "Artifact", digest=a["image_digest"], name=a["name"])
            if a["git_commit"]:
                commit = f"commit:{a['git_commit']}"
                _node(store, commit, "Commit", sha=a["git_commit"])
                if a["source_repo"]:
                    repo = f"repo:{a['source_repo']}"
                    _node(store, repo, "SourceRepository", uri=a["source_repo"])
                    _edge(store, commit, "IN_REPO", repo)
                if a["build_id"]:
                    build = f"build:{a['build_id']}"
                    _node(store, build, "Build", id=a["build_id"])
                    _edge(store, img, "BUILT_FROM", build)
                    _edge(store, build, "AT_COMMIT", commit)
                else:
                    _edge(store, img, "AT_COMMIT", commit)
        for s in store.query("SELECT id, sha256, image_digest, format, document_created FROM sbom_documents"):
            sb = f"sbom:{s['sha256']}"
            _node(store, sb, "SBOM", sha256=s["sha256"], format=s["format"], created=s["document_created"])
            if s["image_digest"]:
                img = f"image:{s['image_digest']}"
                _node_if_absent(store, img, "Artifact", digest=s["image_digest"])
                _edge(store, img, "DESCRIBED_BY", sb)
            refmap = {}
            for c in store.query("SELECT bom_ref, identity_key, version, name, is_direct FROM components WHERE sbom_id=?",
                                 (s["id"],)):
                key = c["identity_key"] or f"unresolved/{c['name']}"
                pv = f"pkg:{key}@{c['version'] or '?'}"
                refmap[c["bom_ref"]] = pv
                _node_if_absent(store, pv, "PackageVersion", identity=key, version=c["version"])
                _node_if_absent(store, f"pkgid:{key}", "Package", identity=key)
                _edge(store, pv, "VERSION_OF", f"pkgid:{key}")
                _edge(store, sb, "CONTAINS", pv)
            for d in store.query("SELECT parent_ref, child_ref FROM dependencies WHERE sbom_id=?", (s["id"],)):
                if d["parent_ref"] in refmap and d["child_ref"] in refmap:
                    _edge(store, refmap[d["parent_ref"]], "DEPENDS_ON", refmap[d["child_ref"]])
        for at in store.query("SELECT id, image_digest, predicate_type, status FROM attestations"):
            an = f"attestation:{at['id']}"
            _node(store, an, "Attestation", predicate_type=at["predicate_type"], status=at["status"])
            _node_if_absent(store, f"image:{at['image_digest']}", "Artifact", digest=at["image_digest"])
            _edge(store, f"image:{at['image_digest']}", "ATTESTED_BY", an)
        for d in store.query("SELECT * FROM deployments"):
            dn = f"deployment:{d['id']}"
            _node(store, dn, "Deployment", application=d["application"], environment=d["environment"],
                  service=d["service"], last_seen=d["last_seen"])
            if d["image_digest"]:
                _node_if_absent(store, f"image:{d['image_digest']}", "Artifact", digest=d["image_digest"])
                _edge(store, dn, "RUNS", f"image:{d['image_digest']}")
        for a in store.query("SELECT advisory_id, identity_key FROM advisory_affected WHERE identity_key IS NOT NULL"):
            _node_if_absent(store, f"advisory:{a['advisory_id']}", "Advisory", id=a["advisory_id"])
            _node_if_absent(store, f"pkgid:{a['identity_key']}", "Package", identity=a["identity_key"])
            _edge(store, f"advisory:{a['advisory_id']}", "AFFECTS", f"pkgid:{a['identity_key']}")
        for r in store.query("SELECT id, advisory_id, deployment_id, status FROM remediations"):
            rn = f"remediation:{r['id']}"
            _node(store, rn, "Remediation", status=r["status"])
            _edge(store, rn, "REMEDIATES", f"deployment:{r['deployment_id']}")
            _edge(store, rn, "ADDRESSES", f"advisory:{r['advisory_id']}")
    return {"nodes": store.one("SELECT COUNT(*) n FROM graph_nodes")["n"],
            "edges": store.one("SELECT COUNT(*) n FROM graph_edges")["n"]}


def _node_if_absent(store: Store, nid: str, kind: str, **props):
    store.execute("INSERT INTO graph_nodes(id, kind, props) VALUES (?,?,?) ON CONFLICT(id) DO NOTHING",
                  (nid, kind, dumps(props)))


def reachable(store: Store, start: str, rels: tuple[str, ...], reverse: bool = False, max_depth: int = 25) -> list[dict]:
    a, b = ("dst", "src") if reverse else ("src", "dst")
    marks = ",".join("?" * len(rels))
    sql = f"""
    WITH RECURSIVE walk(node, depth, path) AS (
      SELECT ?, 0, ?
      UNION
      SELECT e.{b}, w.depth + 1, w.path || ' -' || e.rel || '-> ' || e.{b}
      FROM graph_edges e JOIN walk w ON e.{a} = w.node
      WHERE e.rel IN ({marks}) AND w.depth < ? AND instr(w.path, e.{b}) = 0
    )
    SELECT w.node, MIN(w.depth) AS depth, n.kind, n.props, MIN(w.path) AS path
    FROM walk w LEFT JOIN graph_nodes n ON n.id = w.node
    GROUP BY w.node ORDER BY depth, w.node"""
    rows = store.query(sql, (start, start, *rels, max_depth))
    for r in rows:
        r["props"] = json.loads(r["props"]) if r["props"] else {}
    return rows


def deployments_containing_package(store: Store, identity_key: str) -> list[dict]:
    """Vulnerable package -> deployments (reverse traversal)."""
    rows = reachable(store, f"pkgid:{identity_key}", ("VERSION_OF", "CONTAINS", "DESCRIBED_BY", "RUNS", "DEPENDS_ON"),
                     reverse=True)
    return [r for r in rows if r["kind"] == "Deployment"]


def deployment_lineage(store: Store, deployment_id: str) -> dict:
    """Deployment -> image -> SBOM -> packages, and image -> build -> commit -> repo."""
    rows = reachable(store, f"deployment:{deployment_id}", FORWARD_LINEAGE + ("IN_REPO",))
    out: dict[str, list] = {}
    for r in rows:
        out.setdefault(r["kind"] or "Unknown", []).append({"id": r["node"], "depth": r["depth"], "path": r["path"],
                                                            **r["props"]})
    return out


def to_cypher(store: Store) -> str:
    lines = []
    for n in store.query("SELECT * FROM graph_nodes ORDER BY id"):
        props = json.loads(n["props"])
        props["id"] = n["id"]
        lines.append(f"MERGE (n:{n['kind']} {{id: {json.dumps(n['id'])}}}) SET n += {_cy(props)};")
    for e in store.query("SELECT * FROM graph_edges ORDER BY src, rel, dst"):
        lines.append(f"MATCH (a {{id: {json.dumps(e['src'])}}}), (b {{id: {json.dumps(e['dst'])}}}) "
                     f"MERGE (a)-[:{e['rel']}]->(b);")
    return "\n".join(lines) + "\n"


def _cy(d: dict) -> str:
    return "{" + ", ".join(f"`{k}`: {json.dumps(v)}" for k, v in sorted(d.items()) if v is not None) + "}"
