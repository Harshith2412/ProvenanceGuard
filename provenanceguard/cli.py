"""Command line: python -m provenanceguard <command>

  demo        end-to-end walkthrough on fixture data (SBOMs, attestation, advisories, exposure, agent, remediation)
  keys        generate a local demonstration signing key pair into .keys/ (gitignored; never commit)
  ingest-sbom FILE [--digest sha256:...]
  sync-advisories DIR
  import-inventory FILE --format json|compose|kubernetes [--app A] [--env E]
  exposure VULN_ID [--state AFFECTED|NOT_AFFECTED|UNKNOWN]
  worker      run a queue worker until interrupted
  graph-export FILE   write the provenance graph as Cypher
"""
from __future__ import annotations

import argparse
import base64
import datetime as dt
import json
import os
import sys
import tempfile
import time
from pathlib import Path

from . import advisories, agent, attest, exposure, graph, inventory, jobs, sbom, tasks
from .obs import configure_logging
from .store import Store, iso, open_store

ROOT = Path(__file__).resolve().parent.parent


def _p(title, obj=None):
    print(f"\n== {title}")
    if obj is not None:
        print(json.dumps(obj, indent=2, default=str))


def demo(db: str | None = None, quiet: bool = False) -> dict:
    """Self-contained demo on clearly-labelled fixture data. Returns a summary dict."""
    sys.path.insert(0, str(ROOT))
    from evaluation.fixturegen import build_sbom, comp, digest_for
    out = print if not quiet else (lambda *a, **k: None)
    store = Store(db or Path(tempfile.mkdtemp()) / "demo.db")
    q = jobs.Queue(store)
    w = jobs.Worker(q, tasks.HANDLERS, "demo-worker")
    now = dt.datetime.now(dt.timezone.utc)
    out("ProvenanceGuard demo (SIMULATED fixture data; advisories under fixtures/advisories)")
    q.enqueue("advisory.sync", {"path": str(ROOT / "fixtures/advisories")}, idempotency_key="demo-sync")
    images = {
        "prod/checkout": ["pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1", "pkg:maven/org.slf4j/slf4j-api@2.0.9"],
        "prod/catalog": ["pkg:pypi/flask@3.0.0", "pkg:pypi/werkzeug@3.0.1", "pkg:pypi/jinja2@3.1.2", "pkg:pypi/requests@2.31.0"],
        "prod/search": ["pkg:maven/org.apache.logging.log4j/log4j-core@2.17.1"],
        "prod/frontend": ["pkg:npm/lodash@4.17.20", "pkg:npm/express@4.18.2", "pkg:npm/requests@2.30.5"],
    }
    digests = {}
    for name, purls in images.items():
        d = digest_for("demo-" + name)
        digests[name] = d
        edges = [(-1, 0)] + [(i - 1, i) for i in range(1, len(purls))] if name == "prod/catalog" else [(-1, i) for i in range(len(purls))]
        raw = build_sbom("cyclonedx" if len(name) % 2 else "spdx", d, [comp(p) for p in purls], edges, now - dt.timedelta(days=1))
        q.enqueue("sbom.ingest", {"sbom_b64": base64.b64encode(raw).decode(), "image_digest": d}, idempotency_key=f"demo-{d}")
    key = attest.generate_key()
    policy = attest.TrustPolicy()
    policy.add_key(key.public_key(), "demo-ci-key (ephemeral, generated in memory)")
    prov = {"buildDefinition": {"resolvedDependencies": [{"uri": "git+https://github.com/Harshith2412/ProvenanceGuard",
                                                          "digest": {"gitCommit": "0" * 40}}]},
            "runDetails": {"builder": {"id": "demo-builder"}, "metadata": {"invocationId": "demo-build-1"}}}
    env = attest.sign(attest.statement("checkout", digests["prod/checkout"], attest.PRED_SLSA_V1, prov), key)
    w.drain()
    v_ok = attest.record(store, digests["prod/checkout"], env, policy)
    v_bad = attest.record(store, digests["prod/search"], env, policy)  # envelope for a different artifact
    _p("Attestations") if not quiet else None
    out(f"  checkout: {v_ok.status} ({v_ok.reason})")
    out(f"  search:   {v_bad.status} ({v_bad.reason})")
    inventory.upsert(store, [{"id": n, "application": n.split('/')[1], "environment": "prod", "service": n.split('/')[1],
                              "image_ref": f"registry.example/{n}@{d}", "image_digest": d, "last_seen": iso(now),
                              "source": "demo"} for n, d in digests.items()] +
                     [{"id": "prod/legacy-batch", "application": "legacy", "environment": "prod", "service": "batch",
                       "image_ref": "registry.example/legacy:latest", "image_digest": None, "last_seen": iso(now), "source": "demo"}])
    summary = {}
    for vuln in ("CVE-2021-44228", "CVE-2023-32681", "CVE-2024-22195", "CVE-2021-23337"):
        res = exposure.compute(store, vuln)
        summary[vuln] = {r["deployment"]["id"]: [r["state"], r["reasons"][0]] for r in res}
    _p("Exposure (state, reason)", summary) if not quiet else None
    inv = agent.investigate(store, "CVE-2021-44228", {"principal": "agent:demo", "role": "agent"})
    pa = next(iter(inv["session"].pending))
    out(f"\n== Agent staged {pa} -> requires human approval; remediation rows written so far: "
        f"{store.one('SELECT COUNT(*) n FROM remediations')['n']}")
    rid = agent.approve(store, inv["session"], pa, {"principal": "alice", "role": "approver"}, queue=q)["remediation_id"]
    w.drain()
    before = store.one("SELECT status FROM remediations WHERE id=?", (rid,))["status"]
    fixed = digest_for("demo-prod/checkout-v2")
    sbom.ingest(store, build_sbom("spdx", fixed, [comp("pkg:maven/org.apache.logging.log4j/log4j-core@2.17.1")],
                                  [(-1, 0)], now))
    inventory.upsert(store, [{"id": "prod/checkout", "application": "checkout", "environment": "prod", "service": "checkout",
                              "image_ref": f"registry.example/prod/checkout@{fixed}", "image_digest": fixed,
                              "last_seen": iso(now), "source": "demo"}])
    after = exposure.verify_remediation(store, rid)["status"]
    out(f"== Remediation {rid}: before redeploy {before}; after redeploy {after}")
    counts = graph.sync(store)
    out(f"== Provenance graph: {counts['nodes']} nodes, {counts['edges']} edges")
    out(f"== Queue: {json.dumps(q.depth())}")
    return {"exposure": summary, "remediation": [before, after], "graph": counts, "attestations": [v_ok.status, v_bad.status]}


def main(argv=None):
    ap = argparse.ArgumentParser(prog="provenanceguard")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("demo")
    k = sub.add_parser("keys"); k.add_argument("--dir", default=".keys")
    i = sub.add_parser("ingest-sbom"); i.add_argument("file"); i.add_argument("--digest")
    a = sub.add_parser("sync-advisories"); a.add_argument("dir")
    v = sub.add_parser("import-inventory"); v.add_argument("file"); v.add_argument("--format", required=True,
                                                                                   choices=["json", "compose", "kubernetes"])
    v.add_argument("--app"); v.add_argument("--env")
    e = sub.add_parser("exposure"); e.add_argument("vuln"); e.add_argument("--state")
    sub.add_parser("worker")
    g = sub.add_parser("graph-export"); g.add_argument("file")
    args = ap.parse_args(argv)
    if args.cmd == "demo":
        demo()
        return 0
    if args.cmd == "keys":
        from cryptography.hazmat.primitives import serialization
        d = Path(args.dir); d.mkdir(exist_ok=True, mode=0o700)
        key = attest.generate_key()
        (d / "demo.key").write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                       serialization.NoEncryption()))
        os.chmod(d / "demo.key", 0o600)
        (d / "demo.pub").write_bytes(key.public_key().public_bytes(serialization.Encoding.PEM,
                                                                   serialization.PublicFormat.SubjectPublicKeyInfo))
        print(f"wrote {d}/demo.key (private, gitignored) and {d}/demo.pub")
        return 0
    s = open_store()
    if args.cmd == "ingest-sbom":
        r = sbom.ingest(s, Path(args.file).read_bytes(), args.digest, "cli")
        print(json.dumps(r.__dict__, indent=2))
        return 0 if r.status != "rejected" else 2
    if args.cmd == "sync-advisories":
        print(json.dumps(tasks.h_advisory_sync(s, {"path": args.dir}, {"correlation_id": "cli"})))
    elif args.cmd == "import-inventory":
        text = Path(args.file).read_text()
        recs = {"json": lambda: inventory.from_json(text), "compose": lambda: inventory.from_compose(text, args.app, args.env),
                "kubernetes": lambda: inventory.from_kubernetes(text, args.env)}[args.format]()
        print(f"upserted {inventory.upsert(s, recs, 'cli')} deployments")
    elif args.cmd == "exposure":
        for r in exposure.compute(s, args.vuln):
            if not args.state or r["state"] == args.state:
                print(f"{r['state']:13s} {r['deployment']['id']}  {','.join(r['reasons'])}")
    elif args.cmd == "worker":
        configure_logging()
        w = jobs.Worker(jobs.Queue(s), tasks.HANDLERS)
        while True:
            if w.run_once() is None:
                time.sleep(0.5)
    elif args.cmd == "graph-export":
        graph.sync(s)
        Path(args.file).write_text(graph.to_cypher(s))
    return 0


if __name__ == "__main__":
    sys.exit(main())
