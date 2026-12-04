"""Reproducible performance benchmarks (SQLite backend, single process unless stated).

All inputs are generated deterministically (seeded). Results depend on hardware; the
report records platform and CPU count alongside raw samples.
"""
from __future__ import annotations

import base64
import datetime as dt
import json
import os
import platform
import random
import statistics
import sys
import tempfile
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from evaluation.fixturegen import build_sbom, comp, digest_for  # noqa: E402
from provenanceguard import advisories, exposure, graph, inventory, jobs, sbom, tasks  # noqa: E402
from provenanceguard.store import Store, iso  # noqa: E402

CONFIG = {"seed": 42, "sbom_sizes": [50, 500, 2000], "repeats": 5, "deployments": 1000,
          "components_per_image": 120, "queue_jobs": 300, "queue_workers": [1, 4], "query_repeats": 20}

ADV = ROOT / "fixtures" / "advisories"
POOL_TARGETS = ["pkg:maven/org.apache.logging.log4j/log4j-core@{}", "pkg:pypi/requests@{}", "pkg:pypi/urllib3@{}"]
TARGET_VERSIONS = [["2.14.1", "2.17.1"], ["2.28.2", "2.31.0"], ["1.26.16", "2.2.2"]]


def pct(xs, p):
    xs = sorted(xs)
    k = (len(xs) - 1) * p / 100
    lo, hi = int(k), min(int(k) + 1, len(xs) - 1)
    return xs[lo] + (xs[hi] - xs[lo]) * (k - lo)


def summarize(samples):
    return {"n": len(samples), "mean_ms": round(statistics.mean(samples) * 1000, 3),
            "p50_ms": round(pct(samples, 50) * 1000, 3), "p95_ms": round(pct(samples, 95) * 1000, 3),
            "max_ms": round(max(samples) * 1000, 3), "raw_s": [round(x, 6) for x in samples]}


def new_store(name):
    return Store(Path(tempfile.mkdtemp(prefix=f"pgbench-{name}-")) / "b.db")


def synth_image(rng, i, n):
    comps = [comp(f"pkg:pypi/bench-{rng.randrange(5000)}-{k}@{rng.randrange(9)}.{rng.randrange(30)}.{rng.randrange(9)}")
             for k in range(n)]
    t = i % 3
    comps.append(comp(POOL_TARGETS[t].format(TARGET_VERSIONS[t][i % 2])))
    edges = [(-1, k) for k in range(min(10, len(comps)))] + [(k % 10, k) for k in range(10, len(comps))]
    return comps, edges


def bench_ingest(rng):
    out = {}
    for size in CONFIG["sbom_sizes"]:
        for fmt in ("spdx", "cyclonedx"):
            s = new_store("ingest")
            samples = []
            for r in range(CONFIG["repeats"]):
                comps, edges = synth_image(rng, r, size)
                raw = build_sbom(fmt, digest_for(f"ing-{size}-{fmt}-{r}"), comps, edges,
                                 dt.datetime(2026, 1, 1, tzinfo=dt.timezone.utc))
                t0 = time.perf_counter()
                res = sbom.ingest(s, raw)
                samples.append(time.perf_counter() - t0)
                assert res.status == "ingested"
            out[f"{fmt}_{size}_components"] = summarize(samples)
    return out


def build_estate(rng):
    s = new_store("estate")
    for p in sorted(ADV.glob("*.json")):
        advisories.upsert(s, json.loads(p.read_text()))
    now = dt.datetime.now(dt.timezone.utc)
    t0 = time.perf_counter()
    recs = []
    for i in range(CONFIG["deployments"]):
        comps, edges = synth_image(rng, i, CONFIG["components_per_image"])
        d = digest_for(f"estate-{i}")
        sbom.ingest(s, build_sbom("cyclonedx" if i % 2 else "spdx", d, comps, edges, now - dt.timedelta(days=1)))
        recs.append({"id": f"bench/dep{i:04d}", "application": f"app{i % 50}", "environment": "bench", "service": "svc",
                     "image_ref": f"r/x@{d}", "image_digest": d, "last_seen": iso(now), "source": "benchmark"})
    inventory.upsert(s, recs)
    return s, time.perf_counter() - t0


def bench_queries(s):
    out = {}
    for vuln in ("CVE-2021-44228", "CVE-2023-32681"):
        samples, states = [], None
        for _ in range(CONFIG["query_repeats"] // 4):
            t0 = time.perf_counter()
            res = exposure.compute(s, vuln, persist=False)
            samples.append(time.perf_counter() - t0)
            states = {k: sum(r["state"] == k for r in res) for k in ("AFFECTED", "NOT_AFFECTED", "UNKNOWN")}
        out[f"exposure_all_deployments_{vuln}"] = {**summarize(samples), "deployments": len(res), "states": states}
    one = s.one("SELECT * FROM deployments LIMIT 1")
    samples = []
    for _ in range(CONFIG["query_repeats"]):
        t0 = time.perf_counter()
        exposure.evaluate(s, "CVE-2021-44228", one)
        samples.append(time.perf_counter() - t0)
    out["exposure_single_deployment"] = summarize(samples)
    t0 = time.perf_counter()
    counts = graph.sync(s)
    out["graph_sync"] = {"seconds": round(time.perf_counter() - t0, 4), **counts}
    for name, fn in (("graph_package_to_deployments", lambda: graph.deployments_containing_package(
            s, "pkg:maven/org.apache.logging.log4j/log4j-core")),
                     ("graph_deployment_lineage", lambda: graph.deployment_lineage(s, "bench/dep0007"))):
        samples = []
        for _ in range(CONFIG["query_repeats"]):
            t0 = time.perf_counter()
            r = fn()
            samples.append(time.perf_counter() - t0)
        out[name] = {**summarize(samples), "result_size": len(r)}
    return out


def bench_advisory_to_exposure(s):
    """Time from a new advisory entering the queue to persisted exposures for every deployment."""
    q = jobs.Queue(s)
    w = jobs.Worker(q, tasks.HANDLERS, "bench")
    rec = {"id": "PGBENCH-0001", "modified": "2026-03-01T00:00:00Z", "aliases": ["PGCVE-BENCH"],
           "summary": "SYNTHETIC benchmark advisory",
           "affected": [{"package": {"ecosystem": "PyPI", "name": "urllib3"},
                         "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.0.0"}]}]}]}
    t0 = time.perf_counter()
    q.enqueue("advisory.sync", {"records": [rec]}, idempotency_key="bench-adv")
    q.enqueue("exposure.compute", {"vulnerability": "PGCVE-BENCH"}, idempotency_key="bench-exp")
    w.drain()
    dt_s = time.perf_counter() - t0
    cid = advisories.canonical_id(s, "PGCVE-BENCH")  # exposures are stored under the canonical cluster id
    n = s.one("SELECT COUNT(*) n FROM exposures WHERE advisory_id=?", (cid,))["n"]
    aff = s.one("SELECT COUNT(*) n FROM exposures WHERE advisory_id=? AND state='AFFECTED'", (cid,))["n"]
    assert n == CONFIG["deployments"], (cid, n)
    return {"seconds": round(dt_s, 4), "canonical_id": cid, "deployments_evaluated": n, "affected": aff}


def bench_queue(rng):
    out = {}
    for workers in CONFIG["queue_workers"]:
        s = new_store("queue")
        q = jobs.Queue(s, lease_seconds=60)
        for i in range(CONFIG["queue_jobs"]):
            comps, edges = synth_image(rng, i, 20)
            raw = build_sbom("spdx", digest_for(f"q{workers}-{i}"), comps, edges,
                             dt.datetime(2026, 1, 1, tzinfo=dt.timezone.utc))
            q.enqueue("sbom.ingest", {"sbom_b64": base64.b64encode(raw).decode()}, idempotency_key=f"q{i}")
        t0 = time.perf_counter()
        ts = [threading.Thread(target=jobs.Worker(q, tasks.HANDLERS, f"w{k}").drain) for k in range(workers)]
        [t.start() for t in ts]
        [t.join() for t in ts]
        el = time.perf_counter() - t0
        ok = s.one("SELECT COUNT(*) n FROM jobs WHERE status='succeeded'")["n"]
        out[f"workers_{workers}"] = {"jobs": CONFIG["queue_jobs"], "succeeded": ok, "seconds": round(el, 4),
                                     "jobs_per_second": round(ok / el, 1)}
    return out


def main(out_dir: Path):
    out_dir.mkdir(parents=True, exist_ok=True)
    rng = random.Random(CONFIG["seed"])
    res = {"generated_at": dt.datetime.now(dt.timezone.utc).isoformat(), "config": CONFIG,
           "platform": {"python": sys.version.split()[0], "platform": platform.platform(), "machine": platform.machine(),
                        "cpu_count": os.cpu_count(), "backend": "sqlite (WAL)"},
           "note": "Synthetic, seeded workloads. Thread-based workers share one SQLite file; SQLite serializes writers, "
                   "so multi-worker numbers measure contention, not horizontal scale."}
    res["ingestion"] = bench_ingest(rng)
    s, build_s = build_estate(rng)
    res["estate_build"] = {"deployments": CONFIG["deployments"], "components_per_image": CONFIG["components_per_image"] + 1,
                           "seconds": round(build_s, 3),
                           "sboms_per_second": round(CONFIG["deployments"] / build_s, 1)}
    res["queries"] = bench_queries(s)
    res["advisory_to_exposure"] = bench_advisory_to_exposure(s)
    res["queue_throughput"] = bench_queue(rng)
    (out_dir / "benchmark.json").write_text(json.dumps(res, indent=2))
    print(json.dumps({k: v for k, v in res.items() if k in ("estate_build", "advisory_to_exposure", "queue_throughput")},
                     indent=1))
    return res


if __name__ == "__main__":
    main(Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "results")
