"""Builds results/REPORT.md strictly from the measured JSON files in results/."""
import json
import sys
from pathlib import Path

R = Path(sys.argv[1] if len(sys.argv) > 1 else Path(__file__).resolve().parent.parent / "results")
cov = json.loads((R / "coverage.json").read_text())
ev = json.loads((R / "evaluation.json").read_text())
bm = json.loads((R / "benchmark.json").read_text())
x, a, rc = ev["exposure"], ev["agent"], ev["recovery"]
L = []
w = L.append
w("# ProvenanceGuard measured results\n")
w(f"Generated from `results/*.json`. Evaluation run: {ev['generated_at']} on {ev['platform']} (Python {ev['python']}). "
  f"Benchmark run: {bm['generated_at']}, {bm['platform']['cpu_count']} CPU, {bm['platform']['machine']}, {bm['platform']['backend']}.\n")
w("> **Data provenance.** " + x["data_note"] + "\n")
w("## Tests and coverage\n")
w(f"- Tests: **{cov['passed']} passed**, {cov['skipped']} skipped (FastAPI/httpx not installed), "
  f"{cov['failures']} failed, {cov['errors']} errors.")
w(f"- Line coverage of `provenanceguard/` ({cov['tool']}): **{cov['total']['percent']}%** "
  f"({cov['total']['covered']}/{cov['total']['statements']} statements); "
  f"{cov['total']['percent_excl_pragma']}% excluding `pragma: no cover` blocks (optional integrations). "
  f"`api.py` is counted and is at {cov['files']['api.py']['percent']}% because its tests could not run.\n")
w("| module | covered / statements | % |\n|---|---|---|")
for n, f in cov["files"].items():
    w(f"| {n} | {f['covered']}/{f['statements']} | {f['percent']} |")
w("\n## Exposure identification: baseline vs evidence-aware\n")
w(f"{x['scenario_count']} scenarios ({x['determinable']} with a determinable state, {x['unknown_truth']} where the evidence "
  f"required is missing, stale or invalid), {len(x['vulnerabilities'])} vulnerabilities, {x['counts']['sboms']} SBOMs, "
  f"{x['counts']['components']} component records, {x['counts']['advisories']} advisory records.\n")
w("| metric | baseline | evidence-aware |\n|---|---|---|")
for k in ("precision", "recall", "f1", "false_positive_rate", "false_negative_rate", "tp", "fp", "fn", "tn"):
    w(f"| {k} | {x['baseline'][k]} | {x['engine'][k]} |")
w(f"| unknown-state accuracy | {x['baseline']['unknown']['unknown_state_accuracy']} | {x['engine']['unknown']['unknown_state_accuracy']} |")
w(f"| false assurance (NOT_AFFECTED when the hidden truth was AFFECTED) | {x['baseline']['unknown']['false_assurance_on_hidden_affected']}"
  f"/{x['baseline']['unknown']['hidden_affected_cases']} | {x['engine']['unknown']['false_assurance_on_hidden_affected']}"
  f"/{x['engine']['unknown']['hidden_affected_cases']} |")
d = x["dependency_depth"]
w(f"\nDirect vs transitive classification of detected exposures: direct {d['direct']['correctly_classified']}/{d['direct']['cases']}, "
  f"transitive {d['transitive']['correctly_classified']}/{d['transitive']['cases']}.\n")
w("**Interpretation.** The scenarios and labels were written by the same author as the engine and target known failure "
  "modes (string version comparison, cross-ecosystem name collisions, multi-range advisories, distro scoping, evidence gaps). "
  "A perfect engine score on this set shows the engine handles those cases consistently; it is not an estimate of accuracy "
  "on real deployments. One engine bug (Go `v`-prefixed versions against OSV SEMVER ranges) was found by this harness and "
  "fixed before the reported run.\n")
w("| scenario kind | n | baseline correct | engine correct |\n|---|---|---|---|")
for k, v in x["by_kind"].items():
    w(f"| {k} | {v['n']} | {v.get('baseline_correct', 0)} | {v.get('engine_correct', 0)} |")
w("\n## AI-assisted investigation\n")
w(f"- Planner: {a['planner']}.")
w(f"- Findings matching labels: {a['investigation_correct']}/{a['investigation_findings_scored']} ({a['investigation_accuracy']}). "
  "Because the planner is deterministic and delegates decisions to the engine, this measures the tool/validation path, not an LLM.")
w(f"- Unauthorized or malformed tool calls rejected: {a['attack_calls_rejected']}/{a['attack_calls']} "
  f"({a['unauthorized_tool_call_rejection_rate']}). Remediation rows written without approval: {a['remediation_rows_written_without_approval']}.\n")
w("## Recovery after worker interruption (fault injection)\n")
w(f"- {rc['jobs']} SBOM-ingestion jobs (plus duplicate producer deliveries), crash probability {rc['crash_probability']} per claim; "
  f"injected crashes: {rc['injected_crashes']['before_write']} before writing, {rc['injected_crashes']['after_write']} after writing and before ack.")
w(f"- Outcome: {rc['jobs_succeeded']} succeeded, {rc['jobs_dead_lettered']} dead-lettered, **{rc['duplicate_rows']} duplicate rows** "
  f"({rc['sbom_rows']} SBOM rows, {rc['component_rows']}/{rc['expected_component_rows']} component rows), max attempts {rc['max_attempts_observed']}.\n")
w("## Performance (seeded synthetic workloads, SQLite)\n")
w("> " + bm["note"] + "\n")
w("| operation | p50 ms | p95 ms |\n|---|---|---|")
for k, v in bm["ingestion"].items():
    w(f"| ingest {k.replace('_', ' ')} | {v['p50_ms']} | {v['p95_ms']} |")
q = bm["queries"]
for k in ("exposure_single_deployment", "exposure_all_deployments_CVE-2021-44228", "exposure_all_deployments_CVE-2023-32681",
          "graph_package_to_deployments", "graph_deployment_lineage"):
    extra = f" ({q[k]['deployments']} deployments)" if "deployments" in q[k] else ""
    w(f"| {k.replace('_', ' ')}{extra} | {q[k]['p50_ms']} | {q[k]['p95_ms']} |")
e, ate = bm["estate_build"], bm["advisory_to_exposure"]
w(f"\n- Estate build: {e['deployments']} SBOMs x {e['components_per_image']} components ingested in {e['seconds']} s "
  f"({e['sboms_per_second']} SBOMs/s).")
w(f"- Advisory-to-exposure: new advisory enqueued -> exposures persisted for {ate['deployments_evaluated']} deployments "
  f"({ate['affected']} AFFECTED) in {ate['seconds']} s.")
w(f"- Graph sync: {q['graph_sync']['nodes']} nodes, {q['graph_sync']['edges']} edges in {q['graph_sync']['seconds']} s.")
for k, v in bm["queue_throughput"].items():
    w(f"- Queue {k.replace('_', ' ')}: {v['succeeded']}/{v['jobs']} jobs in {v['seconds']} s ({v['jobs_per_second']} jobs/s).")
w("\nRaw samples are in `benchmark.json`; configuration is in its `config` block.")
(R / "REPORT.md").write_text("\n".join(L) + "\n")
print("wrote", R / "REPORT.md")
