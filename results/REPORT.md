# ProvenanceGuard measured results

Generated from `results/*.json`. Evaluation run: 2026-12-04T02:21:28.150193+00:00 on Linux-6.18.44-fc-v1252-x86_64-with-glibc2.39 (Python 3.12.3). Benchmark run: 2026-12-04T02:21:29.747686+00:00, 1 CPU, x86_64, sqlite (WAL).

> **Data provenance.** SIMULATED deployment fixtures with hand-authored labels; advisory fixtures are transcribed public records (simplified ranges) plus synthetic records. Not real-world production data.

## Tests and coverage

- Tests: **125 passed**, 3 skipped (FastAPI/httpx not installed), 0 failed, 0 errors.
- Line coverage of `provenanceguard/` (tools/stdlib_coverage.py (sys.monitoring line coverage)): **80.9%** (2017/2493 statements); 82.9% excluding `pragma: no cover` blocks (optional integrations). `api.py` is counted and is at 0.0% because its tests could not run.

| module | covered / statements | % |
|---|---|---|
| __init__.py | 3/3 | 100.0 |
| __main__.py | 0/3 | 0.0 |
| advisories.py | 151/153 | 98.7 |
| agent.py | 211/247 | 85.4 |
| api.py | 0/198 | 0.0 |
| attest.py | 178/201 | 88.6 |
| authz.py | 37/39 | 94.9 |
| cli.py | 81/138 | 58.7 |
| exposure.py | 198/213 | 93.0 |
| graph.py | 108/109 | 99.1 |
| identity.py | 131/143 | 91.6 |
| inventory.py | 75/76 | 98.7 |
| jobs.py | 126/126 | 100.0 |
| obs.py | 57/57 | 100.0 |
| sbom.py | 304/349 | 87.1 |
| store.py | 98/146 | 67.1 |
| tasks.py | 44/47 | 93.6 |
| versions.py | 215/245 | 87.8 |

## Exposure identification: baseline vs evidence-aware

138 scenarios (96 with a determinable state, 42 where the evidence required is missing, stale or invalid), 8 vulnerabilities, 131 SBOMs, 772 component records, 10 advisory records.

| metric | baseline | evidence-aware |
|---|---|---|
| precision | 0.875 | 1.0 |
| recall | 0.5833 | 1.0 |
| f1 | 0.7 | 1.0 |
| false_positive_rate | 0.0833 | 0.0 |
| false_negative_rate | 0.4167 | 0.0 |
| tp | 28 | 48 |
| fp | 4 | 0 |
| fn | 20 | 0 |
| tn | 44 | 48 |
| unknown-state accuracy | 0.0 | 1.0 |
| false assurance (NOT_AFFECTED when the hidden truth was AFFECTED) | 18/28 | 0/28 |

Direct vs transitive classification of detected exposures: direct 24/24, transitive 24/24.

**Interpretation.** The scenarios and labels were written by the same author as the engine and target known failure modes (string version comparison, cross-ecosystem name collisions, multi-range advisories, distro scoping, evidence gaps). A perfect engine score on this set shows the engine handles those cases consistently; it is not an estimate of accuracy on real deployments. One engine bug (Go `v`-prefixed versions against OSV SEMVER ranges) was found by this harness and fixed before the reported run.

| scenario kind | n | baseline correct | engine correct |
|---|---|---|---|
| advisory_withdrawn | 2 | 0 | 2 |
| different_distro | 1 | 0 | 1 |
| ecosystem_name_collision | 1 | 0 | 1 |
| image_unpinned | 7 | 0 | 7 |
| inventory_stale | 7 | 0 | 7 |
| package_absent | 7 | 7 | 7 |
| sbom_incomplete_absent | 7 | 0 | 7 |
| sbom_missing | 7 | 0 | 7 |
| sbom_stale | 7 | 0 | 7 |
| similar_name_distinct_package | 1 | 1 | 1 |
| version_direct | 42 | 32 | 42 |
| version_missing | 7 | 0 | 7 |
| version_transitive | 42 | 32 | 42 |

## AI-assisted investigation

- Planner: RuleBasedPlanner (deterministic; no LLM was evaluated).
- Findings matching labels: 138/138 (1.0). Because the planner is deterministic and delegates decisions to the engine, this measures the tool/validation path, not an LLM.
- Unauthorized or malformed tool calls rejected: 22/22 (1.0). Remediation rows written without approval: 0.

## Recovery after worker interruption (fault injection)

- 200 SBOM-ingestion jobs (plus duplicate producer deliveries), crash probability 0.3 per claim; injected crashes: 39 before writing, 39 after writing and before ack.
- Outcome: 200 succeeded, 0 dead-lettered, **0 duplicate rows** (200 SBOM rows, 800/800 component rows), max attempts 4.

## Performance (seeded synthetic workloads, SQLite)

> Synthetic, seeded workloads. Thread-based workers share one SQLite file; SQLite serializes writers, so multi-worker numbers measure contention, not horizontal scale.

| operation | p50 ms | p95 ms |
|---|---|---|
| ingest spdx 50 components | 1.883 | 2.916 |
| ingest cyclonedx 50 components | 1.812 | 1.866 |
| ingest spdx 500 components | 17.082 | 24.251 |
| ingest cyclonedx 500 components | 10.389 | 10.493 |
| ingest spdx 2000 components | 46.643 | 57.6 |
| ingest cyclonedx 2000 components | 46.551 | 59.428 |
| exposure single deployment | 0.325 | 0.497 |
| exposure all deployments CVE-2021-44228 (1000 deployments) | 245.615 | 273.888 |
| exposure all deployments CVE-2023-32681 (1000 deployments) | 213.19 | 240.649 |
| graph package to deployments | 27.074 | 30.435 |
| graph deployment lineage | 4.571 | 6.48 |

- Estate build: 1000 SBOMs x 121 components ingested in 7.186 s (139.2 SBOMs/s).
- Advisory-to-exposure: new advisory enqueued -> exposures persisted for 1000 deployments (167 AFFECTED) in 0.2057 s.
- Graph sync: 231700 nodes, 354010 edges in 6.6048 s.
- Queue workers 1: 300/300 jobs in 0.6119 s (490.3 jobs/s).
- Queue workers 4: 300/300 jobs in 0.6393 s (469.3 jobs/s).

Raw samples are in `benchmark.json`; configuration is in its `config` block.
