# Limitations and what was not verified

This project was built in a sandbox with **no network access and no package installation**.
Only Python 3.12, `packaging`, `cryptography` and `PyYAML` were available. Consequences:

| item | status |
|---|---|
| Core engine, queue, agent, attestation verification, graph | implemented and tested (see `results/REPORT.md`) |
| FastAPI layer (`api.py`) | written, **never executed**; `tests/test_api.py` is skipped without FastAPI |
| PostgreSQL backend (`PostgresStore`, `migrations/postgres`) | written, **never executed**. Dialect differences are translated in `PostgresStore._sql` (placeholders, `instr`→`strpos`); untyped parameters in recursive CTEs may still need casts |
| Docker image, docker-compose, GitHub Actions | written, **never run** |
| Syft-generated SBOMs | **not produced**. Fixtures are simulated; `scripts/generate_syft_sboms.sh` makes real ones |
| Grype | not used by the engine; only in CI as an image scan |
| Cosign CLI | wrapper written, never executed. The native verifier implements the same DSSE format but was not tested against real cosign output |
| Official SPDX/CycloneDX JSON Schema validation | `validate_official` written, not executed (needs `jsonschema` + schema files). Built-in validation is structural only |
| OSV data | 6 public advisories transcribed by hand with **simplified ranges** (e.g. Log4Shell omits backport ranges) + 4 synthetic records. `scripts/fetch_osv_fixtures.sh` fetches the live records for comparison |
| LLM planner | `LLMPlanner` written, never run against a model. All agent metrics use the deterministic planner |
| GUAC, Neo4j | not integrated. Graph is relational with Cypher export |
| Celery/Redis, AWS SQS | not implemented (design decision; see DESIGN.md) |
| Runtime exploitability, VEX | not implemented; every result says `exploitability: NOT_ASSESSED` |
| Pinned dependency versions in `requirements/` | chosen as recent stable releases; not installed or hash-verified in the sandbox |
| GitHub Actions | pinned to major tags, not commit SHAs |

## Evaluation caveats

- Scenarios and labels were authored by the engine's author. The perfect engine score on
  138 scenarios demonstrates consistent handling of targeted edge cases, not real-world accuracy.
- The baseline is deliberately naive (name-only, string versions, no evidence checks).
  It represents simple matchers, not modern scanners such as Grype or OSV-Scanner.
- Benchmarks ran on 1 vCPU x86_64 with SQLite. Multi-worker results measure write
  contention, not scale-out. Apple Silicon and PostgreSQL numbers were not measured.
- Coverage was measured with a stdlib tracer (`tools/stdlib_coverage.py`), not coverage.py;
  numbers may differ slightly from coverage.py's.
