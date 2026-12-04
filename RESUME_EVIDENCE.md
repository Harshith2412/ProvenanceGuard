# Resume evidence

Four bullets, each limited to what the repository demonstrates. Numbers come from
`results/*.json` (regenerate with `make results`). Wording notes explain what each claim
does **not** say, so it holds up in an interview.

## Bullets

1. **Built ProvenanceGuard, a Python software supply-chain platform** that ingests SPDX/CycloneDX SBOMs, OSV advisories and deployment inventories and classifies each deployment as AFFECTED / NOT_AFFECTED / UNKNOWN with machine-readable evidence, using per-ecosystem version comparators (PEP 440, SemVer, Go, Maven, dpkg) and purl identity normalization.

2. **Designed evidence-aware exposure logic** that returns UNKNOWN instead of false assurance when SBOMs are missing, stale or incomplete, images are unpinned, or attestations are invalid. On 138 labelled simulated scenarios it reached F1 1.0 vs 0.70 for a naive name/string-version baseline, and cut false "not affected" verdicts on evidence-gap cases from 18/28 to 0/28.

3. **Implemented artifact provenance verification and a durable job queue:** DSSE/in-toto attestation verification (ECDSA P-256, X.509 chain, identity and EKU checks, replay/tamper detection) and a database-backed queue with leases, fencing, backoff, dead-lettering and idempotency, which produced 0 duplicate rows across 78 injected worker crashes.

4. **Secured an optional AI investigation agent** as an untrusted planner: schema-validated, least-privilege tools with no shell or write access, prompt-injection fencing of advisory text, evidence-checked conclusions and transactional human approval. It rejected 22/22 unauthorized tool calls, with 125 passing tests and 80.9% line coverage across the codebase.

## Claim → evidence map

| bullet | claim | where to verify |
|---|---|---|
| 1 | SPDX 2.2/2.3 + CycloneDX 1.4–1.6 parsing, validation diagnostics | `provenanceguard/sbom.py`; `tests/test_sbom.py` |
| 1 | per-ecosystem version comparison, OSV range evaluation | `provenanceguard/versions.py`; `tests/test_versions.py` |
| 1 | purl normalization, distinct packages never merged | `provenanceguard/identity.py`; `tests/test_identity.py::test_distinct_packages_not_merged` |
| 1 | tri-state result with evidence | `provenanceguard/exposure.py::evaluate`; `tests/test_exposure.py::TestStates` |
| 1 | Compose / Kubernetes / JSON inventory import | `provenanceguard/inventory.py`; `tests/test_inventory_graph.py`, `tests/test_fixtures_integration.py` |
| 2 | UNKNOWN on missing/stale/incomplete/unpinned/invalid evidence | `tests/test_exposure.py::test_unknown_reasons`, `test_invalid_attestation_makes_unknown` |
| 2 | 138 scenarios, F1 1.0 vs 0.70 | `results/evaluation.json` → `exposure.engine.f1`, `exposure.baseline.f1`; `evaluation/backtest.py` |
| 2 | false NOT_AFFECTED 18/28 → 0/28 | `results/evaluation.json` → `exposure.*.unknown.false_assurance_on_hidden_affected` |
| 2 | baseline definition | `provenanceguard/exposure.py::baseline_evaluate` |
| 3 | DSSE PAE, ECDSA verification, trust policy | `provenanceguard/attest.py`; `tests/test_attest.py` |
| 3 | X.509 chain, expiry, identity, EKU, forged issuer | `tests/test_attest.py::TestCertificates` |
| 3 | tamper and replay detection | `test_tampered_payload`, `test_tampered_signature`, `test_modified_artifact` |
| 3 | leases, fencing, backoff, DLQ, idempotency, poison messages | `provenanceguard/jobs.py`; `tests/test_jobs.py` |
| 3 | 0 duplicate rows, 78 injected crashes | `results/evaluation.json` → `recovery`; `evaluation/backtest.py::evaluate_recovery` |
| 4 | tool allowlist, schema validation, no shell | `provenanceguard/agent.py::ToolGateway` |
| 4 | prompt injection handling, evidence-checked report | `tests/test_agent.py::TestPromptInjection` (`CompromisedPlanner`) |
| 4 | human approval, proposer ≠ approver, rollback | `tests/test_agent.py::TestApproval` |
| 4 | 22/22 rejected | `results/evaluation.json` → `agent.attack_calls_rejected`; `evaluation/backtest.py::ATTACK_SUITE` |
| 4 | 125 tests, 80.9% coverage | `results/coverage.json`; `results/test_output.txt` |

## Wording guardrails

- Scenarios are **simulated** and labelled by the author; say "labelled simulated scenarios", never "production" or "real-world accuracy".
- The baseline is deliberately naive. Do not claim to beat Grype, Trivy or OSV-Scanner; they were not compared.
- The agent was evaluated with a **deterministic planner**. Do not claim LLM accuracy numbers.
- The verifier implements cosign's envelope format but was **not tested against cosign output**. Say "cosign-compatible format", not "integrated with Sigstore".
- FastAPI, PostgreSQL, Docker and CI files exist but **were not executed** at the time of these measurements. Run them before listing them as working.
- The 80.9% coverage was measured with a stdlib tracer and includes the untested API module at 0%.
