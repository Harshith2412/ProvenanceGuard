# ProvenanceGuard

Software provenance and vulnerability exposure management. Given SBOMs, signed build
attestations, OSV advisories and a deployment inventory, it answers:

- which artifacts contain a vulnerable component, and which versions are affected;
- where those artifacts are deployed and which deployments need remediation;
- **which conclusions cannot be established** because evidence is missing, stale, unpinned or invalid;
- whether a remediation is independently verified by fresh evidence.

Every answer is `AFFECTED`, `NOT_AFFECTED` or `UNKNOWN`, with a machine-readable reason and
the evidence behind it. A vulnerable package is reported as *exposure*, never as proof of
exploitability (`exploitability: NOT_ASSESSED`).

> **Status.** The core engine, durable queue, attestation verifier, provenance graph and
> AI-investigation safeguards are implemented and tested. The FastAPI layer, PostgreSQL
> backend, Docker/Compose files and CI workflow are written but were **not executed** in the
> offline environment this was built in. See [docs/LIMITATIONS.md](docs/LIMITATIONS.md) before relying on them.

## Quick start

```sh
make setup      # Python 3.12 + packaging, cryptography, PyYAML
make test       # 125 pass, 3 skip (API tests need FastAPI)
make demo       # end-to-end walkthrough
make results    # regenerate coverage, evaluation, benchmarks and results/REPORT.md
```

Full stack (PostgreSQL + API + workers): `make setup-full && cp .env.example .env && make up`.

## Measured results

From [results/REPORT.md](results/REPORT.md). Deployment scenarios are **simulated** with
hand-authored labels; advisory fixtures are public records transcribed with simplified
ranges plus synthetic records.

| | naive baseline | evidence-aware engine |
|---|---|---|
| precision / recall / F1 (96 determinable scenarios) | 0.875 / 0.583 / 0.70 | 1.0 / 1.0 / 1.0 |
| UNKNOWN when evidence is missing/stale/invalid (42 scenarios) | 0 / 42 | 42 / 42 |
| said NOT_AFFECTED although the hidden truth was AFFECTED | 18 / 28 | 0 / 28 |

The engine's perfect score is on scenarios written by the engine's author to exercise known
failure modes; read it as a consistency check, not a real-world accuracy estimate.

- **Tests:** 125 passed, 3 skipped. **Line coverage:** 80.9% of `provenanceguard/` (API module counted at 0%).
- **Fault injection:** 200 jobs, 78 injected worker crashes (half after the write, before the ack) → 0 duplicate rows.
- **Agent safeguards:** 22/22 unauthorized or malformed tool calls rejected; 0 remediation writes without human approval.
- **Performance** (1 vCPU, SQLite): a new advisory to persisted exposures across 1,000 deployments in 0.22 s; single-deployment evaluation p50 0.36 ms.

## How it works

```
SBOM (SPDX/CycloneDX) ─┐                  ┌─ exposure.py: AFFECTED / NOT_AFFECTED / UNKNOWN + evidence
OSV advisories ────────┤  durable queue   ├─ graph.py: package → deployments, deployment → commit
DSSE attestations ─────┼─► (jobs table) ─►┤  agent.py: investigation with a human approval gate
Inventory (JSON/K8s) ──┘                  └─ remediation verification from fresh evidence
```

Key properties, each backed by tests:

- **Versions:** per-ecosystem comparators (PEP 440, SemVer, Go, Maven, dpkg); no string comparison.
- **Identity:** normalized purl identity; Debian distro scoping; npm `requests` never matches PyPI `requests`.
- **Evidence:** stale inventory, unpinned tags, missing/stale/incomplete SBOMs and invalid attestations all yield UNKNOWN.
- **Provenance:** DSSE/in-toto (cosign's format) with key or X.509 CA trust; tampering and replay detected.
- **Queue:** idempotency keys, leases with fencing, exponential backoff, dead-lettering, poison-message protection, encrypted sensitive payloads.
- **AI component (optional):** the model is an untrusted planner. Tools are read-only plus one staging tool; there is no shell. A non-proposer human approves in one transaction. Claims are checked against platform evidence.

## Documentation

[Architecture](docs/ARCHITECTURE.md) · [Design decisions](docs/DESIGN.md) · [Threat model](docs/THREAT_MODEL.md) ·
[API](docs/API.md) · [Reproduction](docs/REPRODUCE.md) · [Limitations](docs/LIMITATIONS.md) ·
[Security policy](SECURITY.md) · [Contributing](CONTRIBUTING.md) · [Resume evidence](RESUME_EVIDENCE.md)

## Layout

```
provenanceguard/   engine, queue, agent, API (3.2k lines)
tests/             unit, integration, e2e, fault-injection (1.4k lines)
evaluation/        fixture generator, backtest, benchmarks
fixtures/          advisories, example SBOMs and inventories, labels
migrations/        SQLite and PostgreSQL schema
results/           raw measurements and generated report
```

License: Apache-2.0.
