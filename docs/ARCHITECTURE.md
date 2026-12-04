# Architecture

ProvenanceGuard is a modular monolith: one Python package, one relational database, a
database-backed job queue, and an optional REST API. Every module below is plain Python
with no framework dependency except `api.py`.

```mermaid
flowchart LR
  subgraph Inputs
    SB[SPDX / CycloneDX SBOMs]
    OSV[OSV advisories<br/>local cache]
    ATT[DSSE / in-toto<br/>attestations]
    INV[Inventory<br/>JSON / Compose / K8s]
  end
  API[api.py<br/>FastAPI + authz] --> Q[(jobs table<br/>leases, retries, DLQ)]
  CLI[cli.py] --> Q
  Q --> W[Worker<br/>tasks.py]
  W --> SBM[sbom.py]
  W --> ADV[advisories.py]
  W --> ATS[attest.py]
  W --> EXP[exposure.py]
  SB --> SBM
  OSV --> ADV
  ATT --> ATS
  INV --> INVM[inventory.py]
  SBM --> DB[(SQLite / PostgreSQL)]
  ADV --> DB
  ATS --> DB
  INVM --> DB
  EXP --> DB
  DB --> GR[graph.py<br/>recursive-CTE graph<br/>Cypher export]
  DB --> AG[agent.py<br/>ToolGateway + approval]
  EXP -. deterministic decisions .-> AG
```

## Provenance model

```mermaid
flowchart TB
  repo[SourceRepository] --- commit[Commit]
  build[Build] -->|AT_COMMIT| commit
  commit -->|IN_REPO| repo
  image[Artifact: image digest] -->|BUILT_FROM| build
  image -->|ATTESTED_BY| att[Attestation]
  image -->|DESCRIBED_BY| sbom[SBOM]
  sbom -->|CONTAINS| pv[PackageVersion]
  pv -->|DEPENDS_ON| pv2[PackageVersion]
  pv -->|VERSION_OF| pkg[Package identity]
  adv[Advisory] -->|AFFECTS| pkg
  dep[Deployment] -->|RUNS| image
  rem[Remediation] -->|REMEDIATES| dep
  rem -->|ADDRESSES| adv
```

Both directions are supported by `graph.reachable` (recursive CTE):
`deployments_containing_package` walks package → version → SBOM → image → deployment;
`deployment_lineage` walks deployment → image → SBOM/attestation/build → commit → repo.

## Exposure decision pipeline

```mermaid
flowchart TD
  A[vulnerability id] --> B{alias cluster<br/>all withdrawn?}
  B -- yes --> NA1[NOT_AFFECTED<br/>advisory_withdrawn]
  B -- no --> C{inventory fresh?}
  C -- no --> U1[UNKNOWN inventory_stale]
  C -- yes --> D{pinned digest?}
  D -- no --> U2[UNKNOWN image_not_pinned]
  D -- yes --> E{authoritative SBOM<br/>present and fresh?}
  E -- no --> U3[UNKNOWN sbom_missing / sbom_stale]
  E -- yes --> F{attestations invalid<br/>or policy unmet?}
  F -- yes --> U4[UNKNOWN attestation_invalid / unverified]
  F -- no --> G[match components by purl identity<br/>+ distro qualifier]
  G --> H{any version in range?}
  H -- yes --> AFF[AFFECTED + evidence<br/>direct/transitive, fixed versions]
  H -- some unevaluable --> U5[UNKNOWN version_missing / unparseable / ...]
  H -- matched, none in range --> NA2[NOT_AFFECTED fixed_version_present]
  H -- no match --> I{SBOM complete and<br/>no unresolved name/CPE candidate?}
  I -- yes --> NA3[NOT_AFFECTED package_absent]
  I -- no --> U6[UNKNOWN incomplete / unresolved identity]
```

Every result carries `exploitability: NOT_ASSESSED`. Package exposure is not exploitability.

## Job lifecycle

```mermaid
stateDiagram-v2
  [*] --> queued: enqueue (idempotency key)
  queued --> running: claim (atomic UPDATE..RETURNING, lease)
  running --> succeeded: complete (fenced on worker_id)
  running --> queued: failure, attempts < max (exponential backoff + jitter)
  running --> dead: PermanentError / attempts exhausted
  running --> running: lease expired, reclaimed by another worker
  running --> dead: lease expired after max attempts (poison message)
  dead --> queued: requeue_dead (operator)
```

## Module map

| module | responsibility |
|---|---|
| `versions.py` | PEP 440, SemVer 2.0 (npm/Go/crates), Maven, dpkg comparators; OSV range evaluation |
| `identity.py` | purl parsing/normalization, OSV ↔ purl mapping, CPE 2.3 parsing |
| `sbom.py` | SPDX 2.2/2.3 and CycloneDX 1.4–1.6 parsing, validation diagnostics, idempotent ingest |
| `advisories.py` | OSV normalization, alias clusters, updates/withdrawals, CVSS v3 scoring |
| `attest.py` | DSSE/in-toto signing and verification, X.509 trust policy, cosign CLI wrapper |
| `inventory.py` | JSON / Compose / Kubernetes import |
| `exposure.py` | evidence-aware engine, naive baseline, inventory gap queries, remediation verification |
| `graph.py` | provenance graph (recursive CTEs), bidirectional queries, Cypher export |
| `jobs.py`, `tasks.py` | durable queue and idempotent handlers |
| `agent.py` | AI investigation: tool gateway, approval gate, report validation, planners |
| `authz.py` | API keys (hashed) → roles → permissions |
| `obs.py` | JSON logs with redaction, Prometheus text metrics |
| `api.py` | FastAPI endpoints (thin layer) |
| `store.py` | DB-API wrapper, transactions/savepoints, migrations, audit log |
