# REST API

Interactive OpenAPI docs are served by FastAPI at `/docs` and `/openapi.json` (not exercised in
the build sandbox; see LIMITATIONS.md). Authenticate with header `x-api-key`. Send
`x-correlation-id` to trace a request through jobs and the audit log; one is generated otherwise.

| method & path | permission | purpose |
|---|---|---|
| `GET /healthz`, `GET /readyz` | none | liveness; readiness checks the database |
| `GET /metrics` | none | Prometheus text: request timings, ingest counts, queue depth by kind/status |
| `POST /v1/sboms` | `sbom:write` | `{"sbom": {...}, "image_digest": "sha256:..", "async": false}` → 201, or 202 with job id; 422 with diagnostics on rejection |
| `POST /v1/artifacts` | `artifact:write` | register an image digest; recorded as unverified until an attestation verifies |
| `POST /v1/attestations/verify` | `artifact:write` | verify a DSSE envelope against trusted keys (request + `PG_TRUSTED_KEYS`) |
| `POST /v1/advisories` | `advisory:write` | list of OSV records; per-record status inserted/updated/unchanged/older_ignored/withdrawn/invalid |
| `GET /v1/advisories/{id}` | `read` | alias cluster with canonical id |
| `POST /v1/deployments?fmt=json\|compose\|kubernetes` | `inventory:write` | raw document body; returns upserted count and unpinned ids |
| `GET /v1/exposures/{vuln}?state=` | `read` | per-deployment state, reasons and evidence |
| `GET /v1/deployments/{id}/lineage` | `read` | provenance graph walk from a deployment |
| `GET /v1/inventory/gaps` | `read` | missing SBOM, stale and unverified deployments |
| `POST /v1/remediations` | `remediation:approve` | human-authored remediation record; verification job queued |
| `POST /v1/remediations/{id}/verify` | `read` | re-derive exposure from current evidence |
| `GET /v1/jobs/{id}` | `read` | job status, attempts, last error, result |
| `GET /v1/audit?limit=` | `audit:read` | audit records, newest first |

Roles (`authz.py`): `reader`, `ingestor`, `responder`, `approver`, `admin`, `agent`. The `agent` role can never approve.

## Example exposure result (abridged, from `make demo`)

```json
{
  "state": "AFFECTED",
  "reasons": ["vulnerable_version_present"],
  "vulnerability": "CVE-2021-44228",
  "advisory_records": ["GHSA-jfh8-c2jp-5v3q"],
  "deployment": {"id": "prod/checkout", "image_digest": "sha256:…", "age_s": 0},
  "sbom": {"sha256": "…", "format": "spdx", "complete": true},
  "attestations": {"provenance": "VERIFIED", "sbom": "UNVERIFIABLE"},
  "matches": [{"component": "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1", "version": "2.14.1",
               "dependency": "direct", "depth": 1, "affected": true, "reason": "version_in_affected_range",
               "range": [{"introduced": "2.0-beta9"}, {"fixed": "2.15.0"}], "fixed_versions": ["2.15.0"]}],
  "dependency_types": ["direct"],
  "exploitability": "NOT_ASSESSED"
}
```
