"""REST API (FastAPI). A thin layer over the service modules; all logic and authorization
rules live in framework-independent modules that the test-suite exercises directly.

NOTE: FastAPI was not installable in the environment this project was built in, so this
module has not been executed there. tests/test_api.py runs it when FastAPI is installed.
Run: uvicorn provenanceguard.api:app   (OpenAPI at /docs and /openapi.json)
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import uuid
from typing import Any

from fastapi import Body, Depends, FastAPI, Header, HTTPException, Query, Request
from fastapi.responses import JSONResponse, PlainTextResponse
from pydantic import BaseModel, Field

from . import __version__, advisories, attest, authz, exposure, graph, inventory, jobs, sbom
from .obs import METRICS, configure_logging
from .store import iso, open_store

configure_logging(os.environ.get("PG_LOG_LEVEL", "INFO"))
app = FastAPI(title="ProvenanceGuard", version=__version__,
              description="Software provenance and vulnerability exposure management")
_state: dict[str, Any] = {}


def store():
    if "store" not in _state:
        _state["store"] = open_store()
    return _state["store"]


def keyring() -> authz.KeyRing:
    if "keyring" not in _state:
        _state["keyring"] = authz.KeyRing()
    return _state["keyring"]


def principal(x_api_key: str | None = Header(default=None)) -> dict:
    try:
        return keyring().authenticate(x_api_key)
    except authz.Unauthenticated as exc:
        raise HTTPException(401, str(exc))
    except authz.Forbidden as exc:
        raise HTTPException(403, str(exc))


def need(permission: str):
    def dep(p: dict = Depends(principal)) -> dict:
        try:
            authz.require(p, permission)
        except authz.Forbidden as exc:
            raise HTTPException(403, str(exc))
        return p
    return dep


@app.middleware("http")
async def correlation(request: Request, call_next):
    cid = request.headers.get("x-correlation-id") or str(uuid.uuid4())
    request.state.correlation_id = cid
    with METRICS.timer("pg_http_request_seconds", path=request.url.path):
        resp = await call_next(request)
    METRICS.inc("pg_http_requests", path=request.url.path, status=resp.status_code)
    resp.headers["x-correlation-id"] = cid
    return resp


class SBOMSubmission(BaseModel):
    sbom: dict[str, Any] = Field(description="SPDX 2.2/2.3 JSON or CycloneDX 1.4-1.6 JSON document")
    image_digest: str | None = Field(default=None, pattern=r"^sha256:[0-9a-f]{64}$")
    async_: bool = Field(default=False, alias="async")


class ArtifactRegistration(BaseModel):
    image_digest: str = Field(pattern=r"^sha256:[0-9a-f]{64}$")
    name: str | None = None
    source_repo: str | None = None
    git_commit: str | None = Field(default=None, pattern=r"^[0-9a-f]{40}$")


class TrustedKey(BaseModel):
    pem: str
    identity: str


class AttestationSubmission(BaseModel):
    image_digest: str = Field(pattern=r"^sha256:[0-9a-f]{64}$")
    envelope: dict[str, Any] | None = None
    trusted_keys: list[TrustedKey] = []


class RemediationRecord(BaseModel):
    advisory_id: str
    deployment_id: str
    target_version: str


# --------------------------------------------------------------------------- health
@app.get("/healthz")
def healthz():
    return {"status": "ok", "version": __version__}


@app.get("/readyz")
def readyz():
    try:
        store().one("SELECT 1 AS ok")
    except Exception as exc:  # noqa: BLE001
        return JSONResponse({"status": "not_ready", "error": str(exc)}, status_code=503)
    return {"status": "ready"}


@app.get("/metrics", response_class=PlainTextResponse)
def metrics():
    q = jobs.Queue(store())
    for kind, by in q.depth().items():
        for status, n in by.items():
            METRICS.gauge("pg_queue_jobs", n, kind=kind, status=status)
    return METRICS.render()


# --------------------------------------------------------------------------- ingestion
@app.post("/v1/sboms", status_code=201)
def submit_sbom(body: SBOMSubmission, request: Request, p: dict = Depends(need("sbom:write"))):
    raw = json.dumps(body.sbom, sort_keys=True).encode()
    cid = request.state.correlation_id
    if body.async_:
        jid, created = jobs.Queue(store()).enqueue(
            "sbom.ingest", {"sbom_b64": base64.b64encode(raw).decode(), "image_digest": body.image_digest,
                            "actor": p["principal"]}, idempotency_key="sbom:" + hashlib.sha256(raw).hexdigest(),
            correlation_id=cid)
        return JSONResponse({"job_id": jid, "duplicate_message": not created}, status_code=202)
    with METRICS.timer("pg_sbom_ingest_seconds"):
        r = sbom.ingest(store(), raw, body.image_digest, p["principal"], cid)
    METRICS.inc("pg_sbom_ingest", status=r.status)
    if r.status == "rejected":
        raise HTTPException(422, {"status": r.status, "sha256": r.sha256, "diagnostics": r.diagnostics})
    return {"status": r.status, "sha256": r.sha256, "sbom_id": r.sbom_id, "components": r.component_count,
            "diagnostics": r.diagnostics}


@app.post("/v1/artifacts", status_code=201)
def register_artifact(body: ArtifactRegistration, p: dict = Depends(need("artifact:write"))):
    s = store()
    with s.tx():
        s.execute("INSERT INTO artifacts(image_digest, name, source_repo, git_commit, registered_at) VALUES (?,?,?,?,?) "
                  "ON CONFLICT(image_digest) DO UPDATE SET name=excluded.name",
                  (body.image_digest, body.name, body.source_repo, body.git_commit, iso()))
        s.audit(p["principal"], "artifact.register", body.image_digest, "ok", {"note": "unverified claim"})
    return {"image_digest": body.image_digest, "provenance": "UNVERIFIED (submit an attestation to verify)"}


@app.post("/v1/attestations/verify")
def verify_attestation(body: AttestationSubmission, request: Request, p: dict = Depends(need("artifact:write"))):
    from cryptography.hazmat.primitives import serialization
    pol = attest.TrustPolicy()
    for k in body.trusted_keys:
        pol.add_key(serialization.load_pem_public_key(k.pem.encode()), k.identity)
    for k in json.loads(os.environ.get("PG_TRUSTED_KEYS", "[]")):
        pol.add_key(serialization.load_pem_public_key(k["pem"].encode()), k["identity"])
    v = attest.record(store(), body.image_digest, body.envelope, pol, p["principal"], request.state.correlation_id)
    return v.as_dict()


@app.post("/v1/advisories")
def ingest_advisories(request: Request, records: list[dict[str, Any]] = Body(...),
                      p: dict = Depends(need("advisory:write"))):
    out = []
    for rec in records:
        try:
            out.append(advisories.upsert(store(), rec, p["principal"], request.state.correlation_id).__dict__)
        except advisories.AdvisoryError as exc:
            out.append({"id": rec.get("id"), "status": "invalid", "error": str(exc)})
    return out


@app.get("/v1/advisories/{advisory_id}")
def get_advisory(advisory_id: str, p: dict = Depends(need("read"))):
    ids = advisories.resolve(store(), advisory_id)
    if not ids:
        raise HTTPException(404, "advisory not found")
    return {"canonical": advisories.canonical_id(store(), advisory_id),
            "records": [advisories.get(store(), i) for i in ids]}


@app.post("/v1/deployments")
async def register_deployments(request: Request, fmt: str = Query("json", pattern="^(json|compose|kubernetes)$"),
                               application: str | None = None, environment: str | None = None,
                               p: dict = Depends(need("inventory:write"))):
    """Body: the raw inventory document (JSON, Compose YAML or Kubernetes YAML)."""
    body = (await request.body()).decode("utf-8")
    try:
        if fmt == "json":
            recs = inventory.from_json(body)
        elif fmt == "compose":
            if not (application and environment):
                raise HTTPException(400, "compose import requires application and environment")
            recs = inventory.from_compose(body, application, environment)
        else:
            if not environment:
                raise HTTPException(400, "kubernetes import requires environment")
            recs = inventory.from_kubernetes(body, environment)
    except (inventory.InventoryError, ValueError) as exc:
        raise HTTPException(422, str(exc))
    return {"upserted": inventory.upsert(store(), recs, p["principal"]),
            "unpinned": [r["id"] for r in recs if not r["image_digest"]]}


# --------------------------------------------------------------------------- queries
@app.get("/v1/exposures/{vulnerability}")
def exposures(vulnerability: str, state: str | None = Query(None, pattern="^(AFFECTED|NOT_AFFECTED|UNKNOWN)$"),
              p: dict = Depends(need("read"))):
    with METRICS.timer("pg_exposure_query_seconds"):
        res = exposure.compute(store(), vulnerability)
    return [r for r in res if state is None or r["state"] == state]


@app.get("/v1/deployments/{deployment_id:path}/lineage")
def lineage(deployment_id: str, p: dict = Depends(need("read"))):
    graph.sync(store())
    return graph.deployment_lineage(store(), deployment_id)


@app.get("/v1/inventory/gaps")
def gaps(p: dict = Depends(need("read"))):
    s = store()
    return {"missing_sbom": exposure.deployments_missing_sbom(s), "stale": exposure.deployments_stale(s),
            "unverified": exposure.deployments_unverified(s)}


@app.post("/v1/remediations", status_code=201)
def create_remediation(body: RemediationRecord, p: dict = Depends(need("remediation:approve"))):
    """Human-authored remediation record (the approve permission is required for any state change)."""
    s = store()
    rid = "rem-" + uuid.uuid4().hex[:12]
    with s.tx():
        s.execute("INSERT INTO remediations VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                  (rid, body.advisory_id, body.deployment_id, "upgrade", body.target_version, "APPROVED",
                   p["principal"], p["principal"], "{}", iso(), iso()))
        jobs.Queue(s).enqueue("remediation.verify", {"remediation_id": rid}, idempotency_key=f"remverify:{rid}")
        s.audit(p["principal"], "remediation.create", rid, "ok", body.model_dump())
    return {"id": rid, "status": "APPROVED", "verification": "queued"}


@app.post("/v1/remediations/{rid}/verify")
def verify_remediation(rid: str, p: dict = Depends(need("read"))):
    try:
        return exposure.verify_remediation(store(), rid)
    except KeyError:
        raise HTTPException(404, "remediation not found")


@app.get("/v1/jobs/{job_id}")
def job_status(job_id: int, p: dict = Depends(need("read"))):
    st = jobs.Queue(store()).status(job_id)
    if not st:
        raise HTTPException(404, "job not found")
    return st


@app.get("/v1/audit")
def audit(limit: int = Query(100, le=1000), p: dict = Depends(need("audit:read"))):
    return store().query("SELECT * FROM audit_log ORDER BY id DESC LIMIT ?", (limit,))
