"""Job handlers. Each is idempotent: re-running after a crash yields the same rows."""
from __future__ import annotations

import base64
import json
from pathlib import Path

from . import advisories, attest, exposure, sbom
from .jobs import PermanentError
from .store import Store


def h_sbom_ingest(store: Store, payload: dict, ctx: dict) -> dict:
    raw = base64.b64decode(payload["sbom_b64"])
    r = sbom.ingest(store, raw, payload.get("image_digest"), payload.get("actor", "worker"), ctx["correlation_id"])
    if r.status == "rejected":
        raise PermanentError(f"SBOM rejected with {len(r.diagnostics)} diagnostics")
    return {"status": r.status, "sbom_id": r.sbom_id, "sha256": r.sha256, "components": r.component_count}


def h_advisory_sync(store: Store, payload: dict, ctx: dict) -> dict:
    """Payload: {'records': [...]} or {'path': <dir of OSV json>} (local cache)."""
    records = payload.get("records")
    if records is None:
        records = [json.loads(p.read_text()) for p in sorted(Path(payload["path"]).glob("*.json"))]
    counts: dict[str, int] = {}
    for rec in records:
        try:
            st = advisories.upsert(store, rec, "worker", ctx["correlation_id"]).status
        except advisories.AdvisoryError as exc:
            st = "invalid"
            store.audit("worker", "advisory.invalid", rec.get("id"), "rejected", {"error": str(exc)}, ctx["correlation_id"])
        counts[st] = counts.get(st, 0) + 1
    return counts


def h_provenance_verify(store: Store, payload: dict, ctx: dict) -> dict:
    from cryptography.hazmat.primitives import serialization
    policy = attest.TrustPolicy()
    for k in payload.get("trusted_keys", []):
        policy.add_key(serialization.load_pem_public_key(k["pem"].encode()), k["identity"])
    v = attest.record(store, payload["image_digest"], payload.get("envelope"), policy, "worker", ctx["correlation_id"])
    return v.as_dict()


def h_exposure_compute(store: Store, payload: dict, ctx: dict) -> dict:
    res = exposure.compute(store, payload["vulnerability"])
    counts: dict[str, int] = {}
    for r in res:
        counts[r["state"]] = counts.get(r["state"], 0) + 1
    return counts


def h_remediation_verify(store: Store, payload: dict, ctx: dict) -> dict:
    return {"status": exposure.verify_remediation(store, payload["remediation_id"])["status"]}


HANDLERS = {
    "sbom.ingest": h_sbom_ingest,
    "advisory.sync": h_advisory_sync,
    "provenance.verify": h_provenance_verify,
    "exposure.compute": h_exposure_compute,
    "remediation.verify": h_remediation_verify,
}
