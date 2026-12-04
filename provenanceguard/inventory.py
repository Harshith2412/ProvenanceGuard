"""Deployment inventory import: JSON (schemas/inventory.schema.json), Docker Compose, Kubernetes.

Only digest-pinned image references (`name@sha256:...`) are bound to an immutable
digest. Tag-only references are recorded with image_digest = NULL so that exposure
for them is UNKNOWN (a tag can point at different content over time).
"""
from __future__ import annotations

import json
import re

import yaml

from .store import Store, iso, parse_iso

DIGEST_REF = re.compile(r"@(sha256:[0-9a-f]{64})$")


class InventoryError(ValueError):
    pass


def digest_of(image_ref: str | None) -> str | None:
    if not image_ref:
        return None
    m = DIGEST_REF.search(image_ref.strip())
    return m.group(1) if m else None


def _validate_record(r: dict, i: int):
    for k in ("id", "application", "environment", "service", "image"):
        if not isinstance(r.get(k), str) or not r[k]:
            raise InventoryError(f"deployments[{i}].{k} is required and must be a non-empty string")
    if "last_seen" in r:
        try:
            parse_iso(r["last_seen"])
        except (ValueError, AttributeError):
            raise InventoryError(f"deployments[{i}].last_seen is not an ISO-8601 timestamp")


def from_json(doc: dict | str) -> list[dict]:
    if isinstance(doc, str):
        doc = json.loads(doc)
    if doc.get("schema") != "provenanceguard.inventory/v1":
        raise InventoryError("inventory document must declare schema 'provenanceguard.inventory/v1'")
    out = []
    for i, r in enumerate(doc.get("deployments", [])):
        _validate_record(r, i)
        out.append({"id": r["id"], "application": r["application"], "environment": r["environment"],
                    "service": r["service"], "image_ref": r["image"], "image_digest": digest_of(r["image"]),
                    "last_seen": r.get("last_seen") or iso(), "source": "json"})
    return out


def from_compose(text: str, application: str, environment: str, observed_at: str | None = None) -> list[dict]:
    doc = yaml.safe_load(text) or {}
    services = doc.get("services")
    if not isinstance(services, dict):
        raise InventoryError("compose file has no 'services' mapping")
    out = []
    for name, svc in services.items():
        image = (svc or {}).get("image")
        if not image:
            continue  # build-only services have no deployable artifact reference
        out.append({"id": f"{environment}/{application}/{name}", "application": application, "environment": environment,
                    "service": name, "image_ref": image, "image_digest": digest_of(image),
                    "last_seen": observed_at or iso(), "source": "compose"})
    return out


_WORKLOADS = {"Deployment", "StatefulSet", "DaemonSet", "Job", "CronJob", "Pod", "ReplicaSet"}


def from_kubernetes(text: str, environment: str, observed_at: str | None = None) -> list[dict]:
    out = []
    for doc in yaml.safe_load_all(text):
        if not doc or doc.get("kind") not in _WORKLOADS:
            continue
        meta = doc.get("metadata", {})
        ns, name, kind = meta.get("namespace", "default"), meta.get("name"), doc["kind"]
        app = (meta.get("labels") or {}).get("app.kubernetes.io/name") or name
        spec = doc.get("spec", {})
        if kind == "CronJob":
            spec = spec.get("jobTemplate", {}).get("spec", {})
        pod = spec if kind == "Pod" else spec.get("template", {}).get("spec", {})
        for c in (pod.get("initContainers") or []) + (pod.get("containers") or []):
            out.append({"id": f"{environment}/{ns}/{kind.lower()}/{name}/{c['name']}", "application": app,
                        "environment": environment, "service": f"{name}/{c['name']}", "image_ref": c.get("image"),
                        "image_digest": digest_of(c.get("image")), "last_seen": observed_at or iso(),
                        "source": "kubernetes"})
    return out


def upsert(store: Store, records: list[dict], actor: str = "system", correlation_id: str | None = None) -> int:
    with store.tx():
        for r in records:
            store.execute(
                "INSERT INTO deployments(id, application, environment, service, image_ref, image_digest, last_seen, source) "
                "VALUES (?,?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET application=excluded.application, "
                "environment=excluded.environment, service=excluded.service, image_ref=excluded.image_ref, "
                "image_digest=excluded.image_digest, last_seen=excluded.last_seen, source=excluded.source",
                (r["id"], r["application"], r["environment"], r["service"], r["image_ref"], r["image_digest"],
                 r["last_seen"], r["source"]))
        store.audit(actor, "inventory.upsert", None, "ok", {"count": len(records)}, correlation_id)
    return len(records)
