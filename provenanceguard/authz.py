"""API authorization: API keys map to roles; roles map to permissions (deny by default)."""
from __future__ import annotations

import hashlib
import hmac
import json
import os

PERMISSIONS = {
    "reader": {"read"},
    "ingestor": {"read", "sbom:write", "advisory:write", "inventory:write", "artifact:write"},
    "responder": {"read", "remediation:propose"},
    "approver": {"read", "remediation:propose", "remediation:approve"},
    "admin": {"read", "sbom:write", "advisory:write", "inventory:write", "artifact:write",
              "remediation:propose", "remediation:approve", "audit:read", "jobs:admin"},
    "agent": {"read", "remediation:propose"},  # the AI component never gets approve
}


class Forbidden(Exception):
    pass


class Unauthenticated(Exception):
    pass


def _h(key: str) -> str:
    return hashlib.sha256(key.encode()).hexdigest()


class KeyRing:
    """Keys are stored hashed. PG_API_KEYS='{"<sha256 of key>": {"principal": "...", "role": "..."}}'."""

    def __init__(self, entries: dict[str, dict] | None = None):
        if entries is None:
            entries = json.loads(os.environ.get("PG_API_KEYS", "{}"))
        self.entries = entries

    @classmethod
    def from_plain(cls, mapping: dict[str, tuple[str, str]]) -> "KeyRing":
        return cls({_h(k): {"principal": p, "role": r} for k, (p, r) in mapping.items()})

    def authenticate(self, api_key: str | None) -> dict:
        if not api_key:
            raise Unauthenticated("missing API key")
        digest = _h(api_key)
        for stored, ent in self.entries.items():
            if hmac.compare_digest(stored, digest):
                if ent["role"] not in PERMISSIONS:
                    raise Forbidden(f"unknown role {ent['role']!r}")
                return ent
        raise Unauthenticated("invalid API key")


def require(principal: dict, permission: str):
    if permission not in PERMISSIONS.get(principal["role"], set()):
        raise Forbidden(f"role {principal['role']!r} lacks permission {permission!r}")
