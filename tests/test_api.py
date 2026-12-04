"""API tests. Skipped when FastAPI/httpx are not installed (they were not in the build sandbox)."""
import importlib.util
import json
import os
import unittest

from tests.helpers import ADV, digest_for, simple_sbom, tmp_store

HAVE = all(importlib.util.find_spec(m) for m in ("fastapi", "httpx"))


@unittest.skipUnless(HAVE, "fastapi/httpx not installed")
class TestAPI(unittest.TestCase):
    def setUp(self):
        from fastapi.testclient import TestClient
        from provenanceguard import api, authz
        api._state.clear()
        api._state["store"] = tmp_store()
        api._state["keyring"] = authz.KeyRing.from_plain({"r": ("bob", "reader"), "i": ("ci", "ingestor"),
                                                          "a": ("alice", "approver"), "x": ("root", "admin")})
        self.c = TestClient(api.app)

    def test_health_and_openapi(self):
        self.assertEqual(self.c.get("/healthz").status_code, 200)
        self.assertEqual(self.c.get("/readyz").json()["status"], "ready")
        self.assertIn("/v1/sboms", self.c.get("/openapi.json").json()["paths"])

    def test_permissions(self):
        doc = json.loads(simple_sbom("spdx", digest_for("a"), ["pkg:pypi/six@1.16.0"]))
        self.assertEqual(self.c.post("/v1/sboms", json={"sbom": doc}).status_code, 401)
        self.assertEqual(self.c.post("/v1/sboms", json={"sbom": doc}, headers={"x-api-key": "nope"}).status_code, 401)
        self.assertEqual(self.c.post("/v1/sboms", json={"sbom": doc}, headers={"x-api-key": "r"}).status_code, 403)
        self.assertEqual(self.c.post("/v1/sboms", json={"sbom": doc}, headers={"x-api-key": "i"}).status_code, 201)
        self.assertEqual(self.c.get("/v1/audit", headers={"x-api-key": "r"}).status_code, 403)
        body = {"advisory_id": "X", "deployment_id": "d", "target_version": "1"}
        self.assertEqual(self.c.post("/v1/remediations", json=body, headers={"x-api-key": "i"}).status_code, 403)

    def test_flow(self):
        recs = [json.loads((ADV / "GHSA-jfh8-c2jp-5v3q.json").read_text())]
        self.assertEqual(self.c.post("/v1/advisories", json=recs, headers={"x-api-key": "i"}).status_code, 200)
        d = digest_for("w")
        doc = json.loads(simple_sbom("cyclonedx", d, ["pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"]))
        self.c.post("/v1/sboms", json={"sbom": doc}, headers={"x-api-key": "i"})
        inv = {"schema": "provenanceguard.inventory/v1", "deployments": [
            {"id": "prod/w", "application": "w", "environment": "prod", "service": "w", "image": f"r/w@{d}"}]}
        self.c.post("/v1/deployments?fmt=json", content=json.dumps(inv), headers={"x-api-key": "i"})
        res = self.c.get("/v1/exposures/CVE-2021-44228", headers={"x-api-key": "r"}).json()
        self.assertEqual(res[0]["state"], "AFFECTED")
        bad = self.c.post("/v1/sboms", json={"sbom": {"spdxVersion": "SPDX-2.3"}}, headers={"x-api-key": "i"})
        self.assertEqual(bad.status_code, 422)
