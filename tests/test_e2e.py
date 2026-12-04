"""End-to-end: every stage runs through the durable queue, then an agent investigation,
human approval, redeploy, and independent remediation verification."""
import base64
import json
import unittest

from cryptography.hazmat.primitives import serialization

from tests.helpers import ADV, deployment, digest_for, simple_sbom, tmp_store
from tests.test_attest import slsa
from provenanceguard import agent, attest, exposure, graph, inventory, jobs, tasks


class TestEndToEnd(unittest.TestCase):
    def test_full_flow(self):
        s = tmp_store()
        q = jobs.Queue(s)
        w = jobs.Worker(q, tasks.HANDLERS, "w-e2e")
        cid = "corr-e2e-1"
        q.enqueue("advisory.sync", {"path": str(ADV)}, idempotency_key="sync-1", correlation_id=cid)
        web, api_ = digest_for("e2e-web"), digest_for("e2e-api")
        for d, purls in ((web, ["pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1", "pkg:pypi/requests@2.31.0"]),
                         (api_, ["pkg:pypi/requests@2.28.2", "pkg:pypi/urllib3@1.26.16"])):
            raw = simple_sbom("cyclonedx", d, purls)
            q.enqueue("sbom.ingest", {"sbom_b64": base64.b64encode(raw).decode(), "image_digest": d},
                      idempotency_key=f"sbom-{d}", correlation_id=cid)
        key = attest.generate_key()
        pem = key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()
        env = attest.sign(attest.statement("web", web, attest.PRED_SLSA_V1, slsa("d" * 40)), key)
        q.enqueue("provenance.verify", {"image_digest": web, "envelope": env,
                                        "trusted_keys": [{"pem": pem, "identity": "ci-key"}]}, correlation_id=cid)
        self.assertEqual(w.drain(), 4)
        inventory.upsert(s, [deployment("prod/web", web), deployment("prod/api", api_), deployment("prod/legacy", None)])
        q.enqueue("exposure.compute", {"vulnerability": "CVE-2021-44228"}, idempotency_key="exp-1")
        w.drain()
        self.assertEqual(q.depth(), {k: {"succeeded": n} for k, n in
                                     {"advisory.sync": 1, "sbom.ingest": 2, "provenance.verify": 1, "exposure.compute": 1}.items()})
        states = {r["deployment_id"]: r["state"] for r in s.query("SELECT * FROM exposures WHERE advisory_id='CVE-2021-44228'")}
        self.assertEqual(states, {"prod/web": "AFFECTED", "prod/api": "NOT_AFFECTED", "prod/legacy": "UNKNOWN"})
        # correlation id flows into the audit log
        self.assertGreaterEqual(s.one("SELECT COUNT(*) n FROM audit_log WHERE correlation_id=?", (cid,))["n"], 4)
        # bidirectional provenance
        graph.sync(s)
        self.assertEqual({d["node"] for d in graph.deployments_containing_package(s, "pkg:pypi/requests")},
                         {"deployment:prod/web", "deployment:prod/api"})
        self.assertEqual(graph.deployment_lineage(s, "prod/web")["Commit"][0]["sha"], "d" * 40)

        # investigate -> approve -> redeploy -> verify
        out = agent.investigate(s, "CVE-2021-44228", {"principal": "agent:bot", "role": "agent"})
        pa = next(iter(out["session"].pending))
        rid = agent.approve(s, out["session"], pa, {"principal": "alice", "role": "approver"}, queue=q)["remediation_id"]
        w.drain()
        self.assertEqual(s.one("SELECT status FROM remediations WHERE id=?", (rid,))["status"], "VERIFICATION_FAILED")
        fixed = digest_for("e2e-web-v2")
        tasks.h_sbom_ingest(s, {"sbom_b64": base64.b64encode(simple_sbom(
            "spdx", fixed, ["pkg:maven/org.apache.logging.log4j/log4j-core@2.17.1"])).decode(), "image_digest": fixed},
            {"correlation_id": cid})
        inventory.upsert(s, [deployment("prod/web", fixed)])
        self.assertTrue(q.requeue_dead(0) is False)
        q.enqueue("remediation.verify", {"remediation_id": rid}, idempotency_key=f"reverify-{rid}")
        w.drain()
        self.assertEqual(s.one("SELECT status FROM remediations WHERE id=?", (rid,))["status"], "VERIFIED")
        ev = json.loads(s.one("SELECT evidence FROM remediations WHERE id=?", (rid,))["evidence"])
        self.assertEqual(ev["reasons"], ["fixed_version_present"])
