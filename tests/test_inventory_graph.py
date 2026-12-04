import unittest

from tests.helpers import NOW, deployment, digest_for, load_advisories, simple_sbom, tmp_store
from provenanceguard import attest, graph, inventory, sbom
from tests.test_attest import slsa

D1, D2 = digest_for("web"), digest_for("db")

COMPOSE = f"""
services:
  web:
    image: registry.example/web@{D1}
  worker:
    image: registry.example/worker:1.4
  builder:
    build: .
"""

K8S = f"""
apiVersion: apps/v1
kind: Deployment
metadata: {{name: api, namespace: prod, labels: {{app.kubernetes.io/name: shop}}}}
spec:
  template:
    spec:
      initContainers: [{{name: migrate, image: "registry.example/db@{D2}"}}]
      containers: [{{name: api, image: "registry.example/web@{D1}"}}]
---
apiVersion: v1
kind: Service
metadata: {{name: api}}
---
apiVersion: batch/v1
kind: CronJob
metadata: {{name: nightly}}
spec:
  jobTemplate:
    spec:
      template:
        spec:
          containers: [{{name: job, image: "busybox:latest"}}]
"""


class TestInventory(unittest.TestCase):
    def test_compose(self):
        recs = inventory.from_compose(COMPOSE, "shop", "staging")
        self.assertEqual([(r["service"], r["image_digest"]) for r in recs], [("web", D1), ("worker", None)])

    def test_kubernetes(self):
        recs = {r["id"]: r for r in inventory.from_kubernetes(K8S, "prod")}
        self.assertEqual(set(recs), {"prod/prod/deployment/api/migrate", "prod/prod/deployment/api/api",
                                     "prod/default/cronjob/nightly/job"})
        self.assertEqual(recs["prod/prod/deployment/api/api"]["application"], "shop")
        self.assertIsNone(recs["prod/default/cronjob/nightly/job"]["image_digest"])

    def test_json_schema_and_errors(self):
        good = {"schema": "provenanceguard.inventory/v1", "deployments": [
            {"id": "x", "application": "a", "environment": "e", "service": "s", "image": f"r/x@{D1}",
             "last_seen": "2026-01-01T00:00:00Z"}]}
        self.assertEqual(inventory.from_json(good)[0]["image_digest"], D1)
        for bad in ({"deployments": []}, {"schema": "provenanceguard.inventory/v1", "deployments": [{"id": "x"}]},
                    {"schema": "provenanceguard.inventory/v1", "deployments": [{**good["deployments"][0], "last_seen": "soon"}]}):
            with self.assertRaises(inventory.InventoryError):
                inventory.from_json(bad)
        with self.assertRaises(inventory.InventoryError):
            inventory.from_compose("version: '3'", "a", "e")

    def test_upsert_idempotent(self):
        s = tmp_store()
        recs = inventory.from_compose(COMPOSE, "shop", "staging")
        inventory.upsert(s, recs)
        inventory.upsert(s, recs)
        self.assertEqual(s.one("SELECT COUNT(*) n FROM deployments")["n"], 2)


class TestGraph(unittest.TestCase):
    def setUp(self):
        self.s = s = tmp_store()
        load_advisories(s, "GHSA-h5c8-rqwp-cp95")
        sbom.ingest(s, simple_sbom("spdx", D1, ["pkg:pypi/flask@3.0.0", "pkg:pypi/werkzeug@3.0.1", "pkg:pypi/jinja2@3.1.2"],
                                   edges=[(-1, 0), (0, 1), (1, 2)]))
        sbom.ingest(s, simple_sbom("cyclonedx", D2, ["pkg:pypi/jinja2@3.1.4"]))
        inventory.upsert(s, [deployment("prod/web", D1), deployment("prod/db", D2), deployment("prod/other", digest_for("z"))])
        key = attest.generate_key()
        pol = attest.TrustPolicy()
        pol.add_key(key.public_key(), "k")
        attest.record(s, D1, attest.sign(attest.statement("web", D1, attest.PRED_SLSA_V1, slsa("c" * 40)), key), pol)
        self.counts = graph.sync(s)

    def test_sync_idempotent(self):
        self.assertEqual(graph.sync(self.s), self.counts)
        self.assertGreater(self.counts["edges"], 10)

    def test_package_to_deployments(self):
        deps = {d["node"] for d in graph.deployments_containing_package(self.s, "pkg:pypi/jinja2")}
        self.assertEqual(deps, {"deployment:prod/web", "deployment:prod/db"})
        self.assertEqual(graph.deployments_containing_package(self.s, "pkg:pypi/nope"), [])

    def test_deployment_lineage(self):
        lin = graph.deployment_lineage(self.s, "prod/web")
        self.assertEqual([c["sha"] for c in lin["Commit"]], ["c" * 40])
        self.assertEqual([r["uri"] for r in lin["SourceRepository"]], ["git+https://github.com/Harshith2412/ProvenanceGuard"])
        self.assertEqual(len(lin["Build"]), 1)
        self.assertEqual(len(lin["SBOM"]), 1)
        self.assertIn("Attestation", lin)
        self.assertEqual({p["version"] for p in lin["PackageVersion"]}, {"3.0.0", "3.0.1", "3.1.2"})

    def test_cypher_export(self):
        cy = graph.to_cypher(self.s)
        self.assertIn("MERGE (n:Deployment", cy)
        self.assertIn("[:RUNS]", cy)
        self.assertEqual(cy.count("MERGE (n:"), self.counts["nodes"])
