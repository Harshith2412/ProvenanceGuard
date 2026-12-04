"""Integration: the shipped example datasets load through the real importers and give the expected states."""
import json
import unittest

from tests.helpers import ROOT, load_advisories, tmp_store
from provenanceguard import exposure, inventory, sbom

FX = ROOT / "fixtures"


class TestShippedFixtures(unittest.TestCase):
    def test_example_estate(self):
        s = tmp_store()
        load_advisories(s)
        for p in sorted((FX / "sboms").glob("*.json")):
            self.assertEqual(sbom.ingest(s, p.read_bytes()).status, "ingested", p.name)
        recs = inventory.from_json((FX / "deployments/inventory.json").read_text())
        inventory.upsert(s, recs)
        compose = inventory.from_compose((FX / "deployments/docker-compose.prod.yml").read_text(), "shop", "prod-compose")
        k8s = inventory.from_kubernetes((FX / "deployments/k8s-prod.yaml").read_text(), "prod-k8s")
        self.assertEqual(len(compose), 5)
        self.assertEqual(sum(r["image_digest"] is None for r in compose), 1)
        self.assertEqual({r["image_digest"] for r in k8s}, {r["image_digest"] for r in recs})
        from provenanceguard.store import parse_iso
        now = parse_iso("2026-11-01T13:00:00Z")
        want = {"CVE-2021-44228": "prod/checkout", "CVE-2024-22195": "prod/catalog", "CVE-2021-23337": "prod/frontend",
                "CVE-2023-44487": "prod/gateway", "PGCVE-0001": "prod/gateway"}
        for vuln, dep in want.items():
            res = {r["deployment"]["id"]: r["state"] for r in exposure.compute(s, vuln, now=now, persist=False)}
            self.assertEqual([d for d, st in res.items() if st == "AFFECTED"], [dep], vuln)

    def test_all_advisory_fixtures_valid(self):
        s = tmp_store()
        for p in sorted((FX / "advisories").glob("*.json")):
            rec = json.loads(p.read_text())
            self.assertIn("fixture_note", rec["database_specific"], p.name)
        load_advisories(s)
        self.assertEqual(s.one("SELECT COUNT(*) n FROM advisories")["n"], 10)
