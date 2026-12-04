import datetime as dt
import json
import threading
import unittest

from tests.helpers import NOW, digest_for, simple_sbom, tmp_store
from provenanceguard import sbom

PURLS = ["pkg:pypi/requests@2.28.2", "pkg:pypi/urllib3@1.26.16", "pkg:npm/lodash@4.17.20"]


class TestParsing(unittest.TestCase):
    def test_both_formats_equivalent(self):
        d = digest_for("x")
        edges = [(-1, 0), (0, 1), (-1, 2)]
        for fmt in ("spdx", "cyclonedx"):
            p = sbom.parse(simple_sbom(fmt, d, PURLS, edges=edges))
            self.assertEqual(p.format, fmt)
            self.assertEqual(p.image_digest, d)
            self.assertEqual(sorted(c.identity_key for c in p.components.values()),
                             ["pkg:npm/lodash", "pkg:pypi/requests", "pkg:pypi/urllib3"])
            depth = {p.components[r].name: v for r, v in p.depths().items()}
            self.assertEqual(depth, {"requests": 1, "urllib3": 2, "lodash": 1})

    def test_flat_sbom_depth_undetermined(self):
        doc = json.loads(simple_sbom("cyclonedx", digest_for("x"), PURLS))
        doc.pop("dependencies")
        p = sbom.parse(json.dumps(doc).encode())
        self.assertTrue(all(v is None for v in p.depths().values()))

    def test_incomplete_flags(self):
        for fmt in ("spdx", "cyclonedx"):
            self.assertFalse(sbom.parse(simple_sbom(fmt, digest_for("x"), PURLS, complete=False)).complete)

    def test_purl_version_wins_with_warning(self):
        doc = json.loads(simple_sbom("cyclonedx", digest_for("x"), PURLS))
        doc["components"][0]["version"] = "9.9.9"
        p = sbom.parse(json.dumps(doc).encode())
        self.assertEqual(p.components["c0"].version, "2.28.2")
        self.assertTrue(any("differs from purl" in w["message"] for w in p.warnings))


class TestRejection(unittest.TestCase):
    def assertRejects(self, raw, fragment):
        with self.assertRaises(sbom.SBOMValidationError) as cm:
            sbom.parse(raw)
        msgs = " | ".join(d["path"] + ": " + d["message"] for d in cm.exception.diagnostics)
        self.assertIn(fragment, msgs)
        for d in cm.exception.diagnostics:
            self.assertTrue(d["path"].startswith("$") and d["message"])

    def test_not_json(self):
        self.assertRejects(b"{nope", "not valid JSON")

    def test_unknown_format(self):
        self.assertRejects(b'{"hello": 1}', "unrecognized SBOM")

    def test_spdx_missing_fields(self):
        doc = json.loads(simple_sbom("spdx", digest_for("x"), PURLS))
        del doc["creationInfo"]["created"]
        del doc["packages"][1]["SPDXID"]
        self.assertRejects(json.dumps(doc).encode(), "$.creationInfo.created")

    def test_spdx_dangling_relationship(self):
        doc = json.loads(simple_sbom("spdx", digest_for("x"), PURLS))
        doc["relationships"].append({"spdxElementId": "SPDXRef-Image", "relationshipType": "DEPENDS_ON",
                                     "relatedSpdxElement": "SPDXRef-Ghost"})
        self.assertRejects(json.dumps(doc).encode(), "unknown element 'SPDXRef-Ghost'")

    def test_cdx_duplicate_ref_and_bad_purl(self):
        doc = json.loads(simple_sbom("cyclonedx", digest_for("x"), PURLS))
        doc["components"][1]["bom-ref"] = "c0"
        self.assertRejects(json.dumps(doc).encode(), "duplicate bom-ref")
        doc = json.loads(simple_sbom("cyclonedx", digest_for("x"), PURLS))
        doc["components"][0]["purl"] = "pkg:"
        self.assertRejects(json.dumps(doc).encode(), "invalid purl")

    def test_unsupported_versions(self):
        doc = json.loads(simple_sbom("cyclonedx", digest_for("x"), PURLS))
        doc["specVersion"] = "1.2"
        self.assertRejects(json.dumps(doc).encode(), "unsupported CycloneDX version")
        doc = json.loads(simple_sbom("spdx", digest_for("x"), PURLS))
        doc["spdxVersion"] = "SPDX-2.1"
        self.assertRejects(json.dumps(doc).encode(), "unsupported version")


class TestIngest(unittest.TestCase):
    def setUp(self):
        self.s = tmp_store()

    def test_idempotent_duplicate(self):
        raw = simple_sbom("spdx", digest_for("a"), PURLS)
        r1, r2 = sbom.ingest(self.s, raw), sbom.ingest(self.s, raw)
        self.assertEqual((r1.status, r2.status), ("ingested", "duplicate"))
        self.assertEqual(r1.sbom_id, r2.sbom_id)
        self.assertEqual(self.s.one("SELECT COUNT(*) n FROM components")["n"], 3)
        stored = self.s.one("SELECT raw, sha256 FROM sbom_documents")
        self.assertEqual(stored["raw"].encode(), raw)  # original preserved byte-for-byte
        import hashlib
        self.assertEqual(stored["sha256"], hashlib.sha256(raw).hexdigest())

    def test_rejection_recorded_with_diagnostics(self):
        r = sbom.ingest(self.s, b'{"spdxVersion": "SPDX-2.3"}')
        self.assertEqual(r.status, "rejected")
        row = self.s.one("SELECT errors FROM validation_failures WHERE sha256=?", (r.sha256,))
        self.assertGreaterEqual(len(json.loads(row["errors"])), 3)
        self.assertEqual(self.s.one("SELECT COUNT(*) n FROM sbom_documents")["n"], 0)

    def test_digest_mismatch_rejected(self):
        r = sbom.ingest(self.s, simple_sbom("cyclonedx", digest_for("a"), PURLS), digest_for("b"))
        self.assertEqual(r.status, "rejected")
        self.assertIn("does not match", r.diagnostics[0]["message"])

    def test_bad_digest_rejected(self):
        r = sbom.ingest(self.s, simple_sbom("cyclonedx", "sha256:abc", PURLS))
        self.assertEqual(r.status, "rejected")

    def test_stale_submission(self):
        d = digest_for("a")
        sbom.ingest(self.s, simple_sbom("spdx", d, PURLS, created=NOW - dt.timedelta(days=1)))
        old = sbom.ingest(self.s, simple_sbom("spdx", d, PURLS[:1], created=NOW - dt.timedelta(days=10)))
        self.assertEqual(old.status, "stale")
        from provenanceguard.exposure import authoritative_sbom
        self.assertEqual(authoritative_sbom(self.s, d)["document_created"][:10], (NOW - dt.timedelta(days=1)).strftime("%Y-%m-%d"))

    def test_incomplete_components_warn(self):
        doc = json.loads(simple_sbom("cyclonedx", digest_for("a"), PURLS))
        doc["components"].append({"type": "library", "bom-ref": "nover", "name": "mystery"})
        r = sbom.ingest(self.s, json.dumps(doc).encode())
        self.assertEqual(r.status, "ingested")
        msgs = [d["message"] for d in r.diagnostics]
        self.assertTrue(any("no purl" in m for m in msgs) and any("no version" in m for m in msgs))

    def test_concurrent_same_document(self):
        raw = simple_sbom("spdx", digest_for("race"), PURLS)
        results = []
        threads = [threading.Thread(target=lambda: results.append(sbom.ingest(self.s, raw).status)) for _ in range(8)]
        [t.start() for t in threads]
        [t.join() for t in threads]
        self.assertEqual(sorted(results).count("ingested"), 1)
        self.assertEqual(self.s.one("SELECT COUNT(*) n FROM sbom_documents")["n"], 1)
        self.assertEqual(self.s.one("SELECT COUNT(*) n FROM components")["n"], 3)
