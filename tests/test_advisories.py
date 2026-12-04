import copy
import json
import unittest

from tests.helpers import ADV, load_advisories, tmp_store
from provenanceguard import advisories as A


def rec(name):
    return json.loads((ADV / f"{name}.json").read_text())


class TestCVSS(unittest.TestCase):
    def test_known_scores(self):
        self.assertEqual(A.cvss31_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"), 10.0)
        self.assertEqual(A.cvss31_base_score("CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:C/C:H/I:N/A:N"), 6.1)
        self.assertEqual(A.cvss31_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"), 9.8)
        self.assertEqual(A.cvss31_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N"), 0.0)

    def test_bad_vector(self):
        with self.assertRaises(A.AdvisoryError):
            A.cvss31_base_score("CVSS:3.1/AV:N")


class TestUpsert(unittest.TestCase):
    def setUp(self):
        self.s = tmp_store()

    def test_insert_unchanged_update_older(self):
        r = rec("GHSA-j8r2-6x86-q33q")
        self.assertEqual(A.upsert(self.s, r).status, "inserted")
        self.assertEqual(A.upsert(self.s, r).status, "unchanged")
        newer = copy.deepcopy(r)
        newer["modified"] = "2025-01-01T00:00:00Z"
        newer["affected"][0]["ranges"][0]["events"][1]["fixed"] = "2.31.1"
        self.assertEqual(A.upsert(self.s, newer).status, "updated")
        older = copy.deepcopy(r)
        older["modified"] = "2020-01-01T00:00:00Z"
        self.assertEqual(A.upsert(self.s, older).status, "older_ignored")
        got = A.get(self.s, r["id"])
        self.assertEqual(got["affected"][0]["ranges"][0]["events"][1]["fixed"], "2.31.1")
        self.assertEqual(self.s.one("SELECT COUNT(*) n FROM advisory_affected")["n"], 1)

    def test_withdrawal(self):
        r = rec("GHSA-j8r2-6x86-q33q")
        A.upsert(self.s, r)
        w = copy.deepcopy(r)
        w["modified"] = w["withdrawn"] = "2025-06-01T00:00:00Z"
        self.assertEqual(A.upsert(self.s, w).status, "withdrawn")
        self.assertIsNotNone(A.get(self.s, r["id"])["withdrawn"])

    def test_alias_cluster_and_canonical(self):
        load_advisories(self.s)
        self.assertEqual(A.resolve(self.s, "CVE-2023-32681"), ["GHSA-j8r2-6x86-q33q", "PGDUP-0001"])
        self.assertEqual(A.resolve(self.s, "PGDUP-0001"), ["GHSA-j8r2-6x86-q33q", "PGDUP-0001"])
        self.assertEqual(A.canonical_id(self.s, "GHSA-j8r2-6x86-q33q"), "CVE-2023-32681")
        self.assertEqual(A.resolve(self.s, "GHSA-4374-p667-p6c8"), ["GO-2023-2102"])
        self.assertEqual(A.resolve(self.s, "CVE-1999-0000"), [])

    def test_severity(self):
        load_advisories(self.s)
        self.assertEqual(A.get(self.s, "GHSA-jfh8-c2jp-5v3q")["severity"], 10.0)
        self.assertEqual(A.get(self.s, "GO-2023-2102")["severity"], 8.0)  # label fallback

    def test_invalid_records(self):
        for bad in ({"modified": "2024-01-01T00:00:00Z"}, {"id": "X", "modified": "yesterday"},
                    {"id": "X", "modified": "2024-01-01T00:00:00Z", "affected": [{"package": {"ecosystem": "PyPI"}}]},
                    {"id": "X", "modified": "2024-01-01T00:00:00Z",
                     "affected": [{"package": {"ecosystem": "Maven", "name": "nocolon"}}]}):
            with self.assertRaises((A.AdvisoryError, ValueError)):
                A.upsert(self.s, bad)
        self.assertEqual(self.s.one("SELECT COUNT(*) n FROM advisories")["n"], 0)

    def test_pypi_name_normalized(self):
        load_advisories(self.s, "PGDUP-0001")
        self.assertEqual(A.get(self.s, "PGDUP-0001")["affected"][0]["identity_key"], "pkg:pypi/requests")
