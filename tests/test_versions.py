import unittest

from tests.helpers import ROOT  # noqa: F401
from provenanceguard import versions as V


class TestPyPI(unittest.TestCase):
    def test_pep440_ordering(self):
        for a, b in [("2.9.1", "2.10.0"), ("1.0rc1", "1.0"), ("1.0", "1.0.post1"), ("1.0.dev1", "1.0a1"), ("2.0", "1!0.1")]:
            self.assertEqual(V.compare("PyPI", a, b), -1, (a, b))
        self.assertEqual(V.compare("PyPI", "1.0", "1.0.0"), 0)

    def test_invalid(self):
        with self.assertRaises(V.VersionError):
            V.compare("PyPI", "not a version!", "1.0")


class TestSemver(unittest.TestCase):
    def test_precedence_chain_from_spec(self):
        chain = ["1.0.0-alpha", "1.0.0-alpha.1", "1.0.0-alpha.beta", "1.0.0-beta", "1.0.0-beta.2",
                 "1.0.0-beta.11", "1.0.0-rc.1", "1.0.0"]
        for a, b in zip(chain, chain[1:]):
            self.assertEqual(V.compare("npm", a, b), -1, (a, b))

    def test_numeric_not_lexical(self):
        self.assertEqual(V.compare("npm", "4.17.4", "4.17.21"), -1)

    def test_build_metadata_ignored(self):
        self.assertEqual(V.compare("npm", "1.0.0+a", "1.0.0+b"), 0)

    def test_go_prefix(self):
        self.assertEqual(V.compare("Go", "v0.10.0", "0.17.0"), -1)
        self.assertEqual(V.compare("Go", "v0.17.0", "v0.17.0"), 0)
        with self.assertRaises(V.VersionError):
            V.compare("npm", "v1.0.0", "1.0.0")

    def test_invalid(self):
        for bad in ("1.0", "01.0.0", "1.0.0-", "x"):
            with self.assertRaises(V.VersionError, msg=bad):
                V.compare("npm", bad, "1.0.0")


class TestMaven(unittest.TestCase):
    def test_qualifiers(self):
        chain = ["2.0-alpha1", "2.0-beta9", "2.0-rc1", "2.0-SNAPSHOT", "2.0", "2.0-sp1", "2.0.1", "2.15.0"]
        for a, b in zip(chain, chain[1:]):
            self.assertEqual(V.compare("Maven", a, b), -1, (a, b))

    def test_trailing_zero_and_ga(self):
        self.assertEqual(V.compare("Maven", "1.0", "1.0.0"), 0)
        self.assertEqual(V.compare("Maven", "1.0-final", "1.0"), 0)
        self.assertEqual(V.compare("Maven", "2.9.1", "2.15.0"), -1)


class TestDebian(unittest.TestCase):
    def test_dpkg_ordering(self):
        chain = ["1.0~rc1", "1.0", "1.0-1", "1.0-1+deb12u1", "1.0a", "1:0.1"]
        for a, b in zip(chain, chain[1:]):
            self.assertEqual(V.compare("Debian", a, b), -1, (a, b))

    def test_tilde_backports(self):
        self.assertEqual(V.compare("Debian:12", "3.0.11-1~deb12u2", "3.0.13-1~deb12u1"), -1)
        self.assertEqual(V.compare("Debian", "3.0.13-1~deb12u1", "3.0.13-1"), -1)

    def test_epoch(self):
        self.assertEqual(V.compare("Debian", "1:1.2.13.dfsg-1", "2.0"), 1)


class TestRanges(unittest.TestCase):
    def test_introduced_fixed(self):
        ev = [{"introduced": "2.3.0"}, {"fixed": "2.31.0"}]
        self.assertTrue(V.in_osv_range("PyPI", "2.10.0", ev))
        self.assertFalse(V.in_osv_range("PyPI", "2.31.0", ev))
        self.assertFalse(V.in_osv_range("PyPI", "2.2.1", ev))

    def test_last_affected_inclusive(self):
        ev = [{"introduced": "0"}, {"last_affected": "1.2.0"}]
        self.assertTrue(V.in_osv_range("npm", "1.2.0", ev))
        self.assertFalse(V.in_osv_range("npm", "1.2.1", ev))

    def test_multiple_windows_unsorted(self):
        ev = [{"fixed": "1.5.0"}, {"introduced": "2.0.0"}, {"introduced": "1.0.0"}, {"fixed": "2.1.0"}]
        self.assertTrue(V.in_osv_range("npm", "1.4.9", ev))
        self.assertFalse(V.in_osv_range("npm", "1.7.0", ev))
        self.assertTrue(V.in_osv_range("npm", "2.0.5", ev))
        self.assertFalse(V.in_osv_range("npm", "2.1.0", ev))

    def test_unsupported_ecosystem(self):
        with self.assertRaises(V.UnsupportedEcosystem):
            V.in_osv_range("RubyGems", "1.0", [{"introduced": "0"}])
