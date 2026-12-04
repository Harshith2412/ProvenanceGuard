import unittest

from tests.helpers import ROOT  # noqa: F401
from provenanceguard import identity as I


class TestPurl(unittest.TestCase):
    def test_pypi_normalization(self):
        for s in ("pkg:pypi/Jinja2@3.1.2", "pkg:pypi/jinja2@3.1.2", "pkg:pypi/JINJA_2@3.1.2".replace("_2", "2")):
            self.assertEqual(I.parse_purl(s).identity_key, "pkg:pypi/jinja2")
        self.assertEqual(I.parse_purl("pkg:pypi/Requests_OAuthlib").identity_key, "pkg:pypi/requests-oauthlib")

    def test_distinct_packages_not_merged(self):
        keys = {I.parse_purl(p).identity_key for p in
                ("pkg:pypi/requests@1", "pkg:npm/requests@1", "pkg:pypi/requests-oauthlib@1", "pkg:gem/requests@1")}
        self.assertEqual(len(keys), 4)

    def test_npm_scope(self):
        p = I.parse_purl("pkg:npm/%40angular/core@16.0.0")
        self.assertEqual((p.namespace, p.name, p.version, p.osv_name), ("@angular", "core", "16.0.0", "@angular/core"))

    def test_maven_case_preserved(self):
        p = I.parse_purl("pkg:maven/org.Apache/Foo@1.0")
        self.assertEqual(p.osv_name, "org.Apache:Foo")

    def test_deb_distro_qualifier(self):
        p = I.parse_purl("pkg:deb/debian/openssl@3.0.11-1~deb12u2?arch=amd64&distro=debian-12")
        self.assertEqual((p.identity_key, p.distro, p.version), ("pkg:deb/debian/openssl", "debian-12", "3.0.11-1~deb12u2"))

    def test_roundtrip(self):
        s = "pkg:npm/%40angular/core@16.0.0"
        self.assertEqual(I.parse_purl(s).to_string(), s)

    def test_invalid(self):
        for bad in ("", "npm/lodash", "pkg:", "pkg:npm", "pkg:1bad/x", "pkg:npm/x?flag"):
            with self.assertRaises(I.IdentityError, msg=bad):
                I.parse_purl(bad)

    def test_from_osv(self):
        self.assertEqual(I.purl_from_osv("Maven", "org.apache.logging.log4j:log4j-core").identity_key,
                         "pkg:maven/org.apache.logging.log4j/log4j-core")
        self.assertEqual(I.purl_from_osv("PyPI", "Jinja2").identity_key, "pkg:pypi/jinja2")
        self.assertEqual(I.purl_from_osv("Debian:12", "openssl").distro, "debian-12")
        self.assertIsNone(I.purl_from_osv("Hex", "plug"))
        with self.assertRaises(I.IdentityError):
            I.purl_from_osv("Maven", "no-colon")


class TestCPE(unittest.TestCase):
    def test_parse(self):
        c = I.parse_cpe("cpe:2.3:a:apache:log4j:2.14.1:*:*:*:*:*:*:*")
        self.assertEqual((c.vendor, c.product, c.version), ("apache", "log4j", "2.14.1"))

    def test_reject(self):
        for bad in ("cpe:/a:apache:log4j:2.14.1", "cpe:2.3:z:a:b:c", "cpe:2.3:a"):
            with self.assertRaises(I.IdentityError):
                I.parse_cpe(bad)
