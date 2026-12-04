import copy
import datetime as dt
import json
import unittest

from tests.helpers import ADV, NOW, deployment, digest_for, load_advisories, simple_sbom, tmp_store
from evaluation.fixturegen import build_sbom, comp
from provenanceguard import advisories, attest, exposure as X, inventory, sbom


class Base(unittest.TestCase):
    def setUp(self):
        self.s = tmp_store()
        load_advisories(self.s)

    def deploy(self, name, purls, fmt="spdx", complete=True, last_seen=None, pinned=True, sbom_created=None,
               edges=None):
        d = digest_for(name)
        if purls is not None:
            r = sbom.ingest(self.s, simple_sbom(fmt, d, purls, created=sbom_created, complete=complete, edges=edges))
            assert r.status in ("ingested", "stale"), r
        dep = deployment(name, d if pinned else None, last_seen)
        inventory.upsert(self.s, [dep])
        return dep

    def ev(self, vuln, dep, **kw):
        return X.evaluate(self.s, vuln, dep, now=NOW, **kw)


class TestStates(Base):
    def test_affected_with_evidence(self):
        dep = self.deploy("a", ["pkg:maven/org.apache.logging.log4j/log4j-core@2.9.1", "pkg:pypi/six@1.16.0"])
        e = self.ev("CVE-2021-44228", dep)
        self.assertEqual(e["state"], "AFFECTED")
        m = [x for x in e["matches"] if x["affected"]][0]
        self.assertEqual(m["reason"], "version_in_affected_range")
        self.assertEqual(m["fixed_versions"], ["2.15.0"])
        self.assertEqual(e["exploitability"], "NOT_ASSESSED")
        self.assertIn("sha256", e["sbom"])
        json.dumps(e)  # machine-readable

    def test_fixed_version(self):
        e = self.ev("CVE-2021-44228", self.deploy("a", ["pkg:maven/org.apache.logging.log4j/log4j-core@2.17.1"]))
        self.assertEqual((e["state"], e["reasons"]), ("NOT_AFFECTED", ["fixed_version_present"]))

    def test_package_absent(self):
        e = self.ev("CVE-2021-44228", self.deploy("a", ["pkg:pypi/six@1.16.0"]))
        self.assertEqual((e["state"], e["reasons"]), ("NOT_AFFECTED", ["package_absent"]))

    def test_unknown_reasons(self):
        cases = {
            "sbom_missing": self.deploy("m", None),
            "inventory_stale": self.deploy("st", ["pkg:pypi/requests@2.25.1"], last_seen=NOW - dt.timedelta(days=3)),
            "image_not_pinned_to_digest": self.deploy("u", ["pkg:pypi/requests@2.25.1"], pinned=False),
            "sbom_stale": self.deploy("old", ["pkg:pypi/requests@2.25.1"], sbom_created=NOW - dt.timedelta(days=400)),
            "sbom_declared_incomplete": self.deploy("inc", ["pkg:pypi/six@1.16.0"], complete=False),
        }
        for reason, dep in cases.items():
            e = self.ev("CVE-2023-32681", dep)
            self.assertEqual((e["state"], e["reasons"]), ("UNKNOWN", [reason]), reason)

    def test_incomplete_sbom_still_affected_when_present(self):
        e = self.ev("CVE-2023-32681", self.deploy("inc", ["pkg:pypi/requests@2.25.1"], complete=False))
        self.assertEqual(e["state"], "AFFECTED")

    def test_version_missing_and_unparseable(self):
        d = digest_for("nv")
        sbom.ingest(self.s, build_sbom("cyclonedx", d, [comp("pkg:pypi/requests", version=None)], [(-1, 0)],
                                       NOW - dt.timedelta(days=1)))
        dep = deployment("nv", d)
        self.assertEqual(self.ev("CVE-2023-32681", dep)["reasons"], ["version_missing"])
        e = self.ev("CVE-2023-32681", self.deploy("bad", ["pkg:pypi/requests@not!a!version"]))
        self.assertEqual((e["state"], e["reasons"]), ("UNKNOWN", ["version_unparseable"]))

    def test_unresolved_identity_by_cpe(self):
        d = digest_for("cpe")
        sbom.ingest(self.s, build_sbom("spdx", d, [comp(None, name="log4j-core-shaded", version="2.14.1",
                                                        cpe="cpe:2.3:a:apache:log4j-core:2.14.1:*:*:*:*:*:*:*")],
                                       [(-1, 0)], NOW - dt.timedelta(days=1)))
        e = self.ev("CVE-2021-44228", deployment("cpe", d))
        self.assertEqual((e["state"], e["reasons"]), ("UNKNOWN", ["unresolved_identity_name_or_cpe_match"]))

    def test_withdrawn(self):
        e = self.ev("PGCVE-0002", self.deploy("f", ["pkg:pypi/flask@2.0.1"]))
        self.assertEqual((e["state"], e["reasons"]), ("NOT_AFFECTED", ["advisory_withdrawn"]))

    def test_withdrawal_flips_previous_affected(self):
        dep = self.deploy("r", ["pkg:pypi/requests@2.25.1"])
        self.assertEqual(X.compute(self.s, "GHSA-j8r2-6x86-q33q", now=NOW)[0]["state"], "AFFECTED")
        for aid in ("GHSA-j8r2-6x86-q33q", "PGDUP-0001"):
            r = json.loads((ADV / f"{aid}.json").read_text())
            r["modified"] = r["withdrawn"] = "2026-06-01T00:00:00Z"
            advisories.upsert(self.s, r)
        X.compute(self.s, "CVE-2023-32681", now=NOW)
        row = self.s.one("SELECT state FROM exposures WHERE advisory_id='CVE-2023-32681' AND deployment_id=?", (dep["id"],))
        self.assertEqual(row["state"], "NOT_AFFECTED")

    def test_partial_withdrawal_in_cluster_still_affected(self):
        dep = self.deploy("r", ["pkg:pypi/requests@2.25.1"])
        r = json.loads((ADV / "PGDUP-0001.json").read_text())
        r["modified"] = r["withdrawn"] = "2026-06-01T00:00:00Z"
        advisories.upsert(self.s, r)
        self.assertEqual(self.ev("CVE-2023-32681", dep)["state"], "AFFECTED")

    def test_advisory_not_found(self):
        self.assertEqual(self.ev("CVE-1999-0001", self.deploy("x", ["pkg:pypi/six@1.16.0"]))["reasons"],
                         ["advisory_not_found"])


class TestIdentityPitfalls(Base):
    def test_cross_ecosystem_collision(self):
        e = self.ev("CVE-2023-32681", self.deploy("npm", ["pkg:npm/requests@2.30.5"]))
        self.assertEqual((e["state"], e["reasons"]), ("NOT_AFFECTED", ["package_absent"]))

    def test_normalized_pypi_name(self):
        self.assertEqual(self.ev("CVE-2024-22195", self.deploy("j", ["pkg:pypi/Jinja2@3.1.2"]))["state"], "AFFECTED")

    def test_distro_scoping(self):
        e11 = self.ev("PGCVE-0001", self.deploy("d11", ["pkg:deb/debian/openssl@1.1.1w-0+deb11u1?distro=debian-11"]))
        e12 = self.ev("PGCVE-0001", self.deploy("d12", ["pkg:deb/debian/openssl@3.0.11-1~deb12u2?distro=debian-12"]))
        enod = self.ev("PGCVE-0001", self.deploy("dn", ["pkg:deb/debian/openssl@3.0.11-1~deb12u2"]))
        self.assertEqual(e11["state"], "NOT_AFFECTED")
        self.assertEqual(e12["state"], "AFFECTED")
        self.assertEqual((enod["state"], enod["reasons"]), ("UNKNOWN", ["distro_undetermined"]))

    def test_multi_range(self):
        for v, want in (("2.0.5", "AFFECTED"), ("2.0.6", "NOT_AFFECTED"), ("1.26.9", "AFFECTED"), ("1.26.17", "NOT_AFFECTED")):
            self.assertEqual(self.ev("CVE-2023-43804", self.deploy(f"u{v}", [f"pkg:pypi/urllib3@{v}"]))["state"], want, v)


class TestDependencyDepth(Base):
    def test_direct_and_transitive(self):
        purls = ["pkg:pypi/flask@3.0.0", "pkg:pypi/werkzeug@3.0.1", "pkg:pypi/jinja2@3.1.2"]
        dep = self.deploy("t", purls, edges=[(-1, 0), (0, 1), (1, 2)])
        e = self.ev("CVE-2024-22195", dep)
        self.assertEqual((e["state"], e["dependency_types"], e["matches"][0]["depth"]), ("AFFECTED", ["transitive"], 3))
        dep2 = self.deploy("d", purls, fmt="cyclonedx", edges=[(-1, 2)])
        self.assertEqual(self.ev("CVE-2024-22195", dep2)["dependency_types"], ["direct"])


class TestAttestationPolicy(Base):
    def test_invalid_attestation_makes_unknown(self):
        dep = self.deploy("a", ["pkg:pypi/six@1.16.0"])
        key = attest.generate_key()
        env = attest.sign(attest.statement("x", digest_for("other"), attest.PRED_SLSA_V1, {}), key)
        pol = attest.TrustPolicy()
        pol.add_key(key.public_key(), "k")
        attest.record(self.s, dep["image_digest"], env, pol)
        self.assertEqual(self.ev("CVE-2021-44228", dep)["reasons"], ["attestation_invalid"])

    def test_require_verified_sbom(self):
        dep = self.deploy("a", ["pkg:pypi/six@1.16.0"])
        pol = X.Policy(require_verified_sbom=True)
        self.assertEqual(self.ev("CVE-2021-44228", dep, policy=pol)["reasons"], ["sbom_attestation_unverified"])
        key = attest.generate_key()
        tp = attest.TrustPolicy()
        tp.add_key(key.public_key(), "k")
        attest.record(self.s, dep["image_digest"], attest.sign(attest.statement("x", dep["image_digest"], attest.PRED_SPDX, {}), key), tp)
        self.assertEqual(self.ev("CVE-2021-44228", dep, policy=pol)["state"], "NOT_AFFECTED")


class TestQueries(Base):
    def test_inventory_queries(self):
        self.deploy("ok", ["pkg:pypi/six@1.16.0"])
        self.deploy("nosbom", None)
        self.deploy("tag", ["pkg:pypi/six@1.16.0"], pinned=False)
        self.deploy("old", ["pkg:pypi/six@1.16.0"], last_seen=NOW - dt.timedelta(days=2))
        self.assertEqual(X.deployments_missing_sbom(self.s), ["nosbom", "tag"])
        self.assertEqual(X.deployments_stale(self.s, now=NOW), ["old"])
        self.assertEqual({u["id"] for u in X.deployments_unverified(self.s)}, {"ok", "nosbom", "tag", "old"})


class TestRemediationVerification(Base):
    def _rem(self, dep):
        self.s.execute("INSERT INTO remediations VALUES ('rem-1','CVE-2021-44228',?, 'upgrade','2.17.1','APPROVED','a','b','{}','t','t')",
                       (dep["id"],))

    def test_verified_after_redeploy(self):
        dep = self.deploy("svc", ["pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"])
        self._rem(dep)
        self.assertEqual(X.verify_remediation(self.s, "rem-1", now=NOW)["status"], "VERIFICATION_FAILED")
        new = digest_for("svc-v2")
        sbom.ingest(self.s, simple_sbom("spdx", new, ["pkg:maven/org.apache.logging.log4j/log4j-core@2.17.1"]))
        inventory.upsert(self.s, [deployment("svc", new)])
        self.assertEqual(X.verify_remediation(self.s, "rem-1", now=NOW)["status"], "VERIFIED")

    def test_redeploy_without_sbom_not_verified(self):
        dep = self.deploy("svc", ["pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"])
        self._rem(dep)
        inventory.upsert(self.s, [deployment("svc", digest_for("svc-v3"))])
        r = X.verify_remediation(self.s, "rem-1", now=NOW)
        self.assertEqual((r["status"], r["evidence"]["reasons"]), ("VERIFICATION_FAILED", ["sbom_missing"]))


class TestBaselineContrast(Base):
    def test_baseline_known_failure_modes(self):
        """Documents why the baseline is weaker; the evaluation quantifies it."""
        string_cmp = self.deploy("s", ["pkg:maven/org.apache.logging.log4j/log4j-core@2.9.1"])
        collision = self.deploy("c", ["pkg:npm/requests@2.30.5"])
        missing = self.deploy("m", None)
        self.assertEqual(X.baseline_evaluate(self.s, "CVE-2021-44228", string_cmp)["state"], "NOT_AFFECTED")  # FN
        self.assertEqual(X.baseline_evaluate(self.s, "CVE-2023-32681", collision)["state"], "AFFECTED")  # FP
        self.assertEqual(X.baseline_evaluate(self.s, "CVE-2023-32681", missing)["state"], "NOT_AFFECTED")  # false assurance
