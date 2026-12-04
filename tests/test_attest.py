import base64
import copy
import datetime as dt
import json
import unittest

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from tests.helpers import digest_for, tmp_store
from provenanceguard import attest as T

IMG = digest_for("image-1")


def slsa(commit="a" * 40):
    return {"buildDefinition": {"buildType": "https://provenanceguard.example/demo@v1",
                                "resolvedDependencies": [{"uri": "git+https://github.com/Harshith2412/ProvenanceGuard",
                                                          "digest": {"gitCommit": commit}}]},
            "runDetails": {"builder": {"id": "https://provenanceguard.example/local-builder"},
                           "metadata": {"invocationId": "build-42"}}}


def make_ca(now):
    key = T.generate_key()
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "PG Demo CA")])
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(1).not_valid_before(now - dt.timedelta(days=1)).not_valid_after(now + dt.timedelta(days=30))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True).sign(key, hashes.SHA256()))
    return key, cert


def make_leaf(ca_key, ca_cert, now, identity="builder@provenanceguard.example", eku=True, days=(-1, 1)):
    key = T.generate_key()
    b = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "signer")]))
         .issuer_name(ca_cert.subject).public_key(key.public_key()).serial_number(2)
         .not_valid_before(now + dt.timedelta(days=days[0])).not_valid_after(now + dt.timedelta(days=days[1]))
         .add_extension(x509.SubjectAlternativeName([x509.RFC822Name(identity)]), critical=False))
    if eku:
        b = b.add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CODE_SIGNING]), critical=False)
    return key, b.sign(ca_key, hashes.SHA256())


class TestKeyBased(unittest.TestCase):
    def setUp(self):
        self.key = T.generate_key()
        self.policy = T.TrustPolicy()
        self.policy.add_key(self.key.public_key(), "local-demo-key")
        self.env = T.sign(T.statement("app", IMG, T.PRED_SLSA_V1, slsa()), self.key)

    def test_valid(self):
        v = T.verify(self.env, IMG, self.policy)
        self.assertEqual((v.status, v.signer), ("VERIFIED", "local-demo-key"))
        self.assertEqual(T.provenance_fields(v.statement)["git_commit"], "a" * 40)

    def test_pae_encoding(self):
        self.assertEqual(T.pae("t", b"abc"), b"DSSEv1 1 t 3 abc")

    def test_tampered_payload(self):
        env = copy.deepcopy(self.env)
        stmt = json.loads(base64.b64decode(env["payload"]))
        stmt["predicate"]["buildDefinition"]["resolvedDependencies"][0]["digest"]["gitCommit"] = "b" * 40
        env["payload"] = base64.b64encode(json.dumps(stmt).encode()).decode()
        self.assertEqual(T.verify(env, IMG, self.policy).status, "INVALID")

    def test_tampered_signature(self):
        env = copy.deepcopy(self.env)
        sig = bytearray(base64.b64decode(env["signatures"][0]["sig"]))
        sig[-1] ^= 0x01
        env["signatures"][0]["sig"] = base64.b64encode(bytes(sig)).decode()
        self.assertEqual(T.verify(env, IMG, self.policy).status, "INVALID")

    def test_modified_artifact(self):
        v = T.verify(self.env, digest_for("image-1-modified"), self.policy)
        self.assertEqual(v.status, "INVALID")
        self.assertIn("subject digest", v.reason)
        self.assertEqual(T.verify_artifact_bytes(b"layer-bytes!", T.sha256_digest(b"layer-bytes")).status, "INVALID")
        self.assertEqual(T.verify_artifact_bytes(b"layer-bytes", T.sha256_digest(b"layer-bytes")).status, "VERIFIED")

    def test_unknown_signer_unverifiable(self):
        other = T.sign(T.statement("app", IMG, T.PRED_SLSA_V1, slsa()), T.generate_key())
        self.assertEqual(T.verify(other, IMG, self.policy).status, "UNVERIFIABLE")

    def test_missing_and_malformed(self):
        self.assertEqual(T.verify(None, IMG, self.policy).status, "UNVERIFIABLE")
        self.assertEqual(T.verify({"payloadType": "text/plain"}, IMG, self.policy).status, "UNVERIFIABLE")
        self.assertEqual(T.verify({"payloadType": T.PAYLOAD_TYPE, "payload": "!!", "signatures": []}, IMG,
                                  self.policy).status, "INVALID")
        self.assertEqual(T.verify({**self.env, "signatures": []}, IMG, self.policy).status, "UNVERIFIABLE")

    def test_unknown_predicate(self):
        env = T.sign(T.statement("app", IMG, "https://example.com/weird", {}), self.key)
        self.assertEqual(T.verify(env, IMG, self.policy).status, "UNVERIFIABLE")

    def test_record_never_marks_unsigned_verified(self):
        s = tmp_store()
        self.assertEqual(T.record(s, IMG, None, self.policy).status, "UNVERIFIABLE")
        self.assertEqual(T.verification_status(s, IMG, T.PRED_SLSA_V1), "UNVERIFIABLE")
        T.record(s, IMG, self.env, self.policy)
        self.assertEqual(T.verification_status(s, IMG, T.PRED_SLSA_V1), "VERIFIED")
        self.assertEqual(s.one("SELECT git_commit FROM artifacts WHERE image_digest=?", (IMG,))["git_commit"], "a" * 40)
        bad = copy.deepcopy(self.env)
        bad["signatures"][0]["sig"] = base64.b64encode(b"\x00" * 70).decode()
        T.record(s, IMG, bad, self.policy)
        self.assertEqual(T.verification_status(s, IMG, T.PRED_SLSA_V1), "INVALID")  # INVALID dominates


class TestCertificates(unittest.TestCase):
    def setUp(self):
        self.now = dt.datetime.now(dt.timezone.utc)
        self.ca_key, self.ca = make_ca(self.now)
        self.policy = T.TrustPolicy(ca_certs=[self.ca], allowed_identities={"builder@provenanceguard.example"})
        self.stmt = T.statement("app", IMG, T.PRED_SLSA_V1, slsa())

    def env_with(self, key, cert):
        return T.sign(self.stmt, key, cert.public_bytes(serialization.Encoding.PEM))

    def test_valid_chain(self):
        k, c = make_leaf(self.ca_key, self.ca, self.now)
        v = T.verify(self.env_with(k, c), IMG, self.policy)
        self.assertEqual((v.status, v.signer), ("VERIFIED", "builder@provenanceguard.example"))

    def test_untrusted_issuer(self):
        other_key, other_ca = make_ca(self.now)
        k, c = make_leaf(other_key, other_ca, self.now)
        v = T.verify(self.env_with(k, c), IMG, T.TrustPolicy(ca_certs=[self.ca], allowed_identities=self.policy.allowed_identities))
        self.assertEqual(v.status, "INVALID")

    def test_forged_issuer_name(self):
        rogue_key = T.generate_key()
        k, c = make_leaf(rogue_key, self.ca, self.now)  # claims our CA as issuer but signed by rogue key
        self.assertIn("does not verify", T.verify(self.env_with(k, c), IMG, self.policy).reason)

    def test_expired(self):
        k, c = make_leaf(self.ca_key, self.ca, self.now, days=(-10, -5))
        self.assertIn("validity", T.verify(self.env_with(k, c), IMG, self.policy).reason)

    def test_wrong_identity_and_missing_eku(self):
        k, c = make_leaf(self.ca_key, self.ca, self.now, identity="mallory@evil.example")
        self.assertIn("not an allowed signer", T.verify(self.env_with(k, c), IMG, self.policy).reason)
        k, c = make_leaf(self.ca_key, self.ca, self.now, eku=False)
        self.assertIn("extended key usage", T.verify(self.env_with(k, c), IMG, self.policy).reason)

    def test_cert_key_mismatch(self):
        k, c = make_leaf(self.ca_key, self.ca, self.now)
        env = T.sign(self.stmt, T.generate_key(), c.public_bytes(serialization.Encoding.PEM))
        self.assertEqual(T.verify(env, IMG, self.policy).status, "INVALID")
