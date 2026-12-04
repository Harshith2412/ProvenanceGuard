"""Artifact signing and attestation verification.

Envelopes are DSSE (Dead Simple Signing Envelope) carrying in-toto Statements, signed
with ECDSA P-256 / SHA-256 - the same envelope format `cosign attest` produces. The
verifier is implemented natively with `cryptography` so it is testable without network
access. `cosign_verify_attestation` shells out to the real cosign CLI when installed.

Verification outcomes are tri-state and never optimistic:
  VERIFIED      signature valid, signer trusted, subject digest matches the artifact
  INVALID       signature bad, subject mismatch (modified artifact), cert chain/identity bad
  UNVERIFIABLE  no attestation, unknown signer, unsupported envelope/predicate
"""
from __future__ import annotations

import base64
import datetime as dt
import hashlib
import json
import shutil
import subprocess
from dataclasses import dataclass, field

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID

from .store import Store, dumps, iso

PAYLOAD_TYPE = "application/vnd.in-toto+json"
STATEMENT_TYPES = ("https://in-toto.io/Statement/v1", "https://in-toto.io/Statement/v0.1")
PRED_SLSA_V1 = "https://slsa.dev/provenance/v1"
PRED_SPDX = "https://spdx.dev/Document"
PRED_CDX = "https://cyclonedx.org/bom"
KNOWN_PREDICATES = (PRED_SLSA_V1, PRED_SPDX, PRED_CDX)


def sha256_digest(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def pae(payload_type: str, payload: bytes) -> bytes:
    """DSSE v1 Pre-Authentication Encoding."""
    t = payload_type.encode()
    return b"DSSEv1 %d %s %d %s" % (len(t), t, len(payload), payload)


def generate_key() -> ec.EllipticCurvePrivateKey:
    return ec.generate_private_key(ec.SECP256R1())


def keyid_of(pub: ec.EllipticCurvePublicKey) -> str:
    der = pub.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return hashlib.sha256(der).hexdigest()[:16]


def statement(subject_name: str, subject_digest: str, predicate_type: str, predicate: dict) -> dict:
    algo, _, hexd = subject_digest.partition(":")
    if algo != "sha256" or len(hexd) != 64:
        raise ValueError(f"subject digest must be sha256:<hex>, got {subject_digest!r}")
    return {"_type": STATEMENT_TYPES[0], "subject": [{"name": subject_name, "digest": {"sha256": hexd}}],
            "predicateType": predicate_type, "predicate": predicate}


def sign(stmt: dict, key: ec.EllipticCurvePrivateKey, cert_pem: bytes | None = None) -> dict:
    payload = json.dumps(stmt, sort_keys=True, separators=(",", ":")).encode()
    sig = key.sign(pae(PAYLOAD_TYPE, payload), ec.ECDSA(hashes.SHA256()))
    entry = {"keyid": keyid_of(key.public_key()), "sig": base64.b64encode(sig).decode()}
    if cert_pem:
        entry["cert"] = cert_pem.decode()
    return {"payloadType": PAYLOAD_TYPE, "payload": base64.b64encode(payload).decode(), "signatures": [entry]}


@dataclass
class TrustPolicy:
    """Trusted signers: raw public keys (local demo keys) and/or a CA + allowed identities."""
    keys: dict[str, tuple[ec.EllipticCurvePublicKey, str]] = field(default_factory=dict)
    ca_certs: list[x509.Certificate] = field(default_factory=list)
    allowed_identities: set[str] = field(default_factory=set)

    def add_key(self, pub: ec.EllipticCurvePublicKey, identity: str):
        self.keys[keyid_of(pub)] = (pub, identity)


@dataclass
class Verification:
    status: str
    reason: str
    signer: str | None = None
    predicate_type: str | None = None
    statement: dict | None = None

    def as_dict(self):
        return {"status": self.status, "reason": self.reason, "signer": self.signer,
                "predicate_type": self.predicate_type}


def _cert_identity(cert: x509.Certificate) -> str | None:
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    except x509.ExtensionNotFound:
        return None
    vals = san.get_values_for_type(x509.RFC822Name) + san.get_values_for_type(x509.UniformResourceIdentifier)
    return vals[0] if vals else None


def _verify_cert(cert: x509.Certificate, policy: TrustPolicy, now: dt.datetime) -> tuple[bool, str, str | None]:
    if not policy.ca_certs:
        return False, "certificate presented but no trusted CA configured", None
    issuer = next((ca for ca in policy.ca_certs if ca.subject == cert.issuer), None)
    if issuer is None:
        return False, "certificate issuer is not a trusted CA", None
    try:
        issuer.public_key().verify(cert.signature, cert.tbs_certificate_bytes, ec.ECDSA(cert.signature_hash_algorithm))
    except InvalidSignature:
        return False, "certificate signature does not verify against trusted CA", None
    if not (cert.not_valid_before_utc <= now <= cert.not_valid_after_utc):
        return False, "certificate is outside its validity period", None
    try:
        eku = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
        if ExtendedKeyUsageOID.CODE_SIGNING not in eku:
            return False, "certificate lacks the codeSigning extended key usage", None
    except x509.ExtensionNotFound:
        return False, "certificate lacks an extended key usage extension", None
    ident = _cert_identity(cert)
    if ident is None or ident not in policy.allowed_identities:
        return False, f"certificate identity {ident!r} is not an allowed signer", ident
    return True, "ok", ident


def verify(envelope: dict | None, expected_digest: str, policy: TrustPolicy,
           now: dt.datetime | None = None) -> Verification:
    now = now or dt.datetime.now(dt.timezone.utc)
    if not envelope:
        return Verification("UNVERIFIABLE", "no attestation present")
    if envelope.get("payloadType") != PAYLOAD_TYPE:
        return Verification("UNVERIFIABLE", f"unsupported payloadType {envelope.get('payloadType')!r}")
    try:
        payload = base64.b64decode(envelope["payload"], validate=True)
        sigs = envelope["signatures"]
    except (KeyError, ValueError, TypeError):
        return Verification("INVALID", "malformed DSSE envelope")
    if not sigs:
        return Verification("UNVERIFIABLE", "envelope carries no signatures")
    msg = pae(PAYLOAD_TYPE, payload)
    signer, saw_known_signer, last_reason = None, False, "no signature from a trusted signer"
    for s in sigs:
        try:
            raw_sig = base64.b64decode(s["sig"], validate=True)
        except (KeyError, ValueError):
            return Verification("INVALID", "signature is not valid base64")
        if s.get("cert"):
            try:
                cert = x509.load_pem_x509_certificate(s["cert"].encode())
            except ValueError:
                return Verification("INVALID", "embedded certificate is not valid PEM")
            ok, why, ident = _verify_cert(cert, policy, now)
            if not ok:
                return Verification("INVALID", why, ident)
            pub, ident_name = cert.public_key(), ident
        elif s.get("keyid") in policy.keys:
            pub, ident_name = policy.keys[s["keyid"]]
        else:
            continue
        saw_known_signer = True
        try:
            pub.verify(raw_sig, msg, ec.ECDSA(hashes.SHA256()))
            signer = ident_name
            break
        except InvalidSignature:
            last_reason = "signature does not verify (payload or signature modified)"
    if signer is None:
        if saw_known_signer:
            return Verification("INVALID", last_reason)
        return Verification("UNVERIFIABLE", "signed by a key that is not in the trust policy")
    try:
        stmt = json.loads(payload)
    except json.JSONDecodeError:
        return Verification("INVALID", "signed payload is not JSON", signer)
    if stmt.get("_type") not in STATEMENT_TYPES:
        return Verification("UNVERIFIABLE", f"unsupported statement type {stmt.get('_type')!r}", signer)
    ptype = stmt.get("predicateType")
    want = expected_digest.split(":", 1)[-1]
    if not any(sub.get("digest", {}).get("sha256") == want for sub in stmt.get("subject", [])):
        return Verification("INVALID", "attestation subject digest does not match the artifact (artifact modified "
                                       "or attestation belongs to a different artifact)", signer, ptype)
    if ptype not in KNOWN_PREDICATES:
        return Verification("UNVERIFIABLE", f"unsupported predicate type {ptype!r}", signer, ptype, stmt)
    return Verification("VERIFIED", "signature, signer and subject digest verified", signer, ptype, stmt)


def verify_artifact_bytes(data: bytes, declared_digest: str) -> Verification:
    actual = sha256_digest(data)
    if actual != declared_digest:
        return Verification("INVALID", f"artifact digest {actual} does not match declared {declared_digest}")
    return Verification("VERIFIED", "artifact bytes match declared digest")


def provenance_fields(stmt: dict) -> dict:
    """Extract source repository, commit and build id from a SLSA v1 provenance predicate."""
    pred = stmt.get("predicate", {})
    bd, rd = pred.get("buildDefinition", {}), pred.get("runDetails", {})
    deps = bd.get("resolvedDependencies", []) or []
    src = next((d for d in deps if "gitCommit" in d.get("digest", {})), {})
    return {"source_repo": src.get("uri"), "git_commit": src.get("digest", {}).get("gitCommit"),
            "build_id": rd.get("metadata", {}).get("invocationId"), "builder": rd.get("builder", {}).get("id")}


def record(store: Store, image_digest: str, envelope: dict | None, policy: TrustPolicy,
           actor: str = "system", correlation_id: str | None = None) -> Verification:
    """Verify and persist. Missing attestations are recorded as UNVERIFIABLE, never VERIFIED."""
    v = verify(envelope, image_digest, policy)
    ptype = v.predicate_type
    if ptype is None and envelope:  # record what the (unverified) payload claims, for INVALID bookkeeping
        try:
            ptype = json.loads(base64.b64decode(envelope.get("payload", ""))).get("predicateType")
        except (ValueError, AttributeError):
            ptype = None
    env_text = dumps(envelope or {})
    env_sha = hashlib.sha256(env_text.encode()).hexdigest()
    with store.tx():
        store.execute(
            "INSERT INTO attestations(image_digest, predicate_type, envelope_sha256, envelope, status, reason, signer, checked_at) "
            "VALUES (?,?,?,?,?,?,?,?) ON CONFLICT(image_digest, envelope_sha256) DO UPDATE SET status=excluded.status, "
            "reason=excluded.reason, signer=excluded.signer, checked_at=excluded.checked_at",
            (image_digest, ptype or "none", env_sha, env_text, v.status, v.reason, v.signer, iso()))
        if v.status == "VERIFIED" and v.predicate_type == PRED_SLSA_V1:
            f = provenance_fields(v.statement)
            store.execute(
                "INSERT INTO artifacts(image_digest, source_repo, git_commit, build_id, registered_at) VALUES (?,?,?,?,?) "
                "ON CONFLICT(image_digest) DO UPDATE SET source_repo=excluded.source_repo, git_commit=excluded.git_commit, "
                "build_id=excluded.build_id", (image_digest, f["source_repo"], f["git_commit"], f["build_id"], iso()))
        store.audit(actor, "attestation.verify", image_digest, v.status, v.as_dict(), correlation_id)
    return v


def verification_status(store: Store, image_digest: str, predicate_type: str) -> str:
    """INVALID if *any* attestation for the image failed verification (tampering signal),
    VERIFIED if one of the requested predicate type verified, else UNVERIFIABLE."""
    if store.one("SELECT 1 FROM attestations WHERE image_digest=? AND status='INVALID' LIMIT 1", (image_digest,)):
        return "INVALID"
    rows = store.query("SELECT status FROM attestations WHERE image_digest=? AND predicate_type=?",
                       (image_digest, predicate_type))
    statuses = {r["status"] for r in rows}
    if "INVALID" in statuses:
        return "INVALID"
    if "VERIFIED" in statuses:
        return "VERIFIED"
    return "UNVERIFIABLE"


def cosign_verify_attestation(image_ref: str, pubkey_path: str, att_type: str = "slsaprovenance1"
                              ) -> Verification:  # pragma: no cover - requires the cosign binary and a registry
    if not shutil.which("cosign"):
        return Verification("UNVERIFIABLE", "cosign binary not installed")
    proc = subprocess.run(["cosign", "verify-attestation", "--key", pubkey_path, "--type", att_type, image_ref],
                          capture_output=True, text=True, timeout=120)
    if proc.returncode == 0:
        return Verification("VERIFIED", "cosign verify-attestation succeeded")
    return Verification("INVALID", proc.stderr.strip()[-500:])
