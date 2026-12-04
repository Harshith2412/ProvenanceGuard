# Threat model

## Assets
Exposure conclusions (what responders act on); remediation records; audit log; signing trust
policy; embargoed advisory content; API keys.

## Trust boundaries
1. **Submitters → API**: SBOMs, inventories, advisories, attestations arrive from CI systems and
   operators. Authenticated by API key; authorized by role.
2. **Third-party content → platform**: advisory text and SBOM package metadata are attacker-influenceable.
3. **Platform → AI planner**: the model is treated as untrusted; it sees data and requests tools.
4. **Planner → state**: only a human approver crosses this boundary.

## Threats and mitigations (STRIDE)

| # | threat | mitigation | evidence |
|---|---|---|---|
| S1 | Forged build provenance or SBOM attestation | DSSE signature over PAE; trust policy of keys or CA + allowed identities + codeSigning EKU + validity window | `tests/test_attest.py` |
| S2 | Attestation replayed onto another image | subject digest must equal the artifact digest | `test_modified_artifact`, demo `prod/search` |
| S3 | Stolen/guessed API key | keys stored as SHA-256, constant-time comparison, deny-by-default roles | `tests/test_agent.py::TestAuthz` |
| T1 | Tampered artifact bytes | `verify_artifact_bytes` digest check; any INVALID attestation makes exposure UNKNOWN | `test_invalid_attestation_makes_unknown` |
| T2 | Tampered stored SBOM | original bytes + SHA-256 preserved; resubmission with different bytes is a new document | `test_idempotent_duplicate` |
| T3 | Older SBOM submitted to hide a vulnerable package | newest-created SBOM is authoritative; older ones stored as `stale` | `test_stale_submission` |
| T4 | Mutable tag swapped under a deployment | only digest-pinned references bind; tags give UNKNOWN | `image_not_pinned_to_digest` cases |
| R1 | Unattributable state changes | audit log with actor, outcome and correlation id for ingest, verify, tool calls, approvals and rollbacks | `test_audit_trail`, e2e |
| I1 | Embargoed advisory leakage via queue or logs | Fernet encryption of sensitive payloads at rest; JSON log redaction of payload/key fields; refuse sensitive enqueue without a key | `test_sensitive_payload_encrypted_at_rest`, `test_json_logs_redact_sensitive` |
| I2 | Private signing keys in the repo | `.keys/` and `*.key`/`*.pem` gitignored; demo keys are ephemeral or generated locally | `.gitignore`, `cli keys` |
| D1 | Poison message / crash loop | lease expiry after max attempts → dead letter | `TestPoison` |
| D2 | Oversized or malformed inputs | structural validation with bounded tool-argument lengths; malformed SBOMs rejected with diagnostics | `TestRejection`, `ATTACK_SUITE` |
| E1 | Prompt injection in advisory summary or package names makes the agent act | no write/shell/deploy tools exist; arguments schema-validated; untrusted text fenced and flagged; state change needs a human approver who is not the proposer; report claims checked against evidence | `TestPromptInjection` |
| E2 | Agent fabricates or alters conclusions | decisions computed by `exposure.py`; findings citing unknown evidence or contradicting it are rejected | `CompromisedPlanner` test |
| E3 | SQL injection via tool or API arguments | parameterized SQL throughout; regex-validated identifiers at the agent boundary | `ATTACK_SUITE` |

## Residual risks
- A compromised trusted signer can produce valid attestations. Key rotation, transparency-log
  checks (Rekor) and keyless identity verification (Fulcio) are not implemented.
- SBOM accuracy is assumed. An SBOM generator that misses a vendored or shaded dependency
  produces a false NOT_AFFECTED unless the document declares itself incomplete.
- Injection-marker detection is a heuristic used for flagging only; safety does not depend on it.
- `require_verified_sbom` defaults to off so that unsigned SBOMs still produce conclusions;
  deployments should enable it once SBOM attestation is in place.
- The API has no rate limiting and no TLS termination; deploy behind a reverse proxy.
