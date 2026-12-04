# Security policy

## Reporting
Report vulnerabilities privately via GitHub Security Advisories on this repository
(Security → Report a vulnerability). Please do not open public issues for security bugs.
Include affected version/commit, reproduction steps and impact.

## Scope
In scope: verification bypasses (accepting an unsigned, forged or replayed attestation),
exposure decisions that yield NOT_AFFECTED where evidence is missing or invalid, agent
safeguard bypasses (tool calls outside the allowlist, state changes without approval),
authorization flaws, injection, and leakage of encrypted queue payloads or API keys.

## Handling secrets
- Never commit private keys. `.keys/`, `*.key`, `*.pem` and `.env` are gitignored.
  `python -m provenanceguard keys` writes demo keys with `0600` permissions.
- API keys are stored only as SHA-256 hashes (`PG_API_KEYS`).
- Set `PG_QUEUE_KEY` (Fernet) before enqueuing embargoed advisory data; the queue refuses otherwise.

## Deployment guidance
Run behind a TLS-terminating reverse proxy with rate limiting. Enable
`require_verified_sbom` in the exposure policy once SBOM attestations are produced in CI.
Pin GitHub Actions to commit SHAs. See [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) for residual risks.
