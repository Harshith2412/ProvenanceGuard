# Design decisions

**Tri-state exposure, conservative by construction.** The engine prefers UNKNOWN to a
guess. A missing, stale, unpinned or tampered evidence chain never yields NOT_AFFECTED,
because "no finding" from a scanner that could not see the artifact is false assurance.
The backtest quantifies this: the naive baseline reported NOT_AFFECTED for 18 of 28
evidence-gap cases whose hidden truth was AFFECTED (`results/REPORT.md`).

**Identity before version.** Matching is on the normalized purl identity
`(type, namespace, name)`, never on bare names. PyPI names are PEP 503-normalized; npm
scopes, Maven group/artifact case and Go module paths are preserved per the purl spec.
Debian distro is a separate check, so a Debian 12 advisory never matches a Debian 11
package. Components without a purl are not guessed at: a name or CPE product match
produces UNKNOWN (`unresolved_identity_name_or_cpe_match`) for human review.

**Per-ecosystem comparators.** No version is ever compared as a string. Unsupported
ecosystems raise `UnsupportedEcosystem`, which becomes UNKNOWN.
The Maven comparator is a simplification of Maven's `ComparableVersion`: it tokenizes on
`.`/`-` and digit/letter boundaries, orders known qualifiers
(alpha < beta < milestone < rc < snapshot < release < sp) and pads with release-equivalent
nulls. It does not distinguish `.` from `-` separators, which Maven does in rare cases.

**Alias clusters.** Records from different databases describing one vulnerability
(GHSA, PYSEC, GO, CVE) are joined by alias closure. Exposure is computed over the cluster:
if any non-withdrawn record says a version is affected, it is AFFECTED (conservative).
Exposures are persisted under the canonical id: the CVE alias when one exists, otherwise
the lexicographically first record id.

**SBOM authority.** For an image digest, the SBOM with the newest creation timestamp is
authoritative. Older submissions are stored (status `stale`) but never used.
The original bytes and their SHA-256 are kept; the hash is the idempotency key.

**Graph in the relational store.** The provenance graph lives in two tables traversed with
recursive CTEs rather than a separate Neo4j/GUAC deployment. This keeps one source of truth
and one transaction boundary. `graph-export` produces Cypher for loading into Neo4j.
It is not GUAC-compatible; `graph.py` documents which GUAC concepts are modeled.

**Queue in the database, not Celery/Redis/SQS.** The guarantees required (idempotent
enqueue, at-least-once delivery with leases, fencing, backoff, DLQ, poison-message
protection) fall out of transactional `UPDATE ... RETURNING` on the same database the
handlers write to. This removes the dual-write problem between a broker and the database.
The cost is throughput: SQLite serializes writers (see benchmark notes). Celery and SQS
backends were not implemented.

**Attestations.** DSSE envelopes with in-toto statements, ECDSA P-256 / SHA-256, the format
`cosign attest` emits. Verification is native (`cryptography`) so it is testable offline.
`cosign_verify_attestation` calls the real CLI when present. Any INVALID attestation on an
image taints it (status dominates), because a forged attestation is itself a signal.

**Agent as an untrusted planner.** The model only requests tool calls; the gateway decides.
Only read tools plus a staging tool exist. Remediation state changes require a human with
`remediation:approve`, who cannot be the proposer, and execute in one transaction.
The final report is checked claim-by-claim against gateway-produced evidence.
