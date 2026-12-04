-- ProvenanceGuard schema v1 (PostgreSQL dialect). Generated from migrations/sqlite/001_init.sql by scripts/gen_pg_migration.sh
CREATE TABLE IF NOT EXISTS schema_migrations (version TEXT PRIMARY KEY, applied_at TEXT NOT NULL);

CREATE TABLE IF NOT EXISTS sbom_documents (
  id BIGSERIAL PRIMARY KEY,
  sha256 TEXT NOT NULL UNIQUE,
  format TEXT NOT NULL,
  spec_version TEXT NOT NULL,
  image_digest TEXT,
  document_created TEXT,
  ingested_at TEXT NOT NULL,
  complete INTEGER NOT NULL,
  component_count INTEGER NOT NULL,
  raw TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_sbom_image ON sbom_documents(image_digest);

CREATE TABLE IF NOT EXISTS components (
  id BIGSERIAL PRIMARY KEY,
  sbom_id BIGINT NOT NULL REFERENCES sbom_documents(id),
  bom_ref TEXT NOT NULL,
  name TEXT NOT NULL,
  version TEXT,
  purl TEXT,
  identity_key TEXT,
  ecosystem TEXT,
  cpes TEXT NOT NULL,
  is_direct INTEGER NOT NULL,
  depth INTEGER,
  UNIQUE (sbom_id, bom_ref)
);
CREATE INDEX IF NOT EXISTS ix_comp_identity ON components(identity_key);

CREATE TABLE IF NOT EXISTS dependencies (
  sbom_id BIGINT NOT NULL REFERENCES sbom_documents(id),
  parent_ref TEXT NOT NULL,
  child_ref TEXT NOT NULL,
  UNIQUE (sbom_id, parent_ref, child_ref)
);

CREATE TABLE IF NOT EXISTS validation_failures (
  id BIGSERIAL PRIMARY KEY,
  sha256 TEXT NOT NULL,
  received_at TEXT NOT NULL,
  format_guess TEXT,
  errors TEXT NOT NULL,
  UNIQUE (sha256)
);

CREATE TABLE IF NOT EXISTS artifacts (
  image_digest TEXT PRIMARY KEY,
  name TEXT,
  source_repo TEXT,
  git_commit TEXT,
  build_id TEXT,
  registered_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS attestations (
  id BIGSERIAL PRIMARY KEY,
  image_digest TEXT NOT NULL,
  predicate_type TEXT NOT NULL,
  envelope_sha256 TEXT NOT NULL,
  envelope TEXT NOT NULL,
  status TEXT NOT NULL,          -- VERIFIED | INVALID | UNVERIFIABLE
  reason TEXT NOT NULL,
  signer TEXT,
  checked_at TEXT NOT NULL,
  UNIQUE (image_digest, envelope_sha256)
);

CREATE TABLE IF NOT EXISTS advisories (
  id TEXT PRIMARY KEY,
  modified TEXT NOT NULL,
  withdrawn TEXT,
  summary TEXT,
  severity DOUBLE PRECISION,
  content_sha256 TEXT NOT NULL,
  raw TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS advisory_aliases (
  alias TEXT NOT NULL,
  advisory_id TEXT NOT NULL REFERENCES advisories(id),
  UNIQUE (alias, advisory_id)
);
CREATE TABLE IF NOT EXISTS advisory_affected (
  id BIGSERIAL PRIMARY KEY,
  advisory_id TEXT NOT NULL REFERENCES advisories(id),
  ecosystem TEXT NOT NULL,
  package_name TEXT NOT NULL,
  identity_key TEXT,
  ranges TEXT NOT NULL,
  versions TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_aff_identity ON advisory_affected(identity_key);

CREATE TABLE IF NOT EXISTS deployments (
  id TEXT PRIMARY KEY,
  application TEXT NOT NULL,
  environment TEXT NOT NULL,
  service TEXT NOT NULL,
  image_ref TEXT,
  image_digest TEXT,
  last_seen TEXT NOT NULL,
  source TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS exposures (
  advisory_id TEXT NOT NULL,
  deployment_id TEXT NOT NULL,
  state TEXT NOT NULL,
  explanation TEXT NOT NULL,
  computed_at TEXT NOT NULL,
  UNIQUE (advisory_id, deployment_id)
);

CREATE TABLE IF NOT EXISTS remediations (
  id TEXT PRIMARY KEY,
  advisory_id TEXT NOT NULL,
  deployment_id TEXT NOT NULL,
  action TEXT NOT NULL,
  target_version TEXT,
  status TEXT NOT NULL,          -- PROPOSED | APPROVED | APPLIED | VERIFIED | VERIFICATION_FAILED | REJECTED
  proposed_by TEXT NOT NULL,
  approved_by TEXT,
  evidence TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS jobs (
  id BIGSERIAL PRIMARY KEY,
  kind TEXT NOT NULL,
  payload TEXT NOT NULL,
  encrypted INTEGER NOT NULL DEFAULT 0,
  idempotency_key TEXT NOT NULL UNIQUE,
  status TEXT NOT NULL,          -- queued | running | succeeded | dead
  attempts INTEGER NOT NULL DEFAULT 0,
  max_attempts INTEGER NOT NULL,
  next_run_at DOUBLE PRECISION NOT NULL,
  lease_until DOUBLE PRECISION,
  worker_id TEXT,
  correlation_id TEXT NOT NULL,
  last_error TEXT,
  result TEXT,
  created_at DOUBLE PRECISION NOT NULL,
  updated_at DOUBLE PRECISION NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_jobs_ready ON jobs(status, next_run_at);

CREATE TABLE IF NOT EXISTS audit_log (
  id BIGSERIAL PRIMARY KEY,
  ts TEXT NOT NULL,
  actor TEXT NOT NULL,
  action TEXT NOT NULL,
  target TEXT,
  outcome TEXT NOT NULL,
  detail TEXT NOT NULL,
  correlation_id TEXT
);

CREATE TABLE IF NOT EXISTS graph_nodes (
  id TEXT PRIMARY KEY,
  kind TEXT NOT NULL,
  props TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS graph_edges (
  src TEXT NOT NULL,
  rel TEXT NOT NULL,
  dst TEXT NOT NULL,
  UNIQUE (src, rel, dst)
);
CREATE INDEX IF NOT EXISTS ix_edge_dst ON graph_edges(dst);
