#!/usr/bin/env sh
# Regenerates the PostgreSQL migration from the SQLite source of truth.
set -eu
sed -e 's/INTEGER PRIMARY KEY AUTOINCREMENT/BIGSERIAL PRIMARY KEY/' -e 's/ REAL/ DOUBLE PRECISION/g' \
    -e 's/(SQLite dialect). Postgres equivalent: migrations\/postgres\/001_init.sql/(PostgreSQL dialect). Generated from migrations\/sqlite\/001_init.sql by scripts\/gen_pg_migration.sh/' \
    -e 's/sbom_id INTEGER/sbom_id BIGINT/' migrations/sqlite/001_init.sql > migrations/postgres/001_init.sql
