"""Relational storage.

`Store` is a thin DB-API wrapper with explicit transactions (savepoints for nesting).
SQLite is the default and is what the test-suite exercises. `PostgresStore` targets
the Docker Compose deployment via psycopg 3; it shares every SQL statement (the SQL
is written to be portable: ON CONFLICT, RETURNING, recursive CTEs) and only swaps the
placeholder style. See docs/LIMITATIONS.md for what has and has not been executed.
"""
from __future__ import annotations

import contextlib
import datetime as dt
import json
import os
import sqlite3
import threading
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MIGRATIONS = ROOT / "migrations"


def utcnow() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def iso(ts: dt.datetime | None = None) -> str:
    return (ts or utcnow()).astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def parse_iso(s: str) -> dt.datetime:
    s = s.strip().replace("Z", "+00:00")
    t = dt.datetime.fromisoformat(s)
    if t.tzinfo is None:
        t = t.replace(tzinfo=dt.timezone.utc)
    return t


def dumps(obj) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), default=str)


class Store:
    dialect = "sqlite"

    def __init__(self, path: str | os.PathLike = ":memory:"):
        self.path = str(path)
        self._local = threading.local()
        self._depth_key = "depth"
        if self.path == ":memory:":
            # Shared in-memory DB so several connections (threads) see one database.
            self.path = f"file:pg-mem-{id(self)}?mode=memory&cache=shared"
            self._keeper = self._connect()
        self.migrate()

    # -- connection management (one connection per thread)
    def _connect(self):
        conn = sqlite3.connect(self.path, uri=self.path.startswith("file:"), timeout=30,
                               isolation_level=None, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys=ON")
        conn.execute("PRAGMA busy_timeout=30000")
        if not self.path.startswith("file:"):
            conn.execute("PRAGMA journal_mode=WAL")
        return conn

    @property
    def conn(self):
        c = getattr(self._local, "conn", None)
        if c is None:
            c = self._connect()
            self._local.conn = c
            self._local.depth = 0
        return c

    def close(self):
        c = getattr(self._local, "conn", None)
        if c is not None:
            c.close()
            self._local.conn = None

    def _sql(self, sql: str) -> str:
        return sql

    # -- transactions
    @contextlib.contextmanager
    def tx(self):
        conn = self.conn
        depth = self._local.depth
        if depth == 0:
            conn.execute("BEGIN IMMEDIATE")
        else:
            conn.execute(f"SAVEPOINT sp{depth}")
        self._local.depth = depth + 1
        try:
            yield self
        except BaseException:
            self._local.depth = depth
            if depth == 0:
                conn.execute("ROLLBACK")
            else:
                conn.execute(f"ROLLBACK TO SAVEPOINT sp{depth}")
                conn.execute(f"RELEASE SAVEPOINT sp{depth}")
            raise
        else:
            self._local.depth = depth
            if depth == 0:
                conn.execute("COMMIT")
            else:
                conn.execute(f"RELEASE SAVEPOINT sp{depth}")

    def execute(self, sql: str, params: tuple | list = ()):
        return self.conn.execute(self._sql(sql), params)

    def query(self, sql: str, params: tuple | list = ()) -> list[dict]:
        return [dict(r) for r in self.conn.execute(self._sql(sql), params).fetchall()]

    def one(self, sql: str, params: tuple | list = ()) -> dict | None:
        rows = self.conn.execute(self._sql(sql), params).fetchall()  # fetchall: finalize RETURNING statements
        return dict(rows[0]) if rows else None

    # -- migrations
    def migrate(self):
        conn = self.conn
        for f in sorted((MIGRATIONS / self.dialect).glob("*.sql")):
            version = f.stem
            conn.executescript(f.read_text())
            exists = conn.execute("SELECT 1 FROM schema_migrations WHERE version=?", (version,)).fetchone()
            if not exists:
                conn.execute("INSERT INTO schema_migrations(version, applied_at) VALUES (?, ?)", (version, iso()))

    # -- audit
    def audit(self, actor: str, action: str, target: str | None, outcome: str,
              detail: dict | None = None, correlation_id: str | None = None):
        self.execute(
            "INSERT INTO audit_log(ts, actor, action, target, outcome, detail, correlation_id) VALUES (?,?,?,?,?,?,?)",
            (iso(), actor, action, target, outcome, dumps(detail or {}), correlation_id),
        )


class PostgresStore(Store):  # pragma: no cover - requires a running PostgreSQL server
    """psycopg 3 backend used by docker-compose. Not executed in the build sandbox."""
    dialect = "postgres"

    def __init__(self, dsn: str):
        import psycopg  # noqa: F401  (imported lazily; optional dependency)
        from psycopg.rows import dict_row
        self._psycopg, self._dict_row, self.dsn = psycopg, dict_row, dsn
        self._local = threading.local()
        self.migrate()

    @property
    def conn(self):
        c = getattr(self._local, "conn", None)
        if c is None:
            c = self._psycopg.connect(self.dsn, autocommit=True, row_factory=self._dict_row)
            self._local.conn, self._local.depth = c, 0
        return c

    def _sql(self, sql: str) -> str:
        # instr(haystack, needle) -> strpos(haystack, needle): same argument order and 0-if-absent semantics
        return sql.replace("?", "%s").replace("BEGIN IMMEDIATE", "BEGIN").replace("instr(", "strpos(")

    @contextlib.contextmanager
    def tx(self):
        conn, depth = self.conn, self._local.depth
        conn.execute("BEGIN" if depth == 0 else f"SAVEPOINT sp{depth}")
        self._local.depth = depth + 1
        try:
            yield self
        except BaseException:
            self._local.depth = depth
            conn.execute("ROLLBACK" if depth == 0 else f"ROLLBACK TO SAVEPOINT sp{depth}")
            raise
        else:
            self._local.depth = depth
            conn.execute("COMMIT" if depth == 0 else f"RELEASE SAVEPOINT sp{depth}")

    def query(self, sql, params=()):
        return list(self.conn.execute(self._sql(sql), params).fetchall())

    def one(self, sql, params=()):
        return self.conn.execute(self._sql(sql), params).fetchone()

    def migrate(self):
        for f in sorted((MIGRATIONS / "postgres").glob("*.sql")):
            self.conn.execute(f.read_text())
            self.conn.execute(
                "INSERT INTO schema_migrations(version, applied_at) VALUES (%s, %s) ON CONFLICT DO NOTHING",
                (f.stem, iso()))


def open_store(url: str | None = None) -> Store:
    url = url or os.environ.get("PG_DATABASE_URL", "sqlite:///provenanceguard.db")
    if url.startswith("postgresql://") or url.startswith("postgres://"):
        return PostgresStore(url)
    if url.startswith("sqlite:///"):
        return Store(url[len("sqlite:///"):])
    if url == "sqlite://":
        return Store(":memory:")
    raise ValueError(f"unsupported database url {url!r}")
