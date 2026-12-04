"""Durable job queue backed by the relational store.

Guarantees (each covered by tests/test_jobs.py):
  * enqueue is idempotent on `idempotency_key` (duplicate messages are absorbed)
  * claiming is atomic (single UPDATE ... RETURNING); a job is leased to one worker
  * a crashed worker's lease expires and the job is reclaimed (at-least-once delivery)
  * handlers must be idempotent; domain writes use natural keys so redelivery after a
    crash never creates duplicate rows
  * failures retry with exponential backoff + jitter; after max_attempts -> 'dead' (DLQ)
  * payloads marked sensitive are encrypted at rest (Fernet) and redacted in logs

Celery/Redis and SQS are not used: this design gives the durability guarantees directly
from the database the platform already depends on. See docs/DESIGN.md.
"""
from __future__ import annotations

import json
import logging
import os
import random
import time
import traceback
import uuid
from dataclasses import dataclass
from typing import Callable

from cryptography.fernet import Fernet

from .store import Store

log = logging.getLogger("provenanceguard.jobs")

KINDS = ("sbom.ingest", "advisory.sync", "provenance.verify", "exposure.compute", "remediation.verify")


class PermanentError(Exception):
    """Raise from a handler to dead-letter immediately (no retry)."""


@dataclass
class RetryPolicy:
    max_attempts: int = 5
    base_delay: float = 0.5
    max_delay: float = 60.0
    jitter: float = 0.1

    def delay(self, attempt: int) -> float:
        d = min(self.max_delay, self.base_delay * (2 ** (attempt - 1)))
        return d * (1 + random.uniform(-self.jitter, self.jitter))


class Queue:
    def __init__(self, store: Store, lease_seconds: float = 30.0, retry: RetryPolicy | None = None,
                 encryption_key: bytes | None = None, clock: Callable[[], float] = time.time):
        self.store, self.lease_seconds, self.retry, self.clock = store, lease_seconds, retry or RetryPolicy(), clock
        key = encryption_key or os.environ.get("PG_QUEUE_KEY", "").encode() or None
        self._fernet = Fernet(key) if key else None

    # ------------------------------------------------------------------ producer
    def enqueue(self, kind: str, payload: dict, idempotency_key: str | None = None,
                correlation_id: str | None = None, sensitive: bool = False, delay: float = 0.0) -> tuple[int, bool]:
        """Returns (job_id, created). created=False means a duplicate message was absorbed."""
        if kind not in KINDS:
            raise ValueError(f"unknown job kind {kind!r}")
        body = json.dumps(payload, sort_keys=True)
        if sensitive:
            if not self._fernet:
                raise RuntimeError("sensitive payload requires PG_QUEUE_KEY (Fernet key) to be configured")
            body = self._fernet.encrypt(body.encode()).decode()
        key = idempotency_key or f"{kind}:{uuid.uuid4()}"
        now = self.clock()
        cur = self.store.execute(
            "INSERT INTO jobs(kind, payload, encrypted, idempotency_key, status, attempts, max_attempts, next_run_at, "
            "correlation_id, created_at, updated_at) VALUES (?,?,?,?, 'queued', 0, ?, ?, ?, ?, ?) "
            "ON CONFLICT(idempotency_key) DO NOTHING RETURNING id",
            (kind, body, int(sensitive), key, self.retry.max_attempts, now + delay,
             correlation_id or str(uuid.uuid4()), now, now))
        rows = cur.fetchall()
        row = rows[0] if rows else None
        if row:
            return row[0], True
        return self.store.one("SELECT id FROM jobs WHERE idempotency_key=?", (key,))["id"], False

    # ------------------------------------------------------------------ consumer
    def claim(self, worker_id: str, kinds: tuple[str, ...] = KINDS) -> dict | None:
        now = self.clock()
        marks = ",".join("?" * len(kinds))
        with self.store.tx():
            # poison-message protection: a job whose workers keep dying is dead-lettered, not reclaimed forever
            self.store.execute("UPDATE jobs SET status='dead', last_error='lease expired after max attempts', "
                               "lease_until=NULL, updated_at=? WHERE status='running' AND lease_until < ? "
                               "AND attempts >= max_attempts", (now, now))
            row = self.store.one(
                f"UPDATE jobs SET status='running', attempts=attempts+1, lease_until=?, worker_id=?, updated_at=? "
                f"WHERE id = (SELECT id FROM jobs WHERE kind IN ({marks}) AND "
                f"((status='queued' AND next_run_at <= ?) OR (status='running' AND lease_until < ?)) "
                f"ORDER BY next_run_at, id LIMIT 1) RETURNING *",
                (now + self.lease_seconds, worker_id, now, *kinds, now, now))
        if row and row["encrypted"]:
            row["payload"] = self._fernet.decrypt(row["payload"].encode()).decode()
        if row:
            row["payload"] = json.loads(row["payload"])
        return row

    def heartbeat(self, job_id: int, worker_id: str) -> bool:
        cur = self.store.execute("UPDATE jobs SET lease_until=? WHERE id=? AND worker_id=? AND status='running'",
                                 (self.clock() + self.lease_seconds, job_id, worker_id))
        return cur.rowcount == 1

    def complete(self, job: dict, worker_id: str, result: dict | None = None) -> bool:
        """Fenced on worker_id: a worker whose lease was taken over cannot overwrite the job."""
        cur = self.store.execute("UPDATE jobs SET status='succeeded', result=?, lease_until=NULL, updated_at=? "
                                 "WHERE id=? AND worker_id=? AND status='running'",
                                 (json.dumps(result or {}), self.clock(), job["id"], worker_id))
        return cur.rowcount == 1

    def fail(self, job: dict, worker_id: str, error: str, permanent: bool = False) -> str:
        dead = permanent or job["attempts"] >= job["max_attempts"]
        status = "dead" if dead else "queued"
        nxt = self.clock() + (0 if dead else self.retry.delay(job["attempts"]))
        self.store.execute("UPDATE jobs SET status=?, next_run_at=?, last_error=?, lease_until=NULL, updated_at=? "
                           "WHERE id=? AND worker_id=? AND status='running'",
                           (status, nxt, error[-2000:], self.clock(), job["id"], worker_id))
        return status

    def requeue_dead(self, job_id: int) -> bool:
        cur = self.store.execute("UPDATE jobs SET status='queued', attempts=0, next_run_at=?, updated_at=? "
                                 "WHERE id=? AND status='dead'", (self.clock(), self.clock(), job_id))
        return cur.rowcount == 1

    # ------------------------------------------------------------------ observability
    def depth(self) -> dict:
        rows = self.store.query("SELECT kind, status, COUNT(*) n FROM jobs GROUP BY kind, status")
        out: dict = {}
        for r in rows:
            out.setdefault(r["kind"], {})[r["status"]] = r["n"]
        return out

    def status(self, job_id: int) -> dict | None:
        r = self.store.one("SELECT id, kind, status, attempts, max_attempts, correlation_id, last_error, result, "
                           "created_at, updated_at, encrypted FROM jobs WHERE id=?", (job_id,))
        if r and r["result"]:
            r["result"] = json.loads(r["result"])
        return r


Handler = Callable[[Store, dict, dict], dict]


class Worker:
    def __init__(self, queue: Queue, handlers: dict[str, Handler], worker_id: str | None = None):
        self.queue, self.handlers = queue, handlers
        self.worker_id = worker_id or f"worker-{uuid.uuid4().hex[:8]}"

    def run_once(self) -> dict | None:
        job = self.queue.claim(self.worker_id, tuple(self.handlers))
        if not job:
            return None
        ctx = {"correlation_id": job["correlation_id"], "job_id": job["id"], "worker_id": self.worker_id}
        log.info("job.start", extra={"ctx": {**ctx, "kind": job["kind"], "attempt": job["attempts"],
                                              "payload": "[redacted]" if job["encrypted"] else job["payload"]}})
        try:
            result = self.handlers[job["kind"]](self.queue.store, job["payload"], ctx)
        except PermanentError as exc:
            st = self.queue.fail(job, self.worker_id, f"permanent: {exc}", permanent=True)
            log.warning("job.dead", extra={"ctx": {**ctx, "error": str(exc)}})
            return {"id": job["id"], "status": st}
        except Exception as exc:  # noqa: BLE001 - any handler failure is retried
            st = self.queue.fail(job, self.worker_id, "".join(traceback.format_exception_only(exc)).strip())
            log.warning("job.failed", extra={"ctx": {**ctx, "error": str(exc), "next_status": st}})
            return {"id": job["id"], "status": st}
        self.queue.complete(job, self.worker_id, result)
        log.info("job.done", extra={"ctx": ctx})
        return {"id": job["id"], "status": "succeeded"}

    def drain(self, max_jobs: int = 10_000) -> int:
        n = 0
        while n < max_jobs and self.run_once():
            n += 1
        return n
