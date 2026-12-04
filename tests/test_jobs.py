import base64
import threading
import unittest

from cryptography.fernet import Fernet

from tests.helpers import digest_for, simple_sbom, tmp_store
from provenanceguard import jobs, tasks


class Clock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t


def sbom_payload(name, n=3):
    raw = simple_sbom("spdx", digest_for(name), [f"pkg:pypi/pkg{i}@1.0.{i}" for i in range(n)])
    return {"sbom_b64": base64.b64encode(raw).decode(), "image_digest": digest_for(name)}


class TestQueue(unittest.TestCase):
    def setUp(self):
        self.s = tmp_store()
        self.clock = Clock()
        self.q = jobs.Queue(self.s, lease_seconds=10, retry=jobs.RetryPolicy(max_attempts=3, base_delay=1, jitter=0),
                            clock=self.clock)

    def test_idempotent_enqueue(self):
        a = self.q.enqueue("sbom.ingest", sbom_payload("x"), idempotency_key="k1")
        b = self.q.enqueue("sbom.ingest", sbom_payload("x"), idempotency_key="k1")
        self.assertEqual((a[0], a[1], b[1]), (b[0], True, False))
        self.assertEqual(self.s.one("SELECT COUNT(*) n FROM jobs")["n"], 1)

    def test_unknown_kind(self):
        with self.assertRaises(ValueError):
            self.q.enqueue("shell.exec", {})

    def test_backoff_then_dead_letter(self):
        calls = []

        def flaky(store, payload, ctx):
            calls.append(self.clock.t)
            raise RuntimeError("transient")
        w = jobs.Worker(self.q, {"exposure.compute": flaky}, "w1")
        jid, _ = self.q.enqueue("exposure.compute", {"vulnerability": "X"})
        self.assertEqual(w.run_once()["status"], "queued")
        self.assertIsNone(w.run_once())          # not due yet (backoff 1s)
        self.clock.t += 1.01
        self.assertEqual(w.run_once()["status"], "queued")
        self.clock.t += 1.5
        self.assertIsNone(w.run_once())          # second backoff is 2s
        self.clock.t += 0.6
        self.assertEqual(w.run_once()["status"], "dead")
        st = self.q.status(jid)
        self.assertEqual((st["status"], st["attempts"]), ("dead", 3))
        self.assertIn("transient", st["last_error"])
        self.assertEqual(self.q.depth()["exposure.compute"], {"dead": 1})
        self.assertTrue(self.q.requeue_dead(jid))
        self.assertEqual(self.q.status(jid)["status"], "queued")

    def test_permanent_error_dead_letters_immediately(self):
        w = jobs.Worker(self.q, tasks.HANDLERS, "w1")
        jid, _ = self.q.enqueue("sbom.ingest", {"sbom_b64": base64.b64encode(b"not json").decode()})
        self.assertEqual(w.run_once()["status"], "dead")
        self.assertEqual(self.q.status(jid)["attempts"], 1)

    def test_crash_before_commit_recovers_without_duplicates(self):
        """Worker A claims the job and dies. Its lease expires; worker B finishes it."""
        jid, _ = self.q.enqueue("sbom.ingest", sbom_payload("crash"))
        job = self.q.claim("A")
        self.assertIsNotNone(job)
        self.assertIsNone(self.q.claim("B"))   # leased to A
        self.clock.t += 11                     # A's lease expires
        wb = jobs.Worker(self.q, tasks.HANDLERS, "B")
        self.assertEqual(wb.run_once()["status"], "succeeded")
        self.assertFalse(self.q.complete(job, "A"))   # zombie A is fenced off
        self.assertEqual(self.q.status(jid)["attempts"], 2)
        self.assertEqual(self.s.one("SELECT COUNT(*) n FROM sbom_documents")["n"], 1)

    def test_crash_after_domain_write_redelivery_is_idempotent(self):
        """Handler commits its writes then the worker dies before ack: redelivery must not duplicate."""
        jid, _ = self.q.enqueue("sbom.ingest", sbom_payload("after"))
        job = self.q.claim("A")
        tasks.h_sbom_ingest(self.s, job["payload"], {"correlation_id": job["correlation_id"]})  # wrote, never acked
        self.clock.t += 11
        res = jobs.Worker(self.q, tasks.HANDLERS, "B").run_once()
        self.assertEqual(res["status"], "succeeded")
        self.assertEqual(self.q.status(jid)["result"]["status"], "duplicate")
        self.assertEqual(self.s.one("SELECT COUNT(*) n FROM sbom_documents")["n"], 1)
        self.assertEqual(self.s.one("SELECT COUNT(*) n FROM components")["n"], 3)

    def test_heartbeat_extends_lease(self):
        self.q.enqueue("exposure.compute", {"vulnerability": "X"})
        job = self.q.claim("A")
        self.clock.t += 8
        self.assertTrue(self.q.heartbeat(job["id"], "A"))
        self.clock.t += 8
        self.assertIsNone(self.q.claim("B"))

    def test_sensitive_payload_encrypted_at_rest(self):
        q = jobs.Queue(self.s, encryption_key=Fernet.generate_key(), clock=self.clock)
        jid, _ = q.enqueue("advisory.sync", {"records": [{"id": "EMBARGOED-1", "secret": "pre-disclosure"}]},
                           sensitive=True)
        raw = self.s.one("SELECT payload, encrypted FROM jobs WHERE id=?", (jid,))
        self.assertEqual(raw["encrypted"], 1)
        self.assertNotIn("pre-disclosure", raw["payload"])
        self.assertEqual(q.claim("A")["payload"]["records"][0]["secret"], "pre-disclosure")
        with self.assertRaises(RuntimeError):
            self.q.enqueue("advisory.sync", {"x": 1}, sensitive=True)   # no key configured -> refuse


class TestConcurrency(unittest.TestCase):
    def test_concurrent_workers_each_job_once(self):
        s = tmp_store()
        q = jobs.Queue(s, lease_seconds=60)
        n = 40
        for i in range(n):
            q.enqueue("sbom.ingest", sbom_payload(f"c{i}"), idempotency_key=f"k{i}")
            q.enqueue("sbom.ingest", sbom_payload(f"c{i}"), idempotency_key=f"k{i}")  # duplicate message
        done, lock = [], threading.Lock()

        def run(wid):
            w = jobs.Worker(q, tasks.HANDLERS, wid)
            while True:
                r = w.run_once()
                if r is None:
                    return
                with lock:
                    done.append(r["id"])
        ts = [threading.Thread(target=run, args=(f"w{i}",)) for i in range(4)]
        [t.start() for t in ts]
        [t.join() for t in ts]
        self.assertEqual(sorted(done), sorted(set(done)))
        self.assertEqual(len(done), n)
        self.assertEqual(s.one("SELECT COUNT(*) n FROM sbom_documents")["n"], n)
        self.assertEqual(s.one("SELECT COUNT(*) n FROM components")["n"], 3 * n)
        self.assertEqual(q.depth()["sbom.ingest"], {"succeeded": n})


class TestPoison(unittest.TestCase):
    def test_repeatedly_crashing_job_is_dead_lettered(self):
        s = tmp_store()
        clock = Clock()
        q = jobs.Queue(s, lease_seconds=5, retry=jobs.RetryPolicy(max_attempts=2), clock=clock)
        jid, _ = q.enqueue("exposure.compute", {"vulnerability": "X"})
        for _ in range(2):
            self.assertIsNotNone(q.claim("doomed"))
            clock.t += 6
        self.assertIsNone(q.claim("next"))
        self.assertEqual(q.status(jid)["status"], "dead")
