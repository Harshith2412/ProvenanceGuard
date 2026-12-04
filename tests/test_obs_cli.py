import io
import json
import logging
import unittest

from tests.helpers import ROOT  # noqa: F401
from provenanceguard import cli, obs


class TestObs(unittest.TestCase):
    def test_json_logs_redact_sensitive(self):
        buf = io.StringIO()
        h = logging.StreamHandler(buf)
        h.setFormatter(obs.JsonFormatter())
        lg = logging.getLogger("provenanceguard.test")
        lg.addHandler(h); lg.setLevel("INFO")
        lg.info("job.start", extra={"ctx": {"correlation_id": "c1", "payload": {"secret": "x"}, "api_key": "k"}})
        rec = json.loads(buf.getvalue())
        self.assertEqual((rec["correlation_id"], rec["payload"], rec["api_key"]), ("c1", "[redacted]", "[redacted]"))
        lg.removeHandler(h)
        obs.configure_logging("WARNING")

    def test_metrics_render(self):
        m = obs.Metrics()
        m.inc("pg_jobs", kind="a"); m.inc("pg_jobs", kind="a")
        m.gauge("pg_queue_depth", 3, status="queued")
        with m.timer("pg_t"):
            pass
        txt = m.render()
        self.assertIn('pg_jobs_total{kind="a"} 2', txt)
        self.assertIn('pg_queue_depth{status="queued"} 3', txt)
        self.assertIn("pg_t_count 1", txt)


class TestDemo(unittest.TestCase):
    def test_demo_outcomes(self):
        r = cli.demo(quiet=True)
        log4j = r["exposure"]["CVE-2021-44228"]
        self.assertEqual(log4j["prod/checkout"][0], "AFFECTED")
        self.assertEqual(log4j["prod/search"], ["UNKNOWN", "attestation_invalid"])
        self.assertEqual(log4j["prod/legacy-batch"], ["UNKNOWN", "image_not_pinned_to_digest"])
        self.assertEqual(r["exposure"]["CVE-2023-32681"]["prod/frontend"], ["NOT_AFFECTED", "package_absent"])
        self.assertEqual(r["exposure"]["CVE-2024-22195"]["prod/catalog"][0], "AFFECTED")
        self.assertEqual(r["remediation"], ["VERIFICATION_FAILED", "VERIFIED"])
        self.assertEqual(r["attestations"], ["VERIFIED", "INVALID"])
