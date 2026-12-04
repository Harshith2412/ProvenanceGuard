"""Structured JSON logging and a dependency-free Prometheus text exposition."""
from __future__ import annotations

import json
import logging
import threading
import time
from collections import defaultdict

REDACT_KEYS = {"payload", "envelope", "sbom_b64", "authorization", "api_key", "details"}


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        ctx = getattr(record, "ctx", {}) or {}
        safe = {k: ("[redacted]" if k in REDACT_KEYS else v) for k, v in ctx.items()}
        return json.dumps({"ts": round(record.created, 3), "level": record.levelname, "logger": record.name,
                           "msg": record.getMessage(), **safe}, default=str)


def configure_logging(level: str = "INFO"):
    h = logging.StreamHandler()
    h.setFormatter(JsonFormatter())
    root = logging.getLogger("provenanceguard")
    root.handlers[:] = [h]
    root.setLevel(level)


class Metrics:
    def __init__(self):
        self._lock = threading.Lock()
        self.counters: dict[tuple, float] = defaultdict(float)
        self.hist: dict[tuple, list[float]] = defaultdict(list)
        self.gauges: dict[tuple, float] = {}

    def inc(self, name: str, n: float = 1, **labels):
        with self._lock:
            self.counters[(name, tuple(sorted(labels.items())))] += n

    def observe(self, name: str, v: float, **labels):
        with self._lock:
            self.hist[(name, tuple(sorted(labels.items())))].append(v)

    def gauge(self, name: str, v: float, **labels):
        with self._lock:
            self.gauges[(name, tuple(sorted(labels.items())))] = v

    def timer(self, name: str, **labels):
        m = self

        class _T:
            def __enter__(self):
                self.t = time.perf_counter()

            def __exit__(self, *a):
                m.observe(name, time.perf_counter() - self.t, **labels)
        return _T()

    @staticmethod
    def _l(labels):
        return "{" + ",".join(f'{k}="{v}"' for k, v in labels) + "}" if labels else ""

    def render(self) -> str:
        out = []
        with self._lock:
            for (n, l), v in sorted(self.counters.items()):
                out.append(f"{n}_total{self._l(l)} {v}")
            for (n, l), v in sorted(self.gauges.items()):
                out.append(f"{n}{self._l(l)} {v}")
            for (n, l), vs in sorted(self.hist.items()):
                out.append(f"{n}_count{self._l(l)} {len(vs)}")
                out.append(f"{n}_sum{self._l(l)} {sum(vs)}")
        return "\n".join(out) + "\n"


METRICS = Metrics()
