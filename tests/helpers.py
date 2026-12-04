import datetime as dt
import json
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from evaluation.fixturegen import build_sbom, comp, digest_for  # noqa: E402
from provenanceguard import advisories  # noqa: E402
from provenanceguard.store import Store, iso  # noqa: E402

NOW = dt.datetime.now(dt.timezone.utc)
ADV = ROOT / "fixtures" / "advisories"


def tmp_store() -> Store:
    d = tempfile.mkdtemp(prefix="pgtest-")
    return Store(Path(d) / "t.db")


def load_advisories(store, *ids):
    for p in sorted(ADV.glob("*.json")):
        if not ids or p.stem in ids:
            advisories.upsert(store, json.loads(p.read_text()))


def simple_sbom(fmt, digest, purls, created=None, complete=True, edges=None):
    comps = [comp(p) for p in purls]
    edges = edges if edges is not None else [(-1, i) for i in range(len(comps))]
    return build_sbom(fmt, digest, comps, edges, created or NOW - dt.timedelta(days=1), complete)


def deployment(id_, digest, last_seen=None, image_ref=None):
    return {"id": id_, "application": "a", "environment": "test", "service": "s",
            "image_ref": image_ref or (f"r/x@{digest}" if digest else "r/x:latest"),
            "image_digest": digest, "last_seen": iso(last_seen or NOW), "source": "test"}
