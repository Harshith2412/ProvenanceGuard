# Reproducing the results

## Core (any OS, Apple Silicon included)

```sh
python3.12 -m venv .venv && . .venv/bin/activate
make setup        # packaging, cryptography, PyYAML
make test         # unittest runner; FastAPI tests skip unless installed
make demo         # end-to-end walkthrough on fixture data
make results      # coverage + evaluation + benchmarks + results/REPORT.md
```

`make results` rewrites `results/coverage.json`, `evaluation.json`, `benchmark.json` and `REPORT.md`.
The evaluation is deterministic (seeded generator, fixed labels); benchmark timings depend on hardware.

## Full stack

```sh
make setup-full
cp .env.example .env              # set PG_API_KEYS and PG_QUEUE_KEY
make up                           # postgres + api + 2 workers
curl -s localhost:8000/readyz
```

## Real SBOMs and live advisories (requires network)

```sh
scripts/generate_syft_sboms.sh    # syft + docker; writes fixtures/sboms/syft/
scripts/fetch_osv_fixtures.sh     # live OSV records as fixtures/advisories/live-*.json
python -m provenanceguard ingest-sbom fixtures/sboms/syft/python_3.12-slim.spdx.json
python -m provenanceguard sync-advisories fixtures/advisories
```

Comparing the live records against the transcribed fixtures will show where the simplified ranges differ.
