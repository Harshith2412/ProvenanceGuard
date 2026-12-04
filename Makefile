# ProvenanceGuard command runner. Core targets need only Python 3.12 + packaging, cryptography, PyYAML.
PY ?= python3
RESULTS ?= results

.PHONY: setup setup-full test test-pytest coverage demo benchmark evaluate results fixtures lint typecheck up down clean

setup:            ## minimal runtime deps for the core engine and tests
	$(PY) -m pip install -r requirements/core.txt

setup-full:       ## API, Postgres driver and dev tooling
	$(PY) -m pip install -r requirements/core.txt -r requirements/api.txt -r requirements/dev.txt

test:             ## stdlib unittest runner (no pytest required)
	$(PY) -m unittest discover -s tests -t . -v

test-pytest:
	$(PY) -m pytest -q --junitxml=$(RESULTS)/junit.xml

coverage:         ## stdlib line coverage -> results/coverage.json
	$(PY) tools/stdlib_coverage.py $(RESULTS)

demo:
	$(PY) -m provenanceguard demo

evaluate:         ## baseline vs evidence-aware backtest, agent and recovery evaluation
	$(PY) evaluation/backtest.py $(RESULTS)

benchmark:        ## seeded performance benchmarks -> results/benchmark.json
	$(PY) evaluation/benchmark.py $(RESULTS)

results: coverage evaluate benchmark   ## regenerate every measured artifact and the report
	$(PY) tools/make_report.py $(RESULTS)

fixtures:
	$(PY) tools/make_advisory_fixtures.py && $(PY) tools/make_example_data.py

lint:
	ruff check provenanceguard evaluation tests tools

typecheck:
	mypy provenanceguard

up:
	docker compose up --build -d
down:
	docker compose down -v
clean:
	rm -rf .pytest_cache **/__pycache__ provenanceguard.db
