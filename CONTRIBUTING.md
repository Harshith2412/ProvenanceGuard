# Contributing

1. `make setup-full`, then `make test` and `make lint typecheck`.
2. Add tests with every change. Decision logic changes in `exposure.py` need a test per new
   reason code and, where relevant, a labelled scenario in `evaluation/fixturegen.py`.
3. Never add a code path that turns missing or invalid evidence into `NOT_AFFECTED`.
4. Agent tools must be read-only or stage-only; any tool that changes state must go through `agent.approve`.
5. Fixtures: mark synthetic data as synthetic (`fixture_note`), and do not edit `fixtures/labels.json`
   to make a failing evaluation pass; fix the engine or explain the label change in the PR.
6. Results: regenerate with `make results` and commit the JSON alongside `REPORT.md`. Never hand-edit numbers.
7. Schema changes: edit `migrations/sqlite/`, then run `scripts/gen_pg_migration.sh`.

Commit messages: imperative mood, one logical change per commit.
