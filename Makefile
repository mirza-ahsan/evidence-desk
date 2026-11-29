UV ?= uv
HOST ?= 127.0.0.1
PORT ?= 8000

.PHONY: install run test lint format format-check typecheck check db-init create-admin \
	seed-demo fixtures measure demo-check clean

install:
	$(UV) sync --all-extras

# make run PORT=8016 to use another port.
run:
	$(UV) run uvicorn evidence_desk.main:app --reload --host $(HOST) --port $(PORT)

# Coverage is gated at 80% by [tool.coverage.report] fail_under in pyproject.toml.
test:
	$(UV) run pytest --cov --cov-report=term-missing

lint:
	$(UV) run ruff check .

format:
	$(UV) run ruff format .
	$(UV) run ruff check --fix .

format-check:
	$(UV) run ruff format --check .

typecheck:
	$(UV) run mypy

# The same gates as CI: lint, formatting, strict types, tests with coverage >= 80%.
check: lint format-check typecheck test

db-init:
	$(UV) run evidence-desk init-db

create-admin:
	$(UV) run evidence-desk create-user --role admin

seed-demo:
	$(UV) run evidence-desk seed-demo --generate-passwords

fixtures:
	$(UV) run python scripts/make_fixtures.py

measure:
	$(UV) run python scripts/measure.py

# Needs a running app and DEMO_ADMIN_PASSWORD / DEMO_ANALYST_PASSWORD in the environment.
demo-check:
	$(UV) run python scripts/demo_check.py --base-url http://$(HOST):$(PORT)

clean:
	rm -rf .pytest_cache .mypy_cache .ruff_cache .coverage coverage.xml htmlcov dist build
	find . -path ./.venv -prune -o -type d -name __pycache__ -prune -exec rm -rf {} +
