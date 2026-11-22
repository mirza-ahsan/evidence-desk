UV ?= uv

.PHONY: install run test lint format typecheck check db-init create-admin clean

install:
	$(UV) sync --all-extras

run:
	$(UV) run uvicorn evidence_desk.main:app --reload --host 127.0.0.1 --port 8000

test:
	$(UV) run pytest

lint:
	$(UV) run ruff check .

format:
	$(UV) run ruff format .
	$(UV) run ruff check --fix .

typecheck:
	$(UV) run mypy

check: lint typecheck test

db-init:
	$(UV) run evidence-desk init-db

create-admin:
	$(UV) run evidence-desk create-user --role admin

clean:
	rm -rf .pytest_cache .mypy_cache .ruff_cache .coverage htmlcov dist build
	find . -type d -name __pycache__ -prune -exec rm -rf {} +
