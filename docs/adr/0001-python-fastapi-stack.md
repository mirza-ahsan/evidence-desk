# ADR 0001 — Use Python/FastAPI for the EvidenceDesk scaffold

- **Status:** Accepted
- **Date:** 2026-11-28
- **Supersedes:** The temporary Go skeleton
- **Related:** Assignment brief, 3-week and 5-week scoped plans, project context pack

## Context

The assignment and scoped plans propose Python, FastAPI, SQLite, Jinja2, and pytest. Those documents explicitly describe the project as a locally demonstrable FastAPI application. A temporary Go skeleton existed in the repository, but no written approval or equivalent-mapping record supported it. The Go design also proposed real Chrome/Firefox SQLite parsing, which conflicts with the scoped plan's single synthetic artifact format.

## Decision

Use **Python 3.12+ with FastAPI, Jinja2, SQLite, and pytest**, managed with `uv`.

- The layered package layout is under `src/evidence_desk/`.
- SQLite access uses explicit parameterized SQL and versioned SQL migrations.
- Passwords use Argon2id via `argon2-cffi`.
- Sessions are server-side and store only token hashes.
- CSRF uses a double-submit token.
- The audit table is protected by SQLite triggers in addition to the repository interface.
- Tooling is Ruff, mypy in strict mode, pytest, and coverage in CI.

`pandas` is omitted from the scaffold because no current code needs it. It can be added only when a concrete parsing need justifies the dependency.

## Consequences

- The repository now matches the authoritative stack in the scoped plans.
- The Go code and Go-specific design are removed from the active implementation; the old plain-English Go design is archived under `docs/reference/archive/`.
- Jinja2 is the template engine for both the UI and the future deterministic report.
- The engine stays independently testable and uses the Python standard library where practical.
- Remaining open contracts — artifact schema, manifest provisioning, deduplication key, rule semantics, and report determinism — still require team ratification before feature work depends on them.

## Alternatives considered

| Alternative | Reason rejected |
|---|---|
| Keep Go | No recorded approval, conflicts with the scoped plans, and forces unnecessary mapping of Jinja2/FastAPI-specific requirements. |
| Python with SQLAlchemy + Alembic | Viable, but the scaffold does not need an ORM yet; explicit SQL keeps audit triggers and parameterization visible. Revisit if query complexity grows. |
| Python with Flask | FastAPI is the named stack and provides modern request validation, dependency injection, and OpenAPI support. |
