# EvidenceDesk

EvidenceDesk is a local case‑management and analysis tool for synthetic browser artifacts. It validates artifacts against a trusted manifest, builds a unified UTC timeline, applies weighted keyword rules, and generates an HTML report.

## Stack
- Python 3.12+
- FastAPI + Uvicorn
- Jinja2 server‑rendered templates
- SQLite with versioned migrations
- Argon2id password hashing
- `uv` for dependency and environment management
- Ruff, mypy, pytest, coverage in CI

## Quick start
```bash
make install                  # uv sync --all-extras
uv run evidence-desk init     # creates .env with a random secret key (0600); never overwrites one
make db-init                  # apply migrations
make create-admin             # prompts for username and password
make run                      # http://127.0.0.1:8000
```

The app refuses to start without a real `EVIDENCE_DESK_SECRET_KEY`, except when
`EVIDENCE_DESK_ENVIRONMENT=test`. `.env` is gitignored, so never commit it. To
change other settings, copy the lines you need from `.env.example` into `.env`.

**Rotating the secret key.** If the key is lost or exposed, stop the app, run
`uv run evidence-desk init --rotate-secret`, then restart. Session tokens are
stored as HMAC-SHA256 under the key, so rotation signs every user out.

## Useful entry points
| Path | Purpose |
|---|---|
| `/` | Landing page or signed‑in dashboard |
| `/login` | Sign in |
| `/admin/audit` | Admin‑only audit log |
| `/healthz` | Liveness and database readiness |
| `/api/docs` | OpenAPI documentation (dev) |
| `/api/me` | Current authenticated identity |

## Commands
```bash
make run          # development server with reload
make test         # pytest
make lint         # Ruff
make format       # Ruff formatter and safe fixes
make typecheck    # mypy (strict)
make check        # lint + typecheck + test
make db-init      # apply migrations
make create-admin # create an Admin account
make clean        # remove caches and build artefacts
```

## Architecture
```text
src/evidence_desk/
├── main.py             FastAPI factory, lifespan, middleware wiring
├── cli.py              init, init‑db, create‑user and register‑manifest commands
├── core/               configuration, errors, logging, security, UTC helpers
├── db/                 connection management and versioned SQL migrations
├── repositories/       SQL access for users, sessions, and append‑only audit
├── services/           auth/session/audit transaction boundaries
├── engine/             hashing, manifest, timeline, deduplication, weighted rules
├── api/                dependency wiring, health and identity routes
└── web/                HTML routes, middleware, templates, static assets
```
The security and forensic logic stays out of the presentation layer. Repositories receive an explicit SQLite connection; services own transaction boundaries; the engine consists of pure, testable functions.

## Scaffold guarantees
- Server‑side authentication, session lookup, and Admin/Analyst RBAC.
- Argon2id password hashes; session tokens stored as HMAC‑SHA256(secret key, token).
- A required secret key, created by `evidence-desk init` and rotated with `--rotate-secret`.
- Login rate limit: 5 failed attempts per (client IP, username) in 5 minutes return `429`. The limiter is in memory, so it resets when the app restarts.
- Admin‑route and case‑ownership denials are audited as `access.denied`; audit metadata passes a per‑action allowlist.
- Double‑submit CSRF protection for state‑changing requests.
- Generic denial responses with correlation IDs; no tracebacks or secret leakage.
- Append‑only audit events enforced by the repository API and SQLite triggers.
- `PRAGMA foreign_keys`, WAL mode, parameterized SQL, and schema constraints.
- Security headers and a restrictive Content‑Security‑Policy.
- Versioned, idempotent migrations covering cases, manifests, evidence, artifacts, events, notes, rules, analysis results, reports, settings, and audit.
- Engine primitives for SHA‑256, manifest validation, timestamp normalization, deduplication, and weighted rule scoring.

## Remaining work
- Synthetic artifact schema and parser.
- Upload handling, manifest provisioning, and intake/hash‑verification flow.
- Case CRUD, timeline persistence/UI, and filters.
- Rules administration and Admin threshold workflow.
- Notes and deterministic HTML report renderer.
- Upload rate limiting, fixture corpus, threat‑model diagrams, and the mandatory T1–T6 evidence log.

## Documentation
- [`docs/README.md`](docs/README.md) – documentation index.
- [`docs/AI_DESIGN_REVIEW_CONTEXT.md`](docs/AI_DESIGN_REVIEW_CONTEXT.md) – consolidated context and design‑review brief.
- [`docs/EvidenceDesk_Project_Context/README.md`](docs/EvidenceDesk_Project_Context/README.md) – requirements, architecture, security, data, testing, roadmap, and AI working guide.
- [`docs/reference/`](docs/reference/) – assignment brief and scoped plans.
- [`docs/adr/0001-python-fastapi-stack.md`](docs/adr/0001-python-fastapi-stack.md) – stack decision record.

## Security notes
This is a local coursework MVP using synthetic data only. It is not intended for production hosting and does not provide forensic authenticity, chain of custody, or real‑world detection accuracy. Review [`docs/EvidenceDesk_Project_Context/ARCHITECTURE_AND_SECURITY.md`](docs/EvidenceDesk_Project_Context/ARCHITECTURE_AND_SECURITY.md) for the full threat model and limitations.
