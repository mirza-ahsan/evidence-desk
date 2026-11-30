# EvidenceDesk architecture

Session S12 (issue #32). This page describes the five layers required by the approved plan (PDF page 2, "Required architecture") and how they interact. The level-1 data-flow diagram is in [`dfd.md`](dfd.md), and the threats and their mitigations are in [`threat-model.md`](threat-model.md).

Status: everything described here is implemented on `main` (final review, 2026-11-29).

## Diagram

```mermaid
flowchart TB
    browser["Browser (Admin or Analyst)"]
    operator["Operator shell (evidence-desk CLI)"]

    subgraph L1["Layer 1: Jinja2 UI"]
        templates["web/templates/{auth,account,admin,cases}/*.html<br/>autoescaped Jinja2"]
        static["web/static/<br/>app.css, theme.js, audit.js, case-form.js"]
    end

    subgraph L2["Layer 2: FastAPI service layer"]
        middleware["web/middleware.py<br/>request ID, security headers, CSRF cookie"]
        routes["web/routes/ and api/routes/<br/>thin HTTP handlers"]
        deps["api/deps.py<br/>require_user, require_admin, require_csrf, deny_access"]
        services["services/<br/>auth, cases, manifests, rules, intake,<br/>analysis, timeline, notes, settings, report"]
        core["core/<br/>config, security, errors, time, logging"]
        limiter["core/rate_limit.py<br/>in-memory sliding window"]
    end

    subgraph L3["Layer 3: Engine (pure functions)"]
        engine["engine/<br/>hashing, manifest, artifact, timeline,<br/>rules, catalogue, pipeline"]
    end

    subgraph L4["Layer 4: SQLite repository"]
        repos["repositories/<br/>parameterised SQL only"]
        db["db/database.py + db/migrations/*.sql"]
        sqlite[("var/evidence-desk.sqlite3")]
        uploads[("var/uploads/")]
    end

    subgraph L5["Layer 5: Synthetic fixtures"]
        generator["scripts/make_fixtures.py"]
        fixtures[("tests/fixtures/<br/>normal, adverse, edge, security,<br/>manifests, expected/outcomes.json")]
        tests["tests/"]
    end

    browser -- "HTTP form posts and page requests" --> middleware
    middleware --> routes
    routes --> deps
    routes --> services
    routes -- "render()" --> templates
    templates -- "HTML pages" --> browser
    static -- "same-origin CSS and JS" --> browser
    deps --> limiter
    services --> core
    services -- "bytes in, values out" --> engine
    services -- "one connection per unit of work" --> repos
    repos --> db
    db --> sqlite
    services -- "intake writes files" --> uploads
    operator -- "init, init-db, create-user, disable-user,<br/>enable-user, set-password, register-manifest" --> services
    generator -- "deterministic bytes and SHA-256 manifests" --> fixtures
    fixtures -- "inputs and expected outcomes" --> tests
    tests -- "unit tests" --> engine
    tests -- "TestClient" --> routes
```

## Layers

**Layer 1: Jinja2 UI.** Server-rendered pages in `src/evidence_desk/web/templates/` (`base.html`, `auth/`, `account/`, `cases/`, `admin/` including `users.html`, `error.html`) and the project's own CSS and small scripts in `src/evidence_desk/web/static/`. `web/templating.py::render` adds the CSRF token, the current user and the theme to every template. Starlette's `Jinja2Templates` turns on autoescaping for `.html` templates, and no template uses `|safe`. The UI contains no security decisions: hiding a button is never the access control (D-25).

**Layer 2: FastAPI service layer.** `src/evidence_desk/main.py::create_app` wires the app together. The middleware in `web/middleware.py` assigns a request ID, sets security headers (CSP, `X-Frame-Options: DENY`, `nosniff`, `Referrer-Policy`) and issues the double-submit CSRF cookie. Routes in `web/routes/{auth,users,cases,admin}.py` and `api/routes/{health,me}.py` stay thin. They depend on the guards in `api/deps.py` (`require_user`, `require_admin`, `require_csrf`, `deny_access`) and call business rules in `services/` (`auth.py`, `cases.py`, `manifests.py`, `rules.py`). Account management (create, disable, enable, password reset, self-service password and username change, promote) is in `services/auth.py` and `web/routes/users.py`. Cross-cutting code lives in `core/`: settings and the required secret key (`config.py`, `envfile.py`), Argon2id and HMAC token helpers (`security.py`), stable error codes and the safe exception handlers (`errors.py`), UTC time (`time.py`) and request logging (`logging.py`). `core/rate_limit.py` holds the in-memory login and upload limiters and `core/security_headers.py` the browser security headers. The other services are `intake.py` (evidence intake), `analysis.py` (panel and re-run), `timeline.py` (filters and paging), `notes.py`, `settings.py` (confirmed threshold change), `report.py` (deterministic export) and `maintenance.py` (backup, restore, demo seeding).

**Layer 3: Engine.** `src/evidence_desk/engine/` contains pure functions with no database or HTTP access: SHA-256 hashing (`hashing.py`), manifest parsing (`manifest.py`), the artifact format v1 parser with quarantine and field warnings (`artifact.py`), UTC normalisation, timeline order and deduplication (`timeline.py`), keyword rules (`rules.py`) and the versioned rule catalogue (`catalogue.py`, `rules_catalogue.json`). `engine/pipeline.py::run_pipeline` chains parsing, deduplication and scoring. Services hand the engine bytes or values and store what it returns, so every forensic rule can be tested without a server.

**Layer 4: SQLite repository.** `src/evidence_desk/db/database.py` opens one connection per unit of work with `foreign_keys = ON` and WAL, and applies the numbered migrations in `db/migrations/` (`0001_initial.sql`, `0002_analysis_contracts.sql`). `src/evidence_desk/repositories/` holds every SQL statement, always with `?` parameters: users, sessions, cases, manifests, evidence, events, skipped records, analysis results, rules, settings and the append-only `audit.py`. Triggers in `0001_initial.sql` reject `UPDATE` and `DELETE` on `audit_events`. Accepted artifacts are stored as files in `var/uploads/<uuid4>.json`, outside `static/` (D-18).

**Layer 5: Synthetic fixtures.** `scripts/make_fixtures.py` generates every fixture and its trusted manifest deterministically (D-34). It stands in for the fixture custodian and does not import the application. The output lives in `tests/fixtures/` (`normal/`, `adverse/`, `edge/`, `security/`, `manifests/`, `expected/outcomes.json`). `tests/test_fixture_manifests.py` checks that the manifests match the fixture bytes and that the generator is reproducible. The engine tests in `tests/engine/` and the app tests in `tests/` consume them. All data is synthetic.

## Interaction rules

- Requests flow browser → middleware → route → guard (`api/deps.py`) → service → engine and repositories. Responses are rendered by templates.
- Only services open transactions. A service passes its connection to the repositories, so an action and its audit entry commit or roll back together (for example `services/cases.py::create_case`).
- The engine never imports `db`, `repositories`, `services` or `web`. `tests/engine/test_artifact.py::test_artifact_module_is_pure_engine_code` enforces this for the parser.
- The operator CLI (`src/evidence_desk/cli.py`) reaches the same services as the web app, but it runs with local shell access instead of a web session. That is trust boundary TB3 in [`dfd.md`](dfd.md).
