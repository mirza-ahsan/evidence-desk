# EvidenceDesk

EvidenceDesk is a local case-management and triage tool for **synthetic** browser artifacts (FastAPI + Jinja2 + SQLite). It verifies uploaded JSON artifacts against Admin-registered SHA-256 manifests before parsing, builds a unified UTC timeline for visits, downloads, and bookmarks, evaluates versioned keyword rules against an Admin-confirmed threshold, records an append-only audit log, and exports deterministic HTML reports.

> **Synthetic data only.** Never load real browsing data or commit `.env` or secrets.

## Quick start

Requires **Python 3.12+** and **`uv`**.

```bash
uv sync --all-extras
uv run evidence-desk init                          # creates .env with a random secret key (0600)
uv run evidence-desk init-db                       # creates var/ and applies SQLite migrations
uv run evidence-desk seed-demo                     # creates admin, analyst, analyst2 + 2 demo cases/manifests
```

*(Pass `--generate-passwords` to `seed-demo` to generate and print random passwords once instead of prompting interactively.)*

Start the local server:

- **macOS / Linux:**
  ```bash
  make run
  ```
- **Windows (PowerShell, without `make`):**
  ```powershell
  uv run uvicorn evidence_desk.main:app --reload --host 127.0.0.1 --port 8000
  ```

Open **<http://127.0.0.1:8000>** in your browser.

> **Windows Git note:** clone with `git clone -c core.autocrlf=false <repo-url>` so committed JSON fixtures keep LF endings and match their SHA-256 manifests.

## Guides

- **[Setup and Demo Guide](docs/guides/setup.md)** — prerequisites for Windows, macOS, and Linux, full installation steps, fixture locations, and the 6-step demo walkthrough (`docs/PLAN.md` §5).
- **[User Guide (Analyst)](docs/guides/user-guide.md)** — signing in, account settings (password and username), cases, waiting for the custodian's manifest, uploading and verifying evidence, reading the analysis and timeline, notes, and exporting and checking the report.
- **[Admin Guide](docs/guides/admin-guide.md)** — the evidence-custodian role, managing users (web and CLI: create, disable/enable, password reset, promote), registering manifests, the confirmed threshold change, and reading the audit log.
- **[Secrets, Rotation, Backup and Recovery Guide](docs/guides/recovery.md)** — how `EVIDENCE_DESK_SECRET_KEY` is protected and used, key rotation (`init --rotate-secret`), `backup` / `restore` commands with verification steps, and restart behaviour (TA condition C4).

## Common commands

```bash
uv run evidence-desk --help                  # list all CLI commands
uv run evidence-desk init                    # create .env with random secret key (never overwrites)
uv run evidence-desk init --rotate-secret    # rotate secret key (invalidates sessions & confirmations)
uv run evidence-desk init-db                 # apply migrations
uv run evidence-desk create-user --role admin
uv run evidence-desk seed-demo               # idempotently seed demo users, cases and manifests
uv run evidence-desk backup backups          # online SQLite backup + uploads + manifest.json (no .env)
uv run evidence-desk restore backups/<TS>    # verify manifest & integrity_check, then restore (--force to replace)
```

Quality checks (`make check` on macOS/Linux):

```bash
uv run ruff check .
uv run ruff format --check .
uv run mypy
uv run pytest
```

## Documentation

- **[`report/main.pdf`](report/main.pdf) — the submitted final report (PDF, built from `report/`; the Markdown source is [`docs/final/final-report.md`](docs/final/final-report.md)).**
- **[`docs/final/README.md`](docs/final/README.md) — deliverables index: final report, limitations and ethics, TA response, demo, and where every required deliverable lives.**
- [`docs/guides/setup.md`](docs/guides/setup.md) — setup, fixtures, and 6-step demo.
- [`docs/guides/user-guide.md`](docs/guides/user-guide.md) — Analyst guide (including account settings) with troubleshooting table.
- [`docs/guides/admin-guide.md`](docs/guides/admin-guide.md) — Admin (evidence custodian) guide, including user management, with troubleshooting table.
- [`docs/guides/recovery.md`](docs/guides/recovery.md) — secrets, rotation, backup, and restore (C4).
- [`docs/README.md`](docs/README.md) — full documentation index (plan, decisions, contracts, ADRs).
- [`docs/security/threat-model.md`](docs/security/threat-model.md) — STRIDE threat model and manifest trust model.
- [`docs/reference/APPROVAL_CONDITIONS.md`](docs/reference/APPROVAL_CONDITIONS.md) — TA approval conditions C1–C4.
