> **SUPERSEDED — archived reference.** This document describes an earlier Go + Chrome/Firefox SQLite design. The active implementation is Python/FastAPI with one synthetic artifact format and a trusted manifest. Retained for historical context only; do not build from it.

# EvidenceDesk — Plain-English Guide

**Assignment:** Class 2, Group 12 · **Topic:** Digital forensics · Built in **Go** (approved equivalent of the suggested Python/FastAPI stack)

---

## The idea in one paragraph

Investigators need to see what a person did on the internet. Browsers keep that record. We build a small **web app** that: takes in a browser-export file, checks the file hasn't been tampered with, reads it into one clean timeline, and lets the investigator search it, add notes, and print a report. It's a **school project** — all data is fake, it runs on a normal laptop, and it must prove it works with tests and evidence.

## Who uses it

- **Admin** — sets things up, changes settings, reads the activity log
- **Analyst** — the investigator: uploads files, reviews results, writes notes
- **Viewer** — can look, but not change

The server enforces who can do what — hiding a button is not security.

---

## The 7 features

Each one: checks its input, gives a clear answer, logs what happened.

| # | Feature | In plain words |
|---|---|---|
| FR-1 | Case intake | Start a case, upload the file, log who did it |
| FR-2 | Hash verification | Check the file's fingerprint (SHA-256) matches the trusted one |
| FR-3 | Parsing | Read history, downloads, bookmarks into tidy standard records |
| FR-4 | Timeline | Merge everything into one UTC timeline, fix duplicates |
| FR-5 | Keyword filter | Search the timeline by words |
| FR-6 | Notes | Write notes on a case or a single event |
| FR-7 | Report | Print a repeatable summary report |

## Not in scope

Public internet hosting · paid services · mobile apps · real attack targets · anything the teachers haven't approved.

---

## How it's built

Five layers, kept separate so the checking logic is never inside the screens:

1. **Browser UI** — what the user sees
2. **API layer** — login, permissions, rules, safe error messages
3. **Security engine** — the actual checking logic, testable on its own
4. **Database (SQLite)** — stores records + an activity log nobody can edit quietly
5. **Test fixtures** — safe made-up sample files

## How it works, start to finish

Upload → fingerprint check (fail = stop) → parse → one timeline → keyword search → notes → report. Every step records its decision and the reason for it.

---

## Data model (decided before screens)

SQLite. Migrations run on startup. Parameterized queries only. Server makes all IDs. Times stored in UTC.

| Table | What it holds |
|---|---|
| `users` | id, username (unique), password hash, role — bcrypt or argon2id only |
| `sessions` | token hash, user, expiry, server-side invalidation |
| `cases` | case number (server-made), title, examiner, source, acquired-at |
| `evidence` | filename, SHA-256, size, status — keep hash + metadata, not file contents |
| `artifacts` | what was parsed: browser + type (history/downloads/bookmarks) |
| `events` | one normalized record for all sources (table below) |
| `notes` | note text, case or event, author, time |
| `reports` | version, content hash, who generated it, the content |
| `audit_events` | append-only log (see below) |
| `settings` | admin-tunable rules/thresholds; changes are logged |

**How sources become one `Event`:**

| Source | event_type | URL | Title | Time |
|---|---|---|---|---|
| History visits (Chrome/Firefox) | `visit` | page URL | page title | visit time |
| Downloads | `download` | download/referrer URL | filename | start time |
| Bookmarks | `bookmark` | bookmark URL | bookmark name | date added |

Each event stores `raw_time` (as the file had it — Chrome microseconds since 1601, Firefox since 1970) **and** `event_time_utc`. Keeping both makes the timezone test auditable.

**Duplicate key:** `sha256(case_id | type | url | event_time_utc)` — same key = same event, skipped and counted.

---

## Who may do what

Server checks every request. Denials return a generic 403 (no record details) and are logged.

| Action | Admin | Analyst | Viewer |
|---|:---:|:---:|:---:|
| Create case / upload | ✅ | ✅ | ❌ |
| Run checks & parse | ✅ | ✅ | ❌ |
| View timeline & filter | ✅ | ✅ | ✅ |
| Add notes | ✅ | ✅ | ❌ |
| Generate report | ✅ | ✅ | ❌ |
| Export report | ✅ | ✅ | ✅ |
| Change settings / view audit log / manage users | ✅ | ❌ | ❌ |

---

## The API

JSON. Stable error codes. Cookies `HttpOnly; Secure; SameSite=Lax`. CSRF token on all changes. Rate limits on login, upload, export. Sessions expire and can be killed server-side.

**Endpoints:** `POST /api/login` · `POST /api/logout` · `GET/POST /api/cases` · `GET /api/cases/{id}` · `POST /api/cases/{id}/evidence` (upload) · `POST /api/cases/{id}/verify` · `POST /api/cases/{id}/parse` · `GET /api/cases/{id}/timeline?keyword=&type=&from=&to=` · `POST /api/cases/{id}/notes` · `POST /api/cases/{id}/report` · `GET /api/cases/{id}/report` · `GET /api/admin/audit` · `PUT /api/admin/settings`

**Error codes:** `AUTH_REQUIRED` 401 · `FORBIDDEN` 403 · `NOT_FOUND` 404 · `VALIDATION_FAILED` 400 · `UNSUPPORTED_FILE_TYPE` 415 · `UPLOAD_TOO_LARGE` 413 · `HASH_MISMATCH` 422 · `PARSE_FAILED` 422 · `RATE_LIMITED` 429 · `CSRF_FAILED` 403 · `CONFLICT` 409 · `INTERNAL_ERROR` 500

Errors return `{ code, message, correlation_id }` — safe message, details stay in the server log.

---

## The security engine (the brain)

Separate Go package (`internal/engine`). Every result stores **rule name, version, threshold, reason** — so anyone can re-check a decision.

- **Hash check (FR-2):** SHA-256 against the intake baseline. Mismatch → file marked failed, **never parsed**, case flagged, logged. Only admin can override, and that's logged too.
- **Time zones (T1):** read Chrome/Firefox epoch times as stored, convert to UTC, never guess. Show local time with explicit offset.
- **Duplicates:** via the duplicate key; removed events counted and reported.
- **Keywords (FR-5):** case-insensitive substring on URL and title. Multiple words = match any (OR), with match counts. No regex (avoids nasty patterns). Literal text only — never raw SQL.
- **Reports (FR-7/T6):** fixed ordering by `(event_time_utc, type, url, id)`, stable IDs, no volatile fields in the compared content → two runs = identical output hash.
- **No result says just "unsafe"** — always which rule fired and why.

---

## Uploads

- Allowed: Chrome/Firefox SQLite exports (`.sqlite`, `.db`) and JSON bookmark exports
- Checked server-side: extension **and** magic bytes **and** real structure — never trust the client
- 25 MB cap (configurable, changes logged)
- Server gives stored files random names — the uploaded filename is display-only (kills path traversal)
- Content is never executed; all HTML in the UI is escaped (`html/template`)
- Parser is read-only, with row/field limits; anything malformed → `PARSE_FAILED`, nothing half-written
- Keep: file + hash + parsed events. Never keep: cookies, credentials, file contents

---

## The audit log

Append-only — add rows, never edit or delete. Each row:

`id | actor | role | action | target | result | reason | correlation_id | time (UTC)`

**Always logged:** logins (ok/fail), logouts, case created, upload, verify/parse results, every engine decision, report generate/export, notes, settings changes (with old → new), user management, every 401/403, every failure, all admin actions.

**Never logged:** passwords, cookies, CSRF tokens, file contents. Secrets live in environment variables, never in the repo. One `correlation_id` per request ties the user's error to its log lines.

---

## Threat model (top 10)

Format: **threat → where → defense → what's left**

| # | Threat | Defense | Left over |
|---|---|---|---|
| 1 | Crafted upload exploits parser / injects SQL | Structure probing + parameterized queries + size cap | Parser bugs — caught by fuzz fixtures |
| 2 | Huge upload eats CPU/disk | 25 MB cap, row limits, reject early | Slow parse of legal-but-big files |
| 3 | Path traversal in filename | Server-generated names; client name is display-only | Low |
| 4 | Stolen/reused session cookie | HttpOnly/Secure/SameSite, expiry, rotation, server-side kill | Valid until expiry |
| 5 | CSRF on change requests | One-time token + SameSite | Token theft via XSS (see 7) |
| 6 | Guessing another case's ID (IDOR) | Permission check on every object, generic 404/403 | Auth bugs — covered by T5 |
| 7 | Stored XSS in page titles | Auto-escaping + CSP header | Low |
| 8 | Password brute force | bcrypt/argon2id + rate limit + lockout | Weak passwords |
| 9 | Audit log tampering | Insert-only; app has no delete path | Root-level rewrite (out of scope, documented) |
| 10 | Secrets leak via errors/logs | Generic errors + correlation IDs + redaction | Misconfig — caught by checklist |

**Data flow & trust boundaries:**

```
  browser  --(1: HTTPS-ish)-->  Go API + authz  --(2: SQL, read-only files)-->  SQLite + evidence store
                                        |
                                 security engine (hash/parse/filter/report)
```
Boundary 1 → attacks 1, 2, 4, 5, 7, 8, 10. Boundary 2 → attacks 3, 6, 9.

---

## Tests (proof, not vibes)

Record for each: **input | expected | actual | evidence | pass/fail.**

- **T1** Time zones — Chrome/Firefox epochs land on the right UTC instants
- **T2** Missing data — deleted fields handled, nothing invented
- **T3** Duplicates — each event once, count reported
- **T4** Tampering — one flipped byte → verify fails → never parsed → logged
- **T5** Roles — the matrix enforced; every denial logged
- **T6** Reports — generated twice, identical output hash
- **T-final** Abuse — broken/oversized file, unauthorized request, repeat submission, safe failure, clean restart

Also report: coverage, false positives, false negatives, decision latency.

**Acceptance bar:** all 7 features demonstrable · ≥80% automated tests pass · **zero** critical defects (auth bypass, injection, secret leak, unsafe file handling) · every claim in the report cites a test, screenshot, log, or measurement.

---

## Non-functional

Timeline ≤ 2 s and parse/verify ≤ 5 s on a normal laptop · clean restart (idempotent migrations) · semantic HTML + keyboard accessible · secrets via env vars (`.env.example` given, `.env` ignored) · backup = copy the SQLite file + evidence dir (restore = copy back, restart) · verified by a test that asserts no secret appears in logs.

---

## Deliverables

Source + setup guide · sanitized fixtures (normal, adverse, malformed) · architecture + data-flow diagrams · threat model · test plan with evidence links · user & admin guides · limitations/ethics statement · final report · 10–15 min demo script

**Team:** A — backend/data/auth · B — security engine/fixtures · C — frontend/reporting · D (if 4) — automation/QA. Everyone knows the whole system.

**5 weeks:** W1 research/threat model/wireframes · W2 data model + login + skeleton + first slice · W3 engine + dashboard + audit log · W4 integration + adversarial tests + hardening · W5 fixes + report + rehearsal

---

## Glossary

**Hash** — file fingerprint; any change alters it · **Parameterized query** — values kept separate from the SQL, stopping injection · **CSRF** — forged request from your browser; blocked with one-time tokens · **IDOR** — guessing someone else's record ID; blocked by per-request permission checks · **XSS** — malicious code sneaked into a page; blocked by escaping text · **Session** — your temporary logged-in state via a cookie that expires · **Least privilege** — only the minimum access needed · **Redaction** — hiding sensitive details from logs/reports · **UTC** — one world clock; avoids timezone confusion · **Append-only** — can only add, never edit/delete · **Correlation ID** — one ID per request, shared by all its log lines
