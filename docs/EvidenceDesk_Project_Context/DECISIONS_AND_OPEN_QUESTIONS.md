# Decision Log

Status: **Ratified baseline, 2026-11-29.** These decisions close every open question from the earlier version of this file and the archived design review. The exact contracts are in `docs/contracts/`. Where this log and a contract differ, the contract is more specific and wins. Report the mismatch so it gets fixed.

The documents rank in this order: the approved scoped plan PDF, then `docs/reference/APPROVAL_CONDITIONS.md`, then this log, then `docs/contracts/`, then the rest of the context pack.

To change a decision, add a row to the change record at the bottom. Do not edit a decision in place without recording the change.

## Scope

| ID | Decision | Rationale |
|---|---|---|
| D-01 | Build a local, server-rendered FastAPI app for **one synthetic JSON artifact format**. It does not acquire data from live browser databases and does not support CSV or other browser formats. | Required by the approved plan. CSV appeared only in an earlier draft. |
| D-02 | There are two roles, **Admin** and **Analyst**, and no Viewer. | Required by the approved plan. |
| D-03 | The 5-week plan is the active schedule. The 3-week plan and the old Go design are archived. | The 5-week plan is the one that was approved. |
| D-04 | Out of scope: charts, React/SPA, AI/ML detection, dedicated PDF generation (browser print is enough), production hosting, user-management UI, rule-editing UI and case closing. | Keeps scope achievable. Case closing and rule editing are stretch goals only. |
| D-05 | Stack: Python ≥ 3.12 (CI runs 3.12), FastAPI, Jinja2, stdlib `sqlite3` with numbered SQL migrations, argon2-cffi, pydantic-settings, pytest with Starlette TestClient (httpx2), Ruff, strict mypy and uv. Styling is the project's own CSS (no Pico.css), per `UI_CONSTRAINTS.md`. Add `tzdata` so `zoneinfo` works on Windows. Do not add pandas. | Matches the existing foundation (PR #40–#42). pandas is not needed. |
| D-06 | Eesa's foundation (auth, sessions, CSRF, RBAC, audit triggers, migrations, case register, manifest registration) is the baseline. It merges to `main` before any session work starts. | It is working and tested (29 tests; Ruff and mypy pass), so rebuilding it would waste effort. |

## Event model and timeline

| ID | Decision | Rationale |
|---|---|---|
| D-07 | **No bookmark fallback.** Visits, downloads and bookmarks are parsed, put on the timeline, deduplicated, scored and tested end to end. | TA condition C1. |
| D-08 | The canonical event types are `visit`, `download` and `bookmark`, matching the existing DB `CHECK`. Input aliases are matched case-insensitively (see the contract). An unknown type quarantines that one record. | TA recommendation R2 (inconsistent event types). |
| D-09 | Each record is validated on its own. A broken file (bad JSON, wrong schema, too large, too many events) is **rejected whole**. A bad record inside a valid file is **quarantined** with a reason code: it is kept out of the timeline and counted and listed on the case. Missing optional fields become null. | Gives T2 a clear and safe result without throwing away good data. |
| D-14 | Timestamps may be ISO-8601 with `Z` or an offset, or integer Unix epoch seconds. A timestamp with no timezone uses the file's `source_timezone` (an IANA name) if one is present; otherwise the record is quarantined (`NAIVE_TIMESTAMP`). The original value is always kept. | We never guess a timezone. Exercises T1. |
| D-15 | The deduplication fingerprint is per type. Visit: type, UTC time and URL. Download: those plus `filename`. Bookmark: those plus `folder`. URLs are compared exactly after trimming whitespace. **Events of different types are never duplicates.** The first record in file order is kept, and later copies are stored as skipped with `DUPLICATE` and a link to the kept event. | Documented exact-duplicate policy for T3. The same instant written in two timezone formats counts as a duplicate. |
| D-16 | Timeline order is (UTC time, type, URL, record index). It is used by the UI, the report and the tests. | Needed for deterministic reports (T6). |
| D-17 | **One verified artifact per case.** A case represents one synthetic profile. A rejected upload does not use up that slot. | Simplifies deduplication, the report and T-final's repeated-submission test. |

## Integrity (FR-2) and the manifest trust model

| ID | Decision | Rationale |
|---|---|---|
| D-10 | The **Admin acts as evidence custodian** and registers the trusted manifest for a case through an Admin-only web form. The existing operator CLI (`register-manifest`) stays as a seeding path and records its actor as `cli`. | Separation of duties answers TA condition C2: the user who uploads the artifact cannot also supply its expected digest. |
| D-11 | The **Analyst uploads the artifact** and chooses one of the case's registered manifests. The server never takes the expected digest from the upload and never uses the client's filename to find a manifest. | Keeps the manifest separate from the artifact. |
| D-12 | The server **hashes the raw bytes before parsing anything.** On a mismatch it rejects the upload (`HASH_MISMATCH`), writes an audit entry with both digests, does not keep the file and does not parse it. | We never parse bytes that are known to be tampered with. Covers T4. |
| D-13 | What the check proves, stated in the threat model and the UI: the bytes match the digest the Admin registered. What it does not prove: who created the data, where it came from, or that the source was genuine when the manifest was made. If one person holds both roles, or controls the CLI or the DB, the check only detects changes made after the manifest was created. Digital signatures and chain of custody are out of scope. | TA condition C2, worded honestly. |
| D-18 | Uploads must be `.json` (judged from the client filename, which is used for display only), at most **2 MiB**, UTF-8 (a BOM is allowed) and at most **5,000 events**. Accepted files are stored as `var/uploads/<uuid4>.json`, outside `static/`. They are written to a temporary file first, then moved into place after the database commit. Rejected files are deleted. Orphaned temporary files are removed at startup. | Safe file handling and restart recovery (T-final). |

## Analysis (FR-5)

| ID | Decision | Rationale |
|---|---|---|
| D-19 | Rules live in a versioned catalogue at `src/evidence_desk/engine/rules_catalogue.json`. Startup seeds it into the `rules` table, and an existing `(name, version)` row is never changed. To change a rule, add a new version. Rules cannot be edited in the UI. | Keeps results reproducible without building a rule-editing UI. |
| D-20 | Matching is case-insensitive substring matching on fields chosen per rule (`url`, `title`, `filename`, `folder`), limited to the rule's event types. **The score is the sum of the weights of the distinct rules that matched.** Each rule counts once, and every matching event is listed as evidence. | The existing `evaluate_rules` already behaves this way. The score stays bounded and explainable. |
| D-21 | A case is `flagged` when score ≥ threshold, otherwise `clear`. The default threshold is **5**, and valid values are integers from **1 to 50**. The UI always labels the score as a triage indicator, not proof of malicious activity or intent. | Plan wording. Fixtures are designed around threshold 5. |
| D-22 | Every result stores the score, the threshold, the decision, a snapshot of the evaluated rules (code and version), and for each matched rule its name, version, weight, keywords and matched event IDs. | Explainability and reproducibility. |
| D-23 | Analysis runs automatically after a successful upload. An Analyst can **re-run** it, which creates a new result using the current threshold. Older results are never rewritten, and the case page shows the history of results. | Makes the threshold change traceable, as required in the demo. |

## Application and security

| ID | Decision | Rationale |
|---|---|---|
| D-24 | Changing the threshold is a two-step flow. Step 1 is a review page showing the current and proposed values. Step 2 is a confirm POST carrying a confirmation token signed with HMAC(secret), valid for 5 minutes, bound to the Admin's ID and the old and new values. The server rechecks the Admin role, the CSRF token, the confirmation token and that the current value has not changed in the meantime. Cancelling changes nothing. Changes are audited with the old and new values. | TA condition C3. A client-side confirmation alone is never trusted. |
| D-25 | Access: an Analyst sees and acts only on **their own** cases (creating cases, uploading, re-running analysis, notes, reports). An Admin sees the **case list and case header/manifests** for all cases, registers manifests, changes the threshold and reads the audit log. An Admin cannot upload, add notes, or view the timeline or report. Cases the user may not see return a generic `404`. Admin-only routes return a generic `403`. **Every denial is audited.** | Least privilege and separation of duties. Covers T5. |
| D-26 | Rate limits use an in-memory sliding window. Login: 5 failed attempts per (IP, username) in 5 minutes. Uploads: 10 per user in 10 minutes. Blocked requests get `429 RATE_LIMITED` and are audited. The limits reset on restart, which is documented. | Plan control. T-final must not assume the limiter state survives a restart. |
| D-27 | `EVIDENCE_DESK_SECRET_KEY` is **required** in development and production. The app refuses to start with the default or a missing key, except in `test`. `evidence-desk init` creates a `.env` with a random key (permissions 0600 where the OS supports it) if none exists. `.env` is gitignored. | TA condition C4. |
| D-28 | The secret key has two jobs: (a) session tokens are stored as HMAC-SHA256(secret, token); (b) it signs threshold-confirmation tokens. Rotating the key therefore invalidates every session and pending confirmation, so users sign in again. | Gives the key a real job and a clear recovery story. |
| D-29 | Recovery: if the key is lost or exposed, stop the app, run `evidence-desk init --rotate-secret` and restart. For backup, copy `var/evidence-desk.sqlite3` (online `.backup`), `var/uploads/` and the trusted manifests directory. Restore steps are in the setup guide, verified by signing in, opening a case and viewing the audit log. | TA condition C4. |
| D-30 | Audit metadata is filtered through a **per-action allowlist**. Passwords, tokens, session IDs, cookies, artifact contents and note bodies are never written. | Plan control (secret redaction). |
| D-31 | Errors use stable codes from `contracts/application.md` §3. HTML routes show a generic error page and JSON routes return `{code, message, request_id}`. Stack traces are never shown. | Plan control (safe errors). |
| D-32 | Notes are attached to the case, are plain text of 1–2,000 characters and are append-only (no editing or deleting). They are shown escaped and audited without the body. | FR-6 kept minimal, as the plan allows. |

## Reports (FR-7)

| ID | Decision | Rationale |
|---|---|---|
| D-33 | The report is a single self-contained HTML file with inline CSS and no scripts, downloaded as an attachment. It is built only from stored data, contains no time of generation, uses the analysis result's `evaluated_at`, and follows the ordering in D-16. Its SHA-256 is computed over the UTF-8 bytes, stored in `reports` and audited as `report.export`. | T6: generating it twice from unchanged data gives the same hash. |

## Testing

| ID | Decision | Rationale |
|---|---|---|
| D-34 | `scripts/make_fixtures.py` generates every fixture and its manifest **deterministically** and acts as the trusted custodian step. A test checks that committed manifests match the committed fixtures. Oversized and too-many-events inputs are generated during tests and not committed. | Reproducible and reviewable. |
| D-35 | The corpus has 4 normal, 4 adverse (one driven only by bookmarks and one exactly at the threshold), edge fixtures (timezones, missing fields, duplicates, a timestamp with no timezone, type aliases) and security fixtures (tampered, malformed, wrong schema, not JSON, empty). Expected results go in one file, `tests/fixtures/expected/outcomes.json`, and one parametrized runner checks them all. | Plan requirements and TA recommendation R2. |
| D-36 | The mandatory tests live in `tests/mandatory/test_t1_*.py` … `test_tfinal_*.py`, and each docstring states its input and expected result. `scripts/measure.py` reports rule coverage, false positives, false negatives and latency per fixture. | Acceptance criteria and traceability. |
| D-37 | Misuse and security tests are written in W4 (S11a), not W5. | TA recommendation R1. |

## Change record

| Date | Decision | Change | Reason | Approved by |
|---|---|---|---|---|
| 2026-11-29 | All | Initial ratified baseline | Plan approved 2026-11-25 with conditions C1–C4 | _team to confirm_ |
| 2026-11-29 | D-09, D-14, D-15, D-16, D-25 | Clarifications added in `contracts/artifact-and-manifest.md` §5 and the `access.denied` row of `application.md` §4 | Contract gaps found in Wave 1 (S01–S04). S03 and S04 agree on all 17 fixtures. | reviewer |
| 2026-11-29 | D-30, D-31 | Add the `csrf.rejected` audit action; the JSON error key is `request_id`; unhandled exceptions return `INTERNAL_ERROR`; add session S15 | Threat model S12 (TH-06, TH-16) found these gaps on main | reviewer |
| 2026-11-29 | D-25, D-31 | `GET /` is public (landing page). Unauthenticated 401s are not audited; CSRF rejections still are. New code `EVIDENCE_REQUIRED` (422) for re-run and report without evidence. | Resolves S11a's xfails for TH-01 and TH-19, and the S07/S10 422 ambiguity | reviewer |
| 2026-11-30 | D-04 | **Amends D-04.** A user-management UI was added beyond the approved scope. Admins can create, disable, enable and password-reset accounts and promote an active Analyst to Admin at `/admin/users`; any signed-in user can change their own password and username at `/account`. Promotion revokes the target's sessions. **Known limitation:** cases owned by an Analyst who is promoted to Admin stay under that user id, but as an Admin they can no longer open the evidence, timeline, notes or report of those cases (Admin case views are header and manifests only). Behaviour is unchanged; document only. | Account maintenance needed for demos and grading; keep case ownership rules as ratified | reviewer |
