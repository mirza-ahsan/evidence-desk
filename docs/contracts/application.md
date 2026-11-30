# Contract: Routes, Roles, Errors, Audit and Schema Changes

Implements decisions D-24 to D-32. All routes are server-rendered HTML unless marked as JSON. **Every POST requires the CSRF double-submit token** (the existing `require_csrf`).

## 1. Routes and access

Legend: **O** = Analyst who owns the case, **A** = Admin, **U** = any signed-in user, **—** = denied. "Exists" means the route is already in the foundation (PR #40–#42).

| Method and path | Who | Purpose | Session |
|---|---|---|---|
| GET `/healthz` (JSON), GET `/api/me` (JSON) | public / U | exists | — |
| GET/POST `/login`, POST `/logout` | public / U | exists; the login rate limit is added | S01 |
| GET `/` | public / U | Signed out: landing page with no case data. Signed in: same as `/cases`. | S06a, S07 |
| GET `/cases` | U | Analyst: own cases. Admin: all cases, header columns only. Filters: `status`, `decision`, `q` (title contains). | S06a, S07 |
| GET `/cases/new`, POST `/cases` | Analyst | exists; must deny Admin | S06a |
| GET `/cases/{n}` | O, A | Admin sees the header and manifests only. The owner also sees evidence, analysis, timeline and notes. | S06a, S07 |
| POST `/cases/{n}/manifests` | A | Upload a manifest JSON file and register it (reuses `services/manifests.py`) | S06a |
| POST `/cases/{n}/evidence` | O | Multipart fields: `artifact` (file) and `manifest_id`. Runs the intake order in `contracts/artifact-and-manifest.md` §3. | S06b |
| POST `/cases/{n}/analysis` | O | Re-run the analysis with the current threshold | S07 |
| GET `/cases/{n}/timeline` | O | Timeline partial/page. Filters: `type`, `q` (URL/title/filename contains), `from`, `to` (UTC date), `matched` (only rule-matched events). Paginated at 100 per page. | S07 |
| POST `/cases/{n}/notes` | O | Add a note | S09 |
| GET `/cases/{n}/report` | O | Download the deterministic report | S10 |
| GET `/admin/audit` | A | exists; add filters for `action`, `result` and actor, and pagination | S08 |
| GET `/admin/settings` | A | Show the current threshold and a form to propose a new value | S08 |
| POST `/admin/settings/threshold/review` | A | Validate the proposed value and render the confirmation page with a signed token | S08 |
| POST `/admin/settings/threshold/confirm` | A | Fields: `token`, `decision=confirm\|cancel`. On confirm, apply and audit. | S08 |
| GET `/admin/users`, POST `/admin/users` | A | List accounts; create one (`username`, `role`, `password`, `confirm_password`). Audited `user.create`. Added after the approved scope (change record 2026-11-30). | #88 |
| POST `/admin/users/{id}/disable`, `/enable` | A | Disable (revokes the user's sessions; an Admin cannot disable themselves) or re-enable. Audited `user.disable` / `user.enable`. | #88 |
| POST `/admin/users/{id}/password` | A | Reset another user's password (`password`, `confirm_password`) and revoke their sessions. Audited `user.password_reset`. | #88 |
| POST `/admin/users/{id}/promote` | A | Promote an active Analyst to Admin (`confirm=yes`) and revoke their sessions. Audited `user.promote`. | #88 |
| GET `/account`, GET `/account/password` | U | Account settings page | #88 |
| POST `/account/password` | U | Change own password (`current_password`, `new_password`, `confirm_password`); revokes every session. Audited `user.password_change`. | #88 |
| POST `/account/username` | U | Change own username (`username`, `current_password`); a taken name gives `409 CONFLICT`. Audited `user.username_change`. | #88 |
| GET `/admin/users` | A | List accounts with role, status and creation date; create-account form. | — |
| POST `/admin/users` | A | Fields: `username`, `role`, `password`, `confirm_password`. Create an account; audit `user.create` with the Admin as actor. | — |
| POST `/admin/users/{user_id}/disable` | A | Disable an account, revoke its sessions, audit `user.disable`. An Admin cannot disable their own account (`400 VALIDATION_FAILED`). | — |
| POST `/admin/users/{user_id}/enable` | A | Re-enable an account, audit `user.enable`. | — |
| POST `/admin/users/{user_id}/password` | A | Fields: `password`, `confirm_password`. Reset another account's password, revoke its sessions, audit `user.password_reset`. | — |
| POST `/admin/users/{user_id}/promote` | A | Requires confirmation. Promote an active analyst to Admin, revoke their sessions, and audit `user.promote`. | — |
| GET `/account` | U | Account settings with username and password forms. | — |
| POST `/account/username` | U | Fields: `username`, `current_password`. Verify the current password, update the username, and audit `user.username_change`. | — |
| GET `/account/password` | U | Redirect to Account settings. | — |
| POST `/account/password` | U | Fields: `current_password`, `new_password`, `confirm_password`. Verify the current password, revoke every session, audit `user.password_change`. | — |

Object-level rules:

- Case lookup always filters by owner for Analysts. If a case does not exist or is not owned, return the same `404 NOT_FOUND`.
- An Admin calling an owner-only route gets `403 FORBIDDEN`.
- An Analyst calling an Admin route gets `403 FORBIDDEN`.
- All three of these are audited as `access.denied` (§4).
- A request with no valid session to a session-required route gets `401 AUTH_REQUIRED` and is **not** audited. It carries no identity, and expired sessions make it routine, so auditing it would let anyone flood the log. D-25's "every denial is audited" applies to signed-in users. CSRF rejections are the exception: they are audited even when anonymous (§4), as an accepted residual risk.
- Re-running the analysis or exporting the report for a case with no verified evidence gives `422 EVIDENCE_REQUIRED`.

## 2. Threshold confirmation token (D-24)

`token = base64url(payload) + "." + hex(HMAC-SHA256(secret_key, payload))`, where `payload = json({"uid", "old", "new", "exp"})` with `exp` = now + 300 s. On confirm the server checks, in this order: the user is Admin, CSRF, the token signature, that it has not expired (`CONFIRMATION_EXPIRED`, 409), that `uid` is the current user, and that `old` still equals the stored value (`STALE_CONFIRMATION`, 409). A cancelled confirmation changes nothing and is audited as `config.threshold.cancel`.

## 3. Error codes

The JSON error body uses exactly the keys `code`, `message` and `request_id`. Any unhandled exception becomes `500 INTERNAL_ERROR`, with a generic message and no detail.

Each code has a fixed HTTP status. The HTML page shows a generic message; JSON returns `{code, message, request_id}`.

| Status | Codes |
|---|---|
| 400 | `VALIDATION_FAILED` (exists) |
| 401 | `AUTH_REQUIRED` |
| 403 | `FORBIDDEN`, `CSRF_FAILED` |
| 404 | `NOT_FOUND` |
| 409 | `CONFLICT`, `EVIDENCE_ALREADY_VERIFIED`, `MANIFEST_CONFLICT`, `CONFIRMATION_EXPIRED`, `STALE_CONFIRMATION` |
| 413 | `FILE_TOO_LARGE` |
| 415 | `UNSUPPORTED_FILE_TYPE` |
| 422 | `EMPTY_FILE`, `NOT_UTF8`, `INVALID_JSON`, `INVALID_STRUCTURE`, `UNSUPPORTED_SCHEMA`, `TOO_MANY_EVENTS`, `HASH_MISMATCH`, `MANIFEST_REQUIRED`, `INVALID_MANIFEST`, `INVALID_MANIFEST_FILENAME`, `INVALID_THRESHOLD`, `INVALID_NOTE`, `INVALID_CASE_TITLE`, `EVIDENCE_REQUIRED` |
| 429 | `RATE_LIMITED` |
| 500 | `INTERNAL_ERROR` (no detail; the log carries the request ID) |

## 4. Audit actions and metadata allowlist (D-30)

The common columns are `occurred_at`, `actor_user_id`, `actor_username`, `role`, `action`, `target` (case number or path), `result` (`success` / `failure` / `denied`), `reason` (an error code), `correlation_id` and `metadata_json`.

`AuditRepository.append` must **drop any metadata key not listed for that action**. A test must show that a password or token passed in metadata is never written.

| Action | Result values | Allowed metadata keys |
|---|---|---|
| `auth.login` | success / failure | — (never the password; username only in `actor_username`) |
| `auth.logout` | success | — |
| `auth.rate_limited` | denied | `scope` (`login` or `upload`) |
| `csrf.rejected` | denied | `method`, `path` (actor columns filled only if a valid session exists) |
| `access.denied` | denied | `method`, `path`, `required_role` (`admin`, `analyst` or `owner`; `owner` is used for object-ownership 404s) |
| `user.create` | success | `created_role` |
| `user.disable` | success | — |
| `user.enable` | success | — |
| `user.password_reset` | success | — |
| `user.password_change` | success / failure | — |
| `user.username_change` | success | `new_username` |
| `user.promote` | success | `previous_role`, `new_role` |
| `case.create` | success | — |
| `manifest.register` | success / failure | `artifact_filename`, `expected_sha256`, `schema_version` |
| `evidence.upload` | success / failure | `size_bytes`, `actual_sha256`, `expected_sha256`, `manifest_id`, `event_count`, `duplicate_count`, `quarantined_count` |
| `analysis.run` | success | `analysis_result_id`, `score`, `threshold`, `decision`, `matched_rules` (codes) |
| `config.threshold.change` | success / failure | `old_value`, `new_value` (on failure only when the token signature was valid) |
| `config.threshold.cancel` | success | `old_value`, `proposed_value` |
| `note.create` | success | `note_id`, `length` (never the body) |
| `report.export` | success | `report_id`, `content_hash` |

## 5. Migration `0002_analysis_contracts.sql` (S02)

Add a new migration. **Do not edit `0001_initial.sql`.**

- `rules`: add `code TEXT`, `event_types_json TEXT NOT NULL DEFAULT '["visit","download","bookmark"]'`, `fields_json TEXT NOT NULL DEFAULT '["url","title"]'` and `description TEXT`, plus a unique index on `(code, version)`.
- `rule_matches`: add `rule_code TEXT` and `matched_event_ids_json TEXT NOT NULL DEFAULT '[]'`.
- `analysis_results`: add `evaluated_rules_json TEXT NOT NULL DEFAULT '[]'` and `run_by INTEGER REFERENCES users(id) ON DELETE SET NULL`.
- `events`: add `evidence_id INTEGER REFERENCES evidence(id) ON DELETE CASCADE`, `record_index INTEGER NOT NULL DEFAULT 0`, `source_record_id TEXT`, `filename TEXT` and `folder TEXT`.
- New table `skipped_records`: `id`, `case_id` (FK, cascade), `evidence_id` (FK, cascade), `record_index INTEGER NOT NULL`, `source_record_id TEXT`, `reason_code TEXT NOT NULL`, `field TEXT`, `duplicate_of_record_index INTEGER`, `created_at`, and an index on `(case_id)`.
- New table `field_warnings`: `id`, `case_id`, `evidence_id`, `record_index`, `field`, `reason_code`, `created_at`.
- `evidence`: `CREATE UNIQUE INDEX ux_evidence_one_verified ON evidence(case_id) WHERE verification_status = 'verified'`.
- `notes`: application-level limit of 2,000 characters. The DB `CHECK` stays at 10,000.
- Keep the seeded `score_threshold` of 5.

## 6. Clarifications ratified after the final review (2026-11-29)

These record behaviour the code already had, so the code comments that previously said `CONTRACT-GAP` now point here. They are binding.

| Topic | Rule |
|---|---|
| Admin opens a missing case | `404 NOT_FOUND`, **not** audited: an Admin may view every case, so no ownership denial happened. |
| Failed login reason | `auth.login` failures carry `reason = "invalid_credentials"`, the same for an unknown user, a wrong password and an inactive account. |
| Evidence filename | Only the base name is kept, for display. It must end in `.json`, be printable and at most 255 characters, otherwise `UNSUPPORTED_FILE_TYPE` (415). |
| Manifest upload filename | A manifest file not named `*.json` is refused with `UNSUPPORTED_FILE_TYPE` (415). The name is never used to find anything. |
| Refusals before hashing | Intake steps 2–3 (already verified, wrong manifest, file type, size, empty) are audited as `evidence.upload` failures but create **no** evidence row. Hash and parse rejections (steps 4–5) create a rejected evidence row. |
| Rejected evidence rows | `stored_filename` holds the placeholder `rejected-<uuid4>`; no file exists for it. |
| `artifacts.source_format` | The artifact's `format` value (`evidencedesk.browser-artifact`). |
| Threshold confirmation token | A malformed or forged token, or one issued to another Admin, gets the generic `403 FORBIDDEN`. Refused confirmations are audited as `config.threshold.change` with result `failure` and the error code as `reason` (§4). |
| Timeline paging | `page` is 1-based. A page past the end shows the last page with a visible notice. Invalid filter values are ignored with a visible notice. |
| Framework HTTP errors (JSON) | `405` returns `METHOD_NOT_ALLOWED`; any other status raised by the framework returns `HTTP_ERROR`. The body keys are still exactly `code`, `message` and `request_id`. |
| Health alias | `GET /api/health` is an alias of `GET /healthz` (public, no data beyond readiness). |
| CLI-only codes | The management CLI reports `MANIFEST_UNREADABLE`, `BACKUP_INVALID`, `BACKUP_CORRUPT`, `BACKUP_FAILED` and `TARGET_EXISTS` as printed messages with exit code 1 (never HTTP responses). `CONFLICT` is also used over HTTP (409), for example when a username change targets a name that is already taken. |
