# Admin Guide

This guide is for the **Admin**, who acts as **evidence custodian**: they create accounts, register the trusted manifest for each case, set the triage threshold and read the audit log. The Analyst's tasks are in [`user-guide.md`](user-guide.md). Installation and the demo are in [`setup.md`](setup.md). Secrets, key rotation, backup and restore are in [`recovery.md`](recovery.md).

The labels in **bold** are the exact text shown in the app. Every step was checked against the running app after `evidence-desk init`, `init-db` and `seed-demo --generate-passwords`.

---

## 1. The evidence-custodian role (D-10, D-25)

When the Admin signs in (demo account `admin`), the header shows **Cases**, **Settings** and **Audit**.

**What the Admin does:**

- Sees **every** case on **Cases**, with header columns only: **Case number**, **Title**, **Owner**, **Status**, **Created** and **Manifests**. The **Status**, **Decision** and **Title contains** filters work as they do for Analysts.
- Opens any case to see **Case details** and **Trusted manifests**, and registers manifests there (§3).
- Changes the score threshold with a confirmation step (§4).
- Reads the audit log (§5).

**What the Admin deliberately cannot see or do.** These are least-privilege and separation-of-duties choices, and they are enforced on the server, not just hidden in the page:

| Not allowed | Why | What happens if tried |
|---|---|---|
| Create a case | Cases belong to the Analyst who investigates them. | **You do not have permission to perform this action** (403), audited as `access.denied` with `required_role=analyst`. |
| Upload evidence | The person who registers the expected digest must not also supply the file checked against it. This is the core of TA condition C2. | 403, audited. |
| See evidence, the analysis, the timeline, notes or the report | The Admin is a custodian, not an investigator, and does not need the browsing content. The case page shows the header and manifests only. | `/cases/<n>/timeline` and `/cases/<n>/report` return 403, audited. Re-running the analysis or adding a note returns 403, audited. |
| Edit or delete audit entries | The audit log is append-only. There is no edit or delete action anywhere in the app. | — |

An Analyst who opens an Admin page gets the same generic 403, audited as `access.denied` with `required_role=admin`.

**Limit of the separation.** Separation of duties only holds if the Admin and the Analyst are different people, and if neither can write to the database, the CLI or the manifest directory. Anyone with shell access to the machine can bypass the web roles. See [`threat-model.md`](../security/threat-model.md).

---

## 2. Managing users

Accounts are managed from the **Users** page (`/admin/users`) and from the management CLI. There is still no way to delete an account; disable it instead. User management was added beyond the original D-04 scope (see the decision-log change record for 2026-11-30).

### Web page

1. Sign in as Admin. Open **Users** from the Admin navigation (alongside **Settings** and **Audit**).
2. **Create.** Use the create form: **Username**, **Role** (`admin` or `analyst`), **Password** and **Confirm password**. Passwords must be **at least 12 characters**. Success shows **User created.**
3. **Disable / Enable.** **Disable** marks the account inactive and signs out every live session for that user (**User disabled. Their sessions were signed out.**). You cannot disable your own account. **Enable** restores sign-in (**User enabled.**).
4. **Reset password.** For another account, set a new password and confirmation. Their sessions are signed out (**Password reset. Their sessions were signed out.**). To change your own password, use **Account** → **Account settings**.
5. **Promote.** Confirm promotion of an **active Analyst** to Admin. Their sessions are signed out (**User promoted to Admin. Their sessions were signed out.**). Already-Admin or inactive accounts cannot be promoted.

**Known limitation.** If you promote an Analyst who already owns cases, those cases stay under their user id, but as an Admin they can no longer open the evidence, timeline, notes or report of those cases—only the header and manifests.

Every successful action is audited (`user.create`, `user.disable`, `user.enable`, `user.password_reset`, `user.promote`). Passwords are never written to the audit log.

### CLI

On the machine that runs the app:

```bash
uv run evidence-desk create-user --username <name> --role analyst
uv run evidence-desk create-user --username <name> --role admin
uv run evidence-desk disable-user --username <name>
uv run evidence-desk enable-user --username <name>
uv run evidence-desk set-password --username <name>
```

- If `--username` is left out, you are prompted for it. `--role` defaults to `analyst`.
- Passwords are prompted twice with hidden input (at least 12 characters) and stored only as an Argon2id hash.
- CLI creates, disables, enables and resets are audited with actor `cli` (create includes metadata `created_role`).
- Common errors: **Passwords do not match.**, **Password must be at least 12 characters.**, **A user with that username already exists.**, **User not found.**

`uv run evidence-desk seed-demo` creates the demo users `admin`, `analyst` and `analyst2` plus two demo cases with their manifests. `--generate-passwords` prints random passwords once. Running it again changes nothing.

**Secrets, rotation and backup** are covered in [`recovery.md`](recovery.md):

- where `EVIDENCE_DESK_SECRET_KEY` lives and how it is protected (§1–§2);
- rotating it with `init --rotate-secret`, which signs everyone out and voids pending threshold confirmations (§3);
- what to do if it is lost or exposed (§4);
- `backup` and `restore` with integrity checks (§5–§6).

---

## 3. Registering a manifest

The Analyst creates the case and sends you its **Case number**. You register the trusted manifest for the artifact they will upload.

1. On **Cases**, open the case.
2. Under **Trusted manifests**, use **Register a manifest (.json, at most 64 KiB)** to choose the manifest file, for example `tests/fixtures/manifests/adverse-01-credential-tools.manifest.json`.
3. Click **Register manifest**.

The page shows **Manifest registered.** and a new row with **Artifact filename**, **Expected SHA-256**, **Schema** and **Registered (UTC)**. The Analyst can now choose it in their upload form.

**File rules:**

```json
{
  "schema_version": "1",
  "artifact_filename": "adverse-01-credential-tools.json",
  "expected_sha256": "<64 lowercase hex characters>",
  "metadata": {"prepared_by": "fixture-generator", "fixture_id": "adverse-01"}
}
```

- The uploaded file name must end in `.json`, and the file must be non-empty and **at most 64 KiB**.
- `schema_version` is `"1"`. `expected_sha256` is 64 lowercase hex characters. `metadata` is an optional object.
- `artifact_filename` is a plain file name: no `/` or `\`, not `.` or `..`, and at most 255 printable characters. It is a label for the Analyst; the uploaded file's name is never used to find the manifest.

**Idempotency and conflicts:**

- Registering the **identical** manifest again for the same case is harmless. It shows **This manifest was already registered; nothing changed.** and nothing is written.
- Registering a **different** digest (or schema or metadata) for the same case and the same `artifact_filename` is refused with **A different reference is already registered for this case and filename.** (`MANIFEST_CONFLICT`, 409). The existing manifest is never overwritten. If the first one was wrong, have the Analyst create a new case.
- One case can hold several manifests with different `artifact_filename`s.

**CLI alternative.** An operator with shell access can register a manifest without the web form. The audit actor is then `cli`:

```bash
uv run evidence-desk register-manifest --case <CASE_NUMBER> tests/fixtures/manifests/<fixture-id>.manifest.json
```

It prints **Manifest registered.** or **Manifest already registered.**, and on a refusal it prints the same messages as the form.

Every attempt is audited as `manifest.register`. A success records `artifact_filename`, `expected_sha256` and `schema_version`. A failure records the error code as the reason.

**Which manifest for which fixture.** Every fixture in `tests/fixtures/` except `security-tampered.json` has a manifest at `tests/fixtures/manifests/<fixture-id>.manifest.json`. To demonstrate `HASH_MISMATCH`, register `adverse-01-credential-tools.manifest.json` and have the Analyst upload `security-tampered.json` against it.

---

## 4. Changing the threshold (D-24, TA condition C3)

A case is **flagged** when its triage score is at or above the threshold. The default is **5**, and the allowed range is **1–50**. Changing it takes two steps, and the server checks the second step.

### Step 1: Review

1. Click **Settings**. The **Score threshold** panel shows the **Current value**.
2. Enter a whole number in **Proposed threshold (1–50)** and click **Review change**.
   - A value outside 1–50, or not a whole number, shows **Enter a whole number from 1 to 50.** (`INVALID_THRESHOLD`).
   - The current value shows **The threshold is already 5. Nothing to change.**

Nothing is saved at this step.

### Step 2: Confirm or cancel

The **Confirm threshold change** page shows **Current**, **Proposed** and **Expires (UTC)**, plus the text "Confirming changes the threshold from 5 to 6 for analyses run from now on. … This confirmation is valid for 5 minutes."

- **Confirm change**: applies the new value. **Settings** shows **The score threshold was changed.** The change is audited as `config.threshold.change` with `old_value` and `new_value`.
- **Cancel**: changes nothing. **Settings** shows **The change was cancelled. The threshold is unchanged.** It is audited as `config.threshold.cancel` with `old_value` and `proposed_value`.
- Leaving the page, or clicking **Back to settings**, also changes nothing. The confirmation simply expires, and nothing is audited.

Behind the buttons, the page carries a confirmation token signed with the app's secret key (HMAC-SHA256). It is bound to your user ID, the current value, the proposed value and an expiry time 5 minutes ahead. On **Confirm change** the server re-checks, in order, that you are an Admin, the CSRF token, the signature, the expiry, that the token was issued to you, and that the stored value still equals the **Current** value on the page.

| Situation | Message | What to do |
|---|---|---|
| More than 5 minutes passed | **This confirmation has expired. Review the change again.** (`CONFIRMATION_EXPIRED`, 409) | Go to **Settings** and review again. |
| Someone else changed the threshold after your review (or you confirmed an older review page) | **The threshold changed after this confirmation was issued. Review the change again.** (`STALE_CONFIRMATION`, 409) | Go to **Settings**, check the new **Current value** and review again. |
| Token edited, issued to another Admin, or signed with a secret key that has since been rotated | **This confirmation is not valid.** (403) | Review again from **Settings**. |

Each refused confirmation is audited as `config.threshold.change` with result `failure` and the code as the reason (§5).

### What a threshold change does and does not change

- **It does:** apply to every analysis run **after** the change, meaning the automatic analysis of a new upload and any **Re-run analysis** by an Analyst.
- **It does not:** change any existing result. Each stored result keeps the threshold it was evaluated with. Case pages, the case list's **Decision** column and the report go on showing the old result until the Analyst re-runs the analysis. Re-running adds a new row to **Results history** and leaves the old row unchanged, so both decisions stay traceable.

Demo (PLAN §5 step 5): `adverse-04-threshold-boundary` scores 5. At threshold 5 it is **Flagged**. Confirm threshold **6**, have the Analyst click **Re-run analysis**, and the new result is **Clear**. The audit log shows `config.threshold.change` (`old_value` 5, `new_value` 6) between two `analysis.run` entries with `threshold` 5 and 6.

---

## 5. The audit log

Click **Audit**. The **Audit log** page lists every recorded event, **newest first**, **50 per page**, with columns **Time**, **Actor**, **Action** and **Result** (shown as an icon; hover for **Success**, **Failure** or **Denied**). Click an action name to open the **Audit event** dialog with every column:

**Event ID**, **Time (UTC)**, **Actor**, **User ID**, **Role**, **Action**, **Target** (case number, path or `score_threshold`), **Result**, **Reason** (the error code), **Correlation ID** (the request ID, which also appears in the server log) and **Metadata** (JSON).

**Filters**, applied with **Filter** and cleared with **Clear**:

- **Action**: **Any action** or one exact action from the table below.
- **Result**: **Any result**, **Success**, **Failure**, **Denied**.
- **Actor contains**: a substring of the username, at most 64 characters, for example `analyst2` or `cli`.

Below the table: **Previous**, **Page X of Y · N events**, **Next**. Unknown filter values are ignored rather than rejected.

The log is append-only. Metadata goes through a per-action allowlist, so passwords, session tokens, cookies, confirmation tokens, the secret key, artifact contents and note bodies are **never** written, even if code tries to pass them.

### Every action (application.md §4)

| Action | Results | Written when | Metadata |
|---|---|---|---|
| `auth.login` | success / failure | Someone signs in, or a sign-in fails. On a failure, **Actor** is the username that was typed, **User ID** is empty and **Reason** is `invalid_credentials` (the same for an unknown user and a wrong password). | — (never the password) |
| `auth.logout` | success | Someone signs out. | — |
| `auth.rate_limited` | denied | A sign-in or upload is blocked by the rate limiter. | `scope` (`login` or `upload`) |
| `csrf.rejected` | denied | A form was posted without a valid CSRF token. | `method`, `path` |
| `access.denied` | denied | A signed-in user was refused a page or action (see below). | `method`, `path`, `required_role` |
| `user.create` | success | `create-user` or `seed-demo` created an account (actor `cli`). | `created_role` |
| `case.create` | success | An Analyst created a case. **Target** is the case number. | — |
| `manifest.register` | success / failure | A manifest was registered, or refused, from the web form or the CLI. | `artifact_filename`, `expected_sha256`, `schema_version` |
| `evidence.upload` | success / failure | An Analyst uploaded an artifact; every attempt is recorded. | `size_bytes`, `actual_sha256`, `expected_sha256`, `manifest_id`, `event_count`, `duplicate_count`, `quarantined_count` (as far as the upload got) |
| `analysis.run` | success | An analysis ran, after an upload or on **Re-run analysis**. | `analysis_result_id`, `score`, `threshold`, `decision`, `matched_rules` (codes) |
| `config.threshold.change` | success (and failure, see below) | A threshold change was confirmed, or a confirmation was refused. | `old_value`, `new_value` |
| `config.threshold.cancel` | success | A threshold change was cancelled. | `old_value`, `proposed_value` |
| `note.create` | success | An Analyst added a note. | `note_id`, `length` (never the body) |
| `report.export` | success | An Analyst exported a report. | `report_id`, `content_hash` |

### What denied, failure and csrf.rejected rows mean

- **Denied (`access.denied`)**: a signed-in user tried something their role or ownership does not allow. **Reason** is `FORBIDDEN` or `NOT_FOUND`, and `required_role` says what was needed:
  - `admin`: an Analyst opened an Admin page, for example `/admin/audit` (PLAN §5 step 4).
  - `analyst`: an Admin tried an Analyst action, for example **New case**, or a timeline or report URL.
  - `owner`: an Analyst opened a case that does not exist or belongs to someone else. They saw the same **Case not found** page in both cases, and the row tells you which case number they tried.

  A request with **no** session (signed out or expired) is **not** audited. It carries no identity, and expired sessions make it routine.
- **Denied (`auth.rate_limited`)**: too many failed sign-ins for one username from one address (`scope=login`), or too many uploads by one user (`scope=upload`). Many of these for one username can indicate password guessing.
- **Denied (`csrf.rejected`)**: a form post arrived without a matching CSRF token. Usually it is a stale page or cleared cookies. Repeated rows can mean another site tried to submit forms on a user's behalf. These rows are recorded **even for signed-out requests**, in which case **Actor** is `—`.
- **Failure**: the user was allowed to act, but the input was refused. **Reason** holds the code:
  - `evidence.upload`: a rejected upload. For `HASH_MISMATCH` the metadata holds both `expected_sha256` and `actual_sha256`, so you can see that the digests differ (PLAN §5 step 3: filter **Action** `evidence.upload`, **Result** **Failure**).
  - `manifest.register`: an invalid manifest or a `MANIFEST_CONFLICT`.
  - `auth.login`: a wrong username or password.
  - `config.threshold.change`: a refused confirmation (`CONFIRMATION_EXPIRED`, `STALE_CONFIRMATION` or `FORBIDDEN` for an invalid token). `old_value`/`new_value` are filled only when the token's signature was valid.

### Useful filters

| To check | Filter |
|---|---|
| Who tried to reach something they may not | **Action** `access.denied` |
| Tampered or wrong uploads | **Action** `evidence.upload`, **Result** **Failure** |
| Threshold history | **Action** `config.threshold.change`, then `config.threshold.cancel` |
| That two report exports are identical | **Action** `report.export`: same `content_hash` |
| Everything one person did | **Actor contains** `<username>` |
| Possible password guessing | **Action** `auth.login`, **Result** **Failure**, then **Action** `auth.rate_limited` |

---

## 6. Rate limits

- **Sign-in:** 5 failed attempts per username and client address within 5 minutes. The next attempt gets **Too many attempts. Please wait and try again.** (`RATE_LIMITED`, 429).
- **Upload:** 10 upload attempts per user within 10 minutes. Every attempt counts, whatever its result.

The counters are kept in memory, so **restarting the app resets them** ([`recovery.md`](recovery.md#7-in-memory-rate-limiter-resets-on-restart-d-26)). The `auth.rate_limited` rows stay in the audit log.

---

## 7. Troubleshooting

HTML pages show the message with **Request failed (status)** and **Return home**. Form errors appear in red above the form. The code appears in the audit log's **Reason** column.

| Code (status) | What you see | What to do |
|---|---|---|
| `AUTH_REQUIRED` (401) | **Authentication required** | Session expired (8 hours), or the secret key was rotated or a backup restored. Sign in again. |
| `FORBIDDEN` (403) | **You do not have permission to perform this action** | You tried an Analyst action (§1). This is by design; ask the case owner. |
| `FORBIDDEN` (403) | **This confirmation is not valid.** | The confirmation token was altered, issued to another Admin, or signed before a key rotation. Review the change again from **Settings**. |
| `CSRF_FAILED` (403) | **CSRF validation failed** | The page was stale. Reload it and submit again. |
| `NOT_FOUND` (404) | **Case not found** | The case number does not exist. Admins can open every existing case, so check the number on **Cases**. |
| `VALIDATION_FAILED` (400) | **The request could not be validated.** / **Choose Confirm or Cancel.** | A form field was missing. Reload the page and try again. |
| `UNSUPPORTED_FILE_TYPE` (415) | **Upload the manifest as a .json file.** | Choose the `.json` manifest file. |
| `INVALID_MANIFEST` (422) | **Choose a non-empty manifest JSON file.** / **The manifest must be at most 64 KiB.** / **Invalid manifest JSON or fields.** | Check the file against the rules in §3. Regenerate fixture manifests with `uv run python scripts/make_fixtures.py` if needed. |
| `INVALID_MANIFEST_FILENAME` (422) | **Use a plain artifact filename.** | Remove any path from `artifact_filename` (for example `../x.json` becomes `x.json`). |
| `MANIFEST_CONFLICT` (409) | **A different reference is already registered for this case and filename.** | A manifest with that filename already exists for this case with another digest. It is never overwritten; register under a new case. |
| `INVALID_THRESHOLD` (422) | **Enter a whole number from 1 to 50.** | Enter a whole number in range. |
| `CONFIRMATION_EXPIRED` (409) | **This confirmation has expired. Review the change again.** | Confirm within 5 minutes. Start again from **Settings**. |
| `STALE_CONFIRMATION` (409) | **The threshold changed after this confirmation was issued. Review the change again.** | Check the new **Current value** and review again. |
| `RATE_LIMITED` (429) | **Too many attempts. Please wait and try again.** | Wait up to 5 minutes (sign-in) or 10 minutes (upload). Check `auth.rate_limited` in the audit log. |
| `INTERNAL_ERROR` (500) | **An unexpected error occurred.** | No detail is shown on purpose. Find the request in the server log by its time. The log line holds the request ID, which matches the audit **Correlation ID** for audited requests. |

Analyst-side codes (`HASH_MISMATCH`, `EMPTY_FILE`, `FILE_TOO_LARGE`, `NOT_UTF8`, `INVALID_JSON`, `INVALID_STRUCTURE`, `UNSUPPORTED_SCHEMA`, `TOO_MANY_EVENTS`, `MANIFEST_REQUIRED`, `EVIDENCE_ALREADY_VERIFIED`, `EVIDENCE_REQUIRED`, `INVALID_NOTE`, `INVALID_CASE_TITLE`) are explained in [`user-guide.md`](user-guide.md#12-troubleshooting). You will see them in the audit log's **Reason** column.

CLI-only messages (`backup`, `restore`, `seed-demo`) are covered in [`recovery.md`](recovery.md) and [`setup.md`](setup.md).
