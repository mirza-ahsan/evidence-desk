# Secrets, Rotation, Backup and Recovery Guide

This guide addresses **TA approval condition C4** (`docs/reference/APPROVAL_CONDITIONS.md`) and implements ratified decisions **D-26 through D-29** (`docs/EvidenceDesk_Project_Context/DECISIONS_AND_OPEN_QUESTIONS.md`). See [`docs/security/threat-model.md`](../security/threat-model.md#5-secrets-ta-condition-c4) for the threat-model analysis.

---

## 1. Where the Secret Key Lives and How It Is Protected (D-27)

EvidenceDesk uses one application secret: **`EVIDENCE_DESK_SECRET_KEY`**.

- **Storage location:** `.env` in the repository / working directory, or in the process environment. If both are set, the process environment variable takes precedence and `evidence-desk init` prints a warning to stderr.
- **Generation:** `uv run evidence-desk init` generates 48 random bytes with Python's CSPRNG (`secrets.token_urlsafe(48)` -> 64 URL-safe characters) and writes `.env` atomically if no secret is present yet. It never overwrites an existing key unless `--rotate-secret` is passed.
- **File permissions (`0600`):** `.env` is created with mode `0600` (owner read/write only) on POSIX systems (`core/envfile.py`). On Windows, POSIX mode bits are best-effort; keep the repository inside a user-private folder and restrict NTFS permissions on shared machines.
- **Gitignored:** `.env` is listed in `.gitignore` and must **never** be committed to Git, copied into backups, or pasted into screenshots/chat.
- **Never printed or logged:** `evidence-desk init` never prints the key. `Settings.secret_key` holds it as Pydantic `SecretStr` so it does not appear in `repr()`, logs, or error responses. All audit metadata passes a strict per-action allowlist (`D-30`), so passwords, tokens, cookies, and keys never reach `audit_events`.
- **Startup enforcement:** outside `EVIDENCE_DESK_ENVIRONMENT=test`, both the web application and CLI commands refuse to start if `EVIDENCE_DESK_SECRET_KEY` is missing, empty, or left at the insecure development default.

> **Other credentials:** User passwords are stored only as Argon2id hashes in `users.password_hash` (never plaintext, no pepper). Session cookies (`ed_session`) are `HttpOnly`, `SameSite=Lax`, 8-hour TTL, and are never logged.

---

## 2. The Secret Key's Two Jobs (D-28)

`EVIDENCE_DESK_SECRET_KEY` has exactly two cryptographic uses:

1. **HMAC session tokens (`core/security.py::hash_token`):** every browser session cookie value is stored in `sessions.token_hash` as `HMAC-SHA256(secret_key, token)`. A stolen copy of `evidence-desk.sqlite3` without the secret key cannot be matched against cookies or turned into valid sessions.
2. **Threshold confirmation tokens (`services/settings.py`):** Admin threshold changes (D-24) issue a 5-minute signed token `base64url(payload) + "." + hex(HMAC-SHA256(secret_key, payload))` binding the Admin's user ID, the current threshold, the proposed threshold, and the expiry timestamp.

The secret key does **not** encrypt the database, uploaded artifacts, password hashes, manifests, analysis results, reports, or the audit log.

---

## 3. Rotating the Secret Key

Use `evidence-desk init --rotate-secret` whenever you rotate the key routinely or after suspected exposure.

### Exact Steps

1. **Stop the running app** (`Ctrl+C` in the terminal running `make run` or `uvicorn`).
2. **Rotate the key in `.env`:**
   ```bash
   uv run evidence-desk init --rotate-secret
   ```
   This rewrites `.env` via an atomic temporary file replacement, preserves all other `.env` settings, keeps `0600` permissions, and never prints the old or new key.
   - If `EVIDENCE_DESK_SECRET_KEY` is also exported in your shell environment, unset it or update it before starting the app, because environment variables override `.env`.
3. **Restart the app:**
   - macOS / Linux:
     ```bash
     make run
     ```
   - Windows (PowerShell):
     ```powershell
     uv run uvicorn evidence_desk.main:app --reload --host 127.0.0.1 --port 8000
     ```

### Consequences of Rotation

- **Every active session becomes invalid** as soon as the app restarts; every user must sign in again at `/login` because existing `sessions.token_hash` HMAC digests no longer match the new key.
- **Every pending threshold confirmation token becomes invalid**; an Admin who was on the threshold review page must start the review step again at `/admin/settings`.
- **No case or audit data is lost:** users, password hashes, cases, manifests, verified evidence, timeline events, notes, analysis results, reports, and the audit log are completely unaffected.
- **Restart is required:** a process that was left running keeps the old key in memory until restarted.

---

## 4. What to Do If the Key Is Lost or Exposed (D-29)

### If the Key Is Lost

For example, `.env` was deleted or you are restoring a backup onto a fresh machine without the original `.env`:

1. Stop the app if it is running.
2. Generate a new key:
   ```bash
   uv run evidence-desk init --rotate-secret
   ```
   (If `.env` does not exist at all, `uv run evidence-desk init` also creates a fresh `.env` with a new random key.)
3. Start the app and have users sign in again. No stored application data is lost.

### If the Key Is Exposed

For example, `.env` was accidentally shared, logged externally, or staged/committed on a branch:

1. **Stop the app immediately** so no session continues under the exposed key.
2. **Rotate the key:**
   ```bash
   uv run evidence-desk init --rotate-secret
   ```
   Also unset or replace `EVIDENCE_DESK_SECRET_KEY` anywhere it was exported in shell profiles or environment variables.
3. **Clean up the leak:** if `.env` was committed locally, remove it from Git history before pushing and confirm `git status` does not track `.env`.
4. **Restart the app** so all sessions and pending confirmation tokens under the exposed key are immediately rejected.
5. **Audit the exposure window:** sign in as `admin`, open <http://127.0.0.1:8000/admin/audit>, and review recent `auth.login`, `manifest.register`, and `config.threshold.change` entries. (An exposed key alone does not grant access—forging a threshold confirmation still requires an authenticated Admin session and a valid CSRF token—but rotation is still mandatory.)

---

## 5. Backing Up Data (`evidence-desk backup`)

Backups capture the SQLite database and verified uploaded artifacts while leaving secrets strictly separate.

### Command

```bash
uv run evidence-desk backup <DEST_DIR>
```

Example:

```bash
uv run evidence-desk backup backups
```

Choose a `<DEST_DIR>` outside `var/uploads/` (the command refuses destinations inside the upload directory).

### What the Backup Contains

The command creates `<DEST_DIR>/<YYYYMMDDTHHMMSSZ>/` (UTC timestamp) containing:

- `evidence-desk.sqlite3` — a consistent snapshot created via Python's **SQLite online backup API** (`sqlite3.Connection.backup`), which is safe to run even while the app is serving requests in WAL mode.
- `uploads/` — a copy of verified artifacts from `var/uploads/`, **excluding `.tmp/`** (temporary in-flight upload files) and symlinks.
- `manifest.json` — lists every backed-up file with its POSIX relative path, `size_bytes`, and lowercase `sha256` digest.

### What the Backup Never Includes

- **`.env` and `EVIDENCE_DESK_SECRET_KEY` are never copied** (even if a `.env` file exists in the working directory or upload folder). The CLI prints a reminder on every backup. Back up `.env` separately in a secure location, or plan to run `uv run evidence-desk init` on a new machine (which invalidates old sessions only).
- **External trusted manifests:** registered manifests are already stored inside the `manifests` table of `evidence-desk.sqlite3`, and committed fixture manifests live in Git under `tests/fixtures/manifests/`. If you maintain custom manifest files outside Git, back up that directory separately as well (D-29).

---

## 6. Restoring from a Backup (`evidence-desk restore`)

### Before You Restore

1. **Stop the running app** (`Ctrl+C`) so no process holds `var/evidence-desk.sqlite3` open (especially important on Windows).
2. **Ensure `.env` has a valid secret key:** either restore your separately saved `.env`, or run `uv run evidence-desk init` to create a fresh key.

### Restore to an Empty Location

When no database exists yet at the configured `EVIDENCE_DESK_DATABASE_PATH` (`var/evidence-desk.sqlite3` by default):

```bash
uv run evidence-desk restore backups/<YYYYMMDDTHHMMSSZ>
```

### Restore Over an Existing Database (`--force`)

Without `--force`, `restore` refuses to overwrite an existing database and leaves everything untouched. To replace existing data:

```bash
uv run evidence-desk restore backups/<YYYYMMDDTHHMMSSZ> --force
```

With `--force`, the command first moves the existing database (including any `-wal` and `-shm` sidecar files) and `var/uploads/` aside into:

```text
var/pre-restore-<YYYYMMDDTHHMMSSZ>/
```

You can revert manually from that directory if needed, and remove it once post-restore verification succeeds.

### Integrity Checks Run Before Any Change

Before touching the target database or upload directory, `evidence-desk restore` verifies:

1. `manifest.json` exists, parses cleanly, uses supported schema version `"1"`, and contains safe paths with `evidence-desk.sqlite3`.
2. Every file listed in `manifest.json` exists, is not a symlink, matches its recorded `size_bytes`, and matches its recorded `sha256` digest.
3. No unlisted extra files or symlinks exist inside the backup directory.
4. `PRAGMA integrity_check` on the backup's `evidence-desk.sqlite3` (opened read-only) returns `ok`.

If **any** check fails, `restore` exits with code `1` and **changes nothing**.

### Post-Restore Verification Steps

After `restore` succeeds, complete all four checks:

1. **Start the app:**
   - macOS / Linux:
     ```bash
     make run
     ```
   - Windows (PowerShell):
     ```powershell
     uv run uvicorn evidence_desk.main:app --reload --host 127.0.0.1 --port 8000
     ```
2. **Verify login:** open <http://127.0.0.1:8000/login> and sign in as an `analyst` account, then sign out and sign in as `admin`. (If `.env` has a different secret key from when the backup was taken, old browser cookies are rejected and a fresh sign-in is expected.)
3. **Verify a case page:** open <http://127.0.0.1:8000/cases> and open an existing case (`/cases/<CASE_NUMBER>`). Confirm the case header, manifests, verified evidence summary, timeline/analysis, and notes match the backed-up state.
4. **Verify the audit view:** signed in as `admin`, open <http://127.0.0.1:8000/admin/audit>. Confirm historical audit rows are present and filterable.

---

## 7. In-Memory Rate Limiter Resets on Restart (D-26)

Both sliding-window rate limiters (`src/evidence_desk/core/rate_limit.py`) store their counters **in process memory only**:

- **Login limiter:** 5 failed attempts per `(client IP, casefolded username)` in 5 minutes (`429 RATE_LIMITED`).
- **Upload limiter:** 10 upload attempts per user in 10 minutes (`429 RATE_LIMITED`).

Whenever the application restarts—including after rotating the secret key or restoring a backup—both rate-limit windows reset to empty. Previously recorded `auth.rate_limited` audit entries remain persisted in SQLite (`audit_events`).
