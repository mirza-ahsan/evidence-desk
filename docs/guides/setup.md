# Setup and Demo Guide

This guide walks through installing EvidenceDesk on Windows, macOS, or Linux, initializing a local instance with demo data, and running the 6-step demonstration from [`docs/PLAN.md`](../PLAN.md#5-demo-which-must-work-at-the-end-of-s13).

For secret-key protection, rotation, backup, and disaster recovery, see [`recovery.md`](recovery.md) (TA condition C4).

> **Synthetic data only.** EvidenceDesk is a local coursework tool designed exclusively for synthetic browser artifacts. Never upload real browsing history or personal data.

---

## 1. Prerequisites

EvidenceDesk requires **Python 3.12+** (the repository pins 3.12 in `.python-version`, which is also what CI uses; `uv sync` installs it automatically if needed), **`uv`**, and **Git**. **VS Code** is recommended for editing and debugging, and `make` is optional (Windows users can run the exact `uv run ...` commands directly).

### Windows (PowerShell)

1. **Python 3.12+**:
   ```powershell
   winget install Python.Python.3.12
   ```
   (Or download the Python 3.12+ installer from <https://www.python.org/downloads/> and enable *Add python.exe to PATH*. `tzdata` is included in project dependencies so `zoneinfo` works on Windows.)
2. **uv**:
   ```powershell
   powershell -ExecutionPolicy ByPass -c "irm https://astral.sh/uv/install.ps1 | iex"
   ```
   (Alternatively: `winget install astral-sh.uv`.) Restart your terminal afterwards and verify with `uv --version`.
3. **Git**:
   ```powershell
   winget install Git.Git
   ```
4. **VS Code**:
   ```powershell
   winget install Microsoft.VisualStudioCode
   ```
   Install the **Python** (`ms-python.python`) and **Ruff** (`charliermarsh.ruff`) extensions, then select `.venv\Scripts\python.exe` as the workspace interpreter after running `uv sync`.

### macOS

1. **Python 3.12+** (via Homebrew, or let `uv` install it with `uv python install 3.12`):
   ```bash
   brew install python@3.12
   ```
2. **uv**:
   ```bash
   curl -LsSf https://astral.sh/uv/install.sh | sh
   ```
   (Alternatively: `brew install uv`.) Verify with `uv --version`.
3. **Git and `make`**:
   ```bash
   xcode-select --install
   ```
4. **VS Code**:
   ```bash
   brew install --cask visual-studio-code
   ```
   Install the **Python** and **Ruff** extensions and select `.venv/bin/python` as the workspace interpreter.

### Linux (Debian / Ubuntu)

1. **Python 3.12+**, **Git**, and **`make`**:
   ```bash
   sudo apt update
   sudo apt install -y python3.12 python3.12-venv git make curl
   ```
   (On other distributions, install Python 3.12+ via your package manager or run `uv python install 3.12` after installing `uv`.)
2. **uv**:
   ```bash
   curl -LsSf https://astral.sh/uv/install.sh | sh
   ```
   Restart your shell or add `~/.local/bin` to `PATH`, then verify with `uv --version`.
3. **VS Code**: download the `.deb` / `.rpm` package from <https://code.visualstudio.com/> (or run `sudo snap install code --classic`), install the **Python** and **Ruff** extensions, and select `.venv/bin/python`.

---

## 2. Clone and Install

### macOS / Linux

```bash
git clone <repository-url>
cd evidence-desk
uv sync --all-extras
```

### Windows (PowerShell)

Clone with `core.autocrlf=false` so Git preserves exact LF (`\n`) line endings in `tests/fixtures/`. Converting fixture JSON files to CRLF changes their SHA-256 digests and causes `HASH_MISMATCH` against committed manifests.

```powershell
git clone -c core.autocrlf=false <repository-url>
cd evidence-desk
uv sync --all-extras
```

If you already cloned on Windows with `core.autocrlf=true`, reset the fixture line endings without changing history:

```powershell
git config --local core.autocrlf false
Remove-Item -Recurse -Force tests/fixtures
git checkout -- tests/fixtures
```

---

## 3. Initialize Secrets, Database, and Demo Data

Run these commands from the repository root (`evidence-desk/`):

1. **Create `.env` with a random secret key** (mode `0600` on POSIX; never printed; never overwrites an existing key):
   ```bash
   uv run evidence-desk init
   ```
   The application refuses to start without a non-default `EVIDENCE_DESK_SECRET_KEY` (except in `test` mode). Never commit `.env`. See [`recovery.md`](recovery.md) for key protection and rotation details.

   Every setting the app reads is listed with its default in [`.env.example`](../../.env.example). To change one, for example the session lifetime, copy that file to `.env` first, edit it, and then run `uv run evidence-desk init`: it fills in only the secret key and keeps your other lines.

2. **Initialize runtime directories and apply SQLite migrations**:
   ```bash
   uv run evidence-desk init-db
   ```
   This creates `var/evidence-desk.sqlite3` and `var/uploads/` and applies every numbered migration under `src/evidence_desk/db/migrations/`.

3. **Seed demo users, cases, and trusted manifests**:
   - **Interactive passwords** (prompts with hidden input; passwords must be at least 12 characters and are never echoed):
     ```bash
     uv run evidence-desk seed-demo
     ```
   - **Generated random passwords** (printed once; save them before closing the terminal):
     ```bash
     uv run evidence-desk seed-demo --generate-passwords
     ```

   `seed-demo` reads the trusted manifests from `tests/fixtures/manifests/`, so run it from a clone of the repository (the installed package does not include the fixtures).

   `seed-demo` is **idempotent**: running it a second time leaves existing accounts, cases, and manifests unchanged and reports that nothing changed.

   What `seed-demo` creates on a fresh database:
   - Users: `admin` (`admin`), `analyst` (`analyst`), and `analyst2` (`analyst`).
   - Cases owned by `analyst`, with trusted manifests registered under actor `cli`:
     - `Normal profile — student research` (`tests/fixtures/manifests/normal-01-student.manifest.json`)
     - `Adverse profile — threshold boundary` (`tests/fixtures/manifests/adverse-04-threshold-boundary.manifest.json`)

   To create additional accounts or register manifests manually:
   ```bash
   uv run evidence-desk create-user --username <name> --role <admin|analyst>
   uv run evidence-desk register-manifest --case <CASE_NUMBER> <PATH_TO_MANIFEST_JSON>
   ```

---

## 4. Start the Application

### macOS / Linux (with `make`)

```bash
make run
```

Port 8000 busy? Use another one: `make run PORT=8016` (then open that port instead).

### Windows (without `make`)

```powershell
uv run uvicorn evidence_desk.main:app --reload --host 127.0.0.1 --port 8000
```

Open **<http://127.0.0.1:8000>** in your browser.

- The app binds strictly to loopback (`127.0.0.1:8000`) over local HTTP.
- Startup automatically seeds the versioned keyword rule catalogue (`rules_catalogue.json`) and clears any orphaned temporary upload files in `var/uploads/.tmp/`.
- You can confirm liveness and database readiness at **<http://127.0.0.1:8000/healthz>**.

### Running Quality Checks

- macOS / Linux:
  ```bash
  make check
  uv run ruff format --check .
  ```
- Windows (without `make`):
  ```powershell
  uv run ruff check .
  uv run ruff format --check .
  uv run mypy
  uv run pytest
  ```

---

## 5. Fixture Locations

All synthetic fixtures, trusted manifests, and expected outcomes are generated deterministically by `scripts/make_fixtures.py` and live under `tests/fixtures/`:

```text
tests/fixtures/
├── normal/
│   ├── normal-01-student.json                  # score 0, clear (visits, downloads, bookmarks)
│   ├── normal-02-developer.json                # score 3 (R-EXEC), clear
│   ├── normal-03-shopper.json                  # score 0, clear (source_timezone: Asia/Karachi)
│   └── normal-04-messy-types.json              # score 2 (R-ANON), clear, 1 field warning
├── adverse/
│   ├── adverse-01-credential-tools.json        # score 8 (R-CRED + R-EXEC), flagged
│   ├── adverse-02-anti-forensics.json          # score 10 (R-ANTI + R-EXEC + R-EXFIL), flagged
│   ├── adverse-03-bookmarks.json               # score 9 (matches only in bookmarks), flagged
│   └── adverse-04-threshold-boundary.json      # score 5 (R-EXFIL + R-ANON), flagged at 5 / clear at 6
├── edge/
│   ├── edge-timezones.json                     # mixed Z, offsets, epoch, source_timezone
│   ├── edge-missing-fields.json                # missing/invalid required & optional fields
│   ├── edge-duplicates.json                    # exact duplicate removal across formats & types
│   └── edge-naive-no-tz.json                   # naive timestamps quarantined as NAIVE_TIMESTAMP
├── security/
│   ├── security-tampered.json                  # adverse-01 with 1 byte changed (no manifest of its own)
│   ├── security-malformed.json                 # truncated JSON (INVALID_JSON)
│   ├── security-wrong-schema.json              # schema_version "2" (UNSUPPORTED_SCHEMA)
│   ├── security-not-json.json                  # binary bytes in .json (NOT_UTF8)
│   └── security-empty.json                     # 0 bytes (EMPTY_FILE)
├── manifests/
│   └── <fixture-id>.manifest.json              # trusted SHA-256 manifest for every fixture except security-tampered
└── expected/
    └── outcomes.json                           # expected counts, rules, scores and decisions
```

---

## 6. Running the 6-Step Demo (`docs/PLAN.md` §5)

Ensure the app is running at **<http://127.0.0.1:8000>** after running `evidence-desk init`, `init-db`, and `seed-demo`.

### Step 1 — Normal case (`normal-01-student`)

1. Open <http://127.0.0.1:8000/login> and sign in as **`analyst`**.
2. Open the seeded case **Normal profile — student research**.
3. Select the registered `normal-01-student.json` manifest and upload `tests/fixtures/normal/normal-01-student.json`.
4. **Expected result:** evidence is **verified**, the unified UTC timeline contains all three event types (**7 visits, 3 downloads, 3 bookmarks**), score is **0** against threshold **5**, and the decision is **clear**.

### Step 2 — Adverse case (`adverse-01-credential-tools`)

1. Still signed in as **`analyst`**, click **New case** (`/cases/new`) and create a case titled `Adverse profile — credential tools`. Note its `ED-...` case number.
2. Sign out and sign in as **`admin`** (acting as evidence custodian). Open the new case and register `tests/fixtures/manifests/adverse-01-credential-tools.manifest.json` using the Admin manifest form (or via CLI: `uv run evidence-desk register-manifest --case <CASE_NUMBER> tests/fixtures/manifests/adverse-01-credential-tools.manifest.json`).
3. Sign out and sign in as **`analyst`**.
   > **Tip:** To reuse this same case for Step 3 before filling its single verified-evidence slot, run **Step 3** right now (uploading `security-tampered.json` first) and then return to sub-step 4 below. A rejected upload does not consume the case's verified-evidence slot.
4. Upload `tests/fixtures/adverse/adverse-01-credential-tools.json` against the `adverse-01-credential-tools.json` manifest.
5. **Expected result:** evidence is **verified**, rules **`R-CRED`** (+5) and **`R-EXEC`** (+3) match with their matched events listed, score is **8** against threshold **5**, and the decision is **flagged** (with the triage disclaimer noting the score is an indicator, not proof of malicious activity).

### Step 3 — Tampered evidence (`security-tampered`)

1. As **`analyst`**, open a case that has `adverse-01-credential-tools.manifest.json` registered and no verified evidence yet (either the Step 2 case before sub-step 4, or a new case with that manifest registered by `admin`).
2. Select the `adverse-01-credential-tools.json` manifest and upload `tests/fixtures/security/security-tampered.json` (which differs from `adverse-01-credential-tools.json` by 1 byte).
3. **Expected result:** upload is rejected with **`HASH_MISMATCH`** (`422`), the tampered bytes are neither stored nor parsed, and as **`admin`** at <http://127.0.0.1:8000/admin/audit> (filter `action=evidence.upload`, `result=failure`) the audit row records both `expected_sha256` and `actual_sha256`.

### Step 4 — Analyst denied an Admin route

1. Signed in as **`analyst`**, browse directly to <http://127.0.0.1:8000/admin/audit> (or <http://127.0.0.1:8000/admin/settings>).
2. **Expected result:** the server returns a generic **403** error page with no stack trace or internal details.
3. Sign out, sign in as **`admin`**, and open <http://127.0.0.1:8000/admin/audit> with filter `action=access.denied`. Verify an audit entry records `actor_username=analyst`, `method=GET`, `path=/admin/audit`, and `required_role=admin`.

### Step 5 — Threshold change with confirmation and re-run (`adverse-04-threshold-boundary`)

1. Sign in as **`analyst`**, open the seeded case **Adverse profile — threshold boundary**, select the registered `adverse-04-threshold-boundary.json` manifest, and upload `tests/fixtures/adverse/adverse-04-threshold-boundary.json`.
2. Verify the initial analysis: rules **`R-EXFIL`** (+3) and **`R-ANON`** (+2) match for score **5** at threshold **5** -> **flagged**.
3. Sign out, sign in as **`admin`**, open <http://127.0.0.1:8000/admin/settings>, enter proposed threshold **`6`**, submit to review the confirmation page (backed by a 5-minute HMAC-signed confirmation token), and click **Confirm**.
4. Sign out, sign in as **`analyst`**, reopen **Adverse profile — threshold boundary**, and trigger **Re-run analysis**.
5. **Expected result:** the new analysis result shows score **5** at threshold **6** -> **clear**, while the earlier **flagged** result (threshold **5**) remains intact in the results history table. Signed in as **`admin`** at `/admin/audit`, verify `config.threshold.change` (`old_value=5`, `new_value=6`) and both `analysis.run` entries are traceable.

### Step 6 — Deterministic report export

1. Signed in as **`analyst`**, open a case with verified evidence and download its HTML report twice in a row (without adding notes or re-running analysis in between), saving them as `report-1.html` and `report-2.html`.
2. Compute and compare their SHA-256 hashes:
   - macOS / Linux:
     ```bash
     sha256sum report-1.html report-2.html
     ```
     (On macOS without GNU coreutils: `shasum -a 256 report-1.html report-2.html`.)
   - Windows (PowerShell):
     ```powershell
     Get-FileHash report-1.html, report-2.html -Algorithm SHA256
     ```
3. **Expected result:** both files have the exact same SHA-256 digest, and `/admin/audit` (`action=report.export`) shows both export events with that identical `content_hash`.

---

## Next Steps

- See [`user-guide.md`](user-guide.md) (Analyst) and [`admin-guide.md`](admin-guide.md) (Admin) for every screen, rejection code and audit entry in detail.
- See [`recovery.md`](recovery.md) for secret protection, key rotation, backup, and restore procedures.
- See [`docs/security/threat-model.md`](../security/threat-model.md) for the STRIDE threat model and manifest trust model.
