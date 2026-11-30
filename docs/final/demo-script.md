# EvidenceDesk — Timed Live Demo Script (13 Minutes)

Session S14a (GitHub issue #70). Implements the six required demonstrations in [`docs/PLAN.md`](../PLAN.md#5-demo-which-must-work-at-the-end-of-s13) and the "Deliverables and demonstration" specification in `docs/reference/EvidenceDesk_Scoped_Implementation_Plan_APPROVED.pdf` (page 3), tying every step to **FR-1–FR-7** and TA approval conditions **C1–C4** (`docs/reference/APPROVAL_CONDITIONS.md`).

> **Synthetic data only.** Every fixture under `tests/fixtures/` is deterministically generated synthetic browser activity (`scripts/make_fixtures.py`). Never load real browsing data or secrets.

---

## Pre-Demo Checklist (Complete 10 Minutes Before Presenting)

1. **Start from a clean, freshly seeded local instance:**
   ```bash
   # From the repository root (stop any running server first)
   rm -rf var/evidence-desk.sqlite3 var/evidence-desk.sqlite3-* var/uploads
   uv run evidence-desk init
   uv run evidence-desk init-db
   uv run evidence-desk seed-demo --generate-passwords
   ```
   Copy the one-time generated passwords for `admin` and `analyst` into a private scratch pad (never on the shared screen).
   *(Windows PowerShell: use `Remove-Item -Recurse -Force var/evidence-desk.sqlite3*, var/uploads -ErrorAction SilentlyContinue` instead of `rm -rf`.)*
2. **Start the server locally:**
   - macOS / Linux: `make run`
   - Windows (PowerShell): `uv run uvicorn evidence_desk.main:app --reload --host 127.0.0.1 --port 8000`
   - Confirm <http://127.0.0.1:8000/healthz> returns `{"status":"ok",...}`.
3. **Verify the live app automatically with `scripts/demo_check.py`:**
   ```bash
   DEMO_ADMIN_PASSWORD='<admin-password>' DEMO_ANALYST_PASSWORD='<analyst-password>' \
     uv run python scripts/demo_check.py --base-url http://127.0.0.1:8000
   ```
   Confirm all six lines print `PASS` and exit code `0`.
   - **After verification passes, re-seed once more** (step 1 above) and restart the server so the live demo starts with a clean case register, unused seeded cases, and fresh in-memory upload rate-limit counters (10 uploads / 10 min per user).
4. **Prepare two separate browser profiles (or one regular + one private/incognito window):**
   - **Window A (Analyst):** on the split-layout **Sign in** screen at <http://127.0.0.1:8000/login>, sign in as **`analyst`** to land on **Cases** (`/cases`; columns: `Case`, `Status`, `Decision`, `Manifests`; top navigation: **Cases**, **Account**).
   - **Window B (Admin — Evidence Custodian):** sign in at <http://127.0.0.1:8000/login> as **`admin`** to land on **Cases** (`/cases`; columns: `Case`, `Owner`, `Status`, `Manifests`; top navigation: **Cases**, **Admin**, **Account**).
   - Keeping two profiles avoids repeated sign-out/sign-in during the presentation and visibly demonstrates separation of duties (D-10, D-25).
5. **Display & terminal hygiene:**
   - Set browser zoom to **125%** so tables, badges, and SHA-256 prefixes are legible from the back row.
   - Pre-open a terminal at the repo root (font size ≥ 16 pt) for Step 6's SHA-256 comparison (`sha256sum` / `Get-FileHash`), and keep `tests/fixtures/` handy in your OS file picker.
   - Hide `.env` and password notes off-screen.

---

## Timing Overview (13 Minutes Total)

| Window | Duration | Segment | Requirements & Conditions |
|---|---:|---|---|
| 00:00–01:00 | 1.0 min | Introduction & architecture | Objectives, 5-layer design, C1–C4 overview |
| 01:00–03:00 | 2.0 min | Step 1 — Normal case (`normal-01`) | FR-1, FR-2, FR-3, FR-4, FR-5, **C1**, **C2** |
| 03:00–05:00 | 2.0 min | Step 2 — Adverse case (`adverse-01`) | FR-1, FR-2, FR-5, FR-6, **C2** |
| 05:00–07:00 | 2.0 min | Step 3 — Tampered evidence (`security-tampered`) | FR-2, T4, **C2** |
| 07:00–08:30 | 1.5 min | Step 4 — Analyst denied Admin route | Server-side RBAC, T5, D-25 |
| 08:30–10:30 | 2.0 min | Step 5 — Threshold 5 → 6 + re-run (`adverse-04`) | FR-5, **C3**, **C4** |
| 10:30–12:00 | 1.5 min | Step 6 — Deterministic report export (twice) | FR-7, T6, TH-13 |
| 12:00–13:00 | 1.0 min | Close — Limitations, ethics & Q&A | Stated limitations, C1–C4 recap |

---

## 00:00–01:00 — Introduction (1 Minute)

**On screen:** Window A (**Analyst**) on `/cases`, showing the two seeded cases (`Normal profile — student research` and `Adverse profile — threshold boundary`).

**What to say:**
- "EvidenceDesk is a local FastAPI, Jinja2, and SQLite browser-forensics triage tool built for **synthetic** browser artifacts. It preserves all seven functional requirements (**FR-1** through **FR-7**) in a layered architecture: thin routes/templates, a service layer enforcing server-side RBAC and CSRF, a pure forensic engine with no database or network access, and parameterized SQLite repositories with an append-only audit log."
- "We have two separate browser windows open to show separation of duties: **Analyst** investigates cases, uploads artifacts, writes notes, and exports reports; **Admin** acts as the evidence custodian who registers trusted manifests, manages accounts (**Admin** → **Users**), governs the global score threshold (**Admin** → **Analysis settings**), and reviews the **Audit log**. Everything we demo runs locally on `127.0.0.1:8000` with synthetic fixtures."

---

## 01:00–03:00 — Step 1: Normal Case (`normal-01-student`) (2 Minutes)

**Ties to:** **FR-1** (intake validation), **FR-2** (hash verification), **FR-3** (parsing history, downloads, and bookmarks), **FR-4** (unified UTC timeline & deduplication), **FR-5** (weighted rules), **TA Condition C1** (no bookmark fallback — bookmarks are first-class), **TA Condition C2** (manifest registered separately before upload).

### Exact Clicks
1. In **Window A (Analyst)** on `/cases`, click **Normal profile — student research**.
2. Point out the **Trusted manifests** table showing `normal-01-student.json` (already registered by the custodian via `seed-demo`) — notice there is **no** manifest upload form for the Analyst.
3. Under **Evidence**:
   - Confirm **Trusted manifest** is set to `normal-01-student.json`.
   - Click the **Artifact (.json, at most 2 MiB)** file input and select `tests/fixtures/normal/normal-01-student.json`.
   - Click **Upload and verify**.
4. In the **Analysis** panel, click **View timeline**.
5. Point out the **Type** filter (`All types` / `Visit` / `Download` / `Bookmark`) and scroll the timeline table showing visits, downloads, and bookmarks in one UTC-ordered list, then click **Back to case**.

### What to Say
- "Notice the Analyst picks an already-registered manifest by ID (**FR-1**, **C2**); the server never accepts an expected digest from the upload request. Before parsing a single byte, the server streams the file with a 2 MiB cap, computes SHA-256, and compares it in constant time against the manifest (**FR-2**)."
- "Once verified, the pure engine parses visits, downloads, **and bookmarks** (**FR-3**, **C1** — we removed the bookmark fallback completely), normalizes mixed `Z`, offset, and Unix epoch timestamps to UTC while preserving the original value, and deduplicates exact matches (**FR-4**)."
- "With default threshold **5**, no keyword rules trigger (**FR-5**), so the triage score is **0** and the decision is **Clear** — alongside the reminder that a clear result is not proof of benign activity."

### What the Audience Should See
- Green banner: `Evidence verified against the manifest and analysed.`
- **Evidence** section: `Verified against the manifest`, matching `Actual SHA-256` and `Expected SHA-256`, and `Events: Visits: 7 · Downloads: 3 · Bookmarks: 3`, `Duplicates removed: 0`, `Quarantined records: None`.
- **Analysis** section: `Triage score: 0`, `Threshold: 5`, `Decision: Clear`, `No configured rules matched.`, and the triage disclaimer.
- **Timeline** page: all three types (**Visit**, **Download**, **Bookmark**) unified and sorted in D-16 UTC order with both `Time (UTC)` and `Original time`.

### Fallback If Step 1 Fails Live
- *If `normal-01` was already uploaded to the seeded case (409 `This case already has verified evidence.`):* click **Back to cases** → **New case**, enter title `Normal profile — live`, click **Create case**, register `tests/fixtures/manifests/normal-01-student.manifest.json` in **Window B (Admin)**, then upload `normal-01-student.json` in **Window A (Analyst)**.
- *If you see `HASH_MISMATCH` on Windows:* check that `tests/fixtures/` has LF endings (`git checkout -- tests/fixtures` with `core.autocrlf=false`).

---

## 03:00–05:00 — Step 2: Adverse Case (`adverse-01-credential-tools`) (2 Minutes)

**Ties to:** **FR-1**, **FR-2**, **FR-5** (explainable weighted keyword rules with matched evidence), **FR-6** (validated append-only analyst notes), **TA Condition C2** (live Admin-custodian vs. Analyst separation of duties).

### Exact Clicks
1. In **Window A (Analyst)**, click **Cases** → **New case** (opens the **New case** dialog).
2. Enter **Case title**: `Adverse profile — credential tools` and click **Create case**. Note the server-generated `ED-...` **Case number** on the case detail page.
3. Switch to **Window B (Admin)**, click **Cases**, and open **Adverse profile — credential tools** (point out that Admin sees **Case details** and **Trusted manifests** only — no Evidence, Analysis, Notes, or Report sections).
4. Under **Trusted manifests**, click **Register a manifest (.json, at most 64 KiB)**, select `tests/fixtures/manifests/adverse-01-credential-tools.manifest.json`, and click **Register manifest**.
5. Switch back to **Window A (Analyst)** and reload the case page.
6. Under **Evidence**, select `adverse-01-credential-tools.json` in **Trusted manifest**, choose `tests/fixtures/adverse/adverse-01-credential-tools.json` in **Artifact**, and click **Upload and verify**.
7. Scroll through **Analysis** → **Matched rules** (highlighting `R-CRED` and `R-EXEC` and their matched events).
8. *(Quick FR-6 touchpoint — 15 seconds)* Scroll to **Notes**, enter `Verified mimikatz visit and lazagne.exe download for follow-up.` in **Add a note**, and click **Add note**.

### What to Say
- "Here we show the full custodian split (**C2**): the Analyst creates the case, the Admin registers the trusted manifest on their own session, and the Admin cannot see evidence, timeline events, or notes."
- "After upload, **FR-5** scores the case deterministically: each matching rule counts once by weight — **`R-CRED`** (*Credential theft tooling*, +5) and **`R-EXEC`** (*Executable or script download*, +3) give a triage score of **8** against threshold **5**, so the case is **Flagged**."
- "Every score is explainable: the exact rule codes, versions, matched keywords, and matched events (`mimikatz`, `lazagne.exe`) are listed, and the disclaimer makes clear this is a review indicator, not proof of malicious activity or intent."
- "Under **Notes** (**FR-6**), analyst observations are plain-text, length-limited (1–2,000 characters), append-only, autoescaped, and audited by ID and length without ever logging the note body."

### What the Audience Should See
- Admin window shows **Case details** + **Trusted manifests** only, and `Manifest registered.` banner after submitting the manifest.
- Analyst window shows `Triage score: 8`, `Threshold: 5`, `Decision: Flagged`, recommended action, disclaimer, and two **Matched rules** sections:
  - `R-CRED · Credential theft tooling v1 matched mimikatz, lazagne in 3 event(s) (+5)`
  - `R-EXEC · Executable or script download v1 matched .exe in 1 event(s) (+3)`
- **Notes** lists the newly appended note with author `analyst` and UTC timestamp.

### Fallback If Step 2 Fails Live
- *If switching browser windows loses track of the new case number:* in **Window B (Admin)** click **Cases** (sorted newest first — the top row is the new case). Alternatively register via CLI in the terminal:
  `uv run evidence-desk register-manifest --case <CASE_NUMBER> tests/fixtures/manifests/adverse-01-credential-tools.manifest.json`.
- *Keep this case open/noted* — you will export its report in **Step 6**.

---

## 05:00–07:00 — Step 3: Tampered Evidence Rejection (`security-tampered`) (2 Minutes)

**Ties to:** **FR-2** (hash-before-parse rejection, T4), **TA Condition C2** (honest statement of what a SHA-256 check proves and does not prove).

### Exact Clicks
1. In **Window A (Analyst)**, click **Cases** → **New case**, enter **Case title**: `Tampered artifact check`, and click **Create case**.
2. In **Window B (Admin)**, click **Cases**, open **Tampered artifact check**, select `tests/fixtures/manifests/adverse-01-credential-tools.manifest.json`, and click **Register manifest**.
3. In **Window A (Analyst)**, reload the case page. Under **Evidence**, select `adverse-01-credential-tools.json`, choose `tests/fixtures/security/security-tampered.json` (which differs from `adverse-01` by exactly **one byte**), and click **Upload and verify**.
4. Point out the red error alert and the **Rejected attempts** table showing `HASH_MISMATCH`, while the upload form remains available (rejected attempts do not consume the case's verified slot).
5. Switch to **Window B (Admin)**, click **Admin** in the top navigation, then **Audit log** in the Admin sidebar:
   - Set **Action** to `evidence.upload`, **Result** to `Failure`, and click **Filter** (use **Reset** to clear filters afterwards).
   - Click the top `evidence.upload` button to open the **Audit event** detail modal, showing `Reason: HASH_MISMATCH` and `Metadata` containing both `expected_sha256` and `actual_sha256`. Click **Close**.

### What to Say
- "`security-tampered.json` is `adverse-01` with a single byte altered in a URL. Because the server hashes the raw bytes **before** calling the parser (**FR-2**, T4), the tampered file is rejected with HTTP 422 `HASH_MISMATCH`, the temporary file is deleted, and zero events or analysis rows are written."
- "In the append-only **Audit log**, the custodian sees both the expected and actual SHA-256 digests."
- "To answer **TA condition C2** honestly: a SHA-256 match proves **only** that the uploaded bytes are identical to the bytes the custodian hashed when creating the manifest. It does **not** prove who originally created the data, where it came from, or that it was genuine beforehand — and if one person controlled both roles or the SQLite file, it only detects changes made after manifest registration."

### What the Audience Should See
- Alert on the Analyst page: `The artifact's SHA-256 does not match the chosen manifest. The file was not stored or parsed.`
- **Rejected attempts** table shows `HASH_MISMATCH`, and **Analysis** still says `Upload evidence to run the analysis`.
- Admin **Audit event** dialog displays `Action: evidence.upload`, `Result: failure`, `Reason: HASH_MISMATCH`, and JSON metadata with distinct `actual_sha256` and `expected_sha256`.

### Fallback If Step 3 Fails Live
- *If the upload returns `429` (upload rate limit of 10/10 min reached during rehearsal):* explain D-26 (in-memory upload limiter!), restart `make run`, sign back in if needed, and re-submit the upload.
- *If you accidentally uploaded the untampered file:* create one new case, register `adverse-01-credential-tools.manifest.json`, and upload `security-tampered.json`.

---

## 07:00–08:30 — Step 4: Analyst Denied an Admin Route (1.5 Minutes)

**Ties to:** Server-side RBAC (**T5**, D-25), safe errors (D-31), append-only security auditing (D-30).

### Exact Clicks
1. In **Window A (Analyst)**, point out that the top navigation shows only **Cases** and **Account** (no **Admin** link), then type `http://127.0.0.1:8000/admin/settings` directly into the address bar and press Enter.
2. Show the generic **403** error page (no stack trace, no internal details, no role hint) with its **Return home** link.
3. Switch to **Window B (Admin)**, click **Admin** → **Audit log**, set **Action** to `access.denied`, **Result** to `Denied`, click **Filter**, and click the top `access.denied` button to open the **Audit event** dialog. Point out `Actor: analyst`, `Reason: FORBIDDEN`, and `Metadata` (`method`, `path: "/admin/settings"`, `required_role: "admin"`). Click **Close**.
4. *(Optional — 15 seconds)* Click **Users** in the Admin sidebar (`/admin/users`) to show account management: **New user**, the user accounts table (`Username`, `Role`, `Status`, `Created`, `Actions`), and the per-user actions menu (**Disable account** / **Enable account**, **Promote to Admin**, and **Reset password**).

### What to Say
- "Hiding links in templates is never a security control. Every route enforces authorization on the server from the server-side session (**T5**, D-25). When an Analyst requests `/admin/settings` directly, FastAPI's `require_admin` dependency denies it with a generic **403** error page — never a stack trace — and writes an `access.denied` record to the append-only audit log."
- "Every audit entry passes through a strict per-action metadata allowlist (D-30), so passwords, session tokens, cookies, and note bodies can never leak into `audit_events`, and SQLite triggers block any `UPDATE` or `DELETE`."

### What the Audience Should See
- Window A displays a clean **403** page (`You do not have permission to perform this action`).
- Window B **Audit event** modal displays `Actor: analyst`, `Action: access.denied`, `Result: denied`, `Reason: FORBIDDEN`, `Metadata: {"method":"GET","path":"/admin/settings","required_role":"admin"}`.

### Fallback If Step 4 Fails Live
- *If Window A happened to be signed in as `admin` instead of `analyst` (shows **Analysis settings** instead of 403):* click the **Sign out** icon in the top-right, sign in as `analyst`, and navigate to `http://127.0.0.1:8000/admin/settings` again.

---

## 08:30–10:30 — Step 5: Threshold Change With Confirmation & Re-Run (`adverse-04`) (2 Minutes)

**Ties to:** **FR-5** (Admin threshold configuration + immutable analysis history), **TA Condition C3** (explicit two-step server-verified confirmation), **TA Condition C4** (how `EVIDENCE_DESK_SECRET_KEY` signs confirmation tokens and session HMACs, plus rotation/backup/restore).

### Exact Clicks
1. In **Window A (Analyst)**, click **Cases** → open the seeded case **Adverse profile — threshold boundary**.
2. Under **Evidence**, select `adverse-04-threshold-boundary.json`, choose `tests/fixtures/adverse/adverse-04-threshold-boundary.json`, and click **Upload and verify**.
3. Show **Analysis**: `Triage score: 5`, `Threshold: 5`, `Decision: Flagged` (matched `R-EXFIL` +3 and `R-ANON` +2).
4. Switch to **Window B (Admin)** and click **Admin** → **Analysis settings**:
   - Point out `Current value: 5`.
   - Change **Proposed threshold (1–50)** to `6` and click **Review change**.
   - On the **Confirm threshold change** screen, point out `Current: 5`, `Proposed: 6`, and `Expires (UTC)` (5-minute TTL), then click **Confirm change**.
   - Confirm the green status banner `The score threshold was changed.` and `Current value: 6`.
5. Switch to **Window A (Analyst)** on **Adverse profile — threshold boundary** and click **Re-run analysis** in the **Analysis** header.
6. Scroll to **Results history** showing both rows: the new **Clear** result (`Threshold: 6`, `Triage score: 5`) above the preserved original **Flagged** result (`Threshold: 5`, `Triage score: 5`).
7. Switch to **Window B (Admin)**, click **Audit log** in the Admin sidebar, set **Action** to `config.threshold.change`, click **Filter**, and click the top `config.threshold.change` row to show `{"new_value":6,"old_value":5}`. Click **Close**.
8. *(Optional tidy-up after showing the audit row)* Return to **Analysis settings**, propose `5`, click **Review change** → **Confirm change** to restore the default threshold.

### What to Say
- "`adverse-04` sits right on the threshold boundary: `R-EXFIL` (+3) plus `R-ANON` (+2) equals **5**, so at threshold **5** it is **Flagged**."
- "To meet **TA condition C3**, changing the threshold is a server-enforced two-step flow: **Review change** issues an HMAC-SHA256-signed token bound to this Admin's user ID, the old value (`5`), the proposed value (`6`), and a 5-minute expiry. On **Confirm change**, the server rechecks Admin role, CSRF, token signature, expiry, user binding, and compare-and-set staleness."
- "This also ties to **TA condition C4**: `EVIDENCE_DESK_SECRET_KEY` lives in a gitignored `0600` `.env` file created by `evidence-desk init` and has two jobs — HMAC-hashing session tokens and signing these confirmation tokens. Rotating it with `evidence-desk init --rotate-secret` invalidates active sessions and pending confirmations without losing any case data, and `evidence-desk backup` / `restore` provide verified SQLite online backups without ever copying `.env`."
- "Re-running analysis never rewrites history: **Results history** keeps both the original **Flagged** (threshold 5) and new **Clear** (threshold 6) evaluations, and the audit log traces `config.threshold.change` alongside both `analysis.run` events."

### What the Audience Should See
- Initial `adverse-04` result: `Triage score: 5`, `Threshold: 5`, `Decision: Flagged`.
- **Confirm threshold change** review screen with `Current: 5`, `Proposed: 6`, `Expires (UTC)`, and `Confirm change` / `Cancel` buttons.
- After **Re-run analysis**: latest decision flips to `Clear` (`Threshold: 6`), and **Results history** displays two rows (`Threshold 6 / Score 5 / Clear` and `Threshold 5 / Score 5 / Flagged`).
- Admin **Audit log** shows `config.threshold.change` with `{"new_value":6,"old_value":5}`.

### Fallback If Step 5 Fails Live
- *If confirmation says `CONFIRMATION_EXPIRED` (took > 5 minutes on the review page):* click **Back to settings**, enter `6`, click **Review change**, and click **Confirm change** immediately.
- *If `Adverse profile — threshold boundary` already had evidence uploaded before the demo:* create a fresh case, register `adverse-04-threshold-boundary.manifest.json` as Admin, upload `adverse-04-threshold-boundary.json` as Analyst, and continue from sub-step 3.

---

## 10:30–12:00 — Step 6: Deterministic Report Export (1.5 Minutes)

**Ties to:** **FR-7** (deterministic self-contained HTML report; browser Print for PDF), **T6** (repeated exports produce equal SHA-256), **TH-13** (no scripts, no external URLs, Jinja autoescape, no exporter/timestamp/path leakage).

### Exact Clicks
1. In **Window A (Analyst)**, return to **Cases** and open **Adverse profile — credential tools** (from Step 2).
2. Scroll to the **Report** section at the bottom and click **Export report (HTML)** **twice** in a row (save as `report-1.html` and `report-2.html`, or let the browser download `<case_number>-report.html` and `<case_number>-report (1).html`).
3. Switch to your pre-opened terminal and run:
   - macOS / Linux:
     ```bash
     sha256sum ~/Downloads/*-report*.html
     ```
     *(macOS without coreutils: `shasum -a 256 ~/Downloads/*-report*.html`)*
   - Windows (PowerShell):
     ```powershell
     Get-FileHash "$HOME\Downloads\*-report*.html" -Algorithm SHA256 | Format-Table Hash, Path -AutoSize
     ```
4. Open one downloaded `.html` file in a browser tab and quickly scroll through sections **1–8** (`report-format: 1`, Evidence + hash-check statement, Summary counts, Triage Decision + disclaimer, Matched Rules `R-CRED` & `R-EXEC`, Full Timeline in D-16 order, Case Notes, Skipped Records). Briefly note `Ctrl+P` / `Cmd+P` → **Save as PDF**.
5. *(If 15 seconds remain)* Switch to **Window B (Admin)** → **Admin** → **Audit log**, filter **Action** = `report.export`, and point out the two `report.export` rows carrying the same `content_hash`.

### What to Say
- "**FR-7** and **T6** require a deterministic, self-contained HTML report with inline CSS only, no `<script>` tags, and no external URLs — critical because a downloaded file opened from disk has no server CSP header (**TH-13**), so autoescaping and plain-text rendering of URLs are its XSS defence."
- "Because the report is built strictly from stored data with explicit D-16 ordering and `\n` line endings — omitting export timestamp, request ID, exporting username, and file paths — exporting twice produces byte-identical files with the exact same SHA-256 digest."
- "Every export is stored in `reports` and recorded in `audit_events` as `report.export` with its `content_hash`. If an analyst adds a note or re-runs analysis after a threshold change, the hash changes as expected."

### What the Audience Should See
- Terminal prints two identical 64-character SHA-256 digests for the two downloaded report files.
- Downloaded HTML renders cleanly offline with sections 1–8 in contract order, `report-format: 1`, `R-CRED` and `R-EXEC`, the analyst note from Step 2, and the triage disclaimer.
- Admin audit log records two `report.export` events with identical `content_hash`.

### Fallback If Step 6 Fails Live
- *If the browser overwrites the first download or saves to an unexpected folder:* download from the terminal using `scripts/demo_check.py` (Step 6 prints the verified matching SHA-256 prefix) or open **Window B (Admin)** → **Admin** → **Audit log** (`Action: report.export`) to show the two server-computed `content_hash` digests are identical.

---

## 12:00–13:00 — Close: Limitations, Ethics & Q&A (1 Minute)

**On screen:** Downloaded report or **Audit log** summary.

**What to say:**
- "To close, we want to be upfront about EvidenceDesk's documented scope and limitations:"
  1. **Synthetic data only:** "EvidenceDesk handles one documented synthetic JSON artifact format — it does **not** perform live device acquisition or direct multi-browser SQLite extraction, and must never be used with real personal browsing data."
  2. **Rule-based triage, not verdicts:** "Scoring uses transparent, versioned keyword rules rather than AI/ML or malware analysis. Substring matching can over-match, so every score is explicitly framed as an explainable triage indicator — never proof of malicious activity or user intent."
  3. **Local security boundaries:** "Both sliding-window rate limiters (login and upload) live in process memory and reset on restart, and SQLite append-only audit triggers prevent application tampering rather than providing cryptographic tamper-evidence against a privileged local shell user."
  4. **TA conditions addressed:** "Across this demo we covered **C1** (first-class bookmarks on the timeline), **C2** (custodian-separated manifests with honest hash-check scope), **C3** (two-step HMAC-signed threshold confirmation), and **C4** (`0600` `.env` secret protection, rotation, and verified backup/restore)."
- "Thank you — happy to take any questions or re-run any part of the automated verification suite."
