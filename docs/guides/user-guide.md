# User Guide (Analyst)

This guide is for the **Analyst**, the person who creates a case, uploads its browser artifact, reads the triage result and exports the report. The Admin's tasks are in [`admin-guide.md`](admin-guide.md). Installing and starting the app are covered in [`setup.md`](setup.md).

The labels in **bold** are the exact text shown in the app. Every step was checked against the running app after `evidence-desk init`, `init-db` and `seed-demo --generate-passwords`.

> **Synthetic data only.** EvidenceDesk is a coursework tool for synthetic browser artifacts. Never upload real browsing history or personal data.

---

## 1. Signing in

1. Open <http://127.0.0.1:8000>. The landing page says **Browser forensics case manager**. Click **Sign in**.
2. On the page titled **Sign in**, enter your **Username** and **Password**, then click **Sign in**. The eye button beside the password field (**Show password** / **Hide password**) reveals what you typed. The demo Analyst account is `analyst`. Its password is the one you typed or that `seed-demo --generate-passwords` printed.
3. After you sign in, the **Cases** page opens. The header shows **Cases** and **Account** (Admins also see **Users**, **Settings** and **Audit**) and a sign-out icon at the top right, labelled **Sign out**.

Good to know:

- A wrong username or password shows **Invalid username or password.** The message is the same for an unknown user and for a wrong password.
- After **5 failed attempts in 5 minutes** for the same username from the same computer, sign-in is blocked for the rest of that window: **Too many attempts. Please wait and try again.** (`RATE_LIMITED`). A successful sign-in resets the count, and so does an app restart.
- A session lasts **8 hours**. When it ends, the next page shows **Authentication required**. Click **Return home**, then **Sign in** again. A sign-out, a password change, a secret-key rotation or a restore also ends sessions (see [`recovery.md`](recovery.md#3-rotating-the-secret-key)).

---

## 1a. Account settings

Open **Account** in the header to reach **Account settings**.

### Change password

1. Under **Password**, enter **Current password**, **New password** and **Confirm new password** (at least 12 characters).
2. Click **Change password**.

A successful change signs out every session and sends you to the sign-in page with **Your password was changed. Sign in again.** A wrong current password or a mismatched confirmation stays on the page with an error; the password is unchanged.

### Change username

1. Under **Username**, enter the new **Username** and your **Current password**.
2. Click **Save username**.

Success shows **Username updated.** A wrong password is refused. A name that is already taken is refused with a conflict error.

---

## 2. The case list and its filters

The **Cases** page lists **only your own cases**. Another Analyst's cases never appear, and opening one by URL gives the same **Case not found** page as a case that does not exist.

| Column | Meaning |
|---|---|
| **Case** | Case title; click it to open the case. |
| **Status** | Icon (hover for the name): **Open** for a new case, **Reviewing** once evidence has been verified. **Closed** exists as a status, but nothing in the app sets it yet. |
| **Created** | Creation date (UTC). |
| **Manifests** | How many trusted manifests the Admin has registered for the case. `0` means you cannot upload yet (§4). |
| **Decision** | The decision of the **latest** analysis result: **Clear** or **Flagged**, or `—` if nothing has been analysed yet. |

Filters (above the table), applied with **Filter** and cleared with **Reset**:

- **Status**: **Any status**, **Open**, **Reviewing**, **Closed**.
- **Decision**: **Any decision**, **Clear**, **Flagged**. This matches the latest result only, so a case flagged earlier and clear after a re-run (§8) appears under **Clear**.
- **Title contains**: a case-insensitive substring of the title.

If nothing matches, the page shows **No cases match these filters.**

---

## 3. Creating a case

1. On **Cases**, click **New case**. A dialog opens (if JavaScript is off, the **New case** page opens instead).
2. Enter a **Case title**: 1 to 200 printable characters.
3. Click **Create case**.

The case page opens. The header shows the title and **Examiner:** followed by your username. **Case details** lists **Status**, **Case number** (`ED-` followed by 32 hex characters), **Owner**, **Source** (**Synthetic**) and **Created (UTC)**.

Write down the **Case number**: the Admin needs it to register the manifest.

An empty or too-long title shows **Enter a title with 1 to 200 printable characters.** (`INVALID_CASE_TITLE`).

---

## 4. Waiting for the custodian to register the manifest

A new case has no manifest. Its **Trusted manifests** section says **No trusted manifests registered.** and its **Evidence** section says **An Admin must register a trusted manifest before evidence can be uploaded.** You cannot upload until the Admin has registered one. Send the Admin the case number and the artifact's fixture ID (for example `adverse-01-credential-tools`). When it is registered, a row appears under **Trusted manifests** with **Artifact filename**, **Expected SHA-256**, **Schema** and **Registered (UTC)**. You can read these rows but cannot add or change them.

**Why you have to wait (TA condition C2).** The manifest holds the SHA-256 digest that your upload must match. It is created by the trusted fixture-preparation step and registered by the Admin acting as evidence custodian, never by the person who uploads the artifact. This separation of duties means you cannot supply the digest your own file is checked against: the expected value always comes from the stored manifest, never from your upload request or its filename. A match proves only that the uploaded bytes are identical to the bytes the custodian hashed. It does **not** prove who created the data, where it came from, or that it was genuine when it was hashed. If one person held both roles, the check would only detect changes made after the manifest was created. The case page repeats this under **Trusted manifests**. For the full trust model see [`threat-model.md`](../security/threat-model.md).

---

## 5. Uploading evidence

Once a manifest is registered, the **Evidence** section shows the upload form:

1. **Trusted manifest**: choose the manifest by its artifact filename. If the case has several, pick the one prepared for the file you are uploading. The name of your file does not have to match; only the bytes are compared.
2. **Artifact (.json, at most 2 MiB)**: choose the JSON file, for example `tests/fixtures/adverse/adverse-01-credential-tools.json`.
3. Click **Upload and verify**.

The server hashes the bytes **before** it reads them. If the digest matches the chosen manifest, it parses the file, builds the timeline, runs the analysis and stores everything in one step.

### Verified

The page shows **Evidence verified against the manifest and analysed.** and the **Evidence** section shows **Verification**: **Verified against the manifest**. The status changes to **Reviewing**. A case holds **one** verified artifact, and the upload form disappears once it is verified.

### Rejected

Nothing from the file is stored or parsed. The page shows a red message, and the case stays open for another attempt. A rejected upload does **not** use up the case's single evidence slot. Rejections found at the hash or parse stage are also listed under **Rejected attempts** (**Time (UTC)**, **Reason**), which shows the latest 10.

| Code | Message on the page | What it means in plain words |
|---|---|---|
| `HASH_MISMATCH` | The artifact's SHA-256 does not match the chosen manifest. The file was not stored or parsed. | The file is not byte-for-byte the file the custodian hashed: it was changed (even one byte, as in `security-tampered.json`), it is a different file, you chose the wrong manifest, or line endings were converted (see the Windows note in [`setup.md`](setup.md#2-clone-and-install)). |
| `EMPTY_FILE` | The artifact file is empty. | The file has 0 bytes. |
| `FILE_TOO_LARGE` | The artifact must be at most 2 MiB. | The file is larger than 2 MiB. |
| `UNSUPPORTED_FILE_TYPE` | Upload the artifact as a .json file. | The file name does not end in `.json`. |
| `NOT_UTF8` | The artifact file is not valid UTF-8. | The file is binary or uses another text encoding. |
| `INVALID_JSON` | The artifact file is not valid JSON. | The file is cut off or has a syntax error. |
| `INVALID_STRUCTURE` | The artifact structure is invalid. | The JSON is valid, but the top level is not an object, `events` is not a list, or `profile_label` / `source_timezone` is invalid. |
| `UNSUPPORTED_SCHEMA` | The artifact format or schema version is not supported. | `format` is not `evidencedesk.browser-artifact` or `schema_version` is not `"1"`. |
| `TOO_MANY_EVENTS` | The artifact has more than 5,000 events. | The file is over the event limit. |
| `MANIFEST_REQUIRED` | Choose one of this case's registered manifests. | No manifest was chosen, or the chosen one does not belong to this case. |
| `EVIDENCE_ALREADY_VERIFIED` | This case already has verified evidence. | The case already holds its one artifact. Create a new case for another file. |
| `RATE_LIMITED` | Too many attempts. Please wait and try again. | More than **10 upload attempts in 10 minutes**. Every attempt counts, including rejected ones. |

Every attempt, verified or rejected, is written to the audit log with the expected and actual digests, so the Admin can trace it.

---

## 6. Reading the evidence summary

After verification, the **Evidence** section shows:

| Label | Meaning |
|---|---|
| **Original filename**, **Size** | The name your browser sent (display only) and the size in bytes. |
| **Actual SHA-256** / **Expected SHA-256** | The digest the server computed and the digest from the manifest. They are always equal for verified evidence. |
| **Uploaded (UTC)** | When the upload was accepted. |
| **Events** | Events kept on the timeline per type, for example **Visits: 7 · Downloads: 3 · Bookmarks: 3**. Bookmarks are full timeline events, not a side list. |
| **Duplicates removed** | Records that were exact duplicates of an earlier record (same type, same UTC instant, same URL, and the same filename for downloads or folder for bookmarks). The same instant written as `Z`, as an offset or as epoch seconds counts as a duplicate. The first occurrence is kept. |
| **Quarantined records** | Records that could not be used, counted by reason code (for example `NAIVE_TIMESTAMP: 6`), or **None**. They are kept out of the timeline and listed under **Skipped records** (§9). |
| **Field warnings** | Kept events where an optional field (such as `title`, `bytes` or `mime_type`) had the wrong type or was too long. That field is blanked, and the event stays. Shown as `Record 4: bytes (INVALID_OPTIONAL_FIELD)`, or **None**. |

Quarantine reason codes:

| Code | The record was skipped because… |
|---|---|
| `INVALID_RECORD` | it is not a JSON object. |
| `MISSING_TYPE` / `UNKNOWN_EVENT_TYPE` | `type` is missing, or is not a visit, download or bookmark alias (`history`, `downloads` and `favorite` are accepted, for example). |
| `MISSING_TIMESTAMP` / `INVALID_TIMESTAMP` | `timestamp` is missing, or is not an ISO-8601 time or integer epoch seconds. |
| `NAIVE_TIMESTAMP` | the time has no timezone and the file has no `source_timezone`. The app never guesses a timezone. |
| `TIMESTAMP_OUT_OF_RANGE` | the time is before 2000-01-01 or after 2100-01-01 (UTC). |
| `MISSING_URL` / `INVALID_URL` | `url` is missing, blank, not a string or longer than 2,048 characters. |

The note under the summary repeats the limit of the check: **The hash match shows only that these bytes are identical to the bytes the custodian hashed.**

---

## 7. The analysis panel

The analysis runs automatically after a verified upload. The **Analysis** section shows the **latest** result:

| Label | Meaning |
|---|---|
| **Triage score** | The sum of the weights of the distinct rules that matched at least one event. A rule counts once, however many events it matches. |
| **Threshold** | The threshold **this result was evaluated with**. The Admin sets it (default 5). |
| **Decision** | **Flagged** if score ≥ threshold, otherwise **Clear**. |
| **Evaluated (UTC)** | When the result was computed. |
| **Recommended action** | Flagged: "Review the matched evidence below and record findings in case notes before drawing conclusions." Clear: "No rule reached the threshold. Spot-check the timeline; a clear result is not proof of benign activity." |

Below these is the disclaimer, which appears wherever a score appears (here and in the report):

> The triage score is an explainable review indicator based on keyword rules. It is not proof of malicious activity or user intent.

A score is only a pointer to evidence worth reading. Keyword rules can over-match (for example `.bat` inside `.batch`) and can miss activity that uses other words. Record your own conclusions in notes (§10).

**Matched rules** lists one entry per matching rule, in the form `R-CRED · Credential theft tooling v1 matched mimikatz, lazagne in 3 event(s) (+5)`. Under each is a table of the events it matched (**Time (UTC)**, **Type**, **URL**, **Title / filename**). If nothing matched, it says **No configured rules matched.**

The rule catalogue (version 1):

| Code | Name | Weight |
|---|---|---|
| `R-CRED` | Credential theft tooling | +5 |
| `R-ANTI` | Anti-forensics activity | +4 |
| `R-EXPL` | Exploit or leak forum | +4 |
| `R-EXEC` | Executable or script download (downloads only) | +3 |
| `R-EXFIL` | File-sharing or paste site | +3 |
| `R-ANON` | Anonymisation service | +2 |

---

## 8. Re-running after a threshold change, and the result history

A threshold change by the Admin **does not change existing results**. After the change, your case still shows the old result with the old threshold until you re-run it.

1. Open the case and click **Re-run analysis** in the **Analysis** section (it appears only when the case has verified evidence).
2. The page reloads at the analysis panel with a **new** result that uses the current threshold.

Older results are never rewritten. **Results history** lists every run, newest first, with **Evaluated (UTC)**, **Run by**, **Threshold**, **Triage score** and **Decision**.

Example from the demo (`adverse-04-threshold-boundary`): the first result is score **5**, threshold **5**, **Flagged**. After the Admin confirms threshold **6** and you click **Re-run analysis**, the new result is score **5**, threshold **6**, **Clear**, and the history keeps both rows. The case list's **Decision** column follows the latest row.

Re-running a case with no verified evidence (for example through an old link) shows **Upload and verify evidence before running the analysis.** (`EVIDENCE_REQUIRED`).

---

## 9. The timeline

Click **View timeline** in the **Analysis** section. The **Timeline** page lists every kept event of all three types in one UTC order:

| Column | Meaning |
|---|---|
| **Time (UTC)** | The normalised time. |
| **Original time** | The value exactly as it appeared in the file (ISO text with its offset, or epoch seconds). |
| **Type** | **Visit**, **Download** or **Bookmark**. |
| **URL** | The full URL. Long values are cut short; click them to expand. |
| **Title / filename / folder** | Whichever of these the event has. |
| **Match** | **Matched** if the latest analysis result matched this event, otherwise `—`. |

Filters, applied with **Filter** and cleared with **Reset**:

- **Type**: **All types**, **Visit**, **Download**, **Bookmark**.
- **Search events**: a case-insensitive substring of the URL, title, filename or folder (at most 200 characters).
- **From (UTC)** / **To (UTC)**: an inclusive date range in UTC.
- **Matched events only**: show only events the latest result matched.

Invalid filter values are ignored with a notice (for example **Invalid start date was ignored. Use YYYY-MM-DD (UTC).**). The page never fails because of them.

**Paging.** The timeline shows **100 events per page**. When there is more than one page, **Previous**, **Page X of Y** and **Next** appear below the table, and the filters are kept between pages.

**Skipped records** (below the table) lists every record that is not on the timeline: **Record index** (0-based position in the file), **Source record ID** (the record's `record_id`, if it had a valid one), **Reason** (a quarantine code from §6, or `DUPLICATE`) and **Duplicate of index** (for duplicates, the record that was kept). **Field warnings** lists **Record index**, **Field** and **Reason** for kept events with a blanked optional field. Both sections say **No skipped records.** / **No field warnings.** when empty.

Click the back arrow (**Back to case**) to return.

---

## 10. Notes

The **Notes** section on the case page holds your findings.

1. Type in **Add a note**: plain text, **up to 2,000 characters**. Line breaks are kept.
2. Click **Add note**.

Notes are **append-only**: as the hint says, **Notes cannot be edited or deleted.** Each note shows its author and UTC time, oldest first. A note is shown exactly as typed (HTML is not rendered). An empty note, a note over 2,000 characters, or one containing control characters shows **Enter a note of 1 to 2,000 characters of plain text.** (`INVALID_NOTE`), and your text stays in the box so you can fix it.

The audit log records that a note was added and its length, but never its text.

---

## 11. Exporting the report

The **Report** section appears on every case. Before evidence is verified it only says that you must upload and verify evidence first.

1. Click **Export report (HTML)**. The browser downloads `<case number>-report.html`.
2. Open the file in any browser. It is a single self-contained page with no scripts or external files, with sections **2. Evidence**, **3. Summary Counts**, **4. Triage Decision** (including the recommended action and disclaimer), **5. Matched Rules**, **6. Full Timeline**, **7. Case Notes** and **8. Skipped Records**.
3. **To save it as PDF:** in the browser, choose **Print** (`Ctrl+P` / `Cmd+P`), then choose **Save as PDF** (Chrome/Edge) or **Microsoft Print to PDF** (Windows) as the printer.

The report uses the **latest** analysis result, and it contains no export time or exporter name, so it is **deterministic**.

**Checking that two exports are identical:**

1. Export the report twice without adding a note or re-running the analysis in between. Rename the files `report-1.html` and `report-2.html` (browsers may add `(1)` to the second download).
2. Compare their SHA-256 digests:
   - Linux: `sha256sum report-1.html report-2.html`
   - macOS: `shasum -a 256 report-1.html report-2.html`
   - Windows (PowerShell): `Get-FileHash report-1.html, report-2.html -Algorithm SHA256`
3. The two digests are equal. The Admin can see both exports in the audit log as `report.export` with the same `content_hash`.

Adding a note or re-running the analysis changes the report, so the next export has a different digest. That is expected.

Exporting a case with no verified evidence (for example through an old link) shows **Upload verified evidence and run analysis before exporting a report.** (`EVIDENCE_REQUIRED`).

---

## 12. Troubleshooting

On an error page, the message is shown with **Request failed (status)** and a **Return home** button. Form errors appear in red above the form. The code is what the Admin sees in the audit log, so quote it when you ask for help.

| Code (status) | What you see | What to do |
|---|---|---|
| `AUTH_REQUIRED` (401) | **Authentication required** | Your session ended (8 hours, sign-out, key rotation or restore). Click **Return home**, then **Sign in**. |
| `FORBIDDEN` (403) | **You do not have permission to perform this action** | You opened an Admin page (`/admin/...`). Analysts cannot use these; ask an Admin. The attempt is audited as `access.denied`. |
| `CSRF_FAILED` (403) | **CSRF validation failed** | The form was stale (opened before you signed in again, or cookies were cleared). Reload the page and submit again. |
| `NOT_FOUND` (404) | **Case not found** | The case number is wrong, or the case belongs to another Analyst. Both look the same on purpose. Use the **Cases** list. |
| `VALIDATION_FAILED` (400) | **The request could not be validated.** | A form field was missing or malformed. Go back, reload the page and try again. |
| `INVALID_CASE_TITLE` (422) | **Enter a title with 1 to 200 printable characters.** | Shorten the title or fix it. |
| `MANIFEST_REQUIRED` (422) | **Choose one of this case's registered manifests.** | Pick a manifest in **Trusted manifest**. If there is none, ask the Admin to register one (§4). |
| `HASH_MISMATCH` (422) | **The artifact's SHA-256 does not match the chosen manifest. …** | Check that you chose the right manifest and the right, unmodified file. On Windows, check line endings ([`setup.md`](setup.md#2-clone-and-install)). Do not edit the file. If you believe it is genuine, ask the custodian. |
| `EMPTY_FILE`, `NOT_UTF8`, `INVALID_JSON`, `INVALID_STRUCTURE`, `UNSUPPORTED_SCHEMA`, `TOO_MANY_EVENTS` (422) | See §5 | The file itself is unusable. Get a correct artifact and a manifest for it from the custodian. |
| `FILE_TOO_LARGE` (413) | **The artifact must be at most 2 MiB.** | Only files up to 2 MiB are accepted. |
| `UNSUPPORTED_FILE_TYPE` (415) | **Upload the artifact as a .json file.** | Choose the `.json` file. |
| `EVIDENCE_ALREADY_VERIFIED` (409) | **This case already has verified evidence.** | One artifact per case. Create a new case for another artifact. |
| `EVIDENCE_REQUIRED` (422) | **Upload and verify evidence before running the analysis.** / **Upload verified evidence and run analysis before exporting a report.** | Upload and verify evidence first (§5). |
| `INVALID_NOTE` (422) | **Enter a note of 1 to 2,000 characters of plain text.** | Shorten the note or remove control characters. |
| `RATE_LIMITED` (429) | **Too many attempts. Please wait and try again.** | Sign-in: wait 5 minutes. Upload: wait up to 10 minutes. |
| `INTERNAL_ERROR` (500) | **An unexpected error occurred.** | Nothing about the error is shown on purpose. Try again. If it repeats, tell the operator the time it happened; the server log holds the request ID. |

The Admin-only codes (`MANIFEST_CONFLICT`, `INVALID_MANIFEST`, `INVALID_MANIFEST_FILENAME`, `INVALID_THRESHOLD`, `CONFIRMATION_EXPIRED`, `STALE_CONFIRMATION`) are explained in [`admin-guide.md`](admin-guide.md#7-troubleshooting).
