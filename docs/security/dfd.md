# EvidenceDesk level-1 data-flow diagram

Session S12 (issue #32). The element IDs on this page (E, P, D, TB, F) are **stable**. The threat model in [`threat-model.md`](threat-model.md) refers to them, so do not renumber them. To add an element, give it the next free number. The layers behind these processes are described in [`architecture.md`](architecture.md).

Status: every process and flow below is implemented on `main` (final review, 2026-11-29).

## Diagram

Rectangles are external entities, rounded boxes are processes and cylinders are data stores. Each dashed box is a trust zone. A flow that leaves one zone for another crosses a trust boundary, and the flow table names it. The dotted arrows F7 and F8 are hand-overs outside the system: no software carries them.

```mermaid
flowchart LR
    subgraph Z_BROWSER["Browser zone (untrusted): TB1 separates it from the server"]
        E1["E1 Admin<br/>(evidence custodian)"]
        E2["E2 Analyst"]
    end

    subgraph Z_LOCAL["Local operator and filesystem zone: TB3"]
        E3["E3 Fixture custodian<br/>(scripts/make_fixtures.py)"]
        E4["E4 Operator CLI<br/>(evidence-desk)"]
    end

    subgraph Z_SERVER["EvidenceDesk server process"]
        P1(["P1 Authentication / RBAC"])
        P2(["P2 Intake validation"])
        P3(["P3 Hash verification"])
        P4(["P4 Parse / normalize"])
        P5(["P5 Rules / scoring"])
        P6(["P6 Report generation"])
    end

    subgraph Z_STORAGE["Storage zone: TB2 separates it from the server"]
        D1[("D1 Uploaded artifacts<br/>var/uploads/")]
        D2[("D2 Case and event records")]
        D3[("D3 Rules and configuration")]
        D4[("D4 Audit log")]
    end

    E2 <-->|F1| P1
    E1 <-->|F2| P1
    E4 -->|F3| P1
    P1 <-->|F4| D2
    D3 -->|F5| P1
    P1 -->|F6| D4
    E3 -.->|F7| E1
    E3 -.->|F8| E2
    P1 -->|F9| P2
    E4 -->|F10| P2
    P2 -->|F11| D2
    P2 -->|F12| D1
    P2 -->|F13| D4
    D2 -->|F14| P3
    D1 -->|F15| P3
    P3 -->|F16| D2
    P3 -->|F17| D4
    P3 -->|F18| P4
    P4 -->|F19| D2
    P4 -->|F20| D1
    P4 -->|F21| P5
    P1 -->|F22| P5
    D3 -->|F23| P5
    P5 -->|F24| D3
    P5 -->|F25| D2
    P5 -->|F26| D4
    E4 -->|F27| D3
    P1 -->|F28| P6
    D2 -->|F29| P6
    D4 -->|F30| P6
    P6 -->|F31| D2
    P6 -->|F32| D4
    P6 -->|F33| E2
    P6 -->|F34| E1

    style Z_BROWSER stroke-dasharray: 6 4
    style Z_LOCAL stroke-dasharray: 6 4
    style Z_SERVER stroke-dasharray: 6 4
    style Z_STORAGE stroke-dasharray: 6 4
```

## External entities

| ID | Entity | Description |
|---|---|---|
| E1 | Admin | Signed-in user with role `admin`. Acts as **evidence custodian**: registers trusted manifests for a case, sets the score threshold and reads the audit log. Manages accounts on `/admin/users` (create, disable, enable, reset password, promote). Sees the case list and case header for every case, but cannot upload evidence, add notes, or view timelines or reports (D-10, D-25). |
| E2 | Analyst | Signed-in user with role `analyst`. Creates cases and, for **their own** cases only, uploads the artifact, re-runs analysis, adds notes and exports the report (D-11, D-25). Any signed-in user (Admin or Analyst) can change their own username and password on `/account`. |
| E3 | Fixture custodian | The trusted preparation step `scripts/make_fixtures.py`. It writes each synthetic artifact and computes its SHA-256 into a manifest under `tests/fixtures/manifests/` (D-34). It never talks to the running app. |
| E4 | Operator CLI | A person with a shell on the host who runs `evidence-desk` (`src/evidence_desk/cli.py`): `init` / `init --rotate-secret`, `init-db`, `create-user`, `disable-user`, `enable-user`, `set-password` and `register-manifest`. This person can also read and write `var/` and `.env` directly. |

## Processes

| ID | Process | What it does | Code |
|---|---|---|---|
| P1 | Authentication / RBAC | Signs users in and out, resolves the session cookie, checks role and case ownership, checks CSRF on every POST and applies the login rate limit. Also owns account management: create, disable, enable, password reset, self-service password and username change, and promote (`services/auth.py`). Disable, reset, password change and promote revoke every session for the target user. Every request from E1 or E2 passes P1 before any other process. Denials return a generic 401, 403, 404 or 429 and are audited. | `services/auth.py`; guards in `api/deps.py` (`require_user`, `require_admin`, `require_analyst`, `load_case_for_owner`, `load_case_for_view`, `require_csrf`); `web/routes/{auth,users}.py`; `core/rate_limit.py`; `web/middleware.py` |
| P2 | Intake validation | Validates every user-supplied input before it is stored: case titles, notes, manifest files, and the artifact upload's extension, size and chosen `manifest_id`. Streams the upload into a size-capped temporary file. | `services/cases.py`, `services/manifests.py`, `services/intake.py` (intake steps 1–3), `services/notes.py`; `web/middleware.py::EvidenceUploadLimitMiddleware` |
| P3 | Hash verification | Computes SHA-256 over the raw uploaded bytes **before anything parses them** and compares it in constant time with the expected digest of the manifest the Analyst chose. On a mismatch it rejects and audits the upload, and the bytes never reach P4 (D-12). | `services/intake.py::IntakeService._spool` (SHA-256 computed while streaming the upload) and the constant-time comparison in `IntakeService._run` |
| P4 | Parse / normalize | Parses artifact format v1, quarantines bad records, converts timestamps to UTC while keeping the original value, removes exact duplicates and stores everything in one transaction (D-09, D-14, D-15, D-17). | `engine/artifact.py`, `engine/timeline.py`, `engine/pipeline.py`; one-transaction persistence in `services/intake.py` |
| P5 | Rules / scoring | Scores the timeline with the active rule versions and the current threshold and stores an explainable result (D-19 to D-23). Also owns the threshold the score is compared with, so the Admin's two-step threshold change runs here (D-24). | `engine/rules.py`, `engine/catalogue.py`, `services/rules.py`, `services/analysis.py` (re-run), `services/settings.py` (confirmed threshold change), `repositories/settings.py` |
| P6 | Report generation | Builds every HTML output from stored data: the deterministic report export (D-33) and the read views that use the same templates and escaping (case list and header, timeline, audit log). | `services/report.py`, `services/timeline.py`, `services/analysis.py` (panel), `web/routes/{cases,reports,admin}.py`, `web/templates/` |

## Data stores

D2, D3 and D4 are tables in the same SQLite file, `var/evidence-desk.sqlite3`. They are separate stores here because they hold different data under different rules.

| ID | Store | Contents | Write rules |
|---|---|---|---|
| D1 | Uploaded artifacts | `var/uploads/.tmp/` (temporary upload files) and `var/uploads/<uuid4>.json` (accepted artifacts), outside `static/`. | Written only by P2 and P4. A temporary file is moved into place only after the database commit, and rejected files are deleted (D-18). Never served over HTTP. |
| D2 | Case and event records | Tables `users`, `sessions`, `cases`, `manifests`, `evidence`, `artifacts`, `events`, `skipped_records`, `field_warnings`, `analysis_results`, `rule_matches`, `notes` and `reports`. | Parameterised SQL in `repositories/` only. Session tokens are stored only as HMAC-SHA256(secret, token) (D-28). Results and notes are append-only (D-23, D-32). |
| D3 | Rules and configuration | Table `rules` (seeded at startup from `engine/rules_catalogue.json`), table `settings` (`score_threshold`), and the secret key `EVIDENCE_DESK_SECRET_KEY` in the environment or the git-ignored `.env` file. | Rule rows are never updated; a change is a new version (D-19). The threshold changes only through the confirmed Admin flow (D-24). `.env` is created with mode 0600 (D-27). |
| D4 | Audit log | Table `audit_events`. | Append-only: `AuditRepository` has no update or delete method, and triggers `audit_events_no_update` and `audit_events_no_delete` abort any change. Metadata passes a per-action allowlist (D-30). |

## Trust boundaries

| ID | Boundary | Between | What crosses it and why it matters |
|---|---|---|---|
| TB1 | Browser ↔ server | E1 and E2 on one side, the server process on the other | Everything from the browser is untrusted: form fields, uploaded files, cookies and headers such as `X-Request-ID`. The server authenticates, authorises, checks CSRF and validates every request here. The app listens on `127.0.0.1:8000` over plain HTTP (see residual risks in the threat model). |
| TB2 | Server ↔ storage | The server process on one side, D1 to D4 on the other | The server writes only through parameterised SQL and the `var/uploads/` paths it generates itself. This boundary protects the integrity of stored evidence, results and the audit log against the application's own bugs. It does not protect against someone who can edit the files directly (TB3). |
| TB3 | Local operator / filesystem | E3 and E4 on one side, the app and its files on the other | Whoever has a shell on the host can run the CLI, read `.env`, copy or edit the SQLite file and write `var/uploads/`. The app cannot enforce anything against this person. It records CLI actions with the actor `cli` and keeps `.env` at 0600. The manifest's trust depends on this zone staying in the custodian's hands. |

## Data flows

| ID | From → To | Data | Boundary | Status |
|---|---|---|---|---|
| F1 | E2 ↔ P1 | Analyst browser traffic. Requests carry the login form (username, password), the `ed_session` cookie, the `ed_csrf` cookie and the matching form token, and the self-service account POSTs (`/account/username`, `/account/password`). Responses set the HttpOnly session cookie and return generic error pages. | TB1 | implemented |
| F2 | E1 ↔ P1 | Admin browser traffic, the same as F1, plus `/admin/users*` (create, disable, enable, password reset, promote). | TB1 | implemented |
| F3 | E4 → P1 | `evidence-desk create-user`, `disable-user`, `enable-user` and `set-password`: username, role, and a password read with `getpass` (never a command-line argument). | TB3 | implemented |
| F4 | P1 ↔ D2 | User lookup by username, Argon2id hash check, and session insert, resolve and revoke by HMAC token hash, including `revoke_all_for_user` on disable, password reset, password change and promote. User-row updates for `is_active`, `password_hash`, `username` and `role`. Also the ownership-filtered case lookup (`repositories/cases.py::find_case`). | TB2 | implemented |
| F5 | D3 → P1 | Secret key loaded from the environment or `.env` at startup. Startup refuses a missing or default key outside `test` (D-27). | TB2 | implemented |
| F6 | P1 → D4 | Audit entries `auth.login`, `auth.logout`, `auth.rate_limited`, `access.denied`, `user.create`, `user.disable`, `user.enable`, `user.password_reset`, `user.password_change`, `user.username_change` and `user.promote`. | TB2 | implemented |
| F7 | E3 ⇢ E1 | The trusted manifest file (`<id>.manifest.json`) handed to the custodian outside the app. | TB3 (off-system) | implemented |
| F8 | E3 ⇢ E2 | The artifact file (`<id>.json`) handed to the Analyst outside the app, on a path separate from F7. | TB3 (off-system) | implemented |
| F9 | P1 → P2 | Authorised input forwarded for validation: case title (Analyst), note body (case owner), manifest file (Admin), and the artifact upload with the chosen `manifest_id` (case owner). | — (in process) | implemented |
| F10 | E4 → P2 | `evidence-desk register-manifest --case <n> <path>`: a local manifest file of at most 64 KiB. | TB3 | implemented |
| F11 | P2 → D2 | New `cases`, `notes` and `manifests` rows. A different digest for an existing (case, filename) is refused with `MANIFEST_CONFLICT`. | TB2 | implemented |
| F12 | P2 → D1 | Upload streamed into `var/uploads/.tmp/`, stopped with `FILE_TOO_LARGE` once it passes 2 MiB. | TB2 | implemented |
| F13 | P2 → D4 | Audit entries `case.create`, `manifest.register`, `note.create`, and `evidence.upload` failures that happen before hashing. | TB2 | implemented |
| F14 | D2 → P3 | `expected_sha256` of the manifest the Analyst chose, looked up by `manifest_id` within the case. Never taken from the request, and never found by the client filename (D-11). | TB2 | implemented |
| F15 | D1 → P3 | Raw bytes of the temporary upload file. | TB2 | implemented |
| F16 | P3 → D2 | `evidence` row with `verification_status='rejected'` on a mismatch. | TB2 | implemented |
| F17 | P3 → D4 | `evidence.upload` audit entry carrying `actual_sha256` and `expected_sha256`. | TB2 | implemented |
| F18 | P3 → P4 | Bytes whose digest matched. A mismatch never produces this flow. | — (in process) | implemented |
| F19 | P4 → D2 | One transaction: the verified `evidence` row, `artifacts`, `events`, `skipped_records`, `field_warnings`, and the case status `reviewing`. | TB2 | implemented |
| F20 | P4 → D1 | After the commit, the temporary file is moved to `var/uploads/<uuid4>.json`. A rejected file is deleted instead. | TB2 | implemented |
| F21 | P4 → P5 | The normalised, deduplicated timeline in memory. | — (in process) | implemented |
| F22 | P1 → P5 | Authorised scoring requests: Analyst re-run (S07); Admin threshold review and confirm with the HMAC-signed confirmation token (S08). | — (in process) | implemented |
| F23 | D3 → P5 | Active rule versions, the current `score_threshold`, and the secret key used to sign and check confirmation tokens. | TB2 | implemented |
| F24 | P5 → D3 | New `score_threshold`, written only after a valid confirmation (D-24). | TB2 | implemented |
| F25 | P5 → D2 | A new `analysis_results` row and its `rule_matches`. Older results are never rewritten (D-23). | TB2 | implemented |
| F26 | P5 → D4 | Audit entries `analysis.run`, `config.threshold.change` and `config.threshold.cancel`. | TB2 | implemented |
| F27 | E4 → D3 | `evidence-desk init` and `init --rotate-secret` write the secret key to `.env`. The operator also controls the `rules_catalogue.json` that ships with the package and is seeded at startup. No app process mediates this. | TB3 | implemented |
| F28 | P1 → P6 | Authorised read and export requests: case list and header, timeline, audit log, report. | — (in process) | implemented |
| F29 | D2 → P6 | Stored case, evidence, events, skipped records, results and notes. | TB2 | implemented |
| F30 | D4 → P6 | Audit rows for the Admin audit view. | TB2 | implemented |
| F31 | P6 → D2 | `reports` row with `content_hash`. | TB2 | implemented |
| F32 | P6 → D4 | Audit entry `report.export` with the hash. | TB2 | implemented |
| F33 | P6 → E2 | Case page, timeline, and the report as an attachment. | TB1 | implemented |
| F34 | P6 → E1 | Case list and case header with manifests for every case, and the audit log. | TB1 | implemented |
