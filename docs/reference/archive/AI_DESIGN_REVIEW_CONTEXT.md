# EvidenceDesk — Consolidated Context for AI Design Review

> **Purpose:** This is a self-contained briefing for an AI reviewer. It consolidates the assignment, scoped plans, context pack, proposed design, repository state, and known documentation conflicts. The reviewer should be able to critique the design without reading the other files.
>
> **Generated:** 2026-11-28
> **Project:** EvidenceDesk — Browser Forensics Case Manager
> **Assignment:** Class 2, Group 12 — Digital Forensics
> **Repository:** `github.com/abdulahshoaib/evidence-desk`

---

## 0. Instructions for the reviewing AI

Act as a senior application-security architect, Python/FastAPI engineer, and technical reviewer.

Review the **design**, not just the prose. Your job is to determine whether this project can be built from these documents without inventing contracts, and to identify the highest-risk flaws before implementation.

### Review goals

1. Decide whether the documentation is **implementation-ready**.
2. Find **security, correctness, scope, and testability** problems.
3. Reconcile the conflicting designs into **one recommended baseline**.
4. Propose concrete improvements: schemas, boundaries, controls, tests, and documentation changes.
5. Flag anything that would fail the assignment's acceptance criteria or mandatory tests.

### Rules for the review

- Do **not** silently invent requirements. If a contract is unresolved, propose options with trade-offs and mark it **Decision required**.
- Treat the project as a **local, synthetic-data-only MVP**, not a production forensic platform.
- Do **not** expand scope. The assignment explicitly cuts breadth in favour of depth.
- Distinguish **implemented**, **decided**, **proposed**, and **conflicting** items.
- Prioritise findings by risk and effort. A short list of real blockers is more useful than a long list of style opinions.
- When recommending a change, state which requirement, test, or security objective it protects.

### Required output format

1. **Verdict** — Ready / Ready with changes / Not ready, with a one-paragraph justification.
2. **Top findings** — table: severity, location, problem, impact, recommended fix.
3. **Reconciled design** — one recommended stack, input format, trust model, scoring model, data model, and API shape.
4. **Data model / DDL sketch** — tables, keys, constraints, indexes, audit immutability.
5. **Security review** — threat-model gaps, auth/session/CSRF/upload/audit issues, concrete mitigations.
6. **Test and fixture plan** — mapping to T1–T6, T-final, confirmation, and acceptance metrics.
7. **Documentation cleanup** — what to delete, merge, or rewrite, and which decisions need an ADR.
8. **Execution order** — what to fix before writing feature code, then a realistic 1-week sequence.
9. **Open decisions** — numbered, with recommended default and owner.

### Severity definitions

| Severity | Meaning |
|---|---|
| **Blocker** | Must be resolved before implementation; otherwise work will be thrown away or a mandatory test cannot pass. |
| **High** | Security or requirement risk; resolve before the relevant feature is built. |
| **Medium** | Design weakness or ambiguity; resolve during the current phase. |
| **Low** | Documentation or polish issue. |

---

## 1. Project at a glance

| Item | Summary |
|---|---|
| **Name** | EvidenceDesk: Browser Forensics Case Manager |
| **Domain** | Digital forensics / security engineering coursework |
| **Purpose** | Turn controlled, synthetic browser artifacts into an explainable, reproducible case result. |
| **Users** | **Admin:** configuration, threshold/rule changes, audit review. **Analyst:** intake, analysis, notes, reports. The optional Viewer role was cut by the scoped plan. |
| **Deployment** | Local demonstration on an ordinary laptop; no production hosting. |
| **Data** | Synthetic only; instructor-approved, sanitized fixtures. No real personal browsing data. |
| **Deliverable** | A functioning local web application, fixtures, threat model, tests, setup guide, and 10–15 minute demo — not a mock-up. |
| **Current phase** | Python scaffold implemented: app factory, layered packages, SQLite migrations, auth/RBAC/CSRF, append-only audit, engine primitives, tests, and CI. Feature slices for intake, parsing, timeline UI, and reports are not yet implemented. |
| **Core constraint** | Every score, warning, verification result, and denial must be explainable and reproducible. |

**One-paragraph description:** An analyst signs in, creates a case, uploads a synthetic browser-artifact package and its trusted manifest, and the server validates the upload and compares its SHA-256 digest with the expected digest. Valid artifacts are parsed into history, download, and bookmark events, normalized to UTC, merged into one chronological timeline with documented deduplication, and evaluated by explainable weighted keyword rules. The analyst reviews the evidence, adds notes, and generates a deterministic HTML report. Admins can change the global threshold with explicit confirmation and review an append-only audit log. Every protected action is authorized on the server, and denials/failures are audited.

---

## 2. Repository state at review time

The repository now contains a **Python/FastAPI scaffold**, not a feature-complete application.

```text
.
├── pyproject.toml                     # uv, Ruff, mypy, pytest, coverage
├── Makefile                           # install, run, test, lint, typecheck, check
├── .github/workflows/ci.yml           # uv sync, Ruff, mypy, pytest + coverage
├── src/evidence_desk/
│   ├── main.py                        # FastAPI app factory + lifespan
│   ├── cli.py                         # init-db and create-user
│   ├── core/                          # config, errors, logging, security, UTC time
│   ├── db/                            # connection manager + versioned SQL migrations
│   ├── repositories/                  # users, sessions, append-only audit
│   ├── services/                      # auth/session/audit transaction boundaries
│   ├── engine/                        # hashing, manifest, timeline, rules, parser contract
│   ├── api/                           # dependencies, health, identity routes
│   └── web/                           # pages, middleware, templates, static assets
├── tests/                             # shell, auth/RBAC, engine, database, config
└── docs/                              # context pack, reference material, review brief
```

**What exists:** working ASGI app factory; health endpoint; server-rendered landing/login/dashboard; Admin audit view; Argon2id passwords; server-side sessions with hashed tokens; double-submit CSRF; Admin/Analyst RBAC; append-only audit table with SQLite triggers; versioned schema for cases, manifests, evidence, artifacts, events, notes, rules, results, reports, settings; engine primitives for SHA-256, manifest validation, timestamp normalization, deduplication, and weighted rules; 28 passing tests; Ruff, mypy, and CI.

**What does not exist:** the synthetic-format parser, upload/hash intake flow, case CRUD, timeline persistence/UI, rules administration UI, notes UI, deterministic report renderer, fixture corpus, threat-model diagrams, and rate limiting.

**Implication:** The stack question is closed. Remaining review attention should go to the unresolved contracts (input format, manifest provisioning, dedup key, rules semantics, report determinism) and the security/feature slices that depend on them.

---

## 3. Document set and authority order

| Document | Role | Status |
|---|---|---|
| `docs/reference/RequirementDoc.md` | Full assignment brief | Authoritative source |
| `docs/reference/evidencedesk_case_manager_specification.md` | Three-page assignment specification | Authoritative source |
| `docs/reference/RequirmentDoc_short.md` | Condensed assignment brief | Derived summary |
| `docs/reference/EvidenceDesk_3Week_Scoped_Plan.pdf` | Compressed 3-week scoped plan | Approved scope candidate |
| `docs/reference/EvidenceDesk_5Week_Scoped_Plan.pdf` | 5-week scoped plan | Approved scope candidate |
| `docs/EvidenceDesk_Project_Context/*` | Context pack translating the brief and scoped plan | Derived guidance; mostly aligned with the scoped plans |
| `docs/reference/archive/evidencedesk_case_manager_specification_plain_go.md` | Archived plain-English **Go + Chrome/Firefox SQLite** design | Superseded; retained for history only |
| `docs/README.md` | Index of the documentation | Navigation only |

### Authority rule

1. Assignment brief and scoped plans define requirements.
2. Context pack translates them into working guidance.
3. The archived Go design is historical only and must not drive implementation.
4. Code is evidence of what was actually built, not permission to change scope.
5. Any material change must be recorded in `DECISIONS_AND_OPEN_QUESTIONS.md` using the change-record template.

### Important caveat

The **3-week and 5-week scoped plans contain the same functional scope**, but the project has not recorded which schedule is active. The team must choose one before planning work.

---

## 4. Problem, users, and objectives

### Objectives (unchanged from the brief)

1. Produce a complete input-to-result workflow.
2. Make every warning, score, decision, and verification result explainable.
3. Protect stored data, credentials, sessions, uploads, and logs according to a threat model.
4. Measure effectiveness with repeatable positive, negative, edge-case, and misuse tests.

### Users

| Role | Permissions | Notes |
|---|---|---|
| **Admin** | Configure threshold/rules, review audit log, manage users if implemented | High-impact changes require explicit confirmation, server-side Admin check, and CSRF check. |
| **Analyst** | Create cases, upload artifacts, run analysis, view timeline, filter, add notes, generate/export reports | Cannot change Admin configuration. |
| **Viewer** | Read-only access to approved results | **Optional and cut** by the scoped plan because results are not exposed to end users. |

Authorization must be enforced by the server. Hiding a UI control is not authorization.

---

## 5. Functional requirements

The scoped plan is the authoritative implementation shape.

| ID | Requirement | Scoped implementation | Proof |
|---|---|---|---|
| **FR-1** | Case intake | Authenticated upload of **one synthetic JSON/CSV format plus manifest**; server-side validation of type, size, and schema; server-generated IDs. | T-final, T5 |
| **FR-2** | Hash verification | SHA-256 of each artifact compared with the manifest; mismatch rejects the file and records the evidence. | T4 |
| **FR-3** | Parsing | Parse history, downloads, and bookmarks as event types; bookmarks use `added_at` as the timestamp. | T2, T3, bookmark fixtures |
| **FR-4** | Unified timeline | Normalize timestamps to UTC, merge chronologically, deduplicate on `(timestamp, url, event_type)`. | T1, T2, T3 |
| **FR-5** | Keyword filters | Rules table with name, version, weight, keywords. Score = sum of matched weights, compared with an admin-editable threshold. Store matched rules, threshold, and reasons per result. | Adverse vs normal fixtures |
| **FR-6** | Notes | Plain-text analyst note attached to a **case record**; validated, length-limited, audited. | Unit test |
| **FR-7** | Report generation | Deterministic HTML report: same input and configuration produce the same bytes. Includes decision, explanation, and evidence links. | T6 |

### Cross-cutting requirements

- Validate all untrusted input server-side.
- Generate identifiers server-side.
- Use parameterized database queries.
- Return stable, safe error codes; never expose stack traces.
- Enforce Admin/Analyst roles on every protected action.
- Apply CSRF protection to state-changing cookie-authenticated requests.
- Redact secrets and unnecessary personal data from logs and errors.
- Persist rule names/versions, threshold, score, and reasons so decisions are reproducible.
- Link every report claim to a test, screenshot, log excerpt, or measurement.

### Dashboard / evidence view

Show case status, triage score where relevant, matched evidence/reasons, recommended analyst action, case history, and basic search/filters. No charts or advanced analytics.

---

## 6. Scope boundaries and non-negotiables

### In scope

Responsive server-rendered web UI; local API; SQLite persistence; security engine; evidence view; exportable HTML report; authentication; RBAC; audit log; rate limiting; secret redaction; fixtures and tests.

### Out of scope

Production hosting, paid services, native mobile apps, real-world attack deployment, unapproved external targets.

### Explicitly cut by the scoped plan

Restricted Viewer role, Docker (optional), dedicated PDF export (browser print is acceptable), charts, hash-chained logs, React/SPA, **multi-browser/real Chrome/Firefox parsing**, formal accessibility audit (semantic HTML and labelled fields remain required).

### Non-negotiables

- All seven functional requirements must be demonstrable.
- History, downloads, **and bookmarks** must be parsed and included in the unified timeline.
- Duplicate handling must cover all three event types.
- Expected SHA-256 digest comes from a **separate trusted manifest**, not recalculated from the submitted artifact.
- Admin threshold changes require explicit confirmation plus server-side Admin and CSRF checks.
- Keep real secrets out of source control and logs.
- Design misuse/security tests before Week 5.
- A triage score is an explainable review indicator, not proof of malicious activity or intent.
- Do not invent schemas, routes, deduplication keys, thresholds, or guarantees without team agreement.
- SQLite append-only triggers are not cryptographic tamper protection; document that limitation.

---

## 7. Architecture

### Required layers

1. **Browser interface** — server-rendered pages for validated input and explainable output.
2. **API/service layer** — authentication, authorization, business rules, safe errors.
3. **Security engine** — independently testable hashing, parsing, timestamp normalization, timeline, deduplication, scoring.
4. **Repository** — SQLite cases, events, notes, configuration, audit events; uploaded-file storage.
5. **Test-fixture layer** — sanitized inputs and expected outcomes.

Security logic must not live only in presentation code.

### Implemented Python/FastAPI mapping

```text
src/evidence_desk/main.py             FastAPI factory, lifespan, middleware wiring
src/evidence_desk/api/                dependencies, health, identity, future case routes
src/evidence_desk/web/                server-rendered routes, templates, static assets, middleware
src/evidence_desk/services/           auth/session/audit transaction boundaries
src/evidence_desk/engine/             hashing, manifest, timestamp, timeline, deduplication, rules
src/evidence_desk/repositories/       users, sessions, append-only audit
src/evidence_desk/db/                 connection management + versioned SQL migrations
src/evidence_desk/core/               config, errors, logging, security, UTC time
tests/                                shell, auth/RBAC, engine, database, config
```

### Request flow

```text
Browser
  │  cookie session + CSRF token
  ▼
HTTP handlers / middleware  ──► authn + RBAC + CSRF + rate limit
  │
  ▼
Service layer  ──► case/evidence workflow, notes, report orchestration
  │
  ├──► Security engine (pure/testable): hash → parse → normalize → dedupe → score
  │
  ▼
Repository  ──► SQLite (cases, events, notes, settings, audit) + uploaded files
  │
  ▼
Deterministic HTML report
```

### Data-flow diagram elements required by the scoped plan

The assignment requires a level-1 DFD with IDs, and every threat must cite a flow or store.

| ID | Element |
|---|---|
| **EE1** | Admin |
| **EE2** | Analyst |
| **EE3** | Artifact source (synthetic fixture / manifest) |
| **P1** | Authentication and RBAC |
| **P2** | Intake validation |
| **P3** | Hash and manifest verification |
| **P4** | Parse and normalize |
| **P5** | Rules and scoring |
| **P6** | Report generation |
| **D1** | Uploaded files |
| **D2** | Case/event records |
| **D3** | Rules/threshold configuration |
| **D4** | Audit log |

Trust boundaries: browser → server, server → storage. These IDs must be used consistently in the threat table.

### Stack decision

**Resolved:** Python 3.12+ with FastAPI, Jinja2, SQLite, `uv`, `pytest`, Ruff, and mypy. The Go skeleton has been removed and the Go design is archived. This matches the scoped plans and the context pack. `pandas` is deliberately omitted until a concrete parsing need justifies it; the current engine uses the standard library.

---

## 8. Data model (implemented baseline, contracts still open)

Migration `src/evidence_desk/db/migrations/0001_initial.sql` now defines the schema. It supports the scaffold's working vertical slice and reserves tables for the unbuilt features. Treat it as the baseline to ratify, not as a frozen contract.

| Table | Implemented shape |
|---|---|
| `schema_migrations` | `version` (PK), `applied_at` |
| `users` | `id`, case-insensitive unique `username`, `password_hash`, `role` (`admin`/`analyst`), `is_active`, timestamps |
| `sessions` | `user_id` FK, unique `token_hash` (64 hex), `created_at`, `expires_at`, `revoked_at`, optional IP/user agent |
| `cases` | unique `case_number`, `title`, `examiner`, `source`, status (`open`/`reviewing`/`closed`), `created_by`, timestamps |
| `manifests` | `case_id`, `artifact_filename`, `expected_sha256` (64 hex), `schema_version`, `metadata_json`, `created_by`, unique `(case_id, artifact_filename)` |
| `evidence` | `case_id`, optional `manifest_id`, original and random stored filenames, size, actual/expected SHA-256, status (`pending`/`verified`/`rejected`), rejection reason |
| `artifacts` | `evidence_id`, `source_format`, kind (`history`/`downloads`/`bookmarks`), `parsed_at` |
| `events` | `case_id`, `artifact_id`, `event_type`, URL, title, `raw_time`, `event_time_utc`, `dedupe_key`, `source_fields_json`, unique `(case_id, dedupe_key)` |
| `notes` | `case_id`, `author_id`, 1–10,000 character body, `created_at` |
| `rules` | unique `(name, version)`, non-negative `weight`, `keywords_json`, `is_enabled`, timestamps |
| `analysis_results` | `case_id`, score, threshold, decision (`clear`/`flagged`), engine version, `evaluated_at` |
| `rule_matches` | analysis result FK, rule identity/version/weight snapshot, matched keywords |
| `reports` | `case_id`, 64-hex content hash, `generated_by`, `generated_at`, content |
| `settings` | key/value with `updated_by`; seeded `score_threshold = 5` |
| `audit_events` | actor snapshot, action, target, result, reason, correlation ID, metadata; append-only triggers |

### What the scaffold added beyond the archived proposal

- `manifests`, `rules`, `analysis_results`, and `rule_matches` tables.
- Explicit foreign keys, `CHECK` constraints, uniqueness rules, and query indexes.
- Seeded `score_threshold` setting.
- Audit `BEFORE UPDATE` and `BEFORE DELETE` triggers that reject mutation.
- A reserved dedupe key per event with a case-scoped uniqueness constraint.
- `verification_status` and `rejection_reason` on evidence.
- Rule version/weight/keyword snapshots on each match for later review.

### Still needs ratification

- Raw artifact retention: whether uploaded bytes are kept, and for how long.
- Manifest provisioning: the table exists, but the trust flow (uploaded vs. protected fixture directory) is undecided.
- `dedupe_key` composition and cross-type duplicate policy.
- `case_number` generation and uniqueness format.
- `artifacts.source_format` vocabulary and whether a browser field is needed.
- Rules semantics: `keywords_json` stores keywords, but matching rules (substring vs. token vs. regex) and OR/AND behaviour are open.
- Report determinism: which fields are hashed and which volatile fields are excluded.
- Note editing/deletion, event/artifact retention, and evidence deletion rules.

### Event model

| Source | `event_type` | URL | Title/name | Time |
|---|---|---|---|---|
| History visit | `visit` | page URL | page title | visit time |
| Download | `download` | download/referrer URL | filename | start time |
| Bookmark | `bookmark` | bookmark URL | bookmark name | date added |

Each event stores the original timestamp and the normalized UTC timestamp so T1 is auditable. The archived Go design proposed storing Chrome epochs (microseconds since 1601) and Firefox epochs (microseconds since 1970); that only makes sense if real SQLite exports are in scope, which the scoped plan excludes. The chosen input format determines the timestamp rules.

### Implemented core event fields

`id`, `case_id`, `artifact_id`, `event_type`, `url`, `title`, `raw_time`, `event_time_utc`, `dedupe_key`, `source_fields_json`, `created_at`.

### Identifiers and storage rules

- All IDs generated server-side.
- Timestamps stored in UTC; raw values preserved.
- Migrations run on startup and are idempotent.
- Parameterized queries only.
- Uploaded filenames are display-only; stored names are random.
- Decide whether raw uploaded bytes are retained. The archived design simultaneously said "Keep: file + hash + parsed events" and "Never keep: ... file contents"; this must be resolved.

---

## 9. Intake, hashing, and the trusted manifest

### The two competing models

| Model | Description | Status |
|---|---|---|
| **A — Trusted manifest** | Operator uploads artifact plus a separate manifest containing the expected SHA-256. Server compares the uploaded bytes to the manifest digest; mismatch rejects the artifact. Manifest is maintained outside the uploaded artifact. | **Required by scoped plan and context pack** |
| **B — Intake baseline** | Server computes SHA-256 at intake and treats that as the baseline. Later verifies against the baseline. Admin may override a mismatch. | Proposed by the archived Go design; **does not satisfy the trusted-manifest requirement** |

**Why Model B is weak:** if the expected digest is derived from the uploaded artifact, an attacker who tampers with the artifact before upload also controls the baseline. T4 ("altered evidence") can be staged, but the check does not establish that the bytes match an independently expected value. The assignment's wording only says "hash verification", but the scoped plan and context pack explicitly require a manifest. Use Model A unless the team formally changes scope.

### Manifest design questions

1. Is the manifest uploaded with the artifact, or selected from a protected server-side fixture directory?
2. How is the manifest bound to the artifact (filename, artifact ID, case ID, fixture ID)?
3. What prevents an attacker from replacing both artifact and manifest before upload?
4. What is the manifest schema and version?
5. What happens on a valid digest but a manifest/artifact identity mismatch?
6. Where is the reference copy protected, and who can change it?

**Recommended direction:** for a meaningful demo, pre-register or select the manifest from a read-only fixture directory, and bind it to a case/fixture ID. If the manifest is uploaded alongside the artifact, document clearly that this only proves byte equality with the supplied manifest, not provenance.

### Upload handling requirements

- Accept one documented synthetic format. The scoped plan says JSON/CSV; the context pack says JSON; the archived Go design says Chrome/Firefox SQLite plus JSON bookmarks. **Choose one and update every document.**
- Validate extension, content type, magic bytes, size, structure, and fields server-side.
- Enforce a size cap (the archived design proposed 25 MB) and row/field limits.
- Parse read-only; never execute content; never trust the client filename.
- Reject malformed input atomically; do not leave half-written cases.
- Record hash-verification result and failure reason.
- Never derive the expected digest from the uploaded artifact during verification.

### Input-format conflict

> Scoped plan: "Authenticated upload of **one synthetic JSON/CSV format plus manifest**."
>
> Scoped-plan limitation: "**one synthetic format rather than real Chrome/Firefox databases**."
>
> Archived Go design: "Allowed: **Chrome/Firefox SQLite exports** (`.sqlite`, `.db`) and JSON bookmark exports."

This is a direct contradiction, not a detail. It changes the parser, fixtures, timestamp handling, upload validation, threat model, and T1/T3/T4.

---

## 10. Timeline, timezone, and deduplication

### Required behavior

- Recognize history, download, and bookmark events.
- Preserve source event type and useful source fields.
- Validate required fields; handle missing/invalid optional fields safely.
- Normalize valid timestamps to UTC and preserve the original timestamp.
- Sort chronologically with deterministic tie-breaking.
- Deduplicate exact duplicates using a documented fingerprint.
- Include all three event types in the unified timeline.
- Count and report removed duplicates.

### Timestamp policy

- If the input is synthetic JSON/CSV: accept ISO-8601 with `Z` or an explicit offset; reject timezone-naive values or require an explicit timezone. Never silently guess.
- If the input is Chrome/Firefox SQLite: convert the browser epoch to UTC; do not guess local time.
- Document invalid-timestamp behavior.
- Store both `raw_time` and `event_time_utc`.

### Deduplication conflicts

| Source | Proposed key |
|---|---|
| Scoped plan | `(timestamp, url, event_type)` |
| Archived Go design | SHA-256 over `case_id`, `type`, `url`, `event_time_utc` (written as a pipe-delimited string in the source) |
| Context pack | Still an open decision; warns that identical URLs alone do not imply duplicates |

The team must decide:

- Exact fields per event type.
- Whether cross-type duplicates are possible.
- Which source record survives a conflict.
- Whether the key includes case ID (it should, to avoid cross-case collisions).
- Whether URL normalization (scheme/host case, trailing slash, fragments) applies before comparison.
- How duplicates are counted and displayed in tests/reports.

A deterministic sort key such as `(event_time_utc, event_type, url, id)` is also needed for report reproducibility.

---

## 11. Rules, scoring, and explainability

### Required model (scoped plan)

- Rules table: name, version, weight, keywords.
- Score = sum of matched weights.
- Compare score with an admin-editable threshold.
- Store matched rules, threshold, score, and reasons per result.
- Admin threshold changes require explicit confirmation, server-side Admin authorization, CSRF validation, before/after audit metadata, and validation of the new value.
- Never display only "unsafe"; state which rule fired and why.

### Competing model (archived Go design)

- Case-insensitive substring match on URL and title.
- Multiple words mean match any (OR), with match counts.
- No regex.
- **No weighted score and no threshold.**

This is another direct conflict. FR-5 and the admin threshold workflow depend on the weighted model. The archived design's simple search can remain as a **timeline filter**, but it cannot replace FR-5.

### Questions the design must answer

- Is a rule's weight applied per rule or per matched keyword?
- Are keywords matched as substrings, whole words, or normalized tokens?
- Which fields are searched (URL, title, filename, source fields)?
- Are keywords within a rule ORed or ANDed?
- What is the threshold range and default?
- What happens when no rules match?
- How are rule versions and engine versions recorded?
- How does a rule change affect historical results? (Recommended: preserve the rule snapshot used for each result.)
- How are false positives/negatives measured against labelled fixtures?

### Explainability record

Persist at minimum: `result_id`, `case_id`, `rule_id`, `rule_name`, `rule_version`, `rule_weight`, `matched_keywords`, `score`, `threshold`, `decision`, `reasons`, `engine_version`, `evaluated_at`.

A triage score is a review indicator, not proof of intent or malicious activity.

---

## 12. Authentication, authorization, and security controls

| Area | Required approach |
|---|---|
| Passwords | Argon2id or bcrypt; never store or log plaintext. |
| Sessions | Random token, store only a hash server-side, expiry, revocation, `HttpOnly`, `SameSite=Lax`, `Secure` where transport permits. |
| CSRF | Token on every state-changing cookie-authenticated request; verify server-side. |
| RBAC | Admin/Analyst enforced on every protected action; generic denial and audit entry. |
| Rate limiting | Login and upload at minimum; return 429 with a stable code and audit entry. In-memory limiter resets on restart; document this. |
| Audit | Append-only interface; SQLite triggers reject UPDATE/DELETE; log login, config change, submission, decision, export, failure, admin action. |
| Secrets | Signing/session key outside source control via environment variable or ignored local config with restricted permissions; provide `.env.example`. |
| Input | Validate type, size, structure, and fields server-side. |
| Errors | Stable error codes; no stack traces or secret leakage; correlation ID per request. |
| Database | Parameterized queries; constraints on user-controlled values. |
| Uploads | Random stored names; read-only parsing; size/row limits; no execution; escape all rendered content. |
| XSS | Auto-escaping templates, CSP header, no unsafe HTML injection. |
| IDOR | Per-object authorization on cases, events, notes, reports, and uploads. |

### Localhost caveat

`Secure` cookies are normally sent only over HTTPS. A local HTTP demo may need a documented development exception or local TLS. Do not claim `Secure` if the demo runs over plain HTTP without addressing this.

### Secret recovery

Document how to create/configure the local signing key without committing it, how to restrict file access, and what happens if it is lost or exposed. Rotating the key invalidates existing signed sessions; do not promise session recovery. Document backup/restore of SQLite data and fixtures separately.

---

## 13. Audit logging

Proposed fields:

`id | actor | role | action | target | result | reason | correlation_id | time_utc`

**Always log:** successful and failed logins, logout, case creation, upload, hash/parse results, every scoring decision, report generation/export, note activity, settings changes with old → new values, user management, every 401/403, failures, and all admin actions.

**Never log:** passwords, session tokens, CSRF tokens, file contents, or unnecessary personal data.

The scoped plan requires SQLite triggers that block `UPDATE` and `DELETE` on audit rows. The archived design weakened this to "the app has no delete path". Use triggers **and** the application-level append-only interface. Document that this is not cryptographic tamper protection.

Open questions: audit retention, log pagination/filtering, time source, correlation-ID generation, and how to redact structured fields without breaking JSON logs.

---

## 14. Report generation

Required properties:

- Deterministic: same input, same rules/threshold, same engine version → same bytes.
- Includes decision, score, threshold, matched rules/reasons, evidence, timeline, notes, and metadata.
- Stable ordering and stable IDs.
- Excludes volatile fields (generation timestamp, random nonce, request IDs) from the hashed content, or records them separately.
- HTML escaped; no secrets or unnecessary personal data.
- Browser print may produce PDF.
- Export/generation is authorized and audited.
- Store the report content hash so T6 can compare two runs.

Reports will use Jinja2 (the scoped-plan choice) with auto-escaping and a deterministic context. The report renderer is not implemented yet.

Open questions: exact report sections, whether notes are included by default, whether the report includes the raw timestamps, how evidence links work in a standalone file, and how rule snapshots are represented.

---

## 15. Proposed API and error contract (unratified)

The archived design proposed JSON endpoints:

```text
POST   /api/login
POST   /api/logout
GET    /api/cases
POST   /api/cases
GET    /api/cases/{id}
POST   /api/cases/{id}/evidence          # upload; no manifest endpoint yet
POST   /api/cases/{id}/verify
POST   /api/cases/{id}/parse
GET    /api/cases/{id}/timeline?keyword=&type=&from=&to=
POST   /api/cases/{id}/notes
POST   /api/cases/{id}/report
GET    /api/cases/{id}/report
GET    /api/admin/audit
PUT    /api/admin/settings
```

Proposed error envelope:

```json
{ "code": "VALIDATION_FAILED", "message": "safe message", "correlation_id": "..." }
```

Proposed codes:

| Code | HTTP |
|---|---|
| `AUTH_REQUIRED` | 401 |
| `FORBIDDEN` / `CSRF_FAILED` | 403 |
| `NOT_FOUND` | 404 |
| `VALIDATION_FAILED` | 400 |
| `UNSUPPORTED_FILE_TYPE` | 415 |
| `UPLOAD_TOO_LARGE` | 413 |
| `HASH_MISMATCH` / `PARSE_FAILED` | 422 |
| `RATE_LIMITED` | 429 |
| `CONFLICT` | 409 |
| `INTERNAL_ERROR` | 500 |

**Gaps:** no manifest upload/selection endpoint, no request/response schemas, no idempotency/repeat-submission semantics, no pagination contract, no CSRF header convention, no versioning, and no explicit authorization matrix per endpoint.

---

## 16. UI and dashboard

Required views:

- Login.
- Case list/dashboard with status and triage score where relevant.
- Case detail with evidence metadata, hash-verification result, and unified timeline.
- Timeline filters: keyword, event type, date range.
- Matched rules/reasons and recommended analyst action.
- Notes editor.
- Report preview/export.
- Admin settings (threshold/rules) with confirmation screen showing current vs proposed value.
- Admin audit log view.

Constraints: server-rendered, semantic HTML, labelled fields, keyboard accessible; no React/SPA, charts, or advanced analytics. Light JavaScript for filters is acceptable.

The UI must not become the security boundary. Every action must be authorized server-side.

---

## 17. Threat model seed

The scoped plan requires at least eight threats, each mapped to a DFD flow/store, with residual risk. The following table is a seed, not a finished threat model.

| # | Threat | Where | Defense | Residual risk |
|---|---|---|---|---|
| 1 | Crafted upload exploits parser or injects SQL | P2/P4 → D1/D2 | Structure probing, parameterized queries, size/row limits | Parser bugs; add fuzz/malformed fixtures |
| 2 | Oversized upload exhausts CPU/disk | P2 → D1 | 25 MB cap, row limits, reject early | Slow but legal files |
| 3 | Path traversal via uploaded filename | P2 → D1 | Server-generated stored names; display-only client name | Low |
| 4 | Stolen/reused session cookie | P1 → D2 | HttpOnly/SameSite, expiry, rotation, revocation | Valid until expiry |
| 5 | CSRF on state-changing requests | Browser → P1/P5 | CSRF token + SameSite | Token theft via XSS |
| 6 | IDOR on case/event/report IDs | P1/P6 → D2 | Per-object authorization, generic 404/403 | Auth bugs; covered by T5 |
| 7 | Stored XSS in page titles/notes | P6 → Browser | Auto-escaping, CSP | Low |
| 8 | Password brute force | EE1/EE2 → P1 | Argon2id/bcrypt, rate limit, lockout | Weak passwords |
| 9 | Audit log tampering | D4 | Insert-only app interface + SQLite triggers | Root-level rewrite; documented limitation |
| 10 | Secret leakage via errors/logs | P1/P6 → logs | Generic errors, correlation IDs, redaction | Misconfiguration |
| 11 | Artifact/manifest substitution before upload | P3 → D1/D3 | Protected manifest provisioning, binding, audit | If both are attacker-controlled, provenance is not established |
| 12 | Unauthorized threshold/rule change | P5 → D3 | Server-side Admin check, CSRF, confirmation, audit | Compromised Admin account |

Missing considerations to review: SQLite-specific parser abuse, zip/decompression bombs if archives are ever accepted, report injection, log injection, denial of service via many cases, session fixation, and unsafe CSV formula injection if CSV is exported.

---

## 18. Testing, fixtures, and acceptance

### Required test cases

| ID | Demonstration |
|---|---|
| **T1** | Mixed-timezone normalization; document timezone-naive behavior. |
| **T2** | Missing/deleted fields across history, downloads, and bookmarks; safe, clear handling. |
| **T3** | Duplicate handling across all three event types. |
| **T4** | Change artifact after manifest creation; reject and record SHA-256 mismatch. |
| **T5** | Analyst cannot perform Admin-only actions; deny and log. |
| **T6** | Generate report twice from unchanged data and compare output hashes. |
| **T-final** | Malformed/oversized input, unauthorized request, repeated submission, safe failure, restart recovery. |
| **Confirmation** | Admin can cancel/confirm a threshold change; confirmed change is audited; Analyst/direct request cannot bypass authorization. |

For every test, record: ID/title, preconditions/fixture, input/action, expected result, actual result, evidence, pass/fail, defect reference.

### Fixtures

| Category | Coverage |
|---|---|
| Normal (3–4) | Valid history, download, and bookmark records; mixed timezone formats. |
| Adverse (3–4) | Seeded rule matches across event types; at least one adverse **bookmark** match. |
| Missing fields | Missing optional and malformed required fields across all three event types. |
| Duplicate | Exact duplicates within and across history, downloads, bookmarks. |
| Security | Tampered artifact, malformed JSON, oversized upload, repeated submission. |

Each fixture should have one expected-outcome file, and one runner should execute them all. Fixtures must be rewritten for the chosen input format; the archived design's Chrome/Firefox tests contradict the one-synthetic-format scope.

### Metrics

- Rule coverage: percentage of defined rules that fire at least once.
- False positives: normal fixtures incorrectly flagged.
- False negatives: seeded adverse fixtures not detected by the intended rules/threshold.
- Decision latency per fixture using the same runner.
- Automated test pass rate: target at least 80%.
- Critical defects: zero unresolved authorization, injection, secret-exposure, or unsafe-file-handling defects.

### Acceptance ambiguity

The brief says "at least 80% of automated tests must pass." This is unusual; teams normally require 100% of committed tests to pass. Clarify whether this means pass rate, coverage, or both. Recommended: 100% of committed tests pass, plus at least 80% line/branch coverage, and report both.

---

## 19. Documentation conflicts and readiness assessment

### Verdict

**The documents are good as scoping and security guidance, but not yet good enough as a build-ready design.**

Strengths:

- The objectives, FRs, scope cuts, non-negotiables, and acceptance tests are clear.
- Security controls are unusually well specified for a coursework project.
- The testing plan covers positive, negative, edge-case, and misuse cases.
- The threat model and limitations are directionally sound.
- The scoped plans explicitly prevent scope creep.

Blockers:

- Three design-critical contradictions remain: input format, hash trust model, and rules/scoring model.
- Mandatory schemas, DDL, rule catalogue, API contracts, manifest format, dedup policy, and report determinism rules are still open.
- The 3-week and 5-week schedules are both present with no active choice.
- The archived Go design is a different product design and must not be treated as current.

**Resolved since the scaffold:** stack (Python/FastAPI), repository layout, SQLite schema/migrations, authentication/RBAC/CSRF, append-only audit enforcement, and report template engine (Jinja2).

### Conflict register

| # | Severity | Conflict | Evidence | Impact | Recommended resolution |
|---|---|---|---|---|---|
| 1 | **Blocker** | Input format: one synthetic JSON/CSV vs Chrome/Firefox SQLite + JSON bookmarks | Scoped plan FR-1 and limitations vs archived Go design "Allowed: Chrome/Firefox SQLite exports..." | Parser, fixtures, timestamp handling, T1/T3/T4, threat model | Adopt one synthetic JSON/CSV + manifest; the Go design is archived. If SQLite is truly wanted, formally change scope and rewrite FR-3/limitations. |
| 2 | **Blocker** | Hash trust: trusted manifest vs intake baseline + admin override | Scoped plan FR-2 vs archived Go design "Hash check against the intake baseline" | T4 may not demonstrate independent integrity; security objective weakened | Adopt manifest-based verification. Define provisioning, binding, and override policy. |
| 3 | **Blocker** | Scoring: weighted rules + threshold vs substring OR filter | Scoped plan FR-5 vs archived Go design "case-insensitive substring... match any (OR)... no weighted score" | FR-5, admin threshold UI, rule coverage/FP/FN metrics | Adopt weighted rules for FR-5. Keep substring search only as a timeline filter. |
| 4 | **Resolved** | Stack: Python/FastAPI/Jinja2 vs Go | Scoped plan "Suggested stack" vs old repo Go and archived plain guide | Architecture, dependencies, templates, tests, docs | Resolved: Python/FastAPI scaffold implemented; Go code removed; Go design archived. |
| 5 | **High** | Schedule: 3-week vs 5-week | Both PDFs exist | Planning, scope cuts, demo date | Choose one and mark the other superseded. |
| 6 | **High** | Dedup key: `(timestamp,url,event_type)` vs SHA-256 including `case_id` vs open | Scoped plan FR-4 vs archived Go design vs context pack | T3, cross-case collisions, report determinism | Ratify one key, including URL normalization and cross-type policy. |
| 7 | **Resolved** | Audit enforcement: SQLite triggers vs app-level only | Scoped plan controls vs archived design "app has no delete path" | Audit integrity claim | Resolved: `BEFORE UPDATE`/`BEFORE DELETE` triggers plus a repository with no mutation methods; tested. |
| 8 | **High** | Raw artifact retention is self-contradictory | Archived design "Keep: file + hash + parsed events" and "Never keep: ... file contents" | Storage, privacy, evidence preservation | Decide retention explicitly; document backup/restore and deletion. |
| 9 | **Partially resolved** | Manifest flow missing from API/data model | `manifests` table now exists, but no provisioning/upload API or trust flow | T4 cannot be implemented cleanly | Schema is in place; ratify provisioning model, binding rules, and API contract. |
| 10 | **Resolved (schema)** | Rules table and result records missing from data model | FR-5 requires rules, scores, matched rules | Explainability and reproducibility impossible | Resolved in schema: `rules`, `analysis_results`, `rule_matches` with version/weight/keyword snapshots. Rule semantics still open. |
| 11 | **Medium** | Roles: Admin/Analyst vs Admin/Analyst/Viewer | Scoped plan cuts Viewer vs archived design includes Viewer | Authorization matrix, tests | Cut Viewer for MVP. |
| 12 | **Medium** | Notes: case-level vs case-or-event | Scoped plan FR-6 vs archived design | Scope and schema | Case-level notes for MVP; event notes are a stretch goal. |
| 13 | **Resolved** | Report templating: Jinja2 vs Go `html/template` | Scoped plan vs archived Go design | Implementation and docs | Resolved: Jinja2 is the report template engine. |
| 14 | **Medium** | "All six functional requirements" vs seven | Assignment specification page 3 | Traceability confusion | Correct to seven. |
| 15 | **Medium** | 80% "automated tests pass" ambiguity | Brief acceptance criteria | False confidence / unclear exit gate | Define pass rate + coverage explicitly; track both. |
| 16 | **Medium** | No DFD element IDs in archived design | Scoped plan requires P1–P6, D1–D4 and threat citations | Threat model not auditable | Adopt the IDs in Section 7. |
| 17 | **Resolved** | `Secure` cookies over local HTTP | Archived design cookie policy | Sessions may not work locally or control may be misleading | Resolved: `session_cookie_secure` defaults to `false` for local development and is configurable for HTTPS deployment. |
| 18 | **Medium** | Dedup/URL normalization unspecified | Context pack open decision | Duplicate counts inconsistent | Define normalization and cross-type semantics. |
| 19 | **Medium** | Report determinism fields unspecified | FR-7/T6 | Two runs may differ | Define hashed content, stable ordering, excluded volatile fields. |
| 20 | **Low** | Duplicate/typo filenames (`RequirmentDoc_short.md`) and overlapping briefs | `docs/reference/` | Drift and confusion | Keep one authoritative brief, archive derived copies, fix names. |

### Open decisions from the context pack (still unresolved)

1. Exact JSON/CSV schema, field names/types, required/optional fields, version, validation limits.
2. Canonical event-type values and supported aliases.
3. Accepted timestamp formats and timezone-naive policy.
4. Deduplication fingerprint per event type and cross-type duplicate policy.
5. Manifest schema and protected fixture-directory convention.
6. Rule catalogue: IDs/names, versions, keywords, weights, expected fixtures.
7. Scoring/threshold semantics, range, validation constraints.
8. Upload limits, accepted extension/content type, safe storage location.
9. API routes, request/response shapes, stable error codes.
10. Ratify the implemented schema baseline and settle the remaining constraints, deletion rules, and audit-event metadata fields.
11. Report determinism: stable fields/timestamps/IDs or exclusions.
12. Database/fixture backup and restore procedure.

Additional decisions discovered in this review:

13. Active schedule (3 or 5 weeks).
14. ~~Go approval and Python-equivalent mapping, or revert to Python.~~ **Resolved:** Python/FastAPI selected, Go removed, Go design archived.
15. Raw-artifact retention and privacy policy.
16. Admin override policy for hash mismatch (if any).
17. Rule-change effect on historical results (snapshot vs re-evaluate).
18. Duplicate-display policy (hide and count vs show grouped).
19. Case-number generation and enumeration resistance.
20. Audit retention and pagination.

---

## 20. Review prompts

Use these questions to structure the design critique.

### Scope and requirements

- Is every FR traceable to an implementation component and a test?
- Does the design accidentally reintroduce cut features (Viewer, real browser databases, charts, PDF generation, React)?
- Is the one-synthetic-format constraint compatible with the demo plan?
- Are bookmarks fully represented in parsing, timeline, dedup, rules, and tests?

### Architecture

- Are the five layers actually separable in Python, or will handlers absorb business logic?
- Which packages are pure and independently testable?
- Where do transactions, idempotency, and failure recovery live?
- Is the proposed data flow complete, including manifest provisioning and uploaded-file storage?

### Data and contracts

- Are the schema, constraints, indexes, and foreign keys sufficient?
- Is the event model normalized enough for all three event types without losing provenance?
- Is the dedup key correct and deterministic?
- Is the rules/results schema reproducible after rule changes?
- Is the API contract complete, including errors, CSRF, idempotency, and pagination?
- Is report determinism achievable with the proposed fields?

### Security

- Does the hash-verification model actually test independent integrity?
- Can an attacker replace both artifact and manifest? What does the demo claim?
- Are all object-level authorization checks covered?
- Are upload parsing and SQLite access sufficiently isolated?
- Are sessions, CSRF, rate limits, and secrets handled safely for a local demo?
- Is the audit log genuinely append-only at the application and database layers?
- Does the threat model cite real DFD elements and include residual risk?
- Are logs and reports free of secrets and unnecessary personal data?

### Testability and delivery

- Can each mandatory test pass with the current design?
- Are fixtures and expected outcomes defined for the chosen input format?
- Are FP/FN/coverage/latency measurements actually computable?
- What must be built before the first end-to-end slice?
- What is the smallest viable order of work for the chosen schedule?

---

## 21. Glossary

- **Artifact** — the uploaded synthetic browser-data file.
- **Manifest** — separate trusted file containing the expected SHA-256 and artifact metadata.
- **Event** — one normalized history visit, download, or bookmark.
- **Unified timeline** — all event types merged chronologically in UTC.
- **Deduplication** — removing exact duplicate events using a documented fingerprint.
- **Rule** — named, versioned keyword rule with a weight.
- **Score** — sum of matched rule weights.
- **Threshold** — admin-configurable score boundary for flagging.
- **RBAC** — role-based access control, enforced server-side.
- **CSRF** — cross-site request forgery; blocked with tokens and SameSite cookies.
- **IDOR** — insecure direct object reference; blocked by per-object authorization.
- **XSS** — cross-site scripting; blocked by escaping and CSP.
- **Append-only** — records can be added but not updated or deleted through the application.
- **Correlation ID** — one ID per request linking user-visible errors to server logs.
- **Deterministic report** — identical input and configuration produce identical report bytes.
- **Synthetic data** — fabricated, instructor-approved data; no real personal information.

---

## 22. Bottom line for the reviewer

The project has a strong requirements and security foundation, but the current documentation set contains **three design-critical contradictions** and several missing contracts. The highest-value review outcome is a single reconciled design that:

1. Chooses **one input format** (the stack is already resolved to Python/FastAPI).
2. Restores the **trusted-manifest** integrity model.
3. Restores **weighted rules + threshold** for FR-5.
4. Ratifies the **dedup key, event schema, rules/results schema, API contract, and report determinism rules**.
5. Makes every mandatory test executable against the chosen format.
6. Records the decisions as ADRs/change records and removes or archives superseded documents.

The Python scaffold and its security baseline now exist, but feature work should not proceed past the vertical slice until those decisions are ratified. Otherwise the parser, manifest flow, and rules engine will diverge from the tests.
