# EvidenceDesk: final report

Proposal 27, Browser Forensics Case Manager. Class 2, Group 12. Session S14 (issue #35).

**How to read this report.** Every claim links to its evidence: a test (file and test name, or a mandatory case ID), a section of [`results.md`](../testing/results.md), a decision ID (D-xx in the [decision log](../EvidenceDesk_Project_Context/DECISIONS_AND_OPEN_QUESTIONS.md)), a contract section, another document or a code path. All measured figures are copied from [`results.md`](../testing/results.md), which `scripts/measure.py` generated on `main` at commit **`b800bb4b085b0d4d2a5b6c3dfac80b1dce5df326`** (run at 2026-11-30T16:12:16Z, Python 3.12.10 / Windows AMD64, no uncommitted changes).

**What this report does not claim.** EvidenceDesk processes **synthetic** artifacts only. Nothing here is a claim of real-world detection accuracy: the detection figures describe a 17-fixture synthetic corpus and nothing else ([`results.md`](../testing/results.md), header note). Nothing here is a claim of forensic authenticity or chain of custody: the SHA-256 check proves byte equality with a registered manifest and no more (D-13, [threat model §4](../security/threat-model.md#4-manifest-trust-model-ta-condition-c2)). A triage score is a review indicator, not proof of malicious activity or intent (D-21, [analysis-and-report.md §3](../contracts/analysis-and-report.md#3-scoring-and-decision)).

Contents: [1 Problem](#1-problem-and-purpose) · [2 Scope](#2-scope) · [3 Roles](#3-users-and-roles) · [4 Architecture](#4-architecture) · [5 FR-1…FR-7](#5-functional-requirements-fr-1-to-fr-7) · [6 Security](#6-security-controls) · [7 Evaluation](#7-evaluation) · [8 TA conditions](#8-ta-conditions-c1c4-and-recommendations-r1r2) · [9 Limitations](#9-limitations) · [10 Reproduce](#10-how-to-reproduce) · [11 Team](#11-team-contributions) · [Appendix](#appendix-documentation-decisions)

---

## 1. Problem and purpose

The brief states the problem: security teams often hold raw data but lack "a small, understandable system that turns it into a defensible decision". The system must accept controlled input, analyse it with an explicit security method, show an explainable result and keep enough evidence for a reviewer to reproduce the decision ([`Assignment_Brief_Proposal_27.pdf`](../reference/Assignment_Brief_Proposal_27.pdf), p. 1).

EvidenceDesk is a local, server-rendered web app for one documented synthetic browser-artifact format ([approved plan](../reference/EvidenceDesk_Scoped_Implementation_Plan_APPROVED.pdf), p. 1; D-01). The workflow ([`PLAN.md` §1](../PLAN.md#1-what-we-are-building)):

1. An Analyst creates a case.
2. The Admin, acting as evidence custodian, registers the trusted manifest for that case (D-10).
3. The Analyst uploads the JSON artifact and chooses one of the case's manifests (D-11).
4. The server hashes the raw bytes and compares them with the manifest before parsing anything (D-12). It then parses visits, downloads and bookmarks into one UTC timeline with exact duplicates removed (D-14 to D-16).
5. The server scores the timeline with versioned keyword rules against the threshold the Admin sets (D-19 to D-23).
6. The Analyst adds notes and exports a deterministic HTML report (D-32, D-33).

Every security-relevant action goes into an append-only audit log ([application.md §4](../contracts/application.md#4-audit-actions-and-metadata-allowlist-d-30)).

The four objectives are unchanged from the brief ([approved plan](../reference/EvidenceDesk_Scoped_Implementation_Plan_APPROVED.pdf), p. 1): a complete input-to-result workflow (§5 below), explainable results (§5, FR-5 and FR-7), protection according to a threat model (§6), and measurement with repeatable positive, negative, edge-case and misuse tests (§7).

## 2. Scope

**The approved plan.** The scope of record is [`EvidenceDesk_Scoped_Implementation_Plan_APPROVED.pdf`](../reference/EvidenceDesk_Scoped_Implementation_Plan_APPROVED.pdf). Course staff approved it on 2026-11-25. They agreed that it keeps all four objectives and all seven functional requirements, and they attached conditions C1–C4 and recommendations R1–R2 ([`APPROVAL_CONDITIONS.md`](../reference/APPROVAL_CONDITIONS.md)). The decision log ranks the documents: the approved PDF first, then the approval conditions, then the decision log, then the contracts ([decision log](../EvidenceDesk_Project_Context/DECISIONS_AND_OPEN_QUESTIONS.md), preamble).

**What was cut, and why.**

| Reduction | Why | Evidence |
|---|---|---|
| One synthetic JSON format. No CSV, no other browser formats, no acquisition from live browser databases. | Required by the approved plan. CSV appeared only in an earlier draft. | D-01; [approved plan](../reference/EvidenceDesk_Scoped_Implementation_Plan_APPROVED.pdf) p. 1; [`artifact-and-manifest.md` §1](../contracts/artifact-and-manifest.md#1-artifact-format-v1) |
| Two roles (Admin, Analyst), no Viewer. | The brief asks for a viewer only "if results are exposed to end users". They are not; reports are downloaded by the owning Analyst. | D-02; brief p. 1 |
| No charts and no advanced analytics. | Out of scope in the approved plan. | D-04; approved plan p. 2, "Dashboard and evidence view" |
| No dedicated PDF generator. Browser print is enough. | The approved plan allows browser print for FR-7. | D-04; approved plan p. 1, FR-7 |
| No rule-editing UI. Rules change only by adding a new catalogue version. User management was added beyond the approved D-04 scope (web `/admin/users` and `/account`, plus CLI disable/enable/set-password); see the [decision-log change record for 2026-11-30](../EvidenceDesk_Project_Context/DECISIONS_AND_OPEN_QUESTIONS.md#change-record). | Versioned rules keep results reproducible. Account maintenance was needed for demos and grading. | D-04 (amended), D-19 |
| No case closing. | Stretch goal only. | D-04 |
| No digital signatures over manifests and no chain of custody. | Out of scope. The trust model states exactly what the hash check proves. | D-13 |
| No pandas and no Pico.css. | Not needed. Styling is the project's own CSS. | D-05 |

**What was not cut.** The approved plan says never to cut hash verification, server-side RBAC, input validation, rate limiting, audit logging, core parsing or tests (approved plan p. 3, "If behind schedule"). All of them are implemented (§5 and §6). The plan's bookmark fallback ("retain parsing/storage and document the limitation") was **removed** instead of used, so bookmarks go through the whole pipeline (D-07, TA condition C1, §8).

**Out of scope**, as listed by the approved plan (p. 1, "Scope boundary"): production hosting, paid services, native mobile, real-world attack deployment, unapproved targets, AI detection, multi-browser support, React/SPA, interactive charts and advanced forensic correlation. The project also adds the exclusions in D-04 and D-13 above.

## 3. Users and roles

There are two roles, enforced on the server for every route (D-02, D-25). The Admin is the **evidence custodian**: they register manifests, set the threshold, read the audit log and manage accounts (create, disable/enable, password reset, promote), but they cannot touch case contents. The Analyst works only on **their own** cases. Any signed-in user can change their own password and username under **Account**. The matrix below summarises [`application.md` §1](../contracts/application.md#1-routes-and-access).

| Action (route) | Anonymous | Analyst, own case | Analyst, someone else's case | Admin |
|---|---|---|---|---|
| Landing page (`GET /`), health (`GET /healthz`) | yes | yes | yes | yes |
| Case list (`GET /cases`) | 401 | own cases only | (not listed) | all cases, header columns only |
| Create a case (`GET /cases/new`, `POST /cases`) | 401 | yes | n/a | **403** |
| Open a case (`GET /cases/{n}`) | 401 | full view | **404** | header and manifests only |
| Register a manifest (`POST /cases/{n}/manifests`) | 401 | **403** | **403** | yes |
| Upload evidence (`POST /cases/{n}/evidence`) | 401 | yes | **404** | **403** |
| Re-run analysis (`POST /cases/{n}/analysis`) | 401 | yes | **404** | **403** |
| Timeline (`GET /cases/{n}/timeline`) | 401 | yes | **404** | **403** |
| Add a note (`POST /cases/{n}/notes`) | 401 | yes | **404** | **403** |
| Export the report (`GET /cases/{n}/report`) | 401 | yes | **404** | **403** |
| Account settings (`/account`, password and username) | 401 | yes | yes | yes |
| Users (`/admin/users*`) | 401 | **403** | **403** | yes |
| Audit log, settings, threshold review and confirm (`/admin/…`) | 401 | **403** | **403** | yes |

- A missing case and another Analyst's case return the **same** generic `404 NOT_FOUND` (no existence leak). An Admin on an owner-only route and an Analyst on an Admin route get a generic `403 FORBIDDEN`. All three are audited as `access.denied` with `required_role` `owner`, `admin` or `analyst` ([`application.md` §1](../contracts/application.md#1-routes-and-access) and [§4](../contracts/application.md#4-audit-actions-and-metadata-allowlist-d-30)).
- An anonymous request to a session-required route gets `401 AUTH_REQUIRED` and is **not** audited, by decision (change record, 2026-11-29; see [§9](#9-limitations)).
- Every POST also requires the CSRF double-submit token (`api/deps.py::require_csrf`).

Evidence: [`tests/security/test_route_matrix.py`](../../tests/security/test_route_matrix.py) `::test_route_role_matrix` checks every installed route against anonymous, owner, other-Analyst and Admin, with one audit row per denial. `::test_matrix_accounts_for_installed_routes` fails if a route is added without a matrix row. Mandatory cases **T5.1** (Analyst denied every Admin route) and **T5.2** (Admin denied every owner route) pass ([`results.md` §2](../testing/results.md#2-mandatory-evaluation-cases-t1-t6-t-final)).

## 4. Architecture

### 4.1 Five layers

The approved plan requires five layers (p. 2, "Required architecture"). The diagram and per-layer description are in [`docs/security/architecture.md`](../security/architecture.md).

| Layer | Code | Rule |
|---|---|---|
| 1. Jinja2 UI | [`src/evidence_desk/web/templates/`](../../src/evidence_desk/web/templates/), [`web/static/`](../../src/evidence_desk/web/static/), [`web/templating.py`](../../src/evidence_desk/web/templating.py) | Autoescaped; no security decision lives here (hiding a button is never the access control, D-25). |
| 2. FastAPI service layer | [`main.py`](../../src/evidence_desk/main.py), [`web/routes/`](../../src/evidence_desk/web/routes/), [`web/middleware.py`](../../src/evidence_desk/web/middleware.py), [`core/rate_limit.py`](../../src/evidence_desk/core/rate_limit.py), [`api/deps.py`](../../src/evidence_desk/api/deps.py), [`services/`](../../src/evidence_desk/services/), [`core/`](../../src/evidence_desk/core/) | Routes stay thin; guards in `api/deps.py`; business rules and transactions in `services/`. |
| 3. Engine | [`src/evidence_desk/engine/`](../../src/evidence_desk/engine/) (`hashing`, `manifest`, `artifact`, `timeline`, `rules`, `catalogue`, `pipeline`) | Pure functions with no DB or HTTP. Enforced by `tests/engine/test_artifact.py::test_artifact_module_is_pure_engine_code` and `tests/engine/test_pipeline.py::test_pipeline_imports_only_engine_and_stdlib`. |
| 4. SQLite repository | [`repositories/`](../../src/evidence_desk/repositories/), [`db/`](../../src/evidence_desk/db/) with migrations `0001_initial.sql` and `0002_analysis_contracts.sql` | Parameterised SQL only; the audit table is append-only through triggers. |
| 5. Synthetic fixtures | [`scripts/make_fixtures.py`](../../scripts/make_fixtures.py), [`tests/fixtures/`](../../tests/fixtures/) | Generated deterministically (D-34); the generator does not import the app (`tests/test_fixture_manifests.py::test_generator_does_not_import_the_application`). |

### 4.2 Level-1 DFD

The level-1 data-flow diagram is in [`docs/security/dfd.md`](../security/dfd.md). It has the elements the approved plan asks for (p. 2, "Diagrams"):

- **Entities:** E1 Admin, E2 Analyst, E3 fixture custodian (the artifact source), E4 operator CLI.
- **Processes:** P1 authentication/RBAC, P2 intake validation, P3 hash verification, P4 parse/normalise, P5 rules/scoring, P6 report generation.
- **Stores:** D1 uploaded artifacts, D2 case and event records, D3 rules and configuration, D4 audit log.
- **Trust boundaries:** TB1 browser ↔ server, TB2 server ↔ storage, TB3 local operator/filesystem.
- **Flows:** F1–F34.

Every threat in the [threat model](../security/threat-model.md#2-stride-threats) names the element or flow it targets.

### 4.3 Request flow for an upload

This is the intake order of [`artifact-and-manifest.md` §3](../contracts/artifact-and-manifest.md#3-intake-order-fr-1-and-fr-2), as implemented in [`services/intake.py`](../../src/evidence_desk/services/intake.py) (`IntakeService.upload`) behind `POST /cases/{n}/evidence` in [`web/routes/cases.py`](../../src/evidence_desk/web/routes/cases.py).

```mermaid
sequenceDiagram
    autonumber
    actor A as Analyst (browser)
    participant MW as Middleware<br/>(web/middleware.py)
    participant G as Guards<br/>(api/deps.py)
    participant S as IntakeService<br/>(services/intake.py)
    participant E as Engine<br/>(hashing, pipeline)
    participant DB as SQLite<br/>(repositories/)
    participant FS as var/uploads/

    A->>MW: POST /cases/{n}/evidence (artifact, manifest_id, CSRF token)
    MW->>MW: request ID, security headers, multipart size guard
    MW->>G: forward
    G->>G: session → Analyst role → case owner (404 if not) → CSRF → upload rate limit
    Note over G: every failure: generic 401/403/404/429, audited (401 excepted)
    G->>S: upload(case, manifest_id, stream)
    S->>DB: case has no verified evidence? (else 409) · manifest belongs to case? (else 422)
    S->>S: name ends in .json? (else 415)
    S->>FS: stream into .tmp/, stop at 2 MiB (413), 0 bytes → 422
    S->>E: SHA-256 of the raw bytes
    S->>S: constant-time compare with the manifest digest
    alt digest mismatch
        S->>DB: rejected evidence row + evidence.upload audit (both digests)
        S->>FS: delete temp file
        S-->>A: 422 HASH_MISMATCH (the parser never runs)
    else digest matches
        S->>E: run_pipeline(bytes, active rules, threshold)
        E-->>S: events, skipped, warnings, analysis (or ArtifactRejected → stored rejection, 422)
        S->>DB: ONE transaction: evidence (verified), artifacts, events, skipped records, warnings, analysis + rule matches, case → reviewing, audit rows
        S->>FS: after commit, move temp file to <uuid4>.json
        S-->>A: 303 redirect to the case page
    end
```

Evidence for each step: **T4** (mismatch rejected before parsing, both digests audited, no file kept), **T-final.1** (malformed files rejected whole), **T-final.2** (2 MiB + 1 byte and 5,001 events refused), **T-final.3** (no session, other Analyst, no CSRF), **T-final.4** (repeat upload 409; rejection does not use up the case), **T-final.5** (injected failure rolls everything back) ([`results.md` §2](../testing/results.md#2-mandatory-evaluation-cases-t1-t6-t-final)). Also `tests/test_evidence_intake.py::test_tampered_artifact_is_rejected_before_parsing`, `::test_failure_before_commit_leaves_no_rows_and_no_file`, `::test_temp_file_is_removed_after_every_outcome`, and `tests/security/test_upload_abuse.py::test_multipart_guard_rejects_before_receiving_body`.

## 5. Functional requirements FR-1 to FR-7

The traceability table FR → test is [`test-plan.md` §2](../testing/test-plan.md#2-traceability-functional-requirements--tests). Every mandatory case cited below passed at `b800bb4` ([`results.md` §2](../testing/results.md#2-mandatory-evaluation-cases-t1-t6-t-final)).

### FR-1 Case intake

**Built.** Analyst-only case creation with server-generated case numbers `ED-<uuid4 hex>` (`services/cases.py::create_case`), and the evidence upload route with the full intake order in §4.3 ([`services/intake.py`](../../src/evidence_desk/services/intake.py)).

**How it works.**

- The server validates the artifact's type (`.json`), size (2 MiB, enforced while streaming), encoding (UTF-8, BOM allowed), structure, schema and event count (5,000) (D-18; [`artifact-and-manifest.md` §1.1](../contracts/artifact-and-manifest.md#11-top-level-fields)).
- Multipart requests that declare more than the limit plus 64 KiB are refused before the body is read (`web/middleware.py::EvidenceUploadLimitMiddleware`).
- Accepted files are stored under a server-generated name `var/uploads/<uuid4>.json`, outside `static/`. The client filename is for display only.
- One verified artifact per case (D-17), backed by the partial unique index `ux_evidence_one_verified`.

**Evidence.**

- Mandatory cases T-final.1, T-final.2, T-final.3, T-final.4 and T5.2.
- [`tests/test_evidence_intake.py`](../../tests/test_evidence_intake.py): `::test_normal_01_end_to_end_matches_outcomes`, `::test_oversized_upload_is_refused_without_a_row_or_file`, `::test_too_many_events_is_a_stored_rejection`, `::test_non_json_filename_is_refused` and `::test_second_upload_after_verified_is_409`.
- [`tests/security/test_upload_abuse.py`](../../tests/security/test_upload_abuse.py): `::test_one_byte_over_artifact_limit` and `::test_path_like_artifact_filename_uses_safe_storage_name`.
- `tests/test_migrations.py::test_partial_unique_index_rejects_second_verified_evidence`.

### FR-2 Hash verification

**Built.** SHA-256 over the raw uploaded bytes, compared with the digest of the manifest the Analyst chose (`services/intake.py::IntakeService._spool` (SHA-256 computed while streaming the upload), `core/security.py::constant_time_equal`, called from `IntakeService.upload`).

**How it works.**

- The expected digest comes only from a `manifests` row registered by the Admin or the operator CLI and looked up **within the case** by `manifest_id`. It never comes from the request or the client filename (D-10, D-11).
- A registered digest cannot be replaced (`MANIFEST_CONFLICT`, 409).
- On a mismatch the server returns `HASH_MISMATCH` (422) and stores a rejected evidence row. It writes an `evidence.upload` audit row carrying `actual_sha256` and `expected_sha256`, deletes the file and never calls the parser (D-12).
- What a match proves and does not prove is stated in [threat model §4](../security/threat-model.md#4-manifest-trust-model-ta-condition-c2), on the case page and in the report (see §8, C2).

**Evidence.**

- **T4**: 422; actual `d5e8aa94…`, expected `727aa631…`; no events and no file kept.
- **T-final.4**: a genuine file is accepted after a rejection.
- `tests/test_evidence_intake.py::test_tampered_artifact_is_rejected_before_parsing` and `tests/security/test_upload_abuse.py::test_manifest_from_a_different_case`.
- `tests/test_fixture_manifests.py::test_manifest_digest_matches_fixture_bytes` and `::test_tampered_fixture_differs_from_adverse_01_by_exactly_one_byte`.

### FR-3 Parsing history, downloads and bookmarks

**Built.** The artifact format v1 parser `engine/artifact.py::parse_artifact` ([`artifact-and-manifest.md` §1](../contracts/artifact-and-manifest.md#1-artifact-format-v1)).

**How it works.**

- It reads `visit`, `download` and `bookmark` records, and matches type aliases such as `History`, `DOWNLOADS` and `Favorite` case-insensitively (D-08).
- Each record is validated on its own. A broken record is **quarantined** with a reason code and its index, and the rest of the file is still processed. A broken file is rejected whole (D-09).
- An optional field with the wrong type is set to null and recorded as an `INVALID_OPTIONAL_FIELD` warning.
- Source fields are preserved: `record_id`, the original timestamp (`raw_time`), and the download's `mime_type`, `bytes` and `state` (in `source_fields_json`).
- Unknown fields are dropped and never stored (data minimisation).

**Evidence.**

- **T2**: broken records in all three types are quarantined with the exact `outcomes.json` codes, and bad optional fields become warnings.
- **T3**: all three types are parsed and deduplicated.
- [`tests/engine/test_artifact.py`](../../tests/engine/test_artifact.py): `::test_contract_example_parses_all_three_types`, `::test_event_type_aliases`, `::test_every_type_quarantines_missing_required_fields`, `::test_unknown_fields_are_dropped_and_never_stored` and `::test_skipped_record_never_stores_raw_content`.

### FR-4 Unified timeline

**Built.** UTC normalisation, deduplication and ordering in `engine/timeline.py` (`compute_fingerprint`, `deduplicate`, `sort_events`), and the timeline page `GET /cases/{n}/timeline` (`services/timeline.py::load_timeline`), which has filters and 100-row pages.

**How it works.**

- **Timestamps (D-14).** ISO-8601 with `Z` or an offset, or epoch seconds, is converted to UTC. A time with no zone uses the file's `source_timezone`, or else the record is quarantined as `NAIVE_TIMESTAMP` (never guessed). The original value is always kept.
- **Duplicates (D-15).** The fingerprint is SHA-256 over `[type, utc, url]`, plus `filename` for downloads and `folder` for bookmarks ([`artifact-and-manifest.md` §1.6](../contracts/artifact-and-manifest.md#16-duplicates-d-15)). Events of different types never collide.
- **Order (D-16).** Events are sorted by UTC time, then type, then URL, then record index.

**Evidence.**

- **T1.1**: 16 UTC values checked across `Z`, `z`, five offsets, fractions, epoch and naive-with-zone, in ascending order.
- **T1.2**: naive records are quarantined.
- **T2**.
- **T3**: 14 duplicate pairs; for each type the same instant written as `Z`, an offset and epoch is merged; cross-type records with the same URL and instant are all kept.
- [`tests/engine/test_dedupe.py`](../../tests/engine/test_dedupe.py): `::test_same_instant_as_z_offset_and_epoch_is_a_duplicate`, `::test_same_url_and_time_across_types_is_not_a_duplicate`, `::test_bookmark_fingerprint_includes_folder` and `::test_timeline_order_is_time_type_url_record_index`.
- [`tests/test_case_dashboard.py`](../../tests/test_case_dashboard.py): `::test_timeline_filters` and `::test_timeline_paginates_with_filters_and_d16_tie_breaks`.

### FR-5 Keyword filters (rules, score, threshold)

**Built.**

- The versioned catalogue [`engine/rules_catalogue.json`](../../src/evidence_desk/engine/rules_catalogue.json) has six rules with code, name, version, weight, event types, fields and keywords. It is seeded at startup, and existing rows are never updated (D-19).
- Matching is in `engine/rules.py::evaluate_rules`.
- The Admin's two-step threshold change is in `services/settings.py::ThresholdService`.
- Re-running the analysis is in `services/analysis.py::rerun_analysis`.

**How it works.**

- Matching is a case-insensitive substring test over each rule's chosen fields. The score is the sum of the weights of the **distinct** rules that matched. A case is `flagged` when score ≥ threshold (default 5, valid 1–50) (D-20, D-21; [`analysis-and-report.md` §2–3](../contracts/analysis-and-report.md#2-catalogue-v1)).
- Every result stores the score, the threshold, the decision, the evaluated rule codes and versions, and for each match its name, version, weight, keywords and matched event IDs (D-22).
- A re-run creates a new result with the current threshold and never rewrites old ones (D-23).
- The UI and the report show the reasons, the recommended action and the disclaimer.

**Evidence.**

- [`results.md` §4](../testing/results.md#4-detection-metrics-over-the-s03-corpus): rule coverage 100% of 6 rules, FP 0/4, FN 0/4, and every fixture as expected.
- **T5.1**: an Analyst cannot change the threshold, even replaying the Admin's real token.
- [`tests/test_admin_threshold.py`](../../tests/test_admin_threshold.py): `::test_confirm_applies_change_and_audits_old_and_new_values`, `::test_cancel_changes_nothing_and_is_audited`, `::test_expired_token_is_rejected`, `::test_stale_value_between_review_and_confirm_is_rejected` and `::test_client_flag_without_token_is_not_trusted`.
- `tests/test_case_dashboard.py::test_rerun_uses_confirmed_threshold_and_keeps_old_result`.
- [`tests/engine/test_fixture_corpus.py`](../../tests/engine/test_fixture_corpus.py): `::test_threshold_boundary_alternate_threshold` (adverse-04 is flagged at 5 and clear at 6) and `::test_every_catalogue_rule_fires_across_normal_and_adverse_fixtures`.
- [`tests/engine/test_rules.py`](../../tests/engine/test_rules.py): `::test_score_is_sum_of_distinct_matched_rule_weights`, `::test_reason_text_follows_the_contract` and `::test_known_overmatch_limitation_is_substring_based`.

### FR-6 Notes

**Built.** Case notes in [`services/notes.py`](../../src/evidence_desk/services/notes.py) (`validate_note_body`, `add_note`) and `POST /cases/{n}/notes` (D-32).

**How it works.**

- A note is plain text of 1–2,000 characters after trimming. Control characters other than newline and tab are rejected (`INVALID_NOTE`, 422).
- Only the case owner can add a note, and notes cannot be edited or deleted.
- Notes are shown escaped.
- Each note is audited as `note.create` with `note_id` and `length`, **never the body**.

**Evidence.**

- **T5.2**: the Admin cannot add a note.
- **T-final.6**: a note survives a restart.
- [`tests/test_notes.py`](../../tests/test_notes.py): `::test_invalid_length_is_rejected_with_422_and_text_preserved`, `::test_exactly_2000_characters_is_accepted`, `::test_control_characters_are_rejected`, `::test_html_and_script_payload_is_rendered_escaped`, `::test_note_create_is_audited_without_the_body` and `::test_notes_are_append_only`.

### FR-7 Report generation

**Built.** A deterministic, self-contained HTML report: [`services/report.py`](../../src/evidence_desk/services/report.py) (`build_report_data`, `render_report`, `export_report`), the template [`web/templates/report/report.html`](../../src/evidence_desk/web/templates/report/report.html) and the route `GET /cases/{n}/report` (D-33).

**How it works.**

- The report is built only from stored data, with inline CSS and no scripts. It has no generation time, request ID, exporter name or absolute path, every collection is sorted explicitly, and autoescape is on.
- Its sections are those of [`analysis-and-report.md` §6](../contracts/analysis-and-report.md#6-report-fr-7-and-d-33): evidence with the hash statement, summary counts, the decision with the disclaimer, matched rules with events, the full timeline, notes and skipped records.
- Its SHA-256 is stored in `reports` and audited as `report.export`. Browser print gives a PDF if needed.

**Evidence.**

- **T6**: two exports are byte-identical, and the SHA-256 equals the stored and audited `content_hash`.
- **T-final.6**: the hash is the same after a restart.
- [`tests/test_report.py`](../../tests/test_report.py): `::test_adding_a_note_changes_the_hash_and_notes_appear_oldest_first`, `::test_admin_threshold_change_and_rerun_changes_the_report_hash`, `::test_adverse_01_content_section_order_and_no_runtime_leaks`, `::test_bookmarks_duplicates_quarantine_and_warnings_render_in_report` and `::test_th13_hostile_payloads_are_escaped_and_no_scripts_or_external_refs`.

## 6. Security controls

### 6.1 Control → decision → code → test

| Control | Decision | Code path | Verifying tests |
|---|---|---|---|
| Password hashing (Argon2id, at least 12 characters) | D-05 | `core/security.py::hash_password`, `services/auth.py` | `tests/test_auth.py::test_password_hash_round_trip`, `tests/security/test_redaction.py::test_session_keeps_sensitive_values_out_of_audit_and_logs` |
| Sessions: random 256-bit token, stored as HMAC-SHA256(secret, token), `HttpOnly`, `SameSite=Lax`, 8 h, revoked on logout | D-28 | `core/security.py::generate_token`, `::hash_token`, `services/auth.py`, `core/config.py` (`session_ttl_seconds`) | `tests/test_auth.py::test_session_cookie_is_hardened`, `::test_logout_revokes_session`, `tests/test_session_tokens.py::test_stored_session_hash_is_hmac_of_cookie_token` |
| CSRF double-submit token on every POST, audited as `csrf.rejected` | D-24, D-30 | `api/deps.py::require_csrf`, `web/middleware.py::CsrfCookieMiddleware` | `tests/security/test_route_matrix.py::test_each_post_rejects_missing_csrf`, `tests/test_csrf_audit.py`, T-final.3 |
| Server-side RBAC and object ownership, generic 403/404, every denial of a signed-in user audited | D-25 | `api/deps.py::require_admin`, `::require_analyst`, `::load_case_for_owner`, `::deny_access`; `repositories/cases.py::find_case` | `tests/security/test_route_matrix.py::test_route_role_matrix`, `tests/test_access_denied.py::test_missing_and_foreign_cases_get_the_same_404_and_both_are_audited`, T5.1, T5.2 |
| Two-step, HMAC-signed threshold confirmation | D-24 | `services/settings.py::issue_confirmation_token`, `::verify_confirmation_signature`, `ThresholdService.confirm` | `tests/test_admin_threshold.py` (forged, tampered, expired, other Admin's, stale, replayed, client flag only), T5.1 |
| Rate limiting: login 5 per 5 min per (IP, username); upload 10 per 10 min per user; 429 and audited | D-26 | `core/rate_limit.py::SlidingWindowLimiter`, `::RateLimits` | `tests/test_rate_limit.py::test_sixth_attempt_is_blocked_without_checking_the_password`, `tests/security/test_upload_abuse.py::test_eleventh_upload_is_rate_limited`, T-final.6 (reset on restart) |
| Constant-cost login for unknown users | TH-06 (S15) | `services/auth.py` (dummy Argon2 hash) | `tests/test_login_enumeration.py::test_unknown_and_known_users_get_the_same_response` |
| Hash before parse | D-12 | `services/intake.py::IntakeService.upload`, `services/intake.py::IntakeService._spool` (SHA-256 computed while streaming the upload) | T4, `tests/test_evidence_intake.py::test_tampered_artifact_is_rejected_before_parsing` |
| Manifest kept separate from the artifact | D-10, D-11 | `services/manifests.py::register_manifest`; manifest lookup by `manifest_id` within the case in `services/intake.py` | `tests/test_case_access.py::test_analyst_cannot_register_a_manifest_even_on_own_case`, `::test_conflicting_manifest_rerenders_with_409_and_is_audited`, `tests/security/test_upload_abuse.py::test_manifest_from_a_different_case` |
| Safe file handling: streaming size cap, `.json` only, server-generated names, temp-file cleanup | D-18 | `services/intake.py` (`tmp_dir`, `remove_orphaned_temp_files`), `web/middleware.py::EvidenceUploadLimitMiddleware` | `tests/security/test_upload_abuse.py::test_path_like_artifact_filename_uses_safe_storage_name`, `tests/test_evidence_intake.py::test_orphaned_temp_files_are_removed_at_startup`, T-final.2 |
| Input validation of the artifact (reject whole or quarantine) | D-09 | `engine/artifact.py::parse_artifact` | `tests/engine/test_artifact.py::test_deep_nesting_is_rejected_not_crashing`, `::test_huge_epoch_literal_does_not_crash`, T2, T-final.1 |
| Parameterised SQL only | D-05, CLAUDE.md | `repositories/` (`?` placeholders, LIKE wildcards escaped) | `tests/test_admin_audit_view.py::test_injection_like_actor_is_just_a_search_string`, `::test_actor_filter_treats_like_wildcards_literally`, `tests/test_case_dashboard.py::test_timeline_search_wildcards_and_xss_render_as_literal_text` |
| Output escaping and browser headers (CSP, `X-Frame-Options: DENY`, `nosniff`) | D-32, D-33 | Jinja autoescape; `core/security_headers.py::apply_security_headers` | `tests/test_shell.py::test_security_headers_are_present`, `tests/test_notes.py::test_html_and_script_payload_is_rendered_escaped`, `tests/test_report.py::test_th13_hostile_payloads_are_escaped_and_no_scripts_or_external_refs` |
| Append-only audit log (no update or delete method; SQLite triggers) | approved plan p. 2 | `repositories/audit.py::AuditRepository`; triggers in `db/migrations/0001_initial.sql` | `tests/test_auth.py::test_audit_table_rejects_update_and_delete` |
| Audit metadata allowlist (secret redaction) | D-30 | `repositories/audit.py::filter_metadata` | `tests/test_audit_allowlist.py::test_allowlist_matches_the_contract_table`, `::test_secrets_passed_as_metadata_are_never_stored`, `tests/security/test_redaction.py` |
| Safe errors: stable codes, `{code, message, request_id}`, generic 500 | D-31 | `core/errors.py::register_exception_handlers` | `tests/security/test_safe_errors.py::test_json_errors_are_stable`, `::test_unhandled_database_error_is_safe_and_has_security_headers`, `tests/test_safe_errors.py::test_debug_traceback_page_is_off`, T-final.5 |
| Required secret key, `.env` at 0600, never printed | D-27 | `core/config.py::Settings.validate_secret_key`, `core/envfile.py::ensure_secret_key`, `cli.py` | `tests/test_config.py::test_missing_secret_is_refused_outside_test`, `::test_default_or_blank_secret_is_refused`, `tests/test_init_secret.py::test_new_env_file_is_private`, `::test_cli_init_creates_env_without_printing_the_key` |
| Key rotation, backup and restore | D-28, D-29 | `cli.py` (`init --rotate-secret`, `backup`, `restore`), `services/maintenance.py::create_backup`, `::restore_backup` | `tests/test_session_tokens.py::test_changing_the_secret_invalidates_existing_sessions`, `tests/test_maintenance.py::test_backup_then_restore_round_trip_preserves_data_and_app_starts`, `::test_restore_refuses_tampered_files_and_changes_nothing` |

The misuse suite under [`tests/security/`](../../tests/security/) (S11a) passed **223 of 223** ([`results.md` §3](../testing/results.md#3-automated-test-suite)). Its file → threat map is [`test-plan.md` §4](../testing/test-plan.md#4-misuse-suite--threats).

### 6.2 Threat model summary

The [threat model](../security/threat-model.md) applies STRIDE to the level-1 DFD and lists **28 threats** (TH-01 to TH-28). The approved plan requires at least eight. Each threat names its target element or flow, its mitigation and a verifying test. [Threat model §3](../security/threat-model.md#3-coverage-of-the-required-threats) maps every threat category the plan requires (unauthorised access, IDOR, CSRF, brute force, upload abuse, malformed files, artifact and manifest substitution, SQL injection, XSS, secret leakage, threshold change, report rendering, audit tampering, session theft) to at least one threat ID, and adds the account-management threats TH-22 to TH-28.

Counts by status, as of `main` at `b800bb4`:

| Status | Count | Threats |
|---|---|---|
| Implemented, with a verifying test | 26 | TH-01 to TH-20; TH-22 to TH-27 (account management, `tests/test_account_management.py`) |
| Accepted residual risk (not testable in the app, or no further control planned) | 2 | TH-21: local operator or filesystem compromise (zone TB3 is trusted by design); TH-28: username enumeration through account settings |
| Planned or open | 0 | none |

Notes on the count:

- **TH-19 (repudiation)** is counted as implemented. Its remaining gap, that anonymous 401s are not audited, was **accepted by decision** in the change record of 2026-11-29. It is now tested as the intended behaviour by `tests/security/test_route_matrix.py::test_anonymous_request_is_refused_without_audit`. The threat-model row still names an earlier strict-xfail test; see the [Appendix](#appendix-documentation-decisions), A5.
- The accepted residual risks are listed in [threat model §6](../security/threat-model.md#6-residual-risks-and-limitations) and in [`limitations-and-ethics.md`](limitations-and-ethics.md).

## 7. Evaluation

Every figure in this section is copied from [`results.md`](../testing/results.md) (commit `b800bb4b085b0d4d2a5b6c3dfac80b1dce5df326`, run at 2026-11-30T16:12:16Z). The method and metric definitions are in [`test-plan.md` §6](../testing/test-plan.md#6-metric-definitions).

### 7.1 Mandatory evaluation cases (T1–T6, T-final)

Every case runs through the real app with a TestClient, the committed fixtures and their trusted manifests. The full input, expected, actual and evidence columns are in [`results.md` §2](../testing/results.md#2-mandatory-evaluation-cases-t1-t6-t-final). Result: **14/14 passed**.

| ID | Title | Result | File |
|---|---|---|---|
| T1.1 | Mixed timezone formats are normalised to UTC on the timeline page | PASS | `tests/mandatory/test_t1_timezone.py` |
| T1.2 | Timestamps with no timezone and no source_timezone are never guessed | PASS | `tests/mandatory/test_t1_timezone.py` |
| T2 | Missing and malformed fields across visits, downloads and bookmarks are handled safely with a clear result | PASS | `tests/mandatory/test_t2_missing_fields.py` |
| T3 | Duplicate visits, downloads and bookmarks are removed with the documented fingerprint; records of different types are never merged | PASS | `tests/mandatory/test_t3_duplicates.py` |
| T4 | An artifact changed after its manifest was created is rejected with HASH_MISMATCH | PASS | `tests/mandatory/test_t4_altered_evidence.py` |
| T5.1 | An Analyst cannot perform any Admin-only action | PASS | `tests/mandatory/test_t5_access_roles.py` |
| T5.2 | The Admin cannot act on an Analyst's case data (separation of duties) | PASS | `tests/mandatory/test_t5_access_roles.py` |
| T6 | Exporting the report twice from unchanged data gives identical bytes and equal SHA-256 hashes | PASS | `tests/mandatory/test_t6_repeatable_report.py` |
| T-final.1 | Malformed artifacts are rejected whole with stable codes | PASS | `tests/mandatory/test_tfinal_robustness.py` |
| T-final.2 | Oversized uploads and too many events are refused without storing anything | PASS | `tests/mandatory/test_tfinal_robustness.py` |
| T-final.3 | Unauthorized upload attempts are refused and the case stays untouched | PASS | `tests/mandatory/test_tfinal_robustness.py` |
| T-final.4 | A second upload is refused, while a rejected upload does not use up the case | PASS | `tests/mandatory/test_tfinal_robustness.py` |
| T-final.5 | An unexpected failure returns a generic 500 and leaves no partial state | PASS | `tests/mandatory/test_tfinal_robustness.py` |
| T-final.6 | A restart keeps data, notes, results, audit rows and sessions, and resets the rate limiter | PASS | `tests/mandatory/test_tfinal_robustness.py` |

T-final.6 checks that the limiter state does **not** survive a restart: the sign-in that got 429 before the restart gets 303 after it. The approved plan asks for exactly this ("Do not assume limiter state survives restart", p. 3).

### 7.2 Acceptance criteria

Copied from [`results.md` §1](../testing/results.md#1-acceptance-criteria):

| Criterion | Evidence | Status |
|---|---|---|
| At least 80% of automated tests pass | 100.00% (1414/1414 executed) | met |
| Mandatory cases T1-T6 and T-final pass | 14/14 passed | met |
| Zero unresolved critical defects (authorization, injection, secret exposure, unsafe file handling) | tests/security: 223 passed, 0 failed/xfailed; 0 known-defect xfails in the whole suite | met (none open) |
| Rule coverage reported | 100% of 6 rules | reported |
| False positives / false negatives reported | FP 0/4, FN 0/4 | reported |
| Per-fixture decision latency reported | 17 fixtures | reported |

The remaining criterion, "all seven FRs demonstrable", is evidenced per FR in §5 and in [`test-plan.md` §2](../testing/test-plan.md#2-traceability-functional-requirements--tests). The live demonstration is the six-step demo (§10).

### 7.3 Test suite, pass rate and coverage

From [`results.md` §3](../testing/results.md#3-automated-test-suite):

| Tests | Passed | Failed | Errors | Skipped | Known-defect xfails | Pass rate |
|---|---|---|---|---|---|---|
| 1417 | 1414 | 0 | 0 | 3 | 0 | 100.00% |

| Area | Tests | Passed | Skipped |
|---|---|---|---|
| tests (top level) | 902 | 900 | 2 |
| tests/engine | 278 | 277 | 1 |
| tests/mandatory | 14 | 14 | 0 |
| tests/security | 223 | 223 | 0 |

The three skips are by design: `tests.engine.test_fixture_corpus::test_fixture_matches_expected_outcome[security-tampered]` (the tampered file is a hash-level rejection, and the engine pipeline never hashes; the same fixture is covered end to end by T4), plus two POSIX file-mode tests in `tests/test_init_secret.py` (`test_keeping_an_existing_key_still_tightens_permissions` and `test_new_env_file_is_private`), skipped on Windows because POSIX file modes do not apply.

Coverage of `src/evidence_desk`: line **97.99%**, branch **91.59%**, line+branch (coverage.py total, the figure CI gates at 80%) **96.98%**, over 3633 statements and 678 branches.

### 7.4 Rule coverage

**100%** of catalogue rules fire on at least one normal or adverse fixture ([`results.md` §4.1](../testing/results.md#41-rule-coverage)):

| Rule | Name | Version | Weight | Fires on (normal/adverse) |
|---|---|---|---|---|
| R-ANON | Anonymisation service | v1 | 2 | normal-04-messy-types, adverse-03-bookmarks, adverse-04-threshold-boundary |
| R-ANTI | Anti-forensics activity | v1 | 4 | adverse-02-anti-forensics |
| R-CRED | Credential theft tooling | v1 | 5 | adverse-01-credential-tools |
| R-EXEC | Executable or script download | v1 | 3 | normal-02-developer, adverse-01-credential-tools, adverse-02-anti-forensics |
| R-EXFIL | File-sharing or paste site | v1 | 3 | adverse-02-anti-forensics, adverse-03-bookmarks, adverse-04-threshold-boundary |
| R-EXPL | Exploit or leak forum | v1 | 4 | adverse-03-bookmarks |

R-EXPL fires only through bookmarks (adverse-03), which shows that bookmarks are scored like the other event types (C1).

### 7.5 False positives, false negatives and confusion table

Positive = labelled adverse; predicted positive = decision `flagged`. Threshold = the stored default, 5 ([`results.md` §4.2](../testing/results.md#42-false-positives-false-negatives-and-confusion-table)).

|  | Predicted flagged | Predicted clear |
|---|---|---|
| Adverse (4) | TP 4 | FN 0 |
| Normal (4) | FP 0 | TN 4 |

- False positives (normal fixtures flagged): 0
- False negatives (adverse fixtures not flagged): 0
- Adverse fixtures not detected by exactly their intended rules: 0

Two normal fixtures score above zero but stay clear: normal-02-developer (score 3, R-EXEC) and normal-04-messy-types (score 2, R-ANON). adverse-04-threshold-boundary scores exactly 5 and is flagged ([`results.md` §4.3](../testing/results.md#43-per-fixture-outcomes)).

**These figures describe this corpus only.** The corpus is eight labelled fixtures designed together with the rules. "0 FP / 0 FN" shows that the implementation behaves as specified on its own test data. It is not an estimate of detection accuracy on real browsing data ([`limitations-and-ethics.md`](limitations-and-ethics.md)).

### 7.6 Decision latency

Pipeline latency is 20 in-process runs of `run_pipeline` per fixture. HTTP latency is 5 full `POST /cases/{n}/evidence` requests per fixture through the TestClient, each into a new case. Values are the median and nearest-rank p95 in milliseconds. Timings depend on the machine and vary between runs ([`results.md` §5](../testing/results.md#5-decision-latency-per-fixture)).

| Fixture | Pipeline runs | Pipeline median (ms) | Pipeline p95 (ms) | HTTP runs | HTTP status | HTTP median (ms) | HTTP p95 (ms) |
|---|---|---|---|---|---|---|---|
| normal-01-student | 20 | 0.662 | 1.218 | 5 | 303 | 49.384 | 51.389 |
| normal-02-developer | 20 | 0.561 | 0.995 | 5 | 303 | 49.940 | 59.609 |
| normal-03-shopper | 20 | 0.603 | 1.077 | 5 | 303 | 48.689 | 68.040 |
| normal-04-messy-types | 20 | 0.551 | 0.716 | 5 | 303 | 46.636 | 53.583 |
| adverse-01-credential-tools | 20 | 0.578 | 0.982 | 5 | 303 | 48.651 | 54.100 |
| adverse-02-anti-forensics | 20 | 0.575 | 0.954 | 5 | 303 | 48.599 | 69.932 |
| adverse-03-bookmarks | 20 | 0.575 | 0.814 | 5 | 303 | 48.914 | 51.956 |
| adverse-04-threshold-boundary | 20 | 0.494 | 0.764 | 5 | 303 | 43.984 | 45.989 |
| edge-timezones | 20 | 0.566 | 0.815 | 5 | 303 | 46.812 | 49.405 |
| edge-missing-fields | 20 | 0.574 | 0.843 | 5 | 303 | 48.111 | 49.504 |
| edge-duplicates | 20 | 0.984 | 1.433 | 5 | 303 | 42.568 | 43.559 |
| edge-naive-no-tz | 20 | 0.274 | 0.430 | 5 | 303 | 47.540 | 49.635 |
| security-tampered | 0 | n/a | n/a | 5 | 422 | 52.903 | 92.460 |
| security-malformed | 20 | 0.011 | 0.021 | 5 | 422 | 59.078 | 64.072 |
| security-wrong-schema | 20 | 0.035 | 0.044 | 5 | 422 | 57.383 | 62.921 |
| security-not-json | 20 | 0.005 | 0.007 | 5 | 422 | 56.039 | 59.607 |
| security-empty | 20 | 0.001 | 0.002 | 5 | 422 | 51.229 | 58.567 |

`security-tampered` has no pipeline runs because the hash check rejects it before parsing (D-12). Its HTTP p95 is the slowest single run out of five.

## 8. TA conditions C1–C4 and recommendations R1–R2

The conditions are recorded in [`APPROVAL_CONDITIONS.md`](../reference/APPROVAL_CONDITIONS.md). The reply to the TA is [`ta-response.md`](ta-response.md).

| # | Condition | How it is met | Evidence |
|---|---|---|---|
| C1 | Remove the bookmark fallback, or state that FR-4/T3 would be only partly met | **The fallback was removed.** Bookmarks are parsed, put on the timeline, deduplicated (fingerprint includes `folder`), scored (rules may search `folder`) and reported like visits and downloads. FR-4 and T3 are fully met. | D-07. **T2** and **T3** cover bookmarks (T3 keeps 4 bookmarks and merges bookmark duplicates written as `Z`, an offset and epoch). R-EXPL fires only through adverse-03's bookmarks ([`results.md` §4.1](../testing/results.md#41-rule-coverage)). `tests/engine/test_fixture_corpus.py::test_bookmark_only_fixture_matches_through_bookmarks`, `tests/engine/test_dedupe.py::test_bookmark_fingerprint_includes_folder`, `tests/engine/test_rules.py::test_folder_field_is_searched_for_bookmarks`, `tests/test_report.py::test_bookmarks_duplicates_quarantine_and_warnings_render_in_report` |
| C2 | Threat model explains who creates the manifest, how it is kept separate, and what SHA-256 proves and does not prove, including the same-person case | **Who creates it:** the fixture custodian step `scripts/make_fixtures.py`. **Who registers it:** only the Admin (web form) or the shell operator (CLI, audited as actor `cli`). **Separation:** the manifest is stored before upload, chosen by `manifest_id` within the case, and never taken from the request or the client filename. **Proves:** byte equality with what the custodian hashed. **Does not prove:** origin, authorship or genuineness, or anything at all if one person holds both roles or controls the CLI or DB. | [Threat model §4](../security/threat-model.md#4-manifest-trust-model-ta-condition-c2); D-10 to D-13; [`artifact-and-manifest.md` §2](../contracts/artifact-and-manifest.md#2-trusted-manifest-v1-and-trust-model). Tests: `tests/test_case_access.py::test_analyst_cannot_register_a_manifest_even_on_own_case`, `::test_owner_sees_manifests_read_only_with_trust_statement`, `::test_cli_registration_is_audited_with_actor_cli`, `tests/security/test_upload_abuse.py::test_manifest_from_a_different_case`, T4 |
| C3 | High-impact actions need explicit confirmation; at minimum the Admin threshold change | **Threshold:** a review page, then a confirm POST with an HMAC-signed token bound to Admin ID, old and new values and a 5-minute expiry. The server rechecks role, CSRF, signature, expiry, user and that the value is not stale. Cancel changes nothing. Both outcomes are audited. **Other high-impact actions are non-destructive by design:** a manifest digest cannot be replaced, results are never rewritten, and notes are append-only. | D-24; [`application.md` §2](../contracts/application.md#2-threshold-confirmation-token-d-24); `services/settings.py`; [admin guide §4](../guides/admin-guide.md#4-changing-the-threshold-d-24-ta-condition-c3). Tests: `tests/test_admin_threshold.py` (69 collected tests, including `::test_forged_signature_is_rejected`, `::test_expired_token_is_rejected`, `::test_replayed_token_is_stale_after_it_was_used`, `::test_client_flag_without_token_is_not_trusted`), T5.1; `tests/test_case_access.py::test_conflicting_manifest_rerenders_with_409_and_is_audited`, `tests/test_repositories.py::test_history_is_newest_first_and_results_are_not_rewritten`, `tests/test_notes.py::test_notes_are_append_only` |
| C4 | Document how secrets (the session key) are protected; recovery instructions in the setup guide | The key is required outside `test`, created by `evidence-desk init` with 48 random bytes in a 0600 `.env`, never printed, and held as `SecretStr`. It has two jobs: HMAC session storage and confirmation-token signing. Rotation is `init --rotate-secret`, which invalidates sessions and pending confirmations but loses no data. `backup` and `restore` are verified with checksums and `integrity_check`. | [Threat model §5](../security/threat-model.md#5-secrets-ta-condition-c4); D-27 to D-29; [`recovery.md`](../guides/recovery.md), linked from [`setup.md`](../guides/setup.md) and [`readme.md`](../../readme.md). Tests: `tests/test_config.py::test_missing_secret_is_refused_outside_test`, `tests/test_init_secret.py::test_new_env_file_is_private`, `::test_cli_rotate_secret_replaces_key_and_says_sessions_are_invalid`, `tests/test_session_tokens.py::test_changing_the_secret_invalidates_existing_sessions`, `tests/test_maintenance.py::test_backup_then_restore_round_trip_preserves_data_and_app_starts`, `::test_backup_excludes_env_files_and_tmp_directory` |
| R1 | Write misuse and security tests in Weeks 3–4 | The misuse suite S11a was scheduled in Wave 4 (W4) and merged as PR #65, before the W5 sessions S10 (PR #67), S13 (PR #68) and S11b (PR #73). Feature sessions also shipped their own negative tests (for example S01's `tests/test_access_denied.py` and S08's bypass tests). | D-37; [`PLAN.md` §4](../PLAN.md#4-sessions); [`tests/security/`](../../tests/security/), 223/223 passed ([`results.md` §3](../testing/results.md#3-automated-test-suite)) |
| R2 | Messy fixtures: mixed timezone formats, missing fields, inconsistent event types | `edge-timezones` mixes `Z`, `z`, five offsets, fractions, epoch, naive-with-zone and out-of-range values. `edge-missing-fields` has missing or wrong-typed fields in all three types plus non-object, typeless and unknown-type records. `normal-04-messy-types` uses `History`, `DOWNLOADS` and `Favorite` aliases. `edge-naive-no-tz` and `normal-03-shopper` test the naive-time rule. | D-35; [`artifact-and-manifest.md` §4](../contracts/artifact-and-manifest.md#4-fixture-corpus-d-34-and-d-35); [`tests/fixtures/`](../../tests/fixtures/); T1.1, T1.2, T2; `tests/test_fixture_manifests.py::test_security_fixtures_have_the_intended_defect`, `::test_edge_timezones_lists_a_utc_time_for_every_kept_record` |

## 9. Limitations

The full list, each item with its reason and evidence, is in **[`limitations-and-ethics.md`](limitations-and-ethics.md)**. In short:

- one synthetic JSON format and no live acquisition;
- substring rules that over-match, on a small synthetic corpus whose metrics do not generalise;
- SHA-256 proves byte equality with the manifest, not provenance;
- audit triggers are not cryptographic;
- the rate limiter is in memory and per process;
- localhost HTTP with no TLS;
- no case closing and no account deletion (accounts can only be disabled); a promoted Analyst loses access to their own cases' evidence;
- some denials are not audited, by decision: anonymous 401s and an Admin's 404 for a missing case;
- single-process assumptions.

That document also holds the ethics statement.

## 10. How to reproduce

1. **Setup:** follow [`docs/guides/setup.md`](../guides/setup.md) (Windows, macOS and Linux). The short form is in [`readme.md`](../../readme.md): `uv sync --all-extras`, `uv run evidence-desk init`, `uv run evidence-desk init-db`, `uv run evidence-desk seed-demo`, `make run`.
2. **Checks:** `make check` (Ruff, strict mypy, pytest with coverage ≥ 80%) and `uv run ruff format --check .` ([`test-plan.md` §7](../testing/test-plan.md#7-how-to-reproduce)).
3. **Measurements:** `uv run python scripts/measure.py` regenerates [`results.md`](../testing/results.md) using a temporary database. Everything except timings and run metadata is deterministic for a given commit.
4. **Fixtures:** `uv run python scripts/make_fixtures.py` regenerates the corpus byte for byte (`tests/test_fixture_manifests.py::test_regeneration_is_byte_identical`).
5. **Demo:** the 10–15 minute demo script is [`docs/final/demo-script.md`](demo-script.md), written by session S14a (issue #70) together with an automated check, `scripts/demo_check.py`. The six steps are also walked through in [setup guide §6](../guides/setup.md#6-running-the-6-step-demo-docsplanmd-5): normal case, adverse case, tampered upload, Analyst denied an Admin route, threshold 5 → 6 with re-run, and two equal report hashes ([`PLAN.md` §5](../PLAN.md#5-demo-which-must-work-at-the-end-of-s13)).
6. **Recovery:** see [`docs/guides/recovery.md`](../guides/recovery.md).

## 11. Team contributions

**How we worked.** All four members pair-programmed every session together over Discord screenshare. Commits were made from one machine; each session commit is authored by one member of the pairing group. The work itself was done on 28–29 November; with the TA's approval, the commit dates were redistributed across 22–28 November, so the timestamps of pull requests, issues and CI runs on GitHub show the real dates. Commit counts measure commits, not effort or quality.

These are facts from git on `main` (`git shortlog -sn --no-merges HEAD`, taken at commit `5d0e01b`) and from the merged pull requests.

| Author (GitHub) | Non-merge commits on `main` |
|---|---|
| eesa-shoaib | 31 |
| mirza-ahsan | 20 |
| Ali-Yousaf | 18 |
| abdulahshoaib | 18 |

| Author | Commits authored (pull requests) |
|---|---|
| **mirza-ahsan** | Decision log, contracts and plan (#45) and the Wave 1 contract clarifications (#53); S01 security baseline (#49); S02 migration 0002 and repositories (#50); S04 artifact parser (#51); S05 engine pipeline (#54); S06a case access and custodian (#56); S08 threshold confirmation (#57); S12 threat model, architecture and DFD (#55); S15 security follow-ups (#61); S06b evidence intake (#62); S11a misuse suite (#65); S11b mandatory tests and measurement (#73); S14 final report (#75); review fixes for the configurable upload limit (#82) and layering and dead code (#83); threat-model test citations and the account routes in `application.md` §1 (#91). |
| **eesa-shoaib** | Scope and stack decision (#39) and the Python foundation (#40, integrated in #44 and adopted as the baseline, D-06): storage schema, sessions and audit; sign-in, themes and audit view; case register; trusted manifest registration; engine verification and scoring helpers; navigation and layouts; UI constraints. Tests for the case register, manifests and CLI (#44); the route-module split (#49); S06a access tests (#56); S09 notes (#63); S07 dashboard and timeline (#66); S16 accessibility pass and its tests (#78); case list redesign, sign-in screen and account management (#88); account-management tests, guides and the D-04 change record (#89). |
| **abdulahshoaib** | Repository setup (#31, #38) and the project board. CI on Python 3.12 with a format check (#49); session-to-issue mapping (#48); rule catalogue and seeding (#50); parser tests (#51); S03 fixture corpus and generator (#52); threshold confirmation tests (#57); `csrf.rejected` allowlist fix (#60); anonymous-denial policy tests (#65); `EVIDENCE_REQUIRED` for re-runs (#66); generated test results (#73); threat model TH-22 to TH-28 for the account features (#90). |
| **Ali-Yousaf** | S10 deterministic report and its `EVIDENCE_REQUIRED` fix (#67); S13 backup, restore and `seed-demo` with the setup and recovery guides (#68) and the user and admin guides (#72); S14a demo check and demo script (#77); session rules (#45, #64); S15 follow-up plan (#59); S14a/S16 plan entries (#71); threat-model evidence and status updates (#74, #76); results and report figures (#75, #79, #85); TA reply (#80); `.env.example` (#81); docs and tooling polish (#84); re-measurement on current main, refreshed report figures and demo script (#92). |

mirza-ahsan, acting as reviewer, reviewed the session pull requests against the contracts and with `make check`, and merged them after CI passed ([`PLAN.md` §2](../PLAN.md#2-how-work-is-done)). From #88 on, teammates opened the pull requests for their own work (#88 and #89 by eesa-shoaib, #90 by abdulahshoaib, #92 by Ali-Yousaf; #91 is mirza-ahsan's). eesa-shoaib merged #88 and #89; mirza-ahsan reviewed and merged #90 to #92 after CI passed. Each session followed the one-task-per-session workflow described in `PLAN.md` §2. The owners in [`PLAN.md` §7](../PLAN.md#7-ownership) were a recommended split; the tables above record the final authorship.

---

## Appendix: documentation decisions

The binding project decisions and every later change to them are in the decision log's **[change record](../EvidenceDesk_Project_Context/DECISIONS_AND_OPEN_QUESTIONS.md#change-record)**. In summary:

| Date | Decisions | Change |
|---|---|---|
| 2026-11-29 | All | Initial ratified baseline after approval with conditions C1–C4. |
| 2026-11-29 | D-09, D-14, D-15, D-16, D-25 | Wave 1 clarifications ([`artifact-and-manifest.md` §5](../contracts/artifact-and-manifest.md#5-clarifications-ratified-after-wave-1-2026-11-29) and the `access.denied` row of [`application.md` §4](../contracts/application.md#4-audit-actions-and-metadata-allowlist-d-30)). |
| 2026-11-29 | D-30, D-31 | `csrf.rejected` audit action; the JSON error key is `request_id`; unhandled exceptions return `INTERNAL_ERROR`; session S15 added. |
| 2026-11-29 | D-25, D-31 | `GET /` is public; unauthenticated 401s are not audited (CSRF rejections still are); new code `EVIDENCE_REQUIRED` (422). |

Documentation decisions taken in this report:

- **A1. One source for numbers.** Every figure is quoted from `results.md`, regenerated on `main` at `b800bb4` (after S14a, S16, the completeness-review fixes, user management and the threat-model updates merged) and the figures in this report were updated to match. Timings will differ on another machine; everything else is deterministic for that commit ([`test-plan.md` §6](../testing/test-plan.md#6-metric-definitions)).
- **A2. Threat IDs versus test IDs.** Threats use `TH-xx` and mandatory cases use `T1`–`T6` and `T-final.n`, as in the [threat model](../security/threat-model.md) preamble.
- **A3. How threat statuses were counted** (§6.2). A threat counts as implemented when its row names code on `main` and a test that exists and passes at `b800bb4`. TH-21 and TH-28 are the accepted residual risks. TH-19's anonymous-401 gap is an accepted decision, not an open defect.
- **A4. Contract gaps in the code.** Where a contract was silent, sessions chose the smallest option consistent with the decision log and marked it `CONTRACT-GAP` in the code. The user-visible ones:
  - an Admin's 404 for a missing case is not audited (`api/deps.py`);
  - refusals in intake steps 2–3 are audited but keep no evidence row (`services/intake.py`);
  - bad, malformed or foreign confirmation tokens get a generic 403, and a rejected confirmation is audited under `config.threshold.change` with result `failure` (`services/settings.py`);
  - a wrong manifest extension gets `UNSUPPORTED_FILE_TYPE` (`services/manifests.py`);
  - the timeline uses a one-based `page` parameter (`services/timeline.py`);
  - the parser's choices on timestamp grammar, explicit nulls and check order (`engine/artifact.py`) were later ratified in [`artifact-and-manifest.md` §5](../contracts/artifact-and-manifest.md#5-clarifications-ratified-after-wave-1-2026-11-29).

  `grep -rn CONTRACT-GAP src scripts` lists them all.
- **A5. Status labels.** When S14 was written, `architecture.md`, the `dfd.md` status column and the threat model's TH-19 row still carried pre-merge wording ("planned Sxx", and a strict-xfail test since replaced by `::test_anonymous_request_is_refused_without_audit`). These were updated in the follow-up PR that merged right after S14, so `docs/security/` now matches `main`.
- **A6. Demo script.** [`demo-script.md`](demo-script.md) is owned by session S14a and is linked here but not written by S14.
