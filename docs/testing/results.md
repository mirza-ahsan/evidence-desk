# EvidenceDesk test results

> **Generated file. Do not edit by hand.** Regenerate with `uv run python scripts/measure.py`. The method and the metric definitions are in [test-plan.md](test-plan.md).

| Run metadata | Value |
|---|---|
| Git commit | `b800bb4b085b0d4d2a5b6c3dfac80b1dce5df326` |
| Uncommitted changes at run time | no |
| Run at (UTC) | 2026-11-30T16:12:16Z |
| Python / platform | 3.12.10 / Windows AMD64 |

Everything below is deterministic except the timings and the metadata above. The fixture corpus is small and synthetic: the detection figures describe this corpus only and are **not** an estimate of real-world accuracy. A triage score is a review indicator, not proof of malicious activity or intent.

## 1. Acceptance criteria

| Criterion | Evidence | Status |
|---|---|---|
| At least 80% of automated tests pass | 100.00% (1414/1414 executed) | met |
| Mandatory cases T1-T6 and T-final pass | 14/14 passed | met |
| Zero unresolved critical defects (authorization, injection, secret exposure, unsafe file handling) | tests/security: 223 passed, 0 failed/xfailed; 0 known-defect xfails in the whole suite | met (none open) |
| Rule coverage reported | 100% of 6 rules | reported |
| False positives / false negatives reported | FP 0/4, FN 0/4 | reported |
| Per-fixture decision latency reported | 17 fixtures | reported |

## 2. Mandatory evaluation cases (T1-T6, T-final)

Command: `MANDATORY_RESULTS_PATH=<file> uv run pytest tests/mandatory` (exit code 0). Every case runs through the real app with a TestClient, the committed fixtures and their trusted manifests.

| ID | Title | Input / action | Expected | Actual | Evidence | Result | File |
|---|---|---|---|---|---|---|---|
| T1.1 | Mixed timezone formats are normalised to UTC on the timeline page | Upload edge-timezones.json (Z, lower-case z, +05:00, +05:30, -08:00, -05:00, +00:00, fractional seconds, epoch seconds, naive local times and two out-of-range values), then open GET /cases/{n}/timeline. | Every UTC value listed in outcomes.json appears on the page next to its original timestamp, rows are in ascending UTC order, and the two out-of-range records are listed as TIMESTAMP_OUT_OF_RANGE skipped records. | As expected; every assertion held. | utc_values_checked: 16; rows_on_page: 16; examples: 2026-11-02T14:15:00+05:00: 2026-11-02T09:15:00.000000Z; 2026-11-01T23:30:00-08:00: 2026-11-02T07:30:00.000000Z; 1793610900: 2026-11-02T09:15:00.000000Z; 2026-07-15T12:00:00: 2026-07-15T16:00:00.000000Z; 2026-11-06T08:00:00.750: 2026-11-06T13:00:00.750000Z; ascending_utc_order: True; out_of_range_skipped: 16, TIMESTAMP_OUT_OF_RANGE, 17, TIMESTAMP_OUT_OF_RANGE | PASS | `tests/mandatory/test_t1_timezone.py` |
| T1.2 | Timestamps with no timezone and no source_timezone are never guessed | Upload edge-naive-no-tz.json (no source_timezone; every other record has a naive timestamp), then open the timeline page. | Each naive record is listed as a NAIVE_TIMESTAMP skipped record at its record index; only the records with an explicit zone reach the timeline. | As expected; every assertion held. | naive_records_quarantined: 0, 2, 4, 6, 8, 10; reason_code: NAIVE_TIMESTAMP; events_kept: 6 | PASS | `tests/mandatory/test_t1_timezone.py` |
| T2 | Missing and malformed fields across visits, downloads and bookmarks are handled safely with a clear result | Upload edge-missing-fields.json: for each type a missing URL, a missing or invalid timestamp, a URL of the wrong type and optional fields of the wrong type, plus records that are not objects, a missing type and an unknown type. Then open the timeline page and the case page. | The upload is verified. Every broken required field is a skipped record with the outcomes.json reason code at its record index, every bad optional field is a field warning (INVALID_OPTIONAL_FIELD) on a kept event, both tables are on the timeline page, kept events per type match, and the case shows a clear result. | As expected; every assertion held. | quarantined_by_code: INVALID_RECORD: 4; INVALID_TIMESTAMP: 3; INVALID_URL: 4; MISSING_TIMESTAMP: 4; MISSING_TYPE: 1; MISSING_URL: 3; UNKNOWN_EVENT_TYPE: 1; field_warnings: 4:title, 11:bytes, 12:bytes, 14:mime_type, 19:folder, 28:record_id; quarantined_types: bookmark, download, visit; warned_types: bookmark, download, visit; kept_events: bookmark: 3; download: 5; visit: 4; decision: score 0, clear | PASS | `tests/mandatory/test_t2_missing_fields.py` |
| T3 | Duplicate visits, downloads and bookmarks are removed with the documented fingerprint; records of different types are never merged | Upload edge-duplicates.json: for each type an exact copy, the same instant written as Z, an offset and epoch seconds, padded or aliased copies, the same URL at another time, a different filename or folder, and the same URL and instant recorded as a visit, a download and a bookmark. Then open the timeline page. | Every later copy is a DUPLICATE skipped record pointing at the first record (the outcomes.json pairs), each type has a duplicate written in a different timestamp format, kept counts per type match, and the cross-type records with the same URL and instant all stay on the timeline. | As expected; every assertion held. | duplicate_pairs: 1->0, 2->0, 3->0, 4->0, 5->0, 7->6, 8->6, 10->9, 11->9, 12->9, 16->15, 17->15, 19->15, 24->15; kept_events: bookmark: 4; download: 4; visit: 3; formats_merged: bookmark: Z=epoch, Z=offset; download: Z=epoch, Z=offset; visit: Z=epoch, Z=naive, Z=offset; cross_type_kept: 2026-11-02T09:15:00.000000Z https://en.wikipedia.org/wiki/Timeline: bookmark, visit; 2026-11-02T12:30:00.000000Z https://www.nature.com/: bookmark, download, visit | PASS | `tests/mandatory/test_t3_duplicates.py` |
| T4 | An artifact changed after its manifest was created is rejected with HASH_MISMATCH | Upload security-tampered.json (adverse-01 with one byte changed in a URL) against adverse-01's manifest. | 422 with the fixed HASH_MISMATCH message; one evidence.upload failure audit row with reason HASH_MISMATCH carrying the actual and expected SHA-256; one rejected evidence row; no events, skipped records or analysis; no stored or temporary file. | As expected; every assertion held. | status: 422; audit: evidence.upload failure HASH_MISMATCH; actual_sha256: d5e8aa94fe82390a601f322031aefbce300fa1953a547e3753277704487dd28f; expected_sha256: 727aa63126975d4ae9991c35acf61e507b0941314a30be534490a4ceab656467; evidence_rows: rejected; events_stored: 0; files_kept: 0 | PASS | `tests/mandatory/test_t4_altered_evidence.py` |
| T5.1 | An Analyst cannot perform any Admin-only action | As the Analyst, send a well-formed request with a valid CSRF token to each Admin-only route in the contract: register a manifest, view the audit log, view settings, review a threshold change and confirm it with the Admin's real token. | Every request gets 403 FORBIDDEN and exactly one access.denied audit row (actor = the Analyst, required_role admin); the threshold stays 5 and no manifest is registered. | As expected; every assertion held. | denied: POST /cases/{case_number}/manifests -> 403 access.denied (required_role=admin), GET /admin/audit -> 403 access.denied (required_role=admin), GET /admin/settings -> 403 access.denied (required_role=admin), POST /admin/settings/threshold/review -> 403 access.denied (required_role=admin), POST /admin/settings/threshold/confirm -> 403 access.denied (required_role=admin); threshold_after: 5; manifests_registered: 0 | PASS | `tests/mandatory/test_t5_access_roles.py` |
| T5.2 | The Admin cannot act on an Analyst's case data (separation of duties) | As the Admin, send a well-formed request with a valid CSRF token to each owner-only route in the contract: upload evidence, re-run analysis, view the timeline, add a note and download the report. | Every request gets 403 FORBIDDEN and exactly one access.denied audit row (actor = the Admin, required_role analyst); evidence, analysis results, notes and reports are unchanged. | As expected; every assertion held. | denied: POST /cases/{case_number}/evidence -> 403 access.denied (required_role=analyst), POST /cases/{case_number}/analysis -> 403 access.denied (required_role=analyst), GET /cases/{case_number}/timeline -> 403 access.denied (required_role=analyst), POST /cases/{case_number}/notes -> 403 access.denied (required_role=analyst), GET /cases/{case_number}/report -> 403 access.denied (required_role=analyst); rows_unchanged: evidence: 1; analysis_results: 1; notes: 0; reports: 0; events: 13 | PASS | `tests/mandatory/test_t5_access_roles.py` |
| T6 | Exporting the report twice from unchanged data gives identical bytes and equal SHA-256 hashes | GET /cases/{n}/report twice. | Both responses are 200 attachments with identical bodies; the SHA-256 of each body is equal and equals the content_hash stored in both reports rows and in both report.export audit rows. | As expected; every assertion held. | bytes_identical: True; sha256_equal: True; report_size_bytes_equal: True; reports_rows_with_same_hash: 2; report_export_audits_with_same_hash: 2 | PASS | `tests/mandatory/test_t6_repeatable_report.py` |
| T-final.1 | Malformed artifacts are rejected whole with stable codes | Upload security-malformed (truncated JSON), security-not-json (binary bytes), security-wrong-schema (schema_version "2") and security-empty (0 bytes) to the same case. | Each gets 422 with the outcomes.json code (INVALID_JSON, NOT_UTF8, UNSUPPORTED_SCHEMA, EMPTY_FILE) recorded in an evidence.upload failure audit row, a safe public message, no events and no stored file; the case keeps no verified evidence. | As expected; every assertion held. | rejections: security-malformed: 422 INVALID_JSON; security-not-json: 422 NOT_UTF8; security-wrong-schema: 422 UNSUPPORTED_SCHEMA; security-empty: 422 EMPTY_FILE; verified_evidence: 0; files_kept: 0 | PASS | `tests/mandatory/test_tfinal_robustness.py` |
| T-final.2 | Oversized uploads and too many events are refused without storing anything | (a) normal-01 padded to 2 MiB + 1 byte; (b) a 3 MiB multipart request; (c) a valid artifact with 5,001 events. | (a) 413 FILE_TOO_LARGE, audited; (b) 413 before the body is parsed; (c) 422 TOO_MANY_EVENTS, audited with a rejected evidence row. No events, no verified evidence and no stored or temporary file afterwards. | As expected; every assertion held. | limit_plus_one: 2097153 bytes -> 413 FILE_TOO_LARGE (audited); three_mib_request: 413 before the form is parsed; 5001_events: 422 TOO_MANY_EVENTS (audited, rejected row); files_kept: 0 | PASS | `tests/mandatory/test_tfinal_robustness.py` |
| T-final.3 | Unauthorized upload attempts are refused and the case stays untouched | POST /cases/{n}/evidence with a valid artifact (a) with no session, (b) as the other Analyst, (c) as the owner without a CSRF token. | (a) 401 AUTH_REQUIRED with no audit row (application.md §1); (b) 404 NOT_FOUND audited as access.denied with required_role owner; (c) 403 CSRF_FAILED audited as csrf.rejected. No evidence is stored. | As expected; every assertion held. | anonymous: 401 AUTH_REQUIRED, not audited; other_analyst: 404 NOT_FOUND, access.denied (required_role=owner); missing_csrf: 403 CSRF_FAILED, csrf.rejected; evidence_rows: 0 | PASS | `tests/mandatory/test_tfinal_robustness.py` |
| T-final.4 | A second upload is refused, while a rejected upload does not use up the case | Case A: upload normal-01, then upload it again. Case B: upload security-tampered (rejected), then the genuine adverse-01. | Case A: the first upload is verified and the repeat gets 409 EVIDENCE_ALREADY_VERIFIED (audited) with still one evidence row, one analysis and one stored file. Case B: HASH_MISMATCH, then the genuine file is verified (D-17). | As expected; every assertion held. | case_a: 303 verified, then 409 EVIDENCE_ALREADY_VERIFIED; 1 evidence, 1 analysis; case_b: 422 HASH_MISMATCH, then 303 verified; stored_files: 2 | PASS | `tests/mandatory/test_tfinal_robustness.py` |
| T-final.5 | An unexpected failure returns a generic 500 and leaves no partial state | Upload normal-01 during the injected failure; GET /healthz while the database is unavailable; then upload normal-01 again with the fault removed. | The upload gets 500 with the generic HTML message and no path, SQL or exception name; the transaction is rolled back (no evidence, events or analysis, case still open, no stored or temporary file). /healthz returns the JSON body {code: INTERNAL_ERROR, generic message, request_id}. The retry is verified. | As expected; every assertion held. | upload_during_fault: 500 generic HTML page, no path/SQL/exception name; rolled_back: 0 evidence, 0 events, 0 analysis, case open, 0 files; json_route: code: INTERNAL_ERROR; message: An unexpected error occurred.; request_id: tfinal-safe-failure; retry: 303 verified | PASS | `tests/mandatory/test_tfinal_robustness.py` |
| T-final.6 | A restart keeps data, notes, results, audit rows and sessions, and resets the rate limiter | Stop instance 1 and start instance 2 with the same settings (same database and upload directory). Reuse the Analyst's session cookie, open the case, export the report again and sign in from a new client. | Every stored row (cases, evidence, events, skipped records, results, rule matches, notes, reports, audit) is unchanged; the stored artifact still matches its manifest digest; the orphaned temporary file is removed (D-18); the old session cookie still works (sessions are stored server-side); the new report has the same SHA-256; the sign-in that was locked (429) now succeeds (D-26). | As expected; every assertion held. | rows_unchanged: audit_events: 17; cases: 2; evidence: 2; events: 12; skipped_records: 0; analysis_results: 1; rule_matches: 2; notes: 1; reports: 1; orphan_temp_removed: True; artifact_sha256_matches_manifest: True; session_cookie_after_restart: 200 /api/me and case page with note; report_sha256_equal_across_restart: True; login_before_restart: 429; login_after_restart: 303 | PASS | `tests/mandatory/test_tfinal_robustness.py` |

## 3. Automated test suite

Command: `uv run pytest --cov` over the whole suite (exit code 0).

| Tests | Passed | Failed | Errors | Skipped | Known-defect xfails | Pass rate |
|---|---|---|---|---|---|---|
| 1417 | 1414 | 0 | 0 | 3 | 0 | 100.00% |

Pass rate = passed / executed, where executed = all tests minus skipped tests. A known-defect xfail counts as executed and not passed.

| Area | Tests | Passed | Failed | Errors | Skipped | Xfailed |
|---|---|---|---|---|---|---|
| tests (top level) | 902 | 900 | 0 | 0 | 2 | 0 |
| tests/engine | 278 | 277 | 0 | 0 | 1 | 0 |
| tests/mandatory | 14 | 14 | 0 | 0 | 0 | 0 |
| tests/security | 223 | 223 | 0 | 0 | 0 | 0 |

Skipped tests (by design):

- tests.engine.test_fixture_corpus::test_fixture_matches_expected_outcome[security-tampered]: hash-level rejection; the pipeline never hashes (S06b)
- tests.test_init_secret::test_keeping_an_existing_key_still_tightens_permissions: POSIX file modes
- tests.test_init_secret::test_new_env_file_is_private: POSIX file modes

Known defects (strict xfails):

- none

### Coverage of `src/evidence_desk`

| Line coverage | Branch coverage | Line+branch (coverage.py total) | Statements | Branches |
|---|---|---|---|---|
| 97.99% | 91.59% | 96.98% | 3633 | 678 |

## 4. Detection metrics over the S03 corpus

Rules: the 6 active rules a freshly started app seeds from the catalogue. Threshold: the stored default, **5**. Runner: `run_pipeline`, the same engine call the intake service makes after the hash check. `security-tampered` is left out because it is rejected by the hash check before parsing (T4).

### 4.1 Rule coverage

**100%** of catalogue rules fire on at least one normal or adverse fixture. Every rule fires.

| Rule | Name | Version | Weight | Fires on (normal/adverse) | Fixtures matched (whole corpus) |
|---|---|---|---|---|---|
| R-ANON | Anonymisation service | v1 | 2 | normal-04-messy-types, adverse-03-bookmarks, adverse-04-threshold-boundary | 3 |
| R-ANTI | Anti-forensics activity | v1 | 4 | adverse-02-anti-forensics | 1 |
| R-CRED | Credential theft tooling | v1 | 5 | adverse-01-credential-tools | 1 |
| R-EXEC | Executable or script download | v1 | 3 | normal-02-developer, adverse-01-credential-tools, adverse-02-anti-forensics | 3 |
| R-EXFIL | File-sharing or paste site | v1 | 3 | adverse-02-anti-forensics, adverse-03-bookmarks, adverse-04-threshold-boundary | 3 |
| R-EXPL | Exploit or leak forum | v1 | 4 | adverse-03-bookmarks | 1 |

### 4.2 False positives, false negatives and confusion table

Positive = labelled adverse; predicted positive = decision `flagged`.

|  | Predicted flagged | Predicted clear |
|---|---|---|
| Adverse (4) | TP 4 | FN 0 |
| Normal (4) | FP 0 | TN 4 |

- False positives (normal fixtures flagged): 0
- False negatives (adverse fixtures not flagged): 0
- Adverse fixtures not detected by exactly their intended rules: 0

### 4.3 Per-fixture outcomes

Expected values come from `tests/fixtures/expected/outcomes.json`.

| Fixture | Label | Expected | Actual | Score | Intended rules | Matched rules | As expected |
|---|---|---|---|---|---|---|---|
| normal-01-student | normal | clear | clear | 0 | - | - | yes |
| normal-02-developer | normal | clear | clear | 3 | R-EXEC | R-EXEC | yes |
| normal-03-shopper | normal | clear | clear | 0 | - | - | yes |
| normal-04-messy-types | normal | clear | clear | 2 | R-ANON | R-ANON | yes |
| adverse-01-credential-tools | adverse | flagged | flagged | 8 | R-CRED, R-EXEC | R-CRED, R-EXEC | yes |
| adverse-02-anti-forensics | adverse | flagged | flagged | 10 | R-ANTI, R-EXEC, R-EXFIL | R-ANTI, R-EXEC, R-EXFIL | yes |
| adverse-03-bookmarks | adverse | flagged | flagged | 9 | R-ANON, R-EXFIL, R-EXPL | R-ANON, R-EXFIL, R-EXPL | yes |
| adverse-04-threshold-boundary | adverse | flagged | flagged | 5 | R-ANON, R-EXFIL | R-ANON, R-EXFIL | yes |
| edge-timezones | edge | clear | clear | 0 | - | - | yes |
| edge-missing-fields | edge | clear | clear | 0 | - | - | yes |
| edge-duplicates | edge | clear | clear | 0 | - | - | yes |
| edge-naive-no-tz | edge | clear | clear | 0 | - | - | yes |
| security-malformed | security | rejected INVALID_JSON | rejected INVALID_JSON | - | - | - | yes |
| security-wrong-schema | security | rejected UNSUPPORTED_SCHEMA | rejected UNSUPPORTED_SCHEMA | - | - | - | yes |
| security-not-json | security | rejected NOT_UTF8 | rejected NOT_UTF8 | - | - | - | yes |
| security-empty | security | rejected EMPTY_FILE | rejected EMPTY_FILE | - | - | - | yes |

## 5. Decision latency per fixture

- **Pipeline:** 20 in-process runs of `run_pipeline` (parse, validate, deduplicate, score) per fixture.
- **HTTP upload:** 5 full `POST /cases/{n}/evidence` requests per fixture through the TestClient, each into a new case: CSRF, ownership, rate limit, streaming, SHA-256 check, pipeline, one-transaction persistence and audit. Case creation and manifest registration are not timed. `security-tampered` is timed against adverse-01's manifest (rejected with HASH_MISMATCH).
- Median and p95 in milliseconds; p95 is the nearest-rank value, so with 5 samples it is the slowest run. Timings depend on the machine and vary between runs.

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
