# EvidenceDesk: limitations and ethics statement

Session S14 (issue #35). This is the limitations and ethics deliverable required by the brief and the approved plan (p. 3, "Deliverables and demonstration"). The [final report](final-report.md) links here. Each limitation gives its reason and its evidence: a decision ID, a contract section, a code path or a test.

## Part A: limitations

### A1. What the system accepts

| Limitation | Detail and reason | Evidence |
|---|---|---|
| **One synthetic JSON format.** | Only artifact format v1 (`"format": "evidencedesk.browser-artifact"`, `"schema_version": "1"`) is accepted. Other schemas are rejected whole with `UNSUPPORTED_SCHEMA`. There is no CSV, no SQLite `History` database and no other browser's export format. This is the approved scope. | D-01; [`artifact-and-manifest.md` §1](../contracts/artifact-and-manifest.md#1-artifact-format-v1); `tests/engine/test_artifact.py::test_wrong_format_or_schema_is_unsupported`; T-final.1 |
| **No live browser acquisition.** | EvidenceDesk never reads a browser profile, a device or a disk image. An artifact reaches it only as a file someone else prepared. So it can say nothing about how the data was collected. | D-01; approved plan p. 1 ("Direct acquisition from browser databases … not required") and p. 3 ("Stated limitations") |
| **A narrow timestamp grammar.** | Only `YYYY-MM-DDTHH:MM:SS[.fraction][Z\|z\|±HH:MM]` and integer epoch seconds are accepted. Other valid ISO-8601 spellings (no seconds, a space separator, `+0500`) are quarantined as `INVALID_TIMESTAMP`. Naive times are never guessed: without `source_timezone` they are quarantined as `NAIVE_TIMESTAMP`. | D-14; [`artifact-and-manifest.md` §1.5 and §5](../contracts/artifact-and-manifest.md#5-clarifications-ratified-after-wave-1-2026-11-29); `tests/engine/test_artifact.py::test_invalid_timestamp_values`; T1.2 |
| **DST-ambiguous local times use `fold=0`.** | A naive local time that falls in a DST overlap or gap is resolved with Python's default. The original value is always kept beside the UTC value, so a reviewer can see it. | [`artifact-and-manifest.md` §1.5](../contracts/artifact-and-manifest.md#15-timestamps); `tests/engine/test_artifact.py::test_dst_edge_uses_fold_zero` |
| **Exact duplicates only.** | Deduplication removes records with the same type, UTC instant and URL, plus `filename` or `folder` (D-15). Near-duplicates, such as the same page a second later or a URL with a different query string, are kept. Cross-type matches are never merged. | D-15; `tests/engine/test_dedupe.py::test_same_url_at_a_different_time_is_not_a_duplicate`; T3 |
| **One verified artifact per case.** | A case represents one synthetic profile. Correlating several artifacts in one case is out of scope ("advanced forensic correlation"). | D-17; approved plan p. 1; T-final.4 |

### A2. Triage and measurement

| Limitation | Detail and reason | Evidence |
|---|---|---|
| **Rule-based substring triage.** | A rule fires when a keyword appears as a case-insensitive substring of the chosen fields. It has no context, no word boundaries and no notion of intent. It **over-matches**: `.bat` matches the filename `notes.batch.txt`, and "free vpn" matches an article *comparing* free VPNs (normal-04 scores 2 on R-ANON for exactly that). It **under-matches** anything not in the keyword list. It is triage, not an AI or malware verdict. | D-20; [`analysis-and-report.md` §2](../contracts/analysis-and-report.md#2-catalogue-v1) ("Known limitation"); `tests/engine/test_rules.py::test_known_overmatch_limitation_is_substring_based`; [`results.md` §4.3](../testing/results.md#43-per-fixture-outcomes) |
| **A distinct-rule score.** | The score is the sum of the weights of the distinct rules that matched. Ten matching events count the same as one, so the score says nothing about volume. Every matching event is still listed as evidence. | D-20; `tests/engine/test_rules.py::test_weight_is_counted_once_per_rule_however_many_events_match` |
| **A small synthetic corpus, so the metrics do not generalise.** | Rule coverage of 100%, FP 0/4 and FN 0/4 were measured on **8 labelled fixtures** (4 normal, 4 adverse) that were written together with the rules, to exercise them ([`results.md` §4](../testing/results.md#4-detection-metrics-over-the-s03-corpus)). They show that the implementation meets its own specification. They are **not** an estimate of precision, recall or accuracy on real browsing data, and must not be quoted as one. Latency was measured on one machine through an in-process TestClient ([`results.md` §5](../testing/results.md#5-decision-latency-per-fixture)), so it excludes network and browser time and will vary. | `results.md` header note; [`test-plan.md` §6](../testing/test-plan.md#6-metric-definitions) |

### A3. Integrity and audit

| Limitation | Detail and reason | Evidence |
|---|---|---|
| **SHA-256 proves byte equality with the registered manifest, not provenance.** | A match proves the uploaded bytes are identical to the bytes the custodian hashed. It does **not** prove who created the data, where it came from, or that it was genuine or complete when it was hashed. A manifest made for fabricated data matches that fabricated data perfectly. There are no digital signatures and no chain of custody. | D-13; [threat model §4](../security/threat-model.md#4-manifest-trust-model-ta-condition-c2); T4 |
| **The same-person caveat.** | The check is only as independent as the people behind it. It shows nothing about authenticity, and only detects changes made *after* the manifest was created, when any of these holds: one person holds both the Admin and the Analyst account, or the two collude; someone can run the operator CLI (`register-manifest`); someone can write to the SQLite file or the manifest directory. In this project the fixture generator writes each fixture and its manifest side by side, so anyone who can change the repository can regenerate both together. | D-10, D-13; [threat model §4](../security/threat-model.md#4-manifest-trust-model-ta-condition-c2) ("The same-person caveat"); `tests/test_case_access.py::test_cli_registration_is_audited_with_actor_cli` |
| **Audit triggers are not cryptographic.** | `audit_events` is append-only through the application (no update or delete method) and through SQLite triggers that abort `UPDATE` and `DELETE`. Anyone who can open the database file can drop the triggers, edit rows and recreate them, or replace the file. There is no hash chain or signature, so such an edit cannot be detected afterwards. The approved plan accepts this ("Not cryptographically tamper-proof"). | approved plan p. 2; [threat model](../security/threat-model.md#2-stride-threats) TH-17 and TH-21; `tests/test_auth.py::test_audit_table_rejects_update_and_delete` |
| **The correlation ID can come from the client.** | `X-Request-ID` is accepted from the request (truncated to 64 characters). It joins log lines to audit rows but is not evidence by itself. | [threat model](../security/threat-model.md#2-stride-threats) TH-19; `web/middleware.py::RequestContextMiddleware` |

### A4. Deployment and operation

| Limitation | Detail and reason | Evidence |
|---|---|---|
| **The rate limiter is in memory, resets on restart, and is per process.** | Login (5 per 5 min per IP and username) and upload (10 per 10 min per user) limits live in the process. They reset on every restart and are not shared between processes. Locally every client is `127.0.0.1`, so the per-IP part adds nothing. There is no global cap across usernames. | D-26; approved plan p. 3 ("Stated limitations"); T-final.6 (429 before restart, 303 after); [threat model §6](../security/threat-model.md#6-residual-risks-and-limitations) |
| **Localhost HTTP, no TLS.** | `make run` serves `http://127.0.0.1:8000`, and the session cookie's `Secure` flag is off by default. Passwords and cookies cross the loopback interface in clear text. That is acceptable only because the traffic never leaves the machine. Any shared deployment needs HTTPS and `EVIDENCE_DESK_SESSION_COOKIE_SECURE=true`. Production hosting is out of scope. | D-04; [threat model §6](../security/threat-model.md#6-residual-risks-and-limitations) |
| **No case closing and no account deletion.** | The schema has a `closed` case status, but no route or CLI command sets it. Accounts can be disabled, re-enabled, password-reset and promoted (web `/admin/users`, CLI `disable-user`, `enable-user`, `set-password`), added beyond the approved scope by the D-04 amendment of 2026-11-30, but they cannot be deleted. An Analyst promoted to Admin can no longer open the evidence, timeline, notes or report of the cases they own. Case closing and rule-editing UI remain out of scope. | D-04 (amended 2026-11-30); `db/migrations/0001_initial.sql`; `src/evidence_desk/cli.py`; `src/evidence_desk/web/routes/users.py` |
| **Nothing is encrypted at rest.** | The secret key protects session storage and signs confirmation tokens. It does not encrypt evidence, notes, results or the audit log. Passwords are Argon2id hashes. | [threat model §5](../security/threat-model.md#5-secrets-ta-condition-c4) |
| **Single-process assumptions.** | (a) At startup every file in `var/uploads/.tmp/` is deleted as orphaned (`services/intake.py::remove_orphaned_temp_files`). That is correct for one process, but a second process starting against the same `var/` would delete another's in-flight upload. (b) The rate limiter is per process (above). (c) A second verified upload for the same case is caught by the SQLite write lock and the partial unique index, but the design was not tested under multiple workers. | D-18; `tests/test_evidence_intake.py::test_orphaned_temp_files_are_removed_at_startup`, `::test_concurrent_verified_insert_is_caught_under_the_write_lock`; `tests/test_migrations.py::test_partial_unique_index_rejects_second_verified_evidence` |

### A5. Audit gaps accepted by decision

D-25 says "every denial is audited". Three exceptions were accepted deliberately, and each is tested as the intended behaviour.

| Behaviour | Why it was accepted | Evidence |
|---|---|---|
| **A `401 AUTH_REQUIRED` (no valid session) is not audited.** | Such a request carries no identity, and expired sessions make it routine. Auditing it would let anyone flood the log while adding no attributable record. D-25's "every denial" applies to signed-in users. | [`application.md` §1](../contracts/application.md#1-routes-and-access); decision-log [change record](../EvidenceDesk_Project_Context/DECISIONS_AND_OPEN_QUESTIONS.md#change-record) (2026-11-29, D-25/D-31); `tests/security/test_route_matrix.py::test_anonymous_request_is_refused_without_audit`, `tests/test_access_denied.py::test_unauthenticated_requests_are_not_audited_as_denials`; T-final.3 |
| **An Admin's 404 for a case that does not exist is not audited.** | The Admin may view every case header, so a missing case is not an ownership denial. None of the `required_role` values (`admin`, `analyst`, `owner`) fits it. An Analyst's 404, which may hide someone else's case, **is** audited. | `api/deps.py` (`CONTRACT-GAP` comment); `tests/test_case_access.py::test_admin_missing_case_is_a_plain_404`, `tests/test_access_denied.py::test_missing_and_foreign_cases_get_the_same_404_and_both_are_audited` |
| **Unauthenticated CSRF rejections are audited, so they can flood the log.** | The opposite trade-off. A cross-site request is an attack signal worth recording even without a session, so `csrf.rejected` is written with empty actor columns. Repeated forged requests can grow the audit table without limit. This is accepted for a local single-user tool. | [`application.md` §1 and §4](../contracts/application.md#4-audit-actions-and-metadata-allowlist-d-30); `tests/test_csrf_audit.py::test_rejection_without_a_session_is_audited_with_an_empty_actor`; [threat model §6](../security/threat-model.md#6-residual-risks-and-limitations) |

## Part B: ethics statement

### B1. Synthetic data only, and why

EvidenceDesk is built and tested only on **synthetic** artifacts (D-01; [`CLAUDE.md`](../../CLAUDE.md), "Fixtures are synthetic. Never commit real browsing data"). Every fixture is generated by [`scripts/make_fixtures.py`](../../scripts/make_fixtures.py) with fictional profiles and well-known public sites ([`artifact-and-manifest.md` §4](../contracts/artifact-and-manifest.md#4-fixture-corpus-d-34-and-d-35)).

Browsing history is among the most revealing personal data there is. It can expose health, sexuality, religion, politics, finances and relationships. A coursework tool has no lawful basis, consent process, retention policy or encryption at rest for such data ([threat model §6](../security/threat-model.md#6-residual-risks-and-limitations), "Synthetic data only"). Using synthetic data also means every expected outcome is known in advance, which is what makes the evaluation repeatable ([`outcomes.json`](../../tests/fixtures/expected/outcomes.json)).

The guides repeat the rule where users will see it ([`readme.md`](../../readme.md), [`setup.md`](../guides/setup.md), [`user-guide.md`](../guides/user-guide.md)).

### B2. Why a score is not proof

A flagged case means only that keywords from a fixed list appeared in some URLs, titles, filenames or folders. Their sum reached a threshold someone chose. That is a reason to look, not a finding. Some examples from the corpus:

- A developer downloading a Python installer scores 3 (normal-02).
- Reading an article that compares VPNs scores 2 (normal-04).
- A security student researching credential tools would match R-CRED.

The rules cannot tell curiosity, research, defence or a shared computer from misconduct ([A2](#a2-triage-and-measurement)).

So the disclaimer appears wherever a score does. The full text is on the case page analysis panel (`web/templates/cases/_analysis.html`) and in the exported report (`web/templates/report/report.html`), and a short form is on the threshold settings and confirmation pages (`web/templates/admin/`):

> "The triage score is an explainable review indicator based on keyword rules. It is not proof of malicious activity or user intent."

([`analysis-and-report.md` §3](../contracts/analysis-and-report.md#3-scoring-and-decision); D-21.) A **clear** result is not proof of benign activity either. The recommended action says so: "a clear result is not proof of benign activity."

Every score also comes with its reasons: each matched rule, its version, keywords and weight, and the exact events. A reviewer can check the claim instead of trusting it (D-22; `tests/test_case_dashboard.py::test_panel_shows_adverse_01_rule_details_and_resolved_events`).

### B3. Misuse against real people's browsing data, and the safeguards

The same workflow could be pointed at a real person's history: an employee, a partner, a student. It would then produce an official-looking report about them. The tool does not prevent this technically. Anyone can write a file in format v1. The safeguards below make such use harder to hide and limit what any one account can do. They are not a substitute for authorisation, consent and legal process, which are outside this tool.

- **Roles and least privilege** (D-25). An Analyst sees only their own cases. Others' cases return the same 404 as missing ones. The Admin cannot read timelines, notes or reports. Evidence: T5.1, T5.2 and `tests/security/test_route_matrix.py::test_route_role_matrix`.
- **Separation of duties** (D-10, D-11). The person who uploads the artifact cannot supply its expected digest. A second person, the custodian, must register a manifest first. This is a check on unilateral action, with the caveat that it fails if one person holds both roles ([A3](#a3-integrity-and-audit)).
- **Audit trail** (D-30; [`application.md` §4](../contracts/application.md#4-audit-actions-and-metadata-allowlist-d-30)). The log records who did what:
  - sign-ins, case creation, manifest registration and upload;
  - analysis runs, threshold changes, note creation and report export;
  - every denial of a signed-in user.

  The log is append-only through the application ([A3](#a3-integrity-and-audit)).
- **Confirmed configuration changes** (D-24). The threshold that flips decisions changes only through a signed two-step confirmation, with the old and new values audited. Results keep the threshold they used, so a change never silently rewrites history (D-22, D-23).

### B4. Data minimisation

The brief requires each module to record security-relevant actions "without retaining unnecessary sensitive data" (p. 1). EvidenceDesk applies this as follows:

- **Unknown fields are dropped** at parse time and never stored. Only the documented fields reach the database ([`artifact-and-manifest.md` §1.2](../contracts/artifact-and-manifest.md#12-event-records); `tests/engine/test_artifact.py::test_unknown_fields_are_dropped_and_never_stored`).
- **Skipped records keep no raw content.** A quarantined record stores only its index, its `record_id` if valid, a reason code and the field name. Its contents are not copied ([`artifact-and-manifest.md` §1.4](../contracts/artifact-and-manifest.md#14-quarantine-reason-codes); `tests/engine/test_artifact.py::test_skipped_record_never_stores_raw_content`).
- **Rejected files are not kept.** A tampered or malformed upload is deleted, and only its digests and error code are recorded (D-12, D-18; T4, T-final.1).
- **Redaction.** Audit metadata passes a per-action allowlist. Passwords, tokens, session IDs, cookies, artifact contents and note bodies are never written. Request logs record only method, path, status and duration (D-30; `tests/test_audit_allowlist.py::test_secrets_passed_as_metadata_are_never_stored`, `tests/security/test_redaction.py::test_session_keeps_sensitive_values_out_of_audit_and_logs`, `tests/test_notes.py::test_note_create_is_audited_without_the_body`).
- **The report contains no exporter identity, request ID or generation time** (D-33; `tests/test_report.py::test_adverse_01_content_section_order_and_no_runtime_leaks`).
- **Backups never include the secret key** ([`recovery.md` §5](../guides/recovery.md#what-the-backup-never-includes); `tests/test_maintenance.py::test_backup_excludes_env_files_and_tmp_directory`).

### B5. The human analyst's responsibility

EvidenceDesk organises and explains. It does not decide. The analyst is responsible for every conclusion drawn from it:

- **Read the evidence, not just the score.** The flagged recommendation tells the analyst to "review the matched evidence below and record findings in case notes before drawing conclusions" ([`analysis-and-report.md` §3](../contracts/analysis-and-report.md#3-scoring-and-decision)).
- **Look at what was not analysed.** Quarantined records, field warnings and removed duplicates are listed on the timeline and in the report, so nothing disappears silently (T2, T3; [`user-guide.md`](../guides/user-guide.md)).
- **State the limits when sharing a report.** The report itself says what the hash check does and does not prove, and carries the disclaimer ([`analysis-and-report.md` §6](../contracts/analysis-and-report.md#6-report-fr-7-and-d-33)). An analyst who forwards it should not present it as more than that.
- **Do not use the tool outside its scope.** Use synthetic or properly authorised data only, on a local machine, as described in [`setup.md`](../guides/setup.md).
