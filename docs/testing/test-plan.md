# EvidenceDesk test plan

Status: written in session S11b (issue #28). The measured results are in [results.md](results.md), which `scripts/measure.py` generates; do not edit that file by hand.

This plan covers the approved scope only: one synthetic JSON artifact format, two roles and a local server-rendered app (D-01, D-02, D-04). Every fixture is synthetic. No figure here or in `results.md` is a real-world detection-accuracy claim.

## 1. Strategy

The tests are layered so that a failure points at one layer:

| Layer | Where | What it proves |
|---|---|---|
| Engine (pure functions) | `tests/engine/` | Parsing, aliases, timestamps, quarantine, deduplication, rule matching and scoring, with no DB or HTTP. `test_fixture_corpus.py` is the single parametrized runner over `tests/fixtures/expected/outcomes.json` (D-35). |
| Data layer and services | `tests/test_repositories.py`, `tests/test_migrations.py`, `tests/test_database.py`, `tests/test_rules_catalogue.py`, `tests/test_maintenance.py` | Parameterised SQL, migrations, catalogue seeding, the one-verified-artifact index, backup and restore. |
| Application (HTTP) | `tests/test_*.py` | Each feature through the real routes: auth, cases, manifests, intake, dashboard and timeline, notes, threshold, audit view, report. |
| Misuse and security (S11a, D-37) | `tests/security/` | The route × role matrix, CSRF, object ownership, upload abuse, rate limits, redaction and safe errors, each tagged with its threat ID. |
| Mandatory evaluation cases (S11b, D-36) | `tests/mandatory/` | T1–T6 and T-final, end to end through the real app with the committed fixtures and trusted manifests. |
| Measurement | `scripts/measure.py` | Pass rate, coverage, rule coverage, false positives and negatives, and latency, written to `results.md`. |

Rules every test follows:

- Tests use the real app from `create_app(settings)` with a temporary SQLite database and upload directory per test (`tests/conftest.py`). Nothing is shared between tests.
- Inputs are the committed S03 fixtures and their manifests. Oversized and too-many-events inputs are generated inside the test and never committed (D-34).
- A test that finds a defect is not weakened or skipped. It is marked `pytest.mark.xfail(strict=True, reason="<defect>")`, which shows up as a known defect in `results.md` until it is fixed.
- Each mandatory test's docstring states `ID`, `Title`, `Preconditions`, `Input` and `Expected`. Collection fails if one is missing (`tests/mandatory/conftest.py`).

## 2. Traceability: functional requirements → tests

| FR | Requirement | Mandatory cases | Other tests |
|---|---|---|---|
| FR-1 | Case intake: authenticated upload with a trusted manifest; type, size, schema and field validation; server-side IDs | T-final.1, T-final.2, T-final.3, T-final.4, T5.2 | `tests/test_evidence_intake.py`, `tests/test_cases_and_manifests.py`, `tests/test_case_access.py`, `tests/security/test_upload_abuse.py`, `tests/test_fixture_manifests.py` |
| FR-2 | SHA-256 check against the separate trusted manifest; reject and record a mismatch | T4, T-final.4 | `tests/test_evidence_intake.py::test_tampered_artifact_is_rejected_before_parsing`, `tests/test_fixture_manifests.py`, `tests/security/test_upload_abuse.py::test_manifest_from_a_different_case` |
| FR-3 | Parse visits, downloads and bookmarks; keep type and source fields | T2, T3 | `tests/engine/test_artifact.py`, `tests/engine/test_fixture_corpus.py` |
| FR-4 | One UTC timeline with all three types, sorted, exact duplicates removed | T1.1, T1.2, T2, T3 | `tests/engine/test_dedupe.py`, `tests/engine/test_pipeline.py`, `tests/engine/test_fixture_corpus.py`, `tests/test_case_dashboard.py` |
| FR-5 | Versioned weighted rules, threshold with confirmation, stored score and reasons | T5.1 (threshold cannot be changed by an Analyst), T6 (flagged result in the report) | `tests/engine/test_rules.py`, `tests/engine/test_fixture_corpus.py`, `tests/test_rules_catalogue.py`, `tests/test_admin_threshold.py` (confirmation: cancel, confirm, audit, expiry, stale, bypass), `tests/test_case_dashboard.py` |
| FR-6 | Validated, length-limited, audited notes | T5.2 (Admin cannot add a note), T-final.6 (note survives a restart) | `tests/test_notes.py` |
| FR-7 | Deterministic HTML report | T6, T-final.6 (same hash after a restart) | `tests/test_report.py` |

The "Confirmation" demonstration in `TESTING_AND_FIXTURES.md` (cancel, confirm, audit, no bypass) is covered by `tests/test_admin_threshold.py` and by T5.1, which replays the Admin's real signed token as an Analyst.

## 3. Mandatory cases → files

| ID | Case | File | Fixture(s) |
|---|---|---|---|
| T1.1, T1.2 | Timezone normalisation; timestamps with no timezone | `tests/mandatory/test_t1_timezone.py` | `edge-timezones`, `edge-naive-no-tz` |
| T2 | Missing fields in all three types | `tests/mandatory/test_t2_missing_fields.py` | `edge-missing-fields` |
| T3 | Duplicates in all three types; none across types | `tests/mandatory/test_t3_duplicates.py` | `edge-duplicates` |
| T4 | Altered evidence → `HASH_MISMATCH` | `tests/mandatory/test_t4_altered_evidence.py` | `security-tampered` with adverse-01's manifest |
| T5.1, T5.2 | Analyst denied every Admin route; Admin denied every owner route | `tests/mandatory/test_t5_access_roles.py` | `normal-01-student` |
| T6 | Repeatable report | `tests/mandatory/test_t6_repeatable_report.py` | `adverse-01-credential-tools` |
| T-final.1 | Malformed input | `tests/mandatory/test_tfinal_robustness.py` | `security-malformed`, `security-not-json`, `security-wrong-schema`, `security-empty` |
| T-final.2 | Oversized input and too many events | same file | generated in the test |
| T-final.3 | Unauthorized requests (no session, other Analyst, no CSRF) | same file | `normal-01-student` |
| T-final.4 | Repeated submission; re-upload after a rejection | same file | `normal-01-student`, `security-tampered`, `adverse-01-credential-tools` |
| T-final.5 | Safe failure (500 `INTERNAL_ERROR`, rollback) | same file | `normal-01-student` |
| T-final.6 | Restart recovery (data, notes, results, audit, session; limiter reset) | same file | `adverse-01-credential-tools`, `security-tampered` |

T5 reads its route lists from the S11a route matrix (`tests/security/test_route_matrix.py`), so a route added to that table is covered by T5 without a second list.

## 4. Misuse suite → threats

Threat IDs are those of `docs/security/threat-model.md`.

| File | What it covers | Threats |
|---|---|---|
| `tests/security/test_route_matrix.py` | Every installed route × anonymous, owner, other Analyst and Admin; one audit row per denial; every POST without CSRF; anonymous requests not audited; Admin header view keeps notes out. Includes `/admin/users*` and `/account*` | TH-01, TH-02, TH-03, TH-04, TH-10, TH-14, TH-19, TH-22, TH-23, TH-24, TH-25, TH-26, TH-27 |
| `tests/security/test_upload_abuse.py` | Size limit at, and one byte over, 2 MiB; multipart guard; empty, non-UTF-8, deeply nested, huge-integer and NaN input; wrong extension; path-like filenames; repeated upload; foreign or non-numeric manifest ID; upload rate limit | TH-07, TH-08, TH-10, TH-20 |
| `tests/security/test_redaction.py` | Passwords, tokens, cookies, artifact URLs and note bodies stay out of audit rows and logs | TH-15 |
| `tests/security/test_safe_errors.py` | Every error code through HTTP with a fixed message; unhandled database error gives a generic 500 with security headers | TH-04, TH-08, TH-14, TH-16, TH-20 |
| `tests/test_rate_limit.py`, `tests/test_login_enumeration.py` | Login limiter; constant-cost login for unknown users. Does **not** cover `/account/password` or `/account/username` (TH-24) | TH-05, TH-06 |
| `tests/test_session_tokens.py`, `tests/test_auth.py` | HMAC-stored sessions; secret rotation; hardened cookie; append-only audit table | TH-17, TH-18, TH-25 |
| `tests/test_report.py` | Report escaping, no scripts or remote content, owner-only access | TH-13 |
| `tests/mandatory/test_t5_access_roles.py` | T5.1 Analyst denied every Admin route in `ADMIN_ROUTES`; T5.2 Admin denied every owner route. `/admin/users*` is excluded from T5.1's list | TH-01, TH-02 |
| `tests/test_audit_allowlist.py` | Per-action metadata allowlist, including `user.username_change` (`new_username` only) and the other `user.*` actions | TH-15, TH-25 |
| `tests/test_account_management.py` (pending PR) | Admin password reset, promote, disable/enable, self-disable, session revocation, self-service password and username change | TH-22, TH-23, TH-24, TH-25, TH-26, TH-27, TH-28 |

## 5. Fixtures

The corpus is defined in `docs/contracts/artifact-and-manifest.md` §4 and generated deterministically by `uv run python scripts/make_fixtures.py` (S03, D-34). `tests/test_fixture_manifests.py` checks that the committed manifests match the committed fixtures.

| Category | Fixtures | Used by |
|---|---|---|
| Normal (4) | `normal-01-student`, `normal-02-developer`, `normal-03-shopper`, `normal-04-messy-types` | false-positive count, T5, T-final |
| Adverse (4) | `adverse-01-credential-tools`, `adverse-02-anti-forensics`, `adverse-03-bookmarks` (bookmark matches only), `adverse-04-threshold-boundary` (score equal to the threshold) | false-negative count, rule coverage, T6, T-final |
| Edge (4) | `edge-timezones`, `edge-missing-fields`, `edge-duplicates`, `edge-naive-no-tz` | T1, T2, T3 |
| Security (5) | `security-tampered` (no manifest of its own), `security-malformed`, `security-wrong-schema`, `security-not-json`, `security-empty` | T4, T-final |
| Generated in tests | 2 MiB + 1 byte, 3 MiB request, 5,001 events | T-final.2, `tests/security/test_upload_abuse.py` |

Expected results for every fixture live in one file, `tests/fixtures/expected/outcomes.json`, and the mandatory cases read their expectations from it rather than repeating them.

## 6. Metric definitions

All metrics are produced by `scripts/measure.py`.

| Metric | Definition |
|---|---|
| Automated test pass rate | passed ÷ executed, where executed = all collected tests minus skipped tests. A strict xfail (known defect) counts as executed and not passed. |
| Coverage | coverage.py over `src/evidence_desk` with branch measurement on: line coverage (covered statements ÷ statements), branch coverage (covered branches ÷ branches) and coverage.py's combined line+branch total, which is the figure CI gates at 80%. |
| Rule coverage | Share of the active catalogue rules (as seeded into a fresh database) that match at least one event in at least one normal or adverse fixture. Rules that never fire are listed by code. |
| False positive | A normal fixture whose decision is `flagged`. |
| False negative | An adverse fixture whose decision is not `flagged`. `results.md` also lists adverse fixtures that were flagged by rules other than the intended ones in `outcomes.json`. |
| Confusion table | Positive = labelled adverse; predicted positive = `flagged`. Edge and security fixtures are not labelled normal or adverse and are reported per fixture only. |
| Threshold | The value stored by a freshly initialised database (`settings.score_threshold`, default 5, D-21). |
| Pipeline latency | Wall-clock time of `run_pipeline(payload, stored rules, threshold)` (parse, validate, deduplicate, score), 20 runs per fixture; median and nearest-rank p95 in ms. `security-tampered` is excluded because the pipeline never sees it (D-12). |
| HTTP latency | Wall-clock time of one `POST /cases/{n}/evidence` through the TestClient, 5 runs per fixture, each into a new case; median and nearest-rank p95 in ms. Case creation and manifest registration are not timed. |

Timings depend on the machine and vary between runs; everything else in `results.md` is deterministic for a given commit.

## 7. How to reproduce

From a clean checkout:

```
uv sync --all-extras
make check                                   # ruff, strict mypy, pytest
uv run ruff format --check .
uv run pytest tests/mandatory -v             # the mandatory cases only
uv run pytest --cov --cov-report=term-missing --cov-fail-under=80   # the CI command
uv run python scripts/measure.py             # regenerates docs/testing/results.md
```

To record the mandatory results as JSON without the rest of the measurement:

```
MANDATORY_RESULTS_PATH=mandatory.json uv run pytest tests/mandatory
```

`scripts/measure.py` uses a temporary database and upload directory and never touches `var/`. It exits non-zero if a mandatory case or any test in the suite fails, after writing `results.md`.

## 8. Acceptance criteria and where they are evidenced

| Criterion (approved plan, p. 3) | Evidence |
|---|---|
| All seven FRs demonstrable | §2 of this plan; `results.md` §2 (mandatory cases) and §3 (suite) |
| At least 80% of automated tests pass | `results.md` §1 and §3: pass rate and counts |
| Zero unresolved critical authorization, injection, secret-exposure or unsafe-file-handling defects | `results.md` §1 and §3: `tests/security` failures and the list of open strict xfails (known defects) |
| Rule coverage; add a fixture for rules that never fire | `results.md` §4.1. A rule that never fires is listed there and needs a fixture from S03's generator |
| False positives and false negatives against labelled fixtures | `results.md` §4.2 and §4.3 |
| Latency per fixture with the same runner | `results.md` §5 |
| T1–T6 and T-final, each with input, expected, actual, evidence and pass/fail | `results.md` §2, produced from the docstrings and the evidence each test records |
