# Testing, Fixtures and Evaluation

The fixture corpus, expected scores and codes are fixed in `docs/contracts/artifact-and-manifest.md` §4. Test locations follow D-34 to D-37: `tests/fixtures/`, `tests/engine/`, `tests/security/`, `tests/mandatory/` and `scripts/measure.py`.

## Test timing
- W1: define strategy, fixture categories and expected-outcome format.
- W3: write parser, timestamp, timeline and duplicate tests.
- W4 (S11a): write/run RBAC, confirmation, CSRF, secret-handling, upload-validation and safe-error misuse tests.
- W5: full regression, measurement and defect fixing. Do not defer all test design to W5.

Use deterministic sanitized fixtures, one expected-outcome file and one fixture runner where practical.

## Required fixtures
| Category | Coverage |
|---|---|
| Normal (3–4) | Valid history, download and bookmark records; mixed timezone formats. |
| Adverse (3–4) | Seeded rule matches across event types; at least one adverse bookmark rule match. |
| Missing fields | Missing optional and malformed required fields across all three event types. |
| Duplicate | Exact duplicates within and across history, downloads and bookmarks. |
| Security | Tampered artifact, malformed JSON, oversized upload and repeated submission. |

Include `Z` timestamps, explicit offsets, timezone-naive values exercising the agreed policy, missing fields, inconsistent but supported event-type representations and realistic duplicates.

## Mandatory tests
| ID | Demonstration |
|---|---|
| T1 | Mixed timezone normalization; document timezone-naive behavior. |
| T2 | Missing/deleted fields across history, downloads and bookmarks; safe clear handling. |
| T3 | Duplicate handling across all three event types. |
| T4 | Change artifact after manifest creation; reject and record SHA-256 mismatch. |
| T5 | Analyst cannot perform Admin-only actions; deny and log. |
| T6 | Generate report twice from unchanged data and compare output hashes. |
| T-final | Malformed/oversized input, unauthorized request, repeated submission, safe failure and restart recovery. |
| Confirmation | Admin can cancel/confirm threshold change; confirmed change audited; Analyst/direct request cannot bypass authorization. |

For each test record ID/title, preconditions/fixture, input/action, expected result, actual result, evidence, pass/fail and defect reference.

## Metrics
- Rule coverage: percentage of defined rules firing at least once across fixtures.
- False positives: normal fixtures incorrectly flagged.
- False negatives: seeded adverse fixtures not detected by intended rules/threshold.
- Latency: per-fixture decision time using the same runner.
- Automated test pass rate: target at least 80%.
- Critical defects: zero unresolved critical authorization, injection, secret-exposure or unsafe-file-handling defects.

Do not present results from a small synthetic fixture set as real-world detection accuracy.
