# Requirements and Acceptance Evidence

## Objectives
1. Produce a complete input-to-result workflow.
2. Make warnings, scores and verification results explainable.
3. Protect stored data, credentials, sessions, uploads and logs according to a threat model.
4. Measure effectiveness with repeatable positive, negative, edge-case and misuse tests.

## Functional requirements
| ID | Requirement | MVP implementation | Evidence |
|---|---|---|---|
| FR-1 | Case intake | Authenticated upload of synthetic JSON plus trusted manifest; validate type, size, schema and fields; server-generated IDs. | T-final, T5 |
| FR-2 | Hash verification | Calculate SHA-256 and compare with expected digest in separate trusted manifest; reject mismatch and record result. | T4 |
| FR-3 | Parsing | Parse history, downloads and bookmarks; preserve event type/source fields. | T2, T3 |
| FR-4 | Unified timeline | Include all three event types; normalize timestamps to UTC, sort and deduplicate exact duplicates using documented fingerprint. | T1–T3 |
| FR-5 | Keyword filters | Predefined weighted rules with name, version, keywords and weight. Admin threshold changes require explicit confirmation. Store matched rules, score, threshold and reasons. | Normal/adverse fixtures; confirmation test |
| FR-6 | Notes | Validated, length-limited plain-text case notes; audit note activity. | Unit test |
| FR-7 | Reports | Deterministic exportable HTML with decision, explanation and evidence; browser print may create PDF. | T6 |

## Cross-cutting requirements
- Validate untrusted input server-side; generate IDs server-side; parameterize database queries.
- Use stable safe errors; do not expose stack traces.
- Enforce roles server-side on every protected action.
- Use CSRF protection for cookie-session state changes.
- Redact secrets and unnecessary personal data from logs.
- Store rule names/versions, threshold, score and reasons so results are reproducible.
- Link report claims to tests, screenshots, logs or measurements.

## Dashboard/evidence view
Show case status, severity/triage score where relevant, matched evidence/reasons, recommended analyst action, case history and basic search/filters. No charts or advanced analytics.

## Acceptance criteria
All seven FRs demonstrable; at least 80% automated tests pass; zero unresolved critical authorization, injection, secret-exposure or unsafe-file-handling defects. Report rule coverage, false positives, false negatives and per-fixture decision latency.
