# Five-Week Roadmap and Teamwork

| Week | Focus | Exit check |
|---|---|---|
| W1 | Finalize scope, schemas, roles, API contracts, errors and audit format. Create repo skeleton, architecture/DFD, threat model and labelled fixtures. Define manifest trust assumptions. | Interfaces and fixture/manifest workflow agreed; app starts locally. |
| W2 | Implement SQLite, seeded authentication, sessions, RBAC, intake validation, trusted-manifest SHA-256, audit, rate limiting and secret configuration. | Normal artifact accepted; tampered artifact rejected; unauthorized action denied/logged. |
| W3 | Implement history/download/bookmark parsing, UTC normalization, timeline, deduplication, weighted rules and explanations. Build messy fixtures; write T1–T4 and parser tests. | All three event types in timeline; parser tests run. |
| W4 | Build dashboard, case details, filters, notes, Admin threshold confirmation, audit view and deterministic HTML report. Write/run RBAC, confirmation, CSRF, secret, upload and safe-error misuse tests. | All FRs work through UI; misuse tests run; defects prioritized. |
| W5 | Run T1–T6 and T-final regression; measure coverage, FP/FN and latency; fix defects; prepare setup/recovery guides, report and demo. | 80%+ tests pass; no critical defects; setup/recovery demonstrated. |

## Suggested allocation
- **A:** database, authentication, sessions, RBAC, secret configuration and audit.
- **B:** hashing, manifest verification, parsing, timeline, rules and fixtures.
- **C:** Jinja2 UI, dashboard, notes and reports.
- **D (if present):** test harness, security testing, diagrams, integration and packaging.

Adapt to actual team size/strengths. Everyone reviews shared schemas and understands the end-to-end workflow.

## Integration checkpoints
- End W1: agree input/event schema, manifest format, API contracts, errors, roles and audit-event format.
- End W2: integrate authentication, intake and hash verification.
- End W3: integrate all three parsers, timeline, deduplication and rules.
- End W4: complete end-to-end UI and misuse tests.
- W5: regression, defects, setup/recovery rehearsal and demo.

## If behind schedule
Cut report styling, then nonessential dashboard filters, then keep notes minimal. **Do not cut bookmarks from parsing/timeline or duplicate tests.** Do not cut hash verification, server-side RBAC, input validation, rate limiting, audit logging, core parsing or tests. Browser DB extraction, charts, dedicated PDF generation and advanced analytics remain out of scope.
