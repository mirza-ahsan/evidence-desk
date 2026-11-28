# EvidenceDesk — Project Context Pack

**Project:** EvidenceDesk: Browser Forensics Case Manager  
**Assignment:** Class 2, Group 12  
**Domain:** Digital Forensics

This folder is shared context for teammates and AI coding assistants. Read `AI_WORKING_GUIDE.md` first, then the relevant technical documents.

## Documents
- `PROJECT_OVERVIEW.md` — purpose, users, scope and boundaries.
- `REQUIREMENTS.md` — objectives, FR-1 to FR-7 and acceptance evidence.
- `UI_CONSTRAINTS.md` — shared UI components, layout, themes, and evidence display.
- `ARCHITECTURE_AND_SECURITY.md` — architecture, roles and security controls.
- `DATA_AND_MANIFEST.md` — synthetic input, timestamps, event normalization and trusted manifest.
- `TESTING_AND_FIXTURES.md` — fixtures, mandatory tests and metrics.
- `ROADMAP_AND_TEAMWORK.md` — five-week schedule and work allocation.
- `DECISIONS_AND_OPEN_QUESTIONS.md` — **ratified decision log (D-01 to D-37)**.
- `../contracts/` — binding contracts: artifact and manifest, analysis and report, application (routes, errors, audit, schema).
- `../PLAN.md` — sessions, waves, ownership and GitHub issue mapping.
- `AI_WORKING_GUIDE.md` — instructions for AI assistants.

## Source of truth
The order of authority is: `docs/reference/EvidenceDesk_Scoped_Implementation_Plan_APPROVED.pdf`, then `docs/reference/APPROVAL_CONDITIONS.md`, then the decision log, then `docs/contracts/`, then this pack. This pack translates them into working guidance; it does not override them. If code or an AI suggestion conflicts with this pack, flag the conflict before changing scope. Record material changes in `DECISIONS_AND_OPEN_QUESTIONS.md` with rationale and impact on requirements/tests.

## Non-negotiables
- All seven functional requirements must be demonstrable.
- History, downloads **and bookmarks** must be parsed and included in the unified timeline.
- Duplicate handling must cover all three event types.
- SHA-256 expected digest comes from a separately maintained trusted manifest.
- Admin threshold changes require explicit confirmation and server-side authorization/CSRF checks.
- Keep real secrets out of source control.
- Design misuse/security tests before Week 5.
- A triage score is an explainable review indicator, not proof of malicious activity or intent.
- Schemas, routes, deduplication keys and thresholds are now fixed in `docs/contracts/`. Change them only through the decision log's change record.
