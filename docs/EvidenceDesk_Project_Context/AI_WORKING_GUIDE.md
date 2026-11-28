# Working Guide for AI Coding Assistants

You are assisting with **EvidenceDesk: Browser Forensics Case Manager**, a local digital-forensics MVP for synthetic browser artifacts.

## Read first
Read `/CLAUDE.md` (session rules), `docs/PLAN.md` (your session), `DECISIONS_AND_OPEN_QUESTIONS.md` and the contracts in `docs/contracts/` that your task names. Inspect the actual repository before proposing replacements; do not assume it is empty.

## Role
Implement the agreed scope incrementally and testably. Prefer small changes consistent with existing architecture. Explain changed paths, behavior, tests run and remaining risks.

## Non-negotiable constraints
- Preserve all seven FRs.
- Support history, downloads **and bookmarks** end-to-end, including timeline and duplicate tests. Never reintroduce parsing/storage-only bookmark fallback.
- One synthetic JSON format; no live browser DB acquisition.
- Do not add multiple browser formats, AI/ML detection, React/SPA, charts, advanced correlation or dedicated PDF generation without explicit team scope change.
- Expected SHA-256 digest comes from separate trusted manifest, not recalculated from submitted artifact.
- SHA-256 comparison does not prove authenticity/provenance.
- Admin threshold changes require explicit confirmation plus server-side Admin and CSRF checks.
- Keep secrets out of source control/logs.
- SQLite triggers are not cryptographic tamper protection.
- Triage score is not proof of malicious activity or intent.

## Before coding
1. Inspect repository structure and relevant code.
2. Identify the FR/task implemented.
3. Check existing schemas, conventions, dependencies and tests.
4. Check unresolved decisions in `DECISIONS_AND_OPEN_QUESTIONS.md`.
5. Contracts are ratified. If one is silent or conflicting, make the smallest consistent choice, mark it `# CONTRACT-GAP:` and report it. Do not present it as approved.

## Implementation expectations
- Keep security/forensic logic out of presentation-only code.
- Make parsing, hashing, normalization, deduplication and scoring independently testable.
- Validate untrusted input server-side; use parameterized DB operations.
- Enforce authorization on every protected endpoint/action; use CSRF for cookie-session state changes.
- Return stable safe errors; never expose stack traces/secrets.
- Redact passwords, tokens, session IDs and unnecessary personal data from logs.
- Preserve source timestamps and event types.
- Store rule names/versions, threshold, score and explanations with results.
- Keep reports reproducible and free of secrets/unnecessary personal data.

## Testing expectations
For each behavior change, add/update automated tests. Include normal/adverse and malformed/missing-field/unauthorized cases as relevant. Test bookmarks wherever parsing, timeline or deduplication is involved. Never claim tests passed unless run; state tests not run and why.

## Report after each coding task
1. Implemented summary.
2. Files changed and purpose.
3. Exact test commands and observed results.
4. Limitations/assumptions.
5. Next dependency, only if genuinely needed.

## Avoid
Large rewrites without need; unexplained dependencies; invented routes/fields/table names/rule semantics; weakening validation; deleting tests to get green results; claims of forensic authenticity, chain of custody or real-world detection accuracy beyond the MVP; scope expansion just because a library makes it easy.

## Conflict handling
If code/request conflicts with this pack, identify the conflict and affected FR/test, explain the smallest safe alternative, and ask for team approval before changing agreed scope.
