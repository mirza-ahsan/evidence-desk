# EvidenceDesk — Delivery Plan

Status: **complete.** Every session (S01–S16) was merged on 2026-11-29; the deliverables are indexed in [`final/README.md`](final/README.md). This file is the plan of record. The decisions behind it are in `EvidenceDesk_Project_Context/DECISIONS_AND_OPEN_QUESTIONS.md`, and the exact contracts are in `docs/contracts/`.

## 1. What we are building

EvidenceDesk is a local web app for investigating **synthetic** browser activity. The workflow:

1. An **Analyst** creates a case.
2. An **Admin**, acting as evidence custodian, registers the trusted manifest for that case.
3. The Analyst uploads the JSON artifact.
4. The server checks its SHA-256 against the manifest, then parses visits, downloads and bookmarks into one UTC timeline with exact duplicates removed.
5. The server scores the case with versioned keyword rules against the threshold the Admin sets.
6. The Analyst adds notes and exports a deterministic HTML report.

Every security-relevant action goes into an append-only audit log.

## 2. How work is done

- **One session, one task, one branch.** Each session is a fresh Claude Code (Sonnet) run that receives a prompt for exactly one session ID below.
- The session branches from the latest `origin/main`, implements and tests the task, then commits and **pushes the branch**. It does not merge.
- A reviewer session (Opus) fetches the branch, reviews it against the contracts and runs `make check`. It then either approves it or writes a fix prompt. A fix is a new session on the same branch.
- After approval, open a PR and merge it into `main`, then start the dependent sessions.
- Sessions in the same wave can run **in parallel**. Their file areas are separated to avoid merge conflicts.
- The standing rules every session follows are in `/CLAUDE.md`.

## 3. Phase 0 — before any session (manual, about 30 minutes)

> **Historical.** Completed on 2026-11-29: the foundation merged in #44 and this plan in #45. Kept as a record of how the work started.

1. **Merge Eesa's foundation into `main`.** `main` (with Abdullah's minimal scaffold from PR #38) and Eesa's stack (PR #40 → #41 → #42) replaced the Go scaffold independently, so they do **not** fast-forward. The branch `chore/integrate-foundation` holds the resolved merge: every conflict is resolved in favour of the foundation, the leftover scaffold files are removed, and the tree is byte-identical to `origin/feat/trusted-manifests`. Push it and open a PR into `main`. After it merges, close #41, #42 and #43 as superseded. Get Eesa's agreement first. **Known issue:** CI requires 80% coverage and the foundation is at 78.1%, so the integration PR's CI fails until S01 adds tests. Merge it anyway (the gate fails on missing tests, not on broken behaviour) or merge S01 straight after it.
2. Merge this docs branch (`docs/final-plan`) after the foundation.
3. Run `gh auth login` so the reviewer can open PRs and update issues.
4. Update the GitHub issues as listed in §6 and confirm who owns what (§7).

## 4. Sessions

The waves map to the 5-week plan: Wave 1 is W2, Waves 2–3 are W3 (scope freezes at the end of W3), Waves 4–5 are W4, and Wave 6 is W5.

| ID | Title | Depends on | Wave | Main paths touched | Issue |
|---|---|---|---|---|---|
| **S01** | Security baseline: required secret plus `init`/`--rotate-secret`, HMAC session tokens, auditing of `access.denied`, rate limiter (login), audit metadata allowlist, `tzdata`, CI on 3.12, 2 MiB upload default, coverage back to ≥ 80%; mechanical split of `web/routes.py` into `web/routes/{auth,cases,admin}.py` with no behaviour change | Phase 0 | 1 | `core/`, `services/auth.py`, `api/deps.py`, `repositories/audit.py`, `cli.py`, `web/rate_limit.py`, `web/routes/`, CI | #5 |
| **S02** | Data layer: migration 0002, `rules_catalogue.json` plus startup seeding, repositories for evidence, events, skipped records, warnings, analysis and settings | Phase 0 | 1 | `db/migrations/0002_*.sql`, `repositories/`, `engine/rules_catalogue.json`, `main.py` lifespan | #46 |
| **S03** | Fixture corpus: `scripts/make_fixtures.py`, all fixtures and manifests, `outcomes.json`, and a test that manifests match their fixtures | Phase 0 | 1 | `scripts/`, `tests/fixtures/`, `tests/test_fixture_manifests.py` | #10 |
| **S04** | Artifact parser: format v1 validation, aliases, timestamps, quarantine, warnings and fingerprints (pure engine) | Phase 0 | 1 | `engine/artifact.py`, `engine/models.py`, `tests/engine/` | #12 |
| **S05** | Engine pipeline: rules with fields and event types, `run_pipeline`, an engine-level fixture runner over `outcomes.json`, and engine tests for T1–T3 | S02, S03, S04 | 2 | `engine/rules.py`, `engine/pipeline.py`, `tests/engine/` | #15 |
| **S06a** | Case access and custodian: Admin sees all cases (header only), Analyst-only case creation, Admin manifest-upload form, `access.denied` on case routes | S01, S02 | 2 | `web/routes/cases.py`, `services/cases.py`, `templates/cases/_manifests.html` | #47 |
| **S08** | Admin threshold with two-step confirmation (signed token), plus audit view filters and pagination | S01, S02 | 2 | `web/routes/admin.py`, `services/settings.py`, `templates/admin/` | #19 |
| **S12** | Threat model, architecture and level-1 DFD in Mermaid, ≥ 8 threats with IDs, trust-model wording | Phase 0 | 2 | `docs/security/` | #32 |
| **S06b** | Evidence intake: upload route, streaming size cap, hash before parse, rejections, one-transaction persistence, upload rate limit, cleanup of temporary files at startup | S05, S06a | 3 | `services/intake.py`, `web/routes/cases.py`, `templates/cases/_evidence.html` | #7 |
| **S09** | Notes: case-level, append-only, validated, audited | S06a | 3 | `services/notes.py`, `templates/cases/_notes.html` | #16 |
| **S07** | Case dashboard and timeline: analysis panel, reasons and evidence, recommended action, re-run, results history, timeline filters and pagination, skipped records, case-list filters | S06b | 4 | `web/routes/cases.py`, `templates/cases/` | #17 |
| **S11a** | Misuse and security suite: route × role matrix (RBAC, CSRF, object ownership), upload abuse, rate limits, redaction, safe errors, T5 | S06b, S08 | 4 | `tests/security/` | #29 |
| **S10** | Deterministic report plus export audit, and T6 | S07, S09 | 5 | `services/report.py`, `templates/report/` | #21 |
| **S11b** | Mandatory tests under `tests/mandatory/` (T1–T6, T-final including restart recovery), `scripts/measure.py`, and test plan/results document | S10, S11a | 6 | `tests/mandatory/`, `scripts/measure.py`, `docs/testing/` | #28 |
| **S13** | Setup guide (including secret protection, rotation, backup and restore), `evidence-desk backup` and `seed-demo` commands, user and admin guides | S10 | 6 | `readme.md`, `docs/guides/`, `cli.py` | #33 |
| **S15** | Security follow-ups from the threat model: constant-time login for unknown users (TH-06), `INTERNAL_ERROR` handler and the `request_id` key (TH-16, §3), audited `csrf.rejected` | S12 | 3 | `services/auth.py`, `core/errors.py`, `api/deps.py`, `repositories/audit.py` | #58 |
| **S14** | Final report, limitations and ethics, demo script, and the reply to the TA conditions | S11b, S13, S12 | 6 | `docs/final/` | #35 |
| **S14a** | Demo script (PLAN §5) and `scripts/demo_check.py`, an automated six-step demo check over HTTP | S10, S13 | 6 | `docs/final/demo-script.md`, `scripts/demo_check.py` | #70 |
| **S16** | Accessibility and UI consistency pass (non-critical polish) | S07, S10 | 6 | `web/templates/**`, `web/static/**`, `tests/test_accessibility.py` | #69 |

### Suggested order when running in parallel

- **Wave 1:** S01, S02, S03 and S04 run in parallel; their file areas do not overlap. If reviewing four at once is too much, run S04 and S03 first, then S01 and S02.
- **Wave 2:** S05, S06a, S08 and S12. S06a owns `web/routes/cases.py` and S08 owns `web/routes/admin.py`.
- **Wave 3:** S06b, S09 and S15. S06b and S09 keep their UI in their own template partials; S15 touches no routes or templates.
- **Wave 4:** S07 and S11a.
- **Waves 5–6:** S10, then S11b and S13 in parallel, then S14.

**Critical path:** S04 → S05 → S06b → S07 → S10 → S11b → S14.

### Definition of done for every session

- `make check` passes (Ruff, strict mypy, pytest with coverage ≥ 80%), and `uv run ruff format --check .` is clean.
- New behaviour has tests, including negative and misuse cases where relevant.
- Nothing contradicts a contract. Any gap is reported, not invented.
- The branch is pushed, and the final report follows the format in `CLAUDE.md`.

## 5. Demo, which must work at the end of S13

1. A normal case: upload `normal-01`, see it verified, a timeline with all three types, and a clear result.
2. An adverse case: `adverse-01`, with named rules, matched events and a flagged result.
3. Tampered evidence: `security-tampered` is rejected with `HASH_MISMATCH`, and the audit entry shows both digests.
4. An Analyst tries an Admin route and gets a generic 403, and the audit log shows `access.denied`.
5. The Admin raises the threshold from 5 to 6 with confirmation. `adverse-04` is re-run and goes from flagged to clear, and both results plus the config change are traceable in the history and the audit log.
6. Export the report twice and show that the SHA-256 values are equal.

## 6. GitHub issues

Applied on 2026-11-29. Each session has exactly one issue (the Issue column in §4), each with its scope, dependencies, contract references and a "done when" checklist. The issues sit in milestones `W2 – Wave 1` to `W5 – Wave 6`. The Go-era issues were closed with a comment: #2, #3, #4, #6, #8 and #9 as completed by #44; the rest as out of scope or merged into a session issue. The superseded PRs #41, #42 and #43 were closed after #44 merged.

The old milestones `M0`–`M7` now contain only closed issues and can be closed.

## 7. Ownership

> **Historical.** This was the proposed split on 2026-11-29. What was actually merged, and by whom, is in [`final/final-report.md` §11](final/final-report.md#11-team-contributions).

As of 2026-11-29, only Eesa has pushed code. Eesa's foundation covers #2–#6 and #8, and parts of #7, #9 and #11. Nobody else has a branch. Recommended split, to be confirmed with the team:

- **Driver of the AI sessions (mirza-ahsan):** S01–S06b and S11a/S11b. These are the security, engine and intake core and the critical path. #4 and #5 are already finished by Eesa's work.
- **Eesa:** S07 and S09 (UI-heavy work in the style already established), or review of AI sessions that touch UI.
- **Abdullah:** S12 (threat model, already assigned as #32). Fixtures (#10) become S03; reassign it if he has not started.
- **Ali:** #7 intake is now S06a/S06b. Offer S13 (guides) or S08 instead if he has not started.
- Everyone reviews the contracts before Wave 1 starts. Whoever owns a session may run it through the AI workflow or implement it by hand, but the contracts and definition of done still apply.
