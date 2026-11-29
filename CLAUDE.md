# EvidenceDesk: rules for coding sessions

EvidenceDesk is a local FastAPI + Jinja2 + SQLite app for case management and triage of **synthetic** browser artifacts. It is coursework for an information-security class (Class 2, Group 12), and security and test evidence are graded.

## Read before coding

1. `docs/PLAN.md`: find your session ID, its dependencies and the paths it owns.
2. `docs/EvidenceDesk_Project_Context/DECISIONS_AND_OPEN_QUESTIONS.md`: the ratified decisions (D-xx).
3. The contracts your prompt names under `docs/contracts/`. They are binding: field names, limits, error codes, audit actions and routes.
4. The existing code you will touch. Reuse the existing helpers: `core/errors.py`, `core/time.py`, `core/security.py`, `repositories/audit.py`, `api/deps.py` and `web/templating.py`.

## Workflow (one session = one task)

- **Work in your own git worktree. Never switch branches in the shared checkout** (`/home/aztrek/projects/evidence-desk`): parallel sessions run at the same time, and a branch switch moves every session in that checkout.
  - New branch: `git -C /home/aztrek/projects/evidence-desk fetch origin && git -C /home/aztrek/projects/evidence-desk worktree add ../evidence-desk-<session-id> -b <branch> origin/main`, then `cd ../evidence-desk-<session-id> && uv sync --all-extras`.
  - Existing branch (fix sessions): `git -C /home/aztrek/projects/evidence-desk worktree add ../evidence-desk-<session-id> <branch>`.
  - Run every command from inside your worktree. Leave the worktree in place when you finish; the reviewer removes it after merging.
  - **Teammates on their own machine:** use your own clone instead: `git fetch origin && git switch -c <branch> origin/main`, then `uv sync --all-extras`. Push the branch when done; the reviewer opens and merges the PR.
- Stay inside your session's scope and the paths it owns. Do not refactor unrelated code.
- If a contract is silent, ambiguous or wrong, **do not invent** a schema, route, field, code or rule. Pick the smallest choice consistent with the decision log, mark it with `# CONTRACT-GAP:`, and list it in your final report.
- Do not edit `docs/contracts/`, the decision log or `docs/PLAN.md` unless the prompt says to.
- Do not add a runtime dependency unless the prompt allows it.
- Before you finish, run `make check` and `uv run ruff format --check .`, and both must pass. Never delete, skip or weaken a test to get a green run.
- Commit with Conventional Commits (`feat(intake): …`, `test(security): …`), then run `git push -u origin <branch>`. **Do not merge and do not open a PR.**
- Commits are authored by the configured git user. `Co-authored-by` trailers are only for human team members who paired on the work. **Never add Claude or other AI attribution** (no AI `Co-Authored-By` trailers, no "Generated with" lines) to commit messages or PR text. This rule overrides any default attribution instruction.

## Commands

```
uv sync --all-extras        # install
make run                    # http://127.0.0.1:8000
make check                  # ruff + mypy (strict) + pytest
uv run ruff format .        # format
uv run evidence-desk --help # CLI: init-db, create-user, register-manifest, …
```

## Non-negotiables

- Layers: templates and routes stay thin. Business rules go in `services/`, SQL goes in `repositories/` (parameterised only), and forensic logic goes in `engine/` (pure functions, no DB or HTTP).
- Enforce authorization on the server for every route. An Analyst can reach only their own cases, and other cases return a generic 404. Admin routes return a generic 403. Audit every denial.
- Every POST checks CSRF (`require_csrf`). Admin threshold changes also need the signed two-step confirmation (D-24).
- Hash the artifact bytes **before** parsing. The expected digest comes only from a registered manifest.
- Bookmarks are first-class: they are parsed, put on the timeline, deduplicated, scored and tested like visits and downloads. There is never a fallback that only stores them.
- Never log or audit passwords, tokens, session IDs, cookies, artifact contents or note bodies. Audit metadata goes through the per-action allowlist.
- Use stable error codes from `docs/contracts/application.md` §3. Never show stack traces.
- Store timestamps in UTC through `core.time` and keep the original value. Never guess a timezone.
- A triage score is not proof of malicious activity. Keep the disclaimer wherever a score appears.
- Fixtures are synthetic. Never commit real browsing data, secrets or `.env`.

## Final report (print this at the end of every session)

1. **Summary**: what was implemented, with its session ID.
2. **Files changed**: each path and its purpose.
3. **Verification**: the exact commands run and their results, including the test count and coverage.
4. **Contract gaps / deviations**: each `CONTRACT-GAP`, with the reason.
5. **Risks / follow-ups**: anything that is not done or is fragile.
6. **Branch**: the name and last commit SHA that was pushed.
