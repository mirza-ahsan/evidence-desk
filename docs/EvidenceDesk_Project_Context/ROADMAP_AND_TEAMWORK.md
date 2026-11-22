# Five-Week Roadmap and Teamwork

Superseded by **`docs/PLAN.md`**, which holds the session breakdown, dependencies, waves, demo checklist, GitHub issue mapping and ownership.

| Week | Waves in `docs/PLAN.md` | Exit check |
|---|---|---|
| W1 | Scope, decisions and contracts (done 2026-11-29) | Contracts ratified; foundation merged to `main` |
| W2 | Wave 1: S01–S04 | Security baseline, schema 0002, fixture corpus and parser merged |
| W3 | Waves 2–3: S05, S06a, S08, S12, S06b, S09. **Scope freezes at the end of W3.** | Normal fixture accepted, tampered fixture rejected, unauthorised action denied and logged; all three types on the timeline |
| W4 | Waves 4–5: S07, S11a, S10 | All FRs work through the UI; misuse/security suite runs (TA recommendation R1) |
| W5 | Wave 6: S11b, S13, S14 | 80%+ of tests pass; no critical defects; setup and recovery demonstrated; demo rehearsed |

If we fall behind, cut in this order: report styling, then nonessential filters, then notes polish. Never cut bookmarks on the timeline or in the duplicate tests, hash verification, server-side RBAC, input validation, rate limiting, audit logging, core parsing or tests.
