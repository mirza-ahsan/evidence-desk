# Scope approval and conditions (2026-11-25)

On 2026-11-25 course staff approved `EvidenceDesk_Scoped_Implementation_Plan_APPROVED.pdf` (submitted 2026-11-24). They agreed the plan keeps all four objectives and all seven functional requirements. They called the reductions reasonable for a five-week project: one synthetic JSON format, no direct browser-database extraction, and no charts.

## Conditions we must address in documentation

| # | Condition | Where it is addressed |
|---|---|---|
| C1 | **Bookmark fallback.** The plan's "keep only parsing/storage if bookmark timeline integration overruns" conflicts with FR-4 and T3. Remove the fallback, or state that FR-4/T3 would then be only partly met. | Fallback removed: D-07 in `DECISIONS_AND_OPEN_QUESTIONS.md` |
| C2 | **Trusted manifest.** The threat model must explain who creates the manifest, how it is kept separate from the artifact, and what the SHA-256 check does and does not prove. If one user uploads both, the check detects change after manifest creation but does not prove authenticity. | D-10 to D-13; `contracts/artifact-and-manifest.md` §2; threat model (S12) |
| C3 | **Confirmation for high-impact actions.** At minimum the Admin threshold change must require explicit confirmation. | D-24; `contracts/application.md` §4 |
| C4 | **Secrets and recovery.** Describe how secrets such as the session key are protected, and include recovery instructions in the setup guide. | D-27 to D-29; setup guide (S13) |

## Recommendations

| # | Recommendation | Where it is addressed |
|---|---|---|
| R1 | Write misuse and security test cases in Weeks 3–4 so a failure does not land in the final week. | `PLAN.md`: S11a is scheduled in W4 |
| R2 | Fixtures must include realistic messy cases: mixed timezone formats, missing fields and inconsistent event types. | D-35; `contracts/artifact-and-manifest.md` §4 |
