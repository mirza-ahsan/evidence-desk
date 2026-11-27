# EvidenceDesk Documentation

Start here:

- [`final/README.md`](final/README.md): **deliverables index** — the [final report](final/final-report.md), [limitations and ethics](final/limitations-and-ethics.md), the [reply to the TA](final/ta-response.md) and the demo, mapped to every deliverable in the brief and the approved plan.
- [`PLAN.md`](PLAN.md): what we are building, the session plan, waves, demo checklist, issue mapping and ownership.
- [`EvidenceDesk_Project_Context/DECISIONS_AND_OPEN_QUESTIONS.md`](EvidenceDesk_Project_Context/DECISIONS_AND_OPEN_QUESTIONS.md): the ratified decision log (D-01 to D-37).
- [`contracts/`](contracts/): binding contracts.
  - [`artifact-and-manifest.md`](contracts/artifact-and-manifest.md): artifact format v1, timestamps, quarantine, deduplication, manifest and trust model, intake order, fixtures.
  - [`analysis-and-report.md`](contracts/analysis-and-report.md): rule catalogue, scoring, stored results, pipeline API, deterministic report.
  - [`application.md`](contracts/application.md): routes and access, threshold confirmation, error codes, audit allowlist, migration 0002.
- [`guides/`](guides/): how to install, use and operate the app.
  - [`setup.md`](guides/setup.md): prerequisites, installation, fixtures and the 6-step demo.
  - [`user-guide.md`](guides/user-guide.md): the Analyst's guide, from signing in to exporting the report, with a troubleshooting table.
  - [`admin-guide.md`](guides/admin-guide.md): the Admin's guide (evidence custodian: users, manifests, threshold, audit log), with a troubleshooting table.
  - [`recovery.md`](guides/recovery.md): secret protection, key rotation, backup and restore (TA condition C4).
- [`EvidenceDesk_Project_Context/`](EvidenceDesk_Project_Context/README.md): background, requirements, architecture and security, UI constraints, AI working guide.
- [`adr/`](adr/): architecture decision records.
- [`reference/`](reference/): source documents.
  - `EvidenceDesk_Scoped_Implementation_Plan_APPROVED.pdf`: **the approved scope** (2026-11-25).
  - `APPROVAL_CONDITIONS.md`: conditions C1–C4 and recommendations R1–R2 from the approval, and where each is addressed.
  - `Assignment_Brief_Proposal_27.pdf`: the original brief. `RequirementDoc*.md` and `evidencedesk_case_manager_specification.md` are text copies and derived notes.
  - `archive/`: superseded material (Go design, 3- and 5-week drafts, the pre-foundation AI design review). Do not build from it.
