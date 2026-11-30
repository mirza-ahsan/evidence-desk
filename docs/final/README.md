# EvidenceDesk: deliverables index

This page maps every deliverable required by the brief ([`Assignment_Brief_Proposal_27.pdf`](../reference/Assignment_Brief_Proposal_27.pdf), p. 3, "Delivery, team, and schedule") and the approved plan ([`EvidenceDesk_Scoped_Implementation_Plan_APPROVED.pdf`](../reference/EvidenceDesk_Scoped_Implementation_Plan_APPROVED.pdf), p. 3, "Deliverables and demonstration") to the files that hold it.

**Start with the [final report](final-report.md).**

The submitted final report is the PDF [`report/main.pdf`](../../report/main.pdf), built from the LaTeX sources in [`report/`](../../report/); this Markdown report stays as its source.

| # | Deliverable | Files |
|---|---|---|
| 1 | **Source and setup guide** | Source: [`src/evidence_desk/`](../../src/evidence_desk/), [`scripts/`](../../scripts/), [`tests/`](../../tests/). Quick start: [`readme.md`](../../readme.md). Full setup for Windows, macOS and Linux: [`docs/guides/setup.md`](../guides/setup.md). Secrets, rotation, backup and restore: [`docs/guides/recovery.md`](../guides/recovery.md). |
| 2 | **Sanitized synthetic artifacts** | Corpus (4 normal, 4 adverse, 4 edge, 5 security): [`tests/fixtures/`](../../tests/fixtures/). Trusted manifests: [`tests/fixtures/manifests/`](../../tests/fixtures/manifests/). Expected outcomes: [`tests/fixtures/expected/outcomes.json`](../../tests/fixtures/expected/outcomes.json). Deterministic generator: [`scripts/make_fixtures.py`](../../scripts/make_fixtures.py). Specification: [`artifact-and-manifest.md` §4](../contracts/artifact-and-manifest.md#4-fixture-corpus-d-34-and-d-35). |
| 3 | **Architecture and data-flow diagrams** | Five-layer architecture: [`docs/security/architecture.md`](../security/architecture.md). Level-1 DFD with trust boundaries: [`docs/security/dfd.md`](../security/dfd.md). Upload request flow: [final report §4.3](final-report.md#43-request-flow-for-an-upload). |
| 4 | **Threat model** | [`docs/security/threat-model.md`](../security/threat-model.md): 28 STRIDE threats, the manifest trust model (C2) and secrets (C4). |
| 5 | **Test plan and results** | Plan: [`docs/testing/test-plan.md`](../testing/test-plan.md). Generated results (T1–T6, T-final, pass rate, coverage, rule coverage, FP/FN, latency): [`docs/testing/results.md`](../testing/results.md), regenerated with `uv run python scripts/measure.py`. |
| 6 | **User and Admin guides** | Analyst: [`docs/guides/user-guide.md`](../guides/user-guide.md). Admin (evidence custodian): [`docs/guides/admin-guide.md`](../guides/admin-guide.md). |
| 7 | **Limitations and ethics statement** | [`docs/final/limitations-and-ethics.md`](limitations-and-ethics.md) |
| 8 | **Final report** | [`docs/final/final-report.md`](final-report.md) |
| 9 | **Reproducible 10–15 minute demo** | Demo script: [`docs/final/demo-script.md`](demo-script.md), from session S14a (issue #70), with its automated check `scripts/demo_check.py`. Step-by-step walkthrough: [setup guide §6](../guides/setup.md#6-running-the-6-step-demo-docsplanmd-5). Required steps: [`PLAN.md` §5](../PLAN.md#5-demo-which-must-work-at-the-end-of-s13). |

Also in this folder:

- [`ta-response.md`](ta-response.md): the reply to the TA on approval conditions C1–C4 and recommendations R1–R2.

Supporting records:

- Decisions (D-01 to D-37) and their change record: [`DECISIONS_AND_OPEN_QUESTIONS.md`](../EvidenceDesk_Project_Context/DECISIONS_AND_OPEN_QUESTIONS.md).
- Binding contracts: [`docs/contracts/`](../contracts/).
- Delivery plan and sessions: [`docs/PLAN.md`](../PLAN.md).
- Approval conditions: [`docs/reference/APPROVAL_CONDITIONS.md`](../reference/APPROVAL_CONDITIONS.md).
