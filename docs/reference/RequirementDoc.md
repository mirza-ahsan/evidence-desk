# Proposal 27: EvidenceDesk: Browser Forensics Case Manager

* **Assignment:** Class 2, Group 12
* **Domain:** Digital Forensics

---

## 1. Project Definition and Purpose

### Project Brief
Design and implement a case-management and analysis tool for exported browser-history artifacts from synthetic user profiles. The result must be a functioning, locally demonstrable security system rather than a design-only study. The team must justify its security decisions and show measurable evidence that the implementation works.

### Problem and Purpose
Security teams often possess raw data but lack a small, understandable system that turns it into a defensible decision. This project must accept controlled input, analyze or protect it using an explicit security method, show an explainable result, and preserve enough evidence for a reviewer to reproduce the decision.

### Primary Users
* **Administrator:** Configures the system and reviews audit records.
* **Operator/Analyst:** Runs the normal workflow.
* **Restricted Viewer (Optional):** Added if results are exposed to end users.

> **Note:** Authorization must be enforced by the server.

### Objectives
1. Produce a complete input-to-result workflow for the stated security problem.
2. Make every warning, score, allow/deny decision, or verification result explainable.
3. Protect stored data, credentials, sessions, uploads, and logs according to a threat model.
4. Measure effectiveness with repeatable positive, negative, edge-case, and misuse tests.

### Required Functional Requirements
* **FR-1: Case intake.** The module must validate its input, report a clear result, and record security-relevant actions without retaining unnecessary sensitive data.
* **FR-2: Hash verification.** The module must validate its input, report a clear result, and record security-relevant actions without retaining unnecessary sensitive data.
* **FR-3: History/download/bookmark parsing.** The module must validate its input, report a clear result, and record security-relevant actions without retaining unnecessary sensitive data.
* **FR-4: Unified timeline.** The module must validate its input, report a clear result, and record security-relevant actions without retaining unnecessary sensitive data.
* **FR-5: Keyword filters.** The module must validate its input, report a clear result, and record security-relevant actions without retaining unnecessary sensitive data.
* **FR-6: Notes.** The module must validate its input, report a clear result, and record security-relevant actions without retaining unnecessary sensitive data.
* **FR-7: Report generation.** The module must validate its input, report a clear result, and record security-relevant actions without retaining unnecessary sensitive data.

### Scope Boundary
* **In Scope:** A responsive web interface, local API, persistent data store, security-analysis/protection component, evidence view, and exportable result.
* **Out of Scope:** Production hosting, paid services, native mobile development, real-world attack deployment, and unapproved external targets.

---

## 2. Implementation Specification

### Required Architecture
Use a layered design (security logic must not live only in presentation code):
1. **Browser Interface:** For validated input and explainable output.
2. **API/Service Layer:** For authentication, authorization, business rules, and safe errors.
3. **Dedicated Security Engine:** Containing detection, cryptographic, policy, simulation, or forensic logic.
4. **Repository Layer:** For application records and append-only audit events.
5. **Test-Fixture Layer:** Containing safe sample inputs.

### Detailed Working Sequence
1. The authorized user begins through the **case intake module**. Unauthorized or invalid input is rejected before processing.
2. The processed result moves to the **hash verification module**. Only validated, normalized data passes to the next stage, together with explainable evidence.
3. The processed result moves to the **history/download/bookmark parsing module**. Only validated, normalized data passes to the next stage, together with explainable evidence.
4. The processed result moves to the **unified timeline module**. Only validated, normalized data passes to the next stage, together with explainable evidence.
5. The processed result moves to the **keyword filters module**. Only validated, normalized data passes to the next stage, together with explainable evidence.
6. The processed result moves to the **notes module**. Only validated, normalized data passes to the next stage, together with explainable evidence.
7. The system completes the workflow through the **report generation module**. The final decision, explanation, and supporting evidence are displayed and made available to the approved report/audit record.

### Implementation Requirements
* **Design First:** Define the data model, roles, input schema, decision/result schema, and audit-event format before building screens.
* **API Design:** Expose small API endpoints for authentication, submission/import, analysis or policy execution, result retrieval, administration, and report export. Use stable error codes and never expose stack traces.
* **Security Engine:** Build as independently testable functions/services. Store rule names, model/version details, thresholds, and reasons with each result so decisions can be reproduced.
* **Server Validation & Security:** Validate file type, size, structure, and fields on the server. Generate identifiers server-side, parameterize database queries, and apply CSRF protection when cookie sessions are used.
* **Dashboard:** Show status, severity/confidence where relevant, evidence, recommended action, history, and filters. High-impact actions require authorization and confirmation.
* **Audit Logging:** Log login, configuration change, submission, decision, export, failure, and administrative activity. Redact secrets and unnecessary personal information.

### Security and Technology
* **Security Controls:** Apply least privilege, secure password hashing or appropriate identity controls, session expiry, server-side authorization, rate limiting on sensitive actions, protected secrets, safe errors, and recovery instructions.
* **Threat Modeling:** Provide a data-flow diagram with trust boundaries and at least eight threats mapped to mitigations.
* **Suggested Stack:** Python, FastAPI, SQLite, pandas, Jinja2, JavaScript. Equivalent open-source tools may be approved. Everything must run from VS Code on ordinary laptops; Docker is optional.

---

## 3. Example, Evaluation, and Delivery

### Illustrative Working Example
An authorized operator signs in and supplies a safe, instructor-approved project input. The system validates and normalizes it, runs the configured security mechanism, and returns an explainable decision with evidence. The operator then submits a deliberately invalid or suspicious variant. The system rejects, flags, contains, or distinguishes it as appropriate and records the event. The operator compares both results in history and exports a sanitized report. An administrator changes one permitted rule or threshold, repeats the test, and demonstrates that both the new result and configuration change are traceable.

#### Expected Behavior
* **Normal Sample:** Shows a completed status, relevant evidence, and no unjustified critical warning.
* **Seeded Adverse Sample:** Identifies the particular indicator or policy violation rather than displaying only `"unsafe"`.
* **Unauthorized Viewer:** Receives a generic denial, and the attempt is logged without exposing the protected record.

### Mandatory Evaluation Cases
Each test case must record **input, expected result, actual result, evidence, and pass/fail status**:
* **T1:** Demonstrate timezone normalization.
* **T2:** Demonstrate deleted/missing fields.
* **T3:** Demonstrate duplicate events.
* **T4:** Demonstrate altered evidence.
* **T5:** Demonstrate access roles.
* **T6:** Demonstrate repeatable reports.
* **T-final:** Test malformed/oversized input, an unauthorized request, repeated submission, safe failure behavior, and recovery after restart.

### Acceptance Criteria
* All functional requirements must be demonstrable.
* At least **80%** of automated tests must pass before final review, with **zero** unresolved critical authorization, injection, secret-exposure, or unsafe-file-handling defects.
* Quantitative projects report suitable accuracy/error and performance measures; rule-based projects report coverage, false positives, false negatives, and decision latency.
* Every report claim must link to a test, screenshot, log excerpt, or measured result.

### Delivery, Team, and Schedule

#### Deliverables
* Source code and setup guide
* Sanitized sample data
* Architecture/data-flow diagrams
* Threat model
* Test plan/results
* User and administrator guide
* Limitations and ethics statement
* Final report
* Reproducible 10–15 minute demonstration *(Note: A mock-up alone is insufficient)*

#### Team Allocation
*(Everyone must understand the full system)*
* **Member A:** Backend, data, and authentication
* **Member B:** Security engine and evaluation fixtures
* **Member C:** Frontend, reporting, and integration
* **Member D (if 4-person team):** Automation, security testing, packaging, and QA

#### Five-Week Plan
* **Week 1:** Requirements, research, threat model, wireframes, architecture, and test data.
* **Week 2:** Data model, authentication, API skeleton, and one end-to-end slice.
* **Week 3:** Security engine, dashboard, audit trail, and features.
* **Week 4:** Integration, adversarial tests, measurement, accessibility, and hardening.
* **Week 5:** Fixes, evaluation, documentation, packaging, and demo rehearsal.