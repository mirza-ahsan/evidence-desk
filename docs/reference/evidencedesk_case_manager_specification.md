# Proposal 27: EvidenceDesk: Browser Forensics Case Manager

**Assignment:** Class 2, Group 12  
**Domain:** Digital Forensics  
**Page:** 1 of 3  

---

## Project Definition and Purpose

### Project Brief
Design and implement a case-management and analysis tool for exported browser-history artifacts from synthetic user profiles. The result must be a functioning, locally demonstrable security system rather than a design-only study. The team must justify its security decisions and show measurable evidence that the implementation works.

### Problem and Purpose
Security teams often possess raw data but lack a small, understandable system that turns it into a defensible decision. This project must accept controlled input, analyze or protect it using an explicit security method, show an explainable result, and preserve enough evidence for a reviewer to reproduce the decision.

### Primary Users
Implement an administrator who configures the system and reviews audit records, plus an operator/analyst who runs its normal workflow. Add a restricted viewer if results are exposed to end users. Authorization must be enforced by the server.

---

## Objectives

1. Produce a complete input-to-result workflow for the stated security problem.
2. Make every warning, score, allow/deny decision, or verification result explainable.
3. Protect stored data, credentials, sessions, uploads, and logs according to a threat model.
4. Measure effectiveness with repeatable positive, negative, edge-case, and misuse tests.

---

## Required Functional Requirements

* **FR-1: Case intake.** The module must validate its input, report a clear result, and record security-relevant actions without retaining unnecessary sensitive data.
* **FR-2: Hash verification.** The module must validate its input, report a clear result, and record security-relevant actions without retaining unnecessary sensitive data.
* **FR-3: History/download/bookmark parsing.** The module must validate its input, report a clear result, and record security-relevant actions without retaining unnecessary sensitive data.
* **FR-4: Unified timeline.** The module must validate its input, report a clear result, and record security-relevant actions without retaining unnecessary sensitive data.
* **FR-5: Keyword filters.** The module must validate its input, report a clear result, and record security-relevant actions without retaining unnecessary sensitive data.
* **FR-6: Notes.** The module must validate its input, report a clear result, and record security-relevant actions without retaining unnecessary sensitive data.
* **FR-7: Report generation.** The module must validate its input, report a clear result, and record security-relevant actions without retaining unnecessary sensitive data.

---

## Scope Boundary

A responsive web interface, local API, persistent data store, security-analysis/protection component, evidence view, and exportable result are in scope. Production hosting, paid services, native mobile development, real-world attack deployment, and unapproved external targets are out of scope.

---
---

# EvidenceDesk: Browser Forensics Case Manager - Implementation Specification

**Assignment:** Class 2, Group 12  
**Domain:** Digital Forensics  
**Page:** 2 of 3  

---

## Required Architecture

Use a layered design:
1. **Browser Interface:** for validated input and explainable output.
2. **API/Service Layer:** for authentication, authorization, business rules, and safe errors.
3. **Dedicated Security Engine:** containing detection, cryptographic, policy, simulation, or forensic logic.
4. **Repository Layer:** for application records and append-only audit events.
5. **Test-Fixture Layer:** containing safe sample inputs.

*Security logic must not live only in presentation code.*

---

## Detailed Working Sequence

1. The authorized user begins through the case intake module. Unauthorized or invalid input is rejected before processing.
2. The processed result moves to the hash verification module. Only validated, normalized data passes to the next stage, together with explainable evidence.
3. The processed result moves to the history/download/bookmark parsing module. Only validated, normalized data passes to the next stage, together with explainable evidence.
4. The processed result moves to the unified timeline module. Only validated, normalized data passes to the next stage, together with explainable evidence.
5. The processed result moves to the keyword filters module. Only validated, normalized data passes to the next stage, together with explainable evidence.
6. The processed result moves to the notes module. Only validated, normalized data passes to the next stage, together with explainable evidence.
7. The system completes the workflow through the report generation module. The final decision, explanation, and supporting evidence are displayed and made available to the approved report/audit record.

---

## Implementation Requirements

* Define the data model, roles, input schema, decision/result schema, and audit-event format before building screens.
* Expose small API endpoints for authentication, submission/import, analysis or policy execution, result retrieval, administration, and report export. Use stable error codes and never expose stack traces.
* Build the security engine as independently testable functions/services. Store rule names, model/version details, thresholds, and reasons with each result so decisions can be reproduced.
* Validate file type, size, structure, and fields on the server. Generate identifiers server-side, parameterize database queries, and apply CSRF protection when cookie sessions are used.
* Create a dashboard showing status, severity/confidence where relevant, evidence, recommended action, history, and filters. High-impact actions require authorization and confirmation.
* Log login, configuration change, submission, decision, export, failure, and administrative activity. Redact secrets and unnecessary personal information.

---

## Security and Technology

Apply least privilege, secure password hashing or appropriate identity controls, session expiry, server-side authorization, rate limiting on sensitive actions, protected secrets, safe errors, and recovery instructions.

Provide a data-flow diagram with trust boundaries and at least eight threats mapped to mitigations.

**Suggested Stack:** Python, FastAPI, SQLite, pandas, Jinja2, JavaScript. Equivalent open-source tools may be approved. Everything must run from VS Code on ordinary laptops; Docker is optional.

---
---

# EvidenceDesk: Browser Forensics Case Manager - Example, Evaluation and Delivery

**Assignment:** Class 2, Group 12  
**Domain:** Digital Forensics  
**Page:** 3 of 3  

---

## Illustrative Working Example

An authorized operator signs in and supplies a safe, instructor-approved project input. The system validates and normalizes it, runs the configured security mechanism, and returns an explainable decision with evidence. 

The operator then submits a deliberately invalid or suspicious variant. The system rejects, flags, contains, or distinguishes it as appropriate and records the event. The operator compares both results in history and exports a sanitized report. 

An administrator changes one permitted rule or threshold, repeats the test, and demonstrates that both the new result and configuration change are traceable.

### Expected Behavior
A normal sample shows a completed status, relevant evidence, and no unjustified critical warning. A seeded adverse sample identifies the particular indicator or policy violation rather than displaying only "unsafe." An unauthorized viewer receives a generic denial, and the attempt is logged without exposing the protected record.

---

## Mandatory Evaluation Cases

* **T1:** Demonstrate timezone normalization; record input, expected result, actual result, evidence, and pass/fail status.
* **T2:** Demonstrate deleted/missing fields; record input, expected result, actual result, evidence, and pass/fail status.
* **T3:** Demonstrate duplicate events; record input, expected result, actual result, evidence, and pass/fail status.
* **T4:** Demonstrate altered evidence; record input, expected result, actual result, evidence, and pass/fail status.
* **T5:** Demonstrate access roles; record input, expected result, actual result, evidence, and pass/fail status.
* **T6:** Demonstrate repeatable reports; record input, expected result, actual result, evidence, and pass/fail status.
* **T-final:** Test malformed/oversized input, an unauthorized request, repeated submission, safe failure behavior, and recovery after restart.

---

## Acceptance Criteria

All six functional requirements must be demonstrable. At least 80% of automated tests must pass before final review, with zero unresolved critical authorization, injection, secret-exposure, or unsafe-file-handling defects. Quantitative projects report suitable accuracy/error and performance measures; rule-based projects report coverage, false positives, false negatives, and decision latency. Every report claim must link to a test, screenshot, log excerpt, or measured result.

---

## Delivery, Team, and Schedule

### Deliverables
Source and setup guide; sanitized sample data; architecture/data-flow diagrams; threat model; test plan/results; user and administrator guide; limitations and ethics statement; final report; and a reproducible 10-15 minute demonstration. A mock-up alone is insufficient.

### Team Allocation
* **Member A:** Backend / data / authentication
* **Member B:** Security engine / evaluation fixtures
* **Member C:** Frontend / reporting / integration
* *(If 4-person team)* **Member D:** Automation, security testing, packaging, and QA

*Everyone must understand the full system.*

### Five-Week Plan
* **W1:** Requirements, research, threat model, wireframes, architecture, and test data.
* **W2:** Data model, authentication, API skeleton, and one end-to-end slice.
* **W3:** Security engine, dashboard, audit trail, and features.
* **W4:** Integration, adversarial tests, measurement, accessibility, and hardening.
* **W5:** Fixes, evaluation, documentation, packaging, and demo rehearsal.