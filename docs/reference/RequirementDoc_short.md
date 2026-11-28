# Proposal 27: EvidenceDesk — Browser Forensics Case Manager

* **Assignment:** Class 2, Group 12 | **Domain:** Digital Forensics

## 1. Overview & Scope

* **Goal:** Build a locally demonstrable case-management and analysis tool for exported synthetic browser-history artifacts that turns raw data into explainable, reproducible security decisions.

* **Primary Users (Server-enforced RBAC):**

  * **Administrator:** System configuration and audit log review.

  * **Operator/Analyst:** Standard case intake and analysis workflow.

  * **Restricted Viewer (Optional):** Read-only access to approved results.

* **Core Objectives:**

  1. End-to-end input-to-result workflow.

  2. Explainable warnings, scores, and allow/deny decisions.

  3. Threat-modeled protection for stored data, credentials, sessions, uploads, and logs.

  4. Repeatable testing (positive, negative, edge-case, misuse).

* **Scope:**

  * **In:** Responsive web UI, local API, persistent storage, security engine, evidence view, exportable reports.

  * **Out:** Production hosting, paid services, native mobile apps, real-world attacks, unapproved external targets.

## 2. Functional Requirements & Workflow

*Note: Every module must validate inputs, report clear/explainable outputs, pass only normalized data forward, and log security-relevant actions without retaining unnecessary sensitive data.*

1. **FR-1 — Case Intake:** Reject unauthorized or malformed input prior to processing.

2. **FR-2 — Hash Verification:** Verify artifact integrity and attach cryptographic evidence.

3. **FR-3 — Artifact Parsing:** Parse browser history, downloads, and bookmarks.

4. **FR-4 — Unified Timeline:** Normalize and merge parsed artifacts chronologically.

5. **FR-5 — Keyword Filters:** Flag indicators and policy violations against configured rules.

6. **FR-6 — Notes:** Attach analyst annotations to the case record.

7. **FR-7 — Report Generation:** Compile final decision, explanation, and supporting evidence for export/audit.

## 3. Architecture & Technical Specs

### Layered Design (No security logic solely in UI)

1. **Browser Interface:** Input validation and explainable output dashboard.

2. **API/Service Layer:** Auth, RBAC, business logic, safe error handling.

3. **Security Engine:** Independently testable forensic, policy, and cryptographic logic.

4. **Repository Layer:** Application records and append-only audit logs.

5. **Test-Fixture Layer:** Sanitized sample inputs.

### Implementation & Security Rules

* **Design First:** Finalize data models, roles, input/result schemas, and audit formats before UI work.

* **API & Validation:** Small endpoints with stable error codes (no stack traces). Server-side validation (file type, size, schema), server-generated IDs, parameterized queries, and CSRF protection.

* **Explainability:** Persist rule names, versions, thresholds, and decision reasons with every result.

* **Dashboard:** Display status, severity/confidence, evidence, recommended actions, history, and filters. Require confirmation for high-impact actions.

* **Security & Auditing:** Least privilege, secure password hashing, session expiry, rate limiting, and secret redaction. Log logins, config changes, submissions, decisions, exports, failures, and admin actions.

* **Threat Model:** Data-flow diagram with trust boundaries and $\ge 8$ mapped threats/mitigations.

* **Tech Stack:** Python, FastAPI, SQLite, pandas, Jinja2, JS (must run locally in VS Code; Docker optional).

## 4. Evaluation & Acceptance Criteria

### Expected System Behavior

* **Normal Sample:** Completes cleanly with evidence and no false critical warnings.

* **Adverse Sample:** Flags specific indicators/violations (never just a generic `"unsafe"`).

* **Unauthorized Access:** Generic denial returned; attempt logged without leaking protected data.

* **Rule Updates:** Admin threshold/rule changes alter subsequent results with full audit traceability.

### Mandatory Test Cases

*(Log input, expected result, actual result, evidence, and pass/fail for all)*

* **T1:** Timezone normalization

* **T2:** Deleted/missing fields

* **T3:** Duplicate events

* **T4:** Altered evidence (hash mismatch)

* **T5:** Role-based access control

* **T6:** Repeatable report generation

* **T-Final:** Malformed/oversized input, unauthorized requests, duplicate submissions, safe failures, and restart recovery.

### Pass Thresholds

* All FRs demonstrable; $\ge 80\%$ automated test pass rate.

* **Zero** critical defects (auth bypass, injection, secret leaks, unsafe file handling).

* Report coverage, false positives/negatives, and decision latency; link every report claim to concrete proof.

## 5. Deliverables, Team & Schedule

* **Deliverables:** Source code + setup guide, sanitized test data, architecture/DFD diagrams, threat model, test results, user/admin guides, limitations/ethics statement, final report, and a live 10–15 min demo.

* **Roles (Full-system knowledge required):**

  * **Member A:** Backend, database, auth

  * **Member B:** Security engine, test fixtures

  * **Member C:** Frontend, reporting, integration

  * **Member D (if 4-person):** Automation, security testing, packaging, QA

* **5-Week Roadmap:**

  * **W1:** Requirements, threat model, architecture, wireframes, test data.

  * **W2:** Data model, auth, API skeleton, first end-to-end slice.

  * **W3:** Security engine, dashboard, audit trail, core features.

  * **W4:** Integration, adversarial testing, metrics, accessibility, hardening.

  * **W5:** Bug fixes, evaluation, docs, packaging, demo rehearsal.