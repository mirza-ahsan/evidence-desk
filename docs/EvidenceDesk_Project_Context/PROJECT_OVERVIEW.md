# Project Overview

## Definition
EvidenceDesk is a locally demonstrable case-management and analysis tool for **synthetic browser artifacts**. An analyst imports a structured package containing browser history, downloads and bookmarks; verifies artifact integrity; reviews a unified timeline; runs explainable rule-based triage; documents findings; and generates a reproducible report.

## Purpose
Demonstrate a complete, reviewable workflow that turns controlled browser-artifact input into an explainable result while protecting credentials, sessions, uploads, stored records and logs. This must be a functioning local system, not only a mock-up.

## Users
**Admin:** configures the global analysis threshold (with explicit confirmation), registers trusted manifests and reviews audit records. Cannot upload evidence or read case timelines. High-impact changes require explicit confirmation.  
**Analyst:** imports cases, reviews evidence/timeline, applies filters and records notes. Cannot perform Admin-only configuration actions.

## Workflow
1. User signs in.
2. The Analyst creates a case. The Admin, acting as evidence custodian, registers the trusted manifest. The Analyst uploads the synthetic JSON artifact and chooses that manifest.
3. Server validates upload type, size, structure and fields.
4. System calculates SHA-256 and compares it with the expected digest in the trusted manifest.
5. Valid artifact is parsed into history, download and bookmark events.
6. Timestamps are normalized to UTC; events are sorted and exact duplicates handled using a documented policy.
7. Explainable weighted keyword rules produce a score and reasons.
8. Analyst reviews evidence and adds notes.
9. System generates deterministic exportable HTML.
10. Security-relevant activity is recorded in the audit log.

## In scope
One synthetic JSON format; separate trusted manifest; SHA-256 verification; all three event types; UTC unified timeline; duplicate handling; explainable weighted keyword rules; Admin/Analyst RBAC; case intake; evidence view; dashboard/basic filters; notes; deterministic HTML report; local API/storage/audit; security and misuse tests.

## Out of scope
Direct live Chrome/Firefox database acquisition; multiple browser formats; AI/ML detection; React/SPA; charts; advanced forensic correlation/analytics; dedicated PDF generation (browser print is acceptable); production hosting; paid services; native mobile; real-world attack deployment.

## Guardrails
A rule match/high score is not proof of guilt or intent. Preserve source evidence and explain matches. SHA-256 comparison is not proof of authenticity/provenance. SQLite append-only triggers are not cryptographic tamper protection. Use safe synthetic, instructor-approved data only.
