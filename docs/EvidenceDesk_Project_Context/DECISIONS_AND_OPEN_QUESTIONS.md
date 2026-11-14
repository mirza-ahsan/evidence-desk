# Decisions, Constraints and Open Questions

## Agreed decisions
| Topic | Decision |
|---|---|
| Identity | EvidenceDesk: Browser Forensics Case Manager |
| Deployment | Local demonstration; no production hosting |
| Stack | Python/FastAPI, SQLite, Jinja2, pytest, uv; Go skeleton removed (ADR 0001) |
| Input | One synthetic JSON format |
| Browser acquisition | No live browser-database extraction |
| Browser support | No multiple browser-specific formats |
| Event types | History, downloads and bookmarks required |
| Timeline | UTC normalization, chronological ordering, documented exact-duplicate handling |
| Bookmark fallback | Removed; bookmarks included in timeline and T3 |
| Analysis | Explainable weighted keyword rules; no AI/ML detector |
| Frontend | Jinja2 server-rendered UI; no React/SPA |
| Storage | SQLite |
| Roles | Admin and Analyst; server-side RBAC |
| High-impact action | Admin threshold change requires explicit confirmation |
| Reports | Deterministic HTML; browser print may produce PDF |
| Charts/advanced correlation | Out of scope |
| Manifest | Separate trusted manifest created by trusted fixture-preparation process |
| SHA-256 | Integrity comparison, not proof of authenticity/provenance |
| Audit | Append-only interface/SQLite triggers, not cryptographically tamper-proof |
| Secrets | Signing key outside source control; setup/recovery docs required |
| Testing | Design before W5; full regression in W5 |

## Open decisions to settle before implementation
1. Exact JSON schema, field names/types, required/optional fields, version and validation limits.
2. Canonical event-type values and supported aliases.
3. Accepted timestamp formats and timezone-naive policy.
4. Deduplication fingerprint per event type and cross-type duplicate policy.
5. Manifest schema and protected fixture-directory convention.
6. Rule catalogue: IDs/names, versions, keywords, weights and expected fixtures.
7. Scoring/threshold semantics, range and validation constraints.
8. Upload limits, accepted extension/content type and safe storage location.
9. API routes, request/response shapes and stable error codes.
10. Database tables, relationships, constraints and audit-event fields.
11. Report determinism: stable fields/timestamps/IDs or exclusions for repeatable output hashes.
12. Database/fixture backup and restore procedure.

## Change record template
- Date:
- Decision changed:
- Previous decision:
- New decision:
- Reason:
- Impact on FRs:
- Impact on tests/fixtures:
- Impact on schedule:
- Approved by:

Do not silently change requirements or weaken acceptance criteria.
