# Architecture and Security

## Required layers
1. Browser interface: Jinja2 server-rendered pages.
2. API/service layer: FastAPI authentication, server-side RBAC, business rules and safe errors.
3. Independently testable engine: hashing, parsing, timestamp normalization, timeline, deduplication and rule evaluation.
4. Repository: SQLite cases, events, notes, configuration and audit events.
5. Test fixtures: sanitized synthetic inputs and expected outcomes.

Security logic must not live only in presentation code.

## Stack (ratified, D-05)
Python ≥ 3.12, FastAPI, Jinja2 with the project's own CSS (see `UI_CONSTRAINTS.md`), stdlib `sqlite3` with numbered SQL migrations, argon2-cffi, pytest/TestClient, Ruff, strict mypy and uv. Docker is optional. The app must run locally from VS Code on ordinary laptops.

## Roles
The authoritative access matrix is `docs/contracts/application.md` §1 (D-25).

- **Admin:** configure global threshold; review audit records; perform Admin-only actions.
- **Analyst:** import/review cases, view evidence/timeline, filter and add notes; cannot change Admin configuration.

Every protected action must be authorized on the server. Hiding a UI button is not authorization.

## High-impact threshold change
Show current and proposed values; require explicit confirmation; recheck Admin role and CSRF token on submission; validate the new value; apply it; record an audit event with appropriate before/after metadata. Cancellation changes nothing. Never trust a client-side confirmation flag by itself.

## Security controls
| Area | Required approach |
|---|---|
| Passwords | Secure password hashing; never store/log plaintext. |
| Sessions | An opaque random token in an HttpOnly, SameSite=Lax cookie with an 8-hour expiry. The server stores only HMAC-SHA256(secret, token) (D-28), and logout revokes the session. |
| CSRF | Token on every state-changing cookie-authenticated request. |
| RBAC | Server-side Admin/Analyst enforcement; generic denial and audit entry. |
| Rate limiting | Login and upload; return 429 and log. In-memory limiter may reset on restart; document this. |
| Audit | Append-only application interface; SQLite triggers reject UPDATE/DELETE; log login, config change, submission, decision, export and failure. |
| Secrets | Signing key outside source control in environment variable or ignored local config with restricted permissions. |
| Input | Validate type, size, structure and fields server-side. |
| Errors | Stable error codes; no stack traces or secret leakage. |
| Database | Parameterized queries; constrain user-controlled values. |

## Limitations
SQLite triggers/append-only interface deter ordinary application-level edits but are not cryptographically tamper-proof.

## Secret setup and recovery
The authoritative version is D-27 to D-29 in the decision log; the setup guide (S13) implements it. Document how to create/configure the local secret key without committing it and how to restrict file access. If lost/exposed: stop app, generate replacement, update config, restart. Existing signed sessions may become invalid; users sign in again. Back up SQLite data and trusted fixtures/manifests separately. Document restore steps and verify login, case viewing and audit-log checks. Do not promise session recovery after key rotation.

## Threat model
Provide architecture and level-1 data-flow diagrams. Include at least eight threats; identify affected DFD flow/store and mitigation. Consider unauthorized access/privilege escalation, CSRF, brute force/upload abuse, malformed/oversized files, artifact/manifest substitution, SQL injection, secret leakage, unauthorized threshold changes, unsafe report rendering and audit-log modification. Use actual agreed DFD IDs; do not invent them before diagramming.
