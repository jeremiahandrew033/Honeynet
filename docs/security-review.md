# Security review — historical V2 baseline

> Historical review before V3 hardening. Some findings (including session storage and plaintext TOTP) were addressed on the V3 branch. Use the [V3 release checklist](v3-release-checklist.md) for current acceptance requirements; historical findings remain here for traceability.
Scope: targeted source review of authentication, sessions, RBAC, demo mode, exports, account recovery and repository runtime paths. Not an independent penetration test or exhaustive history scan.

## Findings and controls
- Public demo identities are reserved, routed to a loopback-only separate process and disposable database. Normal authentication rejects them. Do not expose demo or combined mode publicly.
- Account recovery requires authenticated administrator reauthentication, transactional state change, audit record and revocation. Owner setup keys are returned only to that authenticated owner. Forced recovery sessions cannot access protected dashboards. Local offline recovery requires trusted database-owner access.
- Existing TOTP secrets remain in SQLite, not encrypted with a separate key. Protect database and backups with filesystem ACLs; encryption-at-rest/key management remains a deployment consideration.
- Session tokens are hashed at rest, kept in browser sessionStorage, sent only in Authorization headers; no URL tokens. SessionStorage is still accessible to same-origin scripts, so a robust CSP and XSS review remain important.
- Rate limiting and step-up/enrollment proofs are process-local. Multi-worker/public deployment requires shared state, TLS, threat modeling and additional verification.
- The public repository currently tracks logs/cowrie.json (4 parsed records with source-address fields; no nonempty top-level credential fields detected). This does not establish that nested or historical data is safe. Earlier login revisions were reviewed for candidate credential literals; rotate any credentials ever published or reused. Full history/runtime secret scan is not complete.
- Do not delete the tracked log remotely without preserving the owner's local file. On the owner's machine, stop collection, make a private backup outside the repo, then use git rm --cached logs/cowrie.json, commit the removal on the feature branch, and confirm the local copy is preserved. Git history retains old contents; coordinate any history rewrite separately. Do not force-push or print credential values.
- Streamlit alternative and Docker deployment are separate security surfaces; normal local FastAPI/React verification does not certify them.
- Windows launcher readiness test and browser checks run on disposable data. No real operational database was accessed or migrated during this review.

## Before release
Review the latest CI and screenshot artifact, run Windows startup locally, exercise security settings with disposable demo users, verify backup/restore, run a redacted secret scan across all refs and local runtime, rotate affected credentials, and measure performance/accessibility. Leave main unchanged until review.
