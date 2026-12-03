# Honeynet v2 — Stage 1 baseline

Status: source inspection complete; baseline CI verified; new regression tests await branch CI.
Baseline main commit: `fb4e18ee72be32659fed383f21e7c1d54291d837`.
Baseline CI: https://github.com/jeremiahandrew033/Honeynet/actions/runs/46910901956

## Architecture

Cowrie JSON -> ingestion/redaction -> SQLite raw_events -> session builder and ML classifier -> alerts -> FastAPI -> React. Streamlit remains an existing alternate UI and must be considered separately in any deployment/security review.

Existing React entry points: LoginView, ViewerExperience and SampleDemo, BlackgridWorkspace, AdminWorkspace. The Windows launcher starts Uvicorn on loopback port 8001 and Vite on loopback port 5173. Cowrie and the ingestion monitor are separate processes.

## Baseline endpoint authorization (source: src/api.py)

| Method | Path | Required role |
|---|---|---|
| GET | /api/health | Public |
| POST | /api/auth/login | Public, login rate limit |
| GET | /api/auth/me | Authenticated |
| POST | /api/auth/logout | Authenticated |
| GET | /api/overview | Viewer+ |
| GET | /api/timeline | Analyst+ |
| GET | /api/events | Analyst+ |
| GET | /api/sessions | Analyst+ |
| GET | /api/sessions/{session_id} | Analyst+ |
| GET | /api/attackers | Analyst+ |
| GET | /api/distribution | Analyst+ |
| GET | /api/alerts | Analyst+ |
| GET | /api/ml-performance | Analyst+ |
| GET | /api/system-health | Analyst+ |
| GET | /api/export/{entity} | Analyst+ |
| GET | /api/admin/operators | Admin |
| POST | /api/admin/operators | Admin |
| PATCH | /api/admin/operators/{operator_id} | Admin |
| GET | /api/admin/audit-logs | Admin |

FastAPI default documentation/OpenAPI routes are not application authorization boundaries; review exposure before deployment. The matrix records dependencies, not a claim of complete penetration testing. Existing tests cover authenticated GET role checks and forbidden provisioning; Stage 1 adds anonymous checks for every protected application route and role checks for PATCH against a nonexistent target (no account mutation).

## Schema and security gaps

- operators already stores role, active flag, password hash, TOTP flag/secret, failed attempts, lock expiry, creation and update timestamps. No forced-password-change flag or step-up proof storage was identified.
- operator_sessions stores hashed tokens, creation/expiry/last-seen timestamps. Validation joins the current operator role and active flag each request, enforces 12-hour absolute expiry, and updates last-seen. Idle expiration is not enforced.
- auth_audit_log stores event type, username, details and timestamp. Failed logins can be counted from a time-filtered query, not from a limited recent-log page. Define locked and active counts explicitly.
- Admin PATCH permits role/status/unlock updates without last-admin or self-change guards, and does not revoke sessions on role/status changes. Add transactional checks and step-up reauthentication before exposing these controls.
- Account creation/list and audit listing exist. Password reset, forced change, session-wide revocation, safe TOTP reset/re-enrollment and step-up endpoints are not present.
- Login currently returns some account-specific errors. Preserve a structured TOTP challenge only after valid primary credentials; normalize other authentication failures.
- Bearer token in localStorage plus HttpOnly cookie fallback; export URL appends a token query parameter even though the API resolves headers/cookies. Remove query token; use authenticated fetch/download. Review cookie CSRF and session expiry UX.
- Viewer aggregate metrics are counts but currently return exact small values. Introduce an explicit response contract for suppression and ensure frontend represents suppressed/unavailable counts honestly.
- Demo simulation is scripted client-side. No isolated three-role demo deployment exists. Separate data/config/session storage and ports, reject reserved demo identities in normal mode, avoid access to operational files, and add explicit demo startup. Do not seed public credentials into the operational database.
- A tracked logs/cowrie.json path exists; content was not inspected. Review locally for telemetry exposure, preserve backups before untracking, and assess history separately. No secret values are recorded here.
- Existing sidebar provides telemetry, session drill, threat origins, analytics, alerts, ML classifier and system health. Reuse these; no new placeholder nav items. Admin currently has one account creation/list/audit page; dedicated controls and navigation remain pending. Viewer demo and presentation exist but need navigation and privacy polish.

## Verified baseline

| Command | Result |
|---|---|
| python -m unittest discover -s tests -v | PASS (existing GitHub CI) |
| npm ci | PASS (existing GitHub CI) |
| npm run lint | PASS (existing GitHub CI) |
| npm run build (tsc -b && vite build) | PASS (existing GitHub CI) |
| New Stage 1 tests | Pending new CI |
| Windows start.cmd | UNVERIFIED in current environment |
| Browser/keyboard/reduced-motion/responsive screenshots | UNVERIFIED |

Historical CI job conclusions verified; exact test counts/logs not obtained. No new local test run was performed. No operational DB changes or migration were made.

## Stage gates

1. Baseline and endpoint regression tests (this commit).
2. Login + local isolated demo; demonstrate separate runtime and production rejection before enabling public demo credentials.
3. Admin IAM + transactional safety, audited step-up actions, migration backup and rollback.
4. Viewer and analyst polish, aggregate privacy.
5. Animation/accessibility/performance and security review.
6. Full regression, browser screenshots and documentation.

Use feature branch review and CI before merging. Do not enable a public demo administrator or merge unverified changes.
