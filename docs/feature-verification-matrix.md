# Feature Verification Matrix — Honeynet (Phase 21H)

| Module | Primary File(s) | Backend Endpoint(s) | Verification Evidence | Status |
|---|---|---|---|---|
| **Technical Workspace (Overview)** | `frontend/src/BlackgridWorkspace.tsx`, `Dashboard.css` | `/api/overview`, `/api/dashboard/summary` | `unittest` 3/3 + Playwright 5 viewports | IMPLEMENTED AND VERIFIED |
| **Live Console** | `frontend/src/BlackgridWorkspace.tsx`, `TechnicalWorkspace.css` | `/api/sessions`, `/api/sessions/{id}/detail` | Playwright auto-select + `verify_browser.py` updated | IMPLEMENTED AND VERIFIED |
| **Threat Monitoring** | `frontend/src/LiveEventsView.tsx` | `/api/events`, `/api/events/stream` | `test_sse_and_ioc.py` (2/2) + `oxlint` + `vite build` | IMPLEMENTED AND VERIFIED |
| **Investigations & Replay** | `frontend/src/SessionsTableView.tsx`, `SessionInspector.tsx` | `/api/sessions`, `/api/sessions/{id}/detail` | `test_reports_and_replay.py` + `App.tsx` filter wiring | IMPLEMENTED AND VERIFIED |
| **AI Intelligence & Copilot** | `frontend/src/HoneynetCopilot.tsx`, `src/local_attack_llm.py` | `/api/copilot/*`, `/api/local-ai/*` | `test_copilot.py` (2/2) + `test_local_attack_llm.py` (15/15) | IMPLEMENTED AND VERIFIED |
| **Threat Origins & Correlation** | `src/historical_correlation.py`, `src/dashboard_data.py` | `/api/attackers`, `/api/sessions/{id}/similar` | `test_historical_correlation.py` (3/3) | IMPLEMENTED AND VERIFIED |
| **Security Alerts** | `frontend/src/AlertWorkspace.tsx`, `src/alerts.py` | `/api/alerts`, `/api/alerts/{id}/case` | `test_alerts.py` + `test_soc_operations.py` (5/5) | IMPLEMENTED AND VERIFIED |
| **Reports & Exports** | `frontend/src/ReportsView.tsx`, `src/reports.py` | `/api/reports/*`, `/api/export/*` | `test_reports_and_replay.py` (4/4) + `test_export_security.py` (8/8) | IMPLEMENTED AND VERIFIED |
| **Ingestion & Sessions** | `src/ingestion.py`, `src/session_builder.py`, `database.py` | Monitor pipeline + `/api/health` | `test_ingestion.py` (17/17, 2 skipped) + `test_sessions.py` (6/6) | IMPLEMENTED AND VERIFIED |
| **Auth, MFA & RBAC** | `src/auth.py`, `src/api.py`, `frontend/src/LoginView.tsx` | `/api/auth/*`, `/api/admin/*` | `test_auth.py` + `test_web_session.py` (5/5) + `test_totp_crypto.py` (5/5) | IMPLEMENTED AND VERIFIED |
| **Launcher & Deployment** | `start-honeynet.cmd`, `scripts/verify_launcher.py` | `/api/health` | `verify_launcher.py` passed (exit 0) | IMPLEMENTED AND VERIFIED |
