# Honeynet V3 — draft release notes

Status: release candidate, not published. Verified runtime scope is local/isolated development and automated CI. Deployment approval remains outstanding.

- Application: CSV and JSON export budgets, spreadsheet formula mitigation, rendering safety checks and restrictive CSP.
- Identity: HttpOnly operational sessions, CSRF protection, throttling, encrypted TOTP, replay resistance, recovery codes, required privileged MFA.
- Infrastructure: signed model artifacts, separate configured identity/telemetry stores, offline migration, heartbeat diagnostics and manual retention preview. Isolated Cowrie configuration needs lab acceptance.
- SOC: versioned alert triage, analyst assignment, notes, escalation, resolution, false positives, reopening and audited threshold management.
- ML: signed synthetic holdout reports, independent hand-authored synthetic scenarios, rule baseline, provisional review heuristics and bounded feature distribution comparison. Real-world validation not claimed.
- Public site: responsive product introduction and client-side synthetic demo, distinct from BLACKGRID. Static-only build and deployment container; optional reviewed video and screenshots.

## Upgrade
Stop all writers and protect database/key backups. Pull the reviewed branch and install dependencies. Run the offline split and TOTP migration when required, train a signed model, verify infrastructure, run tests and start the local launcher. Follow README and the release checklist for exact commands. Old combined database versions cannot safely use the migrated split files.

## Known limitations
No independent penetration test, WCAG certification, real-world ML efficacy or live sensor containment claim. Public assets and external destinations need owner approval. Release audit findings, final CI, manual device review, performance measurement, operational backup restoration and HTTPS staging tests are required before deployment.
