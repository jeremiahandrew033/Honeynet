# Honeynet v2 verification and release gates

The unified launcher, separate session stores, IAM dashboard, guarded account actions, visitor privacy, readable navigation, local system fonts and pointer-motion optimization are implemented on the feature branch. Browser verification is configured in CI; a passing workflow and inspected screenshots are required before merge. Existing normal operational data has not been migrated.

## Remaining gaps
- Password reset, forced change and TOTP recovery/enrollment implemented; new regression checks and browser verification must pass before release.
- Demo isolation is application/process-level, not OS sandboxing. Keep loopback-only; do not expose through a reverse proxy or tunnel.
- Step-up proofs are single-process and short-lived; use a shared proof store if scaling to multiple workers. Active API polling counts as session activity.
- Failed-login rate limiter is in-memory; deployment scaling and stronger timing resistance remain to be assessed.
- Tracked logs/cowrie.json requires owner review and possible removal/rotation; content and Git history were not inspected. Back up local telemetry before any untracking. Do not commit runtime data.
- Browser screenshots, keyboard-only walkthrough, accessibility contrast measurements, Windows launcher, runtime FPS/CPU/memory and bundle comparisons require actual verification. CI smoke is not equivalent to full accessibility or security testing.
- System fonts replace CDN downloads; self-hosted custom font assets not supplied.
- Recovery introduces operator_security. Existing databases receive a consistent integrity-checked pre-migration SQLite backup. Owner must verify restoration on a copy before a real rollback.
- Never merge with failed or unverified release gates. Existing Streamlit fallback requires separate authorization review before exposure.

## Test plan
- python -m unittest discover -s tests -v
- npm --prefix frontend ci
- npm --prefix frontend run lint
- npm --prefix frontend run build
- python scripts/verify_browser.py (isolated test data, requires Playwright Chromium)
- Manually inspect screenshots at 1920x1080, 1366x768, 390x844; run keyboard-only walkthrough and Windows launcher check.
