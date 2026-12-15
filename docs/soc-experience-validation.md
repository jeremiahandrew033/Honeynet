# SOC experience acceptance

Run `npm.cmd run lint`, `npm.cmd run build`, and `npm.cmd run build:public` from frontend. Run the full backend suite from the repository root.

## Analyst
- Open BLACKGRID with and without telemetry; missing source addresses must not crash search.
- Check chronological session events, review reasons, observed indicators and unclassified labels.
- Open critical alerts, clear filters, paginate, inspect evidence, assign, acknowledge, investigate and resolve a disposable case. Verify notes and version conflict handling.

## Administrator
- Compare locked account and MFA counts against server data. Check account filtering, audit history and reauthentication on privileged actions.

## Viewer
- Verify aggregate-only data, demo labeling, plain-language explanations and presentation navigation. Confirm direct analyst/admin API access is denied.

## Accessibility and layout
- Test keyboard navigation, visible focus, reduced motion, narrow viewport and 200% zoom. Verify loading and error announcements, and that long evidence strings wrap.

Record commit, browser, viewport, role, expected/actual outcome and screenshots. Do not use real credentials in screenshots. No production approval until all checks pass.
