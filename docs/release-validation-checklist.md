# Honeynet release validation checklist

Use this checklist for each release candidate. Record the commit SHA, date, environment and actual results. Do not publish a stable release with unresolved security regressions.

## Automated checks

From the repository root in PowerShell:

```powershell
 git status --short
 git rev-parse HEAD
 .\.venv\Scripts\python.exe -m pytest tests -q
 cd frontend
 npm.cmd run lint
 npm.cmd run build
 npm.cmd run build:public
```

- [ ] Backend tests pass; skipped tests are reviewed and documented.
- [ ] Frontend lint reports zero errors and warnings.
- [ ] Both builds succeed, including public bundle verification.
- [ ] JavaScript chunks remain below the current 500 kB warning threshold.
- [ ] GitHub CI checks pass for the release candidate commit.

## Manual smoke tests

Start from the repository root with `.\.venv\Scripts\python.exe start.py` and open `http://localhost:5173`.

- [ ] Administrator, analyst and viewer can sign in with enrolled MFA.
- [ ] Unenrolled operational accounts cannot access protected resources before enrollment.
- [ ] Viewer cannot access administrator-only functions.
- [ ] Administrator account refresh and alert filters work; rapid filter changes do not display stale results.
- [ ] Account recovery and session revocation are tested using disposable accounts.
- [ ] Demo mode remains isolated from operational data and credentials.
- [ ] Logout and subsequent login behave correctly.

## Publication gate

- [ ] Review pending pull requests and resolve conflicts.
- [ ] Confirm the final integrated commit passes validation.
- [ ] Review release notes and version number.
- [ ] Ensure credentials, recovery codes, local databases and private configuration are not included in the release.
- [ ] Publish the approved tag and release notes only after validation.

Keep test credentials and authenticator secrets out of screenshots, logs and committed evidence. Preserve local configuration and unrelated working-tree changes.
