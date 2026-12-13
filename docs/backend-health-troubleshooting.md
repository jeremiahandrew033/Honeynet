# Backend health and Windows troubleshooting

Run commands from the repository root in PowerShell. Use a trusted local installation only.

## Start and verify

Stop existing Honeynet instances before running the launcher check:

```powershell
.\.venv\Scripts\python.exe start.py --normal-only --check
```

This initializes the configured runtime database and checks API and frontend readiness before shutting down. Use an isolated test configuration if operational database initialization is not desired. Cowrie collection is separate.

For manual diagnosis, start the API in one terminal and Vite in another:

```powershell
.\.venv\Scripts\python.exe -m uvicorn src.api:app --host 127.0.0.1 --port 8001
```

```powershell
npm.cmd --prefix frontend run dev
```

The normal frontend uses port 5173 and proxies `/api` to port 8001. `npm.cmd` avoids the PowerShell script execution restriction without changing execution policy.

## Distinguish connectivity from readiness

```powershell
Invoke-RestMethod http://127.0.0.1:8001/api/health
Invoke-RestMethod http://127.0.0.1:5173/api/health
```

The first request checks the API directly; the second checks the frontend proxy. Both should report `demo_mode: false` for normal operation. HTTP 200 and `status: online` alone do not establish database readiness: inspect `database_online` and `database_status`. A successful response does not establish successful authentication, ingestion or ML inference.

Use the authenticated system diagnostics (`GET /api/system-health`, analyst or administrator) for database counts, HMAC key status, model artifact verification, Cowrie log availability and sensor heartbeat. Model artifact availability does not prove successful inference; log availability does not prove that new events are being ingested. Check ingestion progress and sensor heartbeat separately. Do not expose this endpoint publicly or bypass role checks.

## Common failures

| Symptom | Next check |
| --- | --- |
| ASGI import failure | Use `src.api:app`, not `src.main:app`, from the repository root. |
| Windows socket error | Run `netstat -ano` and inspect the listener for the intended port; also check `netsh interface ipv4 show excludedportrange protocol=tcp`. Do not terminate unrelated processes. |
| Direct API works, proxy fails | Confirm Vite is running on 5173 in normal mode and its proxy targets 8001. |
| Database unavailable | Review local backend logs and configured database paths and permissions. Use the existing launcher initialization procedure; do not delete the database. |
| Login rejected | Verify the account using `.\.venv\Scripts\python.exe -m src.auth_cli list-operators` with the same runtime configuration; check MFA and clock synchronization. Do not reset credentials as a first diagnostic step. |
| Model unavailable or rejected | Review artifact provisioning and signature verification; do not disable verification. |

Keep normal and demo environments separate. The standalone demo uses API port 8003 and UI port 5175. Never share operational credentials, tokens, keys, database contents or raw telemetry in troubleshooting reports.

These checks are diagnostic steps, not a substitute for the automated test suite or an end-to-end operational validation.
