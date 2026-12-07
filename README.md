# Honeynet // Intelligent Security Operations Center

Honeynet is an enterprise-grade Security Operations Center (SOC) intelligence and monitoring platform designed for SSH/Telnet Cowrie honeypots. It reconstructs raw adversarial interaction telemetry into correlated attack sessions, extracts 8 behavioral indicators, runs Random Forest machine learning classification, and issues deduplicated real-time alerts.

---

## Architecture Overview

```
                      [ Cowrie Honeypot Container ]
                                    │
                            (JSON Event Stream)
                                    ▼
                      [ src/ingestion.py ] ◄── [ .hmac_key ]
                                    │
                            (Sanitized SQLite Insert)
                                    ▼
                       [ SQLite: data/honeypot.db ]
                         ├── raw_events
                         ├── sessions
                         ├── alerts
                         ├── operators
                         ├── operator_sessions
                         └── auth_audit_log
                                    │
                   ┌────────────────┴────────────────┐
                   ▼                                 ▼
        [ src/session_builder.py ]         [ src/alerts.py ]
                   │                                 ▲
         (Aggregated Features)                       │
                   ▼                                 │
          [ src/ml/classifier.py ] ──────────────────┘
                   │
        (Uncalibrated ML Scores)
                   │
    ┌──────────────┴─────────────────────────┐
    ▼                                        ▼
[ app.py (Streamlit) ]             [ src/api.py (FastAPI) ]
 (Port 8501 - Fallback)                      │
                                     (Role-Based REST API)
                                             ▼
                                   [ frontend/ (React 19) ]
                                     (Port 5173 / 5174)
```

---

## Security Invariants

1. **Immutable Honeypot Telemetry:** Raw Cowrie records (`raw_events`) are write-once/read-only.
2. **Credential Redaction:** Passwords, tokens, pins, and auth keys are recursively sanitized to `[REDACTED]` before insertion into the database.
3. **Argon2id Authentication:** Operator accounts use Argon2id password hashing ($t=3, m=64\text{MB}, p=4$).
4. **Session Protection:** Session tokens are stored as SHA-256 hashes in SQLite. Authentication attempts are throttled per source and per source/account pair; failed credentials do not globally lock accounts.
5. **Role-Based Access Control (RBAC):**
   - **Administrator:** Account provisioning and listing, security audit logs, and all analyst features.
   - **Security Analyst:** BLACKGRID, detailed telemetry, threat session investigation, analytics, alert review, data export, diagnostics.
   - **Viewer:** Interactive simulated examples, presentation mode, and aggregate overview only. Detailed telemetry and admin APIs reject viewer tokens.
6. **Honest Machine Learning Metrics:** Scores from tree-vote ratios are explicitly marked as *uncalibrated heuristic decision scores*, not true probabilities.

---

## Quickstart

### 1. Provision Local Administrator
```powershell
python -m src.auth_cli create-operator --username admin --role admin
python -m src.auth_cli create-operator --username analyst --role analyst
python -m src.auth_cli create-operator --username viewer --role viewer
```

### 2. Run Single-Pass Ingestion or Continuous Daemon
```powershell
# Single processing pass
python3 -m src.monitor

# Continuous monitoring daemon (polls every 3 seconds)
python3 -m src.monitor --daemon --interval 3.0
```

### 3. Launch Services (Windows)

Install Python and Node.js, then install dependencies once from the repository root:

```powershell
python -m pip install -r requirements.txt
npm --prefix frontend ci
```

Double-click `start.cmd` or run `.\start.cmd` in PowerShell. The launcher starts the FastAPI backend and Vite frontend, verifies HTTP connectivity through the frontend proxy, and opens the local website. Press Ctrl+C to stop the services. Cowrie and ingestion are separate processes (see step 2).

Manual startup in two terminals:

```powershell
# Backend port matches Vite proxy
python -m uvicorn src.api:app --host 127.0.0.1 --port 8001 --reload
# In a second terminal, from repository root
npm --prefix frontend run dev
```

Open http://127.0.0.1:5173. Use your provisioned account or the local demo credentials. The manual startup commands above are normal-only; they do not launch the demo API.

Each account opens its assigned experience: Viewer opens the demo and aggregate statistics; Analyst opens BLACKGRID; Administrator opens account management and audit history. All roles can access Project Overview and the isolated scripted demo. Sample scenarios never make network attacks, invoke the model, or write telemetry. Detailed session summaries are available only to analysts and admins. Passwords are prompted during CLI provisioning; no default accounts are created.

### 4. Run Test Suite
```powershell
python3 -m unittest discover tests -v
```

## Isolated local demonstration (v2)

Run `start-demo.cmd` on Windows or `python start.py --demo` on other supported local systems. The demo uses loopback UI port 5175 and API port 8003; normal startup remains on 5173/8001. The demo creates a fresh process-owned temporary database and synthetic telemetry, ignores operational data/model/log/key path overrides, does not run the ingestion daemon, and does not issue or accept session cookies. Public demo credentials are shown only when the backend reports demo mode. The scripted sample session labels are not ML predictions. Data resets on restart; abrupt process termination may leave disposable temporary files behind.

Normal mode rejects the reserved demo usernames for login, provisioning, and session validation. Existing operational accounts are never automatically overwritten. If those usernames already exist in an older operational database, review them manually; they are blocked, not silently deleted.

The isolation is application/process-level, not an operating-system sandbox. Do not expose the demo through a reverse proxy or public tunnel. Demo mode does not copy production data, keys, models or configuration. Windows shutdown and browser layout require local verification.

### Unified local login

`start.cmd` now launches the normal API (8001), disposable demo API (8003), and one frontend (5173). The local UI discovers the demo API at /demo-api/health and sends reserved demo usernames exclusively to that API. All subsequent calls follow the authenticated session's environment. Both APIs validate their own session stores. Normal browser sessions use HttpOnly cookies and session-bound CSRF proofs; isolated demo sessions use distinct per-tab Bearer tokens. Legacy normal Bearer sessions remain valid until revoked or expired. Use `python start.py --normal-only` for normal operation without demonstration credentials; `start-demo.cmd` remains a standalone compatibility launcher. No demo credentials are accepted by the normal API. Never expose combined/demo mode through a public proxy.

### Optional viewer self-registration

Registration is disabled by default. For a trusted local installation, stop the launcher and run:

```powershell
$env:HONEYNET_ALLOW_REGISTRATION = "1"
.\start.cmd
```

The sign-in screen now offers **Create an account**. Choose a 3–64 character username (letters, numbers, dots, underscores or hyphens; start with a letter/number) and a 12–128 character password. Confirm the password, create the account, then sign in normally. Self-registered accounts are always viewers; analyst and administrator accounts remain administrator-provisioned. Registration is disabled on the demo API and uses the existing IP-based authentication rate limit. No session is issued at registration.

To disable registration again, stop the launcher, run `Remove-Item Env:HONEYNET_ALLOW_REGISTRATION -ErrorAction SilentlyContinue` and restart. Keep this local-only feature off for exposed deployments. Existing accounts are unaffected by disabling registration.

### IAM security and visitor privacy

Administrators can view account statistics, filter/paginate accounts, create accounts, change other accounts' roles/status, unlock and revoke sessions. Each mutation requires a fresh single-use two-minute step-up proof tied to the administrator's session; role/status mutations revoke target sessions. Account recovery uses the operator_security table, with a checked pre-migration backup. Sessions expire after 12 hours absolute or 30 minutes without API activity; active polling counts as activity. Viewer counts are returned in five-count buckets, suppressing values below five. This is a coarse privacy measure, not a formal differential privacy guarantee.

### Local verification

For browser verification, install Playwright separately (`python -m pip install playwright && python -m playwright install chromium`), then run `python scripts/verify_browser.py` from the repository root with the frontend dependencies installed. It launches isolated test services on 8001/8003/5173 (stop other instances first), uses a temporary normal database, captures 12 screenshots in docs/screenshots, and checks demo role navigation, simulation integrity, and normal login. The browser check is also configured in CI; screenshots must be inspected before release. UI fonts now use local system fallbacks, with no Google Fonts network calls. No font binaries have been added.

### Account recovery and two-factor setup

The IAM Manage dialog can reset another account's password or reset its authenticator. Each action requires fresh admin reauthentication and revokes the target's sessions. A temporary password is supplied privately by the administrator, then must be replaced at sign-in before API access. Resetting 2FA requires the owner to enroll a new authenticator before access. Any account can change its password or enroll a factor via Account security. Setup keys are generated server-side, returned only to the authenticated owner after password confirmation, expire after five minutes, and require a valid code. New passwords and confirmed enrollment revoke all sessions. Recovery is administrator-mediated: verify the person's identity out of band before resetting credentials. If the only admin loses access, use a trusted local owner recovery process; no public reset endpoint is provided.

The first migration of an existing operator database creates a timestamped SQLite backup in its sibling backups/ directory and checks its integrity before creating operator_security. The backup contains sensitive data; protect it with local OS access controls. Before any rollback, stop services and preserve a separate current snapshot. Restore the pre-migration snapshot to a separate test path, confirm integrity, then deliberately restore the operational DB using the SQLite backup API (do not copy a live WAL database or discard post-backup records unknowingly). No data is automatically restored or deleted.

### Offline recovery for the last administrator

If the only administrator loses their password or authenticator, the trusted local database owner can stop the API and monitor, back up the database and run `python -m src.auth_cli recover-admin --username YOUR_ADMIN` (add `--reset-totp` only when the factor is lost). The command prompts for confirmation and a temporary password, does not create or promote accounts, and revokes sessions. Recovery relies on OS-level access to the database; restrict that access. Use the configured virtual environment's Python. Never pass an operational password as a command-line argument. `python start.py --check` verifies startup and shuts down without opening the browser; `--normal-only --check` tests the normal-only path.

### V3: bounded telemetry exports

Authorized analysts and administrators may export attackers, alerts or sessions using `GET /api/export/{entity}?format=csv&limit=1000`. The optional limit is 1–1000 rows; exports fetch one extra row to detect truncation. `X-Export-Row-Count` and `X-Export-Truncated` describe the returned subset. Both CSV and JSON use fixed field allowlists and a 2 MiB serialized response limit; an oversized response is rejected with HTTP 413 (retry with a smaller limit). JSON preserves allowed text values. CSV quotes fields and prefixes formula-like strings with an apostrophe to reduce spreadsheet formula injection risk. Different spreadsheet importers may handle text differently; import CSV as text and prefer JSON for lossless processing. Export authorization and audit logging remain in place. This change does not resolve stored XSS, free-text credential redaction, or model artifact integrity.

### V3: untrusted display data

Treat every telemetry field and audit string as untrusted. React displays values as JSX text nodes; do not introduce raw HTML sinks, attacker-controlled links, scripts or CSS. The legacy local Streamlit console encodes untrusted values before interpolating them into trusted HTML text-node templates or Plotly labels; native text and dataframe widgets keep original values. Search strings in the Streamlit event filters are literal, not regular expressions. Automated regressions check output encoding, the actual Streamlit inspector, and literal markup display in Chromium on the React event and alert pages. This is not a complete XSS penetration test. CSP, dependency review and restricting the unauthenticated local Streamlit fallback are separate hardening work; never expose that fallback to untrusted clients.

### V3: browser Content Security Policy

The Nginx-served build and Vite production preview enforce the same CSP: scripts and API connections are same-origin only, inline scripts and eval are prohibited, object/embed resources and frames are denied, framing by other sites is denied, and base URLs cannot be overridden. Images may use local, data or blob sources. Styles explicitly allow inline styling for React, Motion and chart components; this is a compatibility exception, not a nonce-based strict CSP. Local Vite development additionally allows its inline React Refresh preamble and loopback HMR WebSocket connections. Do not deploy the dev server. The JSON API has a restrictive data-only CSP; local API documentation is excluded. Permissions Policy disables camera, microphone, geolocation and payments while permitting same-origin fullscreen. No HSTS is set on HTTP localhost; HTTPS/HSTS and production API documentation policy are separate deployment work. Streamlit is not covered by these React/Nginx policies and remains trusted-local only.

Browser verification requires a built frontend (`npm --prefix frontend run build`) and free port 4173 in addition to the existing local test ports. It exercises the production preview, verifies an inline script cannot execute, and checks authenticated navigation. Nginx and preview policy parity is regression-tested; the container deployment itself still needs smoke verification.

### V3: browser session transport and CSRF

Normal browser sign-in now uses a host-only HttpOnly SameSite=Strict session cookie scoped to /api. The response includes a session-bound CSRF proof, not the session token. Browser writes require that proof plus trusted Origin validation; login and registration reject untrusted browser origins. JavaScript keeps the proof in memory and restores it through /api/auth/me. Demo login retains a distinct per-tab bearer token and never consumes normal cookies. Normal browser cookies are shared by same-host tabs; switching the normal account revokes the previous cookie session. Legacy explicit bearer sessions issued before the upgrade or by trusted local server-side code remain supported until revoked/expired, but the normal login endpoint no longer issues them. Cookie tokens cannot authenticate via Bearer headers. For HTTPS deployment set HONEYNET_COOKIE_SECURE=1 and HONEYNET_WEB_ORIGIN to the exact public HTTPS origin; the default is loopback HTTP development only. Cookies do not prevent same-origin XSS from making authenticated requests. Do not expose the legacy Streamlit fallback or combined/demo services publicly. Existing browser-readable legacy tokens are removed on frontend startup; users must sign in again.

### V3: authentication throttling

The local API allows 10 authentication requests per source per rolling minute and 5 login requests per source/account pair per rolling minute, including successful and failed requests. Pair keys include the database identity and normalized username; known and unknown users receive the same rate-limit treatment. HTTP 429 includes Retry-After for exhausted budgets. Invalid credentials and TOTP attempts increment an atomic failure counter; repeated failures are audited without disabling the account. The legacy locked_until field is ignored for login, and the administrator UI reports repeated failures instead of hard locks. Clearing the failure counter does not reset the source rate limiter. Disabled accounts remain disabled. Limits are in-memory, per process, not distributed; local proxies may collapse clients to a shared address and cause a brief shared throttle. A trusted reverse-proxy identity policy and distributed throttling are required before remote or multi-worker deployment. This is not a guarantee against distributed credential guessing or Argon2 resource exhaustion.

### V3: encrypted authenticator secrets

New TOTP provisioning and verified enrollment store versioned AES-256-GCM ciphertext with a fresh 96-bit nonce and account username as authenticated context. The key is a separate 32-byte file at `<database directory>/.secrets/<database filename>.totp.key`. Set `HONEYNET_TOTP_KEY_PATH` to a private external key location for the configured operational database. Demo mode ignores this override and uses its disposable runtime. On POSIX the key is created with mode 0600 and broader permissions are rejected; on Windows restrict the containing folder and key with NTFS ACLs. The default local key resides beside the DB, not in a separate trust domain; a compromised host or service with both can decrypt the secrets. Separate key and database access is later infrastructure work.

**Upgrade:** stop the app and other database writers; take a consistent, access-restricted backup of the database and any existing key. Install dependencies and run `python -m src.totp_crypto migrate` (optional `--db-path` for a non-default database). The migration encrypts existing plaintext secrets transactionally without changing authenticator codes; repeated runs verify existing ciphertext and report zero changes. Legacy plaintext is not accepted for login until migrated. The first enrollment creates a key only if no encrypted values exist. Never delete or overwrite a key: missing, malformed or wrong keys and tampered ciphertext fail closed. Back up the key separately, securely, and restore it together with its corresponding DB; use the documented offline account recovery process if irrecoverable. Key rotation and TOTP replay prevention are not implemented in this change. Pre-migration backups, SQLite WAL/journal pages and storage snapshots may still contain historical plaintext; securely retain or dispose of them according to policy. This change does not guarantee physical erasure of historical data. Do not downgrade to a plaintext-only release with the migrated database.

### V3: replay-safe MFA and account recovery

Operational analysts and administrators must enroll a verified authenticator before accessing any dashboard or privileged API. Existing password-only accounts and newly provisioned privileged accounts receive a restricted setup session; only account-security setup and logout routes are available. Viewer enrollment is optional unless recovering a previously enrolled factor. Demo roles are intentionally exempt from mandatory enrollment. Protect initial passwords during provisioning; first enrollment relies on possession of the account password and trusted local access.

The last accepted 30-second TOTP counter is persisted per account. A code is consumed atomically across login, password change, enrollment, recovery-code regeneration and administrator reauthentication. Older/equal counters are refused, including concurrent or restarted-process replay. A one-step clock-skew window is supported; wait for a fresh code after enrollment or privileged reauthentication. Keep system time synchronized. A fresh factor is required for step-up; recovery codes cannot authorize administrative mutations.

Enrollment generates eight independent 128-bit recovery codes. They are displayed once and only their domain-separated SHA-256 hashes are stored. Existing enrolled accounts can generate a new set via Account security → Regenerate recovery codes with their password and a fresh authenticator code. Replacement invalidates all previous codes. If the authenticator is lost, enter the account password and use one recovery code at login; the transaction consumes that code, invalidates the remaining codes and sessions, resets the old factor and requires verified re-enrollment before dashboard access. Keep codes offline and separate from passwords. The trusted offline administrator recovery CLI remains available when no valid code or factor survives. Administrator factor reset also removes replay and recovery state. No recovery codes or factor secrets should appear in logs or API validation errors.

The normal API enforces these checks independently of the UI. Local demo mode, initial enrollment trust, distributed throttling, key rotation, historical plaintext backup retention, and deployment TLS remain distinct security boundaries. Existing model and sensor isolation work is outside this phase.
