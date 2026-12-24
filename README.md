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

**Live Lab** runs the dashboard and incremental monitor in an isolated workspace without demo sessions. On Windows, run `.\start-honeynet.cmd --live-lab` after installing dependencies. Follow the [Live Lab guide](docs/isolated-lab-acceptance.md) for the first login, separate Cowrie startup, local connection check and shutdown.

### 1. Provision Local Operators
No default operational passwords or pre-seeded `analyst` user are shipped in `data/auth/auth.db`. Provision only the accounts you need (never commit credentials):
```powershell
.venv\Scripts\python.exe -m src.auth_cli create-operator --username admin --role admin
.venv\Scripts\python.exe -m src.auth_cli create-operator --username analyst --role analyst
.venv\Scripts\python.exe -m src.auth_cli create-operator --username viewer --role viewer
```
Verify registered accounts and 2FA status at any time with:
```powershell
.venv\Scripts\python.exe -m src.auth_cli list-operators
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

Run `.\start-honeynet.cmd` in PowerShell or Command Prompt (or double-click `start-honeynet.cmd`; `start.cmd` is also supported). `start-honeynet.cmd` resolves the project directory, checks the Python environment (`.venv` or system Python with FastAPI, Uvicorn, `qrcode`, and `scikit-learn`), verifies `npm.cmd` and `frontend\node_modules`, and launches `start.py` (operational backend `src.api:app` on port `8001`, isolated demo backend `src.demo_server` on port `8003`, and Vite frontend on port `5173`). Use `.\start-honeynet.cmd --check` for a quick health check, `--normal-only` for operational mode only, or `--demo` for demo mode only. Press Ctrl+C to stop the services. Cowrie and ingestion (`python -m src.monitor --daemon`) are separate processes (see step 2).

#### Windows & Model Troubleshooting
- **PowerShell `npm.ps1` execution policy**: If PowerShell blocks `npm`, use `npm.cmd` (for example `npm.cmd run lint` or `npm.cmd run build`).
- **ML model shows `RF: MISSING` or `Model Metadata Unavailable`**: `src/ml/artifact_security.py` verifies the Ed25519 signature and requires the `scikit-learn` version in `data/model-v3.joblib.manifest.json` to match the running Python interpreter. Always run the backend and `python -m src.ml.classifier` with the same Python environment (`.venv` uses `scikit-learn 1.10.0`).
- **Port conflicts (`8001`, `8003`, `5173`, `5175`)**: If another service holds a port, stop the conflicting Honeynet instance before relaunching `start-honeynet.cmd`.
- **Analyst login returns `Invalid credentials or code`**: Confirm the operator exists in `data/auth/auth.db` using `list-operators`, ensure the account is active, and verify TOTP clock sync if 2FA is enabled.

Manual startup in two terminals:

```powershell
# Backend port matches Vite proxy
python -m uvicorn src.api:app --host 127.0.0.1 --port 8001 --reload
# In a second terminal, from repository root
npm --prefix frontend run dev
```

Open http://127.0.0.1:5173. Use your provisioned account or the local demo credentials. The manual startup commands above are normal-only; they do not launch the demo API.

Each account opens its assigned experience: Viewer opens the demo and aggregate statistics; Analyst opens BLACKGRID; Administrator opens account management and audit history. All roles can access Project Overview and the isolated scripted demo. Sample scenarios never make network attacks, invoke the model, or write telemetry. Detailed session summaries are available only to analysts and admins. Passwords are prompted during CLI provisioning; no default accounts are created.

### 4. Run Test Suite & Frontend Checks
```powershell
.venv\Scripts\python.exe -m unittest discover -s tests -q
cd frontend
npm.cmd run lint
npm.cmd run build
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

### V3: infrastructure isolation and verified artifacts

**Container permission upgrade:** before starting the non-root images against existing volumes, follow [Phase 4D container security and offline ownership migration](docs/phase4d-container-security.md). The runtime does not automatically change ownership or replace keys.

**Upgrade from V2/V3 combined storage:** stop the API, monitor and sensor first. Take a consistent, protected backup of the telemetry DB and TOTP key. Run `python -m src.db_migration split` before starting this release. The configured normal telemetry DB remains `HONEYPOT_DB_PATH`; the identity store defaults to `<telemetry directory>/auth/auth.db`, or set `HONEYNET_AUTH_DB_PATH` to a distinct path. The migration takes a verified combined DB snapshot in the auth directory, copies identity rows and MFA/recovery state, verifies the destination and key, revokes sessions, and then removes identity tables from the source. It refuses conflicting destination data. Re-run offline if interrupted; do not run an old release against a split database. Existing password and MFA credentials are preserved. Run `python -m src.totp_crypto migrate` after the split if legacy plaintext TOTP values remain. Protect the backup (it contains credentials and historical telemetry) and its separate matching key; do not copy it to a shared telemetry mount. Fresh local start initializes both stores. Explicit custom database paths used by the test/library helpers remain combined for compatibility; configured runtime paths are split. Demo remains isolated and disposable. The Docker API mounts a separate identity volume that monitor and Streamlit do not mount; stop and migrate existing Docker volumes with `docker compose run --rm --no-deps api python -m src.db_migration split` before starting this configuration. Review and move any older combined backups and obsolete key files out of the shared telemetry volume into an access-restricted archive before allowing the monitor to access it; this command does not move pre-existing backups or guarantee erasure of SQLite free pages or snapshots. Local processes running under the same OS identity are not a true privilege boundary.

**Model trust:** unsigned existing Joblib artifacts are rejected. The new default local path is `data/model-v3.joblib` (ignored by Git, leaving tracked legacy artifacts unchanged). Retrain trusted synthetic data using `python -m src.ml.classifier` to publish artifact, metadata, signed manifest and Ed25519 signature. For the configured local model, the default trust keys reside in the repository's ignored `.model-trust` directory, outside the data directory. Set `HONEYNET_MODEL_VERIFY_KEY_PATH` to a pinned public key controlled by the operator; set `HONEYNET_MODEL_SIGNING_KEY_PATH` only in the trusted training environment. Never mount or distribute the private signing key to the monitor. The loader verifies the signature, exact artifact and metadata bytes, size limits and scikit-learn version before Joblib deserialization. Untrusted or stale models are rejected; rule-based alerting continues. This does not make Joblib intrinsically safe: only sign artifacts produced by trusted training. Existing historical predictions are retained and are not newly validated. Docker reads model files from `./models` and the public key from `./model-trust-public/model.joblib.pub`, both read-only; provision these from trusted training, never copy the private key. Windows users must restrict signing/identity key ACLs.

**Sensor lab:** `docker-compose.sensor.yml` is opt-in, with no published ports, a dedicated internal network, non-root Cowrie UID 999, dropped capabilities, read-only root, resource limits, bounded disposable downloads/TTY tmpfs and a listener heartbeat. Set COWRIE_IMAGE to an approved digest of the compatible official Cowrie image and ensure the local logs directory is writable only by the intended sensor identity. Use an authorized isolated lab client on that network. Do not connect the sensor to the application network, mount the Docker socket or enable a real proxy backend. An internal Docker network blocks normal external routing but is not a substitute for host firewall/VM isolation; verify host/LAN/Internet denial and image compatibility before use. Heartbeats are untrusted diagnostic signals, not attestations. They are written every 10 seconds while the listener is detected and expire after 45 seconds. No Docker API access is required. The raw log directory may contain credentials or hostile content; keep it private and never expose it through the dashboard. Never open or execute captured files; the disposable download/TTY mounts are cleared on container stop. Do not enable public exposure.

**Retention:** default proposed policy is 30 days for eligible telemetry; run `python -m src.retention --days 30` for a non-destructive preview. Only after stopping writers, reviewing legal/evidence holds and taking a protected backup, use `--apply` to remove eligible complete closed sessions plus associated events/alerts and old unknown-session events in bounded session batches. Active and incomplete sessions, recent evidence and ingestion offsets are preserved. Repeat until the preview is empty if desired. No scheduled deletion is enabled. The 30-day window is a proposed local policy, not a legal compliance determination. Retention uses local DB arrival times, not attacker-supplied timestamps. Raw Cowrie logs, backups, auth audit records and filesystem snapshots are outside this command; rotate and review them separately, don't delete active/unprocessed logs or evidence under hold. Old logs can reintroduce pruned records if replayed; log-rotation correctness remains further work. No claim of forensic physical erasure is made.

Container configuration validation in CI checks Compose syntax; actual sensor boot, network containment and malware-storage behavior require lab verification. Do not interpret the heartbeat as proof of isolation or a clean system. Legacy unauthenticated Streamlit is opt-in through the legacy-local profile.

#### Phase 3 acceptance checks

After the offline split and trusted model training, run `python -m src.infrastructure_check` outside demo mode. It opens both database files read-only, checks schema separation and SQLite integrity, verifies enrolled authenticator ciphertext without printing secrets, and checks model signatures without deserialization. It does not initialize or repair databases, prune records or start containers. SQLite may use its normal WAL sidecar coordination. A missing/stale sensor heartbeat is reported separately: core checks can pass without a live lab sensor. Never interpret heartbeat status as proof of network isolation. The CI-only `scripts/verify_container.py` uses fresh Compose volumes to verify the built frontend, API cookie login/logout, schema separation and monitor access restrictions. It does not start Cowrie. Live Cowrie image compatibility, host/Internet egress denial and isolated lab operation still require explicit operator verification.

### V3 Phase 4: analyst workflows and detection policy

Security Alerts now provides a paginated case queue with server-side severity, status, literal source/session/rule search and assigned-to-me filtering. Existing alerts start OPEN; analysts may acknowledge or investigate, assign to eligible active analysts/admins, add notes, escalate severity, resolve or mark false positive, and reopen terminal cases with a reason. Every change requires the current version and is recorded with actor and timestamp in the same telemetry transaction. Original detector evidence and fingerprint are preserved. Analyst escalation is separate from detector severity; subsequent monitor passes never overwrite manual case state. Different detector rules may still generate distinct alerts for the same session. Assignments are identity snapshots and can become stale if an account is disabled; reassign manually. All analyst/admin users can access shared cases. Notes are not a secrets vault; do not include credentials. History is append-only through application routes, not tamper-proof against database owners.

Detection policy is readable by analysts and writable by administrators using the existing single-use step-up mechanism and version checks. The saved revision takes effect on subsequent monitor passes, including historical session re-evaluation. New alerts record the policy revision; existing evidence is not silently rewritten. Policy changes are audited with actor, reason, settings and revision. Explicit library threshold overrides remain supported. Retention conservatively preserves sessions with any investigation record, even terminal cases, until a separate case archival policy is defined. No automatic deletion or automatic analyst escalation is enabled. Legacy alert exports still contain detector evidence only, not analyst notes or case history. Identity and telemetry stores are separate, so authorization checks cannot be a single atomic transaction across both databases. This is a shared local SOC prototype, not a multi-tenant case management system.

The normal launcher initializes the new case/policy tables idempotently. If starting Uvicorn directly, stop the old processes first and run `python -c "from database import init_runtime; init_runtime()"` before launching. The older health response's `read_only` field describes the original detector interface and is retained for compatibility; analyst case and administrator policy endpoints are explicitly writable. The investigation screen can navigate to recorded session details when present. Queue refresh is manual, separate from the existing global telemetry refresh.

### V3 Phase 6: premium public website (early implementation)

The root page is now the public Honeynet product experience. `/workspace.html` is the existing protected BLACKGRID application, with its original entry point, styles, authentication and API transport. The standalone demo launcher opens that workspace directly; the normal launcher opens the homepage. The landing page has no imports from the operational API client, no account state, no telemetry fetches and no backend dependency. Its interactive demonstration uses three clearly labeled local synthetic examples, documentation-reserved IP ranges and in-memory review state. "Explore interactive demo" opens the explicitly synthetic simulation, never live monitoring.

Local combined app: `npm --prefix frontend ci` then `./start.cmd` from the repository root. Public-only development: `npm --prefix frontend run dev -- --mode public-site` (no backend needed; visit http://127.0.0.1:5173). Public-only production: `npm --prefix frontend run build:public`, then `npm --prefix frontend run preview:public` or serve `frontend/dist-public` from a static host. Publish **only dist-public** to a separate public origin with no operational API proxy. Do not publish the combined build or operational API on that public origin. Configure the public host's security headers (CSP, frame denial, nosniff, Referrer-Policy, HTTPS); the checked-in Nginx config is for the local combined container. The static site has semantic headings and SEO metadata but is client-rendered, not prerendered. The workspace document retains noindex.

Optional assets (review and sanitize before adding):
- `frontend/public/videos/honeynet-hero.mp4`: optional locally hosted cinematic clip. Desktop non-reduced-motion users with data saver off get a HEAD check, then video playback if available, with pause control. The self-contained SVG poster and finite animated signal paths work without it. No video generation service is used.
- `frontend/public/images/blackgrid.webp`: supply a real approved screenshot, preferably from synthetic demo mode, with no credentials or real telemetry. Set `VITE_BLACKGRID_SCREENSHOT=/images/blackgrid.webp` in `frontend/.env.public-site.local` (or the corresponding build environment). No image is assumed by default.
- `VITE_SIGN_IN_URL`: exact reviewed HTTPS sign-in URL for the public-only build; without it the sign-in action is visibly unconfigured. Normal combined build defaults to the existing /workspace.html entry.
- `VITE_WALKTHROUGH_URL`: verified walkthrough URL; unconfigured state is labeled. Repository URL is the existing Honeynet GitHub repo. Review all claims, links, screenshots, repository visibility and deployment status before publishing. Phase 4 workflow verification and Phase 5 independent ML evaluation are separate work; no performance metrics, certifications or testimonials are claimed.

Styling uses a small checked-in Tailwind CSS 4.1.10 compiled utility subset, alongside scoped authored CSS. This preserves the existing dependency lockfile; no Tailwind runtime/CDN or build plugin is necessary. The input stylesheet is retained; to regenerate or extend utilities, install the reviewed matching Tailwind compiler locally and compile the input against the public component class candidates. Existing Motion (`motion/react`, Framer Motion's successor) handles modest transitions. No new frontend dependency versions were added.

For public browser verification: `npm --prefix frontend run build:public`, install Playwright and Chromium if needed, then `python scripts/verify_public_site.py` with port 4173 free. It serves the static-only output, checks four viewport sizes, keyboard menu behavior, filter/review/reset interactions, no backend or external requests, no overflow, reduced motion and the optional-video fallback. Screenshots are CI artifacts, not invented product images. Visual acceptance, measured performance and real-video playback still need review.

The public-only mode disables the API proxies. To regenerate the compiled Tailwind subset explicitly: from `frontend`, run `npm install --no-save --package-lock=false tailwindcss@4.1.10`, then `node scripts/regenerate-public-tailwind.mjs`. This optional maintenance step is not needed for normal builds. Add new utility candidates to the script if you use additional Tailwind classes. The public CI job runs separately with only Playwright and the frontend dependencies (no Python application requirements or backend), checks a 1.5 MB uncompressed JavaScript budget and base/primary button contrast, and uploads desktop/tablet/mobile screenshots. These are smoke checks, not a full WCAG or Lighthouse audit.

### V3 Phase 5: ML V2 evaluation and uncertainty

Run `python -m src.ml.classifier` in a trusted local publishing environment to train and sign the V2 metadata and artifact. Training still uses synthetic data only; the signed report now includes the held-out generator split, nine separately hand-authored synthetic scenario families, a fixed rule baseline, per-class results, balanced accuracy, macro F1, confusion matrices and review coverage. The small scenario suite probes assumptions and distribution overlap; it is not statistical evidence of real-world detection efficacy. No labels from operational traffic are inferred as ground truth.

The model preserves the original eight features and classes. It flags review when maximum score is below 0.60, top-two margin below 0.15, or any feature is outside the training range. These are provisional heuristics, not calibrated confidence or an OOD guarantee. Uncertain predictions retain their suggested label/score and review metadata but cannot create new ML-only alerts; deterministic detection rules continue. Historical classifications/alerts are not erased or automatically revised. Legacy models lack a training-range reference until retrained. The analyst ML page compares the latest 1000 closed sessions (minimum 100) against signed synthetic training histograms using total variation distance; a provisional 0.25 threshold identifies large feature shifts. No automatic retraining or automatic blocking is performed. The diagnostic is a cross-sectional distribution comparison, not time-series or concept drift validation.

For a genuinely separate operator-labeled holdout, prepare an authorized, feature-only CSV with header `duration_sec,login_attempts,login_successes,commands_count,downloads_count,has_suspicious_tool,has_root_attempt,has_recon_command,label`. Use independent sessions not used for training, document labeling criteria, collection period and source groups outside the CSV, avoid duplicate vectors, review ambiguous labels, and retain no raw commands, credentials, IPs or payloads. At least 30 distinct examples and five per class are required. Run `python -m src.ml.evaluation --csv PATH_TO_HOLDOUT.csv --provenance controlled-lab` (optional `--model`). The tool evaluates a frozen signed model and prints aggregate results with a dataset hash; it does not train, alter metadata or verify label provenance. No real-world validation claim is made. A sufficiently representative independently labeled dataset and human-reviewed leakage/provenance audit remain required before operational claims.

Review flags are visible in BLACKGRID and session exports. Existing aggregate charts still count suggested model labels, not confirmed incidents. Missing review metadata means the record was not assessed under the V2 heuristic; historical scores and decisions remain provisional. This phase does not implement a new detector taxonomy, full longitudinal drift analysis, or validated real-world labels.

### V3 release candidate — isolated public deployment

The public-only build now checks its release inventory and prints hashes and size budgets. Approved optional assets are `images/blackgrid.webp` (also png/jpg/jpeg) and `videos/honeynet-hero.mp4`; other files must be explicitly reviewed and added to `frontend/scripts/verify-public-bundle.mjs`. The check rejects unexpected files, symlinks and over-budget assets (3 MiB total static excluding video, 500 KiB gzip JavaScript, 2 MiB per image, 12 MiB optional video). These are transfer budgets, not a measured page-load guarantee. Review source assets before building; a filename allowlist cannot verify screenshot contents.

For an isolated static container, from repository root: `docker build -f frontend/Dockerfile.public -t honeynet-public:rc frontend`, then `docker run --rm --read-only --tmpfs /tmp:rw,noexec,nosuid,size=16m --cap-drop ALL --security-opt no-new-privileges -p 127.0.0.1:4180:8080 honeynet-public:rc`. Visit http://127.0.0.1:4180. Only the public build is included in the final image; no API, operational DB or workspace route. Optional non-secret VITE configuration values are passed as explicit Docker build arguments. Local .env files are excluded from the context. Configure a reviewed HTTPS edge for external hosting; do not directly expose the combined development app. This does not configure TLS itself.

See [release checklist](docs/v3-release-checklist.md), [draft release notes](docs/v3-release-notes.md) and the manually triggered Release candidate dependency audit workflow. Review actual screenshots in Actions artifacts. No release/tag/merge is automated.

#### Authenticator enrollment UX refinement

The password-confirmed enrollment endpoint now generates a local PNG QR image using qrcode and Pillow, containing a standard Honeynet TOTP provisioning URI. No QR service, analytics or network request to a third party is involved. The image and manual setup key are private; never record or share them. The screen defaults to hiding the manual key, offers a clipboard action, displays a conservative five-minute countdown, focuses the six-digit input and clears enrollment state after expiration or a failed confirmation. The existing server-side single-use enrollment, session binding, encrypted storage, TOTP replay prevention and recovery-code flow are unchanged. Start again requires password confirmation and replaces the previous pending enrollment when a fresh key is generated. Already-enrolled accounts do not need to enroll again. The clipboard is user-controlled; clear it after pasting. Browser tests exercise enrollment with a disposable account without capturing private QR or recovery-code screenshots.

#### Final workspace UX review

The operational frontend now distinguishes unavailable startup, initial loading, stale telemetry and successful empty snapshots; connection errors include retry actions. Session inspection ignores out-of-order responses and clears old evidence before loading another session. The command palette uses a native modal dialog, keyboard-operable buttons and focus restoration. Login adds environment context, a product-site link and automatic authenticator-code focus. Narrow workspace headers wrap instead of hiding controls. Browser tests separate disposable enrollment and production-preview API processes to preserve the actual login-rate policy. These are targeted refinements, not a complete accessibility conformance audit. The static public-site build remains isolated.

#### Public visual redesign

The supplied alternate mint/obsidian website has been integrated into the existing public entry point (not BLACKGRID). Existing Motion, URL configuration, optional video, local screenshot handling, static-only deployment and synthetic demo review/filter/reset functionality are retained. The public stylesheet increases very small text sizes, limits decorative motion, improves mobile navigation, and uses local/system font fallbacks without fetching remote fonts. The research and security descriptions distinguish implemented development-branch controls from outstanding production acceptance and real-world ML evaluation. Actual screenshots and video remain optional approved assets. See the public-only browser checks for regression coverage. No workspace authentication or database code changed.

#### Screenshot-driven visual polish

The public hero now reserves a centered scroll affordance below the copy, masks the conceptual network away from the headline and places the graphic after the copy at mobile widths. The brand signal mark replaces the default Vite favicon in both entry documents and is shared by the public wordmark and login/startup screens. Browser checks cover six viewport widths and assert scroll-affordance geometry and the expected favicon. Approved product screenshots, optional cinematic media and manual visual acceptance remain separate tasks.

#### Motion Experience V1 — Stage 1

The hero network keeps its fixed conceptual SVG topology and adds locally generated signal routes, pointer-proximity highlighting and bounded depth movement. The initial burst runs for 4.2 seconds, pointer movement can start another burst, and a visible pause/resume control is available on supported desktop pointers. Animation uses a single requestAnimationFrame loop capped near 30 updates per second with no per-frame React state, stops off-screen or in hidden tabs, and becomes static for reduced motion, narrow/coarse-pointer screens or detected data saver. No telemetry, external assets or new dependencies are used. The headline reveals in two steps, while the CTAs stay immediately usable. Browser tests check pointer response, pause/resume, off-screen suspension and reduced motion. Actual device performance and visual review remain acceptance tasks.

#### Motion Experience V1 — Stage 2

Capability illustrations now perform finite 2.1-second sequences on first viewport entry and may replay on pointer entry or keyboard focus: converging synthetic signals, a radar-like pattern sweep, and progressive evidence-timeline highlights. The four-stage conceptual pipeline plays once when visible, illuminates each stage in order, and provides a keyboard-accessible replay button. Desktop has a traveling signal on the connector; narrow screens retain the stage sequence without horizontal movement. Off-screen or hidden-tab sequences terminate and reduced-motion/data-saver users get the static content. Section entrances remain readable throughout. No operational requests, new dependencies or scroll-jacking. Public browser regression tests exercise automatic playback, replay, focus, off-screen cancellation and reduced-motion fallback; device performance remains a manual acceptance task.

#### Motion Experience V1 — Stage 3

The public demo adds a guided synthetic observation sequence tied to the selected sample. Five scripted steps illustrate observation, collection, behavioral analysis, evidence preparation and analyst review, with scenario-specific explanatory text for repeated login attempts, service discovery and unexpected request paths. Run, pause, resume, replay, show result and reset controls work with keyboard and pointer input. Progress is accessible, reduced-motion users receive the result immediately, and a running sequence pauses when off-screen or the document becomes hidden. Changing the sample or resetting the demo discards the prior sequence. Review actions in the existing example queue are independent of the illustrative sequence. No actual detector, model inference, attack traffic, user secrets, API request or storage is involved. Tests exercise all three sample paths, motion and reduced-motion interactions and cancellation. Device visual review remains outstanding.

#### Motion Experience V1 — Stage 4

BLACKGRID's public showcase now has three selectable views, accessible previous/next controls, a finite viewport entrance, subtle pointer-controlled perspective and a moving spotlight. Motion is disabled for reduced-motion, coarse-pointer, narrow-screen and detected data-saver users. Pointer updates are event-driven (one scheduled animation frame, not a continuous loop), and transforms reset on pointer leave, off-screen exit and hidden tabs. No operational routes or telemetry are fetched. No autoplayed carousel or fabricated dashboard images are included.

Supply approved, metadata-stripped screenshots of the **actual workspace running with synthetic data only**. Review captures for credentials, QR codes, recovery codes, private addresses and identifying telemetry before placing them in `frontend/public/images/`. Supported filenames are `blackgrid-monitoring.webp`, `blackgrid-investigations.webp`, `blackgrid-classifier.webp` (png/jpg/jpeg also supported). Configure the corresponding Vite build variables in `frontend/.env.local` for combined local development or `frontend/.env.public-site.local` for standalone build:

```dotenv
VITE_BLACKGRID_MONITORING_SCREENSHOT=/images/blackgrid-monitoring.webp
VITE_BLACKGRID_INVESTIGATIONS_SCREENSHOT=/images/blackgrid-investigations.webp
VITE_BLACKGRID_CLASSIFIER_SCREENSHOT=/images/blackgrid-classifier.webp
```

The previous `VITE_BLACKGRID_SCREENSHOT=/images/blackgrid.webp` remains supported as a fallback for Threat Monitoring. Docker public builds accept the same variables as explicit build arguments. Unconfigured views show labeled placeholders; load failures show an unavailable state. Images are local, selected on demand, constrained by the release filename allowlist and existing size budgets. Full-image links only appear after successful loading. The site cannot verify whether supplied content is safe: human approval and sanitization are required. CI covers unconfigured view switching, keyboard input, wrapping, reduced motion and perspective interaction; real screenshot integration and visual review remain pending.

#### Motion Experience V1 — Stage 5

Public navigation now includes a two-pixel reading-progress line and scroll-aware Platform/About underlines. Hero and closing calls to action have bounded pointer-reactive inner content (the anchor hit area never moves), capability cards and the footer gain local mint spotlights, the header signal mark has a short one-shot entrance, and navigation arrows receive restrained hover/focus feedback. The delegated pointer/scroll handlers schedule at most one frame per event batch, reset on pointer exit, scrolling, preference changes and hidden tabs, and avoid per-frame React state. Reduced-motion and coarse-pointer users retain static styling and ordinary keyboard navigation. Reading progress remains functional without animated interpolation. Sign-in is a regular navigation link, not a delayed route interception. The previous showcase pointer test was adjusted to wait for actual hit-tested geometry, and the perspective handler now accepts a valid visible pointer event before its asynchronous intersection callback. No dependencies, backend requests or authentication changes. Tests cover progress, active navigation, pointer state and motion preference changes; real-device acceptance remains pending.

#### Motion Experience V1 — Stage 6

The final motion pass caches SVG pointer proximity per position, avoids redundant SVG attribute writes, uses transform-based pipeline travel and reduces large blur/backdrop-filter compositing on narrow and coarse-pointer devices. Optional video checks are restricted to eligible, visible hero sections, playback pauses off-screen or in hidden tabs, and a manual pause persists across visibility changes. The public touch-device smoke test exercises the normal-motion simulator while confirming desktop-only network and micro-interactions are disabled, no video probe occurs, and no operational or external requests are made. All prior reduced-motion/keyboard/desktop tests and public bundle budgets remain. Optional real media playback, approved screenshots, manual accessibility acceptance and real-device frame timing/Core Web Vitals are still unverified; no performance benchmark is claimed.

#### Final visual acceptance pass

Commit e9e9c58 passed all seven jobs in Actions run 48013558390. Its actual public screenshot archive (artifact 16146971822) was retrieved and inspected: desktop 1440px hero, capability cards, threat map, pipeline, simulator and showcase, plus 1280px, 390px and 320px hero captures and mobile research content. The scroll cue is separated from buttons and the mobile copy/graphic stack is intact. The headline wrapped to three lines at 1280px and 1440px; this follow-up adjusts desktop type sizing and column width and adds a regression assertion. The CTA now says interactive demo rather than live demo, and internal publication reminders are removed from visitor-facing research copy. The standalone build intentionally has no configured sign-in destination and no actual BLACKGRID images. Final follow-up CI and new visual captures are required before approving the new layout. Real-device timing, media approval, HTTPS staging and the release audit remain open.

#### BLACKGRID screenshot acceptance workflow

The browser smoke check captures three real BLACKGRID views only after signing in as the isolated scripted demo analyst at 1920×1080. It verifies the demo banner and fixture identity, rejects unexpected requests and non-documentation IPv4 addresses, excludes login/account-security content, and re-encodes screenshots as metadata-free WebP. The independent `blackgrid-showcase-candidates` Actions artifact contains the three images and a SHA-256 manifest. The ML page may honestly report unavailable model data; no metrics are fabricated. Review all pixels and labels before copying approved images into `frontend/public/images/` and setting the three existing Vite screenshot variables. Candidate generation does not grant publication approval, alter operational data or automatically ship any screenshots. `docs/showcase-candidates/` is gitignored.


### Supply-chain baseline

See [Phase 4E supply-chain security](docs/phase4e-supply-chain.md) for the Python 3.12 version lock, dependency SBOMs and redacted repository scanning. Existing tracked telemetry still requires private review before release.

### Phase 9 — Hybrid local research review

The opt-in `--semantic --hybrid` benchmark retains all contextual rule
candidates and asynchronously reviews numbered, evidence-backed options
with a pinned local-only model. Review provenance and failures are reported
separately; production alerting and the existing Phase 7/8 paths stay
unchanged. See [the Phase 9 research and verification guide](docs/hybrid-research-phase9.md).
