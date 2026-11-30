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
4. **Session Protection:** Session tokens are stored as SHA-256 hashes in SQLite. Brute-force lockout enforces a 15-minute freeze after 5 failed login attempts.
5. **Role-Based Access Control (RBAC):**
   - **Administrator:** Operator management, security audit logs, threshold administration.
   - **Security Analyst:** Threat session investigation, analytics, alert review, data export.
   - **Viewer:** Read-only dashboard access.
6. **Honest Machine Learning Metrics:** Scores from tree-vote ratios are explicitly marked as *uncalibrated heuristic decision scores*, not true probabilities.

---

## Quickstart

### 1. Provision Local Administrator
```powershell
python3 -m src.auth_cli create-operator --username admin --role admin --password "YourStrongPassword!"
```

### 2. Run Single-Pass Ingestion or Continuous Daemon
```powershell
# Single processing pass
python3 -m src.monitor

# Continuous monitoring daemon (polls every 3 seconds)
python3 -m src.monitor --daemon --interval 3.0
```

### 3. Launch Services
```powershell
# FastAPI Backend (Port 8000)
python3 -m uvicorn src.api:app --host 127.0.0.1 --port 8000

# React Frontend (Port 5173)
cd frontend
npm run dev
```

### 4. Run Test Suite
```powershell
python3 -m unittest discover tests -v
```
