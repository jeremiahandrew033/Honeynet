# Honeynet — Final Verification & Architecture Summary

```mermaid
flowchart LR
  C[Cowrie Container 127.0.0.1:2222] -->|cowrie.json| I[src/ingestion.py + HMAC]
  I --> DB[(SQLite: telemetry.db)]
  DB --> SB[session_builder.py + historical_correlation.py]
  SB --> ML[Random Forest + alerts.py]
  DB --> API[FastAPI 127.0.0.1:8001]
  API --> UI[React SOC Console 127.0.0.1:5173]
  API -.->|127.0.0.1:11434 opt-in| LLM[Ollama Qwen3.5:9b]
```

## Verified Capabilities
- **Authentication & RBAC:** Argon2id, mandatory TOTP, HttpOnly cookies + CSRF, Viewer/Analyst/Admin separation.
- **Interactive Cowrie & Live Lab:** Emulated `ops-staging-02` Linux environment, credential redaction, `duration_ms`, SSH client/HASSH metadata.
- **Private VPN & Control Center:** Tailscale Serve TCP `2222` isolation, proxy IP attribution distinction, read-only `Control Center`.
- **AI Memory, Copilot & Reports:** `session_behavior_profiles` (0–100 similarity), `copilot_conversations` + RAG + SSE streaming, `SessionReplay`, and A4 PDF/CSV/JSON reports with SHA-256 checksums.
