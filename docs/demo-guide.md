# Honeynet — 5–10 Minute Demonstration Guide

1. **Launch Honeynet Live Lab:**
   ```powershell
   Set-Location D:\honeynet
   .\start-honeynet.cmd --live-lab
   ```
2. **System Health & Control Center:** Open `Control Center` and `System Health` under **System & Access** to show Docker/Cowrie/VPN/Ingestion/ML/Local AI states.
3. **Authorized Simulated Interaction:** In a second PowerShell window, connect to `127.0.0.1:2222` (`ssh -p 2222 labops@127.0.0.1`), run harmless commands (`whoami`, `uname -a`, `ls -la`), and exit.
4. **Live Telemetry:** Open **Threat Monitoring** to show real-time SSE event arrival and redacted credentials.
5. **Session Evidence & Replay:** Open **Investigations**, click **Inspect**, and demonstrate **Reconstructed Telemetry Replay** (`0.5x`–`8x`, seek, event filters).
6. **ML & MITRE ATT&CK:** Show the Random Forest uncalibrated score, review flags, and rule-supported MITRE ATT&CK evidence chips.
7. **Historical Correlation:** Expand **Historical Intelligence** to show 0–100 behavioral similarity matches.
8. **Honeynet Copilot:** Click **Honeynet Copilot**, ask `"What happened in the last 24 hours?"`, and show clickable session citations.
9. **Security Report:** Open **Reports**, generate a **Daily** or **Session** **PDF**, and download it with its SHA-256 checksum.

### Fallback Instructions
- **VPN / Ollama Offline:** Monitoring, deterministic correlation, Copilot deterministic summaries, and PDF/CSV/JSON reports remain fully operational.
- **Docker / Cowrie Unavailable:** Use `.\start-honeynet.cmd --demo` for isolated synthetic demonstration (never present synthetic data as real).
