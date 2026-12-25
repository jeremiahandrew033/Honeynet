# Phase 13B — Second-Device Tailscale Verification Checklist

Run these checks from a **second authorized Tailscale device** (never from the host itself) to verify private isolation:

## 1. Permitted Access (Should Succeed)
- [ ] **Cowrie SSH (`100.98.137.79:2222`):**
  ```bash
  ssh -p 2222 labops@100.98.137.79
  ```
  Verify host key prompt, interactive shell login, and `cowrie.session.connect` / `cowrie.login.success` recorded in Honeynet Live Lab **Threat Monitoring**.

## 2. Denied Access (Should Fail / Time Out / Be Refused)
- [ ] **Honeynet Dashboard (`5173`):** `curl -I --max-time 3 http://100.98.137.79:5173` -> connection refused / blocked.
- [ ] **Honeynet API (`8001`):** `curl -I --max-time 3 http://100.98.137.79:8001/api/health` -> connection refused / blocked.
- [ ] **Local Ollama (`11434`):** `curl -I --max-time 3 http://100.98.137.79:11434/api/tags` -> connection refused / blocked.
- [ ] **Public Internet / Tailscale Funnel:** Confirm `tailscale serve status` shows `(tailnet only)` and no Funnel endpoints.
