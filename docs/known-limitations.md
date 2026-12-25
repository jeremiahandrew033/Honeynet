# Known Limitations — Honeynet

1. **External Host Services:** Live Ollama `Qwen3.5:9b` streaming inference and second-device Tailscale VPN forwarding verification require live host services and remain manual host checks outside CI.
2. **Docker Runtime & CI Workflows:** Local `unittest` (`287` tests), `pytest`, `oxlint`, `vite build`, `build:public`, and `verify_launcher.py` pass locally; GitHub Actions `compose-runtime` and `browser-verification` execute on push/PR in GitHub CI.
3. **IP Attribution:** Observed source IPs reflect network peer/proxy addresses and never establish personal identity or physical location.
4. **POSIX Permission Tests on Windows:** Two symlink/POSIX permission tests in `test_ingestion.py` are skipped on Windows (`skipped=2`).
