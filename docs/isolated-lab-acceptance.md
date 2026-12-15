# Isolated lab acceptance

Status: not executed. Use only your own isolated Cowrie sensor, synthetic credentials and disposable telemetry. Never expose the lab to the internet or use real credentials. Verify the sensor port is bound to loopback before connecting.

## Automated baseline

From the repository root run `.\\.venv\\Scripts\\python.exe -m pytest tests/test_detection_lab.py -v`, then the full suite. The synthetic test compares full and incremental processing, rule fingerprints and interruption recovery. It does not exercise a real SSH sensor or validate ML accuracy.

## Local sensor and SOC acceptance

1. Check `docker ps` and the sensor configuration; confirm the intended Cowrie listener is loopback-only. Stop if any unexpected public binding exists.
2. Start Honeynet with `start.py`. Confirm the configured log path is the isolated sensor log and the monitor uses the intended disposable telemetry database.
3. Connect to the owned decoy using a test account. Generate a small number of manual login failures and harmless commands such as `whoami`. Do not execute downloads, malware or external network actions. Download detection is covered by synthetic records.
4. Record UTC event time, first ingestion time, first alert observation and UI update time. Compare recorded activity to session counters and applicable policy thresholds. A missing alert below threshold is not a failure.
5. Sign in as analyst, inspect the session, acknowledge and investigate a disposable alert, add a note and resolve it. Confirm audit history and original detector evidence.
6. Verify viewer aggregate-only access and administrator MFA. Confirm demo data remains separate.
7. Restart the monitor and verify no duplicate alert fingerprints. Record actual results, not assumed passes.

## Evidence

Record commit SHA, environment, scenario, expected outcome, actual outcome, timestamps and pass/fail. Report median and maximum observed latency across repeated trials. Synthetic rule coverage is not real-world precision, recall or attack prevention. Do not release until the full integrated suite and manual checks pass.
