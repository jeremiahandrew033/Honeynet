# Detection engine acceptance

Incremental mode is opt-in and supports one monitor per database. Stop other monitors before testing. Use disposable copies of sanitized telemetry and separate test keys, never the live database.

## Automated validation

```powershell
.\.venv\Scripts\python.exe -m pytest -q
```

## Reproducible benchmark

Prepare two identical disposable databases with the same historical telemetry and matching ingestion state. Use the same verified model, policy, log and key for both. Stop all other writers. Record commit, Python version, CPU, event and session counts.

For each database run a full baseline pass, then an incremental pass to initialize the checkpoint where applicable. Measure five idle passes and five passes with identical batches of newly appended synthetic Cowrie records. Use fresh copies for each independent trial; do not compare databases with different histories.

```powershell
Measure-Command { .\.venv\Scripts\python.exe -m src.monitor --db-path $db --log-path $log --key-path $key --model-path $model }
Measure-Command { .\.venv\Scripts\python.exe -m src.monitor --incremental --db-path $db --log-path $log --key-path $key --model-path $model }
```

Record median elapsed time, reconstructed and classified session counts, alert fingerprints and rule evidence. Compare final session features and alert fingerprints across both modes. Exclude timestamps that describe processing rather than observed events. Report measured results only.

## Release gates

- Idle incremental pass reconstructs and classifies zero sessions.
- New events update affected sessions only.
- Interrupted processing retries without losing events or duplicating alerts.
- Policy or verified model changes trigger full processing.
- Invalid model trust never permits unverified deserialization.
- High-score suspicious labels remain eligible for suspicious alerts.
- Model review abstention does not disable deterministic rules.
- Existing role and demo isolation tests pass.
- Validate single-monitor operation and model/policy replacement races before enabling by default.

Model scores are uncalibrated; rule evidence describes observed behavior, not proof of malicious intent. Synthetic benchmarks do not establish real-world detection accuracy.
