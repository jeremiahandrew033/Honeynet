# Detection engine acceptance

Incremental mode is opt-in and supports one monitor per database. Stop other monitors before testing. Use disposable copies of sanitized telemetry and separate test keys, never the live database.

## Phase 4 implementation

- Ingestion stores device/inode, byte offset, and HMAC-SHA256 boundary samples transactionally with events and the oversized-record discard flag. A missing, invalid, or changed identity rewinds the active log and relies on existing event deduplication. Prefix and trailing samples detect ordinary copy-truncate/regrowth, not arbitrary modifications between samples. Unread records in renamed, deleted, or compressed archives are not automatically recovered; retain raw archives for separate recovery.
- Exact offline IOC matching uses structured telemetry, normalized IP/domain/hash/URL and case-sensitive username. It does not execute commands, fetch URLs, resolve DNS, or scan free-form command text. Alert evidence stores registry ID, observed field and event ID rather than duplicating indicator values. Watchlist changes invalidate the incremental checkpoint. One alert per session and registry ID preserves historical evidence; later edits or deletion do not rewrite history.
- Model alert evidence includes SHA-256 digests of the verified artifact and metadata, feature snapshot, processing time, policy and decision scores. A failed trust check invalidates the detection checkpoint so restoring an earlier trusted model cannot leave sessions unclassified.
- Incremental detection remains opt-in, including in Docker, pending the deployment benchmark and race-testing gates below.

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
- Policy, verified model or IOC watchlist revision changes trigger full processing.
- Active-log rotation, copy-truncate regrowth and legacy-checkpoint replay preserve deduplication.
- Exact structured IOC matching generates deduplicated evidence without leaking raw telemetry values.
- Restoring a verified model after trust failure forces reclassification.
- Invalid model trust never permits unverified deserialization.
- High-score suspicious labels remain eligible for suspicious alerts.
- Model review abstention does not disable deterministic rules.
- Existing role and demo isolation tests pass.
- Validate single-monitor operation and model/policy replacement races before enabling by default.

Model scores are uncalibrated; rule evidence describes observed behavior, not proof of malicious intent. Synthetic benchmarks do not establish real-world detection accuracy.
