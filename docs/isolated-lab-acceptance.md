# Live Lab on Windows

Use a local, authorized Cowrie sensor with disposable test traffic. Live Lab never seeds example events. A new lab starts empty. The dashboard and sensor run separately so you can review historical records while Cowrie is off.

## Start the dashboard

Run these commands in PowerShell from the repository root. Install dependencies once with Python 3.12 and Node.js installed.

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
npm.cmd --prefix frontend ci
```

Start the lab each time with this command.

```powershell
.\start-honeynet.cmd --live-lab
```

The first launch asks for a new password for **lab_analyst**. Sign in at [the local dashboard](http://127.0.0.1:5173/workspace.html), enroll your authenticator, store recovery codes privately and sign in again with a fresh code. Click **Live Lab** at the top for diagnostics. If port 5173 or 8001 is occupied, stop your earlier Honeynet launcher before retrying.

The launcher starts the API, UI and incremental monitor. The monitor reads complete JSON lines every three seconds. Data, keys and operator accounts persist under `.live-lab/data`. The sensor writes `.live-lab/logs/cowrie.json` and its heartbeat. Keep these local folders private. Raw sensor logs can contain sensitive input. The UI uses redacted database records. Never use personal credentials with the decoy.

## Use an existing local Cowrie container

If a sensor already writes a host-mounted log, skip the separate sensor setup below. Start the dashboard with the active Windows file path. Replace the example with your own path.

```powershell
.\start-honeynet.cmd --live-lab --cowrie-log "D:\Lab\var\log\cowrie\cowrie.json"
```

Keep this option on every launch. The monitor opens the file for reading, imports existing complete lines and follows new ones. It follows the active filename through rotation and leaves dated archives alone. It never starts, stops or reconfigures your existing container. Each external path has its own telemetry database under `.live-lab/data` and uses the existing lab analyst account. Launching without the option returns to the built-in sensor's database.

Use **System Health** to check the latest record time and ingestion time, then **Threat Monitoring** to see the events. **Not monitored** means the external listener has no managed heartbeat. Recent timestamps show activity in the file. They cannot establish whether the sensor is currently online. The bundled sensor helper only checks the separate Compose project.

Adding `--check` to the command reads the selected file into a temporary database, prints the stored event count and stops. It does not update the persistent lab database. Without an explicit log, the temporary check starts empty.

## Start the isolated sensor

Use Docker Desktop with Linux containers. In a second PowerShell terminal at the repository root, set `COWRIE_IMAGE` to a reviewed compatible Cowrie image pinned by digest. Replace the placeholder below with the full digest from your trusted image source. The launcher checks format only. This project does not supply or attest an image.

```powershell
$env:COWRIE_IMAGE = "cowrie/cowrie@sha256:<reviewed-64-hex-digit-digest>"
.\.venv\Scripts\python.exe -m src.lab_sensor start
```

The sensor uses the existing internal Docker network configuration with no published ports. The helper selects a separate Compose project and mounts only the lab log folder and read-only heartbeat script from the host. The container runs as UID 999. If startup fails, check that Docker is running, that the approved image matches the paths in the Compose file and that the sensor can write the lab log folder. Avoid broad permissions. The dashboard has no Docker socket access.

## Check the complete path

With the dashboard open, run this once in the second terminal.

```powershell
.\.venv\Scripts\python.exe -m src.lab_sensor check
```

The check opens and closes one connection to the sensor's own loopback listener. It sends no credentials or commands. The ordinary heartbeat only checks listener state. Neither helper inserts database rows. If Cowrie records this connection, find its new session in **Threat Monitoring**, then open its timeline. A successful connection alone does not verify ingestion. Check both UTC timestamps in **System Health**. A simple connection may produce no alert.

| Dashboard reading | What to check |
| --- | --- |
| No current sensor heartbeat | Check the sensor service and log mount. The listener heartbeat expires after 45 seconds. |
| Waiting for Cowrie log | Check JSON logging and file permissions. |
| Waiting for events | The file is readable, with no stored events yet. |
| Quiet or historical | The latest stored event or its arrival is over 60 seconds old. |
| Recent activity | Both timestamps are recent and the sensor and monitor checks passed. This cannot establish the origin or intent of a record. |
| Monitor delayed or error | Check terminal output. The monitor heartbeat expires after 30 seconds even if an older event is visible. |

A missing ML model leaves the rule engine active. The lab reads the existing verified local model from `data/model-v3.joblib` when available. Model training uses a synthetic benchmark. Model scores are uncalibrated. No sample telemetry is copied from demo mode.

## Stop and verify

Press Ctrl+C in the launcher terminal. Stop the sensor separately.

```powershell
.\.venv\Scripts\python.exe -m src.lab_sensor stop
```

For a software-only startup check, use `.\start-honeynet.cmd --live-lab --check`. This uses temporary storage and exits after the first monitor pass and API/UI readiness checks. The check never starts Cowrie.

For a project report, record the commit, environment, event time, ingestion time, first UI observation, expected result and actual result. Repeat the check after restarting the monitor and confirm that retained events have not duplicated. If testing alert workflows, verify case history against the configured rules. Keep synthetic regression results separate from physical sensor acceptance. The regression suite cannot establish actual Docker image compatibility, network isolation, detection accuracy or a successful real capture on your computer.
