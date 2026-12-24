"""Live lab process configuration and read-only analyst diagnostics."""

from contextlib import closing
import json
import os
from pathlib import Path
import sqlite3
import time
import uuid

MONITOR_KEY = "live_lab_monitor_v1"
STALE_SECONDS = 30


def lab_environment(root, inherited, *, cowrie_log=None):
    """Give all lab processes the same local paths, independent of the normal stores."""
    root = Path(root).resolve()
    data, logs = root / ".live-lab" / "data", root / ".live-lab" / "logs"
    for directory in (data, logs):
        if directory.resolve() != directory:
            raise RuntimeError("Use local directories for live lab data and logs.")
        directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    env = dict(inherited)
    env.pop("HONEYNET_TOTP_KEY_PATH", None)
    source = logs / "cowrie.json"
    telemetry = data / "telemetry.db"
    if cowrie_log is not None:
        source = Path(cowrie_log).expanduser()
        if source.name.lower() != "cowrie.json" or source.is_symlink() or not source.is_file():
            raise RuntimeError("--cowrie-log requires an existing regular cowrie.json file.")
        source = source.resolve(strict=True)
        with source.open("rb") as stream:
            stream.read(1)
        # Bind the event history to the pathname, not the file identity. Rotation
        # replaces files in place. Switching sensors must not mix session IDs.
        source_id = uuid.uuid5(uuid.NAMESPACE_URL, os.path.normcase(str(source))).hex
        telemetry = data / f"external-{source_id}.db"
    env.update(
        HONEYNET_LAB_EXTERNAL_LOG="1" if cowrie_log is not None else "0",
        HONEYNET_LAB_RUN=uuid.uuid4().hex, HONEYNET_DEMO="0", HONEYNET_COMBINED="0",
        HONEYNET_ALLOW_REGISTRATION="0", HONEYPOT_DATA_DIR=str(data),
        HONEYPOT_DB_PATH=str(telemetry),
        HONEYNET_AUTH_DB_PATH=str(data / "auth" / "auth.db"),
        HONEYPOT_HMAC_KEY_PATH=str(data / ".hmac_key"),
        HONEYPOT_LOGS_DIR=str(logs), COWRIE_LOG_PATH=str(source),
        HONEYPOT_MODEL_PATH=str(root / "data" / "model-v3.joblib"),
    )
    return env


def current_run():
    return None if os.getenv("HONEYNET_DEMO") == "1" else os.getenv("HONEYNET_LAB_RUN")


def bootstrap():
    """Run only in the child process with the isolated lab environment."""
    from database import get_connection, auth_db_path, init_runtime
    from src.auth import create_operator
    from getpass import getpass

    if not current_run():
        raise RuntimeError("Missing lab environment")
    init_runtime()
    with closing(get_connection(auth_db_path())) as db:
        if db.execute("SELECT 1 FROM operators LIMIT 1").fetchone():
            return
    print("First Live Lab launch. Create the local lab_analyst account.")
    password = getpass("Choose a new password (12+ characters): ")
    if len(password) < 12 or password != getpass("Confirm password: "):
        raise RuntimeError("The password was too short or did not match. Launch again.")
    create_operator(username="lab_analyst", password=password, role="analyst")


def record_pass(db_path, run, succeeded):
    # The ingestion offset changes only when a log advances. A quiet daemon
    # needs an independent heartbeat, including when a pipeline pass fails.
    with closing(sqlite3.connect(db_path, timeout=3)) as conn:
        with conn:
            conn.execute("""
                INSERT INTO system_state(key, value, updated_at) VALUES (?, ?, datetime('now'))
                ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at
            """, (MONITOR_KEY, json.dumps({"run": run, "ok": succeeded})))


def monitor_status(conn, run):
    row = conn.execute("""
        SELECT value, unixepoch('now') - unixepoch(updated_at)
        FROM system_state WHERE key = ?
    """, (MONITOR_KEY,)).fetchone()
    if not row:
        return "starting"
    try:
        marker = json.loads(row[0])
    except (ValueError, TypeError):
        return "error"
    if not isinstance(marker, dict) or marker.get("run") != run:
        return "starting"
    if row[1] is None or not 0 <= row[1] <= STALE_SECONDS:
        return "stale"
    return "running" if marker.get("ok") is True else "error"


def wait_for_monitor(env, process, timeout=45):
    deadline = time.monotonic() + timeout
    with closing(sqlite3.connect(env["HONEYPOT_DB_PATH"], timeout=2)) as conn:
        while time.monotonic() < deadline:
            if process.poll() is not None:
                raise RuntimeError("Lab monitor exited during startup.")
            state = monitor_status(conn, env["HONEYNET_LAB_RUN"])
            if state == "running":
                return
            if state == "error":
                raise RuntimeError("Lab monitor pass failed. Check log permissions and monitor output.")
            time.sleep(.25)
    raise RuntimeError("Timed out waiting for the first lab monitor pass.")


def diagnostics(conn, run, health, *, external_log=False):
    """Keep sensor liveness, processing and recency independent. Never return payloads."""
    monitor = monitor_status(conn, run)
    latest = conn.execute("""
        SELECT datetime(timestamp), datetime(created_at),
               unixepoch('now') - unixepoch(timestamp),
               unixepoch('now') - unixepoch(created_at)
        FROM raw_events ORDER BY id DESC LIMIT 1
    """).fetchone()
    if monitor != "running":
        state = "monitor_" + monitor
    elif not external_log and health["container"]["status"] != "Available":
        state = "no_heartbeat"
    elif health["ingestion"]["status"] != "Available":
        state = "no_log"
    elif not latest:
        state = "waiting"
    elif any(age is None or age < -5 for age in latest[2:]):
        state = "invalid_time"
    elif max(latest[2:]) > 60:
        state = "quiet"
    else:
        state = "recent"
    return {"state": state, "monitor": monitor, "external_log": external_log,
            "event_at": latest[0] if latest else None,
            "ingested_at": latest[1] if latest else None}
