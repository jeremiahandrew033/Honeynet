"""Deterministic session reconstruction from stored Cowrie raw_events."""

from datetime import datetime, timezone
import json
import logging
import math
from pathlib import Path
import re
from typing import Dict, Iterable, List, Optional, Union

from config import DB_PATH
from database import get_connection, init_db

logger = logging.getLogger("honeynet.sessions")

# Suspicious tools regex pattern (word-bounded, case-insensitive)
SUSPICIOUS_TOOLS_PATTERN = re.compile(
    r"\b(wget|curl|chmod|nohup|tftp|ftpget|nc|ncat|netcat|python|perl|busybox)\b|"
    r"(bash\s+-i|sh\s+-i)",
    re.IGNORECASE,
)

# Reconnaissance commands regex pattern (word-bounded, case-insensitive)
RECON_COMMANDS_PATTERN = re.compile(
    r"\b(uname|whoami|id|lscpu|ifconfig|ip\s+addr|ps|netstat|w|last)\b|"
    r"(cat\s+/proc/cpuinfo|cat\s+/etc/issue)",
    re.IGNORECASE,
)


def _parse_iso_timestamp(ts_str: Optional[str]) -> Optional[datetime]:
    """Parse ISO 8601 timestamp string into datetime."""
    if not ts_str:
        return None
    try:
        # Normalize trailing Z to +00:00 for fromisoformat compatibility
        clean_ts = ts_str.replace("Z", "+00:00")
        parsed = datetime.fromisoformat(clean_ts)
        return parsed.replace(tzinfo=timezone.utc) if parsed.tzinfo is None else parsed
    except (ValueError, TypeError, AttributeError):
        return None


def calculate_session_features(events: List[Dict]) -> Dict:
    """Derive lifecycle fields and specification feature fields from ordered raw events."""
    if not events:
        raise ValueError("Cannot calculate session features from empty event list")

    session_id = events[0]["session_id"]
    sensor = None
    source_ip = None
    source_port = None
    protocol = "ssh"

    start_time = None
    end_time = None
    closed_event_timestamp = None
    explicit_duration: Optional[float] = None
    is_closed = False

    login_attempts = 0
    login_successes = 0
    commands_count = 0
    pending_cmd_input: Optional[str] = None
    downloads_count = 0
    has_suspicious_tool = 0
    has_root_attempt = 0
    has_recon_command = 0

    for ev in events:
        event_type = ev["event_type"]
        ts = ev["timestamp"]

        # Capture earliest network/sensor context
        if sensor is None and ev.get("sensor"):
            sensor = ev["sensor"]
        if source_ip is None and ev.get("source_ip"):
            source_ip = ev["source_ip"]
        if source_port is None and ev.get("source_port") is not None:
            source_port = ev["source_port"]

        # Parse raw payload safely for fine-grained field checks
        try:
            payload = json.loads(ev["raw_payload"])
        except (json.JSONDecodeError, TypeError):
            payload = {}

        if not isinstance(payload, dict):
            payload = {}

        if protocol == "ssh" and payload.get("protocol"):
            protocol = str(payload.get("protocol"))

        # 1. Lifecycle Tracking
        if event_type == "cowrie.session.connect":
            if start_time is None:
                start_time = ts
        elif event_type == "cowrie.session.closed":
            is_closed = True
            closed_event_timestamp = ts
            raw_duration = payload.get("duration")
            if raw_duration is not None and not isinstance(raw_duration, bool):
                try:
                    dur_val = float(raw_duration)
                    if math.isfinite(dur_val) and dur_val >= 0:
                        explicit_duration = dur_val
                except (ValueError, TypeError):
                    pass
            if explicit_duration is None:
                raw_duration_ms = payload.get("duration_ms")
                if raw_duration_ms is not None and not isinstance(raw_duration_ms, bool):
                    try:
                        dur_ms = float(raw_duration_ms)
                        if math.isfinite(dur_ms) and dur_ms >= 0:
                            explicit_duration = dur_ms / 1000.0
                    except (ValueError, TypeError):
                        pass

        # 2. Login Metrics
        if event_type in ("cowrie.login.failed", "cowrie.login.success"):
            login_attempts += 1
            if event_type == "cowrie.login.success":
                login_successes += 1

            username = payload.get("username")
            if username is not None and str(username).strip().lower() == "root":
                has_root_attempt = 1

        # 3. Command Metrics & Tool/Recon Detection
        # Cowrie emits cowrie.command.input for every entered command line and then emits
        # cowrie.command.failed ~300ms later when the command is unrecognized. Count one
        # logical command attempt per input while still counting standalone failed records.
        elif event_type in ("cowrie.command.input", "cowrie.command.failed"):
            raw_cmd = payload.get("input")
            cmd_input = raw_cmd if isinstance(raw_cmd, str) else ""
            if event_type == "cowrie.command.input":
                commands_count += 1
                pending_cmd_input = cmd_input
            else:
                if pending_cmd_input is not None and (not cmd_input or cmd_input == pending_cmd_input):
                    pending_cmd_input = None
                else:
                    commands_count += 1
            if cmd_input:
                if SUSPICIOUS_TOOLS_PATTERN.search(cmd_input):
                    has_suspicious_tool = 1
                if RECON_COMMANDS_PATTERN.search(cmd_input):
                    has_recon_command = 1

        # 4. Downloads (Excluding Uploads)
        elif event_type == "cowrie.session.file_download":
            downloads_count += 1

    # Fallback for start_time if connect event was missed
    if start_time is None:
        start_time = events[0]["timestamp"]

    # Resolution of end_time and status
    if is_closed and closed_event_timestamp:
        end_time = closed_event_timestamp
        status = "closed"
    else:
        end_time = events[-1]["timestamp"]
        status = "active"

    # Compute duration_sec
    if explicit_duration is not None:
        duration_sec = explicit_duration
    else:
        dt_start = _parse_iso_timestamp(start_time)
        dt_end = _parse_iso_timestamp(end_time)
        if dt_start and dt_end:
            delta = (dt_end - dt_start).total_seconds()
            duration_sec = max(0.0, float(delta))
        else:
            duration_sec = 0.0

    return {
        "session_id": session_id,
        "sensor": sensor,
        "start_time": start_time,
        "end_time": end_time,
        "source_ip": source_ip,
        "source_port": source_port,
        "protocol": protocol,
        "status": status,
        "duration_sec": duration_sec,
        "login_attempts": login_attempts,
        "login_successes": login_successes,
        "commands_count": commands_count,
        "downloads_count": downloads_count,
        "has_suspicious_tool": has_suspicious_tool,
        "has_root_attempt": has_root_attempt,
        "has_recon_command": has_recon_command,
    }


def reconstruct_sessions(
    db_path: Optional[Union[str, Path]] = None,
    target_session_id: Optional[str] = None,
    *,
    target_session_ids: Optional[Iterable[str]] = None,
) -> int:
    """Reconstruct sessions deterministically from deduplicated raw_events.

    Ignores events where session_id = 'unknown'.
    Upserts into sessions table idempotently without double-counting.

    Returns:
        int: Number of sessions reconstructed and updated.
    """
    if target_session_id is not None and target_session_ids is not None:
        raise ValueError('Specify one session selection method')
    target_db = Path(db_path) if db_path is not None else DB_PATH
    init_db(target_db)

    conn = get_connection(target_db)
    try:
        cursor = conn.cursor()

        # Step 1: Identify all distinct session IDs to process (ignoring 'unknown')
        if target_session_ids is not None:
            session_ids = list(dict.fromkeys(s for s in target_session_ids if s and s != 'unknown'))
        elif target_session_id:
            if target_session_id == "unknown":
                return 0
            session_ids = [target_session_id]
        else:
            cursor.execute(
                """
                SELECT DISTINCT session_id
                FROM raw_events
                WHERE session_id != 'unknown' AND session_id IS NOT NULL;
                """
            )
            session_ids = [row["session_id"] for row in cursor.fetchall()]

        if not session_ids:
            return 0

        sessions_updated = 0

        # Step 2: Process each session inside a transaction
        cursor.execute("BEGIN TRANSACTION;")
        try:
            for s_id in session_ids:
                cursor.execute(
                    """
                    SELECT session_id, event_type, timestamp, source_ip,
                           source_port, sensor, raw_payload
                    FROM raw_events
                    WHERE session_id = ?
                    ORDER BY timestamp ASC, id ASC;
                    """,
                    (s_id,),
                )
                event_rows = [dict(row) for row in cursor.fetchall()]
                if not event_rows:
                    continue

                session_data = calculate_session_features(event_rows)

                cursor.execute(
                    """
                    INSERT INTO sessions (
                        session_id, sensor, start_time, end_time,
                        source_ip, source_port, protocol, status,
                        duration_sec, login_attempts, login_successes,
                        commands_count, downloads_count, has_suspicious_tool,
                        has_root_attempt, has_recon_command, updated_at
                    )
                    VALUES (
                        :session_id, :sensor, :start_time, :end_time,
                        :source_ip, :source_port, :protocol, :status,
                        :duration_sec, :login_attempts, :login_successes,
                        :commands_count, :downloads_count, :has_suspicious_tool,
                        :has_root_attempt, :has_recon_command, datetime('now', 'utc')
                    )
                    ON CONFLICT(session_id) DO UPDATE SET
                        sensor = excluded.sensor,
                        start_time = excluded.start_time,
                        end_time = excluded.end_time,
                        source_ip = excluded.source_ip,
                        source_port = excluded.source_port,
                        protocol = excluded.protocol,
                        status = excluded.status,
                        duration_sec = excluded.duration_sec,
                        login_attempts = excluded.login_attempts,
                        login_successes = excluded.login_successes,
                        commands_count = excluded.commands_count,
                        downloads_count = excluded.downloads_count,
                        has_suspicious_tool = excluded.has_suspicious_tool,
                        has_root_attempt = excluded.has_root_attempt,
                        has_recon_command = excluded.has_recon_command,
                        updated_at = excluded.updated_at;
                    """,
                    session_data,
                )
                sessions_updated += 1

            conn.commit()
        except Exception:
            conn.rollback()
            logger.exception("Failed during session reconstruction transaction; rolled back.")
            raise

        return sessions_updated

    finally:
        conn.close()

