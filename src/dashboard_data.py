"""Read-only database queries and safe data formatting for the Streamlit dashboard.

Security Guarantees:
- Pure read-only queries (SELECT only).
- Excludes raw_payload and all sensitive keys (passwords, tokens, pins, credentials).
- Safely handles missing/empty databases without crashing or inventing fake metrics.
"""

from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import re
import sqlite3
from typing import Any, Dict, List, Optional, Tuple, Union

from config import COWRIE_LOG_PATH, DB_PATH, HMAC_KEY_PATH, MODEL_PATH
from database import get_connection
from src.sensor_health import read_sensor_heartbeat
from src.live_lab import current_run, diagnostics


def check_database_status(db_path: Optional[Union[str, Path]] = None) -> Tuple[bool, str]:
    """Check if the SQLite database exists, is connectable, and has initialized tables."""
    target_path = Path(db_path) if db_path is not None else DB_PATH
    if not target_path.exists():
        return False, f"Database file not found at: {target_path}"

    try:
        conn = get_connection(target_path)
        cursor = conn.cursor()
        cursor.execute("SELECT name FROM sqlite_master WHERE type='table';")
        tables = {row["name"] for row in cursor.fetchall()}
        conn.close()

        required = {"raw_events", "sessions", "alerts", "system_state"}
        if not required.issubset(tables):
            return False, f"Database tables incomplete. Present: {tables}"
        return True, "Database online"
    except Exception as exc:
        return False, f"Database error: {exc}"


def get_control_center_telemetry(
    db_path: Optional[Union[str, Path]] = None,
) -> Dict[str, Any]:
    """Compute exact aggregate telemetry metrics from SQLite (never paginated)."""
    target_path = Path(db_path) if db_path is not None else DB_PATH
    online, _ = check_database_status(target_path)
    empty: Dict[str, Any] = {
        "metric_window": "all_retained_records",
        "active_sessions": 0,
        "total_sessions": 0,
        "failed_logins": 0,
        "command_activity": 0,
        "file_transfers": 0,
        "unique_observed_ips": 0,
        "last_recorded_activity": None,
        "recent_events": [],
    }
    if not online:
        return empty

    conn = get_connection(target_path)
    try:
        cursor = conn.cursor()
        sess_row = cursor.execute(
            """
            SELECT COUNT(*) AS total_sessions,
                   SUM(CASE WHEN status = 'active' THEN 1 ELSE 0 END) AS active_sessions,
                   COUNT(DISTINCT CASE WHEN source_ip IS NOT NULL AND source_ip != '' THEN source_ip END) AS unique_ips
            FROM sessions;
            """
        ).fetchone()
        ev_row = cursor.execute(
            """
            SELECT SUM(CASE WHEN event_type = 'cowrie.login.failed' THEN 1 ELSE 0 END) AS failed_logins,
                   SUM(CASE WHEN event_type IN ('cowrie.command.input', 'cowrie.command.failed') THEN 1 ELSE 0 END) AS command_activity,
                   SUM(CASE WHEN event_type IN ('cowrie.session.file_download', 'cowrie.session.file_download.failed', 'cowrie.session.file_upload') THEN 1 ELSE 0 END) AS file_transfers,
                   MAX(timestamp) AS last_recorded_activity
            FROM raw_events;
            """
        ).fetchone()
        recent = cursor.execute(
            """
            SELECT id, session_id, timestamp, event_type, source_ip, source_port, sensor
            FROM raw_events
            ORDER BY id DESC
            LIMIT 8;
            """
        ).fetchall()
        return {
            "metric_window": "all_retained_records",
            "active_sessions": int(sess_row["active_sessions"] or 0),
            "total_sessions": int(sess_row["total_sessions"] or 0),
            "failed_logins": int(ev_row["failed_logins"] or 0),
            "command_activity": int(ev_row["command_activity"] or 0),
            "file_transfers": int(ev_row["file_transfers"] or 0),
            "unique_observed_ips": int(sess_row["unique_ips"] or 0),
            "last_recorded_activity": ev_row["last_recorded_activity"],
            "recent_events": [dict(r) for r in recent],
        }
    finally:
        conn.close()


def get_overview_metrics(db_path: Optional[Union[str, Path]] = None) -> Dict[str, Any]:
    """Read summary operational metrics across raw_events, sessions, and alerts."""
    target_path = Path(db_path) if db_path is not None else DB_PATH
    online, _ = check_database_status(target_path)
    if not online:
        return {
            "total_events": 0,
            "total_sessions": 0,
            "active_sessions": 0,
            "total_alerts": 0,
            "critical_alerts": 0,
            "malicious_sessions": 0,
            "suspicious_sessions": 0,
        }

    conn = get_connection(target_path)
    try:
        cursor = conn.cursor()
        cursor.execute("SELECT COUNT(*) AS cnt FROM raw_events;")
        total_events = cursor.fetchone()["cnt"]

        cursor.execute("SELECT COUNT(*) AS cnt FROM sessions;")
        total_sessions = cursor.fetchone()["cnt"]

        cursor.execute("SELECT COUNT(*) AS cnt FROM sessions WHERE status = 'active';")
        active_sessions = cursor.fetchone()["cnt"]

        cursor.execute("SELECT COUNT(*) AS cnt FROM alerts;")
        total_alerts = cursor.fetchone()["cnt"]

        cursor.execute("SELECT COUNT(*) AS cnt FROM alerts WHERE severity = 'CRITICAL';")
        critical_alerts = cursor.fetchone()["cnt"]

        cursor.execute("SELECT COUNT(*) AS cnt FROM sessions WHERE predicted_label = 'MALICIOUS';")
        malicious_sessions = cursor.fetchone()["cnt"]

        cursor.execute("SELECT COUNT(*) AS cnt FROM sessions WHERE predicted_label = 'SUSPICIOUS';")
        suspicious_sessions = cursor.fetchone()["cnt"]

        return {
            "total_events": total_events,
            "total_sessions": total_sessions,
            "active_sessions": active_sessions,
            "total_alerts": total_alerts,
            "critical_alerts": critical_alerts,
            "malicious_sessions": malicious_sessions,
            "suspicious_sessions": suspicious_sessions,
        }
    finally:
        conn.close()


_RANGE_CONFIG: Dict[str, Tuple[int, int]] = {
    "15m": (15, 1),
    "1h": (60, 5),
    "6h": (360, 30),
    "24h": (1440, 60),
    "7d": (10080, 1440),
}


def _parse_utc_timestamp(value: Optional[str]) -> Optional[datetime]:
    if not value:
        return None
    text = str(value).strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def get_dashboard_summary(
    range_key: str = "24h",
    db_path: Optional[Union[str, Path]] = None,
) -> Dict[str, Any]:
    """Return rolling-window SQL aggregations, point-in-time counts, and time buckets."""
    if range_key not in _RANGE_CONFIG:
        raise ValueError(f"Unsupported range: {range_key}")

    total_minutes, bucket_minutes = _RANGE_CONFIG[range_key]
    now = datetime.now(timezone.utc)
    window_start = now - timedelta(minutes=total_minutes)
    start_iso = window_start.strftime("%Y-%m-%dT%H:%M:%SZ")
    end_iso = now.strftime("%Y-%m-%dT%H:%M:%SZ")

    num_buckets = total_minutes // bucket_minutes
    buckets: List[Dict[str, Any]] = []
    for i in range(num_buckets):
        b_start = window_start + timedelta(minutes=i * bucket_minutes)
        buckets.append(
            {
                "bucket_start": b_start.strftime("%Y-%m-%dT%H:%M:%SZ"),
                "label": b_start.strftime("%m-%d %H:%M") if total_minutes > 1440 else b_start.strftime("%H:%M"),
                "total": 0,
                "failed_logins": 0,
                "commands": 0,
            }
        )

    target_path = Path(db_path) if db_path is not None else DB_PATH
    online, _ = check_database_status(target_path)
    all_time = get_overview_metrics(target_path)
    if not online:
        return {
            "range": range_key,
            "window_start": start_iso,
            "window_end": end_iso,
            "bucket_minutes": bucket_minutes,
            "window_metrics": {
                "total_events": 0,
                "failed_logins": 0,
                "commands": 0,
                "observed_sources": 0,
                "sessions": 0,
                "flagged_sessions": 0,
                "alerts": 0,
                "critical_alerts": 0,
            },
            "point_in_time": {"active_sessions": 0},
            "all_time": all_time,
            "time_buckets": buckets,
        }

    conn = get_connection(target_path)
    try:
        cursor = conn.cursor()
        cursor.execute(
            """
            SELECT
                COUNT(*) AS total_events,
                SUM(CASE WHEN event_type = 'cowrie.login.failed' THEN 1 ELSE 0 END) AS failed_logins,
                SUM(CASE WHEN event_type = 'cowrie.command.input' THEN 1 ELSE 0 END) AS commands,
                COUNT(DISTINCT CASE WHEN source_ip IS NOT NULL AND source_ip != '' THEN source_ip END) AS observed_sources
            FROM raw_events
            WHERE datetime(timestamp) >= datetime(?) AND datetime(timestamp) < datetime(?);
            """,
            (start_iso, end_iso),
        )
        ev_row = cursor.fetchone()

        cursor.execute(
            """
            SELECT
                COUNT(*) AS sessions,
                SUM(CASE WHEN predicted_label IN ('MALICIOUS', 'SUSPICIOUS') THEN 1 ELSE 0 END) AS flagged_sessions
            FROM sessions
            WHERE datetime(start_time) >= datetime(?) AND datetime(start_time) < datetime(?);
            """,
            (start_iso, end_iso),
        )
        sess_row = cursor.fetchone()

        cursor.execute(
            """
            SELECT
                COUNT(*) AS alerts,
                SUM(CASE WHEN severity = 'CRITICAL' THEN 1 ELSE 0 END) AS critical_alerts
            FROM alerts
            WHERE datetime(created_at) >= datetime(?) AND datetime(created_at) < datetime(?);
            """,
            (start_iso, end_iso),
        )
        alert_row = cursor.fetchone()

        cursor.execute(
            """
            SELECT timestamp, event_type
            FROM raw_events
            WHERE datetime(timestamp) >= datetime(?) AND datetime(timestamp) < datetime(?)
            ORDER BY timestamp ASC;
            """,
            (start_iso, end_iso),
        )
        bucket_seconds = bucket_minutes * 60
        for row in cursor.fetchall():
            dt = _parse_utc_timestamp(row["timestamp"])
            if dt is None:
                continue
            offset_sec = (dt - window_start).total_seconds()
            idx = int(offset_sec // bucket_seconds)
            if idx < 0:
                continue
            if idx >= num_buckets:
                idx = num_buckets - 1
            buckets[idx]["total"] += 1
            if row["event_type"] == "cowrie.login.failed":
                buckets[idx]["failed_logins"] += 1
            elif row["event_type"] == "cowrie.command.input":
                buckets[idx]["commands"] += 1

        return {
            "range": range_key,
            "window_start": start_iso,
            "window_end": end_iso,
            "bucket_minutes": bucket_minutes,
            "window_metrics": {
                "total_events": ev_row["total_events"] or 0,
                "failed_logins": ev_row["failed_logins"] or 0,
                "commands": ev_row["commands"] or 0,
                "observed_sources": ev_row["observed_sources"] or 0,
                "sessions": sess_row["sessions"] or 0,
                "flagged_sessions": sess_row["flagged_sessions"] or 0,
                "alerts": alert_row["alerts"] or 0,
                "critical_alerts": alert_row["critical_alerts"] or 0,
            },
            "point_in_time": {
                "active_sessions": all_time["active_sessions"],
            },
            "all_time": all_time,
            "time_buckets": buckets,
        }
    finally:
        conn.close()


def get_live_events(
    limit: int = 50,
    offset: int = 0,
    event_type: Optional[str] = None,
    source_ip: Optional[str] = None,
    session_id: Optional[str] = None,
    db_path: Optional[Union[str, Path]] = None,
) -> List[Dict[str, Any]]:
    """Fetch recent events excluding raw_payload and sensitive fields with parameterized SQL filtering."""
    target_path = Path(db_path) if db_path is not None else DB_PATH
    online, _ = check_database_status(target_path)
    if not online:
        return []

    conn = get_connection(target_path)
    try:
        cursor = conn.cursor()
        query = [
            """
            SELECT id, event_id, session_id, timestamp, event_type,
                   source_ip, source_port, sensor, created_at
            FROM raw_events
            WHERE 1=1
            """
        ]
        params: List[Any] = []

        if event_type and event_type != "ALL":
            query.append("AND event_type = ?")
            params.append(event_type)
        if source_ip:
            query.append("AND source_ip LIKE ?")
            params.append(f"%{source_ip}%")
        if session_id:
            query.append("AND session_id LIKE ?")
            params.append(f"%{session_id}%")

        query.append("ORDER BY timestamp DESC, id DESC LIMIT ? OFFSET ?;")
        params.extend([limit, offset])

        cursor.execute(" ".join(query), tuple(params))
        return [dict(row) for row in cursor.fetchall()]
    finally:
        conn.close()


def get_sessions(
    limit: int = 100,
    offset: int = 0,
    predicted_label: Optional[str] = None,
    status: Optional[str] = None,
    min_score: float = 0.0,
    db_path: Optional[Union[str, Path]] = None,
) -> List[Dict[str, Any]]:
    """Fetch session records with lifecycle and behavioral metrics with parameterized SQL filtering."""
    target_path = Path(db_path) if db_path is not None else DB_PATH
    online, _ = check_database_status(target_path)
    if not online:
        return []

    conn = get_connection(target_path)
    try:
        cursor = conn.cursor()
        query = [
            """
            SELECT session_id, sensor, start_time, end_time, source_ip,
                   source_port, protocol, status, duration_sec, login_attempts,
                   login_successes, commands_count, downloads_count,
                   has_suspicious_tool, has_root_attempt, has_recon_command,
                   predicted_label, ml_score, ml_review_required, ml_review_reasons, updated_at
            FROM sessions
            WHERE 1=1
            """
        ]
        params: List[Any] = []

        if predicted_label and predicted_label != "ALL":
            if predicted_label == "FLAGGED":
                query.append("AND predicted_label IN ('MALICIOUS', 'SUSPICIOUS')")
            else:
                query.append("AND predicted_label = ?")
                params.append(predicted_label)
        if status and status != "ALL":
            query.append("AND status = ?")
            params.append(status)
        if min_score > 0.0:
            query.append("AND ml_score >= ?")
            params.append(min_score)

        query.append("ORDER BY start_time DESC LIMIT ? OFFSET ?;")
        params.extend([limit, offset])

        cursor.execute(" ".join(query), tuple(params))
        return [dict(row) for row in cursor.fetchall()]
    finally:
        conn.close()


def get_attacker_summary(
    db_path: Optional[Union[str, Path]] = None, limit: Optional[int] = None,
) -> List[Dict[str, Any]]:
    """Aggregate threat activity by source IP."""
    target_path = Path(db_path) if db_path is not None else DB_PATH
    online, _ = check_database_status(target_path)
    if not online:
        return []

    conn = get_connection(target_path)
    try:
        cursor = conn.cursor()
        cursor.execute(
            """
            SELECT source_ip,
                   COUNT(session_id) AS session_count,
                   SUM(login_attempts) AS total_login_attempts,
                   SUM(commands_count) AS total_commands,
                   SUM(downloads_count) AS total_downloads,
                   MAX(CASE WHEN predicted_label = 'MALICIOUS' THEN 1 ELSE 0 END) AS has_malicious,
                   MAX(ml_score) AS max_ml_score,
                   MIN(start_time) AS first_seen,
                   MAX(end_time) AS last_seen
            FROM sessions
            WHERE source_ip IS NOT NULL AND source_ip != ''
            GROUP BY source_ip
            ORDER BY session_count DESC, total_login_attempts DESC, source_ip ASC
            LIMIT ?;
            """,
            (limit if limit is not None else -1,),
        )
        return [dict(row) for row in cursor.fetchall()]
    finally:
        conn.close()


def get_alerts(
    limit: int = 100,
    db_path: Optional[Union[str, Path]] = None,
    severity: Optional[str] = None,
    alert_type: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """Fetch security alerts with severity, rule type, and timestamp."""
    target_path = Path(db_path) if db_path is not None else DB_PATH
    online, _ = check_database_status(target_path)
    if not online:
        return []

    conn = get_connection(target_path)
    try:
        cursor = conn.cursor()
        cursor.execute(
            """
            SELECT id, alert_type, severity, session_id, source_ip,
                   fingerprint, details, timestamp, created_at
            FROM alerts
            WHERE (? IS NULL OR ?='ALL' OR severity=?)
              AND (? IS NULL OR ?='ALL' OR alert_type=?)
            ORDER BY timestamp DESC, id DESC
            LIMIT ?;
            """,
            (severity,severity,severity,alert_type,alert_type,alert_type,limit),
        )
        return [dict(row) for row in cursor.fetchall()]
    finally:
        conn.close()


def get_session_detail(
    session_id: str,
    db_path: Optional[Union[str, Path]] = None,
) -> Optional[Dict[str, Any]]:
    """Fetch details for a specific session by ID for deep inspection."""
    target_path = Path(db_path) if db_path is not None else DB_PATH
    online, _ = check_database_status(target_path)
    if not online:
        return None

    conn = get_connection(target_path)
    try:
        cursor = conn.cursor()
        cursor.execute(
            """
            SELECT session_id, sensor, start_time, end_time, source_ip,
                   source_port, protocol, status, duration_sec, login_attempts,
                   login_successes, commands_count, downloads_count,
                   has_suspicious_tool, has_root_attempt, has_recon_command,
                   predicted_label, ml_score, ml_review_required, ml_review_reasons, updated_at
            FROM sessions
            WHERE session_id = ?;
            """,
            (session_id,),
        )
        row = cursor.fetchone()
        return dict(row) if row else None
    finally:
        conn.close()


_SSH_VERSION_RE = re.compile(
    r"SSH-(?:1\.99|2\.0)-[A-Za-z0-9._+-]{1,64}(?: [A-Za-z0-9._+-]{1,48})?\Z",
    re.ASCII,
)
_HASSH_RE = re.compile(r"[0-9a-f]{32}\Z", re.ASCII)


def get_session_client_metadata(
    session_id: str,
    db_path: Optional[Union[str, Path]] = None,
) -> Dict[str, Any]:
    """Extract validated SSH client metadata and file-transfer counts for a session.

    Never returns raw command inputs, filenames, URLs, or credentials.
    """
    empty: Dict[str, Any] = {
        "client_version": None,
        "hassh": None,
        "file_downloads": 0,
        "file_download_failures": 0,
        "file_uploads": 0,
    }
    target_path = Path(db_path) if db_path is not None else DB_PATH
    online, _ = check_database_status(target_path)
    if not online:
        return empty

    conn = get_connection(target_path)
    try:
        cursor = conn.cursor()
        cursor.execute(
            """
            SELECT event_type,
                   CASE WHEN length(raw_payload) <= 4096 THEN raw_payload ELSE NULL END AS payload
            FROM raw_events
            WHERE session_id = ?
              AND event_type IN ('cowrie.client.version', 'cowrie.client.kex')
            ORDER BY id ASC
            LIMIT 8;
            """,
            (session_id,),
        )
        client_version: Optional[str] = None
        hassh: Optional[str] = None
        for row in cursor.fetchall():
            raw = row["payload"]
            if not raw:
                continue
            try:
                obj = json.loads(raw)
            except (ValueError, TypeError):
                continue
            if not isinstance(obj, dict):
                continue
            if row["event_type"] == "cowrie.client.version" and client_version is None:
                ver = obj.get("version")
                if isinstance(ver, str) and _SSH_VERSION_RE.fullmatch(ver.strip()):
                    client_version = ver.strip()
            elif row["event_type"] == "cowrie.client.kex" and hassh is None:
                digest = obj.get("hassh")
                if isinstance(digest, str) and _HASSH_RE.fullmatch(digest.strip()):
                    hassh = digest.strip()

        cursor.execute(
            """
            SELECT event_type, COUNT(*) AS cnt
            FROM raw_events
            WHERE session_id = ?
              AND event_type IN (
                  'cowrie.session.file_download',
                  'cowrie.session.file_download.failed',
                  'cowrie.session.file_upload'
              )
            GROUP BY event_type;
            """,
            (session_id,),
        )
        counts = {r["event_type"]: int(r["cnt"]) for r in cursor.fetchall()}
        return {
            "client_version": client_version,
            "hassh": hassh,
            "file_downloads": counts.get("cowrie.session.file_download", 0),
            "file_download_failures": counts.get("cowrie.session.file_download.failed", 0),
            "file_uploads": counts.get("cowrie.session.file_upload", 0),
        }
    finally:
        conn.close()


def get_session_events(
    session_id: str,
    limit: int = 100,
    db_path: Optional[Union[str, Path]] = None,
) -> List[Dict[str, Any]]:
    """Fetch all chronological safe events for a specific session."""
    target_path = Path(db_path) if db_path is not None else DB_PATH
    online, _ = check_database_status(target_path)
    if not online:
        return []

    conn = get_connection(target_path)
    try:
        cursor = conn.cursor()
        cursor.execute(
            """
            SELECT id, event_id, session_id, timestamp, event_type,
                   source_ip, source_port, sensor, created_at
            FROM raw_events
            WHERE session_id = ?
            ORDER BY timestamp ASC, id ASC
            LIMIT ?;
            """,
            (session_id, limit),
        )
        return [dict(row) for row in cursor.fetchall()]
    finally:
        conn.close()


def get_event_type_distribution(
    db_path: Optional[Union[str, Path]] = None,
) -> List[Dict[str, Any]]:
    """Aggregate event counts by event_type for distribution charts."""
    target_path = Path(db_path) if db_path is not None else DB_PATH
    online, _ = check_database_status(target_path)
    if not online:
        return []

    conn = get_connection(target_path)
    try:
        cursor = conn.cursor()
        cursor.execute(
            """
            SELECT event_type, COUNT(*) AS count
            FROM raw_events
            GROUP BY event_type
            ORDER BY count DESC;
            """
        )
        return [dict(row) for row in cursor.fetchall()]
    finally:
        conn.close()


def get_sessions_timeline(
    limit: Optional[Union[int, str, Path]] = 100,
    db_path: Optional[Union[str, Path]] = None,
) -> List[Dict[str, Any]]:
    """Aggregate session counts by timestamp bucket for time-series charts.

    Supports calling with:
      - get_sessions_timeline(limit=50, db_path=path)
      - get_sessions_timeline(db_path)
      - get_sessions_timeline()
    """
    actual_limit = 100
    target_path = DB_PATH

    if isinstance(limit, (str, Path)):
        target_path = Path(limit)
        if isinstance(db_path, int):
            actual_limit = db_path
    else:
        if isinstance(limit, int):
            actual_limit = limit
        if db_path is not None:
            target_path = Path(db_path)

    online, _ = check_database_status(target_path)
    if not online:
        return []

    conn = get_connection(target_path)
    try:
        cursor = conn.cursor()
        cursor.execute(
            """
            SELECT substr(start_time, 1, 13) || ':00' AS time_bucket,
                   COUNT(*) AS session_count,
                   SUM(CASE WHEN predicted_label = 'MALICIOUS' THEN 1 ELSE 0 END) AS malicious_count,
                   SUM(CASE WHEN predicted_label = 'SUSPICIOUS' THEN 1 ELSE 0 END) AS suspicious_count,
                   SUM(CASE WHEN predicted_label = 'BENIGN' THEN 1 ELSE 0 END) AS benign_count
            FROM sessions
            WHERE start_time IS NOT NULL AND start_time != ''
            GROUP BY time_bucket
            ORDER BY time_bucket ASC
            LIMIT ?;
            """,
            (actual_limit,),
        )
        return [dict(row) for row in cursor.fetchall()]
    finally:
        conn.close()


def get_system_health(
    db_path: Optional[Union[str, Path]] = None,
    hmac_key_path: Optional[Union[str, Path]] = None,
    model_path: Optional[Union[str, Path]] = None,
    log_path: Optional[Union[str, Path]] = None,
) -> Dict[str, Any]:
    """Safely inspect health status of system components without exposing secrets.

    Guarantees:
      - Does not execute shell commands or access Docker daemon.
      - Does not display HMAC key contents, bytes, exact length, or full local paths.
      - Read-only checks of file existence and SQLite table counts.
    """
    target_db = Path(db_path) if db_path is not None else DB_PATH
    target_key = Path(hmac_key_path) if hmac_key_path is not None else HMAC_KEY_PATH
    target_model = Path(model_path) if model_path is not None else MODEL_PATH
    target_log = Path(log_path) if log_path is not None else COWRIE_LOG_PATH

    run = current_run()
    external_log = bool(run) and os.getenv("HONEYNET_LAB_EXTERNAL_LOG") == "1"
    health: Dict[str, Any] = {
        "database": {"status": "Unavailable", "component": "SQLite Store", "details": {}},
        "hmac_key": {"status": "Unavailable", "component": "HMAC Security Key"},
        "ml_model": {"status": "Unavailable", "component": "Classifier Artifact", "metadata_status": "Unavailable"},
        "ingestion": {"status": "Unavailable", "component": "Cowrie Log Source", "watermark_offset": None},
        "container": {
            "status": "Not monitored", "component": "Sensor heartbeat",
            "note": "External Cowrie log. Event timestamps indicate activity, not listener health.",
        } if external_log else read_sensor_heartbeat(target_log),
    }

    # 1. Database Health
    db_online, db_msg = check_database_status(target_db)
    if db_online:
        health["database"]["status"] = "Available"
        conn = get_connection(target_db)
        try:
            cur = conn.cursor()
            cur.execute("SELECT COUNT(*) AS c FROM raw_events;")
            raw_c = cur.fetchone()["c"]
            cur.execute("SELECT COUNT(*) AS c FROM sessions;")
            sess_c = cur.fetchone()["c"]
            cur.execute("SELECT COUNT(*) AS c FROM alerts;")
            alt_c = cur.fetchone()["c"]
            cur.execute("SELECT COUNT(*) AS c FROM system_state;")
            state_c = cur.fetchone()["c"]

            health["database"]["details"] = {
                "raw_events_count": raw_c,
                "sessions_count": sess_c,
                "alerts_count": alt_c,
                "system_state_count": state_c,
            }

            # Ingestion watermark offset from system_state
            cur.execute("SELECT key, value, updated_at, unixepoch('now') - unixepoch(updated_at) AS age FROM system_state WHERE key=?", (f"cowrie_log_offset:{Path(target_log).resolve()}",))
            offset_row = cur.fetchone()
            if offset_row:
                health["ingestion"]["watermark_offset"] = offset_row["value"]
                health["ingestion"]["last_synced"] = offset_row["updated_at"]
                health["ingestion"]["age_seconds"] = offset_row["age"]
        finally:
            conn.close()
    else:
        health["database"]["details"] = {"error": db_msg}

    # 2. HMAC Key Health (Strictly check existence and valid 32-byte size without revealing bytes or length)
    try:
        if target_key.exists() and target_key.is_file() and target_key.stat().st_size == 32:
            health["hmac_key"]["status"] = "Available"
        elif target_key.exists():
            health["hmac_key"]["status"] = "Invalid / Corrupted"
        else:
            health["hmac_key"]["status"] = "Unavailable"
    except Exception:
        health["hmac_key"]["status"] = "Error"

    # 3. Model Health
    try:
        if target_model.exists() and target_model.is_file():
            from src.ml.artifact_security import verified_model_bytes
            verified_model_bytes(target_model)
            health["ml_model"]["status"] = "Available"
            health["ml_model"]["metadata_status"] = "Available"
    except Exception:
        health["ml_model"]["status"] = "Unverified / Rejected"

    # 4. Ingestion Log Source Health (Check existence and readability without dumping contents)
    try:
        if target_log.exists() and os.access(str(target_log), os.R_OK):
            health["ingestion"]["status"] = "Available"
        elif target_log.exists():
            health["ingestion"]["status"] = "Unreadable (Permission Denied)"
        else:
            health["ingestion"]["status"] = "Unavailable (Log File Missing)"
    except Exception:
        health["ingestion"]["status"] = "Error"

    if run and db_online:
        conn = get_connection(target_db)
        try:
            health["live_lab"] = diagnostics(conn, run, health, external_log=external_log)
        finally:
            conn.close()
    return health



