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
from database import coarse_iso_bounds, datetime_to_epoch_us, get_connection, parse_utc_epoch_us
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
        "command_failures": 0,
        "command_events": 0,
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
                   SUM(CASE WHEN event_type = 'cowrie.command.input' THEN 1 ELSE 0 END) AS command_attempts,
                   SUM(CASE WHEN event_type = 'cowrie.command.failed' THEN 1 ELSE 0 END) AS command_failures,
                   SUM(CASE WHEN event_type IN ('cowrie.command.input', 'cowrie.command.failed') THEN 1 ELSE 0 END) AS command_events,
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
        cmd_attempts = int(ev_row["command_attempts"] or 0)
        cmd_failures = int(ev_row["command_failures"] or 0)
        return {
            "metric_window": "all_retained_records",
            "active_sessions": int(sess_row["active_sessions"] or 0),
            "total_sessions": int(sess_row["total_sessions"] or 0),
            "failed_logins": int(ev_row["failed_logins"] or 0),
            "command_activity": cmd_attempts if cmd_attempts > 0 else cmd_failures,
            "command_failures": cmd_failures,
            "command_events": int(ev_row["command_events"] or 0),
            "file_transfers": int(ev_row["file_transfers"] or 0),
            "unique_observed_ips": int(sess_row["unique_ips"] or 0),
            "last_recorded_activity": ev_row["last_recorded_activity"],
            "recent_events": [dict(r) for r in recent],
        }
    finally:
        conn.close()


def _query_overview_metrics_on_conn(conn: sqlite3.Connection) -> Dict[str, int]:
    cursor = conn.cursor()
    total_events = int(cursor.execute("SELECT COUNT(*) AS cnt FROM raw_events;").fetchone()["cnt"] or 0)
    s_row = cursor.execute(
        """
        SELECT COUNT(*) AS total_sessions,
               SUM(CASE WHEN status = 'active' THEN 1 ELSE 0 END) AS active_sessions,
               SUM(CASE WHEN predicted_label = 'MALICIOUS' THEN 1 ELSE 0 END) AS malicious_sessions,
               SUM(CASE WHEN predicted_label = 'SUSPICIOUS' THEN 1 ELSE 0 END) AS suspicious_sessions
        FROM sessions;
        """
    ).fetchone()
    a_row = cursor.execute(
        """
        SELECT COUNT(*) AS total_alerts,
               SUM(CASE WHEN severity = 'CRITICAL' THEN 1 ELSE 0 END) AS critical_alerts
        FROM alerts;
        """
    ).fetchone()
    return {
        "total_events": total_events,
        "total_sessions": int(s_row["total_sessions"] or 0),
        "active_sessions": int(s_row["active_sessions"] or 0),
        "total_alerts": int(a_row["total_alerts"] or 0),
        "critical_alerts": int(a_row["critical_alerts"] or 0),
        "malicious_sessions": int(s_row["malicious_sessions"] or 0),
        "suspicious_sessions": int(s_row["suspicious_sessions"] or 0),
    }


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
        return _query_overview_metrics_on_conn(conn)
    finally:
        conn.close()


_RANGE_CONFIG: Dict[str, Tuple[int, int]] = {
    "15m": (15, 1),
    "1h": (60, 5),
    "6h": (360, 30),
    "24h": (1440, 60),
    "7d": (10080, 1440),
}


_COMMAND_EVENT_TYPES = ("cowrie.command.input", "cowrie.command.failed")


def _parse_utc_timestamp(value: Optional[str]) -> Optional[datetime]:
    """Parse an ISO-8601 timestamp string to a UTC datetime preserving full microsecond precision."""
    if not value:
        return None
    text = str(value).strip()
    if not text:
        return None
    if " " in text and "T" not in text and "t" not in text:
        text = text.replace(" ", "T", 1)
    if text.endswith("Z") or text.endswith("z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _format_utc_iso(dt: datetime) -> str:
    """Format a UTC datetime without rounding or losing microsecond precision."""
    dt_utc = dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)
    us = dt_utc.microsecond
    if us == 0:
        return dt_utc.strftime("%Y-%m-%dT%H:%M:%SZ")
    if us % 1000 == 0:
        return f"{dt_utc.strftime('%Y-%m-%dT%H:%M:%S')}.{us // 1000:03d}Z"
    return f"{dt_utc.strftime('%Y-%m-%dT%H:%M:%S')}.{us:06d}Z"


def _append_time_window_clause(
    clauses: List[str],
    params: List[Any],
    col_expr: str,
    date_from: Optional[str],
    date_to: Optional[str],
    *,
    sargable_col: Optional[str] = None,
) -> None:
    dt_from = _parse_utc_timestamp(date_from) if date_from else None
    dt_to = _parse_utc_timestamp(date_to) if date_to else None
    coarse_low, coarse_high = coarse_iso_bounds(dt_from, dt_to)

    if dt_from is not None:
        if sargable_col and coarse_low is not None:
            clauses.append(f"AND {sargable_col} >= ?")
            params.append(coarse_low)
        clauses.append(f"AND ts_us({col_expr}) >= ?")
        params.append(datetime_to_epoch_us(dt_from))
    if dt_to is not None:
        if sargable_col and coarse_high is not None:
            clauses.append(f"AND {sargable_col} < ?")
            params.append(coarse_high)
        clauses.append(f"AND ts_us({col_expr}) < ?")
        params.append(datetime_to_epoch_us(dt_to))


def count_events_last_60s(
    db_path: Optional[Union[str, Path]] = None,
    *,
    now: Optional[datetime] = None,
) -> int:
    """Authoritative server-side count of events in the trailing 60-second UTC window."""
    target_path = Path(db_path) if db_path is not None else DB_PATH
    online, _ = check_database_status(target_path)
    if not online:
        return 0
    ref_now = now.astimezone(timezone.utc) if now is not None else datetime.now(timezone.utc)
    win_start = ref_now - timedelta(seconds=60)
    win_end = ref_now + timedelta(seconds=5)
    low, high = coarse_iso_bounds(win_start, win_end)
    start_us = datetime_to_epoch_us(win_start)
    end_us = datetime_to_epoch_us(win_end)
    conn = get_connection(target_path)
    try:
        row = conn.execute(
            """
            SELECT COUNT(*) AS cnt
            FROM raw_events
            WHERE timestamp >= ? AND timestamp < ?
              AND ts_us(timestamp) >= ? AND ts_us(timestamp) <= ?;
            """,
            (low, high, start_us, end_us),
        ).fetchone()
        return int(row["cnt"] or 0)
    finally:
        conn.close()


def get_dashboard_summary(
    range_key: str = "24h",
    db_path: Optional[Union[str, Path]] = None,
    *,
    now: Optional[datetime] = None,
) -> Dict[str, Any]:
    """Return rolling-window aggregations, point-in-time counts, and authoritative time buckets.

    Uses SARGable index pre-filtering + exact integer-microsecond [window_start, window_end)
    arithmetic in a single SQLite connection with zero redundant table scans.
    """
    if range_key not in _RANGE_CONFIG:
        raise ValueError(f"Unsupported range: {range_key}")

    total_minutes, bucket_minutes = _RANGE_CONFIG[range_key]
    ref_now = now.astimezone(timezone.utc) if now is not None else datetime.now(timezone.utc)
    window_start = ref_now - timedelta(minutes=total_minutes)
    start_iso = _format_utc_iso(window_start)
    end_iso = _format_utc_iso(ref_now)

    num_buckets = total_minutes // bucket_minutes
    buckets: List[Dict[str, Any]] = []
    for i in range(num_buckets):
        b_start = window_start + timedelta(minutes=i * bucket_minutes)
        b_end = b_start + timedelta(minutes=bucket_minutes)
        buckets.append(
            {
                "bucket_start": _format_utc_iso(b_start),
                "bucket_end": _format_utc_iso(b_end),
                "label": b_start.strftime("%m-%d %H:%M") if total_minutes > 1440 else b_start.strftime("%H:%M"),
                "total": 0,
                "failed_logins": 0,
                "commands": 0,
                "command_failures": 0,
                "command_events": 0,
                "session_count": 0,
                "malicious_count": 0,
                "suspicious_count": 0,
                "benign_count": 0,
                "unclassified_count": 0,
            }
        )

    target_path = Path(db_path) if db_path is not None else DB_PATH
    online, _ = check_database_status(target_path)
    if not online:
        empty_all_time = {
            "total_events": 0,
            "total_sessions": 0,
            "active_sessions": 0,
            "total_alerts": 0,
            "critical_alerts": 0,
            "malicious_sessions": 0,
            "suspicious_sessions": 0,
        }
        return {
            "range": range_key,
            "window_start": start_iso,
            "window_end": end_iso,
            "bucket_minutes": bucket_minutes,
            "database_online": False,
            "events_last_60s": 0,
            "window_metrics": {
                "total_events": 0,
                "events_last_60s": 0,
                "failed_logins": 0,
                "commands": 0,
                "command_failures": 0,
                "command_events": 0,
                "observed_sources": 0,
                "sessions": 0,
                "flagged_sessions": 0,
                "malicious_sessions": 0,
                "suspicious_sessions": 0,
                "benign_sessions": 0,
                "alerts": 0,
                "critical_alerts": 0,
            },
            "point_in_time": {"active_sessions": 0},
            "all_time": empty_all_time,
            "time_buckets": buckets,
        }

    start_us = datetime_to_epoch_us(window_start)
    end_us = datetime_to_epoch_us(ref_now)
    bucket_us = bucket_minutes * 60 * 1_000_000
    rate_start_us = end_us - 60_000_000
    rate_end_us = end_us + 5_000_000
    coarse_low, coarse_high = coarse_iso_bounds(
        min(window_start, ref_now - timedelta(seconds=60)),
        ref_now + timedelta(seconds=5),
    )

    conn = get_connection(target_path)
    try:
        all_time = _query_overview_metrics_on_conn(conn)
        cursor = conn.cursor()
        cursor.row_factory = None

        # 1. Single-pass indexed scan over raw_events in [coarse_low, coarse_high)
        total_events = 0
        failed_logins = 0
        cmd_attempts = 0
        cmd_failures = 0
        cmd_events = 0
        events_last_60s = 0

        cursor.execute(
            """
            SELECT timestamp, event_type
            FROM raw_events
            WHERE timestamp >= ? AND timestamp < ?;
            """,
            (coarse_low, coarse_high),
        )
        for ts_raw, ev_type in cursor:
            ts_us = parse_utc_epoch_us(ts_raw)
            if ts_us is None:
                continue
            if rate_start_us <= ts_us <= rate_end_us:
                events_last_60s += 1
            if ts_us < start_us or ts_us >= end_us:
                continue
            total_events += 1
            idx = (ts_us - start_us) // bucket_us
            b = buckets[idx]
            b["total"] += 1
            if ev_type == "cowrie.login.failed":
                failed_logins += 1
                b["failed_logins"] += 1
            elif ev_type == "cowrie.command.input":
                cmd_attempts += 1
                cmd_events += 1
                b["commands"] += 1
                b["command_events"] += 1
            elif ev_type == "cowrie.command.failed":
                cmd_failures += 1
                cmd_events += 1
                b["command_failures"] += 1
                b["command_events"] += 1

        # 2. Single-pass indexed scan over sessions in [coarse_low, coarse_high)
        win_sessions = 0
        mal_sessions = 0
        susp_sessions = 0
        ben_sessions = 0
        observed_ips = set()

        cursor.execute(
            """
            SELECT start_time, predicted_label, source_ip
            FROM sessions
            WHERE start_time >= ? AND start_time < ?;
            """,
            (coarse_low, coarse_high),
        )
        for st_raw, lbl, src_ip in cursor:
            st_us = parse_utc_epoch_us(st_raw)
            if st_us is None or st_us < start_us or st_us >= end_us:
                continue
            win_sessions += 1
            if src_ip:
                observed_ips.add(src_ip)
            idx = (st_us - start_us) // bucket_us
            b = buckets[idx]
            b["session_count"] += 1
            if lbl == "MALICIOUS":
                mal_sessions += 1
                b["malicious_count"] += 1
            elif lbl == "SUSPICIOUS":
                susp_sessions += 1
                b["suspicious_count"] += 1
            elif lbl == "BENIGN":
                ben_sessions += 1
                b["benign_count"] += 1
            else:
                b["unclassified_count"] += 1

        # 3. Single-pass scan over alerts
        win_alerts = 0
        crit_alerts = 0
        cursor.execute(
            "SELECT COALESCE(NULLIF(timestamp, ''), created_at) AS eff_ts, severity FROM alerts;"
        )
        for a_ts_raw, sev in cursor:
            a_us = parse_utc_epoch_us(a_ts_raw)
            if a_us is None or a_us < start_us or a_us >= end_us:
                continue
            win_alerts += 1
            if sev == "CRITICAL":
                crit_alerts += 1

        return {
            "range": range_key,
            "window_start": start_iso,
            "window_end": end_iso,
            "bucket_minutes": bucket_minutes,
            "database_online": True,
            "events_last_60s": events_last_60s,
            "window_metrics": {
                "total_events": total_events,
                "events_last_60s": events_last_60s,
                "failed_logins": failed_logins,
                "commands": cmd_attempts if cmd_attempts > 0 else cmd_failures,
                "command_failures": cmd_failures,
                "command_events": cmd_events,
                "observed_sources": len(observed_ips),
                "sessions": win_sessions,
                "flagged_sessions": mal_sessions + susp_sessions,
                "malicious_sessions": mal_sessions,
                "suspicious_sessions": susp_sessions,
                "benign_sessions": ben_sessions,
                "alerts": win_alerts,
                "critical_alerts": crit_alerts,
            },
            "point_in_time": {
                "active_sessions": all_time["active_sessions"],
            },
            "all_time": all_time,
            "time_buckets": buckets,
        }
    finally:
        conn.close()


def _build_live_events_where(
    *,
    event_type: Optional[str] = None,
    source_ip: Optional[str] = None,
    session_id: Optional[str] = None,
    sensor: Optional[str] = None,
    search: Optional[str] = None,
    date_from: Optional[str] = None,
    date_to: Optional[str] = None,
) -> Tuple[str, List[Any]]:
    clauses: List[str] = ["WHERE 1=1"]
    params: List[Any] = []
    if event_type and event_type != "ALL":
        if event_type == "COMMAND_ACTIVITY":
            clauses.append("AND event_type IN ('cowrie.command.input', 'cowrie.command.failed')")
        elif event_type == "FILE_TRANSFERS":
            clauses.append(
                "AND event_type IN ('cowrie.session.file_download', 'cowrie.session.file_download.failed', 'cowrie.session.file_upload')"
            )
        else:
            clauses.append("AND event_type = ?")
            params.append(event_type)
    if sensor and sensor != "ALL":
        clauses.append("AND sensor = ?")
        params.append(sensor)
    if source_ip:
        clauses.append("AND source_ip LIKE ?")
        params.append(f"%{source_ip}%")
    if session_id:
        clauses.append("AND session_id LIKE ?")
        params.append(f"%{session_id}%")
    if search:
        q = search.strip()
        if q.lower().startswith("ip:"):
            clauses.append("AND lower(COALESCE(source_ip, '')) = lower(?)")
            params.append(q[3:].strip())
        elif q:
            like_q = f"%{q}%"
            clauses.append(
                "AND (COALESCE(source_ip, '') LIKE ? OR COALESCE(session_id, '') LIKE ? "
                "OR CAST(COALESCE(source_port, '') AS TEXT) LIKE ? OR COALESCE(event_type, '') LIKE ? "
                "OR COALESCE(sensor, '') LIKE ?)"
            )
            params.extend([like_q, like_q, like_q, like_q, like_q])
    _append_time_window_clause(clauses, params, "timestamp", date_from, date_to, sargable_col="timestamp")
    return " ".join(clauses), params


def count_live_events(
    *,
    event_type: Optional[str] = None,
    source_ip: Optional[str] = None,
    session_id: Optional[str] = None,
    sensor: Optional[str] = None,
    search: Optional[str] = None,
    date_from: Optional[str] = None,
    date_to: Optional[str] = None,
    db_path: Optional[Union[str, Path]] = None,
) -> int:
    target_path = Path(db_path) if db_path is not None else DB_PATH
    online, _ = check_database_status(target_path)
    if not online:
        return 0
    where_sql, params = _build_live_events_where(
        event_type=event_type,
        source_ip=source_ip,
        session_id=session_id,
        sensor=sensor,
        search=search,
        date_from=date_from,
        date_to=date_to,
    )
    conn = get_connection(target_path)
    try:
        row = conn.execute(f"SELECT COUNT(*) AS cnt FROM raw_events {where_sql};", tuple(params)).fetchone()
        return int(row["cnt"] or 0)
    finally:
        conn.close()


def get_live_events(
    limit: int = 50,
    offset: int = 0,
    event_type: Optional[str] = None,
    source_ip: Optional[str] = None,
    session_id: Optional[str] = None,
    sensor: Optional[str] = None,
    search: Optional[str] = None,
    date_from: Optional[str] = None,
    date_to: Optional[str] = None,
    db_path: Optional[Union[str, Path]] = None,
) -> List[Dict[str, Any]]:
    """Fetch recent events excluding raw_payload and sensitive fields with parameterized SQL filtering."""
    target_path = Path(db_path) if db_path is not None else DB_PATH
    online, _ = check_database_status(target_path)
    if not online:
        return []

    where_sql, params = _build_live_events_where(
        event_type=event_type,
        source_ip=source_ip,
        session_id=session_id,
        sensor=sensor,
        search=search,
        date_from=date_from,
        date_to=date_to,
    )
    conn = get_connection(target_path)
    try:
        cursor = conn.cursor()
        sql = (
            "SELECT id, event_id, session_id, timestamp, event_type, "
            "source_ip, source_port, sensor, created_at "
            f"FROM raw_events {where_sql} "
            "ORDER BY ts_us(timestamp) DESC, id DESC LIMIT ? OFFSET ?;"
        )
        cursor.execute(sql, tuple([*params, limit, offset]))
        return [dict(row) for row in cursor.fetchall()]
    finally:
        conn.close()


def _build_sessions_where(
    *,
    predicted_label: Optional[str] = None,
    status: Optional[str] = None,
    min_score: float = 0.0,
    search: Optional[str] = None,
    date_from: Optional[str] = None,
    date_to: Optional[str] = None,
) -> Tuple[str, List[Any]]:
    clauses: List[str] = ["WHERE 1=1"]
    params: List[Any] = []
    if predicted_label and predicted_label != "ALL":
        if predicted_label == "FLAGGED":
            clauses.append("AND predicted_label IN ('MALICIOUS', 'SUSPICIOUS')")
        elif predicted_label == "NEEDS_REVIEW":
            clauses.append("AND ml_review_required = 1")
        else:
            clauses.append("AND predicted_label = ?")
            params.append(predicted_label)
    if status and status != "ALL":
        clauses.append("AND status = ?")
        params.append(status)
    if min_score > 0.0:
        clauses.append("AND ml_score >= ?")
        params.append(min_score)
    if search and search.strip():
        like_q = f"%{search.strip()}%"
        clauses.append(
            "AND (COALESCE(source_ip, '') LIKE ? OR COALESCE(session_id, '') LIKE ? OR COALESCE(protocol, '') LIKE ?)"
        )
        params.extend([like_q, like_q, like_q])
    _append_time_window_clause(clauses, params, "start_time", date_from, date_to, sargable_col="start_time")
    return " ".join(clauses), params


def count_sessions(
    *,
    predicted_label: Optional[str] = None,
    status: Optional[str] = None,
    min_score: float = 0.0,
    search: Optional[str] = None,
    date_from: Optional[str] = None,
    date_to: Optional[str] = None,
    db_path: Optional[Union[str, Path]] = None,
) -> int:
    target_path = Path(db_path) if db_path is not None else DB_PATH
    online, _ = check_database_status(target_path)
    if not online:
        return 0
    where_sql, params = _build_sessions_where(
        predicted_label=predicted_label,
        status=status,
        min_score=min_score,
        search=search,
        date_from=date_from,
        date_to=date_to,
    )
    conn = get_connection(target_path)
    try:
        row = conn.execute(f"SELECT COUNT(*) AS cnt FROM sessions {where_sql};", tuple(params)).fetchone()
        return int(row["cnt"] or 0)
    finally:
        conn.close()


def get_sessions(
    limit: int = 100,
    offset: int = 0,
    predicted_label: Optional[str] = None,
    status: Optional[str] = None,
    min_score: float = 0.0,
    search: Optional[str] = None,
    date_from: Optional[str] = None,
    date_to: Optional[str] = None,
    db_path: Optional[Union[str, Path]] = None,
) -> List[Dict[str, Any]]:
    """Fetch session records with lifecycle and behavioral metrics with parameterized SQL filtering."""
    target_path = Path(db_path) if db_path is not None else DB_PATH
    online, _ = check_database_status(target_path)
    if not online:
        return []

    where_sql, params = _build_sessions_where(
        predicted_label=predicted_label,
        status=status,
        min_score=min_score,
        search=search,
        date_from=date_from,
        date_to=date_to,
    )
    conn = get_connection(target_path)
    try:
        cursor = conn.cursor()
        sql = (
            "SELECT session_id, sensor, start_time, end_time, source_ip, "
            "source_port, protocol, status, duration_sec, login_attempts, "
            "login_successes, commands_count, downloads_count, "
            "has_suspicious_tool, has_root_attempt, has_recon_command, "
            "predicted_label, ml_score, ml_review_required, ml_review_reasons, updated_at "
            f"FROM sessions {where_sql} "
            "ORDER BY ts_us(start_time) DESC, session_id DESC LIMIT ? OFFSET ?;"
        )
        cursor.execute(sql, tuple([*params, limit, offset]))
        return [dict(row) for row in cursor.fetchall()]
    finally:
        conn.close()


def get_attacker_summary(
    db_path: Optional[Union[str, Path]] = None,
    limit: Optional[int] = None,
    *,
    date_from: Optional[str] = None,
    date_to: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """Aggregate threat activity by source IP, optionally scoped to [date_from, date_to)."""
    target_path = Path(db_path) if db_path is not None else DB_PATH
    online, _ = check_database_status(target_path)
    if not online:
        return []

    clauses: List[str] = ["WHERE source_ip IS NOT NULL AND source_ip != ''"]
    params: List[Any] = []
    _append_time_window_clause(clauses, params, "start_time", date_from, date_to, sargable_col="start_time")
    where_sql = " ".join(clauses)

    conn = get_connection(target_path)
    try:
        cursor = conn.cursor()
        cursor.execute(
            f"""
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
            {where_sql}
            GROUP BY source_ip
            ORDER BY session_count DESC, total_login_attempts DESC, source_ip ASC
            LIMIT ?;
            """,
            tuple([*params, limit if limit is not None else -1]),
        )
        return [dict(row) for row in cursor.fetchall()]
    finally:
        conn.close()


def get_alerts(
    limit: int = 100,
    db_path: Optional[Union[str, Path]] = None,
    severity: Optional[str] = None,
    alert_type: Optional[str] = None,
    date_from: Optional[str] = None,
    date_to: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """Fetch security alerts with severity, rule type, and optional [date_from, date_to) window."""
    target_path = Path(db_path) if db_path is not None else DB_PATH
    online, _ = check_database_status(target_path)
    if not online:
        return []

    clauses: List[str] = [
        "WHERE (? IS NULL OR ?='ALL' OR severity=?)",
        "AND (? IS NULL OR ?='ALL' OR alert_type=?)",
    ]
    params: List[Any] = [severity, severity, severity, alert_type, alert_type, alert_type]
    _append_time_window_clause(clauses, params, "COALESCE(NULLIF(timestamp, ''), created_at)", date_from, date_to)
    where_sql = " ".join(clauses)

    conn = get_connection(target_path)
    try:
        cursor = conn.cursor()
        cursor.execute(
            f"""
            SELECT id, alert_type, severity, session_id, source_ip,
                   fingerprint, details, timestamp, created_at
            FROM alerts
            {where_sql}
            ORDER BY timestamp DESC, id DESC
            LIMIT ?;
            """,
            tuple([*params, limit]),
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


def count_session_events(
    session_id: str,
    db_path: Optional[Union[str, Path]] = None,
) -> int:
    target_path = Path(db_path) if db_path is not None else DB_PATH
    online, _ = check_database_status(target_path)
    if not online:
        return 0
    conn = get_connection(target_path)
    try:
        row = conn.execute(
            "SELECT COUNT(*) AS cnt FROM raw_events WHERE session_id = ?;",
            (session_id,),
        ).fetchone()
        return int(row["cnt"] or 0)
    finally:
        conn.close()


def get_session_events(
    session_id: str,
    limit: int = 100,
    offset: int = 0,
    db_path: Optional[Union[str, Path]] = None,
) -> List[Dict[str, Any]]:
    """Fetch chronological safe events for a specific session with bounded pagination."""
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
            ORDER BY CASE WHEN ts_us(timestamp) IS NULL THEN 1 ELSE 0 END ASC,
                     ts_us(timestamp) ASC,
                     id ASC
            LIMIT ? OFFSET ?;
            """,
            (session_id, limit, offset),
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



