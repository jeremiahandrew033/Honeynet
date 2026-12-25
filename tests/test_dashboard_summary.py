"""Regression tests for GET /api/dashboard/summary and get_dashboard_summary."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path
import sqlite3

from fastapi.testclient import TestClient
import pytest

from src import api
from src.auth import create_operator, create_session
from src.dashboard_data import get_dashboard_summary
from database import init_db as initialize_database


def _create_user(db_path: Path, username: str, role: str) -> str:
    user = create_operator(username=username, password="TestPass123!", role=role, db_path=db_path)
    conn = sqlite3.connect(db_path)
    try:
        conn.execute("UPDATE operators SET must_change_password = 0 WHERE id = ?", (user["id"],))
        conn.commit()
    finally:
        conn.close()
    return create_session(user["id"], role, db_path=db_path)


def test_dashboard_summary_empty_db(tmp_path: Path) -> None:
    db_path = tmp_path / "empty.db"
    initialize_database(db_path)
    summary = get_dashboard_summary("24h", db_path=db_path)
    assert summary["range"] == "24h"
    assert summary["window_metrics"]["total_events"] == 0
    assert summary["window_metrics"]["failed_logins"] == 0
    assert summary["window_metrics"]["commands"] == 0
    assert summary["window_metrics"]["observed_sources"] == 0
    assert summary["point_in_time"]["active_sessions"] == 0
    assert len(summary["time_buckets"]) == 24
    assert all(b["total"] == 0 for b in summary["time_buckets"])


def test_dashboard_summary_ranges_and_large_counts(tmp_path: Path) -> None:
    db_path = tmp_path / "large.db"
    initialize_database(db_path)
    now = datetime.now(timezone.utc)

    conn = sqlite3.connect(db_path)
    try:
        # Insert 120 sessions (>100) and 1050 events (>1000) across time windows
        for i in range(120):
            ts = (now - timedelta(minutes=10 if i < 20 else 120)).strftime("%Y-%m-%dT%H:%M:%SZ")
            status = "active" if i < 5 else "closed"
            label = "MALICIOUS" if i < 10 else ("SUSPICIOUS" if i < 25 else "BENIGN")
            conn.execute(
                """
                INSERT INTO sessions (session_id, source_ip, start_time, end_time, status, predicted_label, login_attempts, commands_count)
                VALUES (?, ?, ?, ?, ?, ?, 1, 1)
                """,
                (f"sess-{i}", f"192.0.2.{i % 50 + 1}", ts, ts, status, label),
            )

        for j in range(1050):
            # 300 in last 15m, 750 at 2h ago
            ev_ts = (now - timedelta(minutes=5 if j < 300 else 120)).strftime("%Y-%m-%dT%H:%M:%SZ")
            ev_type = "cowrie.login.failed" if j % 2 == 0 else "cowrie.command.input"
            conn.execute(
                """
                INSERT INTO raw_events (event_id, session_id, timestamp, event_type, source_ip, sensor, raw_payload)
                VALUES (?, ?, ?, ?, ?, 'cowrie-lab', '{}')
                """,
                (f"ev-{j}", f"sess-{j % 120}", ev_ts, ev_type, f"192.0.2.{j % 40 + 1}"),
            )

        # 1 alert in last 15m, 1 alert 3 days ago
        conn.execute(
            "INSERT INTO alerts (session_id, severity, alert_type, fingerprint, timestamp, created_at) VALUES (?, ?, ?, ?, ?, ?)",
            ("sess-0", "CRITICAL", "TEST_ALERT", "fp-1", (now - timedelta(minutes=3)).strftime("%Y-%m-%dT%H:%M:%SZ"), (now - timedelta(minutes=3)).strftime("%Y-%m-%dT%H:%M:%SZ")),
        )
        conn.execute(
            "INSERT INTO alerts (session_id, severity, alert_type, fingerprint, timestamp, created_at) VALUES (?, ?, ?, ?, ?, ?)",
            ("sess-1", "HIGH", "TEST_ALERT", "fp-2", (now - timedelta(days=3)).strftime("%Y-%m-%dT%H:%M:%SZ"), (now - timedelta(days=3)).strftime("%Y-%m-%dT%H:%M:%SZ")),
        )
        conn.commit()
    finally:
        conn.close()

    s_15m = get_dashboard_summary("15m", db_path=db_path)
    assert s_15m["window_metrics"]["total_events"] == 300
    assert s_15m["window_metrics"]["failed_logins"] == 150
    assert s_15m["window_metrics"]["commands"] == 150
    assert s_15m["window_metrics"]["alerts"] == 1
    assert s_15m["point_in_time"]["active_sessions"] == 5
    assert len(s_15m["time_buckets"]) == 15

    s_24h = get_dashboard_summary("24h", db_path=db_path)
    assert s_24h["window_metrics"]["total_events"] == 1050
    assert s_24h["window_metrics"]["sessions"] == 120
    assert s_24h["window_metrics"]["flagged_sessions"] == 25
    assert s_24h["window_metrics"]["alerts"] == 1

    s_7d = get_dashboard_summary("7d", db_path=db_path)
    assert s_7d["window_metrics"]["alerts"] == 2
    assert len(s_7d["time_buckets"]) == 7

    with pytest.raises(ValueError):
        get_dashboard_summary("30d", db_path=db_path)


def test_dashboard_summary_rbac_and_endpoint(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db_path = tmp_path / "rbac.db"
    initialize_database(db_path)
    monkeypatch.setattr(api, "DB_PATH", db_path)

    client = TestClient(api.app)
    assert client.get("/api/dashboard/summary?range=24h").status_code == 401

    try:
        api.app.dependency_overrides[api.get_current_operator] = lambda: {"username": "viewer1", "role": "viewer"}
        assert client.get("/api/dashboard/summary?range=24h").status_code == 403

        api.app.dependency_overrides[api.get_current_operator] = lambda: {"username": "analyst1", "role": "analyst"}
        res = client.get("/api/dashboard/summary?range=1h")
        assert res.status_code == 200, res.text
        body = res.json()
        assert body["range"] == "1h"
        assert len(body["time_buckets"]) == 12
        assert client.get("/api/dashboard/summary?range=invalid").status_code == 422
    finally:
        api.app.dependency_overrides.clear()
