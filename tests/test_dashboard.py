"""Unit tests for dashboard data queries, empty database handling, and sensitive-field exclusion."""

import json
from pathlib import Path
import tempfile
import unittest

from database import get_connection, init_db
from src.dashboard_data import (
    check_database_status,
    get_alerts,
    get_attacker_summary,
    get_event_type_distribution,
    get_live_events,
    get_overview_metrics,
    get_session_detail,
    get_session_events,
    get_sessions,
    get_sessions_timeline,
    get_system_health,
)


class TestDashboardData(unittest.TestCase):
    """Test suite verifying dashboard queries, empty state handling, and credential exclusion."""

    def setUp(self) -> None:
        """Create isolated temporary database."""
        self.temp_dir = tempfile.TemporaryDirectory()
        self.base_dir = Path(self.temp_dir.name)
        self.db_path = self.base_dir / "test_honeypot.db"

    def tearDown(self) -> None:
        """Clean up temporary directory."""
        self.temp_dir.cleanup()

    def test_empty_database_and_missing_database_handling(self) -> None:
        """Verify queries handle non-existent or empty databases cleanly without crashing or inventing data."""
        # 1. Non-existent database
        non_existent_db = self.base_dir / "does_not_exist.db"
        status, msg = check_database_status(non_existent_db)
        self.assertFalse(status)
        self.assertIn("not found", msg.lower())

        metrics_missing = get_overview_metrics(non_existent_db)
        self.assertEqual(metrics_missing["total_events"], 0)
        self.assertEqual(metrics_missing["total_sessions"], 0)
        self.assertEqual(get_live_events(db_path=non_existent_db), [])
        self.assertEqual(get_sessions(db_path=non_existent_db), [])
        self.assertEqual(get_alerts(db_path=non_existent_db), [])
        self.assertEqual(get_attacker_summary(db_path=non_existent_db), [])
        self.assertEqual(get_sessions_timeline(db_path=non_existent_db), [])

        # 2. Initialized but empty database
        init_db(self.db_path)
        status_ok, msg_ok = check_database_status(self.db_path)
        self.assertTrue(status_ok)

        metrics_empty = get_overview_metrics(self.db_path)
        self.assertEqual(metrics_empty["total_events"], 0)
        self.assertEqual(metrics_empty["total_sessions"], 0)
        self.assertEqual(metrics_empty["total_alerts"], 0)
        self.assertEqual(get_live_events(db_path=self.db_path), [])
        self.assertEqual(get_sessions(db_path=self.db_path), [])
        self.assertEqual(get_alerts(db_path=self.db_path), [])
        self.assertEqual(get_attacker_summary(db_path=self.db_path), [])
        self.assertEqual(get_sessions_timeline(db_path=self.db_path), [])

    def test_live_events_strictly_excludes_raw_payload_and_passwords(self) -> None:
        """Verify get_live_events never returns raw_payload or credential fields."""
        init_db(self.db_path)
        conn = get_connection(self.db_path)
        try:
            cursor = conn.cursor()
            cursor.execute(
                """
                INSERT INTO raw_events (
                    event_id, session_id, timestamp, event_type,
                    source_ip, source_port, sensor, raw_payload
                )
                VALUES (
                    'ev-safe-1', 'sess-1', '2026-11-08T12:00:00Z', 'cowrie.login.failed',
                    '192.0.2.1', 2222, 'sensor-1',
                    '{"username": "root", "password": "[REDACTED]"}'
                );
                """
            )
            conn.commit()
        finally:
            conn.close()

        events = get_live_events(db_path=self.db_path)
        self.assertEqual(len(events), 1)
        ev = events[0]

        # Verify raw_payload column is excluded from the query projection
        self.assertNotIn("raw_payload", ev)
        self.assertNotIn("password", ev)
        self.assertEqual(ev["event_id"], "ev-safe-1")
        self.assertEqual(ev["source_ip"], "192.0.2.1")

    def test_sessions_and_attacker_summary_queries(self) -> None:
        """Verify session querying and aggregation of attacker IP summary."""
        init_db(self.db_path)
        conn = get_connection(self.db_path)
        try:
            cursor = conn.cursor()
            cursor.execute(
                """
                INSERT INTO sessions (
                    session_id, sensor, start_time, source_ip, status,
                    login_attempts, commands_count, downloads_count,
                    predicted_label, ml_score
                )
                VALUES
                    ('s1', 'sensor-1', '2026-11-08T10:00:00Z', '203.0.113.50', 'closed', 10, 2, 1, 'MALICIOUS', 0.88),
                    ('s2', 'sensor-1', '2026-11-08T11:00:00Z', '203.0.113.50', 'active', 2, 0, 0, 'BENIGN', 0.12),
                    ('s3', 'sensor-1', '2026-11-08T12:00:00Z', '198.51.100.99', 'closed', 5, 1, 0, 'SUSPICIOUS', 0.65);
                """
            )
            conn.commit()
        finally:
            conn.close()

        # Test session records retrieval
        sessions = get_sessions(db_path=self.db_path)
        self.assertEqual(len(sessions), 3)
        self.assertEqual(sessions[0]["session_id"], "s3")  # Ordered by start_time DESC

        # Test attacker summary aggregation
        attackers = get_attacker_summary(db_path=self.db_path)
        self.assertEqual(len(attackers), 2)

        # Attacker 1: 203.0.113.50 has 2 sessions, 12 total attempts, 1 download
        att1 = [a for a in attackers if a["source_ip"] == "203.0.113.50"][0]
        self.assertEqual(att1["session_count"], 2)
        self.assertEqual(att1["total_login_attempts"], 12)
        self.assertEqual(att1["total_downloads"], 1)
        self.assertEqual(att1["has_malicious"], 1)
        self.assertAlmostEqual(att1["max_ml_score"], 0.88)

    def test_alerts_query(self) -> None:
        """Verify alerts retrieval query and ordering."""
        init_db(self.db_path)
        conn = get_connection(self.db_path)
        try:
            cursor = conn.cursor()
            cursor.execute(
                """
                INSERT INTO alerts (
                    alert_type, severity, session_id, source_ip,
                    fingerprint, details, timestamp
                )
                VALUES (
                    'download_attempt', 'CRITICAL', 's1', '203.0.113.50',
                    'fp-1234', '{"rule": "download"}', '2026-11-08T10:05:00Z'
                );
                """
            )
            conn.commit()
        finally:
            conn.close()

        alerts = get_alerts(db_path=self.db_path)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["alert_type"], "download_attempt")
        self.assertEqual(alerts[0]["severity"], "CRITICAL")
        self.assertEqual(alerts[0]["session_id"], "s1")

    def test_session_drilldown_and_event_distribution_queries(self) -> None:
        """Verify get_session_detail, get_session_events, and get_event_type_distribution."""
        init_db(self.db_path)
        conn = get_connection(self.db_path)
        try:
            cursor = conn.cursor()
            cursor.execute(
                """
                INSERT INTO sessions (
                    session_id, sensor, start_time, end_time, source_ip, status,
                    duration_sec, login_attempts, commands_count, downloads_count,
                    predicted_label, ml_score
                )
                VALUES ('s-detail-1', 'sensor-main', '2026-11-08T12:00:00Z', '2026-11-08T12:05:00Z',
                        '198.51.100.42', 'closed', 300.0, 3, 2, 0, 'SUSPICIOUS', 0.65);
                """
            )
            cursor.execute(
                """
                INSERT INTO raw_events (
                    event_id, session_id, timestamp, event_type, source_ip, source_port, sensor, raw_payload
                )
                VALUES
                    ('ev-d1', 's-detail-1', '2026-11-08T12:00:00Z', 'cowrie.session.connect', '198.51.100.42', 2222, 'sensor-main', '{}'),
                    ('ev-d2', 's-detail-1', '2026-11-08T12:01:00Z', 'cowrie.command.input', '198.51.100.42', 2222, 'sensor-main', '{}');
                """
            )
            conn.commit()
        finally:
            conn.close()

        # Session detail
        detail = get_session_detail("s-detail-1", db_path=self.db_path)
        self.assertIsNotNone(detail)
        self.assertEqual(detail["session_id"], "s-detail-1")
        self.assertEqual(detail["duration_sec"], 300.0)
        self.assertEqual(detail["predicted_label"], "SUSPICIOUS")

        # Non-existent session
        self.assertIsNone(get_session_detail("non-existent-id", db_path=self.db_path))

        # Session events (guarantee raw_payload is NOT in returned dicts)
        events = get_session_events("s-detail-1", db_path=self.db_path)
        self.assertEqual(len(events), 2)
        for ev in events:
            self.assertNotIn("raw_payload", ev)
            self.assertNotIn("password", ev)

        # Event type distribution
        dist = get_event_type_distribution(db_path=self.db_path)
        self.assertEqual(len(dist), 2)
        dist_map = {d["event_type"]: d["count"] for d in dist}
        self.assertEqual(dist_map["cowrie.session.connect"], 1)
        self.assertEqual(dist_map["cowrie.command.input"], 1)

    def test_sessions_timeline_query(self) -> None:
        """Verify get_sessions_timeline aggregates by time buckets."""
        init_db(self.db_path)
        conn = get_connection(self.db_path)
        try:
            cursor = conn.cursor()
            cursor.execute(
                """
                INSERT INTO sessions (
                    session_id, sensor, start_time, source_ip, status, predicted_label, ml_score
                )
                VALUES
                    ('s-t1', 'sensor-1', '2026-11-08T12:10:00Z', '198.51.100.1', 'closed', 'MALICIOUS', 0.90),
                    ('s-t2', 'sensor-1', '2026-11-08T12:45:00Z', '198.51.100.2', 'closed', 'BENIGN', 0.10),
                    ('s-t3', 'sensor-1', '2026-11-08T13:15:00Z', '198.51.100.3', 'closed', 'SUSPICIOUS', 0.50);
                """
            )
            conn.commit()
        finally:
            conn.close()

        # Test with keyword db_path
        timeline = get_sessions_timeline(db_path=self.db_path)
        self.assertGreaterEqual(len(timeline), 2)
        self.assertIn("time_bucket", timeline[0])
        self.assertIn("session_count", timeline[0])
        self.assertIn("malicious_count", timeline[0])
        self.assertIn("suspicious_count", timeline[0])
        self.assertIn("benign_count", timeline[0])

        # Test with positional db_path
        timeline_pos = get_sessions_timeline(self.db_path)
        self.assertEqual(len(timeline_pos), len(timeline))

        # Test with limit
        timeline_lim = get_sessions_timeline(limit=1, db_path=self.db_path)
        self.assertEqual(len(timeline_lim), 1)

    def test_system_health_diagnostics_safety(self) -> None:
        """Verify get_system_health reports component status safely without revealing secrets."""
        init_db(self.db_path)
        fake_key_path = self.base_dir / ".fake_key"
        with open(fake_key_path, "wb") as f:
            f.write(b"0" * 32)

        health = get_system_health(
            db_path=self.db_path,
            hmac_key_path=fake_key_path,
            model_path=self.base_dir / "nonexistent_model.joblib",
            log_path=self.base_dir / "nonexistent_cowrie.json",
        )

        self.assertEqual(health["database"]["status"], "Available")
        self.assertEqual(health["hmac_key"]["status"], "Available")
        self.assertEqual(health["ml_model"]["status"], "Unavailable")
        self.assertEqual(health["container"]["status"], "Unavailable")
        # Ensure no secrets, keys, or byte length values are present in output
        health_str = str(health)
        self.assertNotIn("0" * 32, health_str)
        self.assertNotIn(str(fake_key_path), health_str)



if __name__ == "__main__":
    unittest.main()

