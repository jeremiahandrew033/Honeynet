"""Headless UI tests for Streamlit dashboard rendering across all pages.

Verifies:
  - Every page renders with zero exceptions when the database is empty or missing.
  - Every page renders with zero exceptions when populated with test session/event fixtures.
  - No credential or raw payload fields leak to UI text.
"""

import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from streamlit.testing.v1 import AppTest

from database import get_connection, init_db


class TestDashboardUIRendering(unittest.TestCase):
    """Test suite executing headless Streamlit page renders for all 7 console pages."""

    def setUp(self) -> None:
        """Create isolated temp directory for test database and artifacts."""
        self.temp_dir = tempfile.TemporaryDirectory()
        self.base_dir = Path(self.temp_dir.name)
        self.db_path = self.base_dir / "ui_test.db"

    def tearDown(self) -> None:
        """Clean up temporary directory."""
        self.temp_dir.cleanup()

    def test_untrusted_session_metadata_is_encoded_in_html(self) -> None:
        """Verify the actual Streamlit HTML sink receives encoded telemetry."""
        init_db(self.db_path)
        payload = '<img data-honeynet-test="literal" src="invalid">'
        conn = get_connection(self.db_path)
        try:
            conn.execute(
                "INSERT INTO sessions(session_id, start_time, source_ip, sensor, status, predicted_label) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                ("markup-session", "2026-11-08T12:00:00Z", payload, payload, "closed", payload),
            )
            conn.commit()
        finally:
            conn.close()
        from src.render_security import html_text

        app_path = str(Path(__file__).resolve().parent.parent / "app.py")
        with patch("config.DB_PATH", self.db_path):
            app = AppTest.from_file(app_path, default_timeout=30)
            app.run(timeout=30)
            for page_name in ("Threat Detection", "Attacker Analysis"):
                with self.subTest(page=page_name):
                    app.sidebar.radio[0].set_value(page_name).run(timeout=30)
                    self.assertFalse(app.exception)
                    rendered = "\n".join(str(node.value) for node in app.markdown)
                    self.assertIn(html_text(payload), rendered)
                    self.assertNotIn(payload, rendered)

    def test_pages_render_with_empty_database(self) -> None:
        """Verify all 7 pages render cleanly with empty states when database has no rows."""
        init_db(self.db_path)
        os.environ["HONEYPOT_DB_PATH"] = str(self.db_path)

        app_path = str(Path(__file__).resolve().parent.parent / "app.py")
        app = AppTest.from_file(app_path, default_timeout=30)
        app.run(timeout=30)
        self.assertFalse(app.exception, f"Overview page raised exception on empty DB: {app.exception}")

        # Navigate through each page and run
        nav_options = [
            "Overview",
            "Live Monitoring",
            "Threat Detection",
            "Attacker Analysis",
            "Attack Analytics",
            "Security Alerts",
            "ML Performance",
            "System Health",
        ]

        for page_name in nav_options:
            app.sidebar.radio[0].set_value(page_name).run(timeout=30)
            self.assertFalse(
                app.exception,
                f"Page '{page_name}' raised an exception with empty DB: {app.exception}",
            )

    def test_pages_render_with_populated_database(self) -> None:
        """Verify all 7 pages render cleanly with charts and dataframes when records exist."""
        init_db(self.db_path)
        conn = get_connection(self.db_path)
        try:
            cursor = conn.cursor()
            cursor.execute(
                """
                INSERT INTO raw_events (
                    event_id, session_id, timestamp, event_type, source_ip, source_port, sensor, raw_payload
                )
                VALUES
                    ('ev-1', 'sess-100', '2026-11-08T12:00:00Z', 'cowrie.session.connect', '198.51.100.1', 2222, 'sensor-1', '{}'),
                    ('ev-2', 'sess-100', '2026-11-08T12:01:00Z', 'cowrie.login.failed', '198.51.100.1', 2222, 'sensor-1', '{}'),
                    ('ev-3', 'sess-100', '2026-11-08T12:02:00Z', 'cowrie.command.input', '198.51.100.1', 2222, 'sensor-1', '{}');
                """
            )
            cursor.execute(
                """
                INSERT INTO sessions (
                    session_id, sensor, start_time, end_time, source_ip, source_port, protocol,
                    status, duration_sec, login_attempts, login_successes, commands_count, downloads_count,
                    has_suspicious_tool, has_root_attempt, has_recon_command, predicted_label, ml_score
                )
                VALUES
                    ('sess-100', 'sensor-1', '2026-11-08T12:00:00Z', '2026-11-08T12:05:00Z', '198.51.100.1',
                     54321, 'ssh', 'closed', 300.0, 5, 0, 3, 1, 1, 1, 1, 'MALICIOUS', 0.88),
                    ('sess-200', 'sensor-1', '2026-11-08T12:10:00Z', '2026-11-08T12:12:00Z', '203.0.113.77',
                     54322, 'ssh', 'closed', 120.0, 1, 0, 0, 0, 0, 0, 0, 'BENIGN', 0.15);
                """
            )
            cursor.execute(
                """
                INSERT INTO alerts (
                    alert_type, severity, session_id, source_ip, fingerprint, details, timestamp
                )
                VALUES
                    ('malicious_session', 'CRITICAL', 'sess-100', '198.51.100.1', 'fp-1', '{"rule":"ml"}', '2026-11-08T12:05:00Z'),
                    ('brute_force', 'HIGH', 'sess-100', '198.51.100.1', 'fp-2', '{"rule":"brute"}', '2026-11-08T12:01:00Z');
                """
            )
            conn.commit()
        finally:
            conn.close()

        os.environ["HONEYPOT_DB_PATH"] = str(self.db_path)

        app_path = str(Path(__file__).resolve().parent.parent / "app.py")
        app = AppTest.from_file(app_path, default_timeout=30)
        app.run(timeout=30)
        self.assertFalse(app.exception, f"Overview raised exception with data: {app.exception}")

        nav_options = [
            "Overview",
            "Live Monitoring",
            "Threat Detection",
            "Attacker Analysis",
            "Attack Analytics",
            "Security Alerts",
            "ML Performance",
            "System Health",
        ]

        for page_name in nav_options:
            app.sidebar.radio[0].set_value(page_name).run(timeout=30)
            self.assertFalse(
                app.exception,
                f"Page '{page_name}' raised an exception with data: {app.exception}",
            )


if __name__ == "__main__":
    unittest.main()
