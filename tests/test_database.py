"""Tests for SQLite database schema initialization and constraints."""

import sqlite3
import tempfile
from pathlib import Path
import unittest

from database import init_db, get_connection


class TestDatabaseInitialization(unittest.TestCase):
    """Test suite verifying database creation, tables, and constraints."""

    def setUp(self) -> None:
        """Create a temporary database file for each test case."""
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.temp_dir.name) / "test_honeypot.db"

    def tearDown(self) -> None:
        """Clean up temporary directory."""
        self.temp_dir.cleanup()

    def test_init_db_creates_tables(self) -> None:
        """Verify that all expected tables are created upon initialization."""
        init_db(self.db_path)

        conn = get_connection(self.db_path)
        try:
            cursor = conn.cursor()
            cursor.execute(
                "SELECT name FROM sqlite_master WHERE type='table' ORDER BY name;"
            )
            tables = {row["name"] for row in cursor.fetchall()}
        finally:
            conn.close()

        expected_tables = {"raw_events", "sessions", "alerts", "system_state"}
        self.assertTrue(
            expected_tables.issubset(tables),
            f"Expected tables {expected_tables} to be present in {tables}",
        )

    def test_init_db_idempotency(self) -> None:
        """Verify that running init_db repeatedly does not raise errors or alter tables."""
        init_db(self.db_path)
        # Running a second time should safely succeed without error
        init_db(self.db_path)

    def test_raw_events_unique_event_id(self) -> None:
        """Verify unique constraint on raw_events.event_id prevents duplicate cowrie events."""
        init_db(self.db_path)

        conn = get_connection(self.db_path)
        try:
            cursor = conn.cursor()
            cursor.execute(
                """
                INSERT INTO raw_events (event_id, session_id, timestamp, event_type, raw_payload)
                VALUES ('ev-001', 'sess-001', '2026-11-08T12:00:00Z', 'cowrie.session.connect', '{}');
                """
            )
            conn.commit()

            with self.assertRaises(sqlite3.IntegrityError):
                cursor.execute(
                    """
                    INSERT INTO raw_events (event_id, session_id, timestamp, event_type, raw_payload)
                    VALUES ('ev-001', 'sess-001', '2026-11-08T12:00:00Z', 'cowrie.session.connect', '{}');
                    """
                )
                conn.commit()
        finally:
            conn.close()

    def test_alerts_unique_fingerprint(self) -> None:
        """Verify unique constraint on alerts.fingerprint prevents duplicate alerts."""
        init_db(self.db_path)

        conn = get_connection(self.db_path)
        try:
            cursor = conn.cursor()
            cursor.execute(
                """
                INSERT INTO alerts (alert_type, severity, fingerprint, timestamp)
                VALUES ('brute_force', 'HIGH', 'fp-sha256-test', '2026-11-08T12:00:00Z');
                """
            )
            conn.commit()

            with self.assertRaises(sqlite3.IntegrityError):
                cursor.execute(
                    """
                    INSERT INTO alerts (alert_type, severity, fingerprint, timestamp)
                    VALUES ('brute_force', 'HIGH', 'fp-sha256-test', '2026-11-08T12:00:00Z');
                    """
                )
                conn.commit()
        finally:
            conn.close()

    def test_sessions_primary_key(self) -> None:
        """Verify primary key constraint on sessions.session_id."""
        init_db(self.db_path)

        conn = get_connection(self.db_path)
        try:
            cursor = conn.cursor()
            cursor.execute(
                """
                INSERT INTO sessions (session_id, start_time)
                VALUES ('s-12345', '2026-11-08T12:00:00Z');
                """
            )
            conn.commit()

            with self.assertRaises(sqlite3.IntegrityError):
                cursor.execute(
                    """
                    INSERT INTO sessions (session_id, start_time)
                    VALUES ('s-12345', '2026-11-08T12:01:00Z');
                    """
                )
                conn.commit()
        finally:
            conn.close()

    def test_migration_preserves_existing_sessions(self) -> None:
        """Verify non-destructive migration adds new feature columns while preserving pre-existing rows."""
        # Step 1: Create an old-style sessions table without the 8 feature columns
        conn = get_connection(self.db_path)
        try:
            cursor = conn.cursor()
            cursor.execute(
                """
                CREATE TABLE sessions (
                    session_id TEXT PRIMARY KEY,
                    sensor TEXT,
                    start_time TEXT NOT NULL,
                    end_time TEXT,
                    source_ip TEXT,
                    source_port INTEGER,
                    protocol TEXT DEFAULT 'ssh',
                    status TEXT DEFAULT 'active',
                    created_at TEXT NOT NULL DEFAULT (datetime('now', 'utc')),
                    updated_at TEXT NOT NULL DEFAULT (datetime('now', 'utc'))
                );
                """
            )
            # Insert a pre-existing session row
            cursor.execute(
                """
                INSERT INTO sessions (session_id, sensor, start_time, source_ip, status)
                VALUES ('sess-legacy-1', 'sensor-1', '2026-11-08T10:00:00Z', '192.168.1.50', 'active');
                """
            )
            conn.commit()
        finally:
            conn.close()

        # Step 2: Run init_db which triggers migrate_sessions_table
        init_db(self.db_path)

        # Step 3: Verify pre-existing row is intact and new columns have defaults
        conn = get_connection(self.db_path)
        try:
            cursor = conn.cursor()
            cursor.execute("SELECT * FROM sessions WHERE session_id = 'sess-legacy-1';")
            row = cursor.fetchone()
            self.assertIsNotNone(row)
            self.assertEqual(row["session_id"], "sess-legacy-1")
            self.assertEqual(row["source_ip"], "192.168.1.50")
            self.assertEqual(row["sensor"], "sensor-1")
            # Verify new columns added with default values
            self.assertEqual(row["duration_sec"], 0.0)
            self.assertEqual(row["login_attempts"], 0)
            self.assertEqual(row["login_successes"], 0)
            self.assertEqual(row["commands_count"], 0)
            self.assertEqual(row["downloads_count"], 0)
            self.assertEqual(row["has_suspicious_tool"], 0)
            self.assertEqual(row["has_root_attempt"], 0)
            self.assertEqual(row["has_recon_command"], 0)
            self.assertIsNone(row["predicted_label"])
            self.assertIsNone(row["ml_score"])
        finally:
            conn.close()



if __name__ == "__main__":
    unittest.main()
