"""Unit tests for incremental Cowrie log ingestion."""

import json
import os
import stat
from pathlib import Path
import tempfile
import unittest

from database import get_connection, init_db
from src.ingestion import (
    HmacKeyError,
    _get_offset_key,
    get_current_offset,
    ingest_cowrie_logs,
    load_or_create_hmac_key,
    redact_sensitive_data,
)


class TestCowrieLogIngestion(unittest.TestCase):
    """Test suite for safe, incremental Cowrie JSON log ingestion."""

    def setUp(self) -> None:
        """Create temporary test directory, log path, db path, and hmac key path."""
        self.temp_dir = tempfile.TemporaryDirectory()
        self.base_dir = Path(self.temp_dir.name)
        self.db_path = self.base_dir / "test_honeypot.db"
        self.log_path = self.base_dir / "cowrie.json"
        self.hmac_key_path = self.base_dir / ".hmac_key"
        init_db(self.db_path)

    def tearDown(self) -> None:
        """Clean up temporary test directory."""
        self.temp_dir.cleanup()

    def test_ingest_valid_events(self) -> None:
        """Verify parsing, inserting, and schema population for valid events."""
        event_1 = {
            "eventid": "cowrie.session.connect",
            "format": "New connection: {src_ip}:{src_port}",
            "message": "New connection: 192.168.1.100:54321",
            "protocol": "ssh",
            "session": "sess-alpha-001",
            "src_ip": "192.168.1.100",
            "src_port": 54321,
            "dst_ip": "192.168.1.5",
            "dst_port": 2222,
            "system": "sensor-alpha",
            "timestamp": "2026-11-08T10:00:00.123456Z",
        }
        event_2 = {
            "eventid": "cowrie.login.failed",
            "format": "login attempt [{username}/{password}] failed",
            "username": "root",
            "password": "toor",
            "session": "sess-alpha-001",
            "src_ip": "192.168.1.100",
            "src_port": 54321,
            "system": "sensor-alpha",
            "timestamp": "2026-11-08T10:00:05.654321Z",
        }

        self.log_path.write_text(
            json.dumps(event_1) + "\n" + json.dumps(event_2) + "\n",
            encoding="utf-8",
        )

        processed, inserted, final_offset = ingest_cowrie_logs(self.log_path, self.db_path, self.hmac_key_path)
        self.assertEqual(processed, 2)
        self.assertEqual(inserted, 2)
        self.assertEqual(final_offset, self.log_path.stat().st_size)

        # Inspect database rows
        conn = get_connection(self.db_path)
        try:
            cursor = conn.cursor()
            cursor.execute("SELECT * FROM raw_events ORDER BY id ASC;")
            rows = cursor.fetchall()
            self.assertEqual(len(rows), 2)

            self.assertEqual(rows[0]["session_id"], "sess-alpha-001")
            self.assertEqual(rows[0]["event_type"], "cowrie.session.connect")
            self.assertEqual(rows[0]["source_ip"], "192.168.1.100")
            self.assertEqual(rows[0]["source_port"], 54321)
            self.assertEqual(rows[0]["sensor"], "sensor-alpha")
            self.assertIn("192.168.1.100", rows[0]["raw_payload"])

            self.assertEqual(rows[1]["event_type"], "cowrie.login.failed")
        finally:
            conn.close()

    def test_offset_persistence_and_incremental_append(self) -> None:
        """Verify that multiple passes preserve offset and only ingest newly appended records."""
        event_1 = {"eventid": "cowrie.session.connect", "session": "s1", "timestamp": "2026-11-08T01:00:00Z"}
        self.log_path.write_text(json.dumps(event_1) + "\n", encoding="utf-8")

        p1, ins1, off1 = ingest_cowrie_logs(self.log_path, self.db_path, self.hmac_key_path)
        self.assertEqual(p1, 1)
        self.assertEqual(ins1, 1)

        # Confirm offset in DB
        conn = get_connection(self.db_path)
        try:
            stored_offset = get_current_offset(conn, _get_offset_key(self.log_path))
            self.assertEqual(stored_offset, off1)
        finally:
            conn.close()

        # Second pass with no new data should do nothing
        p2, ins2, off2 = ingest_cowrie_logs(self.log_path, self.db_path, self.hmac_key_path)
        self.assertEqual(p2, 0)
        self.assertEqual(ins2, 0)
        self.assertEqual(off2, off1)

        # Append event 2
        event_2 = {"eventid": "cowrie.command.input", "session": "s1", "timestamp": "2026-11-08T01:00:10Z"}
        with open(self.log_path, "a", encoding="utf-8") as f:
            f.write(json.dumps(event_2) + "\n")

        p3, ins3, off3 = ingest_cowrie_logs(self.log_path, self.db_path, self.hmac_key_path)
        self.assertEqual(p3, 1)
        self.assertEqual(ins3, 1)
        self.assertGreater(off3, off1)

        # Confirm total events in DB is 2
        conn = get_connection(self.db_path)
        try:
            cursor = conn.cursor()
            cursor.execute("SELECT COUNT(*) AS cnt FROM raw_events;")
            self.assertEqual(cursor.fetchone()["cnt"], 2)
        finally:
            conn.close()

    def test_idempotent_reingestion(self) -> None:
        """Verify deduplication when offset is reset to byte 0 on existing files."""
        event = {"eventid": "cowrie.session.connect", "session": "s-dup", "timestamp": "2026-11-08T01:00:00Z"}
        self.log_path.write_text(json.dumps(event) + "\n", encoding="utf-8")

        # First ingestion
        p1, ins1, off1 = ingest_cowrie_logs(self.log_path, self.db_path, self.hmac_key_path)
        self.assertEqual(ins1, 1)

        # Reset offset artificially to simulate replay
        conn = get_connection(self.db_path)
        try:
            cursor = conn.cursor()
            cursor.execute(
                "UPDATE system_state SET value = '0' WHERE key = ?;",
                (_get_offset_key(self.log_path),),
            )
            conn.commit()
        finally:
            conn.close()

        # Re-run ingestion
        p2, ins2, off2 = ingest_cowrie_logs(self.log_path, self.db_path, self.hmac_key_path)
        self.assertEqual(p2, 1)
        self.assertEqual(ins2, 0)  # Re-processed but duplicate ignored

        conn = get_connection(self.db_path)
        try:
            cursor = conn.cursor()
            cursor.execute("SELECT COUNT(*) AS cnt FROM raw_events;")
            self.assertEqual(cursor.fetchone()["cnt"], 1)
        finally:
            conn.close()

    def test_incomplete_final_line_handling(self) -> None:
        """Verify incomplete line without newline is left unread and processed when completed."""
        event_1 = {"eventid": "cowrie.session.connect", "session": "s-inc", "timestamp": "2026-11-08T02:00:00Z"}
        incomplete_line = '{"eventid": "cowrie.login.failed", "session": "s-in'

        # Write 1 complete line + 1 incomplete line (no trailing newline)
        with open(self.log_path, "wb") as f:
            f.write((json.dumps(event_1) + "\n").encode("utf-8"))
            complete_len = f.tell()
            f.write(incomplete_line.encode("utf-8"))

        p1, ins1, off1 = ingest_cowrie_logs(self.log_path, self.db_path, self.hmac_key_path)
        self.assertEqual(p1, 1)
        self.assertEqual(ins1, 1)
        # Offset must only have advanced past the complete line
        self.assertEqual(off1, complete_len)

        # Append the rest of line 2 and a newline
        completed_suffix = 'c", "timestamp": "2026-11-08T02:00:01Z"}\n'
        with open(self.log_path, "ab") as f:
            f.write(completed_suffix.encode("utf-8"))

        p2, ins2, off2 = ingest_cowrie_logs(self.log_path, self.db_path, self.hmac_key_path)
        self.assertEqual(p2, 1)
        self.assertEqual(ins2, 1)
        self.assertEqual(off2, self.log_path.stat().st_size)

        # Confirm 2 events now stored
        conn = get_connection(self.db_path)
        try:
            cursor = conn.cursor()
            cursor.execute("SELECT COUNT(*) AS cnt FROM raw_events;")
            self.assertEqual(cursor.fetchone()["cnt"], 2)
        finally:
            conn.close()

    def test_malformed_json_lines_skipped_safely(self) -> None:
        """Verify malformed complete line does not crash ingestion and subsequent lines are read."""
        line_1 = "THIS IS NOT VALID JSON AT ALL\n"
        event_2 = {"eventid": "cowrie.session.connect", "session": "s-valid", "timestamp": "2026-11-08T03:00:00Z"}
        line_2 = json.dumps(event_2) + "\n"

        self.log_path.write_text(line_1 + line_2, encoding="utf-8")

        p, ins, off = ingest_cowrie_logs(self.log_path, self.db_path, self.hmac_key_path)
        self.assertEqual(p, 1)  # Only 1 valid JSON record processed
        self.assertEqual(ins, 1)
        self.assertEqual(off, self.log_path.stat().st_size)

        conn = get_connection(self.db_path)
        try:
            cursor = conn.cursor()
            cursor.execute("SELECT * FROM raw_events;")
            rows = cursor.fetchall()
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["session_id"], "s-valid")
        finally:
            conn.close()

    def test_file_truncation_detection(self) -> None:
        """Verify truncation resets offset to 0 and re-reads new contents."""
        ev1 = {"eventid": "cowrie.session.connect", "session": "s-old", "timestamp": "2026-11-08T00:00:00Z"}
        ev2 = {"eventid": "cowrie.login.failed", "session": "s-old", "timestamp": "2026-11-08T00:00:01Z"}
        self.log_path.write_text(json.dumps(ev1) + "\n" + json.dumps(ev2) + "\n", encoding="utf-8")

        p1, ins1, off1 = ingest_cowrie_logs(self.log_path, self.db_path, self.hmac_key_path)
        self.assertEqual(p1, 2)
        self.assertEqual(ins1, 2)

        # Truncate file and write a brand new shorter event
        ev_new = {"eventid": "cowrie.session.connect", "session": "s-new", "timestamp": "2026-11-08T04:00:00Z"}
        self.log_path.write_text(json.dumps(ev_new) + "\n", encoding="utf-8")
        new_size = self.log_path.stat().st_size
        self.assertLess(new_size, off1)

        # Next pass should detect truncation, reset to 0, read new event
        p2, ins2, off2 = ingest_cowrie_logs(self.log_path, self.db_path, self.hmac_key_path)
        self.assertEqual(p2, 1)
        self.assertEqual(ins2, 1)
        self.assertEqual(off2, new_size)

        conn = get_connection(self.db_path)
        try:
            cursor = conn.cursor()
            cursor.execute("SELECT session_id FROM raw_events WHERE session_id = 's-new';")
            self.assertIsNotNone(cursor.fetchone())
        finally:
            conn.close()

    def test_hmac_key_fail_closed_when_corrupted_or_unreadable(self) -> None:
        """Verify ingestion halts closed with HmacKeyError without advancing offset on corrupted key."""
        # Create an invalid partial 10-byte key file
        self.hmac_key_path.write_bytes(b"short_key!")

        event = {"eventid": "cowrie.session.connect", "session": "s-fail", "timestamp": "2026-11-08T00:00:00Z"}
        self.log_path.write_text(json.dumps(event) + "\n", encoding="utf-8")

        with self.assertRaises(HmacKeyError):
            ingest_cowrie_logs(self.log_path, self.db_path, self.hmac_key_path)

        # Confirm no events were inserted and offset was not advanced
        conn = get_connection(self.db_path)
        try:
            cursor = conn.cursor()
            cursor.execute("SELECT COUNT(*) AS cnt FROM raw_events;")
            self.assertEqual(cursor.fetchone()["cnt"], 0)

            stored_offset = get_current_offset(conn, _get_offset_key(self.log_path))
            self.assertEqual(stored_offset, 0)
        finally:
            conn.close()

    def test_same_timestamp_different_passwords_distinct_events(self) -> None:
        """Verify two login attempts differing only by password get distinct event IDs and are both stored."""
        ev1 = {
            "eventid": "cowrie.login.failed",
            "session": "sess-same-ts",
            "username": "root",
            "password": "attempt_pass_1",
            "timestamp": "2026-11-08T12:00:00.000000Z",
        }
        ev2 = {
            "eventid": "cowrie.login.failed",
            "session": "sess-same-ts",
            "username": "root",
            "password": "attempt_pass_2",
            "timestamp": "2026-11-08T12:00:00.000000Z",
        }

        self.log_path.write_text(json.dumps(ev1) + "\n" + json.dumps(ev2) + "\n", encoding="utf-8")

        p, ins, off = ingest_cowrie_logs(self.log_path, self.db_path, self.hmac_key_path)
        self.assertEqual(p, 2)
        self.assertEqual(ins, 2)

        conn = get_connection(self.db_path)
        try:
            cursor = conn.cursor()
            cursor.execute("SELECT event_id FROM raw_events WHERE session_id = 'sess-same-ts';")
            rows = cursor.fetchall()
            self.assertEqual(len(rows), 2)
            # Event IDs must be distinct despite identical timestamp/session/username
            self.assertNotEqual(rows[0]["event_id"], rows[1]["event_id"])
        finally:
            conn.close()

    def test_password_absent_from_entire_database(self) -> None:
        """Verify that dummy passwords never appear anywhere in any database table."""
        dummy_password = "SuperSecret_Test_Pass_987!"
        login_event = {
            "eventid": "cowrie.login.failed",
            "session": "sess-redact-chk",
            "username": "testadmin",
            "password": dummy_password,
            "timestamp": "2026-11-08T12:30:00Z",
        }
        self.log_path.write_text(json.dumps(login_event) + "\n", encoding="utf-8")

        p, ins, off = ingest_cowrie_logs(self.log_path, self.db_path, self.hmac_key_path)
        self.assertEqual(ins, 1)

        conn = get_connection(self.db_path)
        try:
            cursor = conn.cursor()
            # Inspect every user table in the database
            cursor.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%';")
            tables = [row["name"] for row in cursor.fetchall()]

            for tbl in tables:
                cursor.execute(f"SELECT * FROM {tbl};")
                rows = cursor.fetchall()
                for row in rows:
                    for key in row.keys():
                        val_str = str(row[key])
                        self.assertNotIn(
                            dummy_password,
                            val_str,
                            f"Password leaked in table '{tbl}', column '{key}': {val_str}",
                        )

            # Confirm redacted marker is present in raw_payload
            cursor.execute("SELECT raw_payload FROM raw_events WHERE session_id = 'sess-redact-chk';")
            raw_payload = cursor.fetchone()["raw_payload"]
            self.assertIn('"password": "[REDACTED]"', raw_payload)
        finally:
            conn.close()

    def test_recursive_redaction(self) -> None:
        """Verify recursive scrubbing across nested dictionaries and lists."""
        nested_data = {
            "level1": {
                "auth": {"password": "nested_secret_1", "username": "admin"},
                "sublist": [{"pin": "1234"}, {"token": "secret_tok_abc"}],
            },
            "status": "ok",
        }
        redacted = redact_sensitive_data(nested_data)
        self.assertEqual(redacted["level1"]["auth"]["password"], "[REDACTED]")
        self.assertEqual(redacted["level1"]["auth"]["username"], "admin")
        self.assertEqual(redacted["level1"]["sublist"][0]["pin"], "[REDACTED]")
        self.assertEqual(redacted["level1"]["sublist"][1]["token"], "[REDACTED]")
        self.assertEqual(redacted["status"], "ok")


    def test_nested_credentials_redacted_before_persistence(self) -> None:
        """Verify mixed-case credential keys are scrubbed in stored telemetry."""
        event = {
            "eventid": "cowrie.login.failed",
            "session": "nested-redaction",
            "timestamp": "2026-11-08T12:30:00Z",
            "metadata": {
                " Password ": "dummy-password-value",
                "attempts": [
                    {"PIN": "dummy-pin-value", "username": "test-user"},
                    {"Auth_Token": "dummy-token-value", "details": {"Secret": "dummy-secret-value"}},
                ],
                "status": "failed",
            },
        }
        self.log_path.write_text(json.dumps(event) + "\n", encoding="utf-8")

        processed, inserted, offset = ingest_cowrie_logs(
            self.log_path, self.db_path, self.hmac_key_path
        )
        self.assertEqual((processed, inserted), (1, 1))
        self.assertEqual(offset, self.log_path.stat().st_size)

        conn = get_connection(self.db_path)
        try:
            row = conn.execute("SELECT raw_payload FROM raw_events").fetchone()
            payload = row["raw_payload"]
            metadata = json.loads(payload)["metadata"]
            self.assertEqual(metadata, {
                " Password ": "[REDACTED]",
                "attempts": [
                    {"PIN": "[REDACTED]", "username": "test-user"},
                    {"Auth_Token": "[REDACTED]", "details": {"Secret": "[REDACTED]"}},
                ],
                "status": "failed",
            })
            for secret in ("dummy-password-value", "dummy-pin-value", "dummy-token-value", "dummy-secret-value"):
                self.assertNotIn(secret, payload)
        finally:
            conn.close()


    def test_expanded_credential_aliases_are_redacted(self) -> None:
        aliases = ("API-Key", "accessToken", "refresh_token", "Authorization",
                   "Private Key", "Cookie", "Set-Cookie", "client.secret",
                   "proxy-authorization", "TOTPCode", "recovery_codes",
                   "session_token", "passwordHash", "aws_secret_access_key")
        synthetic = {alias: "synthetic-value-" + str(i) for i, alias in enumerate(aliases)}
        safe = {"token_count": 3, "event_type": "test", "public_key": "public-data",
                "session_id": "safe-session", "username": "test-user"}
        event = {"eventid": "cowrie.login.failed", "session": "alias-check",
                 "timestamp": "2026-11-08T12:30:00Z",
                 "metadata": [synthetic, safe]}
        redacted = redact_sensitive_data(event)
        self.assertEqual(redacted["metadata"][0], dict.fromkeys(aliases, "[REDACTED]"))
        self.assertEqual(redacted["metadata"][1], safe)
        self.assertEqual(event["metadata"][0], synthetic)
        self.log_path.write_text(json.dumps(event) + "\n", encoding="utf-8")
        processed, inserted, _ = ingest_cowrie_logs(
            self.log_path, self.db_path, self.hmac_key_path)
        self.assertEqual((processed, inserted), (1, 1))
        with get_connection(self.db_path) as conn:
            payload = conn.execute("SELECT raw_payload FROM raw_events").fetchone()[0]
        conn.close()
        self.assertEqual(json.loads(payload)["metadata"], redacted["metadata"])
        for value in synthetic.values():
            self.assertNotIn(value, payload)

    def test_hmac_key_reuse_never_replaces_bytes(self) -> None:
        key = load_or_create_hmac_key(self.hmac_key_path)
        self.assertEqual(len(key), 32)
        self.assertEqual(load_or_create_hmac_key(self.hmac_key_path), key)
        self.assertEqual(self.hmac_key_path.read_bytes(), key)

    @unittest.skipUnless(os.name == "posix", "POSIX permission bits")
    def test_hmac_key_permissions_and_unsafe_existing_key(self) -> None:
        key = load_or_create_hmac_key(self.hmac_key_path)
        self.assertEqual(stat.S_IMODE(self.hmac_key_path.stat().st_mode), 0o600)
        self.hmac_key_path.chmod(0o644)
        with self.assertRaises(HmacKeyError):
            load_or_create_hmac_key(self.hmac_key_path)
        self.assertEqual(self.hmac_key_path.read_bytes(), key)
        self.assertEqual(stat.S_IMODE(self.hmac_key_path.stat().st_mode), 0o644)
        self.hmac_key_path.chmod(0o600)
        self.assertEqual(load_or_create_hmac_key(self.hmac_key_path), key)

    def test_hmac_key_rejects_directory(self) -> None:
        self.hmac_key_path.mkdir()
        with self.assertRaises(HmacKeyError):
            load_or_create_hmac_key(self.hmac_key_path)

    def test_hmac_key_rejects_symbolic_link_without_modifying_target(self) -> None:
        actual = self.base_dir / "actual.key"
        key = load_or_create_hmac_key(actual)
        try:
            self.hmac_key_path.symlink_to(actual)
        except (OSError, NotImplementedError):
            self.skipTest("Symbolic link creation not permitted on this platform")
        with self.assertRaises(HmacKeyError):
            load_or_create_hmac_key(self.hmac_key_path)
        self.assertTrue(self.hmac_key_path.is_symlink())
        self.assertEqual(actual.read_bytes(), key)

    def test_hmac_key_rejects_oversized_existing_key(self) -> None:
        data = b"x" * 33
        self.hmac_key_path.write_bytes(data)
        if os.name == "posix":
            self.hmac_key_path.chmod(0o600)
        with self.assertRaises(HmacKeyError):
            load_or_create_hmac_key(self.hmac_key_path)
        self.assertEqual(self.hmac_key_path.read_bytes(), data)


if __name__ == "__main__":
    unittest.main()

