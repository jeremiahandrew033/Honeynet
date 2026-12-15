"""Synthetic lab only: no sockets, external hosts or real credentials."""
import json
import tempfile
import unittest
from pathlib import Path
from contextlib import closing
from unittest.mock import patch

from database import get_connection
from src.monitor import run_pipeline_pass
from src.soc_operations import policy


class DetectionLabTests(unittest.TestCase):
    def test_full_and_incremental_equivalence(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            log = root / "cowrie.json"
            key = root / "test.key"
            model = root / "absent.joblib"
            full, incremental = root / "full.db", root / "incremental.db"

            def append(session, kinds):
                with log.open("a", encoding="utf-8") as stream:
                    for index, kind in enumerate(kinds):
                        record = {"session": session, "eventid": kind,
                                  "timestamp": f"2026-01-01T00:00:{index:02d}Z",
                                  "src_ip": "192.0.2.10", "sensor": "synthetic-lab",
                                  "input": "whoami", "username": "lab"}
                        stream.write(json.dumps(record) + "\n")

            def run(db, mode):
                return run_pipeline_pass(log, db, key, model, incremental=mode)

            append("lab-quiet", ["cowrie.session.connect", "cowrie.session.closed"])
            run(full, False)
            run(incremental, True)
            self.assertEqual(run(incremental, True)["sessions_reconstructed"], 0)
            with closing(get_connection(full)) as conn:
                settings = policy(conn)["settings"]
            self.assertLess(settings["login_attempts"], 50)
            self.assertLess(settings["commands"], 50)
            self.assertLess(settings["downloads"], 50)
            append("lab-flagged", ["cowrie.session.connect"] +
                   ["cowrie.login.failed"] * settings["login_attempts"] +
                   ["cowrie.command.input"] * (settings["commands"] + 1) +
                   ["cowrie.session.file_download"] * (settings["downloads"] + 1) +
                   ["cowrie.session.closed"])
            run(full, False)
            with patch("src.monitor.process_alerts_for_sessions", side_effect=RuntimeError("simulated interruption")):
                with self.assertRaises(RuntimeError):
                    run(incremental, True)
            self.assertEqual(run(incremental, True)["sessions_reconstructed"], 1)

            def snapshot(db):
                with closing(get_connection(db)) as conn:
                    sessions = [tuple(row) for row in conn.execute(
                        "SELECT session_id,login_attempts,commands_count,downloads_count,status FROM sessions ORDER BY session_id")]
                    alerts = [tuple(row) for row in conn.execute(
                        "SELECT session_id,alert_type,fingerprint FROM alerts ORDER BY fingerprint")]
                    return sessions, alerts

            self.assertEqual(snapshot(full), snapshot(incremental))
            self.assertEqual({row[1] for row in snapshot(incremental)[1]},
                             {"brute_force", "unauthorized_command", "download_attempt"})
            self.assertEqual(run(incremental, True)["alerts_created"], 0)
