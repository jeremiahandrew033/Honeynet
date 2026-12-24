"""Local fixtures only. No sensor, network, or operator database required."""
from contextlib import closing
from datetime import datetime, timezone
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import time
import unittest
from unittest.mock import patch

from database import get_connection, init_db
from src.dashboard_data import get_system_health
from src.lab_sensor import sensor_command
from src.live_lab import MONITOR_KEY, current_run, lab_environment, monitor_status, record_pass
from src.monitor import run_continuous_daemon


class LiveLabTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.env = lab_environment(self.root, {
            "HONEYNET_DEMO": "1", "HONEYNET_COMBINED": "1",
            "HONEYPOT_DB_PATH": "prod.db", "HONEYNET_AUTH_DB_PATH": "identity.db",
            "COWRIE_LOG_PATH": "prod.log", "HONEYNET_TOTP_KEY_PATH": "other.key",
        })
        env = patch.dict(os.environ, self.env)
        env.start()
        self.addCleanup(env.stop)
        self.db = Path(self.env["HONEYPOT_DB_PATH"])
        self.log = Path(self.env["COWRIE_LOG_PATH"])
        self.key = self.env["HONEYPOT_HMAC_KEY_PATH"]
        self.model = self.env["HONEYPOT_MODEL_PATH"]

    def monitor(self):
        run_continuous_daemon(max_passes=1, incremental=True, log_path=self.log,
                              db_path=self.db, hmac_key_path=self.key, model_path=self.model)

    def state(self):
        health = get_system_health(db_path=self.db, log_path=self.log,
                                   model_path=self.model, hmac_key_path=self.key)
        return health["live_lab"]["state"]

    def heartbeat(self, age=0):
        (self.log.parent / "sensor-heartbeat.json").write_text(json.dumps(
            {"schema": 1, "listener": True, "timestamp": time.time() - age}), encoding="utf-8")

    def test_paths_and_demo_exclusion(self):
        self.assertEqual(self.env["HONEYNET_DEMO"], "0")
        self.assertEqual(self.env["HONEYNET_COMBINED"], "0")
        self.assertNotIn("HONEYNET_TOTP_KEY_PATH", self.env)
        for name in ("HONEYPOT_DB_PATH", "HONEYNET_AUTH_DB_PATH", "COWRIE_LOG_PATH", "HONEYPOT_HMAC_KEY_PATH"):
            self.assertTrue(Path(self.env[name]).is_relative_to(self.root / ".live-lab"))
        self.assertNotEqual(self.env["HONEYNET_AUTH_DB_PATH"], self.env["HONEYPOT_DB_PATH"])
        self.assertNotEqual(current_run(), lab_environment(self.root, {})["HONEYNET_LAB_RUN"])
        with patch.dict(os.environ, HONEYNET_DEMO="1"):
            self.assertIsNone(current_run())

    def test_missing_idle_backfill_then_append_and_restart(self):
        self.monitor()
        self.assertEqual(self.state(), "no_heartbeat")
        self.heartbeat()
        self.assertEqual(self.state(), "no_log")
        self.log.touch()
        self.monitor()
        self.assertEqual(self.state(), "waiting")
        row = {"session": "fixture", "timestamp": "2001-01-01T00:00:01Z",
               "src_ip": "192.0.2.1", "eventid": "cowrie.session.connect"}
        self.log.write_text(json.dumps(row) + "\n", encoding="utf-8")
        self.monitor()
        self.assertEqual(self.state(), "quiet")
        row.update(timestamp=datetime.now(timezone.utc).isoformat(), session="second")
        with self.log.open("a", encoding="utf-8") as stream:
            stream.write(json.dumps(row) + "\n")
        self.monitor()
        self.monitor()
        self.assertEqual(self.state(), "recent")
        with closing(get_connection(self.db)) as conn:
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM raw_events").fetchone()[0], 2)
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM sessions").fetchone()[0], 2)
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0], 0)
            self.assertEqual(monitor_status(conn, "another-launch"), "starting")
        self.heartbeat(age=90)
        self.assertEqual(self.state(), "no_heartbeat")

    def test_monitor_errors_and_stale_reports(self):
        init_db(self.db)
        with patch("src.monitor.run_pipeline_pass", side_effect=OSError("test failure")), self.assertLogs("honeynet.monitor", level="ERROR"):
            self.monitor()
        self.assertEqual(self.state(), "monitor_error")
        record_pass(self.db, current_run(), True)
        with closing(get_connection(self.db)) as conn:
            conn.execute("UPDATE system_state SET updated_at=datetime('now','-1 minute') WHERE key=?", (MONITOR_KEY,))
            conn.commit()
        self.assertEqual(self.state(), "monitor_stale")

    def test_sensor_stays_on_fixed_project_and_requires_reviewed_digest(self):
        for invalid in ("", "cowrie/cowrie:latest", "other/image@sha256:" + "0" * 64):
            with self.assertRaises(ValueError):
                sensor_command("start", invalid)
        self.assertIn("--wait", sensor_command("start", "cowrie/cowrie@sha256:" + "0" * 64))
        self.assertIn("127.0.0.1", sensor_command("check", "")[-1])
        self.assertEqual(sensor_command("stop", "")[-2:], ["stop", "cowrie"])
