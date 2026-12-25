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
from src.live_lab import MONITOR_KEY, current_run, lab_environment, load_local_lab_config, monitor_status, record_pass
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

    def test_existing_file_is_read_only_and_survives_rotation(self):
        source = self.root / "existing sensor" / "cowrie.json"
        source.parent.mkdir()
        old = {"eventid": "cowrie.session.connect", "session": "first",
               "timestamp": "2001-01-01T00:00:00Z", "src_ip": "192.0.2.1"}
        original = (json.dumps(old) + "\n").encode()
        source.write_bytes(original)
        external = lab_environment(self.root, self.env, cowrie_log=source)
        self.assertNotEqual(external["HONEYPOT_DB_PATH"], str(self.db))
        self.assertEqual(external["HONEYNET_AUTH_DB_PATH"], self.env["HONEYNET_AUTH_DB_PATH"])
        self.assertEqual(external["HONEYPOT_HMAC_KEY_PATH"], self.env["HONEYPOT_HMAC_KEY_PATH"])
        self.db, self.log = Path(external["HONEYPOT_DB_PATH"]), Path(external["COWRIE_LOG_PATH"])
        with patch.dict(os.environ, external):
            self.monitor()
            self.assertEqual(self.state(), "quiet")
            self.assertEqual(source.read_bytes(), original)
            self.assertEqual(list(source.parent.iterdir()), [source])
            health = get_system_health(db_path=self.db, log_path=source, hmac_key_path=self.key, model_path=self.model)
            self.assertTrue(health["live_lab"]["external_log"])
            self.assertEqual(health["container"]["status"], "Not monitored")
            self.assertNotIn(str(source.parent), json.dumps(health))
            new = dict(old, session="second", timestamp=datetime.now(timezone.utc).isoformat())
            with source.open("a", encoding="utf-8") as stream:
                stream.write(json.dumps(new) + "\n")
            self.monitor()
            self.assertEqual(self.state(), "recent")
            source.rename(source.with_suffix(".json.1"))
            self.monitor()
            self.assertEqual(self.state(), "no_log")
            source.write_text(json.dumps(dict(new, session="third")) + "\n", encoding="utf-8")
            self.monitor()
            self.monitor()
            with closing(get_connection(self.db)) as conn:
                self.assertEqual(conn.execute("SELECT COUNT(*) FROM raw_events").fetchone()[0], 3)
            restarted = lab_environment(self.root, external, cowrie_log=source)
            self.assertEqual(restarted["HONEYPOT_DB_PATH"], str(self.db))
            self.assertEqual(lab_environment(self.root, external)["HONEYNET_LAB_EXTERNAL_LOG"], "0")

    def test_missing_log_directory_and_archives_are_rejected(self):
        for source in (self.root / "cowrie.json", self.root / "cowrie.json.1", self.root / "nested" / "cowrie.json"):
            if source.suffix == ".1":
                source.touch()
            if source.parent.name == "nested":
                source.mkdir(parents=True)
            with self.assertRaisesRegex(RuntimeError, "existing regular"):
                lab_environment(self.root, self.env, cowrie_log=source)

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

    def test_local_lab_config_priority_and_validation(self):
        cfg_file = self.root / "live-lab.local.json"
        cfg_file.write_text(
            json.dumps({
                "cowrie_log": "file.json",
                "cowrie_container": "from-file",
                "local_review_enabled": True,
                "startup_timeout": 30,
            }),
            encoding="utf-8",
        )
        cfg = load_local_lab_config(
            self.root,
            cli_cowrie_log=Path("cli.json"),
            env={"COWRIE_LOG_PATH": "env.json", "COWRIE_CONTAINER": "from-env"},
        )
        self.assertEqual(cfg["cowrie_log"], Path("cli.json"))
        self.assertEqual(cfg["cowrie_container"], "from-env")
        self.assertTrue(cfg["local_review_enabled"])
        self.assertEqual(cfg["startup_timeout"], 30.0)

        cfg_file.write_text("{bad json", encoding="utf-8")
        with self.assertRaisesRegex(RuntimeError, "Malformed"):
            load_local_lab_config(self.root, env={})

        cfg_file.write_text(json.dumps({"startup_timeout": -5}), encoding="utf-8")
        with self.assertRaisesRegex(RuntimeError, "startup_timeout"):
            load_local_lab_config(self.root, env={})
