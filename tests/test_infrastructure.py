"""Integration coverage for split identity storage, sensor heartbeat and retention."""
from contextlib import closing
from datetime import datetime, timezone
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import pyotp

from database import AUTH_TABLES, get_connection, init_db, table_names
from src.auth import create_operator, create_session, authenticate_operator, validate_session
from src.db_migration import split_database
from src.sensor_health import read_sensor_heartbeat
from src.retention import prune_telemetry
from src.totp_crypto import key_path


class TestInfrastructure(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.source = self.root / "combined.db"
        self.dest = self.root / "identity" / "auth.db"
        init_db(self.source, combined=True)

    def test_split_preserves_accounts_keys_and_telemetry(self):
        secret = pyotp.random_base32()
        user = create_operator("migration_viewer", "test-only-password", role="viewer", totp_secret=secret, db_path=self.source)
        token = create_session(user["id"], db_path=self.source)
        with closing(get_connection(self.source)) as conn, conn:
            conn.execute("INSERT INTO raw_events(event_id,session_id,timestamp,event_type,raw_payload) VALUES('evt','session','2020','test','{}')")
            conn.execute("INSERT INTO operator_security(operator_id,must_change_password,auth_epoch) VALUES(?,1,2)", (user["id"],))
        result = split_database(self.source, self.dest)
        self.assertTrue(result["migrated"])
        self.assertTrue(Path(result["backup"]).is_file())
        self.assertTrue(key_path(self.dest).is_file())
        with closing(get_connection(self.source)) as conn:
            self.assertFalse(table_names(conn).intersection(AUTH_TABLES))
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM raw_events").fetchone()[0], 1)
        with closing(get_connection(self.dest)) as conn:
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM operators").fetchone()[0], 1)
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM operator_sessions").fetchone()[0], 0)
            self.assertEqual(conn.execute("SELECT auth_epoch FROM operator_security").fetchone()[0], 2)
            self.assertFalse(table_names(conn).intersection({"raw_events","sessions","alerts","system_state"}))
        with patch("database.DB_PATH",self.source), patch.dict("os.environ",{"HONEYNET_AUTH_DB_PATH":str(self.dest)}):
            self.assertIsNone(validate_session(token, db_path=self.source))
            ok, _, account = authenticate_operator("migration_viewer","test-only-password",totp_code=pyotp.TOTP(secret).now(),db_path=self.source)
            self.assertTrue(ok)
            self.assertTrue(account["must_change_password"])
        self.assertFalse(split_database(self.source,self.dest)["migrated"])

    def test_conflicting_destination_does_not_remove_source(self):
        create_operator("source_user","test-only-password",role="viewer",db_path=self.source)
        self.dest.parent.mkdir()
        from database import create_auth_schema
        from src.auth import hash_password
        with closing(get_connection(self.dest)) as conn, conn:
            create_auth_schema(conn)
            conn.execute("INSERT INTO operators(username,password_hash,role) VALUES(?,?,?)", ("other_user",hash_password("test-only-password"),"viewer"))
        with self.assertRaises(RuntimeError):
            split_database(self.source,self.dest)
        with closing(get_connection(self.source)) as conn:
            self.assertEqual(conn.execute("SELECT username FROM operators").fetchone()[0],"source_user")

    def test_configured_normal_runtime_is_split(self):
        from database import init_runtime, auth_db_path
        with patch("database.DB_PATH",self.source), patch.dict("os.environ",{"HONEYNET_AUTH_DB_PATH":str(self.dest)}):
            with self.assertRaises(RuntimeError):
                init_runtime()
            split_database(self.source,self.dest)
            init_runtime()
            self.assertEqual(auth_db_path(),self.dest)
            secret = pyotp.random_base32()
            create_operator("runtime_viewer","test-only-password",role="viewer",totp_secret=secret,db_path=self.source)
            with patch("src.mfa.time", return_value=1800000000):
                self.assertTrue(authenticate_operator("runtime_viewer","test-only-password",totp_code=pyotp.TOTP(secret).at(1800000000),db_path=self.source)[0])
            from src import api
            from fastapi.testclient import TestClient
            with patch.object(api,"DB_PATH",self.source), TestClient(api.app) as client:
                with patch("src.mfa.time", return_value=1800000030):
                    response = client.post("/api/auth/login",json={"username":"runtime_viewer","password":"test-only-password","totp_code":pyotp.TOTP(secret).at(1800000030)})
                self.assertEqual(response.status_code,200,response.text)
                self.assertEqual(client.get("/api/overview",headers={"X-CSRF-Token":response.json()["csrf_token"]}).status_code,200)
            with closing(get_connection(self.source)) as conn:
                self.assertFalse(table_names(conn).intersection(AUTH_TABLES))
            with closing(get_connection(self.dest)) as conn:
                self.assertEqual(conn.execute("SELECT username FROM operators").fetchone()[0],"runtime_viewer")

    def test_heartbeat_missing_fresh_stale_invalid(self):
        log = self.root / "cowrie.json"
        self.assertEqual(read_sensor_heartbeat(log,now=100)["status"],"Unavailable")
        marker = self.root / "sensor-heartbeat.json"
        marker.write_text(json.dumps({"schema":1,"listener":True,"timestamp":100}))
        self.assertEqual(read_sensor_heartbeat(log,now=110)["status"],"Available")
        self.assertEqual(read_sensor_heartbeat(log,now=146)["status"],"Stale")
        self.assertEqual(read_sensor_heartbeat(log,now=10)["status"],"Invalid")
        marker.write_text("x"*1025)
        self.assertEqual(read_sensor_heartbeat(log,now=100)["status"],"Invalid")

    def test_retention_is_opt_in_and_preserves_active_recent_and_watermark(self):
        with closing(get_connection(self.source)) as conn, conn:
            for sid,status,created in (("old","closed","2020-01-01"),("active","active","2020-01-01"),("recent","closed","2026-11-30")):
                conn.execute("INSERT INTO sessions(session_id,start_time,status,created_at) VALUES(?,?,?,?)",(sid,"2020-01-01",status,created))
                conn.execute("INSERT INTO raw_events(event_id,session_id,timestamp,event_type,raw_payload,created_at) VALUES(?,?,?,?,?,?)",(sid,sid,"2020","test","{}",created))
            conn.execute("INSERT INTO alerts(alert_type,severity,session_id,fingerprint,timestamp,created_at) VALUES('test','HIGH','old','fp','2020','2020-01-01')")
            conn.execute("INSERT INTO system_state(key,value) VALUES('offset','123')")
        now=datetime(2026,12,7,tzinfo=timezone.utc)
        preview=prune_telemetry(self.source,now=now)
        self.assertEqual((preview["sessions"],preview["raw_events"],preview["alerts"]),(1,1,1))
        with closing(get_connection(self.source)) as conn:
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM sessions").fetchone()[0],3)
        prune_telemetry(self.source,now=now,apply=True)
        with closing(get_connection(self.source)) as conn:
            self.assertEqual({r[0] for r in conn.execute("SELECT session_id FROM sessions")},{"active","recent"})
            self.assertEqual(conn.execute("SELECT value FROM system_state WHERE key='offset'").fetchone()[0],"123")
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0],0)
