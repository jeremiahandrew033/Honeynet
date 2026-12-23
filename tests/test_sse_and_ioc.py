"""Targeted tests for /api/events/stream (SSE) and /api/iocs (CRUD + RBAC)."""

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

from database import get_connection, init_db
from src import api as api_module
from src.auth import create_operator, create_session
from src.web_session import COOKIE_NAME, COOKIE_TOKEN_PREFIX, csrf_token


class TestSseAndIoc(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmp.name) / "test.db"
        self.auth_db_path = Path(self.tmp.name) / "auth.db"
        self.patches = [
            patch.object(api_module, "DB_PATH", self.db_path),
            patch.object(api_module, "auth_db_path", lambda *_a, **_kw: self.auth_db_path),
            patch("src.auth.auth_db_path", lambda *_a, **_kw: self.auth_db_path),
            patch("src.auth.enrollment_required", lambda *_a, **_kw: False),
            patch.object(api_module, "enrollment_required", lambda *_a, **_kw: False),
        ]
        for p in self.patches:
            p.start()
        init_db(self.db_path)

        v_op = create_operator("viewer1", "ViewerPass#2026!", "viewer", db_path=self.auth_db_path)
        a_op = create_operator("analyst1", "AnalystPass#2026!", "analyst", db_path=self.auth_db_path)
        ad_op = create_operator("admin1", "AdminPass#2026!", "admin", db_path=self.auth_db_path)

        v_tok = create_session(v_op["id"], "viewer", db_path=self.auth_db_path, cookie_session=True)
        a_tok = create_session(a_op["id"], "analyst", db_path=self.auth_db_path, cookie_session=True)
        ad_tok = create_session(ad_op["id"], "admin", db_path=self.auth_db_path, cookie_session=True)
        self.vh = {"Cookie": f"{COOKIE_NAME}={v_tok}", "X-CSRF-Token": csrf_token(v_tok)}
        self.ah = {"Cookie": f"{COOKIE_NAME}={a_tok}", "X-CSRF-Token": csrf_token(a_tok)}
        self.adh = {"Cookie": f"{COOKIE_NAME}={ad_tok}", "X-CSRF-Token": csrf_token(ad_tok)}
        self.client = TestClient(api_module.app)

        conn = get_connection(self.db_path)
        try:
            conn.execute(
                """
                INSERT INTO raw_events (event_id, session_id, timestamp, event_type, source_ip, source_port, sensor, raw_payload)
                VALUES ('e1', 's1', '2026-12-23T00:00:01Z', 'cowrie.login.failed', '192.0.2.10', 2222, 'cowrie-1', '{}'),
                       ('e2', 's1', '2026-12-23T00:00:02Z', 'cowrie.command.input', '192.0.2.10', 2222, 'cowrie-1', '{}');
                """
            )
            conn.commit()
        finally:
            conn.close()

        auth_conn = get_connection(self.auth_db_path)
        try:
            auth_conn.execute("UPDATE operator_security SET must_change_password = 0, must_enroll_totp = 0;")
            auth_conn.commit()
        finally:
            auth_conn.close()

        # patches and client initialized above before _login

    def tearDown(self):
        for p in reversed(self.patches):
            p.stop()
        self.tmp.cleanup()

    def test_sse_rbac_and_last_event_id(self):
        self.assertEqual(self.client.get("/api/events/stream?max_batches=1").status_code, 401)
        self.assertEqual(
            self.client.get("/api/events/stream?max_batches=1", headers=self.vh).status_code,
            403,
        )

        res = self.client.get("/api/events/stream?max_batches=1", headers=self.ah)
        self.assertEqual(res.status_code, 200, res.text)
        self.assertIn("text/event-stream", res.headers["content-type"])
        self.assertIn("id: 1\nevent: telemetry", res.text)
        self.assertIn("id: 2\nevent: telemetry", res.text)

        res_resume = self.client.get(
            "/api/events/stream?max_batches=1",
            headers={**self.ah, "Last-Event-ID": "1"},
        )
        self.assertEqual(res_resume.status_code, 200)
        self.assertNotIn("id: 1\nevent: telemetry", res_resume.text)
        self.assertIn("id: 2\nevent: telemetry", res_resume.text)

    def test_ioc_crud_and_rbac(self):
        vh, ah, adh = self.vh, self.ah, self.adh

        self.assertEqual(self.client.get("/api/iocs", headers=vh).status_code, 403)
        self.assertEqual(
            self.client.post("/api/iocs", json={"indicator": "192.0.2.99", "indicator_type": "ip"}, headers=vh).status_code,
            403,
        )

        invalid = self.client.post(
            "/api/iocs", json={"indicator": "not-an-ip", "indicator_type": "ip"},
            headers=ah)
        self.assertEqual(invalid.status_code, 422)

        created = self.client.post(
            "/api/iocs",
            json={"indicator": "192.0.2.99", "indicator_type": "ip", "severity": "HIGH", "notes": "bruteforce"},
            headers=ah,
        )
        self.assertEqual(created.status_code, 201)
        ioc_id = created.json()["id"]

        dup = self.client.post(
            "/api/iocs",
            json={"indicator": "192.0.2.99", "indicator_type": "ip"},
            headers=ah,
        )
        self.assertEqual(dup.status_code, 409)

        listed = self.client.get("/api/iocs?indicator_type=ip", headers=ah)
        self.assertEqual(listed.status_code, 200)
        self.assertEqual(len(listed.json()), 1)

        patched = self.client.patch(
            f"/api/iocs/{ioc_id}",
            json={"severity": "CRITICAL", "notes": "confirmed"},
            headers=ah,
        )
        self.assertEqual(patched.status_code, 200)
        self.assertEqual(patched.json()["severity"], "CRITICAL")

        self.assertEqual(self.client.delete(f"/api/iocs/{ioc_id}", headers=ah).status_code, 403)
        self.assertEqual(self.client.delete(f"/api/iocs/{ioc_id}", headers=adh).status_code, 200)
        self.assertEqual(self.client.get("/api/iocs", headers=ah).json(), [])


if __name__ == "__main__":
    unittest.main()
