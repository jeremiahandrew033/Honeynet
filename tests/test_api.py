"""Tests for FastAPI Read-Only Backend and Security Constraints."""

import unittest
import pyotp
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
from secrets import token_urlsafe
from fastapi.testclient import TestClient

from database import init_db, get_connection
from contextlib import closing
from src.api import app
from src.auth import create_operator, create_session


class TestFastAPIBackend(unittest.TestCase):
    """Test suite for the FastAPI endpoints."""

    @classmethod
    def setUpClass(cls):
        temp = TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        cls.db_path = Path(temp.name) / "api_test.db"
        init_db(cls.db_path)
        mock_db = patch("src.api.DB_PATH", cls.db_path)
        mock_db.start()
        cls.addClassCleanup(mock_db.stop)
        cls.tokens = {}
        cls.passwords = {}
        cls.ids = {}
        cls.secrets = {}
        for role in ("viewer", "analyst", "admin"):
            cls.passwords[role] = token_urlsafe(24)
            cls.secrets[role] = pyotp.random_base32()
            op = create_operator("api_test_" + role, cls.passwords[role], role=role, totp_secret=cls.secrets[role], db_path=cls.db_path)
            cls.ids[role] = op["id"]
            cls.tokens[role] = create_session(op["id"], db_path=cls.db_path)
        cls.token = cls.tokens["analyst"]

    def setUp(self):
        self.client = TestClient(app)
        self.auth_headers = {"Authorization": f"Bearer {self.token}"}

    def test_role_access_matrix(self):
        detailed = ["/api/local-review-status", "/api/timeline", "/api/events", "/api/sessions", "/api/sessions/missing", "/api/attackers", "/api/distribution", "/api/alerts", "/api/ml-performance", "/api/system-health", "/api/export/sessions"]
        admin_only = ["/api/admin/operators", "/api/admin/audit-logs", "/api/admin/stats"]
        for role, token in self.tokens.items():
            headers = {"Authorization": f"Bearer {token}"}
            with self.subTest(role=role, path="/api/overview"):
                self.assertEqual(self.client.get("/api/overview", headers=headers).status_code, 200)
            for path in detailed:
                with self.subTest(role=role, path=path):
                    expected = 403 if role == "viewer" else (404 if path.endswith("/missing") else 200)
                    self.assertEqual(self.client.get(path, headers=headers).status_code, expected)
            for path in admin_only:
                with self.subTest(role=role, path=path):
                    self.assertEqual(self.client.get(path, headers=headers).status_code, 200 if role == "admin" else 403)

    def test_viewer_and_analyst_cannot_provision_accounts(self):
        for role in ("viewer", "analyst"):
            response = self.client.post("/api/admin/operators", headers={"Authorization": f"Bearer {self.tokens[role]}"}, json={"username": "forbidden_test", "password": token_urlsafe(24), "role": "admin"})
            self.assertEqual(response.status_code, 403)

    def test_all_protected_endpoints_require_authentication(self):
        requests = [
            ("GET", "/api/auth/me", None),
            ("POST", "/api/auth/logout", None),
            ("POST", "/api/auth/password/change", {"password": "example-only", "new_password": token_urlsafe(24)}),
            ("POST", "/api/auth/totp/begin", {"password": "example-only"}),
            ("POST", "/api/auth/totp/confirm", {"code": "123456"}),
            ("POST", "/api/auth/recovery-codes/regenerate", {"password": "example-only", "totp_code": "123456"}),
            ("GET", "/api/overview", None),
            ("GET", "/api/timeline", None),
            ("GET", "/api/events", None),
            ("GET", "/api/sessions", None),
            ("GET", "/api/sessions/missing", None),
            ("GET", "/api/attackers", None),
            ("GET", "/api/distribution", None),
            ("GET", "/api/alerts", None),
            ("GET", "/api/soc/alerts", None),
            ("GET", "/api/soc/assignees", None),
            ("GET", "/api/soc/alerts/1", None),
            ("POST", "/api/soc/alerts/1/actions", {"version":0,"action":"note","note":"test"}),
            ("GET", "/api/soc/policy", None),
            ("GET", "/api/soc/policy/history", None),
            ("GET", "/api/ml-performance", None),
            ("GET", "/api/system-health", None),
            ("GET", "/api/export/sessions", None),
            ("GET", "/api/admin/operators", None),
            ("POST", "/api/admin/operators", {
                "username": "unauthorized_test",
                "password": token_urlsafe(24),
                "role": "viewer",
            }),
            ("PATCH", "/api/admin/operators/99999999", {"unlock": True}),
            ("GET", "/api/admin/audit-logs", None),
            ("GET", "/api/admin/stats", None),
            ("POST", "/api/admin/reauth", {"password": "not-a-real-password"}),
        ]
        for method, path, payload in requests:
            with self.subTest(method=method, path=path):
                options = {"json": payload} if payload is not None else {}
                response = self.client.request(method, path, **options)
                self.assertEqual(response.status_code, 401)

    def test_only_admin_can_reach_operator_update(self):
        path = "/api/admin/operators/99999999"
        for role, token in self.tokens.items():
            with self.subTest(role=role):
                response = self.client.patch(
                    path,
                    headers={"Authorization": f"Bearer {token}"},
                    json={"unlock": True},
                )
                self.assertEqual(response.status_code, 403)

    def test_admin_step_up_and_self_guard(self):
        headers = {"Authorization": f"Bearer {self.tokens['admin']}"}
        path = f"/api/admin/operators/{self.ids['admin']}"
        self.assertEqual(self.client.patch(path, headers=headers, json={"role": "viewer"}).status_code, 403)
        proof = self.client.post("/api/admin/reauth", headers=headers, json={"password": self.passwords["admin"], "totp_code": pyotp.TOTP(self.secrets["admin"]).now()})
        self.assertEqual(proof.status_code, 200)
        fresh = {**headers, "X-Step-Up": proof.json()["proof"]}
        self.assertEqual(self.client.patch(path, headers=fresh, json={"role": "viewer"}).status_code, 409)
        self.assertEqual(self.client.patch(path, headers=fresh, json={"unlock": True}).status_code, 403)

    def test_viewer_aggregate_privacy(self):
        response = self.client.get("/api/overview", headers={"Authorization": f"Bearer {self.tokens['viewer']}"})
        self.assertEqual(response.status_code, 200)
        payload = response.json()
        self.assertEqual(payload["bucket_size"], 5)
        self.assertNotIn("unique_attackers", payload)
        self.assertEqual(set(payload["metrics"]), {"total_events", "total_sessions", "total_alerts", "flagged_sessions"})
        self.assertTrue(all(v is None or (v >= 5 and v % 5 == 0) for v in payload["metrics"].values()))

    def test_admin_reauth_requires_role(self):
        for role in ("viewer", "analyst"):
            response = self.client.post("/api/admin/reauth", headers={"Authorization": f"Bearer {self.tokens[role]}"}, json={"password": self.passwords[role]})
            self.assertEqual(response.status_code, 403)

    def test_cookie_only_authentication_denied(self):
        response = self.client.get("/api/auth/me", headers={"Cookie": "soc_session=" + self.tokens["admin"]})
        self.assertEqual(response.status_code, 401)

    def test_health_endpoint(self):
        response = self.client.get("/api/health")
        self.assertEqual(response.status_code, 200)
        data = response.json()
        self.assertEqual(data.get("status"), "online")
        self.assertTrue(data.get("read_only"))
        self.assertIn("database_online", data)

    def test_overview_endpoint(self):
        response = self.client.get("/api/overview", headers=self.auth_headers)
        self.assertEqual(response.status_code, 200)
        data = response.json()
        self.assertIn("metrics", data)
        self.assertIn("unique_attackers", data)
        metrics = data["metrics"]
        self.assertIn("total_events", metrics)
        self.assertIn("total_sessions", metrics)

    def test_timeline_endpoint(self):
        response = self.client.get("/api/timeline?limit=10", headers=self.auth_headers)
        self.assertEqual(response.status_code, 200)
        self.assertIsInstance(response.json(), list)

    def test_events_endpoint_excludes_credentials_and_raw_payload(self):
        response = self.client.get("/api/events?limit=50", headers=self.auth_headers)
        self.assertEqual(response.status_code, 200)
        data = response.json()
        self.assertIn("events", data)
        for event in data["events"]:
            self.assertNotIn("raw_payload", event)
            self.assertNotIn("password", event)
            self.assertNotIn("credentials", event)
            self.assertNotIn("pin", event)

    def test_sessions_endpoint_scores_and_labels(self):
        response = self.client.get("/api/sessions?limit=50", headers=self.auth_headers)
        self.assertEqual(response.status_code, 200)
        sessions = response.json()
        self.assertIsInstance(sessions, list)
        for sess in sessions:
            self.assertIn("session_id", sess)
            self.assertIn("duration_sec", sess)
            self.assertNotIn("raw_payload", sess)
            self.assertNotIn("password", sess)

    def test_session_attack_mapping_access_and_evidence(self):
        session = "phase5-api-fixture"
        with closing(get_connection(self.db_path)) as conn:
            conn.execute("INSERT INTO sessions(session_id,start_time) VALUES(?,?)", (session, "2026-01-01T00:00:00Z"))
            row = conn.execute(
                "INSERT INTO raw_events(event_id,session_id,timestamp,event_type,raw_payload) VALUES(?,?,?,?,?)",
                ("phase5-api-event", session, "2026-01-01T00:00:00Z", "cowrie.command.input",
                 '{"input":"private fixture command"}'),
            )
            raw_id = row.lastrowid
            conn.commit()
        try:
            path = f"/api/sessions/{session}"
            self.assertEqual(self.client.get(path).status_code, 401)
            self.assertEqual(self.client.get(path, headers={"Authorization": f"Bearer {self.tokens['viewer']}"}).status_code, 403)
            for role in ("analyst", "admin"):
                response = self.client.get(path, headers={"Authorization": f"Bearer {self.tokens[role]}"})
                self.assertEqual(response.status_code, 200)
                item, = response.json()["attack_mapping"]["candidates"]
                self.assertEqual(item["technique_id"], "T1059.004")
                self.assertEqual(item["evidence"], [{"raw_event_id": raw_id, "event_type": "cowrie.command.input"}])
                self.assertNotIn("private fixture command", response.text)
        finally:
            with closing(get_connection(self.db_path)) as conn:
                conn.execute("DELETE FROM raw_events WHERE session_id=?", (session,))
                conn.execute("DELETE FROM sessions WHERE session_id=?", (session,))
                conn.commit()

    def test_attackers_endpoint(self):
        response = self.client.get("/api/attackers", headers=self.auth_headers)
        self.assertEqual(response.status_code, 200)
        self.assertIsInstance(response.json(), list)

    def test_alerts_endpoint(self):
        response = self.client.get("/api/alerts?limit=50", headers=self.auth_headers)
        self.assertEqual(response.status_code, 200)
        self.assertIsInstance(response.json(), list)

    def test_ml_performance_endpoint_disclaimer(self):
        response = self.client.get("/api/ml-performance", headers=self.auth_headers)
        self.assertEqual(response.status_code, 200)
        data = response.json()
        self.assertIn("disclaimer", data)
        self.assertIn("SYNTHETIC BENCHMARK ONLY", data["disclaimer"])

    def test_system_health_endpoint_safety(self):
        response = self.client.get("/api/system-health", headers=self.auth_headers)
        self.assertEqual(response.status_code, 200)
        data = response.json()
        self.assertIn("database", data)
        self.assertIn("hmac_key", data)
        # Ensure no secrets, full paths, or key bytes are leaked
        serialized = str(data)
        self.assertNotIn("C:\\", serialized)
        self.assertNotIn("D:\\", serialized)
        self.assertNotIn(".hmac_key", serialized)


if __name__ == "__main__":
    unittest.main()

