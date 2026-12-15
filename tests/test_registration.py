"""Local opt-in viewer registration and privilege-boundary regressions."""

import os
import pyotp
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

from database import get_connection, init_db
from src import api
from src.auth import verify_password


class TestViewerRegistration(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.db_path = Path(directory.name) / "registration.db"
        init_db(self.db_path)
        for mock in (
            patch.object(api, "DB_PATH", self.db_path),
            patch.object(api, "DEMO_MODE", False),
            patch.dict(os.environ, {"HONEYNET_ALLOW_REGISTRATION": "1"}),
            patch.dict(api.LOGIN_ATTEMPTS, {}, clear=True),
        ):
            mock.start()
            self.addCleanup(mock.stop)
        self.client = TestClient(api.app)
        self.addCleanup(self.client.close)
        self.payload = {"username": "new_viewer", "password": "sample-strong-password"}

    def operator_count(self):
        conn = get_connection(self.db_path)
        try:
            return conn.execute("SELECT COUNT(*) FROM operators").fetchone()[0]
        finally:
            conn.close()

    def register(self, payload=None):
        return self.client.post("/api/auth/register", json=self.payload if payload is None else payload)

    def test_viewer_registration_hashes_password_and_enforces_role(self):
        self.assertTrue(self.client.get("/api/health").json()["registration_enabled"])
        response = self.register()
        self.assertEqual(response.status_code, 201)
        self.assertEqual(response.json(), {"status": "registered"})
        self.assertNotIn("set-cookie", response.headers)
        conn = get_connection(self.db_path)
        try:
            row = conn.execute("SELECT username, role, password_hash FROM operators").fetchone()
            self.assertEqual(row["username"], self.payload["username"])
            self.assertEqual(row["role"], "viewer")
            self.assertTrue(row["password_hash"].startswith("$argon2id$"))
            self.assertTrue(verify_password(row["password_hash"], self.payload["password"]))
        finally:
            conn.close()
        login = self.client.post("/api/auth/login", json=self.payload)
        self.assertEqual(login.status_code, 200)
        self.assertEqual(login.json()["operator"]["role"], "viewer")
        self.assertNotIn("token", login.json())
        headers = {"X-CSRF-Token": login.json()["csrf_token"]}
        self.assertTrue(login.json()["operator"]["must_enroll_totp"])
        self.assertEqual(self.client.get("/api/overview", headers=headers).status_code, 403)
        begin = self.client.post("/api/auth/totp/begin", headers=headers, json={"password": self.payload["password"]})
        self.assertEqual(begin.status_code, 200)
        secret = begin.json()["secret"]
        with patch("src.mfa.time", return_value=1800000000):
            self.assertEqual(self.client.post("/api/auth/totp/confirm", headers=headers, json={"code": pyotp.TOTP(secret).at(1800000000)}).status_code, 200)
        with patch("src.mfa.time", return_value=1800000030):
            login = self.client.post("/api/auth/login", json={**self.payload, "totp_code": pyotp.TOTP(secret).at(1800000030)})
        self.assertEqual(login.status_code, 200)
        headers = {"X-CSRF-Token": login.json()["csrf_token"]}
        self.assertEqual(self.client.get("/api/overview", headers=headers).status_code, 200)
        for path in ("/api/events", "/api/admin/operators"):
            self.assertEqual(self.client.get(path, headers=headers).status_code, 403)

    def test_registration_disabled_by_default_and_in_demo(self):
        with patch.dict(os.environ, {"HONEYNET_ALLOW_REGISTRATION": "0"}):
            self.assertFalse(self.client.get("/api/health").json()["registration_enabled"])
            self.assertEqual(self.register().status_code, 403)
        with patch.object(api, "DEMO_MODE", True):
            self.assertFalse(api.registration_enabled())
            self.assertEqual(self.register().status_code, 403)
        self.assertEqual(self.operator_count(), 0)

    def test_rejects_role_injection_and_redacts_validation_errors(self):
        for role in ("admin", "analyst", "viewer"):
            with self.subTest(role=role):
                response = self.register({**self.payload, "role": role})
                self.assertEqual(response.status_code, 422)
                self.assertNotIn(self.payload["password"], response.text)
        response = self.register({**self.payload, "password": "short-test"})
        self.assertEqual(response.status_code, 422)
        self.assertNotIn("short-test", response.text)
        self.assertEqual(self.operator_count(), 0)

    def test_duplicate_and_reserved_usernames_are_rejected(self):
        self.assertEqual(self.register().status_code, 201)
        self.assertEqual(self.register().status_code, 409)
        self.assertEqual(self.register({**self.payload, "username": "DEMO_admin"}).status_code, 400)
        self.assertEqual(self.operator_count(), 1)

    def test_registration_uses_authentication_rate_limit(self):
        with patch.object(api, "LOGIN_RATE_LIMIT", 1):
            self.assertEqual(self.register().status_code, 201)
            response = self.register({**self.payload, "username": "another_viewer"})
            self.assertEqual(response.status_code, 429)
        self.assertEqual(self.operator_count(), 1)


if __name__ == "__main__":
    unittest.main()
