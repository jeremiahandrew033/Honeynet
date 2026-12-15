"""Operational cookie transport, CSRF and demo separation regression tests."""
import pyotp
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from fastapi.testclient import TestClient
from database import init_db
from src import api
from src.auth import create_operator, validate_session
from src.web_session import COOKIE_NAME, csrf_token


class TestWebSession(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "auth.db"
        init_db(self.path)
        for mock in (patch.object(api, "DB_PATH", self.path),
                     patch.object(api, "DEMO_MODE", False),
                     patch.dict(api.LOGIN_ATTEMPTS, {}, clear=True)):
            mock.start()
            self.addCleanup(mock.stop)
        self.payload = {"username": "cookie_viewer", "password": "sample-only-password"}
        self.secret = pyotp.random_base32()
        self.login_time = 1800000000
        create_operator(**self.payload, role="viewer", totp_secret=self.secret, db_path=self.path)
        self.client = TestClient(api.app, base_url="http://127.0.0.1:5173")
        self.addCleanup(self.client.close)

    def login(self):
        self.login_time += 30
        with patch("src.mfa.time", return_value=self.login_time):
            result = self.client.post("/api/auth/login", json={**self.payload, "totp_code": pyotp.TOTP(self.secret).at(self.login_time)})
        self.assertEqual(result.status_code, 200)
        self.assertNotIn("token", result.json())
        return result

    def test_cookie_flags_restore_and_bearer_rejection(self):
        response = self.login()
        header = response.headers["set-cookie"].lower()
        self.assertIn("httponly", header)
        self.assertIn("samesite=strict", header)
        self.assertIn("path=/api", header)
        token = self.client.cookies.get(COOKIE_NAME)
        self.assertNotIn(token, response.text)
        self.assertEqual(response.json()["csrf_token"], csrf_token(token))
        self.assertEqual(self.client.get("/api/auth/me").json()["csrf_token"], csrf_token(token))
        with TestClient(api.app) as other:
            self.assertEqual(other.get("/api/auth/me", headers={"Authorization": "Bearer " + token}).status_code, 401)

    def test_csrf_and_origin_guard_then_logout(self):
        response = self.login()
        token = self.client.cookies.get(COOKIE_NAME)
        proof = response.json()["csrf_token"]
        self.assertEqual(self.client.post("/api/auth/logout").status_code, 403)
        self.assertEqual(self.client.post("/api/auth/logout", headers={"X-CSRF-Token": "0"*64}).status_code, 403)
        self.assertEqual(self.client.post("/api/auth/logout", headers={"X-CSRF-Token": proof, "Origin": "http://evil.example"}).status_code, 403)
        self.assertIsNotNone(validate_session(token, db_path=self.path))
        result = self.client.post("/api/auth/logout", headers={"X-CSRF-Token": proof, "Origin": "http://127.0.0.1:5173"})
        self.assertEqual(result.status_code, 200)
        self.assertIsNone(validate_session(token, db_path=self.path))
        self.assertIsNone(self.client.cookies.get(COOKIE_NAME))

    def test_cross_origin_login_and_session_rotation(self):
        self.assertEqual(self.client.post("/api/auth/login", json=self.payload, headers={"Origin": "http://evil.example"}).status_code, 403)
        first = self.login().json()["csrf_token"]
        old = self.client.cookies.get(COOKIE_NAME)
        second = self.login().json()["csrf_token"]
        self.assertNotEqual(first, second)
        self.assertIsNone(validate_session(old, db_path=self.path))
        self.assertEqual(self.client.get("/api/overview", headers={"X-CSRF-Token": first}).status_code, 401)
        self.assertEqual(self.client.get("/api/overview", headers={"X-CSRF-Token": second}).status_code, 200)

    def test_https_cookie_flag(self):
        with patch.dict("os.environ", {"HONEYNET_COOKIE_SECURE": "1"}):
            response = self.login()
        self.assertIn("; Secure", response.headers["set-cookie"])

    def test_demo_ignores_operational_cookie(self):
        self.login()
        token = self.client.cookies.get(COOKIE_NAME)
        with patch.object(api, "DEMO_MODE", True), TestClient(api.app, base_url="http://127.0.0.1:8003", client=("127.0.0.1", 50000)) as demo:
            self.assertEqual(demo.get("/api/auth/me", headers={"Cookie": COOKIE_NAME+"="+token}).status_code, 401)
