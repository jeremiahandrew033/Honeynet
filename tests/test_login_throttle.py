"""Regression tests for source/account throttling without global lockouts."""
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from fastapi.testclient import TestClient
from database import init_db
from src import api
from src.auth import create_operator


class TestLoginThrottle(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "test.db"
        init_db(self.path)
        for mock in (patch.object(api, "DB_PATH", self.path),
                     patch.object(api, "DEMO_MODE", False),
                     patch.dict(api.LOGIN_ATTEMPTS, {}, clear=True),
                     patch.dict(api.LOGIN_PAIR_ATTEMPTS, {}, clear=True)):
            mock.start()
            self.addCleanup(mock.stop)
        self.password = "sample-only-long-password"
        create_operator("throttle_admin", self.password, role="admin", db_path=self.path)
        create_operator("throttle_viewer", self.password, role="viewer", db_path=self.path)
        self.source = TestClient(api.app, client=("192.0.2.1", 50000))
        self.other = TestClient(api.app, client=("192.0.2.2", 50000))
        self.addCleanup(self.source.close)
        self.addCleanup(self.other.close)

    def login(self, client, username="throttle_admin", password=None):
        return client.post("/api/auth/login", json={
            "username": username, "password": password or self.password,
        })

    def test_pair_budget_cannot_lock_out_another_source(self):
        for _ in range(5):
            self.assertEqual(self.login(self.source, password="wrong-password").status_code, 401)
        blocked = self.login(self.source)
        self.assertEqual(blocked.status_code, 429)
        self.assertGreater(int(blocked.headers["Retry-After"]), 0)
        self.assertEqual(self.login(self.other).status_code, 200)
        self.assertEqual(self.login(self.source, username="throttle_viewer").status_code, 200)

    def test_unknown_names_share_normalized_pair_budget(self):
        with patch.object(api, "LOGIN_PAIR_LIMIT", 2):
            for name in ("unknown_test", "UNKNOWN_TEST"):
                self.assertEqual(self.login(self.source, username=name).status_code, 401)
            self.assertEqual(self.login(self.source, username="Unknown_Test").status_code, 429)

    def test_pair_budget_expires(self):
        with patch.object(api, "LOGIN_PAIR_LIMIT", 1), patch("src.api.rate_clock", return_value=100.0):
            self.assertEqual(self.login(self.source, password="wrong-password").status_code, 401)
            self.assertEqual(self.login(self.source).status_code, 429)
        with patch("src.api.rate_clock", return_value=161.0):
            self.assertEqual(self.login(self.source).status_code, 200)

    def test_ip_budget_still_limits_username_spraying(self):
        with patch.object(api, "LOGIN_RATE_LIMIT", 2):
            for name in ("unknown_one", "unknown_two"):
                self.assertEqual(self.login(self.source, username=name).status_code, 401)
            blocked = self.login(self.source)
            self.assertEqual(blocked.status_code, 429)
            self.assertIn("Retry-After", blocked.headers)
