"""Tests for FastAPI Read-Only Backend and Security Constraints."""

import unittest
from fastapi.testclient import TestClient

from config import DB_PATH
from database import init_db
from src.api import app
from src.auth import create_operator, create_session


class TestFastAPIBackend(unittest.TestCase):
    """Test suite for the FastAPI endpoints."""

    @classmethod
    def setUpClass(cls):
        init_db(DB_PATH)
        # Ensure a test viewer exists
        try:
            op = create_operator("api_test_viewer", "TestPassword123!", role="viewer", db_path=DB_PATH)
            op_id = op["id"]
        except ValueError:
            from database import get_connection
            conn = get_connection(DB_PATH)
            cur = conn.cursor()
            cur.execute("SELECT id FROM operators WHERE username = 'api_test_viewer';")
            op_id = cur.fetchone()["id"]
            conn.close()

        cls.token = create_session(op_id, db_path=DB_PATH)

    def setUp(self):
        self.client = TestClient(app)
        self.auth_headers = {"Authorization": f"Bearer {self.token}"}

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

