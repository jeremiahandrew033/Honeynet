"""Regression tests for bounded exports and spreadsheet formula safety."""

import csv
import io
import json
import tempfile
import unittest
import pyotp
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

from database import init_db, get_connection
from src import api
from src.auth import create_operator, create_session
from src.dashboard_data import get_attacker_summary
from src.export_security import (
    EXPORT_FIELDS, MAX_EXPORT_ROWS, ExportTooLarge, serialize_export, spreadsheet_safe,
)


class TestExportSerializer(unittest.TestCase):
    def test_formula_like_strings_are_neutralized(self):
        for value in ("=1+1", "+1", "-2", "@SUM(1)", "\ttext", "\rtext",
                      "\ntext", "  =1+1", "\ufeff=1+1", "\u200b+1", "＝1+1"):
            with self.subTest(value=value):
                self.assertEqual(spreadsheet_safe(value), "'" + value)
        self.assertEqual(spreadsheet_safe(-3), -3)
        self.assertEqual(spreadsheet_safe("192.0.2.1"), "192.0.2.1")
        self.assertEqual(spreadsheet_safe(None), None)

    def test_csv_quotes_untrusted_text_and_projects_known_columns(self):
        value = 'hello,"quoted"\nnext'
        content, media = serialize_export("alerts", [{
            "session_id": "=1+1", "details": value, "password_hash": "must-not-export",
        }], "csv")
        rows = list(csv.DictReader(io.StringIO(content.decode("utf-8"), newline="")))
        self.assertEqual(media, "text/csv")
        self.assertEqual(len(rows), 1)
        self.assertEqual(tuple(rows[0]), EXPORT_FIELDS["alerts"])
        self.assertEqual(rows[0]["session_id"], "'=1+1")
        self.assertEqual(rows[0]["details"], value)
        self.assertNotIn(b"must-not-export", content)

    def test_json_preserves_text_but_drops_unlisted_fields(self):
        content, media = serialize_export("sessions", [
            {"session_id": "=1+1", "password_hash": "must-not-export"}
        ], "json")
        self.assertEqual(media, "application/json")
        row = json.loads(content)[0]
        self.assertEqual(row["session_id"], "=1+1")
        self.assertNotIn("password_hash", row)
        self.assertEqual(tuple(row), EXPORT_FIELDS["sessions"])

    def test_empty_and_oversized_exports(self):
        content, _ = serialize_export("attackers", [], "csv")
        self.assertEqual(next(csv.reader(io.StringIO(content.decode()))), list(EXPORT_FIELDS["attackers"]))
        self.assertEqual(serialize_export("alerts", [], "json")[0], b"[]")
        for format in ("csv", "json"):
            with self.subTest(format=format):
                with self.assertRaises(ExportTooLarge):
                    serialize_export("alerts", [{"details": "x" * 5000}], format, max_bytes=1024)
        with self.assertRaises(ExportTooLarge):
            serialize_export("alerts", ({} for _ in range(MAX_EXPORT_ROWS + 1)), "json")


class TestExportAPI(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        directory = tempfile.TemporaryDirectory()
        cls.addClassCleanup(directory.cleanup)
        cls.db_path = Path(directory.name) / "export.db"
        init_db(cls.db_path)
        cls.tokens = {}
        for role in ("viewer", "analyst"):
            op = create_operator("export_" + role, "sample-only-long-password", role=role, totp_secret=pyotp.random_base32() if role == "analyst" else None, db_path=cls.db_path)
            cls.tokens[role] = create_session(op["id"], db_path=cls.db_path)

    def setUp(self):
        db = patch.object(api, "DB_PATH", self.db_path)
        db.start()
        self.addCleanup(db.stop)
        self.client = TestClient(api.app)
        self.addCleanup(self.client.close)
        self.headers = {"Authorization": "Bearer " + self.tokens["analyst"]}

    def test_export_access_and_validation(self):
        self.assertEqual(self.client.get("/api/export/alerts").status_code, 401)
        viewer = {"Authorization": "Bearer " + self.tokens["viewer"]}
        self.assertEqual(self.client.get("/api/export/alerts", headers=viewer).status_code, 403)
        for path, expected in (("/api/export/operators", 400),
                               ("/api/export/alerts?limit=1001", 422),
                               ("/api/export/alerts?limit=0", 422),
                               ("/api/export/alerts?format=html", 422)):
            self.assertEqual(self.client.get(path, headers=self.headers).status_code, expected)

    def test_export_limit_and_formula_safety(self):
        with patch.object(api, "get_attacker_summary", return_value=[
            {"source_ip": "=1+1", "session_count": 2},
            {"source_ip": "192.0.2.1", "session_count": 1},
        ]) as query:
            response = self.client.get("/api/export/attackers?limit=1", headers=self.headers)
        query.assert_called_once_with(db_path=self.db_path, limit=2)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.headers["X-Export-Truncated"], "true")
        self.assertEqual(response.headers["X-Export-Row-Count"], "1")
        self.assertIn("attachment;", response.headers["Content-Disposition"])
        rows = list(csv.DictReader(io.StringIO(response.text, newline="")))
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["source_ip"], "'=1+1")

    def test_oversized_export_rejected_without_partial_download(self):
        with patch.object(api, "get_alerts", return_value=[{"details": "x" * (2 * 1024 * 1024)}]):
            response = self.client.get("/api/export/alerts", headers=self.headers)
        self.assertEqual(response.status_code, 413)
        self.assertNotIn("Content-Disposition", response.headers)
        self.assertIn("smaller limit", response.json()["detail"])

    def test_attacker_query_limit_reaches_database(self):
        # Real SQLite query, not only the mocked endpoint.
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "summary.db"
            init_db(path)
            conn = get_connection(path)
            try:
                for i in range(3):
                    conn.execute("INSERT INTO sessions(session_id, source_ip, start_time) VALUES (?, ?, ?)",
                                 ("session-" + str(i), "192.0.2." + str(i + 1), "2026-11-08T12:00:00Z"))
                conn.commit()
            finally:
                conn.close()
            self.assertEqual(len(get_attacker_summary(db_path=path)), 3)
            self.assertEqual(len(get_attacker_summary(db_path=path, limit=2)), 2)
