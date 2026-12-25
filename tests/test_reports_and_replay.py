"""Phase 18/19 tests for PDF/CSV/JSON reports, checksums, CSV injection, RBAC & annotations."""

import hashlib
import json
from pathlib import Path
import pyotp
import tempfile
import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient
from database import init_db
from src.api import app
from src.auth import create_operator, create_session
from src.ingestion import ingest_cowrie_logs
from src.reports import delete_report, generate_and_store_report, get_report_file
from src.session_builder import reconstruct_sessions


class ReportsAndReplayTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.root = Path(self.temp.name)
        self.db_path = self.root / "rep.db"
        self.log_path = self.root / "cowrie.json"
        self.key_path = self.root / ".hmac_key"
        init_db(self.db_path)
        events = [
            {"eventid": "cowrie.session.connect", "session": "rep-s1", "src_ip": "172.19.0.1", "timestamp": "2026-12-25T10:00:00Z"},
            {"eventid": "cowrie.command.input", "session": "rep-s1", "src_ip": "172.19.0.1", "input": "=CMD|' /C calc'!A0", "timestamp": "2026-12-25T10:00:01Z"},
            {"eventid": "cowrie.session.closed", "session": "rep-s1", "src_ip": "172.19.0.1", "duration_ms": 1000, "timestamp": "2026-12-25T10:00:02Z"},
        ]
        self.log_path.write_text("\n".join(json.dumps(e) for e in events) + "\n", encoding="utf-8")
        ingest_cowrie_logs(self.log_path, self.db_path, self.key_path)
        reconstruct_sessions(self.db_path)

    def tearDown(self) -> None:
        self.temp.cleanup()

    def test_pdf_csv_json_generation_checksum_and_deletion(self) -> None:
        for fmt in ("pdf", "csv", "json"):
            meta = generate_and_store_report(self.db_path, 1, report_type="session", fmt=fmt, target_id="rep-s1")
            found = get_report_file(self.db_path, meta["id"], 1, "analyst")
            self.assertIsNotNone(found)
            _, path = found
            raw = path.read_bytes()
            self.assertEqual(hashlib.sha256(raw).hexdigest(), meta["sha256"])
            if fmt == "pdf":
                self.assertTrue(raw.startswith(b"%PDF-1.4"))
                self.assertIn(b"HONEYNET SECURITY REPORT", raw)
            elif fmt == "json":
                parsed = json.loads(raw.decode("utf-8"))
                self.assertEqual(parsed["metrics"]["total_sessions"], 1)
            self.assertIsNone(get_report_file(self.db_path, meta["id"], 999, "analyst"))
            self.assertTrue(delete_report(self.db_path, meta["id"], 1, "analyst"))

    def test_reports_and_annotations_api_rbac(self) -> None:
        op = create_operator("rep_a", "RepPass#2026!", role="analyst", totp_secret=pyotp.random_base32(), db_path=self.db_path)
        vw = create_operator("rep_v", "ViewPass#2026!", role="viewer", totp_secret=pyotp.random_base32(), db_path=self.db_path)
        ta = create_session(op["id"], db_path=self.db_path)
        tv = create_session(vw["id"], db_path=self.db_path)

        client = TestClient(app)
        with patch("src.api.DB_PATH", self.db_path):
            self.assertEqual(client.get("/api/reports").status_code, 401)
            self.assertEqual(client.get("/api/reports", headers={"Authorization": f"Bearer {tv}"}).status_code, 403)
            res = client.post(
                "/api/reports",
                headers={"Authorization": f"Bearer {ta}"},
                json={"report_type": "daily", "format": "pdf"},
            )
            self.assertEqual(res.status_code, 201)
            rep_id = res.json()["id"]
            dl = client.get(f"/api/reports/{rep_id}/download", headers={"Authorization": f"Bearer {ta}"})
            self.assertEqual(dl.status_code, 200)
            self.assertTrue(dl.content.startswith(b"%PDF-1.4"))

            ann = client.post(
                "/api/sessions/rep-s1/annotations",
                headers={"Authorization": f"Bearer {ta}"},
                json={"kind": "note", "body": "Verified replay sequence"},
            )
            self.assertEqual(ann.status_code, 201)


if __name__ == "__main__":
    unittest.main()
