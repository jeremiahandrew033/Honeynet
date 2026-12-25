"""Phase 18/19 tests for PDF/CSV/JSON reports, checksums, CSV injection, RBAC & annotations."""

from contextlib import closing
import hashlib
import json
from pathlib import Path
import pyotp
import tempfile
import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient
from database import get_connection, init_db
from src.api import app
from src.auth import create_operator, create_session
from src.ingestion import ingest_cowrie_logs
from src.reports import ReportScopeError, build_report_payload, delete_report, generate_and_store_report, get_report_file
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

    def test_period_counts_and_findings_use_the_same_half_open_window(self):
        with closing(get_connection(self.db_path)) as conn, conn:
            conn.executemany(
                "INSERT INTO alerts (alert_type,severity,session_id,fingerprint,timestamp) VALUES (?, 'HIGH', 'rep-s1', ?, ?)",
                [("inside", "a", "2026-12-25T10:00:01Z"), ("outside", "b", "2026-12-25T10:00:02Z")],
            )
        report = build_report_payload(
            self.db_path, report_type="custom",
            date_from="2026-12-25T15:30:01+05:30", date_to="2026-12-25T10:00:02Z",
        )
        self.assertEqual(report["metrics"]["total_sessions"], 0)
        self.assertEqual(report["metrics"]["command_activity"], 1)
        self.assertEqual(report["metrics"]["total_alerts"], 1)
        self.assertEqual(len(report["findings"]), 1)
        self.assertIn("inside", report["findings"][0])
        for kind, expected in (("daily", 0), ("weekly", 1)):
            result = build_report_payload(self.db_path, report_type=kind, date_to="2026-12-28T12:00:00Z")
            self.assertEqual(result["metrics"]["total_sessions"], expected)
            self.assertEqual(result["metrics"]["command_activity"], expected)
            self.assertEqual(result["metrics"]["total_alerts"], expected * 2)
        empty = build_report_payload(self.db_path, report_type="custom", date_from="2020-01-01", date_to="2020-01-02")
        self.assertFalse(any(empty["metrics"].values()))
        self.assertEqual(empty["findings"], [])

    def test_target_and_invalid_ranges_never_fall_back_to_global_data(self):
        with closing(get_connection(self.db_path)) as conn, conn:
            conn.execute("INSERT INTO alerts (alert_type,severity,session_id,fingerprint,timestamp) VALUES ('unrelated','HIGH','another','x','2026-12-25T10:00:01Z')")
        report = build_report_payload(self.db_path, report_type="session", target_id="rep-s1")
        self.assertEqual(report["metrics"]["total_alerts"], 0)
        for kwargs in (dict(report_type="session", target_id="absent"), dict(report_type="source"),
                       dict(report_type="custom", date_from="invalid", date_to="2025-01-02"),
                       dict(report_type="custom", date_from="2025-01-02", date_to="2025-01-01")):
            with self.assertRaises(ReportScopeError):
                build_report_payload(self.db_path, **kwargs)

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
