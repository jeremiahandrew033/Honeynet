"""Phase 15 tests for persistent historical session memory and behavioral similarity."""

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
from src.historical_correlation import (
    explain_correlation_with_ai,
    get_historical_correlation,
    get_source_intelligence_profile,
    retrieve_historical_evidence,
    sync_behavior_profiles,
)
from src.ingestion import ingest_cowrie_logs
from src.session_builder import reconstruct_sessions


def _write_events(log_path: Path, events: list[dict]) -> None:
    log_path.write_text("\n".join(json.dumps(e) for e in events) + "\n", encoding="utf-8")


class HistoricalCorrelationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.root = Path(self.temp.name)
        self.db_path = self.root / "hist.db"
        self.log_path = self.root / "cowrie.json"
        self.key_path = self.root / ".hmac_key"
        init_db(self.db_path)

    def tearDown(self) -> None:
        self.temp.cleanup()

    def test_similarity_scoring_proxy_separation_and_no_self_match(self) -> None:
        events = [
            # Target session s1 (IP 203.0.113.10): recon + download
            {"eventid": "cowrie.session.connect", "session": "s1", "src_ip": "203.0.113.10", "timestamp": "2026-12-25T10:00:00Z"},
            {"eventid": "cowrie.login.success", "session": "s1", "src_ip": "203.0.113.10", "username": "labops", "password": "pw1", "timestamp": "2026-12-25T10:00:01Z"},
            {"eventid": "cowrie.command.input", "session": "s1", "src_ip": "203.0.113.10", "input": "uname -a", "timestamp": "2026-12-25T10:00:02Z"},
            {"eventid": "cowrie.session.file_download", "session": "s1", "src_ip": "203.0.113.10", "url": "http://example.com/a", "timestamp": "2026-12-25T10:00:03Z"},
            {"eventid": "cowrie.session.closed", "session": "s1", "src_ip": "203.0.113.10", "duration_ms": 4000, "timestamp": "2026-12-25T10:00:04Z"},
            # s2 (different IP 198.51.100.22): identical behavior -> high score
            {"eventid": "cowrie.session.connect", "session": "s2", "src_ip": "198.51.100.22", "timestamp": "2026-12-25T09:00:00Z"},
            {"eventid": "cowrie.login.success", "session": "s2", "src_ip": "198.51.100.22", "username": "labops", "password": "pw1", "timestamp": "2026-12-25T09:00:01Z"},
            {"eventid": "cowrie.command.input", "session": "s2", "src_ip": "198.51.100.22", "input": "uname -a", "timestamp": "2026-12-25T09:00:02Z"},
            {"eventid": "cowrie.session.file_download", "session": "s2", "src_ip": "198.51.100.22", "url": "http://example.com/a", "timestamp": "2026-12-25T09:00:03Z"},
            {"eventid": "cowrie.session.closed", "session": "s2", "src_ip": "198.51.100.22", "duration_ms": 4200, "timestamp": "2026-12-25T09:00:04Z"},
            # s3 (shared proxy IP 172.19.0.1, completely different behavior: 6 failed root logins)
            {"eventid": "cowrie.session.connect", "session": "s3", "src_ip": "172.19.0.1", "timestamp": "2026-12-25T08:00:00Z"},
            *[{"eventid": "cowrie.login.failed", "session": "s3", "src_ip": "172.19.0.1", "username": "root", "password": f"p{i}", "timestamp": f"2026-12-25T08:00:0{i+1}Z"} for i in range(6)],
            {"eventid": "cowrie.session.closed", "session": "s3", "src_ip": "172.19.0.1", "duration_ms": 9000, "timestamp": "2026-12-25T08:00:09Z"},
            # s4: insufficient evidence (connect + closed only)
            {"eventid": "cowrie.session.connect", "session": "s4", "src_ip": "172.19.0.1", "timestamp": "2026-12-25T07:00:00Z"},
            {"eventid": "cowrie.session.closed", "session": "s4", "src_ip": "172.19.0.1", "duration_ms": 100, "timestamp": "2026-12-25T07:00:00Z"},
        ]
        _write_events(self.log_path, events)
        ingest_cowrie_logs(self.log_path, self.db_path, self.key_path)
        reconstruct_sessions(self.db_path)

        # Backfill idempotency
        self.assertEqual(sync_behavior_profiles(self.db_path), 4)
        self.assertEqual(sync_behavior_profiles(self.db_path), 0)

        corr = get_historical_correlation(self.db_path, "s1")
        self.assertEqual(corr["status"], "ok")
        ids = [s["session_id"] for s in corr["similar_sessions"]]
        self.assertNotIn("s1", ids)
        self.assertNotIn("s4", ids)
        self.assertEqual(ids[0], "s2")
        self.assertGreaterEqual(corr["similar_sessions"][0]["similarity_score"], 90)
        self.assertLess(corr["similar_sessions"][1]["similarity_score"], corr["similar_sessions"][0]["similarity_score"])

        # Insufficient evidence check
        insuff = get_historical_correlation(self.db_path, "s4")
        self.assertEqual(insuff["status"], "insufficient_evidence")
        self.assertEqual(insuff["similar_sessions"], [])

        # Offline AI fallback
        ai_res = explain_correlation_with_ai(self.db_path, "s1", None)
        self.assertEqual(ai_res["status"], "disabled")

    def test_correlation_api_rbac_and_empty_db(self) -> None:
        empty = get_historical_correlation(self.db_path, "missing")
        self.assertEqual(empty["status"], "not_found")

        viewer = create_operator("h_view", "ViewPass#2026!", role="viewer", totp_secret=pyotp.random_base32(), db_path=self.db_path)
        analyst = create_operator("h_ana", "AnaPass#2026!", role="analyst", totp_secret=pyotp.random_base32(), db_path=self.db_path)
        v_tok = create_session(viewer["id"], db_path=self.db_path)
        a_tok = create_session(analyst["id"], db_path=self.db_path)

        client = TestClient(app)
        with patch("src.api.DB_PATH", self.db_path):
            self.assertEqual(client.get("/api/sessions/missing/correlation").status_code, 401)
            self.assertEqual(client.get("/api/sessions/missing/correlation", headers={"Authorization": f"Bearer {v_tok}"}).status_code, 403)
            self.assertEqual(client.get("/api/sessions/missing/correlation", headers={"Authorization": f"Bearer {a_tok}"}).status_code, 404)
            self.assertEqual(client.get("/api/attackers/172.19.0.1/profile", headers={"Authorization": f"Bearer {v_tok}"}).status_code, 403)
            self.assertEqual(client.get("/api/attackers/172.19.0.1/profile", headers={"Authorization": f"Bearer {a_tok}"}).status_code, 404)

    def test_source_profile_proxy_attribution_and_copilot_retrieval(self) -> None:
        events = [
            {"eventid": "cowrie.session.connect", "session": "p1", "src_ip": "172.19.0.1", "timestamp": "2026-12-25T10:00:00Z"},
            {"eventid": "cowrie.command.input", "session": "p1", "src_ip": "172.19.0.1", "input": "whoami", "timestamp": "2026-12-25T10:00:01Z"},
            {"eventid": "cowrie.session.closed", "session": "p1", "src_ip": "172.19.0.1", "duration_ms": 1200, "timestamp": "2026-12-25T10:00:02Z"},
        ]
        _write_events(self.log_path, events)
        ingest_cowrie_logs(self.log_path, self.db_path, self.key_path)
        reconstruct_sessions(self.db_path)

        prof = get_source_intelligence_profile(self.db_path, "172.19.0.1")
        self.assertIsNotNone(prof)
        self.assertEqual(prof["attribution"]["attribution"], "observed_proxy_address")
        self.assertIn("T1059.004", prof["techniques"])

        ret = retrieve_historical_evidence(self.db_path, technique_id="T1059.004")
        self.assertEqual(ret["count"], 1)
        self.assertEqual(ret["records"][0]["session_id"], "p1")


if __name__ == "__main__":
    unittest.main()
