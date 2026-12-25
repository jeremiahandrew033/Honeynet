"""Phase 16/17 tests for Honeynet Copilot RAG, Incident Analysis, Citation Validation & Ownership."""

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
from src.copilot import (
    analyze_incident,
    build_rag_context,
    create_conversation,
    delete_conversation,
    get_conversation,
    list_conversations,
    rename_conversation,
    stream_copilot_reply,
    validate_citations,
)
from src.ingestion import ingest_cowrie_logs
from src.session_builder import reconstruct_sessions


class CopilotAndIncidentTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.root = Path(self.temp.name)
        self.db_path = self.root / "copilot.db"
        self.log_path = self.root / "cowrie.json"
        self.key_path = self.root / ".hmac_key"
        init_db(self.db_path)

        events = [
            {"eventid": "cowrie.session.connect", "session": "cp-sess-1", "src_ip": "172.19.0.1", "timestamp": "2026-12-25T10:00:00Z"},
            {"eventid": "cowrie.login.failed", "session": "cp-sess-1", "src_ip": "172.19.0.1", "username": "root", "password": "SecretPassword99", "timestamp": "2026-12-25T10:00:01Z"},
            {"eventid": "cowrie.command.input", "session": "cp-sess-1", "src_ip": "172.19.0.1", "input": "uname -a", "timestamp": "2026-12-25T10:00:02Z"},
            {"eventid": "cowrie.session.closed", "session": "cp-sess-1", "src_ip": "172.19.0.1", "duration_ms": 2000, "timestamp": "2026-12-25T10:00:03Z"},
            {"eventid": "cowrie.session.connect", "session": "cp-conn-only", "src_ip": "172.19.0.1", "timestamp": "2026-12-25T11:00:00Z"},
            {"eventid": "cowrie.session.closed", "session": "cp-conn-only", "src_ip": "172.19.0.1", "duration_ms": 100, "timestamp": "2026-12-25T11:00:00Z"},
        ]
        self.log_path.write_text("\n".join(json.dumps(e) for e in events) + "\n", encoding="utf-8")
        ingest_cowrie_logs(self.log_path, self.db_path, self.key_path)
        reconstruct_sessions(self.db_path)

    def tearDown(self) -> None:
        self.temp.cleanup()

    def test_rag_redaction_citation_validation_and_incident_analysis(self) -> None:
        rag = build_rag_context(self.db_path, "What happened today?", {"session_id": "cp-sess-1"})
        self.assertNotIn("SecretPassword99", json.dumps(rag))
        self.assertIn("cp-sess-1", rag["allowed_sessions"])

        cites = validate_citations("Check cp-sess-1 and fake-sess-999 and #999999", rag["allowed_sessions"], rag["allowed_events"])
        self.assertEqual(cites["sessions"], ["cp-sess-1"])
        self.assertEqual(cites["events"], [])

        analysis = analyze_incident(self.db_path, "session", "cp-sess-1", None)
        self.assertFalse(analysis["insufficient_evidence"])
        self.assertIn("T1059.004", [c["technique_id"] for c in analysis["mitre_candidates"]])

        conn_only = analyze_incident(self.db_path, "session", "cp-conn-only", None)
        self.assertTrue(conn_only["insufficient_evidence"])

        # Offline AI fallback
        chunks = list(stream_copilot_reply(self.db_path, "What happened today?", [], None, None))
        self.assertEqual(chunks[-1][0], "done")
        self.assertEqual(chunks[-1][1]["ai_status"], "disabled")

    def test_conversation_ownership_isolation_and_api_rbac(self) -> None:
        op1 = create_operator("cp_a1", "PassA1#2026!", role="analyst", totp_secret=pyotp.random_base32(), db_path=self.db_path)
        op2 = create_operator("cp_a2", "PassA2#2026!", role="analyst", totp_secret=pyotp.random_base32(), db_path=self.db_path)
        vw = create_operator("cp_v1", "PassV1#2026!", role="viewer", totp_secret=pyotp.random_base32(), db_path=self.db_path)

        c1 = create_conversation(self.db_path, op1["id"], "Op1 Chat")
        self.assertEqual(len(list_conversations(self.db_path, op1["id"])), 1)
        self.assertEqual(len(list_conversations(self.db_path, op2["id"])), 0)
        self.assertIsNone(get_conversation(self.db_path, op2["id"], c1["id"]))
        self.assertFalse(rename_conversation(self.db_path, op2["id"], c1["id"], "Hijack"))
        self.assertFalse(delete_conversation(self.db_path, op2["id"], c1["id"]))

        t1 = create_session(op1["id"], db_path=self.db_path)
        tv = create_session(vw["id"], db_path=self.db_path)
        client = TestClient(app)
        with patch("src.api.DB_PATH", self.db_path):
            self.assertEqual(client.get("/api/copilot/conversations").status_code, 401)
            self.assertEqual(client.get("/api/copilot/conversations", headers={"Authorization": f"Bearer {tv}"}).status_code, 403)
            self.assertEqual(client.get("/api/copilot/conversations", headers={"Authorization": f"Bearer {t1}"}).status_code, 200)
            res = client.post(
                "/api/copilot/analyze-incident",
                headers={"Authorization": f"Bearer {t1}"},
                json={"target_type": "session", "target_id": "cp-sess-1"},
            )
            self.assertEqual(res.status_code, 200)


if __name__ == "__main__":
    unittest.main()
