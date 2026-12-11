"""Phase 4C resource limit tests using synthetic requests and disposable logs."""
import asyncio
import json
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import IsolatedAsyncioTestCase, TestCase
from unittest.mock import patch

from fastapi.testclient import TestClient

from database import get_connection, init_db
from src import api, ingestion
from src.request_limits import RequestResourceLimits, MAX_API_BODY_BYTES, MAX_QUERY_BYTES


class TestApiResourceLimits(TestCase):
    def test_oversized_body_rejected_before_login_and_keeps_security_headers(self):
        with patch.object(api, "DEMO_MODE", False), TestClient(api.app) as client:
            with patch.object(api, "authenticate_operator") as authenticate:
                result = client.post("/api/auth/login", content=b"x" * (MAX_API_BODY_BYTES + 1))
            authenticate.assert_not_called()
        self.assertEqual(result.status_code, 413)
        self.assertEqual(result.headers["Cache-Control"], "no-store")
        self.assertIn("sandbox", result.headers["Content-Security-Policy"])

    def test_oversized_query_rejected(self):
        with patch.object(api, "DEMO_MODE", False), TestClient(api.app) as client:
            result = client.get("/api/events?x=" + "a" * MAX_QUERY_BYTES)
        self.assertEqual(result.status_code, 414)


class TestStreamingResourceLimits(IsolatedAsyncioTestCase):
    async def call_guard(self, messages, headers=(), *, delay=False):
        reached = []
        sent = []

        async def downstream(scope, receive, send):
            reached.append(await receive())

        async def receive():
            if delay:
                await asyncio.sleep(1)
            return messages.pop(0)

        async def send(message):
            sent.append(message)

        scope = {"type": "http", "path": "/api/auth/login", "query_string": b"",
                 "headers": list(headers), "method": "POST"}
        await RequestResourceLimits(downstream)(scope, receive, send)
        return reached, sent

    async def test_streamed_body_cannot_exceed_budget_without_content_length(self):
        reached, sent = await self.call_guard([
            {"type": "http.request", "body": b"x" * MAX_API_BODY_BYTES, "more_body": True},
            {"type": "http.request", "body": b"y", "more_body": False},
        ])
        self.assertFalse(reached)
        self.assertEqual(sent[0]["status"], 413)

    async def test_exact_boundary_and_replay(self):
        body = b"x" * MAX_API_BODY_BYTES
        reached, sent = await self.call_guard([
            {"type": "http.request", "body": body[:100], "more_body": True},
            {"type": "http.request", "body": body[100:], "more_body": False},
        ], [(b"content-length", str(len(body)).encode())])
        self.assertEqual(reached, [{"type": "http.request", "body": body, "more_body": False}])
        self.assertFalse(sent)

    async def test_invalid_length_and_timeout(self):
        reached, sent = await self.call_guard([], [(b"content-length", b"invalid")])
        self.assertFalse(reached)
        self.assertEqual(sent[0]["status"], 400)
        with patch("src.request_limits.MAX_BODY_SECONDS", 0.01):
            reached, sent = await self.call_guard([], delay=True)
        self.assertFalse(reached)
        self.assertEqual(sent[0]["status"], 408)


class TestIngestionResourceLimits(TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        base = Path(temp.name)
        self.db = base / "telemetry.db"
        self.log = base / "cowrie.json"
        self.key = base / ".hmac_key"
        init_db(self.db)

    def line(self, session, **extra):
        return (json.dumps({"eventid": "cowrie.session.connect", "session": session,
                            "timestamp": "2026-01-01T00:00:00Z", **extra}) + "\n").encode()

    def ingest(self):
        return ingestion.ingest_cowrie_logs(self.log, self.db, self.key)

    def rows(self):
        with closing(get_connection(self.db)) as conn:
            return [tuple(r) for r in conn.execute(
                "SELECT session_id, source_port FROM raw_events ORDER BY id")]

    def test_batch_record_limit_resumes_at_next_record(self):
        data = b"".join(self.line(str(i)) for i in range(5))
        self.log.write_bytes(data)
        with patch.object(ingestion, "MAX_BATCH_RECORDS", 2):
            self.assertEqual(self.ingest()[:2], (2, 2))
            self.assertEqual(self.ingest()[:2], (2, 2))
            self.assertEqual(self.ingest(), (1, 1, len(data)))
        self.assertEqual(len(self.rows()), 5)
        self.assertEqual(self.log.read_bytes(), data)

    def test_oversized_record_drains_across_passes_without_parsing_its_tail(self):
        tail = self.line("not-a-real-record")
        good = self.line("good")
        data = b"x" * 1300 + tail + good
        self.log.write_bytes(data)
        with patch.object(ingestion, "MAX_RECORD_BYTES", 256), patch.object(ingestion, "MAX_BATCH_BYTES", 600):
            first = self.ingest()
            self.assertEqual(first, (0, 0, 600))
            last = first
            for _ in range(10):
                last = self.ingest()
                if last[2] == len(data):
                    break
        self.assertEqual(last[2], len(data))
        self.assertEqual(self.rows(), [("good", None)])
        self.assertEqual(self.log.read_bytes(), data)

    def test_incomplete_oversized_record_and_appended_tail(self):
        self.log.write_bytes(b"x" * 700)
        with patch.object(ingestion, "MAX_RECORD_BYTES", 256), patch.object(ingestion, "MAX_BATCH_BYTES", 1024):
            self.assertEqual(self.ingest(), (0, 0, 700))
            with self.log.open("ab") as handle:
                handle.write(self.line("discard-tail") + self.line("next"))
            self.assertEqual(self.ingest()[:2], (1, 1))
        self.assertEqual(self.rows(), [("next", None)])

    def test_depth_and_invalid_ports_do_not_abort_valid_records(self):
        deep = {}
        for _ in range(40):
            deep = {"nested": deep}
        data = self.line("deep", metadata=deep) + self.line("bad-port", src_port="9"*100) + self.line("valid", src_port=22)
        self.log.write_bytes(data)
        self.assertEqual(self.ingest(), (2, 2, len(data)))
        self.assertEqual(self.rows(), [("bad-port", None), ("valid", 22)])
