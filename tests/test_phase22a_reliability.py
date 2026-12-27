"""Phase 22A regression tests reproducing data accuracy, KPI scoping, replay pagination, and Copilot stream bugs."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import io
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient

from database import init_db
from src import api, copilot
from src.dashboard_data import get_dashboard_summary
from src.reports import build_report_payload
from src.session_builder import reconstruct_sessions


class _FakeHTTPResponse:
    def __init__(self, status: int, lines: list[bytes]) -> None:
        self.status = status
        self._buf = io.BytesIO(b"".join(lines))

    def readline(self) -> bytes:
        return self._buf.readline()


class _FakeHTTPConnection:
    def __init__(self, status: int, lines: list[bytes], raise_on_read: Exception | None = None) -> None:
        self._status = status
        self._lines = lines
        self._raise_on_read = raise_on_read

    def request(self, method: str, path: str, body: bytes | None = None, headers: dict | None = None) -> None:
        if self._raise_on_read is not None and not self._lines:
            raise self._raise_on_read

    def getresponse(self) -> _FakeHTTPResponse:
        if self._raise_on_read is not None and self._lines:
            # Return partial lines then raise
            resp = _FakeHTTPResponse(self._status, self._lines)
            orig_readline = resp.readline
            err = self._raise_on_read

            def failing_readline() -> bytes:
                line = orig_readline()
                if line:
                    return line
                raise err

            resp.readline = failing_readline  # type: ignore[method-assign]
            return resp
        return _FakeHTTPResponse(self._status, self._lines)

    def close(self) -> None:
        pass


class TestPhase22AReliability(unittest.TestCase):
    def _authed_client(self, db_path: Path) -> TestClient:
        api.app.dependency_overrides[api.get_current_operator] = lambda: {
            "id": 1,
            "operator_id": 1,
            "username": "analyst_22a",
            "role": "analyst",
        }
        return TestClient(api.app)

    def tearDown(self) -> None:
        api.app.dependency_overrides.clear()

    def test_acceptance_1245_utc_15m_malicious_reconciliation(self) -> None:
        """12:45 UTC, range=15m, 1 malicious session at 12:41 UTC -> Flagged KPI=1, Malicious chart=1, Investigation=1."""
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "acc.db"
            init_db(db_path)
            now = datetime(2026, 12, 25, 12, 45, 0, tzinfo=timezone.utc)

            conn = sqlite3.connect(db_path)
            try:
                # Seed 35 older hourly malicious sessions (>30 hours) to ensure oldest-30-buckets bug cannot hide 12:41
                for h in range(35):
                    old_ts = (now - timedelta(hours=40 - h)).strftime("%Y-%m-%dT%H:%M:%SZ")
                    conn.execute(
                        """
                        INSERT INTO sessions (session_id, source_ip, start_time, end_time, status, predicted_label)
                        VALUES (?, ?, ?, ?, 'closed', 'MALICIOUS')
                        """,
                        (f"old-{h}", f"198.51.100.{(h % 20) + 1}", old_ts, old_ts),
                    )
                # The target malicious session at 12:41 UTC
                conn.execute(
                    """
                    INSERT INTO sessions (session_id, source_ip, start_time, end_time, status, predicted_label)
                    VALUES ('sess-1241', '203.0.113.41', '2026-12-25T12:41:00Z', '2026-12-25T12:41:30Z', 'closed', 'MALICIOUS')
                    """
                )
                conn.commit()
            finally:
                conn.close()

            summary = get_dashboard_summary("15m", db_path=db_path, now=now)
            self.assertEqual(summary["window_metrics"]["flagged_sessions"], 1)
            self.assertEqual(summary["window_metrics"]["malicious_sessions"], 1)
            chart_malicious_total = sum(b["malicious_count"] for b in summary["time_buckets"])
            self.assertEqual(chart_malicious_total, 1)

            with patch.object(api, "DB_PATH", db_path):
                client = self._authed_client(db_path)
                res = client.get(
                    "/api/sessions",
                    params={
                        "predicted_label": "FLAGGED",
                        "date_from": summary["window_start"],
                        "date_to": summary["window_end"],
                    },
                )
                self.assertEqual(res.status_code, 200)
                rows = res.json()
                self.assertEqual(len(rows), 1)
                self.assertEqual(rows[0]["session_id"], "sess-1241")

    def test_fractional_second_half_open_boundaries_and_mixed_timezones(self) -> None:
        """Verify [window_start, window_end) handles millisecond boundaries and non-Z offsets accurately."""
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "frac.db"
            init_db(db_path)
            now = datetime(2026, 12, 25, 12, 45, 0, 500000, tzinfo=timezone.utc)
            # 15m window is [12:30:00.500Z, 12:45:00.500Z)

            conn = sqlite3.connect(db_path)
            try:
                cases = [
                    ("s-before-subsec", "2026-12-25T12:30:00.100Z", "MALICIOUS"),   # Excluded (< .500Z)
                    ("s-exact-start", "2026-12-25T12:30:00.500Z", "MALICIOUS"),     # Included (== start)
                    ("s-plus-offset", "2026-12-25T14:41:00.250+02:00", "SUSPICIOUS"),  # Included (12:41:00.250Z)
                    ("s-space-naive", "2026-12-25 12:42:10.750", "BENIGN"),         # Included (UTC naive)
                    ("s-before-end-subsec", "2026-12-25T12:45:00.100Z", "MALICIOUS"),  # Included (< .500Z)
                    ("s-exact-end", "2026-12-25T12:45:00.500Z", "MALICIOUS"),       # Excluded (== end)
                ]
                for idx, (sid, ts, label) in enumerate(cases):
                    conn.execute(
                        "INSERT INTO sessions (session_id, source_ip, start_time, end_time, status, predicted_label) VALUES (?, ?, ?, ?, 'closed', ?)",
                        (sid, f"192.0.2.{idx + 1}", ts, ts, label),
                    )
                    conn.execute(
                        "INSERT INTO raw_events (event_id, session_id, timestamp, event_type, source_ip, sensor, raw_payload) VALUES (?, ?, ?, 'cowrie.login.failed', ?, 'lab', '{}')",
                        (f"ev-{sid}", sid, ts, f"192.0.2.{idx + 1}"),
                    )
                conn.commit()
            finally:
                conn.close()

            summary = get_dashboard_summary("15m", db_path=db_path, now=now)
            self.assertEqual(summary["window_metrics"]["sessions"], 4)
            self.assertEqual(summary["window_metrics"]["total_events"], 4)
            self.assertEqual(summary["window_metrics"]["flagged_sessions"], 3)
            self.assertEqual(sum(b["session_count"] for b in summary["time_buckets"]), 4)
            self.assertEqual(sum(b["total"] for b in summary["time_buckets"]), 4)

    def test_kpi_command_standardization_and_server_pagination(self) -> None:
        """Command activity includes input+failed; events/sessions/alerts/attackers support window + pagination >100."""
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "kpi.db"
            init_db(db_path)
            now = datetime(2026, 12, 25, 12, 0, 0, tzinfo=timezone.utc)

            conn = sqlite3.connect(db_path)
            try:
                # 130 sessions inside 24h, 20 outside 24h
                for i in range(150):
                    ts = (now - timedelta(hours=2 if i < 130 else 48)).strftime("%Y-%m-%dT%H:%M:%SZ")
                    conn.execute(
                        "INSERT INTO sessions (session_id, source_ip, start_time, end_time, status, predicted_label) VALUES (?, ?, ?, ?, 'closed', 'SUSPICIOUS')",
                        (f"s-{i}", f"198.51.100.{(i % 60) + 1}", ts, ts),
                    )
                # 180 commands inside 24h (90 input + 90 failed), 40 outside
                for j in range(220):
                    ts = (now - timedelta(hours=1 if j < 180 else 48)).strftime("%Y-%m-%dT%H:%M:%SZ")
                    ev_type = "cowrie.command.input" if j % 2 == 0 else "cowrie.command.failed"
                    conn.execute(
                        "INSERT INTO raw_events (event_id, session_id, timestamp, event_type, source_ip, sensor, raw_payload) VALUES (?, ?, ?, ?, '198.51.100.1', 'lab', '{}')",
                        (f"cmd-{j}", f"s-{j % 130}", ts, ev_type),
                    )
                # 3 alerts inside 24h, 2 alerts 5 days old (note: created_at defaults to now if not careful, timestamp is alert time!)
                for k in range(5):
                    a_ts = (now - timedelta(hours=3 if k < 3 else 120)).strftime("%Y-%m-%dT%H:%M:%SZ")
                    conn.execute(
                        "INSERT INTO alerts (session_id, severity, alert_type, fingerprint, timestamp, created_at) VALUES (?, 'HIGH', 'CMD', ?, ?, ?)",
                        (f"s-{k}", f"fp-{k}", a_ts, now.strftime("%Y-%m-%dT%H:%M:%SZ")),
                    )
                conn.commit()
            finally:
                conn.close()

            summary = get_dashboard_summary("24h", db_path=db_path, now=now)
            self.assertEqual(summary["window_metrics"]["commands"], 90)
            self.assertEqual(summary["window_metrics"]["command_failures"], 90)
            self.assertEqual(summary["window_metrics"]["command_events"], 180)
            self.assertEqual(summary["window_metrics"]["flagged_sessions"], 130)
            self.assertEqual(summary["window_metrics"]["alerts"], 3)

            with patch.object(api, "DB_PATH", db_path):
                client = self._authed_client(db_path)
                w_start, w_end = summary["window_start"], summary["window_end"]

                ev_inputs = client.get(
                    "/api/events",
                    params={"event_type": "cowrie.command.input", "date_from": w_start, "date_to": w_end, "limit": 100, "offset": 0},
                )
                self.assertEqual(ev_inputs.status_code, 200)
                self.assertEqual(ev_inputs.json()["total"], 90)

                ev_p2 = client.get(
                    "/api/events",
                    params={"event_type": "COMMAND_ACTIVITY", "date_from": w_start, "date_to": w_end, "limit": 100, "offset": 100},
                )
                self.assertEqual(ev_p2.status_code, 200)
                ev_body = ev_p2.json()
                self.assertEqual(ev_body["total"], 180)
                self.assertEqual(len(ev_body["events"]), 80)

                sess_p2 = client.get(
                    "/api/sessions",
                    params={"predicted_label": "FLAGGED", "date_from": w_start, "date_to": w_end, "limit": 100, "offset": 100},
                )
                self.assertEqual(sess_p2.status_code, 200)
                self.assertEqual(int(sess_p2.headers["X-Total-Count"]), 130)
                self.assertEqual(len(sess_p2.json()), 30)

                soc_alerts = client.get("/api/soc/alerts", params={"date_from": w_start, "date_to": w_end})
                self.assertEqual(soc_alerts.status_code, 200)
                self.assertEqual(len(soc_alerts.json()["items"]), 3)

                attackers = client.get("/api/attackers", params={"date_from": w_start, "date_to": w_end})
                self.assertEqual(attackers.status_code, 200)
                self.assertEqual(len(attackers.json()), summary["window_metrics"]["observed_sources"])

    def test_session_replay_pagination_0_1_200_201_1000(self) -> None:
        """Sessions with 0, 1, 200, 201, and 1,000 events paginate deterministically without truncation."""
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "replay.db"
            init_db(db_path)
            base = datetime(2026, 12, 25, 10, 0, 0, tzinfo=timezone.utc)

            conn = sqlite3.connect(db_path)
            try:
                for count in (0, 1, 200, 201, 1000):
                    sid = f"sess-{count}"
                    conn.execute(
                        "INSERT INTO sessions (session_id, source_ip, start_time, status) VALUES (?, '192.0.2.9', '2026-12-25T10:00:00Z', 'closed')",
                        (sid,),
                    )
                    rows = [
                        (
                            f"ev-{count}-{i}",
                            sid,
                            (base + timedelta(seconds=i)).strftime("%Y-%m-%dT%H:%M:%SZ"),
                            "cowrie.command.input",
                            "192.0.2.9",
                            "lab",
                            "{}",
                        )
                        for i in range(count)
                    ]
                    if rows:
                        conn.executemany(
                            "INSERT INTO raw_events (event_id, session_id, timestamp, event_type, source_ip, sensor, raw_payload) VALUES (?, ?, ?, ?, ?, ?, ?)",
                            rows,
                        )
                conn.commit()
            finally:
                conn.close()

            with patch.object(api, "DB_PATH", db_path):
                client = self._authed_client(db_path)
                for count in (0, 1, 200, 201, 1000):
                    sid = f"sess-{count}"
                    detail = client.get(f"/api/sessions/{sid}").json()
                    self.assertEqual(detail["total_events"], count)
                    self.assertEqual(detail["has_more"], count > 200)
                    self.assertEqual(len(detail["events"]), min(count, 200))

                # Paginate all 1000 events for sess-1000
                collected = []
                offset = 0
                while True:
                    res = client.get("/api/sessions/sess-1000/events", params={"limit": 200, "offset": offset})
                    self.assertEqual(res.status_code, 200)
                    page = res.json()
                    collected.extend(page["events"])
                    if not page["has_more"]:
                        break
                    offset += 200
                self.assertEqual(len(collected), 1000)
                self.assertEqual([e["event_id"] for e in collected], [f"ev-1000-{i}" for i in range(1000)])

    def test_copilot_stream_requires_valid_terminal_completion(self) -> None:
        """Mocked Ollama streams: empty, interrupted, error, malformed, timeout must NEVER report ai_status=='ok'."""
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "copilot.db"
            init_db(db_path)
            cfg = ("qwen3.5:9b", "sha256:" + "a" * 64, "stix.json", "sha256:" + "b" * 64)

            def run_stream(fake_conn: _FakeHTTPConnection) -> list[tuple[str, dict]]:
                with (
                    patch.object(copilot, "DEMO_MODE", False),
                    patch.object(copilot.llm, "_verify_installed_model", return_value=None),
                    patch.object(copilot.http.client, "HTTPConnection", return_value=fake_conn),
                ):
                    return list(copilot.stream_copilot_reply(db_path, "Summarize last 24h", [], None, cfg))

            # 1. Valid completion
            ok_events = run_stream(
                _FakeHTTPConnection(
                    200,
                    [
                        json.dumps({"response": "Verified summary.", "done": False}).encode() + b"\n",
                        json.dumps({"response": "", "done": True, "done_reason": "stop"}).encode() + b"\n",
                    ],
                )
            )
            self.assertEqual(ok_events[-1][0], "done")
            self.assertEqual(ok_events[-1][1]["ai_status"], "ok")

            # 2. Interrupted stream (EOF without done: true)
            eof_events = run_stream(
                _FakeHTTPConnection(
                    200,
                    [json.dumps({"response": "Partial answer cut off", "done": False}).encode() + b"\n"],
                )
            )
            self.assertNotEqual(eof_events[-1][1].get("ai_status"), "ok")
            self.assertEqual(eof_events[-1][1].get("ai_status"), "incomplete")

            # 3. Empty response with done: true
            empty_events = run_stream(
                _FakeHTTPConnection(200, [json.dumps({"response": "   ", "done": True}).encode() + b"\n"])
            )
            self.assertNotEqual(empty_events[-1][1].get("ai_status"), "ok")

            # 4. Ollama error object in stream
            err_events = run_stream(
                _FakeHTTPConnection(200, [json.dumps({"error": "VRAM exhausted"}).encode() + b"\n"])
            )
            self.assertNotEqual(err_events[-1][1].get("ai_status"), "ok")

            # 5. Malformed JSON mid-stream after partial token
            bad_json_events = run_stream(
                _FakeHTTPConnection(
                    200,
                    [
                        json.dumps({"response": "Half sentence ", "done": False}).encode() + b"\n",
                        b"{malformed-json\n",
                    ],
                )
            )
            self.assertNotEqual(bad_json_events[-1][1].get("ai_status"), "ok")
            self.assertEqual(bad_json_events[-1][1].get("ai_status"), "incomplete")

            # 6. Timeout mid-stream
            timeout_events = run_stream(
                _FakeHTTPConnection(
                    200,
                    [json.dumps({"response": "Started...", "done": False}).encode() + b"\n"],
                    raise_on_read=TimeoutError("Ollama read timed out"),
                )
            )
            self.assertEqual(timeout_events[-1][1].get("ai_status"), "incomplete")

    def test_microsecond_half_open_boundary_reconciliation_123900_vs_124000(self) -> None:
        """Exact sub-millisecond boundary: .123900Z inside window ending .124000Z across dashboard, sessions, events, and reports."""
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "microsec.db"
            init_db(db_path)
            now = datetime(2026, 12, 25, 12, 45, 0, 124000, tzinfo=timezone.utc)
            # 15m window is [2026-12-25T12:30:00.124000Z, 2026-12-25T12:45:00.124000Z)

            conn = sqlite3.connect(db_path)
            try:
                rows = [
                    ("s-123900-start-out", "2026-12-25T12:30:00.123900Z", "MALICIOUS"),  # 100us BEFORE start -> excluded
                    ("s-124000-start-in", "2026-12-25T12:30:00.124000Z", "MALICIOUS"),   # exact start -> included
                    ("s-123900-end-in", "2026-12-25T12:45:00.123900Z", "MALICIOUS"),     # 100us BEFORE end -> INCLUDED!
                    ("s-124000-end-out", "2026-12-25T12:45:00.124000Z", "MALICIOUS"),    # exact end -> excluded
                ]
                for idx, (sid, ts, label) in enumerate(rows):
                    conn.execute(
                        "INSERT INTO sessions (session_id, source_ip, start_time, end_time, status, predicted_label) VALUES (?, ?, ?, ?, 'closed', ?)",
                        (sid, f"198.51.100.{10 + idx}", ts, ts, label),
                    )
                    conn.execute(
                        "INSERT INTO raw_events (event_id, session_id, timestamp, event_type, source_ip, sensor, raw_payload) VALUES (?, ?, ?, 'cowrie.command.input', ?, 'lab', '{}')",
                        (f"ev-{sid}", sid, ts, f"198.51.100.{10 + idx}"),
                    )
                conn.commit()
            finally:
                conn.close()

            summary = get_dashboard_summary("15m", db_path=db_path, now=now)
            self.assertEqual(summary["window_start"], "2026-12-25T12:30:00.124Z")
            self.assertEqual(summary["window_end"], "2026-12-25T12:45:00.124Z")
            self.assertEqual(summary["window_metrics"]["sessions"], 2)
            self.assertEqual(summary["window_metrics"]["flagged_sessions"], 2)
            self.assertEqual(summary["window_metrics"]["total_events"], 2)
            self.assertEqual(sum(b["malicious_count"] for b in summary["time_buckets"]), 2)

            report = build_report_payload(
                db_path,
                report_type="custom",
                date_from=summary["window_start"],
                date_to=summary["window_end"],
                use_ai=False,
            )
            self.assertEqual(report["metrics"]["total_sessions"], 2)
            self.assertEqual(report["metrics"]["command_activity"], 2)

            with patch.object(api, "DB_PATH", db_path):
                client = self._authed_client(db_path)
                s_res = client.get(
                    "/api/sessions",
                    params={"date_from": summary["window_start"], "date_to": summary["window_end"]},
                )
                self.assertEqual(s_res.status_code, 200)
                s_ids = {r["session_id"] for r in s_res.json()}
                self.assertEqual(s_ids, {"s-124000-start-in", "s-123900-end-in"})

                e_res = client.get(
                    "/api/events",
                    params={"date_from": summary["window_start"], "date_to": summary["window_end"]},
                )
                self.assertEqual(e_res.status_code, 200)
                self.assertEqual(e_res.json()["total"], 2)

    def test_cowrie_command_input_and_failed_deduplication_and_burst_rate(self) -> None:
        """Cowrie command.input + command.failed for same command counts as 1 attempt; >500 ev/min reported accurately."""
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "dedup_burst.db"
            init_db(db_path)
            now = datetime.now(timezone.utc)
            t0 = (now - timedelta(seconds=20)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
            t1 = (now - timedelta(seconds=19, milliseconds=680)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
            t2 = (now - timedelta(seconds=18)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")

            conn = sqlite3.connect(db_path)
            try:
                conn.execute(
                    "INSERT INTO raw_events (event_id, session_id, timestamp, event_type, source_ip, sensor, raw_payload) VALUES (?, 's-cmd', ?, 'cowrie.session.connect', '203.0.113.7', 'lab', ?)",
                    ("e-conn", t0, json.dumps({"eventid": "cowrie.session.connect", "session": "s-cmd", "src_ip": "203.0.113.7", "timestamp": t0})),
                )
                # Unrecognized command emits BOTH cowrie.command.input and cowrie.command.failed
                conn.execute(
                    "INSERT INTO raw_events (event_id, session_id, timestamp, event_type, source_ip, sensor, raw_payload) VALUES (?, 's-cmd', ?, 'cowrie.command.input', '203.0.113.7', 'lab', ?)",
                    ("e-in-1", t0, json.dumps({"eventid": "cowrie.command.input", "session": "s-cmd", "input": "nmap -sV 10.0.0.1", "timestamp": t0})),
                )
                conn.execute(
                    "INSERT INTO raw_events (event_id, session_id, timestamp, event_type, source_ip, sensor, raw_payload) VALUES (?, 's-cmd', ?, 'cowrie.command.failed', '203.0.113.7', 'lab', ?)",
                    ("e-fail-1", t1, json.dumps({"eventid": "cowrie.command.failed", "session": "s-cmd", "input": "nmap -sV 10.0.0.1", "timestamp": t1})),
                )
                # Recognized command emits only cowrie.command.input
                conn.execute(
                    "INSERT INTO raw_events (event_id, session_id, timestamp, event_type, source_ip, sensor, raw_payload) VALUES (?, 's-cmd', ?, 'cowrie.command.input', '203.0.113.7', 'lab', ?)",
                    ("e-in-2", t2, json.dumps({"eventid": "cowrie.command.input", "session": "s-cmd", "input": "uname -a", "timestamp": t2})),
                )
                # Add 646 more recent events -> 650 total events in trailing 60s (> 500 buffer ceiling)
                burst_rows = [
                    (
                        f"burst-{i}",
                        "s-cmd",
                        (now - timedelta(seconds=10)).strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
                        "cowrie.login.failed",
                        "203.0.113.7",
                        "lab",
                        "{}",
                    )
                    for i in range(646)
                ]
                conn.executemany(
                    "INSERT INTO raw_events (event_id, session_id, timestamp, event_type, source_ip, sensor, raw_payload) VALUES (?, ?, ?, ?, ?, ?, ?)",
                    burst_rows,
                )
                conn.commit()
            finally:
                conn.close()

            reconstruct_sessions(db_path=db_path)

            conn = sqlite3.connect(db_path)
            try:
                sess_cmds = conn.execute("SELECT commands_count FROM sessions WHERE session_id = 's-cmd'").fetchone()[0]
            finally:
                conn.close()
            # 2 logical command attempts, not 3
            self.assertEqual(sess_cmds, 2)

            summary = get_dashboard_summary("15m", db_path=db_path, now=now)
            self.assertEqual(summary["window_metrics"]["commands"], 2)
            self.assertEqual(summary["window_metrics"]["command_failures"], 1)
            self.assertEqual(summary["window_metrics"]["command_events"], 3)
            self.assertEqual(summary["window_metrics"]["events_last_60s"], 650)

            with patch.object(api, "DB_PATH", db_path):
                client = self._authed_client(db_path)
                ev_res = client.get("/api/events", params={"limit": 100})
                self.assertEqual(ev_res.status_code, 200)
                self.assertGreaterEqual(ev_res.json()["events_last_60s"], 650)

    def test_session_replay_large_pagination_2001_and_10000(self) -> None:
        """Sessions with 2,001 and 10,000 events paginate forward and backward without truncation."""
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "replay_large.db"
            init_db(db_path)
            base = datetime(2026, 12, 25, 8, 0, 0, tzinfo=timezone.utc)

            conn = sqlite3.connect(db_path)
            try:
                for count in (2001, 10000):
                    sid = f"sess-{count}"
                    conn.execute(
                        "INSERT INTO sessions (session_id, source_ip, start_time, status) VALUES (?, '192.0.2.55', '2026-12-25T08:00:00Z', 'closed')",
                        (sid,),
                    )
                    rows = [
                        (
                            f"ev-{count}-{i}",
                            sid,
                            (base + timedelta(milliseconds=i * 100)).strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
                            "cowrie.command.input",
                            "192.0.2.55",
                            "lab",
                            "{}",
                        )
                        for i in range(count)
                    ]
                    conn.executemany(
                        "INSERT INTO raw_events (event_id, session_id, timestamp, event_type, source_ip, sensor, raw_payload) VALUES (?, ?, ?, ?, ?, ?, ?)",
                        rows,
                    )
                conn.commit()
            finally:
                conn.close()

            with patch.object(api, "DB_PATH", db_path):
                client = self._authed_client(db_path)
                d2001 = client.get("/api/sessions/sess-2001").json()
                self.assertEqual(d2001["total_events"], 2001)
                self.assertTrue(d2001["has_more"])
                tail_2001 = client.get("/api/sessions/sess-2001/events", params={"limit": 200, "offset": 2000}).json()
                self.assertEqual(len(tail_2001["events"]), 1)
                self.assertEqual(tail_2001["events"][0]["event_id"], "ev-2001-2000")
                self.assertFalse(tail_2001["has_more"])

                d10k = client.get("/api/sessions/sess-10000").json()
                self.assertEqual(d10k["total_events"], 10000)
                mid_10k = client.get("/api/sessions/sess-10000/events", params={"limit": 200, "offset": 5000}).json()
                self.assertEqual(len(mid_10k["events"]), 200)
                self.assertEqual(mid_10k["events"][0]["event_id"], "ev-10000-5000")
                self.assertTrue(mid_10k["has_more"])
                end_10k = client.get("/api/sessions/sess-10000/events", params={"limit": 200, "offset": 9800}).json()
                self.assertEqual(len(end_10k["events"]), 200)
                self.assertEqual(end_10k["events"][-1]["event_id"], "ev-10000-9999")
                self.assertFalse(end_10k["has_more"])


if __name__ == "__main__":
    unittest.main()
