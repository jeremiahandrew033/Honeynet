"""Offline synthetic ATT&CK mapping and alert integration regressions."""
import json
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

from database import get_connection, init_db
from src.attack_mapping import evaluate_attack_candidates, session_attack_mapping
from src.monitor import run_pipeline_pass


class AttackMappingTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.db = self.root / "telemetry.db"
        init_db(self.db)
        self.sequence = 0

    def insert(self, event_type, session="lab", count=1):
        ids = []
        with closing(get_connection(self.db)) as conn:
            for _ in range(count):
                self.sequence += 1
                cursor = conn.execute(
                    "INSERT INTO raw_events(event_id,session_id,timestamp,event_type,raw_payload) VALUES(?,?,?,?,?)",
                    (f"fixture-{self.sequence}", session, "2026-01-01T00:00:00Z", event_type,
                     json.dumps({"input": "private fixture text", "username": "fixture-user"})),
                )
                ids.append(cursor.lastrowid)
            conn.commit()
        return ids

    def mapping(self, session="lab"):
        return session_attack_mapping(self.db, session)["candidates"]

    def test_no_candidates_from_login_success_or_ioc_alone(self):
        self.insert("cowrie.login.success", count=10)
        self.insert("cowrie.session.connect")
        self.insert("cowrie.session.file_upload")
        self.insert("cowrie.login.failed", count=4)
        self.insert("cowrie.command.input", session="different")
        self.assertEqual(self.mapping(), [])
        self.assertEqual(self.mapping("nonexistent"), [])
        self.insert("cowrie.command.input", session="unknown")
        self.assertEqual(self.mapping("unknown"), [])

    def test_failure_threshold_and_bounded_evidence(self):
        ids = self.insert("cowrie.login.failed", count=40)
        item, = self.mapping()
        self.assertEqual((item["technique_id"], item["tactic_id"]), ("T1110", "TA0006"))
        self.assertTrue(item["evidence_sample_truncated"])
        self.assertEqual([e["raw_event_id"] for e in item["evidence"]], ids[:5])
        self.assertEqual(item["mapping_status"], "candidate")

    def test_attempted_not_confirmed_download(self):
        self.insert("cowrie.session.file_download.failed")
        first, = self.mapping()
        self.assertEqual(first["observation"], "download_attempt_only")
        self.insert("cowrie.session.file_download")
        second, = self.mapping()
        self.assertEqual(second["observation"], "sensor_reported_download")
        self.assertEqual(second["tactic_id"], "TA0011")
        self.assertEqual(len(second["evidence"]), 2)

    def test_catalog_tactic_consistency_and_privacy(self):
        self.insert("cowrie.login.failed", count=5)
        self.insert("cowrie.command.failed")
        self.insert("cowrie.session.file_download")
        mapping = self.mapping()
        self.assertEqual({m["technique_id"]: m["tactic_id"] for m in mapping},
                         {"T1110": "TA0006", "T1059.004": "TA0002", "T1105": "TA0011"})
        for item in mapping:
            self.assertEqual(item["ruleset_version"], "honeynet-attack-v1")
            self.assertEqual(item["reference"], "https://attack.mitre.org/techniques/" +
                             item["technique_id"].replace(".", "/") + "/")
            self.assertTrue(all(set(evidence) == {"raw_event_id", "event_type"}
                                for evidence in item["evidence"]))
        serialized = json.dumps(mapping)
        self.assertNotIn("private fixture text", serialized)
        self.assertNotIn("fixture-user", serialized)
        self.assertNotIn("fixture-", serialized)

    def test_index_serves_bounded_evidence_query(self):
        with closing(get_connection(self.db)) as conn:
            query = """EXPLAIN QUERY PLAN SELECT id,event_type FROM raw_events
                       WHERE session_id=? AND event_type=? ORDER BY id LIMIT ?"""
            plan = str([tuple(row) for row in conn.execute(query, ("a", "b", 6))])
            self.assertIn("idx_raw_events_session_type", plan)

    def test_pipeline_alert_evidence_immutable_and_deduplicated(self):
        log = self.root / "cowrie.json"
        key = self.root / "hmac.key"
        model = self.root / "absent.joblib"
        kinds = ["cowrie.login.failed"] * 5 + ["cowrie.command.input", "cowrie.session.file_download"]
        log.write_text("".join(json.dumps({"session": "lab", "eventid": kind,
            "event_id": f"synthetic-{i}", "timestamp": "2026-01-01T00:00:00Z",
            "input": "fixture evidence"}) + "\n" for i, kind in enumerate(kinds)), encoding="utf-8")
        run_pipeline_pass(log, self.db, key, model, incremental=True)
        with closing(get_connection(self.db)) as conn:
            rows = [tuple(row) for row in conn.execute("SELECT alert_type,details FROM alerts ORDER BY id")]
        evidence = {kind: json.loads(details)["attack_candidate"]["technique_id"] for kind, details in rows}
        self.assertEqual(evidence, {"brute_force":"T1110","unauthorized_command":"T1059.004",
                                   "download_attempt":"T1105"})
        self.assertEqual(run_pipeline_pass(log, self.db, key, model, incremental=True)["alerts_created"], 0)
        run_pipeline_pass(log, self.db, key, model)
        with closing(get_connection(self.db)) as conn:
            self.assertEqual(rows, [tuple(row) for row in conn.execute("SELECT alert_type,details FROM alerts ORDER BY id")])
