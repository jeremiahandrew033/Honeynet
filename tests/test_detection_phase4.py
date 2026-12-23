"""Synthetic detection regression tests: no network, live credentials or production DB."""
import hashlib
import json
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

from database import get_connection, init_db
from src.ingestion import ingest_cowrie_logs, _get_offset_key
from src.monitor import run_pipeline_pass, detection_plan
from src.ioc_detection import normalize_indicator
from src.ml.classifier import run_training_pipeline
from src.ml.features import FEATURE_NAMES


class DetectionPhase4Tests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = Path(self.tmp.name)
        self.log = root / "cowrie.json"
        self.db = root / "telemetry.db"
        self.key = root / "hmac.key"
        self.model = root / "model.joblib"
        init_db(self.db)

    def record(self, event_id, session="lab", kind="cowrie.session.connect", **fields):
        return json.dumps({"event_id": event_id, "session": session, "eventid": kind,
                           "timestamp": "2026-01-01T00:00:00Z", **fields}) + "\n"

    def ingest(self):
        return ingest_cowrie_logs(self.log, self.db, self.key)

    def run_pass(self, incremental=True):
        return run_pipeline_pass(self.log, self.db, self.key, self.model,
                                 incremental=incremental)

    def add_ioc(self, kind, value, severity="HIGH"):
        with closing(get_connection(self.db)) as conn:
            cursor = conn.execute("INSERT INTO iocs(indicator,indicator_type,severity,created_by) VALUES(?,?,?,?)",
                                  (value, kind, severity, "test"))
            conn.commit()
            return cursor.lastrowid

    def read_ioc_alerts(self):
        with closing(get_connection(self.db)) as conn:
            return [dict(r) for r in conn.execute("SELECT * FROM alerts WHERE alert_type='ioc_match' ORDER BY id")]

    def test_rotation_replacement_larger_than_previous_offset(self):
        self.log.write_text(self.record("before"), encoding="utf-8")
        self.assertEqual(self.ingest()[1], 1)
        self.log.rename(self.log.with_suffix(".json.1"))
        self.log.write_text(self.record("after", padding="x" * 500), encoding="utf-8")
        self.assertEqual(self.ingest()[1], 1)
        self.assertEqual(self.ingest()[1], 0)
        with closing(get_connection(self.db)) as conn:
            self.assertEqual({r[0] for r in conn.execute("SELECT event_id FROM raw_events")}, {"before", "after"})

    def test_copy_truncate_and_regrow_same_size(self):
        before = self.record("first")
        after = self.record("other")
        self.assertEqual(len(before), len(after))
        self.log.write_text(before, encoding="utf-8")
        self.assertEqual(self.ingest()[1], 1)
        self.log.write_text(after, encoding="utf-8")
        self.assertEqual(self.ingest()[1], 1)

    def test_legacy_checkpoint_replays_without_duplicate(self):
        self.log.write_text(self.record("one"), encoding="utf-8")
        self.ingest()
        with closing(get_connection(self.db)) as conn:
            conn.execute("DELETE FROM system_state WHERE key LIKE 'cowrie_log_identity:%'")
            conn.commit()
        self.assertEqual(self.ingest()[:2], (1, 0))
        self.assertEqual(self.ingest()[:2], (0, 0))

    def test_ioc_watchlist_revision_reprocesses_existing_sessions(self):
        self.log.write_text(self.record("one", src_ip="2001:db8::1"), encoding="utf-8")
        self.run_pass()
        self.assertEqual(self.run_pass()["sessions_reconstructed"], 0)
        entry = self.add_ioc("ip", "2001:0DB8:0:0::1")
        self.assertEqual(self.run_pass()["sessions_reconstructed"], 1)
        matches = self.read_ioc_alerts()
        self.assertEqual(len(matches), 1)
        self.assertEqual(json.loads(matches[0]["details"])["ioc_id"], entry)
        self.assertEqual(self.run_pass()["sessions_reconstructed"], 0)
        with closing(get_connection(self.db)) as conn:
            conn.execute("UPDATE iocs SET severity='CRITICAL' WHERE id=?", (entry,))
            conn.commit()
        self.assertEqual(self.run_pass()["sessions_reconstructed"], 1)
        self.assertEqual(self.read_ioc_alerts(), matches)  # immutable first evidence
        with closing(get_connection(self.db)) as conn:
            conn.execute("DELETE FROM iocs WHERE id=?", (entry,))
            conn.commit()
        self.assertEqual(self.run_pass()["sessions_reconstructed"], 1)
        self.assertEqual(self.read_ioc_alerts(), matches)

    def test_structured_matches_and_no_substrings_or_credential_echo(self):
        for kind, value in (("domain","EXAMPLE.test."), ("url","https://EXAMPLE.test:443/a"),
                            ("hash","A"*64), ("username","probe"), ("domain","ample.test"),
                            ("username","PROBE")):
            self.add_ioc(kind, value)
        records = [
            self.record("login", kind="cowrie.login.failed", username="probe", password="fixture-secret"),
            self.record("command", kind="cowrie.command.input", input="ample.test PROBE"),
            self.record("download", kind="cowrie.session.file_download",
                        url="https://example.test/a", shasum="a"*64),
            self.record("repeat", kind="cowrie.session.file_download", url="https://example.test/a"),
        ]
        self.log.write_text("".join(records), encoding="utf-8")
        self.run_pass()
        matches = self.read_ioc_alerts()
        self.assertEqual(len(matches), 4)
        details = [json.loads(m["details"]) for m in matches]
        self.assertEqual({d["matched_field"] for d in details}, {"username","url","url.host","shasum"})
        self.assertNotIn("fixture-secret", json.dumps(matches))
        self.assertEqual(self.run_pass()["alerts_created"], 0)
        self.run_pass(incremental=False)
        self.assertEqual(self.read_ioc_alerts(), matches)
        self.assertIsNone(normalize_indicator("url", "https://user:pass@example.test/a"))

    def test_signed_model_provenance_uses_exact_artifact(self):
        run_training_pipeline(150, save_path=self.model)
        self.log.write_text(self.record("one", src_ip="192.0.2.7"), encoding="utf-8")
        prediction = {"predicted_label": "MALICIOUS", "model_score": .9,
                      "class_scores": {"MALICIOUS": .9, "SUSPICIOUS": .1},
                      "feature_vector": [0.0]*len(FEATURE_NAMES),
                      "review_required": False, "review_reasons": []}
        with patch("src.alerts.predict_session", return_value=prediction):
            self.run_pass()
        with closing(get_connection(self.db)) as conn:
            row = conn.execute("SELECT details FROM alerts WHERE alert_type='ml_malicious_session'").fetchone()
            evidence = json.loads(row[0])
        self.assertEqual(evidence["model_artifact_sha256"], hashlib.sha256(self.model.read_bytes()).hexdigest())
        self.assertEqual(evidence["model_metadata_sha256"],
                         hashlib.sha256(self.model.with_suffix(".json").read_bytes()).hexdigest())
        self.assertEqual(set(evidence["features"]), set(FEATURE_NAMES))
        self.assertFalse(evidence["calibrated"])
        self.assertIn("detected_at", evidence)
        # Invalid trust never reuses cached inference or advances a safe checkpoint.
        verified_bytes = self.model.read_bytes()
        self.model.write_bytes(b"tampered")
        self.assertFalse(detection_plan(self.db, self.model)[3])
        self.run_pass()
        with closing(get_connection(self.db)) as conn:
            self.assertIsNone(conn.execute("SELECT predicted_label FROM sessions").fetchone()[0])
        self.model.write_bytes(verified_bytes)
        with patch("src.alerts.predict_session", return_value=prediction):
            self.assertEqual(self.run_pass()["sessions_classified"], 1)
        self.assertEqual(self.run_pass()["sessions_reconstructed"], 0)


if __name__ == "__main__":
    unittest.main()
