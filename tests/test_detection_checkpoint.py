import tempfile
import unittest
from pathlib import Path
from contextlib import closing
from unittest.mock import patch

from database import init_db, get_connection
from src.monitor import detection_plan, save_detection_checkpoint


class DetectionCheckpointTests(unittest.TestCase):
    def test_checkpoint_selects_only_new_sessions(self):
        with tempfile.TemporaryDirectory() as directory:
            db = Path(directory) / "telemetry.db"
            model = Path(directory) / "missing.joblib"
            init_db(db)
            def insert(event_id, session):
                with closing(get_connection(db)) as conn:
                    conn.execute(
                        "INSERT INTO raw_events(event_id,session_id,timestamp,event_type,raw_payload) VALUES(?,?,?,?,?)",
                        (event_id, session, "2026-01-01T00:00:00Z", "cowrie.session.connect", "{}"))
                    conn.commit()
            insert("first", "old")
            selected, watermark, token, safe = detection_plan(db, model)
            self.assertIsNone(selected)
            self.assertTrue(safe)
            save_detection_checkpoint(db, watermark, token)
            self.assertEqual(detection_plan(db, model)[0], [])
            insert("second", "new")
            insert("third", "new")
            insert("fourth", "unknown")
            self.assertEqual(detection_plan(db, model)[0], ["new"])
            # Planning alone never advances the durable checkpoint.
            self.assertEqual(detection_plan(db, model)[0], ["new"])
            with patch("src.monitor.policy", return_value={"revision": 99, "settings": {}}):
                self.assertIsNone(detection_plan(db, model)[0])
