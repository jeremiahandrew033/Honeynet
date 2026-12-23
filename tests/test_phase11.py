from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from database import get_connection, init_db
from src import dashboard_review as review
from src.dashboard_data import get_system_health
from src.ml import local_attack_llm as llm


class DiagnosticsTests(TestCase):
    def test_disabled_never_probes(self):
        with patch.object(review, "DEMO_MODE", True), patch.object(llm, "_request") as request:
            self.assertEqual(review.model_status(), {"status": "disabled"})
            request.assert_not_called()

    def test_probe_checks_pins_without_generation(self):
        tag, digest = "fixture:local", "a"*64
        with patch.object(review, "settings", return_value=(tag, digest, "private", "b"*64)), \
                patch.object(llm, "_request") as request:
            row = {"name": tag, "digest": digest, "size": 42}
            request.return_value = {"models": [row]}
            self.assertEqual(review.model_status(), {"status": "verified", "model": tag})
            request.assert_called_once_with("GET", "/api/tags", timeout=4)
            for changes in ({"digest": "c"*64}, {"remote_host": "remote"}, {"size": 0}):
                request.return_value = {"models": [{**row, **changes}]}
                self.assertEqual(review.model_status()["status"], "unverified")
            request.side_effect = llm.ModelUnavailable("private")
            self.assertEqual(review.model_status(), {"status": "unavailable", "model": tag})

    def test_current_log_checkpoint_only(self):
        with TemporaryDirectory() as tmp:
            db, log = Path(tmp)/"test.db", Path(tmp)/"log.json"
            init_db(db, combined=False)
            with closing(get_connection(db)) as conn:
                conn.execute("INSERT INTO system_state(key,value,updated_at) VALUES(?,?,datetime('now','-1 hour'))",
                             ("cowrie_log_offset:"+str(log.resolve()), "18"))
                conn.execute("INSERT INTO system_state(key,value,updated_at) VALUES('cowrie_log_offset:other','99',datetime('now'))")
                conn.commit()
            data = get_system_health(db_path=db, log_path=log)["ingestion"]
            self.assertEqual(str(data["watermark_offset"]), "18")
            self.assertGreaterEqual(data["age_seconds"], 3600)
