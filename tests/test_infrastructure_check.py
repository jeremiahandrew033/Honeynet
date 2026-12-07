"""The verification command never initializes or repairs databases."""
import tempfile
import unittest
from pathlib import Path
from contextlib import closing

from database import init_db, get_connection, create_auth_schema
from src.infrastructure_check import check_infrastructure
from src.ml.classifier import run_training_pipeline


class TestInfrastructureCheck(unittest.TestCase):
    def test_missing_files_not_created_and_split_stores_verified(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            tele = root / "telemetry.db"
            auth = root / "auth.db"
            model = root / "model.joblib"
            log = root / "cowrie.json"
            report = check_infrastructure(tele, auth, model, log)
            self.assertFalse(report["core_checks_passed"])
            self.assertFalse(tele.exists())
            self.assertFalse(auth.exists())
            init_db(tele, combined=False)
            with closing(get_connection(auth)) as conn, conn:
                create_auth_schema(conn)
            run_training_pipeline(150, save_path=model)
            report = check_infrastructure(tele, auth, model, log)
            self.assertTrue(report["core_checks_passed"])
            self.assertEqual(report["sensor_heartbeat"], "Unavailable")
            model.write_bytes(b"untrusted")
            self.assertEqual(check_infrastructure(tele, auth, model, log)["model_integrity"], "Rejected")
            with closing(get_connection(tele)) as conn, conn:
                create_auth_schema(conn)
            self.assertEqual(check_infrastructure(tele, auth, model, log)["telemetry_database"], "Schema mismatch")
