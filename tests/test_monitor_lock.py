import tempfile
import unittest
from pathlib import Path
from src.monitor import pipeline_lock, run_continuous_daemon

class MonitorLockTests(unittest.TestCase):
    def test_exclusion_and_recovery(self):
        with tempfile.TemporaryDirectory() as directory:
            db = Path(directory) / "telemetry.db"
            with self.assertRaisesRegex(ValueError, "interrupted"):
                with pipeline_lock(db):
                    with self.assertRaises(RuntimeError):
                        with pipeline_lock(db):
                            self.fail("Concurrent pass acquired lock")
                    raise ValueError("interrupted")
            with pipeline_lock(db):
                pass

    def test_invalid_intervals(self):
        for interval in (0, -1, float("inf"), float("nan")):
            with self.subTest(interval=interval), self.assertRaises(ValueError):
                run_continuous_daemon(interval_sec=interval, max_passes=1)
