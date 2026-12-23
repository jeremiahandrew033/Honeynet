import json
import tempfile
import unittest
from pathlib import Path
from threading import Event
from unittest.mock import patch

from src import dashboard_review as review
from src.ml.semantic_fixture import create_fixture


class DashboardReviewTests(unittest.TestCase):
    def test_context_is_private_and_disabled_by_default(self):
        with tempfile.TemporaryDirectory() as root, patch.dict("os.environ", {}, clear=True):
            db = create_fixture(Path(root) / "lab")["database"]
            result = review.mapping(db, "semantic-011")
            self.assertFalse(result["review"]["enabled"])
            self.assertEqual(len(result["candidates"]), 4)
            self.assertNotIn("/tmp", json.dumps(result))
            self.assertNotIn("uname", json.dumps(result))
            self.assertEqual(result["review"]["revision"], review.snapshot(db, "semantic-011")[3])

    def test_demo_never_uses_semantic_snapshot(self):
        with patch.object(review, "DEMO_MODE", True), patch.object(review, "snapshot") as snap, \
                patch.object(review, "session_attack_mapping", return_value={}) as fallback:
            self.assertIsNone(review.settings())
            self.assertEqual(review.mapping("db", "session"), {})
            snap.assert_not_called()
            fallback.assert_called_once()

    def test_isolation_busy_audit_and_fallback(self):
        for offline in (False, True):
            service = review.Reviews()
            audit = []
            ready = Event()
            def record(state, job):
                audit.append(state)
                if state != "REQUESTED":
                    ready.set()
            with patch.object(review, "ReviewWorker") as worker:
                if offline:
                    worker.side_effect = OSError("private path")
                else:
                    worker.return_value.__enter__.return_value.submit.return_value.result.return_value = {
                        "status": "validated", "validated_candidates": [{"technique_id": "T1110"}]}
                job = service.start("owner", ("model", "digest", "file", "pin"), [], [], record)
                self.assertIsNone(service.start("other", (), [], [], record))
                self.assertTrue(ready.wait(5))
                import time
                for _ in range(100):
                    result = service.get("owner", job)
                    if result["status"] != "running":
                        break
                    time.sleep(.01)
                self.assertIsNone(service.get("other", job))
                self.assertEqual(result["selected"], [] if offline else ["T1110"])
                self.assertEqual(audit, ["REQUESTED", "UNAVAILABLE" if offline else "VALIDATED"])
                self.assertNotIn("private path", json.dumps(result))


class DashboardReviewApiTests(unittest.TestCase):
    def test_permissions_disabled_and_changed_snapshot(self):
        from fastapi.testclient import TestClient
        from src.api import app, get_current_operator
        client = TestClient(app)
        path = "/api/sessions/lab/review?revision=" + "a" * 64
        self.assertEqual(client.post(path).status_code, 401)
        self.assertEqual(client.get("/api/local-reviews/missing").status_code, 401)
        with patch.dict(app.dependency_overrides, {get_current_operator: lambda: {
                "username": "fixture", "role": "viewer"}}), patch("src.api.log_audit_event"):
            self.assertEqual(client.post(path).status_code, 403)
            self.assertEqual(client.get("/api/local-reviews/missing").status_code, 403)
        with patch.dict(app.dependency_overrides, {get_current_operator: lambda: {
                "username": "fixture", "role": "analyst"}}), patch.object(review, "settings") as settings, \
                patch.object(review.reviews, "start") as start:
            settings.return_value = None
            self.assertEqual(client.post(path).status_code, 403)
            settings.return_value = ("model", "digest", "file", "pin")
            with patch.object(review, "snapshot", return_value=([], [{}], False, "b" * 64)):
                self.assertEqual(client.post(path).status_code, 409)
            start.assert_not_called()
