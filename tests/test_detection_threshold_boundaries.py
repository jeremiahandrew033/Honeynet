import unittest
from src.alerts import evaluate_session_alerts

class DetectionThresholdTests(unittest.TestCase):
    def test_suspicious_scores_above_minimum(self):
        session = {"session_id": "test"}
        thresholds = {"ml_suspicious_min": 0.4, "ml_malicious": 0.75}
        for score in (0.39, 0.4, 0.75, 0.99):
            with self.subTest(score=score):
                alerts = evaluate_session_alerts(session, {"predicted_label": "SUSPICIOUS", "model_score": score}, thresholds)
                self.assertEqual(any(a["alert_type"] == "ml_suspicious_session" for a in alerts), score >= 0.4)

    def test_review_abstention_preserves_behavioral_rules(self):
        alerts = evaluate_session_alerts({"session_id": "test", "login_attempts": 10},
            {"predicted_label": "MALICIOUS", "model_score": 0.99, "review_required": True},
            {"login_attempts": 5})
        self.assertIn("brute_force", [a["alert_type"] for a in alerts])
        self.assertNotIn("ml_malicious_session", [a["alert_type"] for a in alerts])
