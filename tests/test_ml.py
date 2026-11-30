"""Unit tests for machine learning session classification (Step 4)."""

import json
from pathlib import Path
import tempfile
import unittest

import numpy as np
from sklearn.ensemble import RandomForestClassifier

from src.ml.classifier import (
    build_classifier,
    evaluate_model,
    load_model,
    predict_session,
    run_training_pipeline,
    train_model,
)
from src.ml.features import FEATURE_NAMES, extract_features
from src.ml.synthetic_data import VALID_LABELS, generate_synthetic_sessions


class TestMachineLearningClassification(unittest.TestCase):
    """Test suite verifying feature consistency, model training, evaluation, and inference."""

    def setUp(self) -> None:
        """Create isolated temporary directory for model artifacts."""
        self.temp_dir = tempfile.TemporaryDirectory()
        self.base_dir = Path(self.temp_dir.name)
        self.model_path = self.base_dir / "test_model.joblib"

    def tearDown(self) -> None:
        """Clean up temporary directory."""
        self.temp_dir.cleanup()

    def test_feature_names_and_sequence(self) -> None:
        """Verify FEATURE_NAMES matches the exact 8 specified features in required order."""
        expected = (
            "duration_sec",
            "login_attempts",
            "login_successes",
            "commands_count",
            "downloads_count",
            "has_suspicious_tool",
            "has_root_attempt",
            "has_recon_command",
        )
        self.assertEqual(tuple(FEATURE_NAMES), expected)

    def test_extract_features_validation_and_ordering(self) -> None:
        """Verify extract_features casts types properly and maintains feature sequence."""
        session_sample = {
            "duration_sec": 45.5,
            "login_attempts": "5",
            "login_successes": 1,
            "commands_count": 10,
            "downloads_count": "2",
            "has_suspicious_tool": 1,
            "has_root_attempt": 0,
            "has_recon_command": True,
            "extra_ignored_key": "some_value",
        }
        vec = extract_features(session_sample)
        self.assertEqual(len(vec), 8)
        self.assertEqual(vec, [45.5, 5.0, 1.0, 10.0, 2.0, 1.0, 0.0, 1.0])

        # Test defaults for missing/None values
        empty_session = {}
        empty_vec = extract_features(empty_session)
        self.assertEqual(empty_vec, [0.0] * 8)

    def test_classifier_hyperparameters(self) -> None:
        """Verify RandomForestClassifier has the exact specified hyperparameters."""
        clf = build_classifier()
        self.assertIsInstance(clf, RandomForestClassifier)
        self.assertEqual(clf.n_estimators, 100)
        self.assertEqual(clf.max_depth, 8)
        self.assertEqual(clf.class_weight, "balanced")
        self.assertEqual(clf.random_state, 42)

    def test_synthetic_data_generation_and_labels(self) -> None:
        """Verify synthetic data generator produces the 8 features and 3 required classes."""
        X, y = generate_synthetic_sessions(n_samples=300, random_state=42)
        self.assertEqual(X.shape, (300, 8))
        self.assertEqual(y.shape, (300,))

        unique_labels = set(np.unique(y))
        self.assertEqual(unique_labels, set(VALID_LABELS))

    def test_training_pipeline_and_disclaimer(self) -> None:
        """Verify training pipeline trains, saves model, and marks report as synthetic benchmark."""
        results = run_training_pipeline(
            n_samples=300,
            save_path=self.model_path,
            random_state=42,
        )

        # Verify benchmark metadata & disclaimers
        self.assertEqual(results["benchmark_type"], "SYNTHETIC_BENCHMARK_RESULTS")
        self.assertFalse(results["real_world_evaluation"])
        self.assertIn("synthetic benchmark", results["disclaimer"].lower())
        self.assertTrue(self.model_path.exists())

        # Verify sidecar metadata JSON
        meta_path = self.model_path.with_suffix(".json")
        self.assertTrue(meta_path.exists())
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
        self.assertEqual(meta["dataset_origin"], "SYNTHETIC_BENCHMARK_ONLY")
        self.assertIn("uncalibrated", meta["calibration_note"].lower())

    def test_predict_session_output_and_uncalibrated_scores(self) -> None:
        """Verify inference outputs valid class, uncalibrated score, and documents non-calibration."""
        run_training_pipeline(n_samples=300, save_path=self.model_path, random_state=42)
        clf = load_model(self.model_path)

        # Benign test session
        benign_session = {
            "duration_sec": 3.0,
            "login_attempts": 1,
            "login_successes": 0,
            "commands_count": 0,
            "downloads_count": 0,
            "has_suspicious_tool": 0,
            "has_root_attempt": 0,
            "has_recon_command": 0,
        }
        pred_b = predict_session(benign_session, model=clf)
        self.assertIn(pred_b["predicted_label"], VALID_LABELS)
        self.assertFalse(pred_b["calibrated"])
        self.assertGreaterEqual(pred_b["model_score"], 0.0)
        self.assertLessEqual(pred_b["model_score"], 1.0)
        self.assertEqual(len(pred_b["feature_vector"]), 8)

        # Malicious test session (compromise with payload download)
        malicious_session = {
            "duration_sec": 120.0,
            "login_attempts": 5,
            "login_successes": 1,
            "commands_count": 15,
            "downloads_count": 2,
            "has_suspicious_tool": 1,
            "has_root_attempt": 1,
            "has_recon_command": 1,
        }
        pred_m = predict_session(malicious_session, model=clf)
        self.assertEqual(pred_m["predicted_label"], "MALICIOUS")
        self.assertFalse(pred_m["calibrated"])

    def test_save_and_load_roundtrip_consistency(self) -> None:
        """Verify model serialization and deserialization produces identical predictions."""
        X, y = generate_synthetic_sessions(n_samples=150, random_state=42)
        clf = train_model(X, y, save_path=self.model_path)

        loaded_clf = load_model(self.model_path)
        sample = {
            "duration_sec": 50.0,
            "login_attempts": 3,
            "login_successes": 1,
            "commands_count": 5,
            "downloads_count": 0,
            "has_suspicious_tool": 0,
            "has_root_attempt": 1,
            "has_recon_command": 1,
        }

        pred_orig = predict_session(sample, model=clf)
        pred_loaded = predict_session(sample, model=loaded_clf)

        self.assertEqual(pred_orig["predicted_label"], pred_loaded["predicted_label"])
        self.assertAlmostEqual(pred_orig["model_score"], pred_loaded["model_score"])
        self.assertEqual(pred_orig["class_scores"], pred_loaded["class_scores"])


if __name__ == "__main__":
    unittest.main()

