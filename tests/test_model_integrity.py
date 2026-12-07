"""Reject untrusted model bytes before any Joblib deserialization."""
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from src.ml.classifier import load_model, run_training_pipeline
from src.ml.artifact_security import ModelIntegrityError, trust_paths, signature_path


class TestModelIntegrity(unittest.TestCase):
    def test_artifact_metadata_signature_and_key_are_required(self):
        with tempfile.TemporaryDirectory() as directory:
            model = Path(directory) / "model.joblib"
            model.write_bytes(b"unsigned test artifact")
            with patch("src.ml.classifier.joblib.load") as deserialize:
                with self.assertRaises(ModelIntegrityError):
                    load_model(model)
                deserialize.assert_not_called()
            run_training_pipeline(150, save_path=model)
            self.assertIsNotNone(load_model(model))
            for path in (model, model.with_suffix(".json"), signature_path(model), trust_paths(model)[1]):
                original = path.read_bytes()
                path.write_bytes(original + b"tamper")
                try:
                    with patch("src.ml.classifier.joblib.load") as deserialize:
                        with self.assertRaises(ModelIntegrityError):
                            load_model(model)
                        deserialize.assert_not_called()
                finally:
                    path.write_bytes(original)
            self.assertIsNotNone(load_model(model))
