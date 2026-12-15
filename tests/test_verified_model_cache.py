import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from src.ml.classifier import load_model, build_classifier, _deserialize_verified_model
from src.ml.artifact_security import ModelIntegrityError


class VerifiedModelCacheTests(unittest.TestCase):
    def test_cache_reuses_deserialization_but_rechecks_trust(self):
        _deserialize_verified_model.cache_clear()
        self.addCleanup(_deserialize_verified_model.cache_clear)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "model.joblib"
            path.touch()
            with patch("src.ml.classifier.verified_model_bytes", return_value=(b"verified", b"metadata")) as verify:
                with patch("src.ml.classifier.joblib.load", side_effect=lambda _: build_classifier()) as deserialize:
                    self.assertIs(load_model(path), load_model(path))
                    self.assertEqual(verify.call_count, 2)
                    self.assertEqual(deserialize.call_count, 1)
                    verify.side_effect = ModelIntegrityError("Trust revoked")
                    with self.assertRaises(ModelIntegrityError):
                        load_model(path)
                    self.assertEqual(deserialize.call_count, 1)
