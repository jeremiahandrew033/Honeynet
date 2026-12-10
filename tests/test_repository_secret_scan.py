"""Secret scanning regression tests using disposable Git history and fake values."""
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from scripts.scan_repository_secrets import scan_repository, sensitive_path


class TestRepositorySecretScan(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.git("init", "-q")
        self.git("config", "user.name", "Synthetic CI")
        self.git("config", "user.email", "test@example.invalid")

    def git(self, *args):
        subprocess.run(["git", *args], cwd=self.root, check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def commit(self):
        self.git("add", "-A")
        self.git("commit", "-qm", "synthetic fixture")

    def test_historical_token_report_does_not_include_value_or_path(self):
        value = "ghp_" + "A" * 36
        path = self.root / "sensitive-name.txt"
        path.write_text(value, encoding="utf-8")
        self.commit()
        path.write_text("safe replacement", encoding="utf-8")
        self.commit()
        report = scan_repository(self.root)
        self.assertEqual(report["status"], "review-required")
        self.assertEqual(len(report["pattern_findings"]), 1)
        self.assertNotIn(value, json.dumps(report))
        self.assertNotIn(path.name, json.dumps(report))

    def test_new_sensitive_path_detected_without_reading_values_in_report(self):
        (self.root / ".env").write_text("SYNTHETIC_SETTING=example", encoding="utf-8")
        self.commit()
        report = scan_repository(self.root)
        self.assertEqual(len(report["new_sensitive_paths"]), 1)
        self.assertEqual(report["status"], "review-required")

    def test_large_blobs_require_review(self):
        (self.root / "large.txt").write_bytes(b"x" * 100)
        self.commit()
        with patch("scripts.scan_repository_secrets.MAX_BLOB_BYTES", 50):
            report = scan_repository(self.root)
        self.assertEqual(len(report["unscanned_blobs"]), 1)
        self.assertEqual(report["status"], "review-required")

    def test_allowed_examples_and_path_rules(self):
        self.assertFalse(sensitive_path(".env.example"))
        self.assertFalse(sensitive_path("logs/.gitkeep"))
        self.assertTrue(sensitive_path("logs/raw.json"))
        self.assertTrue(sensitive_path("auth/identity.db"))
        self.assertTrue(sensitive_path("nested/.secrets/key"))
