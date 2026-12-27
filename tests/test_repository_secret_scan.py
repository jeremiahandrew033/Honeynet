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

    def test_staged_modified_and_untracked_secrets_detected_before_commit(self):
        tracked = self.root / "tracked.py"
        tracked.write_text("SAFE = 1\n", encoding="utf-8")
        self.commit()

        # 1. Unstaged working-tree modification containing a synthetic token
        fake_gh = "ghp_" + "B" * 36
        tracked.write_text(f"TOKEN = '{fake_gh}'\n", encoding="utf-8")
        report_mod = scan_repository(self.root)
        self.assertEqual(report_mod["status"], "review-required")
        self.assertEqual(len(report_mod["pattern_findings"]), 1)
        self.assertNotIn(fake_gh, json.dumps(report_mod))
        self.assertNotIn("tracked.py", json.dumps(report_mod))

        # Restore tracked file and test staged secret + untracked sensitive path
        tracked.write_text("SAFE = 1\n", encoding="utf-8")
        staged_file = self.root / "staged_cfg.txt"
        fake_aws = "AKIA" + "C" * 16
        staged_file.write_text(fake_aws, encoding="utf-8")
        self.git("add", "staged_cfg.txt")

        untracked_db = self.root / "untracked_runtime.sqlite"
        untracked_db.write_bytes(b"sqlite-placeholder")

        report_precommit = scan_repository(self.root)
        self.assertEqual(report_precommit["status"], "review-required")
        self.assertEqual(len(report_precommit["pattern_findings"]), 1)
        self.assertEqual(len(report_precommit["new_sensitive_paths"]), 1)
        serialized = json.dumps(report_precommit)
        self.assertNotIn(fake_aws, serialized)
        self.assertNotIn("staged_cfg.txt", serialized)
        self.assertNotIn("untracked_runtime.sqlite", serialized)
