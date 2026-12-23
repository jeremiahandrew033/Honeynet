"""Phase 7 synthetic benchmark and honest result-state tests."""
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from contextlib import closing

from database import get_connection
from src.ml import research_benchmark as bench
from src.ml import local_attack_llm as llm
from tests.test_local_attack_llm import bundle, MODEL, DIGEST


class ResearchBenchmarkTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.fixture = self.root / "fixture"
        self.result = bench.create_fixture(self.fixture)
        self.db = self.fixture / "telemetry.db"
        self.labels = self.fixture / "labels.json"
        self.catalog = self.root / "test-stix.json"
        raw = json.dumps(bundle()).encode()
        self.catalog.write_bytes(raw)
        self.sha = hashlib.sha256(raw).hexdigest()

    def run_baseline(self):
        return bench.benchmark(self.db, self.labels, label_source="synthetic")

    def run_live_fixture(self):
        return bench.benchmark(self.db, self.labels, label_source="synthetic",
                               model=MODEL, model_digest=DIGEST, stix=self.catalog,
                               stix_sha256=self.sha, confirm_local_only=True)

    def test_fixture_safe_metadata_and_no_overwrite(self):
        self.assertEqual(self.result["sessions"], 16)
        with closing(get_connection(self.db)) as conn:
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM sessions").fetchone()[0], 16)
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM raw_events WHERE raw_payload != '{}'").fetchone()[0], 0)
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM sqlite_master WHERE name='operators'").fetchone()[0], 0)
        with self.assertRaises(FileExistsError):
            bench.create_fixture(self.fixture)

    def test_baseline_measures_ambiguity_without_model_metrics(self):
        with patch.object(llm, "model_proposals") as inference:
            report = self.run_baseline()
        inference.assert_not_called()
        self.assertEqual(report["run_status"], "baseline_only")
        self.assertFalse(report["real_world_validated"])
        self.assertIsNone(report["model_metrics"])
        self.assertIsNone(report["model_latency"])
        self.assertEqual(report["conflicting_label_shape_groups"], 3)
        self.assertEqual(report["duplicate_evidence_shape_groups"], 3)
        self.assertEqual(report["baseline_metrics"]["T1110"]["fp"], 1)
        self.assertEqual(report["baseline_metrics"]["T1110"]["tp"], 3)
        self.assertEqual(report["baseline_latency"]["samples"], 16)
        self.assertTrue(all(c["model_status"] == "not_run" for c in report["cases"]))
        self.assertNotIn("synthetic-001", json.dumps(report))

    def test_blocked_model_preserves_baseline_and_no_model_scores(self):
        with patch.object(llm, "_verify_installed_model", side_effect=llm.ModelUnavailable("offline")), \
                patch.object(llm, "model_proposals") as inference:
            report = self.run_live_fixture()
        inference.assert_not_called()
        self.assertEqual(report["run_status"], "blocked_model_unavailable")
        self.assertIsNone(report["model_metrics"])
        self.assertIsNone(report["model_latency"])
        self.assertEqual(report["baseline_metrics"], self.run_baseline()["baseline_metrics"])

    def test_mocked_response_records_abstention_and_latency(self):
        with patch.object(llm, "_verify_installed_model"), \
                patch.object(llm, "model_proposals", return_value={"candidates": []}):
            report = self.run_live_fixture()
        self.assertEqual(report["run_status"], "complete")
        self.assertEqual(report["model_metrics"]["statuses"]["abstained"], 16)
        self.assertEqual(report["model_metrics"]["response_coverage"], 1)
        self.assertEqual(report["model_metrics"]["candidate_coverage"], 0)
        self.assertEqual(report["model_latency"]["samples"], 16)

    def test_mocked_invalid_responses_are_not_successful(self):
        with patch.object(llm, "_verify_installed_model"), \
                patch.object(llm, "model_proposals", return_value={"invalid": "fixture"}):
            report = self.run_live_fixture()
        self.assertEqual(report["run_status"], "partial_or_failed")
        self.assertEqual(report["model_metrics"]["statuses"]["rejected"], 16)
        self.assertEqual(report["model_metrics"]["response_coverage"], 0)
        diagnostics = report["model_metrics"]["attempt_diagnostics"]
        self.assertEqual(diagnostics["attempts"], 32)
        self.assertEqual(diagnostics["first_pass_rejected"], 16)
        self.assertEqual(diagnostics["retried_sessions"], 16)
        self.assertEqual(diagnostics["retry_recovered"], 0)
        self.assertEqual(diagnostics["rejection_reasons"], {"invalid_response_shape": 32})
        self.assertTrue(all(len(case["attempts"]) == 2 for case in report["cases"]))

    def test_live_requires_explicit_local_only_and_verified_catalog(self):
        with patch.object(llm, "_verify_installed_model") as preflight:
            with self.assertRaises(ValueError):
                bench.benchmark(self.db, self.labels, label_source="synthetic", model=MODEL,
                                model_digest=DIGEST, stix=self.catalog, stix_sha256=self.sha)
            with self.assertRaises(ValueError):
                bench.benchmark(self.db, self.labels, label_source="synthetic", model=MODEL,
                                model_digest=DIGEST, stix=self.catalog, stix_sha256="0"*64,
                                confirm_local_only=True)
        preflight.assert_not_called()

    def test_snapshot_change_or_wal_fails_closed(self):
        with patch.object(bench, "snapshot_digest", side_effect=["before","after"]):
            with self.assertRaises(ValueError):
                self.run_baseline()
        wal = Path(str(self.db) + "-wal")
        wal.write_bytes(b"fixture")
        try:
            with self.assertRaises(ValueError):
                bench.snapshot_digest(self.db)
        finally:
            wal.unlink()

    def test_demo_refuses_fixture_and_benchmark(self):
        with patch.object(bench, "DEMO_MODE", True):
            with self.assertRaises(ValueError):
                self.run_baseline()
            with self.assertRaises(ValueError):
                bench.create_fixture(self.root / "blocked")

    def test_latency_nearest_rank(self):
        self.assertIsNone(bench.latency([]))
        self.assertEqual(bench.latency([1,2,3,4]), {
            "samples": 4, "median_ms": 2.5, "p95_ms_nearest_rank": 4})
