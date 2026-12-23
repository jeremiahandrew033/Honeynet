"""Local hybrid research behavior; all model requests are mocked."""
from threading import Event
from pathlib import Path
import hashlib
import json
import tempfile
import unittest
from unittest.mock import patch

from src.ml import hybrid_attack as hy, local_attack_llm as llm, semantic_attack as sem
from src.ml.research_benchmark import benchmark
from src.ml.semantic_fixture import create_fixture
from tests.test_local_attack_llm import MODEL, DIGEST


class HybridResearchTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        create_fixture(root / "fixture")
        self.db = root / "fixture" / "telemetry.db"
        self.labels = root / "fixture" / "labels.json"
        objects = []
        seen = set()
        for t, (name, tactic, tid) in sem.SEMANTIC_CATALOG.items():
            phase = tactic.lower().replace(" ", "-")
            base = {"spec_version": "2.1", "x_mitre_domains": ["enterprise-attack"]}
            objects.append({**base, "type": "attack-pattern", "name": name,
                            "external_references": [{"source_name": "mitre-attack", "external_id": t}],
                            "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": phase}]})
            if tid not in seen:
                objects.append({**base, "type": "x-mitre-tactic", "name": tactic,
                                "x_mitre_shortname": phase,
                                "external_references": [{"source_name": "mitre-attack", "external_id": tid}]})
                seen.add(tid)
        raw = json.dumps({"type": "bundle", "objects": objects}).encode()
        self.stix = root / "test-stix.json"
        self.stix.write_bytes(raw)
        self.sha = hashlib.sha256(raw).hexdigest()
        self.ev, self.baseline, _, _ = sem.snapshot(self.db, "semantic-011")

    def worker(self, **overrides):
        kwargs = dict(stix=self.stix, stix_sha256=self.sha, confirm_local_only=True)
        kwargs.update(overrides)
        return hy.ReviewWorker(MODEL, DIGEST, **kwargs)

    def run_live(self):
        return benchmark(self.db, self.labels, label_source="synthetic", semantic=True, hybrid=True,
                         model=MODEL, model_digest=DIGEST, stix=self.stix, stix_sha256=self.sha,
                         confirm_local_only=True)

    def transport(self, selector):
        def request(method, path, body=None):
            if method == "GET":
                self.assertEqual(path, "/api/tags")
                return {"models": [{"name": MODEL, "size": 123, "digest": DIGEST}]}
            self.assertEqual((method, path), ("POST", "/api/generate"))
            prompt = json.loads(body["prompt"])
            ids = [o["option_id"] for o in prompt["options"]]
            self.assertEqual(body["format"]["properties"]["selected_option_ids"]["items"]["enum"], ids)
            self.assertFalse(body["think"])
            for forbidden in ("raw_event_id", "semantic-011", "raw_payload", "/tmp", "whoami", "uname"):
                self.assertNotIn(forbidden, body["prompt"])
            return {"model": MODEL, "done": True, "done_reason": "stop",
                    "response": json.dumps({"selected_option_ids": selector(ids)})}
        return request

    def test_options_are_supported_and_original_gate_applied(self):
        options = hy._options(self.ev, self.baseline)
        self.assertEqual([o["option_id"] for o in options], [1, 2, 3, 4])
        accepted = sem.validate_proposals(hy._translate({"selected_option_ids": [1, 4]}, options),
                                         self.ev, self.baseline)
        self.assertEqual({m["technique_id"] for m in accepted},
                         {options[0]["technique_id"], options[3]["technique_id"]})
        for ids in ([1, 99], [1, 1], [True], ["1"], [1.0], {}, None):
            with self.assertRaises(llm.ProposalRejected):
                hy._translate({"selected_option_ids": ids}, options)
        with self.assertRaises(llm.ProposalRejected):
            hy._translate({"selected_option_ids": [1], "extra": "not allowed"}, options)
        with self.assertRaises(llm.ProposalRejected):
            hy._options([{**self.ev[0], "feature": "free text"}] + self.ev[1:], self.baseline)

    def test_model_request_uses_only_safe_option_ids_and_rule_evidence(self):
        with patch.object(llm, "_request", side_effect=self.transport(lambda ids: ids[:1])) as req:
            with self.worker() as worker:
                result = worker.submit(self.ev, self.baseline).result(timeout=5)
        self.assertEqual(result["status"], "validated")
        self.assertEqual(result["validated_candidates"][0]["cited_evidence_origin"],
                         "locally_selected_rule_evidence")
        self.assertEqual(len(result["validated_candidates"]), 1)
        self.assertEqual(req.call_count, 3)
        self.assertEqual(len(hy.findings(self.baseline, result["validated_candidates"])), 4)

    def test_rejected_response_retries_without_dropping_rules(self):
        with patch.object(llm, "_request", side_effect=self.transport(lambda ids: [ids[0], 99])):
            with self.worker() as worker:
                result = worker.submit(self.ev, self.baseline).result(timeout=5)
        self.assertEqual(result["status"], "rejected")
        self.assertEqual(result["validated_candidates"], [])
        self.assertEqual([a["reason"] for a in result["attempts"]], ["invalid_option_ids"] * 2)
        self.assertEqual(hy.findings(self.baseline), hy.findings(result["baseline"], []))

    def test_identity_drift_rejects_review_and_preserves_rules(self):
        inventory = {"models": [{"name": MODEL, "size": 123, "digest": DIGEST}]}
        response = {"model": MODEL, "done": True, "done_reason": "stop",
                    "response": '{"selected_option_ids":[1]}'}
        with patch.object(llm, "_request", side_effect=[inventory, response, {"models": []}]):
            with self.worker() as worker:
                result = worker.submit(self.ev, self.baseline).result(timeout=5)
        self.assertEqual(result["status"], "unavailable")
        self.assertEqual(result["validated_candidates"], [])
        self.assertEqual(result["baseline"], self.baseline)
        self.assertEqual(len(result["attempts"]), 1)

    def test_no_supported_options_does_not_call_model(self):
        ev, baseline, _, _ = sem.snapshot(self.db, "semantic-001")
        with patch.object(llm, "_request") as request:
            with self.worker() as worker:
                result = worker.submit(ev, baseline).result(timeout=5)
        request.assert_not_called()
        self.assertEqual(result["status"], hy.SKIPPED)
        self.assertIsNone(result["model_ms"])

    def test_worker_returns_immediately_and_rejects_second_outstanding_job(self):
        entered, release = Event(), Event()

        def delayed(*args, **kwargs):
            entered.set()
            if not release.wait(timeout=5):
                raise RuntimeError("test timed out")
            return {"candidates": []}

        with patch.object(hy, "_model_proposals", side_effect=delayed):
            with self.worker() as worker:
                future = worker.submit(self.ev, self.baseline)
                try:
                    self.assertTrue(entered.wait(timeout=5))
                    self.assertFalse(future.done())
                    self.assertEqual(len(hy.findings(self.baseline)), 4)
                    with self.assertRaises(RuntimeError):
                        worker.submit(self.ev, self.baseline)
                finally:
                    release.set()
                self.assertEqual(future.result(timeout=5)["status"], "abstained")
                self.assertEqual(worker.submit(self.ev, self.baseline).result(timeout=5)["status"], "abstained")

    def test_baseline_only_and_blocked_model_have_no_model_scores(self):
        with patch.object(llm, "_request") as req:
            result = benchmark(self.db, self.labels, label_source="synthetic", semantic=True, hybrid=True)
        req.assert_not_called()
        self.assertEqual(result["run_status"], "baseline_only")
        self.assertEqual(result["baseline_metrics"], result["hybrid_metrics"])
        self.assertIsNone(result["model_metrics"])
        with patch.object(llm, "_verify_installed_model", side_effect=llm.ModelUnavailable("offline")):
            blocked = self.run_live()
        self.assertEqual(blocked["run_status"], "blocked_model_unavailable")
        self.assertEqual(blocked["hybrid_metrics"], result["hybrid_metrics"])
        self.assertIsNone(blocked["model_metrics"])

    def test_mocked_live_benchmark_separates_skips_and_preserves_baseline(self):
        before = self.db.read_bytes()
        with patch.object(llm, "_request", side_effect=self.transport(lambda ids: ids)):
            result = self.run_live()
        self.assertEqual(result["run_status"], "complete")
        self.assertEqual(result["hybrid_metrics"], result["baseline_metrics"])
        self.assertEqual(result["model_metrics"]["statuses"][hy.SKIPPED], 1)
        self.assertEqual(result["model_metrics"]["statuses"]["validated"], 11)
        self.assertEqual(result["model_metrics"]["statuses"]["abstained"], 0)
        self.assertEqual(result["model_metrics"]["response_coverage"], 1)
        self.assertEqual(result["model_latency"]["samples"], 11)
        self.assertEqual(result["cases"][0]["model_status"], hy.SKIPPED)
        self.assertIsNone(result["cases"][0]["validated"])
        self.assertEqual(self.db.read_bytes(), before)
        self.assertNotIn("semantic-011", json.dumps(result))

    def test_abstention_and_rejection_do_not_suppress_findings(self):
        for pick, state in ((lambda ids: [], "abstained"), (lambda ids: [99], "rejected")):
            with patch.object(llm, "_request", side_effect=self.transport(pick)):
                result = self.run_live()
            self.assertEqual(result["model_metrics"]["statuses"][state], 11)
            self.assertEqual(result["run_status"], "complete" if state == "abstained" else "partial_or_failed")
            self.assertEqual(result["hybrid_metrics"], result["baseline_metrics"])
            self.assertTrue(all(f["provenance"] == "rule_supported" for c in result["cases"] for f in c["hybrid_findings"]))

    def test_worker_requires_stix_pin_local_confirmation_and_non_demo(self):
        with patch.object(llm, "_request") as req:
            with self.assertRaises(ValueError):
                self.worker(confirm_local_only=False)
            with self.assertRaises(ValueError):
                self.worker(stix_sha256="0" * 64)
            with patch.object(hy, "DEMO_MODE", True), self.assertRaises(ValueError):
                self.worker()
            with self.assertRaises(ValueError):
                benchmark(self.db, self.labels, label_source="synthetic", hybrid=True)
        req.assert_not_called()

    def test_all_skipped_has_no_model_metrics_or_transport(self):
        self.labels.write_text(json.dumps([{"session_id": "semantic-001", "techniques": []}]))
        with patch.object(llm, "_request") as req:
            result = self.run_live()
        req.assert_not_called()
        self.assertEqual(result["run_status"], "complete_no_review_needed")
        self.assertEqual(result["review_skipped_sessions"], 1)
        self.assertIsNone(result["model_metrics"])
        self.assertIsNone(result["model_latency"])

    def test_bounded_correction_recovers_without_raw_response_feedback(self):
        picks = iter(([99], [1]))
        with patch.object(llm, "_request", side_effect=self.transport(lambda ids: next(picks))) as req:
            with self.worker() as worker:
                report = worker.submit(self.ev, self.baseline).result(timeout=5)
        self.assertEqual(report["status"], "validated")
        self.assertEqual([a["status"] for a in report["attempts"]], ["rejected", "validated"])
        posts = [c.args[2] for c in req.call_args_list if c.args[:2] == ("POST", "/api/generate")]
        self.assertEqual(len(posts), 2)
        self.assertEqual(posts[0]["prompt"], posts[1]["prompt"])
        self.assertIn("Previous selection was invalid", posts[1]["system"])
        self.assertNotIn("99", posts[1]["system"])
