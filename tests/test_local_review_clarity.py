"""Local review checks using a synthetic inventory and no live model."""
import json
from unittest import TestCase
from unittest.mock import patch

from src import dashboard_review as review
from src.ml import hybrid_attack as hybrid
from src.ml import local_attack_llm as llm


MODEL = "fixture:local"
PIN = "a" * 64
CONFIG = (MODEL, PIN, "private-file", "b" * 64)
ROW = {"name": MODEL, "size": 6594474711, "digest": PIN}


class ReviewClarityTests(TestCase):
    def test_inventory_failure_exposes_only_fixed_reason(self):
        cases = [
            ({}, "invalid_inventory"),
            ({"models": []}, "empty_inventory"),
            ({"models": [{"name": "unrelated"}]}, "missing_tag"),
            ({"models": [ROW, ROW]}, "duplicate_tag"),
            ({"models": [{**ROW, "remote_host": "private-host"}]}, "remote_model"),
            ({"models": [{**ROW, "remote_model": "remote-tag"}]}, "remote_model"),
            ({"models": [{**ROW, "digest": "private-digest"}]}, "digest_mismatch"),
            ({"models": [{**ROW, "size": True}]}, "invalid_size"),
        ]
        for inventory, reason in cases:
            with self.subTest(reason=reason), patch.object(review, "settings", return_value=CONFIG), \
                    patch.object(llm, "_request", return_value=inventory) as request:
                self.assertEqual(review.model_status(), {"status": "unverified", "model": MODEL, "reason": reason})
                request.assert_called_once_with("GET", "/api/tags", timeout=4)
                with self.assertRaises(llm.ModelUnavailable):
                    llm.validate_inventory(inventory, MODEL, PIN)

    def test_only_confirmed_responses_include_offered_ids(self):
        evidence = [{"evidence_id": 1, "raw_event_id": 853, "event_type": "cowrie.command.input",
                     "feature": "current_user_query"}]
        # The login rule's supporting observations are outside this sample.
        rules = [{"technique_id": t} for t in ("T1110", "T1059.004", "T1033")]
        inventory = {"models": [ROW]}
        for selection, status, chosen in [([2], "validated", ["T1033"]), ([], "abstained", [])]:
            envelope = {"model": MODEL, "done": True, "done_reason": "stop",
                        "response": json.dumps({"selected_option_ids": selection})}
            service = review.Reviews()
            with self.subTest(status=status), patch.object(hybrid, "verify_catalog", return_value=CONFIG[3]), \
                    patch.object(llm, "_request", side_effect=[inventory, envelope, inventory]) as request:
                service._run("job", "owner", CONFIG, evidence, rules, lambda *_: None)
                result = service.get("owner", "job")
                self.assertIsInstance(result["model_ms"], int)
                self.assertEqual(result, {"status": status, "selected": chosen,
                                         "offered": ["T1059.004", "T1033"], "model_ms": result["model_ms"]})
                body = request.call_args_list[1].args[2]
                sent = json.loads(body["prompt"])
                self.assertEqual(result["offered"], [o["technique_id"] for o in sent["options"]])
                self.assertNotIn("raw_event_id", body["prompt"])
                self.assertIsNone(service.get("other", "job"))

    def test_no_review_claim_after_failure_or_skip(self):
        with patch.object(llm, "_request", side_effect=llm.ModelUnavailable("private")) as request:
            skipped = hybrid._review(MODEL, PIN, [], [])
            self.assertEqual(skipped["status"], hybrid.SKIPPED)
            request.assert_not_called()
            failed = hybrid._review(MODEL, PIN, [
                {"evidence_id": 1, "raw_event_id": 17, "event_type": "cowrie.command.input", "feature": "unclassified"}
            ], [{"technique_id": "T1059.004"}])
            self.assertEqual(failed["status"], "unavailable")
            self.assertNotIn("offered", failed)
            self.assertNotIn("private", json.dumps(failed))
