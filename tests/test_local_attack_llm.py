"""Synthetic catalog, evidence and transport fixtures; never calls a real LLM."""
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from contextlib import closing
from unittest.mock import patch, MagicMock

from database import get_connection, init_db
from src.attack_mapping import CATALOG
from src.ml.attack_stix import strict_json, verify_catalog
from src.ml import local_attack_llm as llm

MODEL = "fixture:local"
DIGEST = "a" * 64


def bundle():
    objects = []
    for technique, (name, tactic, tactic_id) in CATALOG.items():
        phase = tactic.lower().replace(" ", "-")
        for kind, external, title, extra in (
            ("attack-pattern", technique, name, {"kill_chain_phases": [
                {"kill_chain_name": "mitre-attack", "phase_name": phase}]}),
            ("x-mitre-tactic", tactic_id, tactic, {"x_mitre_shortname": phase}),
        ):
            objects.append({"type": kind, "spec_version": "2.1", "name": title,
                            "x_mitre_domains": ["enterprise-attack"],
                            "external_references": [{"source_name": "mitre-attack", "external_id": external}],
                            **extra})
    return {"type": "bundle", "objects": objects}


class LocalAttackLLMTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.db = self.root / "snapshot.db"
        init_db(self.db, combined=False)
        with closing(get_connection(self.db)) as conn:
            conn.execute("INSERT INTO sessions(session_id,start_time) VALUES(?,?)",
                         ("lab", "2026-01-01T00:00:00Z"))
            for n, kind in enumerate(["cowrie.login.failed"] * 5 + [
                    "cowrie.command.input", "cowrie.session.file_download.failed", "cowrie.login.success"]):
                conn.execute("INSERT INTO raw_events(event_id,session_id,timestamp,event_type,source_ip,raw_payload) VALUES(?,?,?,?,?,?)",
                             (f"opaque-event-{n}", "lab", "2026-01-01T00:00:00Z", kind, "192.0.2.7",
                              json.dumps({"input": "private fixture text", "username": "fixture-user"})))
            conn.commit()
        self.ev, self.baseline = llm.snapshot(self.db, "lab")

    def catalog_file(self, data):
        path = self.root / "fixture-stix.json"
        raw = json.dumps(data).encode()
        path.write_bytes(raw)
        return path, hashlib.sha256(raw).hexdigest()

    def candidate(self, tech="T1110", tactic="TA0006", ids=None):
        return {"technique_id": tech, "tactic_id": tactic, "evidence_ids": [1,2,3,4,5] if ids is None else ids}

    def test_stix_pinned_valid_catalog(self):
        path, sha = self.catalog_file(bundle())
        self.assertEqual(verify_catalog(path, sha), sha)
        with self.assertRaises(ValueError):
            verify_catalog(path, "0" * 64)

    def test_stix_revoked_missing_wrong_tactic_duplicate_wrong_domain(self):
        alterations = [
            lambda b: b["objects"][0].update(revoked=True),
            lambda b: b["objects"][0].update(x_mitre_deprecated=True),
            lambda b: b["objects"][0].update(kill_chain_phases=[]),
            lambda b: b["objects"].append(b["objects"][0]),
            lambda b: b["objects"][0].update(x_mitre_domains=["mobile-attack"]),
            lambda b: b["objects"][1].update(x_mitre_shortname="execution"),
        ]
        for alter in alterations:
            data = bundle()
            alter(data)
            path, sha = self.catalog_file(data)
            with self.assertRaises(ValueError):
                verify_catalog(path, sha)

    def test_strict_json(self):
        for raw in ('{"a":1,"a":2}', '{"a":NaN}', '{"a":Infinity}', '{"a":1e999}', '{"a":'):
            with self.assertRaises(ValueError):
                strict_json(raw)

    def test_snapshot_bounded_without_raw_fields_and_combined_db_blocked(self):
        self.assertEqual(len(self.ev), 8)
        self.assertTrue(all(set(e) == {"evidence_id", "raw_event_id", "event_type"} for e in self.ev))
        self.assertEqual([m["technique_id"] for m in self.baseline], list(CATALOG))
        self.assertNotIn("fixture-user", json.dumps(self.ev))
        combined = self.root / "combined.db"
        init_db(combined, combined=True)
        with self.assertRaises(RuntimeError):
            llm.snapshot(combined, "lab")
        with self.assertRaises(ValueError):
            llm.snapshot(self.db, "unknown")

    def test_validation_accepts_only_canonical_evidence(self):
        proposals = {"candidates": [self.candidate(),
                    self.candidate("T1059.004", "TA0002", [6]),
                    self.candidate("T1105", "TA0011", [7])]}
        accepted = llm.validate_proposals(proposals, self.ev, self.baseline)
        self.assertEqual(len(accepted), 3)
        self.assertEqual(accepted[-1]["observation"], "download_attempt_only")
        self.assertEqual(accepted[0]["status"], "validated_model_candidate")
        self.assertEqual(llm.validate_proposals({"candidates":[]}, self.ev, self.baseline), [])

    def test_invalid_claims_reject_whole_response(self):
        invalid = [
            self.candidate("T9999", "TA0006"),
            self.candidate(tactic="TA0002"),
            self.candidate(ids=[1,2,3,4]),
            self.candidate(ids=[1,2,3,4,4]),
            self.candidate(ids=[1,2,3,4,999]),
            self.candidate(ids=[True,2,3,4,5]),
            self.candidate(ids=[1,2,3,4,6]),
            self.candidate("T1105", "TA0011", [8]),
            {**self.candidate(), "rationale": "untrusted free text"},
        ]
        for item in invalid:
            with self.assertRaises(ValueError):
                llm.validate_proposals({"candidates":[item]}, self.ev, self.baseline)
        with self.assertRaises(ValueError):
            llm.validate_proposals({"candidates":[self.candidate(), self.candidate()]}, self.ev, self.baseline)
        with self.assertRaises(ValueError):
            llm.validate_proposals({"candidates":[self.candidate()]}, self.ev, [])

    def test_model_request_contains_only_renumbered_metadata(self):
        inventory = {"models": [{"name": MODEL, "size": 100, "digest": DIGEST}]}
        model_response = {"model": MODEL, "done": True, "done_reason": "stop",
                          "response": json.dumps({"candidates":[self.candidate()]})}
        with patch.object(llm, "_request", side_effect=[inventory, model_response, inventory]) as request:
            self.assertEqual(llm.model_proposals(MODEL, DIGEST, self.ev)["candidates"], [self.candidate()])
        body = request.call_args_list[1].args[2]
        payload = json.loads(body["prompt"])
        self.assertTrue(all(set(e) == {"evidence_id", "event_type"} for e in payload["observations"]))
        serialized = json.dumps(body)
        for private in ("private fixture text", "fixture-user", "192.0.2.7", "opaque-event-", "raw_event_id"):
            self.assertNotIn(private, serialized)
        self.assertFalse(body["stream"])
        self.assertIs(body["think"], False)
        self.assertEqual(body["format"], llm.SCHEMA)

    def test_correction_retry_rejects_unsupported_claim_then_accepts_complete_response(self):
        # Reproduce the observed wrong-but-valid hallucination: valid brute force
        # plus a shell claim citing a login success rather than a shell event.
        evidence = [e for e in self.ev if e["event_type"] in
                    ("cowrie.login.failed", "cowrie.login.success")]
        baseline = [self.baseline[0]]
        first = {"candidates": [self.candidate(), self.candidate("T1059.004", "TA0002", [8])]}
        corrected = {"candidates": [self.candidate()]}
        inventory = {"models": [{"name": MODEL, "size": 100, "digest": DIGEST}]}
        def envelope(proposal):
            return {"model": MODEL, "done": True, "done_reason": "stop",
                    "response": json.dumps(proposal)}
        with patch.object(llm, "_request", side_effect=[
                inventory, envelope(first), inventory, inventory, envelope(corrected), inventory]) as request:
            report = llm.analyze_evidence(MODEL, DIGEST, evidence, baseline)
        self.assertEqual(report["status"], "validated")
        self.assertEqual(report["attempts"], [{"status": "rejected", "reason": "unsupported_technique"},
                                             {"status": "validated"}])
        self.assertEqual([item["technique_id"] for item in report["validated_candidates"]], ["T1110"])
        initial, retry = [call.args[2] for call in request.call_args_list if call.args[0] == "POST"]
        self.assertIs(initial["think"], False)
        self.assertIs(retry["think"], False)
        self.assertEqual(initial["prompt"], retry["prompt"])
        self.assertEqual(initial["format"], retry["format"])
        self.assertIn("previous response failed validation", retry["system"])
        self.assertNotIn("unsupported_technique", retry["system"])
        self.assertNotIn("raw_event_id", json.dumps(retry))

    def test_retry_exhaustion_preserves_whole_response_rejection(self):
        invalid = {"candidates": [self.candidate(), self.candidate(tactic="TA0002")]}
        with patch.object(llm, "model_proposals", return_value=invalid) as propose:
            result = llm.analyze_evidence(MODEL, DIGEST, self.ev, self.baseline)
        self.assertEqual(propose.call_count, 2)
        self.assertEqual(result["status"], "rejected")
        self.assertEqual(result["validated_candidates"], [])
        self.assertEqual([a["status"] for a in result["attempts"]], ["rejected", "rejected"])

    def test_transport_failure_not_retried_and_initial_rejection_retained(self):
        with patch.object(llm, "model_proposals", side_effect=llm.ModelUnavailable("offline")) as propose:
            report = llm.analyze_evidence(MODEL, DIGEST, self.ev, self.baseline)
        self.assertEqual(propose.call_count, 1)
        self.assertEqual(report["status"], "unavailable")
        with patch.object(llm, "model_proposals", side_effect=[
                llm.ProposalRejected("malformed_json"), llm.ModelUnavailable("offline")]):
            report = llm.analyze_evidence(MODEL, DIGEST, self.ev, self.baseline)
        self.assertEqual(report["status"], "unavailable")
        self.assertEqual(report["attempts"][0]["reason"], "malformed_json")
        self.assertEqual(report["validated_candidates"], [])
        scores = llm.score_reports([({"T1110"}, report)])
        self.assertEqual(scores["attempt_diagnostics"]["first_pass_rejected"], 1)
        self.assertEqual(scores["attempt_diagnostics"]["retried_sessions"], 1)
        self.assertEqual(scores["attempt_diagnostics"]["retry_recovered"], 0)

    def test_cloud_model_mismatch_and_replacement_refused(self):
        for model_row in (
            {"name":MODEL, "size":100, "digest":"b"*64},
            {"name":MODEL, "size":0, "digest":DIGEST},
            {"name":MODEL, "size":100, "digest":DIGEST, "remote_host":"example.invalid"},
        ):
            with patch.object(llm, "_request", return_value={"models":[model_row]}) as request:
                with self.assertRaises(llm.ModelUnavailable):
                    llm.model_proposals(MODEL, DIGEST, self.ev)
                self.assertEqual(request.call_count, 1)
        with patch.object(llm, "_request") as request:
            with self.assertRaises(ValueError):
                llm.model_proposals("fixture:cloud", DIGEST, self.ev)
            request.assert_not_called()
        original = {"models":[{"name":MODEL, "size":100, "digest":DIGEST}]}
        changed = {"models":[{"name":MODEL, "size":100, "digest":"b"*64}]}
        with patch.object(llm, "_request", side_effect=[original, {}, changed]):
            with self.assertRaises(llm.ModelUnavailable):
                llm.model_proposals(MODEL, DIGEST, self.ev)

    def test_transport_pinned_loopback_no_redirect_or_oversized_response(self):
        for status, body in ((302,b"redirect"), (200,b"x"*(llm.MAX_RESPONSE_BYTES+1))):
            with patch.object(llm.http.client, "HTTPConnection") as factory:
                response = MagicMock(status=status)
                response.read.return_value = body
                factory.return_value.getresponse.return_value = response
                with self.assertRaises(llm.ModelUnavailable):
                    llm._request("GET", "/api/tags")
                factory.assert_called_once_with("127.0.0.1", 11434, timeout=60)
                factory.return_value.request.assert_called_once()
                factory.return_value.close.assert_called_once()
        with self.assertRaises(ValueError):
            llm._request("GET", "https://example.invalid")

    def test_demo_and_unavailability_never_change_baseline(self):
        with patch.object(llm, "DEMO_MODE", True), patch.object(llm, "_request") as request:
            with self.assertRaises(ValueError):
                llm.model_proposals(MODEL,DIGEST,self.ev)
            request.assert_not_called()
            with self.assertRaises(ValueError):
                llm.snapshot(self.db,"lab")
        previous = self.db.read_bytes()
        for error, status in ((llm.ModelUnavailable("offline"), "unavailable"), (ValueError("bad response"), "rejected")):
            with patch.object(llm,"model_proposals",side_effect=error):
                report = llm.analyze_session(self.db,"lab",MODEL,DIGEST,DIGEST)
            self.assertEqual(report["status"],status)
            self.assertEqual(report["baseline"],self.baseline)
            self.assertEqual(report["validated_candidates"],[])
        self.assertEqual(self.db.read_bytes(), previous)

    def test_evaluation_counts_rejection_and_undefined_metrics(self):
        truth = {"T1110"}
        report = {"baseline":[{"technique_id":"T1110"}],
                  "validated_candidates":[], "status":"unavailable"}
        metrics = llm.score_reports([(truth,report)])
        self.assertEqual(metrics["response_coverage"],0)
        self.assertEqual(metrics["per_technique"]["baseline"]["T1110"]["f1"],1)
        self.assertEqual(metrics["per_technique"]["validated_candidates"]["T1110"]["recall"],0)
        self.assertIsNone(metrics["per_technique"]["validated_candidates"]["T1059.004"]["f1"])

    def test_label_manifest_rejects_duplicates(self):
        path = self.root / "labels.json"
        labeled = [{"session_id":"lab","techniques":["T1110"]}]
        path.write_text(json.dumps(labeled), encoding="utf-8")
        self.assertEqual(llm.read_labels(path)[0], labeled)
        path.write_text(json.dumps(labeled * 2), encoding="utf-8")
        with self.assertRaises(ValueError):
            llm.read_labels(path)
