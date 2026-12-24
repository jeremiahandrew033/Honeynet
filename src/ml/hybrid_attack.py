"""Opt-in local research review. Rules remain authoritative candidate evidence.

The model selects from numbered, evidence-backed options, never arbitrary
techniques, tactics, evidence, or generated explanations. No runtime alerts
or session records are changed.
"""
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
import json
from threading import BoundedSemaphore
import time

from config import DEMO_MODE
from src.ml import local_attack_llm as llm
from src.ml import semantic_attack as sem
from src.ml.attack_stix import SHA256, strict_json, verify_catalog

PROMPT_VERSION = "honeynet-hybrid-attack-v1"
SKIPPED = "skipped_no_supported_candidates"
DISCLAIMER = ("Review selections are restricted to deterministic support. "
              "Evidence is selected by local rules, not independently cited by the model. "
              "No candidate confirms compromise, malicious intent, attribution or confidence.")


def _options(evidence, baseline):
    """Create bounded options from trusted local snapshot; no arbitrary text."""
    limit = sem.MAX_COMMANDS + len(llm.EVENT_TYPES) * sem.SAMPLE_LIMIT
    if (len(evidence) > limit or any(
            type(e["evidence_id"]) is not int or e["evidence_id"] != i
            or e["event_type"] not in llm.EVENT_TYPES
            or e["feature"] not in {*sem.FEATURE_TECHNIQUES, "unclassified", "not_command"}
            for i, e in enumerate(evidence, 1))):
        raise llm.ProposalRejected("invalid_local_evidence")
    supported = {m["technique_id"] for m in baseline}
    if len(supported) != len(baseline) or not supported <= set(sem.SEMANTIC_CATALOG):
        raise llm.ProposalRejected("invalid_local_support")
    options = []
    for t, (name, _, tactic_id) in sem.SEMANTIC_CATALOG.items():
        if t not in supported:
            continue
        if t in llm.RULE_EVENTS:
            kinds, minimum = llm.RULE_EVENTS[t]
            matching = [e for e in evidence if e["event_type"] in kinds]
        else:
            minimum = 1
            matching = [e for e in evidence if e["event_type"] in sem.COMMAND_EVENTS
                        and sem.FEATURE_TECHNIQUES.get(e["feature"]) == t]
        if len(matching) < minimum:
            # A rule candidate may still exist outside a bounded sample; do
            # not let the model review it without sufficient sampled evidence.
            continue
        ids = [e["evidence_id"] for e in matching[:2 * sem.SAMPLE_LIMIT]]
        options.append({"option_id": len(options) + 1, "technique_id": t,
                        "technique_name": name, "tactic_id": tactic_id, "evidence_ids": ids})
    # A canonical list still must satisfy the unchanged semantic gate.
    sem.validate_proposals({"candidates": [_proposal(o) for o in options]}, evidence, baseline)
    return options


def _proposal(option):
    return {k: option[k] for k in ("technique_id", "tactic_id", "evidence_ids")}


def _translate(selection, options):
    """Reject the entire selection when any option is invalid."""
    if not isinstance(selection, dict) or set(selection) != {"selected_option_ids"}:
        raise llm.ProposalRejected("invalid_selection_shape")
    ids = selection["selected_option_ids"]
    by_id = {o["option_id"]: o for o in options}
    if (not isinstance(ids, list) or len(ids) > len(options)
            or any(type(i) is not int or i not in by_id for i in ids)
            or len(set(ids)) != len(ids)):
        raise llm.ProposalRejected("invalid_option_ids")
    return {"candidates": [_proposal(by_id[i]) for i in sorted(ids)]}


def _model_proposals(model, digest, evidence, baseline, *, correction=False):
    if DEMO_MODE:
        raise ValueError("Hybrid research disabled in demo mode")
    options = _options(evidence, baseline)
    if not options:
        raise llm.ProposalRejected("no_supported_options")
    llm._verify_installed_model(model, digest)
    allowed = [o["option_id"] for o in options]
    schema = {"type": "object", "additionalProperties": False,
              "required": ["selected_option_ids"], "properties": {
                  "selected_option_ids": {"type": "array", "maxItems": len(allowed),
                                          "uniqueItems": True,
                                          "items": {"type": "integer", "enum": allowed}}}}
    safe = [{k: e[k] for k in ("evidence_id", "event_type", "feature")} for e in evidence]
    response = llm._request("POST", "/api/generate", {
        "model": model, "stream": False, "think": False, "format": schema,
        "system": (
            "Review the numbered behavioral options already supported by local evidence rules. "
            "Select every option whose supplied abstract observations support the described behavior. "
            "These are candidate requests or attempts, not evidence of successful execution, compromise, "
            "attacker identity or malicious intent. Do not require proof of intent to retain a behavioral candidate. "
            "Use only the numeric option IDs, once each; return an empty array if none are appropriate. "
            "Do not invent techniques, tactics, evidence IDs or explanations."
            + (" Previous selection was invalid; return a complete new selection using only offered IDs."
               if correction else "")),
        "prompt": json.dumps({"options": options, "observations": safe}, sort_keys=True),
        "options": {"temperature": 0, "seed": 42, "num_predict": 128, "num_ctx": 4096},
    })
    llm._verify_installed_model(model, digest)
    if (not isinstance(response, dict) or response.get("done") is not True
            or response.get("model") != model or response.get("done_reason") != "stop"
            or not isinstance(response.get("response"), str)):
        raise llm.ModelUnavailable("Incomplete or mismatched model response")
    raw = response["response"]
    if len(raw.encode("utf-8", errors="replace")) > llm.MAX_MODEL_OUTPUT_BYTES:
        raise llm.ProposalRejected("output_limit")
    try:
        selection = strict_json(raw)
    except ValueError:
        raise llm.ProposalRejected("malformed_json") from None
    return _translate(selection, options)


def findings(baseline, reviewed=()):
    """Stable, dashboard-ready provenance; never remove or add rule findings."""
    accepted = {m["technique_id"] for m in reviewed}
    return [{"technique_id": m["technique_id"],
             "provenance": "rule_and_model_supported" if m["technique_id"] in accepted else "rule_supported"}
            for m in baseline]


def _review(model, digest, evidence, baseline):
    before = time.perf_counter_ns()
    options = _options(evidence, baseline)
    if not options:
        return {"baseline": baseline, "validated_candidates": [], "attempts": [],
                "status": SKIPPED, "model_ms": None}
    report = llm.analyze_evidence(
        model, digest, evidence, baseline,
        proposer=lambda m, d, e, **kw: _model_proposals(m, d, e, baseline, **kw),
        validator=sem.validate_proposals)
    for candidate in report["validated_candidates"]:
        candidate["cited_evidence_origin"] = "locally_selected_rule_evidence"
    if report["status"] in ("validated", "abstained"):
        # A rule can match outside the sample. Only these IDs were offered.
        report["offered"] = [option["technique_id"] for option in options]
    report["model_ms"] = (time.perf_counter_ns() - before) / 1_000_000
    return report


class ReviewWorker:
    """Explicit research-only worker; at most one outstanding job.

    submit returns a Future without blocking on the model. The caller can
    immediately use findings(baseline) and later consume the review result.
    No DB connections, raw payloads, labels, background daemons or queue growth.
    """
    def __init__(self, model, digest, *, stix, stix_sha256, confirm_local_only=False):
        if DEMO_MODE or not confirm_local_only:
            raise ValueError("Explicit local-only research confirmation required")
        if (not isinstance(model, str) or not llm.MODEL_NAME.fullmatch(model)
                or "cloud" in model.lower() or not isinstance(digest, str) or not SHA256.fullmatch(digest)):
            raise ValueError("Explicit local model tag and digest required")
        self.stix_sha256 = verify_catalog(stix, stix_sha256, catalog=sem.SEMANTIC_CATALOG)
        self._model, self._digest = model, digest
        self._slot = BoundedSemaphore(1)
        self._pool = ThreadPoolExecutor(max_workers=1, thread_name_prefix="honeynet-local-review")

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self._pool.shutdown(wait=True, cancel_futures=True)

    def submit(self, evidence, baseline):
        if not self._slot.acquire(blocking=False):
            raise RuntimeError("Local review worker is busy")
        try:
            # Freeze caller-owned bounded snapshot before handing off.
            e, b = deepcopy(evidence), deepcopy(baseline)
            _options(e, b)
            future = self._pool.submit(self._run, e, b)
        except BaseException:
            self._slot.release()
            raise
        future.add_done_callback(lambda f: self._slot.release() if f.cancelled() else None)
        return future

    def _run(self, evidence, baseline):
        try:
            return _review(self._model, self._digest, evidence, baseline)
        finally:
            self._slot.release()
