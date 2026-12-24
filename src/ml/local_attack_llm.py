"""Explicit, read-only local research analysis; not part of production detection."""
import argparse
from contextlib import closing
import hashlib
import http.client
import json
from pathlib import Path
import re
import sqlite3

from config import DEMO_MODE
from database import require_telemetry_only
from src.attack_mapping import CATALOG, RULESET_VERSION, SAMPLE_LIMIT, evaluate_attack_candidates
from src.ml.attack_stix import SHA256, strict_json, verify_catalog

PROMPT_VERSION = "honeynet-local-attack-v2"
MAX_MODEL_ATTEMPTS = 2
# No user-controlled URL, port, proxy, command, tools, raw payload or network fetch.
HOST, PORT = "127.0.0.1", 11434
MAX_RESPONSE_BYTES = 256 * 1024
MAX_MODEL_OUTPUT_BYTES = 8192
MAX_LABEL_BYTES = 256 * 1024
MAX_LABEL_SESSIONS = 200
MODEL_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,79}:[A-Za-z0-9][A-Za-z0-9._-]{0,79}\Z")
EVENT_TYPES = (
    "cowrie.session.connect", "cowrie.login.success", "cowrie.login.failed",
    "cowrie.command.input", "cowrie.command.failed", "cowrie.session.file_download",
    "cowrie.session.file_download.failed", "cowrie.session.file_upload",
)
RULE_EVENTS = {
    "T1110": ({"cowrie.login.failed"}, 5),
    "T1059.004": ({"cowrie.command.input", "cowrie.command.failed"}, 1),
    "T1105": ({"cowrie.session.file_download", "cowrie.session.file_download.failed"}, 1),
}
SCHEMA = {
    "type": "object", "additionalProperties": False, "required": ["candidates"],
    "properties": {"candidates": {"type": "array", "maxItems": len(CATALOG), "items": {
        "type": "object", "additionalProperties": False,
        "required": ["technique_id", "tactic_id", "evidence_ids"],
        "properties": {
            "technique_id": {"type": "string", "enum": list(CATALOG)},
            "tactic_id": {"type": "string", "enum": [entry[2] for entry in CATALOG.values()]},
            "evidence_ids": {"type": "array", "minItems": 1, "maxItems": 2 * SAMPLE_LIMIT,
                             "uniqueItems": True, "items": {"type": "integer", "minimum": 1}},
        },
    }}},
}


class ModelUnavailable(RuntimeError):
    pass


class InventoryMismatch(ModelUnavailable):
    """A fixed reason code, never a value from Ollama's response."""

    def __init__(self, reason):
        self.reason = reason
        super().__init__(reason)


class ProposalRejected(ValueError):
    """Stable, non-sensitive reason code for research reporting."""

    def __init__(self, reason):
        self.reason = reason
        super().__init__(reason)


def snapshot(db_path, session_id):
    """Use a read-only telemetry snapshot. Release DB before model inference."""
    if DEMO_MODE:
        raise ValueError("Local model analysis is disabled in demo mode")
    if not isinstance(session_id, str) or not session_id or session_id == "unknown" or len(session_id) > 256:
        raise ValueError("Invalid session identifier")
    path = Path(db_path).resolve(strict=True)
    with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True, timeout=5)) as conn:
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA query_only=ON")
        conn.execute("PRAGMA trusted_schema=OFF")
        require_telemetry_only(conn)
        conn.execute("BEGIN")
        if conn.execute("SELECT 1 FROM sessions WHERE session_id=?", (session_id,)).fetchone() is None:
            raise ValueError("Session not found")
        # Fetch at most five rows per known type, no identifying or free-text fields.
        rows = []
        for kind in EVENT_TYPES:
            rows.extend(conn.execute(
                """SELECT id,event_type FROM raw_events WHERE session_id=? AND event_type=?
                   ORDER BY id LIMIT ?""", (session_id, kind, SAMPLE_LIMIT)).fetchall())
        rows.sort(key=lambda row: row["id"])
        evidence = [{"evidence_id": i, "event_type": row["event_type"], "raw_event_id": row["id"]}
                    for i, row in enumerate(rows, 1)]
        baseline = evaluate_attack_candidates(conn, session_id)
    return evidence, baseline


def _request(method, path, body=None, *, timeout=60):
    """Only local HTTP; http.client does not follow redirects or use proxies."""
    if (method, path) not in (("GET", "/api/tags"), ("POST", "/api/generate")):
        raise ValueError("Unsupported model API operation")
    conn = http.client.HTTPConnection(HOST, PORT, timeout=timeout)
    try:
        conn.request(method, path, body=None if body is None else json.dumps(body).encode("utf-8"),
                     headers={"Content-Type": "application/json", "Accept": "application/json",
                              "Connection": "close"})
        response = conn.getresponse()
        if response.status != 200:
            raise ModelUnavailable("Local model API unavailable")
        raw = response.read(MAX_RESPONSE_BYTES + 1)
        if len(raw) > MAX_RESPONSE_BYTES:
            raise ModelUnavailable("Local model response exceeds limit")
        return strict_json(raw)
    except (OSError, http.client.HTTPException, ValueError):
        raise ModelUnavailable("Local model response unavailable or invalid") from None
    finally:
        conn.close()


def _verify_installed_model(model, expected_digest):
    if (not isinstance(model, str) or not MODEL_NAME.fullmatch(model) or "cloud" in model.lower()
            or not isinstance(expected_digest, str) or not SHA256.fullmatch(expected_digest)):
        raise ValueError("Explicit local model tag and trusted SHA-256 digest required")
    validate_inventory(_request("GET", "/api/tags"), model, expected_digest)


def validate_inventory(data, model, expected_digest):
    if not isinstance(data, dict) or not isinstance(data.get("models"), list):
        raise InventoryMismatch("invalid_inventory")
    if not data["models"]:
        raise InventoryMismatch("empty_inventory")
    rows = [m for m in data["models"] if isinstance(m, dict) and m.get("name") == model]
    if not rows:
        raise InventoryMismatch("missing_tag")
    if len(rows) != 1:
        raise InventoryMismatch("duplicate_tag")
    row = rows[0]
    if row.get("remote_model") or row.get("remote_host"):
        raise InventoryMismatch("remote_model")
    if row.get("digest") != expected_digest:
        raise InventoryMismatch("digest_mismatch")
    if type(row.get("size")) is not int or row["size"] <= 0:
        raise InventoryMismatch("invalid_size")


def model_proposals(model, digest, evidence, *, correction=False):
    if DEMO_MODE:
        raise ValueError("Local model analysis is disabled in demo mode")
    _verify_installed_model(model, digest)
    # Renumbered evidence only: internal DB IDs and session ID never leave the process.
    safe = [{"evidence_id": e["evidence_id"], "event_type": e["event_type"]} for e in evidence]
    prompt = {
        "catalog": [{"technique_id": k, "technique_name": v[0], "tactic_id": v[2]} for k, v in CATALOG.items()],
        "observations": safe,
    }
    response = _request("POST", "/api/generate", {
        "model": model, "stream": False, "think": False, "format": SCHEMA,
        "system": (
            "Classify only the supplied event types as ATT&CK behavioral candidates. "
            "Return the complete JSON candidate list; each candidate must cite distinct supplied evidence IDs. "
            "Use T1110/TA0006 ONLY for at least five cowrie.login.failed events. "
            "Use T1059.004/TA0002 ONLY for cowrie.command.input or cowrie.command.failed. "
            "Use T1105/TA0011 ONLY for cowrie.session.file_download or cowrie.session.file_download.failed. "
            "A cowrie.session.connect or cowrie.login.success is NOT shell input, download, or failed login evidence. "
            "An upload alone is NOT a download; four failed logins do NOT meet the five-failure rule. "
            "Check every cited event type against its technique. Omit any unsupported candidate entirely. "
            "Do not infer execution, other actions, compromise, actor identity or intent. "
            "Return an empty candidates array when there is no supported behavior. "
            + ("The previous response failed validation. Reconsider the original observations independently; "
               "return a complete corrected list, not a patch. Do not add unsupported claims."
               if correction else "")
        ),
        "prompt": json.dumps(prompt, sort_keys=True),
        "options": {"temperature": 0, "seed": 42, "num_predict": 512, "num_ctx": 4096},
    })
    _verify_installed_model(model, digest)
    if (not isinstance(response, dict) or response.get("done") is not True or response.get("model") != model
            or response.get("done_reason") != "stop" or not isinstance(response.get("response"), str)):
        raise ModelUnavailable("Incomplete or mismatched model response")
    output = response["response"]
    if len(output.encode("utf-8", errors="replace")) > MAX_MODEL_OUTPUT_BYTES:
        raise ProposalRejected("output_limit")
    try:
        return strict_json(output)
    except ValueError:
        raise ProposalRejected("malformed_json") from None


def validate_proposals(proposal, evidence, baseline):
    """Reject the entire response if any claim is unsupported or malformed."""
    if not isinstance(proposal, dict) or set(proposal) != {"candidates"}:
        raise ProposalRejected("invalid_response_shape")
    items = proposal["candidates"]
    if not isinstance(items, list) or len(items) > len(CATALOG):
        raise ProposalRejected("invalid_candidate_list")
    by_id = {e["evidence_id"]: e for e in evidence}
    supported = {item["technique_id"]: item for item in baseline}
    seen = set()
    accepted = []
    for item in items:
        if not isinstance(item, dict) or set(item) != {"technique_id", "tactic_id", "evidence_ids"}:
            raise ProposalRejected("invalid_candidate_shape")
        technique, tactic, ids = item["technique_id"], item["tactic_id"], item["evidence_ids"]
        if not isinstance(technique, str) or technique not in CATALOG:
            raise ProposalRejected("unknown_or_out_of_scope_technique")
        if technique in seen:
            raise ProposalRejected("duplicate_candidate")
        if tactic != CATALOG[technique][2]:
            raise ProposalRejected("tactic_mismatch")
        if technique not in supported:
            raise ProposalRejected("unsupported_technique")
        if (not isinstance(ids, list) or not 1 <= len(ids) <= 2 * SAMPLE_LIMIT
                or any(type(i) is not int or i not in by_id for i in ids) or len(set(ids)) != len(ids)):
            raise ProposalRejected("invalid_evidence_ids")
        kinds, minimum = RULE_EVENTS[technique]
        if len(ids) < minimum or any(by_id[i]["event_type"] not in kinds for i in ids):
            raise ProposalRejected("insufficient_or_irrelevant_evidence")
        seen.add(technique)
        # Canonical detector rationale is used, never arbitrary model-generated text.
        accepted.append({**supported[technique], "status": "validated_model_candidate",
                         "cited_evidence": [{"raw_event_id": by_id[i]["raw_event_id"],
                                             "event_type": by_id[i]["event_type"]} for i in sorted(ids)]})
    return accepted


def analyze_evidence(model, model_digest, evidence, baseline, *, proposer=None, validator=None):
    """One initial attempt and at most one whole-response correction.

    No baseline labels, raw rejection output or expected answers are sent back
    to the model. Transport/model availability failures are not retried.
    """
    proposer = model_proposals if proposer is None else proposer
    validator = validate_proposals if validator is None else validator
    report = {"baseline": baseline, "validated_candidates": [], "attempts": [],
              "status": "unavailable"}
    for index in range(MAX_MODEL_ATTEMPTS):
        try:
            proposal = proposer(model, model_digest, evidence,
                                       **({"correction": True} if index else {}))
            accepted = validator(proposal, evidence, baseline)
            report["validated_candidates"] = accepted
            report["status"] = "validated" if accepted else "abstained"
            report["attempts"].append({"status": report["status"]})
            break
        except ModelUnavailable:
            report["status"] = "unavailable"
            report["attempts"].append({"status": "unavailable", "reason": "transport_or_model_unavailable"})
            break
        except ValueError as exc:
            report["status"] = "rejected"
            reason = exc.reason if isinstance(exc, ProposalRejected) else "invalid_model_response"
            report["attempts"].append({"status": "rejected", "reason": reason})
    return report


def analyze_session(db_path, session_id, model, model_digest, catalog_digest):
    evidence, baseline = snapshot(db_path, session_id)
    report = {"ruleset_version": RULESET_VERSION, "prompt_version": PROMPT_VERSION,
              "model": model, "reported_model_digest": model_digest, "stix_sha256": catalog_digest,
              "evidence_sha256": hashlib.sha256(json.dumps(evidence, sort_keys=True).encode()).hexdigest(),
              "disclaimer": "Research candidates only; no confirmed compromise, intent, attribution or calibrated confidence."}
    report.update(analyze_evidence(model, model_digest, evidence, baseline))
    return report


def read_labels(path, *, catalog=CATALOG):
    with Path(path).open("rb") as handle:
        raw = handle.read(MAX_LABEL_BYTES + 1)
    if len(raw) > MAX_LABEL_BYTES:
        raise ValueError("Label manifest exceeds size limit")
    data = strict_json(raw)
    if not isinstance(data, list) or not 1 <= len(data) <= MAX_LABEL_SESSIONS:
        raise ValueError("Expected 1 to 200 labeled sessions")
    seen = set()
    for row in data:
        if not isinstance(row, dict) or set(row) != {"session_id", "techniques"}:
            raise ValueError("Invalid label record")
        session, labels = row["session_id"], row["techniques"]
        if (not isinstance(session, str) or not session or len(session) > 256 or session == "unknown"
                or session in seen or not isinstance(labels, list) or len(labels) > len(catalog)
                or any(not isinstance(t, str) or t not in catalog for t in labels)
                or len(set(labels)) != len(labels)):
            raise ValueError("Invalid or duplicate session label")
        seen.add(session)
    return data, hashlib.sha256(raw).hexdigest()


def score_reports(labels_and_reports, *, catalog=CATALOG):
    """Multi-label per-technique metrics; unavailable/rejected count as no prediction."""
    counts = {mode: {t: [0, 0, 0] for t in catalog} for mode in ("baseline", "validated_candidates")}
    statuses = {status: 0 for status in ("validated", "abstained", "rejected", "unavailable")}
    total = 0
    diagnostics = {"attempts": 0, "first_pass_rejected": 0, "retried_sessions": 0,
                   "retry_recovered": 0, "rejection_reasons": {}}
    for truth, report in labels_and_reports:
        total += 1
        statuses[report["status"]] += 1
        attempts = report.get("attempts", [])
        diagnostics["attempts"] += len(attempts)
        if attempts and attempts[0]["status"] == "rejected":
            diagnostics["first_pass_rejected"] += 1
        if len(attempts) > 1:
            diagnostics["retried_sessions"] += 1
            if report["status"] in ("validated", "abstained"):
                diagnostics["retry_recovered"] += 1
        for attempt in attempts:
            if attempt["status"] == "rejected":
                reason = attempt["reason"]
                diagnostics["rejection_reasons"][reason] = diagnostics["rejection_reasons"].get(reason, 0) + 1
        for mode, techniques in counts.items():
            predicted = {item["technique_id"] for item in report[mode]}
            for t, c in techniques.items():
                c[0] += int(t in truth and t in predicted)
                c[1] += int(t not in truth and t in predicted)
                c[2] += int(t in truth and t not in predicted)
    metrics = {}
    for mode, techniques in counts.items():
        metrics[mode] = {}
        for t, (tp, fp, fn) in techniques.items():
            metrics[mode][t] = {"tp": tp, "fp": fp, "fn": fn,
                "precision": tp / (tp + fp) if tp + fp else None,
                "recall": tp / (tp + fn) if tp + fn else None,
                "f1": 2 * tp / (2 * tp + fp + fn) if 2 * tp + fp + fn else None}
    return {"samples": total, "statuses": statuses, "per_technique": metrics,
            "response_coverage": (statuses["validated"] + statuses["abstained"]) / total if total else None,
            "candidate_coverage": statuses["validated"] / total if total else None,
            "attempt_diagnostics": diagnostics,
            "disclaimer": "Operator-supplied labels and independence are unverified; rejected/unavailable predictions count as empty. "
                          "The validator constrains predictions to baseline-supported evidence; this is not an independent accuracy claim."}


def main():
    parser = argparse.ArgumentParser(description="Explicit offline research analysis using a trusted local-only Ollama server.")
    parser.add_argument("--db-path", required=True, type=Path, help="Disposable telemetry-only database snapshot")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--session")
    mode.add_argument("--labels", type=Path, help="Independent JSON label manifest (maximum 200 sessions)")
    parser.add_argument("--model", required=True, help="Exact installed local tag including colon")
    parser.add_argument("--model-digest", required=True, help="Trusted full SHA-256 from local model inventory")
    parser.add_argument("--stix", required=True, type=Path)
    parser.add_argument("--stix-sha256", required=True)
    parser.add_argument("--confirm-local-only", action="store_true", required=True,
                        help="Confirm trusted loopback server with cloud disabled and isolated network")
    args = parser.parse_args()
    try:
        if DEMO_MODE:
            raise ValueError("Not available in demo mode")
        if (not MODEL_NAME.fullmatch(args.model) or "cloud" in args.model.lower()
                or not SHA256.fullmatch(args.model_digest)):
            raise ValueError("Explicit local model tag and digest required")
        digest = verify_catalog(args.stix, args.stix_sha256)
        if args.session is not None:
            result = analyze_session(args.db_path, args.session, args.model, args.model_digest, digest)
        else:
            labels, labels_digest = read_labels(args.labels)
            result = score_reports((set(row["techniques"]), analyze_session(
                args.db_path, row["session_id"], args.model, args.model_digest, digest)) for row in labels)
            result.update({"labels_sha256": labels_digest, "stix_sha256": digest, "model": args.model,
                           "reported_model_digest": args.model_digest, "prompt_version": PROMPT_VERSION,
                           "ruleset_version": RULESET_VERSION})
        print(json.dumps(result, indent=2, allow_nan=False))
    except (ValueError, OSError, sqlite3.Error, RuntimeError):
        parser.exit(2, "Research analysis refused: check inputs, catalog pin, local-only setting and telemetry snapshot.\n")


if __name__ == "__main__":
    main()
