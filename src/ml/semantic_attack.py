"""Opt-in evidence abstraction for research. Never runs or transmits commands."""
from contextlib import closing
from copy import deepcopy
import json
from pathlib import Path
import re
import sqlite3

from config import DEMO_MODE
from database import require_telemetry_only
from src.attack_mapping import CATALOG, SAMPLE_LIMIT, evaluate_attack_candidates
from src.ml import local_attack_llm as llm
from src.ml.attack_stix import strict_json

RULESET_VERSION = "honeynet-semantic-v1"
PROMPT_VERSION = "honeynet-semantic-attack-v1"
SEMANTIC_CATALOG = {**CATALOG,
    "T1082": ("System Information Discovery", "Discovery", "TA0007"),
    "T1033": ("System Owner/User Discovery", "Discovery", "TA0007"),
    "T1083": ("File and Directory Discovery", "Discovery", "TA0007"),
}
FEATURE_TECHNIQUES = {
    "system_information_request": "T1082",
    "current_user_query": "T1033",
    "directory_listing_request": "T1083",
}
COMMAND_EVENTS = ("cowrie.command.input", "cowrie.command.failed")
MAX_COMMANDS = 32
MAX_PAYLOAD_CHARS = 8192
MAX_COMMAND_CHARS = 512

# Narrow, anchored forms only: no shell expansion, redirects, quoted text,
# pipelines, compound commands, arbitrary executable resolution or subprocesses.
SYSTEM_RE = re.compile(r"(?:uname(?: -[asrvmpnio]+)?|lscpu)\Z", re.ASCII)
USER_RE = re.compile(r"(?:whoami|id(?: -u|-un)?)\Z", re.ASCII)
LIST_RE = re.compile(r"ls(?: -[alhtrS]+)*(?: (?:\.|/|\./)[A-Za-z0-9_./-]*)?\Z", re.ASCII)


def abstract_command(command):
    """Return a fixed vocabulary token; nothing from the input is echoed."""
    if not isinstance(command, str) or len(command) > MAX_COMMAND_CHARS:
        return "unclassified"
    # Only ASCII space, no control characters/Unicode ambiguity or interpolation.
    if not command.isascii() or any(ord(c) < 32 or ord(c) == 127 for c in command):
        return "unclassified"
    normalized = " ".join(command.strip(" ").split(" "))
    normalized = " ".join(part for part in normalized.split(" ") if part)
    for pattern, feature in ((SYSTEM_RE, "system_information_request"),
                             (USER_RE, "current_user_query"),
                             (LIST_RE, "directory_listing_request")):
        if pattern.fullmatch(normalized):
            return feature
    return "unclassified"


def read_command(payload):
    if not isinstance(payload, str) or len(payload) > MAX_PAYLOAD_CHARS:
        return None
    try:
        obj = strict_json(payload)
    except ValueError:
        return None
    command = obj.get("input") if isinstance(obj, dict) else None
    return command if isinstance(command, str) and 0 < len(command.strip()) <= MAX_COMMAND_CHARS and len(command) <= MAX_COMMAND_CHARS else None


def open_snapshot(db_path):
    if DEMO_MODE:
        raise ValueError("Semantic research disabled in demo mode")
    path = Path(db_path).resolve(strict=True)
    conn = sqlite3.connect(path.as_uri() + "?mode=ro", uri=True, timeout=5)
    try:
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA query_only=ON")
        conn.execute("PRAGMA trusted_schema=OFF")
        require_telemetry_only(conn)
        return conn
    except BaseException:
        conn.close()
        raise


def collect(conn, session_id):
    """One read transaction; bounded metadata plus local command abstraction."""
    if not isinstance(session_id, str) or not session_id or session_id == "unknown" or len(session_id) > 256:
        raise ValueError("Invalid session identifier")
    if conn.execute("SELECT 1 FROM sessions WHERE session_id=?", (session_id,)).fetchone() is None:
        raise ValueError("Session not found")
    rows = []
    truncated = False
    for kind in llm.EVENT_TYPES:
        if kind in COMMAND_EVENTS:
            continue
        batch = conn.execute("""SELECT id,event_type FROM raw_events WHERE session_id=?
                               AND event_type=? ORDER BY id LIMIT ?""",
                             (session_id, kind, SAMPLE_LIMIT + 1)).fetchall()
        truncated |= len(batch) > SAMPLE_LIMIT
        rows.extend((r["id"], r["event_type"], "not_command") for r in batch[:SAMPLE_LIMIT])
    # Bounded per-type indexed lookups, then retain earliest command IDs.
    commands = []
    for kind in COMMAND_EVENTS:
        batch = conn.execute("""SELECT id,event_type,CASE WHEN length(raw_payload)<=?
                    THEN raw_payload ELSE NULL END AS payload FROM raw_events
                    WHERE session_id=? AND event_type=? ORDER BY id LIMIT ?""",
                    (MAX_PAYLOAD_CHARS, session_id, kind, MAX_COMMANDS + 1)).fetchall()
        commands.extend(batch)
    commands.sort(key=lambda r: r["id"])
    truncated |= len(commands) > MAX_COMMANDS
    for row in commands[:MAX_COMMANDS]:
        rows.append((row["id"], row["event_type"], abstract_command(read_command(row["payload"]))))
    rows.sort()
    evidence = [{"evidence_id": i, "raw_event_id": row[0], "event_type": row[1],
                 "feature": row[2]} for i, row in enumerate(rows, 1)]
    return evidence, truncated


def _candidate(t, relevant):
    name, tactic, tactic_id = SEMANTIC_CATALOG[t]
    return {"technique_id": t, "technique_name": name, "tactic": tactic, "tactic_id": tactic_id,
            "mapping_status": "candidate", "ruleset_version": RULESET_VERSION,
            "observation": "semantic_command_request",
            "rationale": "Recognized simple command form suggests a discovery request in the emulated shell; "
                         "does not establish actual execution, success or adversarial intent.",
            "reference": "https://attack.mitre.org/techniques/" + t + "/",
            "evidence": [{"raw_event_id": e["raw_event_id"], "event_type": e["event_type"],
                          "feature": e["feature"]} for e in relevant[:SAMPLE_LIMIT]],
            "evidence_sample_truncated": len(relevant) > SAMPLE_LIMIT}


def snapshot(db_path, session_id):
    with closing(open_snapshot(db_path)) as conn:
        conn.execute("BEGIN")
        evidence, truncated = collect(conn, session_id)
        original = evaluate_attack_candidates(conn, session_id)
        contextual = list(original)
        for feature, technique in FEATURE_TECHNIQUES.items():
            relevant = [e for e in evidence if e["feature"] == feature and e["event_type"] in COMMAND_EVENTS]
            if relevant:
                contextual.append(_candidate(technique, relevant))
    return evidence, contextual, original, truncated


def validate_proposals(proposal, evidence, baseline):
    # Same all-or-nothing gate as the older protocol, plus feature-specific
    # checks for the three new technique candidates.
    if not isinstance(proposal, dict) or set(proposal) != {"candidates"}:
        raise llm.ProposalRejected("invalid_response_shape")
    items = proposal["candidates"]
    if not isinstance(items, list) or len(items) > len(SEMANTIC_CATALOG):
        raise llm.ProposalRejected("invalid_candidate_list")
    by_id = {e["evidence_id"]: e for e in evidence}
    supported = {m["technique_id"]: m for m in baseline}
    seen = set()
    accepted = []
    for item in items:
        if not isinstance(item, dict) or set(item) != {"technique_id", "tactic_id", "evidence_ids"}:
            raise llm.ProposalRejected("invalid_candidate_shape")
        t, tactic, ids = item["technique_id"], item["tactic_id"], item["evidence_ids"]
        if not isinstance(t, str) or t not in SEMANTIC_CATALOG:
            raise llm.ProposalRejected("unknown_or_out_of_scope_technique")
        if t in seen:
            raise llm.ProposalRejected("duplicate_candidate")
        if tactic != SEMANTIC_CATALOG[t][2]:
            raise llm.ProposalRejected("tactic_mismatch")
        if t not in supported:
            raise llm.ProposalRejected("unsupported_technique")
        if (not isinstance(ids, list) or not 1 <= len(ids) <= 2 * SAMPLE_LIMIT or
                any(type(i) is not int or i not in by_id for i in ids) or len(set(ids)) != len(ids)):
            raise llm.ProposalRejected("invalid_evidence_ids")
        cited = [by_id[i] for i in sorted(ids)]
        if t in llm.RULE_EVENTS:
            kinds, minimum = llm.RULE_EVENTS[t]
            valid = len(cited) >= minimum and all(e["event_type"] in kinds for e in cited)
        else:
            valid = all(e["event_type"] in COMMAND_EVENTS and FEATURE_TECHNIQUES.get(e["feature"]) == t
                        for e in cited)
        if not valid:
            raise llm.ProposalRejected("insufficient_or_irrelevant_evidence")
        seen.add(t)
        accepted.append({**supported[t], "status": "validated_model_candidate",
                         "cited_evidence": [{k: e[k] for k in ("raw_event_id", "event_type", "feature")} for e in cited]})
    return accepted


def model_proposals(model, digest, evidence, *, correction=False):
    if DEMO_MODE:
        raise ValueError("Semantic research disabled in demo mode")
    llm._verify_installed_model(model, digest)
    schema = deepcopy(llm.SCHEMA)
    array = schema["properties"]["candidates"]
    array["maxItems"] = len(SEMANTIC_CATALOG)
    array["items"]["properties"]["technique_id"]["enum"] = list(SEMANTIC_CATALOG)
    array["items"]["properties"]["tactic_id"]["enum"] = sorted({v[2] for v in SEMANTIC_CATALOG.values()})
    safe = [{k: e[k] for k in ("evidence_id", "event_type", "feature")} for e in evidence]
    # Defensive check even for direct helper callers. No raw IDs, untrusted
    # keys, command text, free-form features, or external endpoint allowed.
    if len(safe) > MAX_COMMANDS + len(llm.EVENT_TYPES) * SAMPLE_LIMIT or any(
            type(e["evidence_id"]) is not int or e["evidence_id"] < 1 or
            e["event_type"] not in llm.EVENT_TYPES or
            e["feature"] not in {*FEATURE_TECHNIQUES, "unclassified", "not_command"}
            for e in safe):
        raise llm.ProposalRejected("invalid_local_evidence")
    prompt = {"catalog": [{"technique_id": t, "technique_name": v[0], "tactic_id": v[2]}
                for t, v in SEMANTIC_CATALOG.items()], "observations": safe}
    response = llm._request("POST", "/api/generate", {
        "model": model, "stream": False, "think": False, "format": schema,
        "system": ("Return only supported candidate techniques with exact evidence IDs. "
                   "T1110: five distinct failed logins; T1059.004: command input or failure; "
                   "T1105: download or failed download. Connection, successful login and upload alone "
                   "do not imply these techniques. T1082 requires system_information_request; "
                   "T1033 requires current_user_query; T1083 requires directory_listing_request. "
                   "Discovery labels require corresponding command event and matching feature. "
                   "Unclassified inputs do not establish discovery or persistence. No execution, "
                   "compromise, intent or attribution claims. Return an empty list if unsupported."
                   + (" Previous response failed validation; reconsider all evidence and return complete corrected JSON."
                      if correction else "")),
        "prompt": json.dumps(prompt, sort_keys=True),
        "options": {"temperature": 0, "seed": 42, "num_predict": 768, "num_ctx": 4096},
    })
    llm._verify_installed_model(model, digest)
    if (not isinstance(response, dict) or response.get("done") is not True or
            response.get("model") != model or response.get("done_reason") != "stop" or
            not isinstance(response.get("response"), str)):
        raise llm.ModelUnavailable("Incomplete or mismatched model response")
    if len(response["response"].encode("utf-8", errors="replace")) > llm.MAX_MODEL_OUTPUT_BYTES:
        raise llm.ProposalRejected("output_limit")
    try:
        return strict_json(response["response"])
    except ValueError:
        raise llm.ProposalRejected("malformed_json") from None
