"""Conservative, offline ATT&CK candidates derived from Cowrie event metadata.

The curated catalog is intentionally small. Mapping does not infer attacker
identity, real compromise, confirmed execution, or calibrated confidence.
"""
from contextlib import closing
from database import get_connection

RULESET_VERSION = "honeynet-attack-v1"
SAMPLE_LIMIT = 5
BRUTE_FORCE_MIN_FAILURES = 5

# Curated Enterprise ATT&CK IDs and tactic pairs, reviewed 2026-12-23.
CATALOG = {
    "T1110": ("Brute Force", "Credential Access", "TA0006"),
    "T1059.004": ("Unix Shell", "Execution", "TA0002"),
    "T1105": ("Ingress Tool Transfer", "Command and Control", "TA0011"),
}
ALERT_TECHNIQUES = {
    "brute_force": "T1110",
    "unauthorized_command": "T1059.004",
    "download_attempt": "T1105",
}


def _sample(conn, session_id, event_type):
    # The composite index bounds each lookup. Never select raw_payload, source
    # addresses, user-supplied event IDs, usernames, commands or credentials.
    rows = conn.execute(
        """SELECT id, event_type FROM raw_events
           WHERE session_id=? AND event_type=? ORDER BY id LIMIT ?""",
        (session_id, event_type, SAMPLE_LIMIT + 1),
    ).fetchall()
    return ([{"raw_event_id": row["id"], "event_type": row["event_type"]}
             for row in rows[:SAMPLE_LIMIT]], len(rows) > SAMPLE_LIMIT)


def _candidate(technique_id, evidence, additional, observation, rationale):
    name, tactic, tactic_id = CATALOG[technique_id]
    return {
        "technique_id": technique_id, "technique_name": name,
        "tactic": tactic, "tactic_id": tactic_id,
        "mapping_status": "candidate", "observation": observation,
        "rationale": rationale, "ruleset_version": RULESET_VERSION,
        "reference": "https://attack.mitre.org/techniques/" + technique_id.replace(".", "/") + "/",
        "evidence": sorted(evidence, key=lambda row: row["raw_event_id"]),
        "evidence_sample_truncated": additional,
    }


def evaluate_attack_candidates(conn, session_id):
    """Return up to three candidates with bounded, event-linked evidence."""
    if not session_id or session_id == "unknown":
        return []
    result = []
    failed, more = _sample(conn, session_id, "cowrie.login.failed")
    if len(failed) >= BRUTE_FORCE_MIN_FAILURES:
        result.append(_candidate(
            "T1110", failed, more, "repeated_login_failures",
            "At least five failed logins in this session; credential guessing is possible, "
            "but the specific brute-force method and intent are not established.",
        ))
    entered, entered_more = _sample(conn, session_id, "cowrie.command.input")
    rejected, rejected_more = _sample(conn, session_id, "cowrie.command.failed")
    if entered or rejected:
        result.append(_candidate(
            "T1059.004", entered + rejected, entered_more or rejected_more,
            "shell_command_observed",
            "Cowrie recorded input or rejection in its emulated command interpreter; "
            "actual execution on a real host is not established.",
        ))
    downloaded, downloaded_more = _sample(conn, session_id, "cowrie.session.file_download")
    attempted, attempted_more = _sample(conn, session_id, "cowrie.session.file_download.failed")
    if downloaded or attempted:
        result.append(_candidate(
            "T1105", downloaded + attempted, downloaded_more or attempted_more,
            "sensor_reported_download" if downloaded else "download_attempt_only",
            "Cowrie reported an inbound file download or failed download. "
            "This does not establish malware, execution or command-and-control activity.",
        ))
    return result


def session_attack_mapping(db_path, session_id):
    """Read a consistent, current evidence snapshot for the session inspector."""
    with closing(get_connection(db_path)) as conn:
        conn.execute("BEGIN")
        candidates = evaluate_attack_candidates(conn, session_id)
        return {"ruleset_version": RULESET_VERSION, "candidates": candidates,
                "scope": "retained_cowrie_events",
                "disclaimer": "Behavioral candidates, not confirmed attacks or attribution. "
                              "No candidate does not mean benign."}
