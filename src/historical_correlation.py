"""Phase 15 — Persistent Historical Session Memory & Behavioral Similarity Engine.

Similarity measures behavioral resemblance (0-100), never the probability of
shared attacker identity. Never uses source IP equality as identity evidence.
"""

from __future__ import annotations

from contextlib import closing
from datetime import datetime, timezone
import json
import math
from pathlib import Path
import sqlite3
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple, Union

from config import DB_PATH, DEMO_MODE
from database import get_connection, init_db
from src.attack_mapping import evaluate_attack_candidates
from src.dashboard_data import get_session_client_metadata
from src.ml import local_attack_llm as llm
from src.ml.semantic_attack import abstract_command, read_command

PROFILE_VERSION = 1
MAX_CANDIDATE_SCAN = 200
TOP_K_SIMILAR = 5

# Documented feature weights (sum = 100.0; renormalized if optional SSH client metadata is absent)
FEATURE_WEIGHTS: Dict[str, float] = {
    "techniques": 25.0,
    "command_categories": 20.0,
    "event_sequence": 15.0,
    "auth": 15.0,
    "file_interactions": 10.0,
    "duration": 5.0,
    "timing": 5.0,
    "ssh_client": 5.0,
}


def _parse_hour_utc(ts: Optional[str]) -> Optional[int]:
    if not ts:
        return None
    try:
        clean = ts.replace("Z", "+00:00")
        dt = datetime.fromisoformat(clean)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        else:
            dt = dt.astimezone(timezone.utc)
        return dt.hour
    except (ValueError, TypeError):
        return None


def _collapse_event_sequence(event_types: Sequence[str]) -> List[str]:
    collapsed: List[str] = []
    for ev in event_types:
        short = ev.removeprefix("cowrie.")
        if not collapsed or collapsed[-1] != short:
            collapsed.append(short)
    return collapsed[:32]


def build_behavior_profile(
    conn: sqlite3.Connection,
    session_id: str,
    *,
    db_path: Optional[Union[str, Path]] = None,
) -> Optional[Dict[str, Any]]:
    """Build a deterministic, sanitized behavioral profile for one session."""
    sess_row = conn.execute(
        """
        SELECT session_id, start_time, end_time, status, duration_sec,
               login_attempts, login_successes, commands_count, downloads_count,
               has_root_attempt, has_recon_command, has_suspicious_tool
        FROM sessions WHERE session_id = ?;
        """,
        (session_id,),
    ).fetchone()
    if sess_row is None:
        return None
    sess = dict(sess_row)

    ev_rows = conn.execute(
        """
        SELECT id, event_type,
               CASE WHEN length(raw_payload) <= 8192 THEN raw_payload ELSE NULL END AS raw_payload
        FROM raw_events
        WHERE session_id = ?
        ORDER BY timestamp ASC, id ASC
        LIMIT 200;
        """,
        (session_id,),
    ).fetchall()

    event_types = [r["event_type"] for r in ev_rows]
    evidence_ids = [int(r["id"]) for r in ev_rows[:12]]
    cmd_categories = sorted({
        abstract_command(read_command(r["raw_payload"]))
        for r in ev_rows
        if r["event_type"] in ("cowrie.command.input", "cowrie.command.failed") and r["raw_payload"]
    })
    techniques = sorted({c["technique_id"] for c in evaluate_attack_candidates(conn, session_id)})
    client_meta = get_session_client_metadata(session_id, db_path=db_path)

    login_attempts = int(sess.get("login_attempts") or 0)
    commands_count = int(sess.get("commands_count") or 0)
    file_total = (
        int(client_meta.get("file_downloads", 0))
        + int(client_meta.get("file_download_failures", 0))
        + int(client_meta.get("file_uploads", 0))
    )
    has_sufficient_evidence = (
        login_attempts > 0 or commands_count > 0 or file_total > 0 or len(techniques) > 0
    )

    return {
        "session_id": session_id,
        "profile_version": PROFILE_VERSION,
        "start_time": sess.get("start_time"),
        "status": sess.get("status") or "unknown",
        "insufficient_evidence": not has_sufficient_evidence,
        "auth": {
            "attempts": login_attempts,
            "successes": int(sess.get("login_successes") or 0),
            "has_root_attempt": int(sess.get("has_root_attempt") or 0),
        },
        "event_sequence": _collapse_event_sequence(event_types),
        "command_categories": cmd_categories,
        "techniques": techniques,
        "file_interactions": {
            "downloads": int(client_meta.get("file_downloads", 0)),
            "download_failures": int(client_meta.get("file_download_failures", 0)),
            "uploads": int(client_meta.get("file_uploads", 0)),
        },
        "duration_sec": round(float(sess.get("duration_sec") or 0.0), 3),
        "activity_hour_utc": _parse_hour_utc(sess.get("start_time")),
        "ssh_client": {
            "version": client_meta.get("client_version"),
            "hassh": client_meta.get("hassh"),
        },
        "evidence_ids": evidence_ids,
    }


def sync_behavior_profiles(
    db_path: Optional[Union[str, Path]] = None,
    target_session_ids: Optional[Iterable[str]] = None,
) -> int:
    """Incrementally compute and persist behavioral profiles (idempotent)."""
    target_db = Path(db_path) if db_path is not None else DB_PATH
    init_db(target_db)
    updated = 0
    with closing(get_connection(target_db)) as conn:
        if target_session_ids is not None:
            sids = list(dict.fromkeys(s for s in target_session_ids if s and s != "unknown"))
        else:
            sids = [
                r[0]
                for r in conn.execute(
                    """
                    SELECT s.session_id FROM sessions s
                    LEFT JOIN session_behavior_profiles p ON p.session_id = s.session_id
                    WHERE p.session_id IS NULL
                       OR p.profile_version != ?
                       OR p.updated_at < s.updated_at;
                    """,
                    (PROFILE_VERSION,),
                ).fetchall()
            ]
        if not sids:
            return 0
        with conn:
            for sid in sids:
                profile = build_behavior_profile(conn, sid, db_path=target_db)
                if profile is None:
                    continue
                conn.execute(
                    """
                    INSERT INTO session_behavior_profiles(session_id, profile_version, summary_json, updated_at)
                    VALUES (?, ?, ?, datetime('now', 'utc'))
                    ON CONFLICT(session_id) DO UPDATE SET
                        profile_version = excluded.profile_version,
                        summary_json = excluded.summary_json,
                        updated_at = excluded.updated_at;
                    """,
                    (sid, PROFILE_VERSION, json.dumps(profile, sort_keys=True)),
                )
                updated += 1
    return updated


def _jaccard(a: Sequence[str], b: Sequence[str]) -> float:
    sa, sb = set(a), set(b)
    if not sa and not sb:
        return 1.0
    if not sa or not sb:
        return 0.0
    return len(sa & sb) / len(sa | sb)


def _bigram_similarity(a: Sequence[str], b: Sequence[str]) -> float:
    if len(a) < 2 or len(b) < 2:
        return _jaccard(a, b)
    ba = {(a[i], a[i + 1]) for i in range(len(a) - 1)}
    bb = {(b[i], b[i + 1]) for i in range(len(b) - 1)}
    return len(ba & bb) / len(ba | bb)


def score_similarity(target: Dict[str, Any], candidate: Dict[str, Any]) -> Tuple[int, List[str], List[str]]:
    """Compute explainable 0-100 behavioral similarity score + matching/differing features."""
    weighted_sum = 0.0
    weight_total = 0.0
    matching: List[str] = []
    differences: List[str] = []

    # 1. MITRE ATT&CK techniques
    t_tech, c_tech = target["techniques"], candidate["techniques"]
    if t_tech or c_tech:
        s_tech = _jaccard(t_tech, c_tech)
        weighted_sum += FEATURE_WEIGHTS["techniques"] * s_tech
        weight_total += FEATURE_WEIGHTS["techniques"]
        shared = sorted(set(t_tech) & set(c_tech))
        if shared:
            matching.append(f"Shared ATT&CK techniques: {', '.join(shared)}")
        elif set(t_tech) != set(c_tech):
            differences.append("Different MITRE ATT&CK technique sets")

    # 2. Command categories
    t_cmd, c_cmd = target["command_categories"], candidate["command_categories"]
    if t_cmd or c_cmd:
        s_cmd = _jaccard(t_cmd, c_cmd)
        weighted_sum += FEATURE_WEIGHTS["command_categories"] * s_cmd
        weight_total += FEATURE_WEIGHTS["command_categories"]
        shared_cmd = sorted(set(t_cmd) & set(c_cmd))
        if shared_cmd:
            matching.append(f"Shared command categories: {', '.join(shared_cmd)}")
        elif set(t_cmd) != set(c_cmd):
            differences.append("Different command categories")

    # 3. Normalized event sequence
    s_seq = _bigram_similarity(target["event_sequence"], candidate["event_sequence"])
    weighted_sum += FEATURE_WEIGHTS["event_sequence"] * s_seq
    weight_total += FEATURE_WEIGHTS["event_sequence"]
    if s_seq >= 0.7:
        matching.append("Similar normalized event sequence")
    elif s_seq < 0.3:
        differences.append("Divergent event sequence")

    # 4. Authentication behavior
    ta, ca = target["auth"], candidate["auth"]
    root_match = 1.0 if ta["has_root_attempt"] == ca["has_root_attempt"] else 0.0
    succ_match = 1.0 if (ta["successes"] > 0) == (ca["successes"] > 0) else 0.0
    att_sim = 1.0 - min(1.0, abs(ta["attempts"] - ca["attempts"]) / max(5.0, ta["attempts"], ca["attempts"]))
    s_auth = (root_match + succ_match + att_sim) / 3.0
    weighted_sum += FEATURE_WEIGHTS["auth"] * s_auth
    weight_total += FEATURE_WEIGHTS["auth"]
    if s_auth >= 0.8:
        matching.append("Matching authentication pattern")
    elif s_auth < 0.4:
        differences.append("Different authentication outcome/volume")

    # 5. File interactions
    tf, cf = target["file_interactions"], candidate["file_interactions"]
    t_ftot = tf["downloads"] + tf["download_failures"] + tf["uploads"]
    c_ftot = cf["downloads"] + cf["download_failures"] + cf["uploads"]
    if t_ftot > 0 or c_ftot > 0:
        s_file = 1.0 if (tf["downloads"] > 0) == (cf["downloads"] > 0) and (tf["uploads"] > 0) == (cf["uploads"] > 0) else 0.25
        weighted_sum += FEATURE_WEIGHTS["file_interactions"] * s_file
        weight_total += FEATURE_WEIGHTS["file_interactions"]
        if s_file >= 0.9:
            matching.append("Matching file transfer behavior")
        else:
            differences.append("Different file transfer behavior")

    # 6. Duration proximity
    td, cd = max(0.1, float(target["duration_sec"])), max(0.1, float(candidate["duration_sec"]))
    s_dur = 1.0 - min(1.0, abs(math.log10(td) - math.log10(cd)) / 2.0)
    weighted_sum += FEATURE_WEIGHTS["duration"] * s_dur
    weight_total += FEATURE_WEIGHTS["duration"]

    # 7. Activity timing (UTC hour circular distance)
    th, ch = target.get("activity_hour_utc"), candidate.get("activity_hour_utc")
    if th is not None and ch is not None:
        diff = abs(th - ch)
        circ = min(diff, 24 - diff)
        s_time = max(0.0, 1.0 - circ / 12.0)
        weighted_sum += FEATURE_WEIGHTS["timing"] * s_time
        weight_total += FEATURE_WEIGHTS["timing"]

    # 8. SSH client characteristics (only scored when both sessions recorded it)
    ts, cs = target["ssh_client"], candidate["ssh_client"]
    if ts.get("hassh") and cs.get("hassh"):
        s_ssh = 1.0 if ts["hassh"] == cs["hassh"] else (0.5 if ts.get("version") == cs.get("version") else 0.0)
        weighted_sum += FEATURE_WEIGHTS["ssh_client"] * s_ssh
        weight_total += FEATURE_WEIGHTS["ssh_client"]
        if ts["hassh"] == cs["hassh"]:
            matching.append(f"Matching HASSH ({ts['hassh'][:12]}…)")
        else:
            differences.append("Different SSH client HASSH")

    score = int(round((weighted_sum / weight_total) * 100.0)) if weight_total > 0 else 0
    return max(0, min(100, score)), matching, differences


def get_historical_correlation(
    db_path: Optional[Union[str, Path]],
    session_id: str,
) -> Dict[str, Any]:
    """Retrieve top 5 behaviorally similar previous sessions for `session_id`."""
    target_db = Path(db_path) if db_path is not None else DB_PATH
    sync_behavior_profiles(target_db)

    with closing(get_connection(target_db)) as conn:
        row = conn.execute(
            "SELECT summary_json FROM session_behavior_profiles WHERE session_id = ?;",
            (session_id,),
        ).fetchone()
        if row is None:
            return {
                "session_id": session_id,
                "status": "not_found",
                "similar_sessions": [],
                "disclaimer": "Behavioral resemblance only; never indicates shared attacker identity.",
            }
        target = json.loads(row["summary_json"])
        if target.get("insufficient_evidence"):
            return {
                "session_id": session_id,
                "status": "insufficient_evidence",
                "target_profile": target,
                "similar_sessions": [],
                "disclaimer": "Insufficient behavioral evidence (no auth, command, or file activity) for correlation.",
            }

        target_ts = target.get("start_time")
        if target_ts:
            cand_rows = conn.execute(
                """
                SELECT p.session_id, p.summary_json
                FROM session_behavior_profiles p
                JOIN sessions s ON s.session_id = p.session_id
                WHERE p.session_id != ? AND (s.start_time IS NULL OR s.start_time <= ?)
                ORDER BY s.start_time DESC
                LIMIT ?;
                """,
                (session_id, target_ts, MAX_CANDIDATE_SCAN),
            ).fetchall()
        else:
            cand_rows = conn.execute(
                """
                SELECT p.session_id, p.summary_json
                FROM session_behavior_profiles p
                JOIN sessions s ON s.session_id = p.session_id
                WHERE p.session_id != ?
                ORDER BY s.start_time DESC
                LIMIT ?;
                """,
                (session_id, MAX_CANDIDATE_SCAN),
            ).fetchall()

        scored: List[Dict[str, Any]] = []
        for crow in cand_rows:
            cand = json.loads(crow["summary_json"])
            if cand.get("insufficient_evidence"):
                continue
            score, matching, differences = score_similarity(target, cand)
            alerts = [
                {"id": a["id"], "alert_type": a["alert_type"], "severity": a["severity"]}
                for a in conn.execute(
                    "SELECT id, alert_type, severity FROM alerts WHERE session_id = ? ORDER BY id ASC LIMIT 5;",
                    (cand["session_id"],),
                ).fetchall()
            ]
            scored.append({
                "session_id": cand["session_id"],
                "similarity_score": score,
                "start_time": cand.get("start_time"),
                "status": cand.get("status"),
                "matching_features": matching,
                "differences": differences,
                "alerts": alerts,
                "evidence_ids": cand.get("evidence_ids", []),
                "techniques": cand.get("techniques", []),
            })

        scored.sort(key=lambda x: (-x["similarity_score"], str(x.get("start_time") or "")), reverse=False)
        return {
            "session_id": session_id,
            "status": "ok" if scored else "empty",
            "target_profile": target,
            "similar_sessions": scored[:TOP_K_SIMILAR],
            "disclaimer": "Similarity measures behavioral resemblance only, never shared attacker identity.",
        }


def explain_correlation_with_ai(
    db_path: Optional[Union[str, Path]],
    session_id: str,
    config: Optional[Tuple[str, str, str, str]],
) -> Dict[str, Any]:
    """Optional on-demand local Qwen/Ollama explanation of retrieved similarities."""
    corr = get_historical_correlation(db_path, session_id)
    if DEMO_MODE or not config:
        return {"status": "disabled", "explanation": None, "referenced_sessions": []}
    if corr["status"] != "ok" or not corr["similar_sessions"]:
        return {"status": "skipped", "explanation": None, "referenced_sessions": []}

    model, digest, _, _ = config
    allowed_ids = [s["session_id"] for s in corr["similar_sessions"]]
    prompt_data = {
        "target": {
            "techniques": corr["target_profile"]["techniques"],
            "command_categories": corr["target_profile"]["command_categories"],
            "auth": corr["target_profile"]["auth"],
        },
        "similar_sessions": [
            {
                "session_id": s["session_id"],
                "similarity_score": s["similarity_score"],
                "matching_features": s["matching_features"],
                "differences": s["differences"],
            }
            for s in corr["similar_sessions"]
        ],
    }
    try:
        llm._verify_installed_model(model, digest)
        resp = llm._request(
            "POST",
            "/api/generate",
            {
                "model": model,
                "stream": False,
                "think": False,
                "system": (
                    "Summarize behavioral similarities and differences between the target session and "
                    "the retrieved historical sessions. Cite only provided session_id values. "
                    "Never claim shared attacker identity, intent, or confirmed compromise."
                ),
                "prompt": json.dumps(prompt_data, sort_keys=True),
                "options": {"temperature": 0, "seed": 42, "num_predict": 220, "num_ctx": 4096},
            },
            timeout=30,
        )
        text = str(resp.get("response") or "").strip()
        if not text:
            return {"status": "unavailable", "explanation": None, "referenced_sessions": []}
        referenced = [sid for sid in allowed_ids if sid in text]
        return {"status": "ok", "explanation": text, "referenced_sessions": referenced}
    except Exception:
        return {"status": "unavailable", "explanation": None, "referenced_sessions": []}


def get_source_intelligence_profile(
    db_path: Optional[Union[str, Path]],
    source_ip: str,
) -> Optional[Dict[str, Any]]:
    """Aggregate behavioral, MITRE, ML, and alert intelligence for one observed source IP."""
    from src.private_vpn_health import classify_source_ip

    target_db = Path(db_path) if db_path is not None else DB_PATH
    sync_behavior_profiles(target_db)

    with closing(get_connection(target_db)) as conn:
        sess_rows = conn.execute(
            """
            SELECT s.session_id, s.start_time, s.end_time, s.status, s.duration_sec,
                   s.login_attempts, s.login_successes, s.commands_count, s.downloads_count,
                   s.has_root_attempt, s.predicted_label, p.summary_json
            FROM sessions s
            LEFT JOIN session_behavior_profiles p ON p.session_id = s.session_id
            WHERE s.source_ip = ?
            ORDER BY s.start_time DESC
            LIMIT 200;
            """,
            (source_ip,),
        ).fetchall()
        if not sess_rows:
            return None

        ml_dist: Dict[str, int] = {"BENIGN": 0, "SUSPICIOUS": 0, "MALICIOUS": 0, "UNCLASSIFIED": 0}
        cmd_dist: Dict[str, int] = {}
        tech_dist: Dict[str, int] = {}
        file_totals = {"downloads": 0, "download_failures": 0, "uploads": 0}
        auth_totals = {"attempts": 0, "successes": 0, "root_sessions": 0}
        active_count = 0
        sessions_list: List[Dict[str, Any]] = []

        for r in sess_rows:
            label = r["predicted_label"] or "UNCLASSIFIED"
            ml_dist[label] = ml_dist.get(label, 0) + 1
            if r["status"] == "active":
                active_count += 1
            auth_totals["attempts"] += int(r["login_attempts"] or 0)
            auth_totals["successes"] += int(r["login_successes"] or 0)
            auth_totals["root_sessions"] += int(r["has_root_attempt"] or 0)
            if r["summary_json"]:
                prof = json.loads(r["summary_json"])
                for cat in prof.get("command_categories", []):
                    cmd_dist[cat] = cmd_dist.get(cat, 0) + 1
                for tid in prof.get("techniques", []):
                    tech_dist[tid] = tech_dist.get(tid, 0) + 1
                fi = prof.get("file_interactions", {})
                file_totals["downloads"] += int(fi.get("downloads", 0))
                file_totals["download_failures"] += int(fi.get("download_failures", 0))
                file_totals["uploads"] += int(fi.get("uploads", 0))
            sessions_list.append({
                "session_id": r["session_id"],
                "start_time": r["start_time"],
                "status": r["status"],
                "predicted_label": r["predicted_label"],
                "commands_count": int(r["commands_count"] or 0),
                "login_attempts": int(r["login_attempts"] or 0),
            })

        alerts = [
            dict(a)
            for a in conn.execute(
                """
                SELECT id, alert_type, severity, session_id, timestamp
                FROM alerts
                WHERE source_ip = ?
                ORDER BY timestamp DESC, id DESC
                LIMIT 25;
                """,
                (source_ip,),
            ).fetchall()
        ]

        return {
            "source_ip": source_ip,
            "attribution": classify_source_ip(source_ip),
            "first_seen": sess_rows[-1]["start_time"],
            "last_seen": sess_rows[0]["end_time"] or sess_rows[0]["start_time"],
            "session_count": len(sess_rows),
            "active_sessions": active_count,
            "closed_sessions": len(sess_rows) - active_count,
            "auth_stats": auth_totals,
            "command_categories": cmd_dist,
            "file_transfers": file_totals,
            "techniques": tech_dist,
            "ml_distribution": ml_dist,
            "alerts": alerts,
            "sessions": sessions_list[:20],
            "disclaimer": "Observed source IP activity only; never equates an IP address to a confirmed person or merges unrelated sessions behind a proxy.",
        }


def retrieve_historical_evidence(
    db_path: Optional[Union[str, Path]],
    *,
    session_id: Optional[str] = None,
    source_ip: Optional[str] = None,
    date_from: Optional[str] = None,
    date_to: Optional[str] = None,
    alert_id: Optional[int] = None,
    behavior_category: Optional[str] = None,
    technique_id: Optional[str] = None,
    similar_to_session_id: Optional[str] = None,
    limit: int = 20,
) -> Dict[str, Any]:
    """Bounded, read-only structured evidence retrieval service for AI Copilot (Phase 16)."""
    target_db = Path(db_path) if db_path is not None else DB_PATH
    bounded_limit = max(1, min(int(limit), 50))
    if similar_to_session_id:
        return get_historical_correlation(target_db, similar_to_session_id)

    sync_behavior_profiles(target_db)
    with closing(get_connection(target_db)) as conn:
        clauses = ["1=1"]
        params: List[Any] = []
        if session_id:
            clauses.append("s.session_id = ?")
            params.append(session_id)
        if source_ip:
            clauses.append("s.source_ip = ?")
            params.append(source_ip)
        if date_from:
            clauses.append("s.start_time >= ?")
            params.append(date_from)
        if date_to:
            clauses.append("s.start_time <= ?")
            params.append(date_to)
        if alert_id is not None:
            clauses.append("s.session_id IN (SELECT session_id FROM alerts WHERE id = ?)")
            params.append(int(alert_id))

        rows = conn.execute(
            f"""
            SELECT s.session_id, s.source_ip, s.start_time, s.status, s.predicted_label, p.summary_json
            FROM sessions s
            LEFT JOIN session_behavior_profiles p ON p.session_id = s.session_id
            WHERE {' AND '.join(clauses)}
            ORDER BY s.start_time DESC
            LIMIT ?;
            """,
            (*params, MAX_CANDIDATE_SCAN),
        ).fetchall()

        records: List[Dict[str, Any]] = []
        for r in rows:
            prof = json.loads(r["summary_json"]) if r["summary_json"] else {}
            if behavior_category and behavior_category not in prof.get("command_categories", []):
                continue
            if technique_id and technique_id not in prof.get("techniques", []):
                continue
            records.append({
                "session_id": r["session_id"],
                "source_ip": r["source_ip"],
                "start_time": r["start_time"],
                "status": r["status"],
                "predicted_label": r["predicted_label"],
                "techniques": prof.get("techniques", []),
                "command_categories": prof.get("command_categories", []),
                "evidence_ids": prof.get("evidence_ids", []),
            })
            if len(records) >= bounded_limit:
                break
        return {"count": len(records), "records": records}
