"""Alert generation module for Intelligent Honeypot System.

Evaluates security rules against reconstructed sessions:
  - ML Malicious: Score >= ALERT_ML_MALICIOUS_THRESHOLD -> CRITICAL
  - ML Suspicious: Score >= ALERT_ML_SUSPICIOUS_MIN_THRESHOLD -> WARNING
  - Brute Force: login_attempts >= ALERT_LOGIN_ATTEMPTS_THRESHOLD -> HIGH
  - Unauthorized Command: commands_count > ALERT_COMMANDS_THRESHOLD -> HIGH
  - Download Attempt: downloads_count > ALERT_DOWNLOADS_THRESHOLD -> CRITICAL

Note on ML Scores:
Model scores are tree vote ratios / uncalibrated decision scores, NOT calibrated probabilities.
Deduplication is enforced through SHA-256 fingerprints in the alerts table.
"""

import hashlib
import json
import logging
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Union

from config import (
    ALERT_COMMANDS_THRESHOLD,
    ALERT_DOWNLOADS_THRESHOLD,
    ALERT_LOGIN_ATTEMPTS_THRESHOLD,
    ALERT_ML_MALICIOUS_THRESHOLD,
    ALERT_ML_SUSPICIOUS_MIN_THRESHOLD,
    DB_PATH,
    MODEL_PATH,
)
from database import get_connection, init_db
from src.ml.classifier import load_model_with_provenance, predict_session
from src.ml.features import FEATURE_NAMES
from src.ioc_detection import load_watchlist, evaluate_ioc_matches, watchlist_revision
from src.attack_mapping import ALERT_TECHNIQUES, evaluate_attack_candidates
from datetime import datetime, timezone
from src.soc_operations import policy

logger = logging.getLogger("honeynet.alerts")


def generate_alert_fingerprint(session_id: str, alert_type: str) -> str:
    """Generate a deterministic SHA-256 fingerprint for deduplicating alerts.

    Guarantees that reprocessing the same session for the same alert rule
    will produce the exact same fingerprint and not duplicate alerts.
    """
    raw_key = f"{session_id}:{alert_type}"
    return hashlib.sha256(raw_key.encode("utf-8")).hexdigest()


def evaluate_session_alerts(
    session: Dict[str, Any],
    ml_result: Optional[Dict[str, Any]] = None,
    thresholds: Optional[Dict[str, Any]] = None,
) -> List[Dict[str, Any]]:
    """Evaluate alert rules against a session record and its ML classification.

    Returns a list of alert candidate dictionaries.
    """
    cfg = {
        "ml_malicious": ALERT_ML_MALICIOUS_THRESHOLD,
        "ml_suspicious_min": ALERT_ML_SUSPICIOUS_MIN_THRESHOLD,
        "login_attempts": ALERT_LOGIN_ATTEMPTS_THRESHOLD,
        "commands": ALERT_COMMANDS_THRESHOLD,
        "downloads": ALERT_DOWNLOADS_THRESHOLD,
    }
    if thresholds:
        cfg.update(thresholds)

    alerts: List[Dict[str, Any]] = []
    session_id = str(session["session_id"])
    source_ip = session.get("source_ip")
    timestamp = session.get("end_time") or session.get("start_time") or ""

    # Rule 1 & Rule 2: Machine Learning Alerts
    if ml_result and not ml_result.get('review_required', False):
        pred_label = ml_result.get("predicted_label")
        ml_score = float(ml_result.get("model_score", 0.0))

        # ML Malicious Alert: predicted MALICIOUS and score >= 75%
        if pred_label == "MALICIOUS" and ml_score >= cfg["ml_malicious"]:
            fingerprint = generate_alert_fingerprint(session_id, "ml_malicious_session")
            alerts.append({
                "alert_type": "ml_malicious_session",
                "severity": "CRITICAL",
                "session_id": session_id,
                "source_ip": source_ip,
                "fingerprint": fingerprint,
                "details": json.dumps({
                    "rule": "ml_malicious_session",
                    "predicted_label": pred_label,
                    "uncalibrated_model_score": round(ml_score, 4),
                    "score_type": "uncalibrated_decision_score",
                    "threshold": cfg["ml_malicious"],
                }),
                "timestamp": timestamp,
            })

        # ML Suspicious Alert: predicted SUSPICIOUS and score meets suspicious threshold
        elif pred_label == "SUSPICIOUS" and ml_score >= cfg["ml_suspicious_min"]:
            fingerprint = generate_alert_fingerprint(session_id, "ml_suspicious_session")
            alerts.append({
                "alert_type": "ml_suspicious_session",
                "severity": "WARNING",
                "session_id": session_id,
                "source_ip": source_ip,
                "fingerprint": fingerprint,
                "details": json.dumps({
                    "rule": "ml_suspicious_session",
                    "predicted_label": pred_label,
                    "uncalibrated_model_score": round(ml_score, 4),
                    "score_type": "uncalibrated_decision_score",
                    "threshold_min": cfg["ml_suspicious_min"],
                }),
                "timestamp": timestamp,
            })

    # Rule 3: Brute Force Alert (login_attempts >= 5)
    login_attempts = int(session.get("login_attempts") or 0)
    if login_attempts >= cfg["login_attempts"]:
        fingerprint = generate_alert_fingerprint(session_id, "brute_force")
        alerts.append({
            "alert_type": "brute_force",
            "severity": "HIGH",
            "session_id": session_id,
            "source_ip": source_ip,
            "fingerprint": fingerprint,
            "details": json.dumps({
                "rule": "brute_force",
                "login_attempts": login_attempts,
                "threshold": cfg["login_attempts"],
            }),
            "timestamp": timestamp,
        })

    # Rule 4: Unauthorized Command Alert (commands_count > 0)
    commands_count = int(session.get("commands_count") or 0)
    if commands_count > cfg["commands"]:
        fingerprint = generate_alert_fingerprint(session_id, "unauthorized_command")
        alerts.append({
            "alert_type": "unauthorized_command",
            "severity": "HIGH",
            "session_id": session_id,
            "source_ip": source_ip,
            "fingerprint": fingerprint,
            "details": json.dumps({
                "rule": "unauthorized_command",
                "commands_count": commands_count,
                "threshold": cfg["commands"],
            }),
            "timestamp": timestamp,
        })

    # Rule 5: Download Attempt Alert (downloads_count > 0)
    downloads_count = int(session.get("downloads_count") or 0)
    if downloads_count > cfg["downloads"]:
        fingerprint = generate_alert_fingerprint(session_id, "download_attempt")
        alerts.append({
            "alert_type": "download_attempt",
            "severity": "CRITICAL",
            "session_id": session_id,
            "source_ip": source_ip,
            "fingerprint": fingerprint,
            "details": json.dumps({
                "rule": "download_attempt",
                "downloads_count": downloads_count,
                "threshold": cfg["downloads"],
            }),
            "timestamp": timestamp,
        })

    return alerts


def process_alerts_for_sessions(
    db_path: Optional[Union[str, Path]] = None,
    model_path: Optional[Union[str, Path]] = None,
    thresholds: Optional[Dict[str, Any]] = None,
    *,
    target_session_ids: Optional[Iterable[str]] = None,
    require_model: bool = False,
    expected_model_token: Optional[str] = None,
) -> Dict[str, int]:
    """Classify unclassified/updated sessions and insert alerts with deduplication.

    Returns:
        Dict[str, int]: {"sessions_classified": int, "alerts_created": int}
    """
    target_db = Path(db_path) if db_path is not None else DB_PATH
    init_db(target_db)

    # Load ML classifier if available
    target_model = Path(model_path) if model_path is not None else MODEL_PATH
    model = None
    provenance = None
    if target_model.exists():
        try:
            model, provenance = load_model_with_provenance(target_model)
        except Exception as exc:
            if require_model:
                raise
            logger.warning("Could not load ML model from %s: %s; ML rules skipped", target_model, exc)

    if require_model and model is None:
        raise RuntimeError('Verified model unavailable during detection pass')

    if expected_model_token is not None:
        actual = provenance["model_token"] if provenance else ("missing" if not target_model.exists() else None)
        if actual != expected_model_token:
            raise RuntimeError("Model changed during detection; retry required")

    conn = get_connection(target_db)
    try:
        cursor = conn.cursor()
        if target_session_ids is None:
            cursor.execute("SELECT * FROM sessions;")
            sessions = [dict(row) for row in cursor.fetchall()]
        else:
            sessions = []
            for session_id in dict.fromkeys(target_session_ids):
                row = cursor.execute("SELECT * FROM sessions WHERE session_id = ?", (session_id,)).fetchone()
                if row is not None:
                    sessions.append(dict(row))

        sessions_classified = 0
        alerts_created = 0

        cursor.execute("BEGIN IMMEDIATE;")
        try:
            active_policy = policy(conn)
            ioc_revision = watchlist_revision(conn)
            watchlist = load_watchlist(conn)
            effective_thresholds = {**active_policy['settings'], **(thresholds or {})}
            for s in sessions:
                session_id = s["session_id"]
                ml_result = None

                if model is not None:
                    try:
                        ml_result = predict_session(s, model=model)
                    except (ValueError, TypeError, OverflowError):
                        logger.warning('Skipping invalid ML input; deterministic rules remain active')
                if ml_result is None:
                    cursor.execute(
                        "UPDATE sessions SET predicted_label=NULL, ml_score=NULL, ml_review_required=1, ml_review_reasons=? WHERE session_id=?",
                        (json.dumps(["Model unavailable or input rejected"]), session_id),
                    )
                if ml_result is not None:
                    pred_label = ml_result["predicted_label"]
                    score = ml_result["model_score"]

                    # Update sessions table with classification and uncalibrated decision score
                    cursor.execute(
                        """
                        UPDATE sessions
                        SET predicted_label = ?, ml_score = ?, ml_review_required=?, ml_review_reasons=?, updated_at = datetime('now', 'utc')
                        WHERE session_id = ?;
                        """,
                        (pred_label, score, int(ml_result['review_required']), json.dumps(ml_result['review_reasons']), session_id),
                    )
                    sessions_classified += 1

                candidate_alerts = evaluate_session_alerts(s, ml_result=ml_result, thresholds=effective_thresholds)

                for match in evaluate_ioc_matches(conn, session_id, watchlist, ioc_revision):
                    match["fingerprint"] = generate_alert_fingerprint(session_id, f"ioc_match:{match.pop('ioc_id')}")
                    candidate_alerts.append(match)

                mapped = {}
                if any(alt["alert_type"] in ALERT_TECHNIQUES for alt in candidate_alerts):
                    mapped = {item["technique_id"]: item
                              for item in evaluate_attack_candidates(conn, session_id)}
                for alt in candidate_alerts:
                    evidence = json.loads(alt['details'])
                    technique = ALERT_TECHNIQUES.get(alt["alert_type"])
                    if technique in mapped:
                        evidence["attack_candidate"] = mapped[technique]
                    evidence["evidence_type"] = "model_decision" if alt["alert_type"].startswith("ml_") else (
                        "ioc_match" if alt["alert_type"] == "ioc_match" else "observed_behavior")
                    evidence["detected_at"] = datetime.now(timezone.utc).isoformat()
                    if alt["alert_type"].startswith("ml_") and ml_result is not None and provenance:
                        evidence["model_artifact_sha256"] = provenance["artifact_sha256"]
                        evidence["model_metadata_sha256"] = provenance["metadata_sha256"]
                        evidence["features"] = dict(zip(FEATURE_NAMES, ml_result["feature_vector"]))
                        evidence["class_scores"] = ml_result["class_scores"]
                        evidence["calibrated"] = False
                    evidence['policy_revision'] = active_policy['revision']
                    evidence['explicit_threshold_override'] = bool(thresholds)
                    alt['details'] = json.dumps(evidence)
                    cursor.execute(
                        """
                        INSERT INTO alerts (
                            alert_type, severity, session_id, source_ip,
                            fingerprint, details, timestamp
                        )
                        VALUES (
                            :alert_type, :severity, :session_id, :source_ip,
                            :fingerprint, :details, :timestamp
                        )
                        ON CONFLICT(fingerprint) DO NOTHING;
                        """,
                        alt,
                    )
                    if cursor.rowcount > 0:
                        alerts_created += 1

            conn.commit()
        except Exception:
            conn.rollback()
            logger.exception("Failed during alert generation transaction; rolled back.")
            raise

        return {
            "sessions_classified": sessions_classified,
            "alerts_created": alerts_created,
        }

    finally:
        conn.close()

