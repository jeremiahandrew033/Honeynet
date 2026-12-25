"""Safe, single-pass monitor connecting ingestion, reconstruction, ML, and alerting."""

import argparse
import hashlib
import json
from contextlib import closing
import logging
import math
import sqlite3
from contextlib import contextmanager
from pathlib import Path
import time
from typing import Any, Dict, Optional, Union

from config import COWRIE_LOG_PATH, DB_PATH, HMAC_KEY_PATH, MODEL_PATH
from database import init_db, get_connection
from src.soc_operations import policy
from src.live_lab import current_run, record_pass
from src.ioc_detection import watchlist_revision
from src.ml.artifact_security import verified_model_bytes, ModelIntegrityError
from src.alerts import process_alerts_for_sessions
from src.historical_correlation import sync_behavior_profiles
from src.ingestion import ingest_cowrie_logs
from src.session_builder import reconstruct_sessions

logger = logging.getLogger("honeynet.monitor")


CHECKPOINT_KEY = "detection_checkpoint_v2"


def detection_plan(db_path, model_path):
    """Snapshot the event watermark and detection inputs before processing."""
    model_token = "missing"
    if model_path.exists():
        try:
            artifact, metadata = verified_model_bytes(model_path)
            model_token = hashlib.sha256(artifact + metadata).hexdigest()
        except ModelIntegrityError:
            model_token = None  # Retry full processing while trust is unavailable.
    with closing(get_connection(db_path)) as conn:
        conn.execute("BEGIN")
        watermark = conn.execute("SELECT COALESCE(MAX(id), 0) FROM raw_events").fetchone()[0]
        token = json.dumps({"policy": policy(conn), "model": model_token, "ioc_revision": watchlist_revision(conn)}, sort_keys=True)
        row = conn.execute("SELECT value FROM system_state WHERE key = ?", (CHECKPOINT_KEY,)).fetchone()
        try:
            previous = json.loads(row[0]) if row else {}
            offset = int(previous.get("watermark", -1))
            same = previous.get("token") == token and 0 <= offset <= watermark
        except (ValueError, TypeError, AttributeError):
            same = False
        selected = None
        if same and model_token is not None:
            selected = [r[0] for r in conn.execute(
                "SELECT DISTINCT session_id FROM raw_events WHERE id > ? AND id <= ? AND session_id != 'unknown'",
                (offset, watermark))]
        return selected, watermark, token, model_token is not None


def invalidate_detection_checkpoint(db_path):
    with closing(get_connection(db_path)) as conn:
        conn.execute("DELETE FROM system_state WHERE key=?", (CHECKPOINT_KEY,))
        conn.commit()


def save_detection_checkpoint(db_path, watermark, token):
    with closing(get_connection(db_path)) as conn:
        conn.execute("""INSERT INTO system_state(key,value,updated_at) VALUES(?,?,datetime('now','utc'))
            ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at""",
            (CHECKPOINT_KEY, json.dumps({"watermark": watermark, "token": token})))
        conn.commit()


@contextmanager
def pipeline_lock(db_path):
    # Separate SQLite lock database: OS releases the transaction on process exit.
    lock_path = str(Path(db_path).resolve()) + '.monitor-lock.sqlite3'
    with closing(sqlite3.connect(lock_path, timeout=0)) as lock:
        try:
            lock.execute('BEGIN EXCLUSIVE')
        except sqlite3.OperationalError as exc:
            raise RuntimeError('Cannot acquire monitor lock; another pass may be active') from exc
        try:
            yield
        finally:
            lock.rollback()


def run_pipeline_pass(
    log_path=None, db_path=None, hmac_key_path=None, model_path=None, *, incremental=False,
):
    target_db = Path(db_path) if db_path is not None else DB_PATH
    target_db.parent.mkdir(parents=True, exist_ok=True)
    with pipeline_lock(target_db):
        return _run_pipeline_pass(log_path, db_path, hmac_key_path, model_path, incremental=incremental)


def _run_pipeline_pass(
    log_path: Optional[Union[str, Path]] = None,
    db_path: Optional[Union[str, Path]] = None,
    hmac_key_path: Optional[Union[str, Path]] = None,
    model_path: Optional[Union[str, Path]] = None,
    *, incremental: bool = False,
) -> Dict[str, Any]:
    """Execute exactly one complete, safe local processing pass in strict order:

      1. Ingest Cowrie JSON log records incrementally into raw_events.
      2. Reconstruct and update session records from raw_events.
      3. Classify sessions and update sessions table with uncalibrated decision scores.
      4. Generate deduplicated security alerts into alerts table.

    Does NOT start Cowrie, Docker, network listeners, or an infinite loop.
    Returns summary metrics of the pass.
    """
    target_log = Path(log_path) if log_path is not None else COWRIE_LOG_PATH
    target_db = Path(db_path) if db_path is not None else DB_PATH
    target_key = Path(hmac_key_path) if hmac_key_path is not None else HMAC_KEY_PATH
    target_model = Path(model_path) if model_path is not None else MODEL_PATH

    logger.info("Starting one local pipeline pass on DB=%s, Log=%s", target_db, target_log)
    init_db(target_db)

    # Step 1: Ingest Cowrie JSON logs incrementally
    processed, inserted, offset = ingest_cowrie_logs(
        log_path=target_log,
        db_path=target_db,
        hmac_key_path=target_key,
    )
    logger.info(
        "Ingestion completed: %d processed, %d inserted, offset=%d",
        processed,
        inserted,
        offset,
    )

    # Step 2: Reconstruct sessions from raw_events
    selected = None
    if incremental:
        selected, watermark, token, checkpoint_safe = detection_plan(target_db, target_model)
    # A full pass can change previously classified sessions without advancing
    # a checkpoint (e.g. invalid trust, interruption or concurrent model update).
    # Invalidate before writing so restoring the old model cannot skip them.
    if selected is None:
        invalidate_detection_checkpoint(target_db)
    sessions_reconstructed = reconstruct_sessions(db_path=target_db, **({"target_session_ids": selected} if selected is not None else {}))
    sync_behavior_profiles(db_path=target_db, target_session_ids=selected)
    logger.info("Session reconstruction completed: %d sessions updated", sessions_reconstructed)

    # Step 3 & 4: Classify sessions and generate alerts
    alert_summary = process_alerts_for_sessions(
        db_path=target_db,
        model_path=target_model,
        **({"target_session_ids": selected} if selected is not None else {}),
        **({"require_model": json.loads(token)["model"] != "missing",
            "expected_model_token": json.loads(token)["model"]} if incremental and checkpoint_safe else {}),
    )
    if incremental and checkpoint_safe:
        _, _, current_token, current_safe = detection_plan(target_db, target_model)
        if current_safe and current_token == token:
            save_detection_checkpoint(target_db, watermark, token)
    logger.info(
        "Alert processing completed: %d sessions classified, %d alerts generated",
        alert_summary["sessions_classified"],
        alert_summary["alerts_created"],
    )

    return {
        "events_processed": processed,
        "events_inserted": inserted,
        "final_log_offset": offset,
        "sessions_reconstructed": sessions_reconstructed,
        "sessions_classified": alert_summary["sessions_classified"],
        "alerts_created": alert_summary["alerts_created"],
    }


def run_continuous_daemon(
    interval_sec: float = 3.0,
    max_passes: Optional[int] = None,
    log_path: Optional[Union[str, Path]] = None,
    db_path: Optional[Union[str, Path]] = None,
    hmac_key_path: Optional[Union[str, Path]] = None,
    model_path: Optional[Union[str, Path]] = None,
    *, incremental: bool = False,
) -> int:
    """Run pipeline passes in a continuous daemon loop.

    Polls for log updates, running pipeline passes whenever new data is detected
    or periodically at interval_sec. Can be bounded by max_passes for unit testing.
    Returns total passes completed.
    """
    if not math.isfinite(interval_sec) or interval_sec <= 0:
        raise ValueError('Monitor interval must be finite and positive')
    if max_passes is not None and max_passes <= 0:
        return 0
    logger.info("Starting continuous monitor daemon (interval=%.1fs)", interval_sec)
    lab_run = current_run()
    passes_completed = 0
    try:
        while True:
            succeeded = False
            try:
                summary = run_pipeline_pass(
                    log_path=log_path,
                    db_path=db_path,
                    hmac_key_path=hmac_key_path,
                    model_path=model_path,
                    **({"incremental": True} if incremental else {}),
                )
                succeeded = True
                if summary["events_inserted"] > 0:
                    logger.info("Daemon processed %d new events", summary["events_inserted"])
            except Exception as exc:
                logger.error("Error during daemon pipeline pass: %s", exc)

            if lab_run:
                record_pass(db_path or DB_PATH, lab_run, succeeded)
            passes_completed += 1
            if max_passes is not None and passes_completed >= max_passes:
                break

            time.sleep(interval_sec)
    except KeyboardInterrupt:
        logger.info("Continuous monitor daemon stopped by operator.")

    return passes_completed


def main() -> None:
    """CLI entry point for running single-pass or continuous daemon execution."""
    parser = argparse.ArgumentParser(
        description="Run Intelligent Honeypot processing pipeline (single-pass or continuous daemon)."
    )
    parser.add_argument("--daemon", action="store_true", help="Run continuously as a monitoring daemon")
    parser.add_argument("--incremental", action="store_true", help="Opt in to checkpointed detection (single monitor only)")
    parser.add_argument("--interval", type=float, default=3.0, help="Poll interval in seconds for daemon mode")
    parser.add_argument("--log-path", type=str, default=None, help="Path to Cowrie JSON log")
    parser.add_argument("--db-path", type=str, default=None, help="Path to SQLite database")
    parser.add_argument("--model-path", type=str, default=None, help="Path to ML model file")
    parser.add_argument("--key-path", type=str, default=None, help="Path to HMAC key file")
    args = parser.parse_args()
    if not math.isfinite(args.interval) or args.interval <= 0:
        parser.error('--interval must be finite and positive')

    logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(name)s: %(message)s")

    if args.daemon:
        run_continuous_daemon(
            interval_sec=args.interval,
            log_path=args.log_path,
            db_path=args.db_path,
            hmac_key_path=args.key_path,
            model_path=args.model_path,
            incremental=args.incremental,
        )
    else:
        summary = run_pipeline_pass(
            log_path=args.log_path,
            db_path=args.db_path,
            hmac_key_path=args.key_path,
            model_path=args.model_path,
            incremental=args.incremental,
        )
        print("\n--- Pipeline Pass Summary ---")
        for k, v in summary.items():
            print(f"  {k}: {v}")


if __name__ == "__main__":
    main()

