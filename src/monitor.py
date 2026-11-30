"""Safe, single-pass monitor connecting ingestion, reconstruction, ML, and alerting."""

import argparse
import logging
from pathlib import Path
import time
from typing import Any, Dict, Optional, Union

from config import COWRIE_LOG_PATH, DB_PATH, HMAC_KEY_PATH, MODEL_PATH
from database import init_db
from src.alerts import process_alerts_for_sessions
from src.ingestion import ingest_cowrie_logs
from src.session_builder import reconstruct_sessions

logger = logging.getLogger("honeynet.monitor")


def run_pipeline_pass(
    log_path: Optional[Union[str, Path]] = None,
    db_path: Optional[Union[str, Path]] = None,
    hmac_key_path: Optional[Union[str, Path]] = None,
    model_path: Optional[Union[str, Path]] = None,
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
    sessions_reconstructed = reconstruct_sessions(db_path=target_db)
    logger.info("Session reconstruction completed: %d sessions updated", sessions_reconstructed)

    # Step 3 & 4: Classify sessions and generate alerts
    alert_summary = process_alerts_for_sessions(
        db_path=target_db,
        model_path=target_model,
    )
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
) -> int:
    """Run pipeline passes in a continuous daemon loop.

    Polls for log updates, running pipeline passes whenever new data is detected
    or periodically at interval_sec. Can be bounded by max_passes for unit testing.
    Returns total passes completed.
    """
    logger.info("Starting continuous monitor daemon (interval=%.1fs)", interval_sec)
    passes_completed = 0
    try:
        while True:
            try:
                summary = run_pipeline_pass(
                    log_path=log_path,
                    db_path=db_path,
                    hmac_key_path=hmac_key_path,
                    model_path=model_path,
                )
                if summary["events_inserted"] > 0:
                    logger.info("Daemon processed %d new events", summary["events_inserted"])
            except Exception as exc:
                logger.error("Error during daemon pipeline pass: %s", exc)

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
    parser.add_argument("--interval", type=float, default=3.0, help="Poll interval in seconds for daemon mode")
    parser.add_argument("--log-path", type=str, default=None, help="Path to Cowrie JSON log")
    parser.add_argument("--db-path", type=str, default=None, help="Path to SQLite database")
    parser.add_argument("--model-path", type=str, default=None, help="Path to ML model file")
    parser.add_argument("--key-path", type=str, default=None, help="Path to HMAC key file")
    args = parser.parse_args()

    logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(name)s: %(message)s")

    if args.daemon:
        run_continuous_daemon(
            interval_sec=args.interval,
            log_path=args.log_path,
            db_path=args.db_path,
            hmac_key_path=args.key_path,
            model_path=args.model_path,
        )
    else:
        summary = run_pipeline_pass(
            log_path=args.log_path,
            db_path=args.db_path,
            hmac_key_path=args.key_path,
            model_path=args.model_path,
        )
        print("\n--- Pipeline Pass Summary ---")
        for k, v in summary.items():
            print(f"  {k}: {v}")


if __name__ == "__main__":
    main()

