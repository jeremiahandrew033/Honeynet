"""Safe, incremental ingestion of Cowrie JSON log events into SQLite."""

import hmac
import hashlib
import json
import logging
import os
from pathlib import Path
import secrets
from typing import Any, Dict, Optional, Tuple, Union

from config import COWRIE_LOG_PATH, DB_PATH, HMAC_KEY_PATH
from database import get_connection, init_db

logger = logging.getLogger("honeynet.ingestion")

SENSITIVE_KEYS = {"password", "pass", "pin", "secret", "token", "auth_token"}


class HmacKeyError(RuntimeError):
    """Raised when HMAC secret key cannot be safely loaded or initialized."""
    pass


def load_or_create_hmac_key(key_path: Optional[Union[str, Path]] = None) -> bytes:
    """Load or exclusively create a 32-byte HMAC secret key.

    Guarantees:
      - Uses atomic, exclusive file creation (os.O_CREAT | os.O_EXCL) to prevent races.
      - Never overwrites an existing valid key if processes run concurrently.
      - Never uses an ephemeral or guessable in-memory fallback key.
      - Fails closed with HmacKeyError if unreadable, uncreatable, or invalid.
    """
    target_path = Path(key_path) if key_path is not None else HMAC_KEY_PATH
    target_path.parent.mkdir(parents=True, exist_ok=True)

    if not target_path.exists():
        new_key = secrets.token_bytes(32)
        try:
            flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY
            if hasattr(os, "O_BINARY"):
                flags |= os.O_BINARY

            fd = os.open(str(target_path), flags)
            with os.fdopen(fd, "wb") as f:
                f.write(new_key)
                f.flush()
                os.fsync(f.fileno())
            return new_key
        except FileExistsError:
            # Another process created the key concurrently; proceed to read and validate
            pass
        except OSError as exc:
            raise HmacKeyError(f"Failed to create HMAC key file at {target_path}: {exc}") from exc

    try:
        with open(target_path, "rb") as f:
            key_data = f.read()
    except OSError as exc:
        raise HmacKeyError(f"Failed to read HMAC key at {target_path}: {exc}") from exc

    if len(key_data) != 32:
        raise HmacKeyError(
            f"Invalid HMAC key at {target_path}: expected exactly 32 bytes, found {len(key_data)} bytes. "
            "Ingestion halted to prevent invalid hashing."
        )

    return key_data


def redact_sensitive_data(obj: Any) -> Any:
    """Recursively scrub sensitive credential fields from dicts and lists."""
    if isinstance(obj, dict):
        sanitized = {}
        for key, value in obj.items():
            if str(key).strip().lower() in SENSITIVE_KEYS:
                sanitized[key] = "[REDACTED]"
            else:
                sanitized[key] = redact_sensitive_data(value)
        return sanitized
    elif isinstance(obj, list):
        return [redact_sensitive_data(item) for item in obj]
    return obj


def _get_offset_key(log_path: Path) -> str:
    """Return unique system_state key for tracking the given log file's byte offset."""
    return f"cowrie_log_offset:{log_path.resolve()}"


def get_current_offset(conn, offset_key: str) -> int:
    """Read the stored byte offset from system_state table."""
    cursor = conn.cursor()
    cursor.execute(
        "SELECT value FROM system_state WHERE key = ?;",
        (offset_key,),
    )
    row = cursor.fetchone()
    if row and row["value"]:
        try:
            return int(row["value"])
        except ValueError:
            logger.warning("Invalid offset value '%s' for key %s; resetting to 0", row["value"], offset_key)
            return 0
    return 0


def set_current_offset(conn, offset_key: str, offset: int) -> None:
    """Store the updated byte offset in system_state table."""
    cursor = conn.cursor()
    cursor.execute(
        """
        INSERT INTO system_state (key, value, updated_at)
        VALUES (?, ?, datetime('now', 'utc'))
        ON CONFLICT(key) DO UPDATE SET
            value = excluded.value,
            updated_at = excluded.updated_at;
        """,
        (offset_key, str(offset)),
    )


def generate_event_id(raw_line_bytes: bytes, parsed: Dict, hmac_key: bytes) -> str:
    """Generate a stable, secure event ID for raw_events deduplication.

    Prefers an explicit record-level event ID if provided upstream (e.g., 'event_id').
    Note: Cowrie's 'uuid' field is a session/sensor-level identifier shared across all
    events in a session, not an event-level unique ID.

    For event-level uniqueness without an upstream event-level ID, derives an
    HMAC-SHA256 digest keyed with the local secret over the exact original line bytes.
    This guarantees distinct event IDs for every log event (including separate login attempts
    with different passwords) while preventing duplicate insertion on replay.
    """
    for id_field in ("event_id", "message_id"):
        val = parsed.get(id_field)
        if val is not None and str(val).strip():
            return str(val).strip()

    return hmac.new(hmac_key, raw_line_bytes.strip(), hashlib.sha256).hexdigest()


def ingest_cowrie_logs(
    log_path: Optional[Union[str, Path]] = None,
    db_path: Optional[Union[str, Path]] = None,
    hmac_key_path: Optional[Union[str, Path]] = None,
) -> Tuple[int, int, int]:
    """Incrementally ingest complete newline-terminated Cowrie JSON records.

    Returns:
        Tuple[int, int, int]: (events_processed, events_inserted, final_offset)
    """
    target_log = Path(log_path) if log_path is not None else COWRIE_LOG_PATH
    target_db = Path(db_path) if db_path is not None else DB_PATH

    if not target_log.exists():
        logger.debug("Log file does not exist: %s", target_log)
        return 0, 0, 0

    # Ensure HMAC key is loaded before reading logs or touching database
    # Fails closed if the key cannot be loaded or initialized
    hmac_key = load_or_create_hmac_key(hmac_key_path)

    init_db(target_db)
    offset_key = _get_offset_key(target_log)

    conn = get_connection(target_db)
    try:
        # Step 1: Read current offset
        current_offset = get_current_offset(conn, offset_key)

        # Step 2: Check current file size and handle truncation
        file_size = os.path.getsize(target_log)
        if file_size < current_offset:
            logger.warning(
                "Log file %s truncated (size %d < offset %d). Resetting offset to 0.",
                target_log,
                file_size,
                current_offset,
            )
            current_offset = 0

        # If no new bytes to read, return immediately
        if file_size == current_offset:
            return 0, 0, current_offset

        events_processed = 0
        events_inserted = 0
        processed_offset = current_offset

        # Open file in binary mode to track exact byte offsets accurately on Windows/Unix
        with open(target_log, "rb") as f:
            f.seek(current_offset)

            cursor = conn.cursor()
            cursor.execute("BEGIN TRANSACTION;")

            try:
                while True:
                    line_start_offset = f.tell()
                    raw_bytes = f.readline()

                    if not raw_bytes:
                        break

                    # Check for incomplete final line (must end with newline)
                    if not raw_bytes.endswith(b"\n") and not raw_bytes.endswith(b"\r\n"):
                        logger.debug(
                            "Incomplete line detected at offset %d (length %d bytes); deferring.",
                            line_start_offset,
                            len(raw_bytes),
                        )
                        f.seek(line_start_offset)
                        break

                    processed_offset = f.tell()

                    line_str = raw_bytes.decode("utf-8", errors="replace").strip()
                    if not line_str:
                        continue

                    try:
                        record = json.loads(line_str)
                    except json.JSONDecodeError as exc:
                        logger.warning(
                            "Malformed JSON at byte %d in %s: %s; skipping record.",
                            line_start_offset,
                            target_log,
                            exc,
                        )
                        continue

                    if not isinstance(record, dict):
                        logger.warning("Record at byte %d is not a JSON object; skipping.", line_start_offset)
                        continue

                    # Generate secure event ID using keyed HMAC over original bytes
                    event_id = generate_event_id(raw_bytes, record, hmac_key)

                    # Extract fields strictly following Cowrie conventions
                    session_id = str(record.get("session") or record.get("session_id") or "unknown")
                    timestamp = str(record.get("timestamp") or "")
                    event_type = str(record.get("eventid") or record.get("event_type") or "unknown")
                    source_ip = record.get("src_ip")
                    source_port = record.get("src_port")
                    sensor = record.get("system") or record.get("sensor")

                    # Recursively redact credentials before persisting raw_payload
                    redacted_record = redact_sensitive_data(record)
                    sanitized_payload = json.dumps(redacted_record, sort_keys=True)

                    events_processed += 1

                    # Insert with ON CONFLICT DO NOTHING to ensure idempotency
                    cursor.execute(
                        """
                        INSERT INTO raw_events (
                            event_id, session_id, timestamp, event_type,
                            source_ip, source_port, sensor, raw_payload
                        )
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                        ON CONFLICT(event_id) DO NOTHING;
                        """,
                        (
                            event_id,
                            session_id,
                            timestamp,
                            event_type,
                            str(source_ip) if source_ip is not None else None,
                            int(source_port) if source_port is not None and str(source_port).isdigit() else None,
                            str(sensor) if sensor is not None else None,
                            sanitized_payload,
                        ),
                    )
                    if cursor.rowcount > 0:
                        events_inserted += 1

                # Update the persistent offset atomically within the same transaction
                set_current_offset(conn, offset_key, processed_offset)
                conn.commit()

            except Exception:
                conn.rollback()
                logger.exception("Failed during ingestion transaction; rolled back.")
                raise

        return events_processed, events_inserted, processed_offset

    finally:
        conn.close()
