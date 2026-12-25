"""Safe, incremental ingestion of Cowrie JSON log events into SQLite."""

import hmac
import hashlib
import json
import logging
import os
from pathlib import Path
import re
import secrets
import stat
from typing import Any, Dict, Optional, Tuple, Union

from config import COWRIE_LOG_PATH, DB_PATH, HMAC_KEY_PATH
from database import get_connection, init_db

logger = logging.getLogger("honeynet.ingestion")

MAX_RECORD_BYTES = 256 * 1024  # Includes newline.
MAX_BATCH_BYTES = 8 * 1024 * 1024
MAX_BATCH_RECORDS = 1000  # Includes rejected records.
MAX_JSON_DEPTH = 32
CHECKPOINT_ANCHOR_BYTES = 4096

# Exact aliases after normalization, not substring matches: preserve fields
# such as event_type, session_id, public_key and token_count.
SENSITIVE_KEYS = frozenset({
    "password", "pass", "passwd", "pwd", "pin", "secret", "token",
    "authtoken", "accesstoken", "refreshtoken", "idtoken", "bearertoken",
    "apikey", "clientsecret", "clienttoken", "authorization",
    "proxyauthorization", "privatekey", "sshprivatekey", "cookie",
    "setcookie", "sessioncookie", "sessiontoken", "sessionkey",
    "credential", "credentials", "secretkey", "accesskey",
    "secretaccesskey", "awssecretaccesskey", "awsaccesskeyid",
    "totpsecret", "totpcode", "otp", "otpcode", "recoverycode",
    "recoverycodes", "passwordhash", "tokenhash", "sessiontokenhash",
})

def _sensitive_key(key: Any) -> bool:
    normalized = "".join(ch for ch in str(key).casefold() if ch.isalnum())
    return normalized in SENSITIVE_KEYS


class HmacKeyError(RuntimeError):
    """Raised when HMAC secret key cannot be safely loaded or initialized."""
    pass


def _validate_key_file(metadata: os.stat_result) -> None:
    if not stat.S_ISREG(metadata.st_mode):
        raise HmacKeyError("HMAC key must be a regular file.")
    # On Windows POSIX mode bits do not represent NTFS ACLs.
    if os.name == "posix":
        if metadata.st_uid != os.geteuid():
            raise HmacKeyError("HMAC key must be owned by the runtime user.")
        if metadata.st_mode & 0o077:
            raise HmacKeyError("HMAC key permissions must be private; restrict access without replacing the key.")


def _read_hmac_key(path: Path) -> bytes:
    metadata = path.lstat()
    if stat.S_ISLNK(metadata.st_mode) or (
        getattr(metadata, "st_file_attributes", 0)
        & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)
    ):
        raise HmacKeyError("HMAC key must not be a symbolic link or reparse point.")
    _validate_key_file(metadata)
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    flags |= getattr(os, "O_NONBLOCK", 0)
    with os.fdopen(os.open(path, flags), "rb") as handle:
        opened = os.fstat(handle.fileno())
        _validate_key_file(opened)
        if (metadata.st_dev, metadata.st_ino) != (opened.st_dev, opened.st_ino):
            raise HmacKeyError("HMAC key file changed during opening.")
        key = handle.read(33)
    if len(key) != 32:
        raise HmacKeyError("Invalid HMAC key length; ingestion halted.")
    return key


def load_or_create_hmac_key(key_path: Optional[Union[str, Path]] = None) -> bytes:
    """Read or exclusively create a 32-byte key; never rotate or overwrite it.

    Existing unsafe files fail closed. POSIX requires owner-only permissions;
    Windows deployments must separately restrict the key directory using ACLs.
    """
    path = Path(key_path) if key_path is not None else HMAC_KEY_PATH
    try:
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        try:
            return _read_hmac_key(path)
        except FileNotFoundError:
            pass

        flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_BINARY", 0)
        try:
            fd = os.open(path, flags, 0o600)
        except FileExistsError:
            # Another process may have created the key; validate, never overwrite.
            return _read_hmac_key(path)

        with os.fdopen(fd, "wb") as handle:
            handle.write(secrets.token_bytes(32))
            handle.flush()
            os.fsync(handle.fileno())
        return _read_hmac_key(path)
    except OSError:
        raise HmacKeyError("HMAC key could not be safely loaded or created.") from None


_COWRIE_LOGIN_MESSAGE_RE = re.compile(
    r"\A(login attempt \[[^/\[\]\r\n]*?/).*(\] (?:succeeded|failed))\Z",
    re.DOTALL,
)


def _scrub_message_credentials(
    message: str,
    event_id: str,
    sensitive_strings: Tuple[str, ...],
) -> str:
    """Redact credentials interpolated by Cowrie into rendered event `message` strings."""
    matched = _COWRIE_LOGIN_MESSAGE_RE.match(message)
    if matched:
        return f"{matched.group(1)}[REDACTED]{matched.group(2)}"
    if event_id.startswith("cowrie.login."):
        return "[REDACTED]"
    cleaned = message
    for secret in sensitive_strings:
        if secret in cleaned:
            if len(secret) >= 3:
                cleaned = cleaned.replace(secret, "[REDACTED]")
            else:
                return "[REDACTED]"
    return cleaned


def redact_sensitive_data(obj: Any) -> Any:
    """Recursively scrub sensitive credential fields and rendered auth messages."""
    if isinstance(obj, dict):
        event_id = str(obj.get("eventid") or obj.get("event_type") or "")
        sensitive_strings = tuple(
            value
            for key, value in obj.items()
            if _sensitive_key(key) and isinstance(value, str) and value
        )
        sanitized = {}
        for key, value in obj.items():
            if _sensitive_key(key):
                sanitized[key] = "[REDACTED]"
            elif (
                isinstance(value, str)
                and str(key).casefold() in ("message", "msg")
                and (event_id.startswith("cowrie.login.") or sensitive_strings)
            ):
                sanitized[key] = _scrub_message_credentials(value, event_id, sensitive_strings)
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


def set_current_offset(conn, offset_key: str, offset: Union[int, str]) -> None:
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


def _file_checkpoint(handle, offset: int, key: bytes) -> Dict[str, Any]:
    """Bind an offset to the opened file and keyed boundary samples.

    The prefix and trailing sample catch ordinary copy-truncate/regrowth even
    when the inode and size are unchanged. Never persist raw credential bytes.
    """
    metadata = os.fstat(handle.fileno())
    if not stat.S_ISREG(metadata.st_mode) or offset < 0 or metadata.st_size < offset:
        raise ValueError("Log changed while reading its checkpoint")
    position = handle.tell()
    try:
        length = min(offset, CHECKPOINT_ANCHOR_BYTES)
        handle.seek(0)
        prefix = handle.read(length)
        handle.seek(offset - length)
        suffix = handle.read(length)
        if len(prefix) != length or len(suffix) != length:
            raise ValueError("Log truncated during checkpoint verification")
        anchor = hmac.new(key, prefix + suffix, hashlib.sha256).hexdigest()
        return {"device": metadata.st_dev, "inode": metadata.st_ino,
                "offset": offset, "anchor": anchor}
    finally:
        handle.seek(position)


def _read_checkpoint(conn, key: str) -> Optional[Dict[str, Any]]:
    row = conn.execute("SELECT value FROM system_state WHERE key=?",
                       (key,)).fetchone()
    try:
        value = json.loads(row[0]) if row else None
        return value if isinstance(value, dict) else None
    except (ValueError, TypeError):
        return None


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


def _within_json_depth(record: Any) -> bool:
    stack = [(record, 1)]
    while stack:
        value, depth = stack.pop()
        if isinstance(value, (dict, list)):
            if depth > MAX_JSON_DEPTH:
                return False
            children = value.values() if isinstance(value, dict) else value
            stack.extend((child, depth + 1) for child in children
                         if isinstance(child, (dict, list)))
    return True


def _safe_source_port(value: Any) -> Optional[int]:
    # Reject non-ASCII digits, huge integers and non-port values before SQLite.
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value if 0 <= value <= 65535 else None
    if isinstance(value, str) and 1 <= len(value) <= 5 and value.isascii() and value.isdigit():
        port = int(value)
        return port if port <= 65535 else None
    return None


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
    discard_key = "cowrie_oversized_record:" + str(target_log.resolve())

    conn = get_connection(target_db)
    try:
        identity_key = "cowrie_log_identity:" + str(target_log.resolve())
        events_processed = 0
        events_inserted = 0

        # Inspect the opened file, not a separate stat of its pathname.
        # A legacy/corrupt checkpoint is replayed from zero with event deduplication.
        with open(target_log, "rb") as f:
            cursor = conn.cursor()
            cursor.execute("BEGIN IMMEDIATE;")
            try:
                current_offset = get_current_offset(conn, offset_key)
                discarding = bool(get_current_offset(conn, discard_key))
                previous = _read_checkpoint(conn, identity_key)
                try:
                    current = _file_checkpoint(f, current_offset, hmac_key)
                except ValueError:
                    current = None
                reset = current is None or previous != current
                if reset:
                    if current_offset:
                        logger.warning("Log identity or boundary changed; replaying active file with deduplication.")
                    current_offset = 0
                    discarding = False
                    current = _file_checkpoint(f, 0, hmac_key)
                processed_offset = current_offset
                if os.fstat(f.fileno()).st_size == current_offset and not reset:
                    conn.rollback()
                    return 0, 0, current_offset
                f.seek(current_offset)
                scanned_bytes = 0
                scanned_records = 0
                while scanned_records < MAX_BATCH_RECORDS:
                    remaining = MAX_BATCH_BYTES - scanned_bytes
                    # Reserve a full record read, except when draining oversized data.
                    if remaining <= 0 or (not discarding and remaining < MAX_RECORD_BYTES + 1):
                        break
                    line_start_offset = f.tell()
                    raw_bytes = f.readline(min(remaining, MAX_RECORD_BYTES + 1))

                    if not raw_bytes:
                        break
                    scanned_bytes += len(raw_bytes)
                    complete = raw_bytes.endswith(b"\n")

                    if discarding or len(raw_bytes) > MAX_RECORD_BYTES:
                        if not discarding:
                            logger.warning("Oversized telemetry record at byte %d; raw log retained.",
                                           line_start_offset)
                        discarding = not complete
                        processed_offset = f.tell()
                        if complete:
                            scanned_records += 1
                        continue

                    # Defer an ordinary incomplete line without advancing its offset.
                    if not complete:
                        logger.debug(
                            "Incomplete line detected at offset %d (length %d bytes); deferring.",
                            line_start_offset,
                            len(raw_bytes),
                        )
                        f.seek(line_start_offset)
                        break

                    processed_offset = f.tell()
                    scanned_records += 1

                    line_str = raw_bytes.decode("utf-8", errors="replace").strip()
                    if not line_str:
                        continue

                    try:
                        record = json.loads(line_str)
                    except (ValueError, RecursionError):
                        logger.warning("Malformed or deeply nested JSON at byte %d; skipping record.",
                                       line_start_offset)
                        continue

                    if not isinstance(record, dict):
                        logger.warning("Record at byte %d is not a JSON object; skipping.", line_start_offset)
                        continue

                    if not _within_json_depth(record):
                        logger.warning("Telemetry nesting limit exceeded at byte %d; skipping record.", line_start_offset)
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
                    try:
                        sanitized_payload = json.dumps(redacted_record, sort_keys=True, allow_nan=False)
                        for value in (event_id, session_id, timestamp, event_type, source_ip, sensor):
                            if value is not None:
                                str(value).encode("utf-8")
                    except (ValueError, UnicodeError):
                        logger.warning("Invalid telemetry value at byte %d; skipping record.", line_start_offset)
                        continue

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
                            _safe_source_port(source_port),
                            str(sensor) if sensor is not None else None,
                            sanitized_payload,
                        ),
                    )
                    if cursor.rowcount > 0:
                        events_inserted += 1

                # Update the persistent offset atomically within the same transaction
                # Do not commit an offset for a file rewritten during this pass.
                if _file_checkpoint(f, current_offset, hmac_key) != current:
                    raise RuntimeError("Log changed during ingestion; retry required")
                checkpoint = _file_checkpoint(f, processed_offset, hmac_key)
                set_current_offset(conn, identity_key, json.dumps(checkpoint, sort_keys=True))
                set_current_offset(conn, offset_key, processed_offset)
                set_current_offset(conn, discard_key, int(discarding))
                conn.commit()

            except Exception:
                conn.rollback()
                logger.exception("Failed during ingestion transaction; rolled back.")
                raise

        return events_processed, events_inserted, processed_offset

    finally:
        conn.close()
