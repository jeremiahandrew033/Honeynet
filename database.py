"""Database management and schema definition for Intelligent Honeypot System."""

from contextlib import closing
from datetime import datetime, timedelta, timezone
from functools import lru_cache
import os
from pathlib import Path
from secrets import token_hex
import sqlite3
from typing import Optional, Tuple, Union

from config import DB_PATH, DEMO_MODE

_EPOCH_UTC = datetime(1970, 1, 1, tzinfo=timezone.utc)


def datetime_to_epoch_us(dt: datetime) -> int:
    """Convert a datetime to exact integer UTC microseconds since Unix epoch (no float rounding)."""
    dt_utc = dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)
    delta = dt_utc - _EPOCH_UTC
    return (delta.days * 86_400 + delta.seconds) * 1_000_000 + delta.microseconds


@lru_cache(maxsize=32768)
def parse_utc_epoch_us(value: Optional[str]) -> Optional[int]:
    """Parse an ISO-8601 timestamp string to exact integer UTC microseconds, or None if invalid."""
    if not value or not isinstance(value, str):
        return None
    text = value.strip()
    if not text:
        return None
    if " " in text and "T" not in text and "t" not in text:
        text = text.replace(" ", "T", 1)
    if text.endswith("Z") or text.endswith("z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    return datetime_to_epoch_us(dt)


def coarse_iso_bounds(
    start_dt: Optional[datetime],
    end_dt: Optional[datetime],
) -> Tuple[Optional[str], Optional[str]]:
    """Return SARGable lexicographical [low, high) bounds covering all valid ISO-8601 timezone offsets."""
    low: Optional[str] = None
    high: Optional[str] = None
    if start_dt is not None:
        s_utc = start_dt.replace(tzinfo=timezone.utc) if start_dt.tzinfo is None else start_dt.astimezone(timezone.utc)
        low = (s_utc - timedelta(days=1)).strftime("%Y-%m-%d")
    if end_dt is not None:
        e_utc = end_dt.replace(tzinfo=timezone.utc) if end_dt.tzinfo is None else end_dt.astimezone(timezone.utc)
        high = (e_utc + timedelta(hours=15)).strftime("%Y-%m-%dT%H:%M:%S") + "z"
    return low, high

AUTH_TABLES = ("operators", "operator_security", "operator_totp_usage", "operator_recovery_codes", "operator_sessions", "auth_audit_log")


def auth_db_path(db_path=None):
    """Normal configured runtime uses a separate identity store.

    Explicit non-runtime DB paths retain combined disposable test compatibility.
    Demo databases stay isolated and disposable, ignoring operational overrides.
    """
    target = Path(db_path if db_path is not None else DB_PATH)
    if DEMO_MODE or target.resolve() != DB_PATH.resolve():
        return target
    separate = Path(os.getenv('HONEYNET_AUTH_DB_PATH', str(DB_PATH.parent / 'auth' / 'auth.db'))).expanduser()
    if separate.resolve() == target.resolve():
        raise RuntimeError('Authentication and telemetry databases must be distinct.')
    return separate


def table_names(conn):
    return {row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}


def require_telemetry_only(conn):
    if table_names(conn).intersection(AUTH_TABLES):
        raise RuntimeError('Combined database detected. Stop all services and run python -m src.db_migration split before startup.')


def get_connection(
    db_path: Optional[Union[str, Path]] = None,
    timeout: float = 30.0,
) -> sqlite3.Connection:
    """Return a configured SQLite database connection.

    Ensures the parent directory exists, sets busy timeout, enables foreign keys,
    row factory, and Write-Ahead Logging (WAL) mode for high-concurrency non-blocking reads.
    """
    target_path = Path(db_path) if db_path is not None else DB_PATH
    target_path.parent.mkdir(parents=True, exist_ok=True)

    conn = sqlite3.connect(str(target_path), timeout=timeout)
    conn.row_factory = sqlite3.Row
    conn.create_function("ts_us", 1, parse_utc_epoch_us, deterministic=True)
    conn.execute("PRAGMA foreign_keys = ON;")
    conn.execute(f"PRAGMA busy_timeout = {int(timeout * 1000)};")
    # WAL mode enables concurrent readers while writing, preventing 'database is locked' errors
    # (Skip memory/temporary databases where WAL is not applicable)
    if str(target_path) != ":memory:" and not str(target_path).startswith("file:"):
        try:
            conn.execute("PRAGMA journal_mode = WAL;")
            conn.execute("PRAGMA synchronous = NORMAL;")
        except sqlite3.OperationalError:
            pass
    return conn


def migrate_sessions_table(conn: sqlite3.Connection) -> None:
    """Safely and idempotently adds missing feature columns to the sessions table."""
    cursor = conn.cursor()
    cursor.execute("PRAGMA table_info(sessions);")
    existing_cols = {row["name"] for row in cursor.fetchall()}

    columns_to_add = [
        ("duration_sec", "REAL DEFAULT 0.0"),
        ("login_attempts", "INTEGER DEFAULT 0"),
        ("login_successes", "INTEGER DEFAULT 0"),
        ("commands_count", "INTEGER DEFAULT 0"),
        ("downloads_count", "INTEGER DEFAULT 0"),
        ("has_suspicious_tool", "INTEGER DEFAULT 0"),
        ("has_root_attempt", "INTEGER DEFAULT 0"),
        ("has_recon_command", "INTEGER DEFAULT 0"),
        ("predicted_label", "TEXT DEFAULT NULL"),
        ("ml_score", "REAL DEFAULT NULL"),
        ("ml_review_required", "INTEGER DEFAULT NULL"),
        ("ml_review_reasons", "TEXT DEFAULT NULL"),
    ]

    for col_name, col_def in columns_to_add:
        if col_name not in existing_cols:
            cursor.execute(f"ALTER TABLE sessions ADD COLUMN {col_name} {col_def};")


def backup_before_security_migration(conn: sqlite3.Connection, db_path=None) -> None:
    """Make a consistent SQLite snapshot before introducing recovery state."""
    tables = {row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    if "operators" not in tables or "operator_security" in tables:
        return
    target = Path(db_path) if db_path is not None else DB_PATH
    if str(target) == ":memory:":
        return
    folder = target.parent / "backups"
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    snapshot = folder / f"pre-recovery-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S')}-{token_hex(4)}.db"
    fd = os.open(snapshot, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    os.close(fd)
    try:
        backup = sqlite3.connect(snapshot)
        try:
            conn.backup(backup)
            if backup.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
                raise RuntimeError("Migration backup integrity check failed.")
        finally:
            backup.close()
    except Exception:
        snapshot.unlink(missing_ok=True)
        raise


def init_db(db_path: Optional[Union[str, Path]] = None, *, combined: Optional[bool] = None) -> None:
    """Initialize SQLite database tables and indexes safely.

    Tables:
      - raw_events: Stores raw ingested Cowrie events with unique event_id constraint.
      - sessions: Tracks individual attacker sessions, lifecycle, and behavioral features.
      - alerts: Records generated security alerts with deduplication constraint.
      - system_state: Key-value runtime state tracker (e.g., ingestion watermarks).
    """
    target = Path(db_path if db_path is not None else DB_PATH)
    if combined is None:
        combined = auth_db_path(target).resolve() == target.resolve()
    conn = get_connection(target)
    try:
        cursor = conn.cursor()
        if combined:
            backup_before_security_migration(conn, target)
        else:
            require_telemetry_only(conn)

        # 1. raw_events table
        cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS raw_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                event_id TEXT NOT NULL UNIQUE,
                session_id TEXT NOT NULL,
                timestamp TEXT NOT NULL,
                event_type TEXT NOT NULL,
                source_ip TEXT,
                source_port INTEGER,
                sensor TEXT,
                raw_payload TEXT NOT NULL,
                created_at TEXT NOT NULL DEFAULT (datetime('now', 'utc'))
            );
            """
        )
        cursor.execute(
            "CREATE INDEX IF NOT EXISTS idx_raw_events_session_id ON raw_events(session_id);"
        )
        cursor.execute(
            "CREATE INDEX IF NOT EXISTS idx_raw_events_timestamp ON raw_events(timestamp);"
        )
        cursor.execute(
            "CREATE INDEX IF NOT EXISTS idx_raw_events_ts_type ON raw_events(timestamp, event_type);"
        )
        cursor.execute(
            "CREATE INDEX IF NOT EXISTS idx_raw_events_source_ip ON raw_events(source_ip);"
        )

        cursor.execute("CREATE INDEX IF NOT EXISTS idx_raw_events_session_type ON raw_events(session_id, event_type, id);")

        # 2. sessions table
        cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS sessions (
                session_id TEXT PRIMARY KEY,
                sensor TEXT,
                start_time TEXT NOT NULL,
                end_time TEXT,
                source_ip TEXT,
                source_port INTEGER,
                protocol TEXT DEFAULT 'ssh',
                status TEXT DEFAULT 'active',
                duration_sec REAL DEFAULT 0.0,
                login_attempts INTEGER DEFAULT 0,
                login_successes INTEGER DEFAULT 0,
                commands_count INTEGER DEFAULT 0,
                downloads_count INTEGER DEFAULT 0,
                has_suspicious_tool INTEGER DEFAULT 0,
                has_root_attempt INTEGER DEFAULT 0,
                has_recon_command INTEGER DEFAULT 0,
                predicted_label TEXT DEFAULT NULL,
                ml_score REAL DEFAULT NULL,
                ml_review_required INTEGER DEFAULT NULL,
                ml_review_reasons TEXT DEFAULT NULL,
                created_at TEXT NOT NULL DEFAULT (datetime('now', 'utc')),
                updated_at TEXT NOT NULL DEFAULT (datetime('now', 'utc'))
            );
            """
        )
        cursor.execute(
            "CREATE INDEX IF NOT EXISTS idx_sessions_source_ip ON sessions(source_ip);"
        )
        cursor.execute(
            "CREATE INDEX IF NOT EXISTS idx_sessions_start_time ON sessions(start_time);"
        )
        cursor.execute(
            "CREATE INDEX IF NOT EXISTS idx_sessions_status ON sessions(status);"
        )

        # Migrate sessions table if it was previously created without the feature columns
        migrate_sessions_table(conn)
        cursor.execute(
            "CREATE INDEX IF NOT EXISTS idx_sessions_start_label_ip ON sessions(start_time, predicted_label, source_ip);"
        )

        # 3. alerts table
        cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                alert_type TEXT NOT NULL,
                severity TEXT NOT NULL,
                session_id TEXT,
                source_ip TEXT,
                fingerprint TEXT NOT NULL UNIQUE,
                details TEXT,
                timestamp TEXT NOT NULL,
                created_at TEXT NOT NULL DEFAULT (datetime('now', 'utc'))
            );
            """
        )
        cursor.execute(
            "CREATE INDEX IF NOT EXISTS idx_alerts_timestamp ON alerts(timestamp);"
        )
        cursor.execute(
            "CREATE INDEX IF NOT EXISTS idx_alerts_severity ON alerts(severity);"
        )
        cursor.execute(
            "CREATE INDEX IF NOT EXISTS idx_alerts_created_at ON alerts(created_at);"
        )

        cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS session_behavior_profiles (
                session_id TEXT PRIMARY KEY REFERENCES sessions(session_id) ON DELETE CASCADE,
                profile_version INTEGER NOT NULL DEFAULT 1,
                summary_json TEXT NOT NULL,
                updated_at TEXT NOT NULL DEFAULT (datetime('now', 'utc'))
            );
            """
        )

        cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS copilot_conversations (
                id TEXT PRIMARY KEY,
                operator_id INTEGER NOT NULL,
                title TEXT NOT NULL,
                created_at TEXT NOT NULL DEFAULT (datetime('now', 'utc')),
                updated_at TEXT NOT NULL DEFAULT (datetime('now', 'utc'))
            );
            """
        )
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_copilot_conv_op ON copilot_conversations(operator_id, updated_at);")
        cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS copilot_messages (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                conversation_id TEXT NOT NULL REFERENCES copilot_conversations(id) ON DELETE CASCADE,
                role TEXT NOT NULL CHECK(role IN ('user', 'assistant')),
                content TEXT NOT NULL,
                citations_json TEXT NOT NULL DEFAULT '{}',
                created_at TEXT NOT NULL DEFAULT (datetime('now', 'utc'))
            );
            """
        )
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_copilot_msg_conv ON copilot_messages(conversation_id, id);")

        cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS generated_reports (
                id TEXT PRIMARY KEY,
                operator_id INTEGER NOT NULL,
                report_type TEXT NOT NULL,
                format TEXT NOT NULL CHECK(format IN ('pdf', 'csv', 'json')),
                title TEXT NOT NULL,
                date_from TEXT,
                date_to TEXT,
                timezone TEXT NOT NULL DEFAULT 'UTC',
                target_id TEXT,
                sha256 TEXT NOT NULL,
                file_path TEXT NOT NULL,
                size_bytes INTEGER NOT NULL,
                status TEXT NOT NULL DEFAULT 'ready',
                created_at TEXT NOT NULL DEFAULT (datetime('now', 'utc'))
            );
            """
        )
        cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS report_schedules (
                id TEXT PRIMARY KEY,
                operator_id INTEGER NOT NULL,
                frequency TEXT NOT NULL CHECK(frequency IN ('daily', 'weekly')),
                enabled INTEGER NOT NULL DEFAULT 0,
                format TEXT NOT NULL DEFAULT 'pdf',
                timezone TEXT NOT NULL DEFAULT 'UTC',
                retention_days INTEGER NOT NULL DEFAULT 30,
                use_ai INTEGER NOT NULL DEFAULT 0,
                last_run_key TEXT,
                last_status TEXT,
                updated_at TEXT NOT NULL DEFAULT (datetime('now', 'utc'))
            );
            """
        )
        cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS session_annotations (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                session_id TEXT NOT NULL,
                operator_id INTEGER NOT NULL,
                operator_name TEXT NOT NULL,
                kind TEXT NOT NULL CHECK(kind IN ('note', 'bookmark')),
                event_id INTEGER,
                body TEXT NOT NULL,
                created_at TEXT NOT NULL DEFAULT (datetime('now', 'utc'))
            );
            """
        )
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_sess_ann_sid ON session_annotations(session_id, id);")

        # 4. system_state table
        cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS system_state (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL,
                updated_at TEXT NOT NULL DEFAULT (datetime('now', 'utc'))
            );
            """
        )

        # Investigation records are separate from immutable detector evidence.
        cursor.execute("""CREATE TABLE IF NOT EXISTS alert_cases (
            alert_id INTEGER PRIMARY KEY REFERENCES alerts(id) ON DELETE RESTRICT,
            status TEXT NOT NULL DEFAULT 'OPEN' CHECK(status IN ('OPEN','ACKNOWLEDGED','INVESTIGATING','RESOLVED','FALSE_POSITIVE')),
            assignee_id INTEGER,
            assignee_name TEXT,
            severity_override TEXT CHECK(severity_override IN ('INFO','WARNING','HIGH','CRITICAL')),
            version INTEGER NOT NULL DEFAULT 0,
            updated_at TEXT NOT NULL DEFAULT (datetime('now','utc'))
        )""")
        cursor.execute("""CREATE TABLE IF NOT EXISTS alert_case_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            alert_id INTEGER NOT NULL REFERENCES alert_cases(alert_id) ON DELETE RESTRICT,
            actor_id INTEGER NOT NULL,
            actor_name TEXT NOT NULL,
            action TEXT NOT NULL,
            note TEXT,
            changes TEXT NOT NULL,
            created_at TEXT NOT NULL DEFAULT (datetime('now','utc'))
        )""")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_case_history_alert ON alert_case_history(alert_id,id)")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_case_status ON alert_cases(status,alert_id)")
        cursor.execute("""CREATE TABLE IF NOT EXISTS detection_policy (
            id INTEGER PRIMARY KEY CHECK(id=1),
            revision INTEGER NOT NULL,
            settings TEXT NOT NULL
        )""")
        cursor.execute("""CREATE TABLE IF NOT EXISTS detection_policy_history (
            revision INTEGER PRIMARY KEY,
            actor_id INTEGER NOT NULL,
            actor_name TEXT NOT NULL,
            settings TEXT NOT NULL,
            reason TEXT NOT NULL,
            created_at TEXT NOT NULL DEFAULT (datetime('now','utc'))
        )""")
        cursor.execute("""CREATE TABLE IF NOT EXISTS iocs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            indicator TEXT NOT NULL,
            indicator_type TEXT NOT NULL CHECK(indicator_type IN ('ip','domain','hash','url','username')),
            severity TEXT NOT NULL CHECK(severity IN ('INFO','WARNING','HIGH','CRITICAL')),
            source TEXT NOT NULL DEFAULT 'manual',
            notes TEXT NOT NULL DEFAULT '',
            created_by TEXT NOT NULL,
            created_at TEXT NOT NULL DEFAULT (datetime('now','utc')),
            updated_at TEXT NOT NULL DEFAULT (datetime('now','utc')),
            UNIQUE(indicator, indicator_type)
        )""")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_iocs_type_sev ON iocs(indicator_type, severity)")
        # Track watchlist changes in the same transaction as IOC CRUD. This
        # invalidates incremental detection even when values are changed back.
        for operation in ("INSERT", "UPDATE", "DELETE"):
            cursor.execute(f"""CREATE TRIGGER IF NOT EXISTS iocs_revision_{operation.lower()}
                AFTER {operation} ON iocs BEGIN
                    INSERT INTO system_state(key,value) VALUES('ioc_revision','1')
                    ON CONFLICT(key) DO UPDATE SET value=CAST(value AS INTEGER)+1,
                    updated_at=datetime('now','utc');
                END""")

        if combined:
            create_auth_schema(conn)

        conn.commit()
    finally:
        conn.close()


def create_auth_schema(conn):
    cursor = conn.cursor()
    # 5. operators table (Argon2id password hashing, roles, TOTP, lockout)
    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS operators (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL CHECK(role IN ('admin', 'analyst', 'viewer')),
            totp_secret TEXT DEFAULT NULL,
            totp_enabled INTEGER NOT NULL DEFAULT 0,
            is_active INTEGER NOT NULL DEFAULT 1,
            failed_login_attempts INTEGER NOT NULL DEFAULT 0,
            locked_until TEXT DEFAULT NULL,
            created_at TEXT NOT NULL DEFAULT (datetime('now', 'utc')),
            updated_at TEXT NOT NULL DEFAULT (datetime('now', 'utc'))
        );
        """
    )
    cursor.execute(
        "CREATE INDEX IF NOT EXISTS idx_operators_username ON operators(username);"
    )

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS operator_security (
            operator_id INTEGER PRIMARY KEY REFERENCES operators(id) ON DELETE CASCADE,
            must_change_password INTEGER NOT NULL DEFAULT 0 CHECK(must_change_password IN (0,1)),
            must_enroll_totp INTEGER NOT NULL DEFAULT 0 CHECK(must_enroll_totp IN (0,1)),
            auth_epoch INTEGER NOT NULL DEFAULT 0
        )
    """)

    cursor.execute("""CREATE TABLE IF NOT EXISTS operator_totp_usage (
        operator_id INTEGER PRIMARY KEY REFERENCES operators(id) ON DELETE CASCADE,
        last_step INTEGER NOT NULL
    )""")
    cursor.execute("""CREATE TABLE IF NOT EXISTS operator_recovery_codes (
        operator_id INTEGER NOT NULL REFERENCES operators(id) ON DELETE CASCADE,
        code_hash TEXT NOT NULL,
        PRIMARY KEY(operator_id, code_hash)
    )""")

    # 6. operator_sessions table (SHA-256 session token hashes, sliding expiry)
    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS operator_sessions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            operator_id INTEGER NOT NULL REFERENCES operators(id) ON DELETE CASCADE,
            session_token_hash TEXT NOT NULL UNIQUE,
            user_agent TEXT,
            ip_address TEXT,
            expires_at TEXT NOT NULL,
            created_at TEXT NOT NULL DEFAULT (datetime('now', 'utc')),
            last_seen_at TEXT NOT NULL DEFAULT (datetime('now', 'utc'))
        );
        """
    )
    cursor.execute(
        "CREATE INDEX IF NOT EXISTS idx_sessions_token_hash ON operator_sessions(session_token_hash);"
    )
    cursor.execute(
        "CREATE INDEX IF NOT EXISTS idx_sessions_expires_at ON operator_sessions(expires_at);"
    )

    # 7. auth_audit_log table (Immutable security & authentication event records)
    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS auth_audit_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            event_type TEXT NOT NULL,
            username TEXT,
            ip_address TEXT,
            user_agent TEXT,
            details TEXT,
            timestamp TEXT NOT NULL DEFAULT (datetime('now', 'utc'))
        );
        """
    )
    cursor.execute(
        "CREATE INDEX IF NOT EXISTS idx_auth_audit_timestamp ON auth_audit_log(timestamp);"
    )



def init_auth_db(db_path=None):
    target = auth_db_path(db_path)
    configured = auth_db_path(DB_PATH)
    if not DEMO_MODE and target.resolve() == configured.resolve():
        # Never silently start an empty identity store beside legacy accounts.
        if not DB_PATH.exists():
            init_db(DB_PATH, combined=False)
        else:
            with closing(get_connection(DB_PATH)) as telemetry:
                require_telemetry_only(telemetry)
        target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        if target.is_symlink():
            raise RuntimeError("Identity database must not be a symlink.")
        if not target.exists():
            try:
                fd = os.open(target, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            except FileExistsError:
                pass
            else:
                os.close(fd)
        conn = get_connection(target)
        try:
            if table_names(conn).intersection({'raw_events', 'sessions', 'alerts', 'system_state'}):
                raise RuntimeError('Identity store must not contain telemetry tables.')
            if not set(AUTH_TABLES).issubset(table_names(conn)):
                backup_before_security_migration(conn, target)
                create_auth_schema(conn)
                conn.commit()
        finally:
            conn.close()
    else:
        init_db(target, combined=True)
    return target


def init_runtime():
    init_db()
    init_auth_db()
