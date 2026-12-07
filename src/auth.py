"""Authentication, session management, and Role-Based Access Control (RBAC) engine.

Security Guarantees:
- Passwords hashed using Argon2id with OWASP-recommended parameters.
- Session tokens are 256-bit cryptographically secure strings, stored as SHA-256 hashes.
- Failed attempts audited without attacker-triggered global account lockout.
- Non-enumerating authentication error responses.
- Implements 3 strictly enforced roles: admin, analyst, viewer.
- Full immutable audit logging of authentication and authorization events.
"""

from datetime import datetime, timedelta, timezone
import hashlib
import logging
from pathlib import Path
import secrets
from typing import Any, Dict, List, Optional, Tuple, Union

from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError, VerificationError

from config import DB_PATH, DEMO_MODE, DEMO_USERNAMES
from database import get_connection, init_auth_db, auth_db_path
from src.totp_crypto import TotpStorageError, encrypt_for_operator, decrypt_for_operator
from src.mfa import matching_totp_step, consume_totp_step, recovery_digest, clear_factor_state

logger = logging.getLogger("honeynet.auth")

# Argon2id password hasher with high security work factors
ph = PasswordHasher(
    time_cost=3,
    memory_cost=65536,  # 64 MB
    parallelism=4,
    hash_len=32,
    salt_len=16,
)

ROLE_HIERARCHY = {
    "admin": 3,
    "analyst": 2,
    "viewer": 1,
}

FAILED_ATTEMPT_ALERT_THRESHOLD = 5
SESSION_LIFETIME_HOURS = 12
SESSION_IDLE_MINUTES = 30


def hash_password(password: str) -> str:
    """Hash password string using Argon2id."""
    return ph.hash(password)


def verify_password(password_hash: str, password: str) -> bool:
    """Verify password against Argon2id hash. Returns True on match, False on mismatch."""
    try:
        return ph.verify(password_hash, password)
    except (VerifyMismatchError, VerificationError):
        return False
    except Exception as exc:
        logger.error("Unexpected error during password verification: %s", exc)
        return False


def hash_token(token: str) -> str:
    """Compute SHA-256 hash of a session token for secure database storage."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def log_audit_event(
    event_type: str,
    username: Optional[str] = None,
    ip_address: Optional[str] = None,
    user_agent: Optional[str] = None,
    details: Optional[str] = None,
    db_path: Optional[Union[str, Path]] = None,
) -> None:
    """Append immutable audit log entry."""
    db_path = auth_db_path(db_path)
    conn = get_connection(db_path)
    try:
        cur = conn.cursor()
        cur.execute(
            """
            INSERT INTO auth_audit_log (event_type, username, ip_address, user_agent, details, timestamp)
            VALUES (?, ?, ?, ?, ?, datetime('now', 'utc'));
            """,
            (event_type, username, ip_address, user_agent, details),
        )
        conn.commit()
    except Exception as exc:
        logger.error("Failed to write audit log: %s", exc)
    finally:
        conn.close()


def create_operator(
    username: str,
    password: str,
    role: str = "analyst",
    totp_secret: Optional[str] = None,
    db_path: Optional[Union[str, Path]] = None,
) -> Dict[str, Any]:
    """Provision a new operator account."""
    if not DEMO_MODE and username.strip().casefold() in DEMO_USERNAMES:
        raise ValueError("Reserved demo username.")
    if role not in ROLE_HIERARCHY:
        raise ValueError(f"Invalid role: {role}. Must be one of {list(ROLE_HIERARCHY.keys())}")
    if len(password) < 8:
        raise ValueError("Password must be at least 8 characters long.")
    if not username or len(username) < 3:
        raise ValueError("Username must be at least 3 characters long.")

    db_path = init_auth_db(db_path)
    conn = get_connection(db_path)
    try:
        cur = conn.cursor()
        cur.execute("SELECT id FROM operators WHERE username = ?;", (username,))
        if cur.fetchone():
            raise ValueError(f"Operator username '{username}' already exists.")

        pwd_hash = hash_password(password)
        totp_enabled = 1 if totp_secret else 0
        cur.execute("BEGIN IMMEDIATE")
        stored_secret = encrypt_for_operator(conn, username, totp_secret, db_path) if totp_secret else None

        cur.execute(
            """
            INSERT INTO operators (username, password_hash, role, totp_secret, totp_enabled)
            VALUES (?, ?, ?, ?, ?);
            """,
            (username, pwd_hash, role, stored_secret, totp_enabled),
        )
        op_id = cur.lastrowid
        conn.commit()

        log_audit_event("OPERATOR_CREATED", username=username, details=f"Role: {role}", db_path=db_path)
        return {
            "id": op_id,
            "username": username,
            "role": role,
            "totp_enabled": bool(totp_enabled),
        }
    finally:
        conn.close()


def enrollment_required(role, totp_enabled, required=False):
    """Normal privileged accounts require a verified factor; demo roles remain isolated."""
    return bool(required or (not DEMO_MODE and role in ('admin', 'analyst') and not totp_enabled))


def authenticate_operator(
    username: str,
    password: str,
    totp_code: Optional[str] = None,
    ip_address: Optional[str] = None,
    user_agent: Optional[str] = None,
    db_path: Optional[Union[str, Path]] = None,
    allow_recovery: bool = False,
) -> Tuple[bool, Optional[str], Optional[Dict[str, Any]]]:
    """Authenticate operator credentials, verify TOTP if enabled, and audit failures.

    Returns:
        (success: bool, error_message: Optional[str], operator_data: Optional[Dict])
    """
    if not DEMO_MODE and username.strip().casefold() in DEMO_USERNAMES:
        hash_password("dummy-password-for-timing")
        return False, "Invalid credentials.", None
    db_path = init_auth_db(db_path)
    conn = get_connection(db_path)
    try:
        cur = conn.cursor()
        cur.execute(
            """
            SELECT id, username, password_hash, role, totp_secret, totp_enabled,
                   is_active, failed_login_attempts, locked_until,
                   COALESCE(sec.must_change_password,0) AS must_change_password,
                   COALESCE(sec.must_enroll_totp,0) AS must_enroll_totp,
                   COALESCE(sec.auth_epoch,0) AS auth_epoch
            FROM operators LEFT JOIN operator_security sec ON sec.operator_id=operators.id
            WHERE username = ?;
            """,
            (username,),
        )
        row = cur.fetchone()

        if not row:
            # Constant-time mitigation against user enumeration
            hash_password("dummy-password-for-timing")
            log_audit_event("LOGIN_FAILED_UNKNOWN_USER", username=username, ip_address=ip_address, user_agent=user_agent, db_path=db_path)
            return False, "Invalid credentials.", None

        op = dict(row)

        # 1. Check account active status
        if not op["is_active"]:
            log_audit_event("LOGIN_FAILED_DEACTIVATED", username=username, ip_address=ip_address, db_path=db_path)
            return False, "Account has been deactivated by administrator.", None

        # Legacy locked_until values are diagnostic only. Remote failures must
        # never disable the account for every source.
        def record_failure(event_type: str) -> None:
            # Atomic increment avoids lost counts under concurrent failed attempts.
            cur.execute(
                """UPDATE operators SET failed_login_attempts =
                    MIN(failed_login_attempts + 1, 2147483647), locked_until = NULL,
                    updated_at = datetime('now', 'utc') WHERE id = ?""",
                (op["id"],),
            )
            failed = cur.execute(
                "SELECT failed_login_attempts FROM operators WHERE id = ?", (op["id"],)
            ).fetchone()[0]
            conn.commit()
            log_audit_event(event_type, username=username, ip_address=ip_address,
                            user_agent=user_agent, db_path=db_path)
            if failed == FAILED_ATTEMPT_ALERT_THRESHOLD:
                log_audit_event("ACCOUNT_REPEATED_FAILURES", username=username,
                                ip_address=ip_address, details="Repeated failed authentication; account remains enabled.",
                                db_path=db_path)

        if not verify_password(op["password_hash"], password):
            record_failure("LOGIN_FAILED_CREDENTIALS")
            return False, "Invalid credentials.", None

        # Verify the factor outside the write lock; consume the counter/code
        # only after rechecking account state inside a serialized transaction.
        step = None
        recovery = None
        if op["totp_enabled"]:
            if not totp_code:
                return False, "TOTP 2FA code required for this account.", None
            candidate = totp_code.strip()
            recovery = recovery_digest(candidate) if allow_recovery else None
            if recovery is None:
                try:
                    secret = decrypt_for_operator(op["username"], op["totp_secret"], db_path)
                except TotpStorageError:
                    log_audit_event("LOGIN_FAILED_TOTP_STORAGE", username=username, ip_address=ip_address, db_path=db_path)
                    return False, "Invalid credentials.", None
                step = matching_totp_step(secret, candidate)
                if step is None:
                    record_failure("LOGIN_FAILED_TOTP")
                    return False, "Invalid two-factor authentication code.", None
        elif totp_code:
            # A used recovery code must not authenticate again as a factor.
            record_failure("LOGIN_FAILED_UNEXPECTED_FACTOR")
            return False, "Invalid two-factor authentication code.", None

        cur.execute("BEGIN IMMEDIATE")
        current = cur.execute("""SELECT o.password_hash,o.totp_secret,o.totp_enabled,o.is_active,o.role,
            COALESCE(sec.auth_epoch,0) AS auth_epoch FROM operators o
            LEFT JOIN operator_security sec ON sec.operator_id=o.id WHERE o.id=?""", (op["id"],)).fetchone()
        if not current or not current["is_active"] or any(
            current[k] != op[k] for k in ("password_hash", "totp_secret", "totp_enabled", "role", "auth_epoch")
        ):
            conn.rollback()
            return False, "Invalid credentials.", None

        if recovery is not None:
            consumed = cur.execute("DELETE FROM operator_recovery_codes WHERE operator_id=? AND code_hash=?",
                                   (op["id"], recovery)).rowcount
            if consumed != 1:
                record_failure("LOGIN_FAILED_RECOVERY_CODE")
                return False, "Invalid two-factor authentication code.", None
            # Recovery is not a permanent second-factor bypass. Reset the factor,
            # invalidate all remaining codes and sessions, and require enrollment.
            clear_factor_state(conn, op["id"])
            cur.execute("UPDATE operators SET totp_secret=NULL,totp_enabled=0 WHERE id=?", (op["id"],))
            cur.execute("""INSERT INTO operator_security(operator_id,must_enroll_totp,auth_epoch)
                VALUES(?,1,1) ON CONFLICT(operator_id) DO UPDATE SET
                must_enroll_totp=1,auth_epoch=auth_epoch+1""", (op["id"],))
            cur.execute("DELETE FROM operator_sessions WHERE operator_id=?", (op["id"],))
            cur.execute("INSERT INTO auth_audit_log(event_type,username) VALUES(?,?)",
                        ("RECOVERY_CODE_USED", op["username"]))
            op["totp_enabled"] = 0
            op["must_enroll_totp"] = 1
            op["auth_epoch"] += 1
        elif step is not None and not consume_totp_step(conn, op["id"], step):
            record_failure("LOGIN_FAILED_TOTP_REPLAY")
            return False, "Invalid two-factor authentication code.", None

        # 5. Success - Reset failed login attempts and clear locks
        cur.execute(
            """
            UPDATE operators
            SET failed_login_attempts = 0, locked_until = NULL, updated_at = datetime('now', 'utc')
            WHERE id = ?;
            """,
            (op["id"],),
        )
        conn.commit()

        log_audit_event("LOGIN_SUCCESS", username=username, ip_address=ip_address, user_agent=user_agent, db_path=db_path)
        return True, None, {
            "id": op["id"],
            "username": op["username"],
            "role": op["role"],
            "totp_enabled": bool(op["totp_enabled"]),
            "must_change_password": bool(op["must_change_password"]),
            "must_enroll_totp": enrollment_required(op["role"], op["totp_enabled"], op["must_enroll_totp"]),
            "auth_epoch": op["auth_epoch"],
        }
    finally:
        conn.close()


def create_session(
    operator_id: int,
    ip_address: Optional[str] = None,
    user_agent: Optional[str] = None,
    db_path: Optional[Union[str, Path]] = None,
    expected_epoch: Optional[int] = None,
    cookie_session: bool = False,
) -> str:
    """Generate 256-bit cryptographically secure session token and store its SHA-256 hash."""
    raw_token = ("web." if cookie_session else "") + secrets.token_urlsafe(32)
    token_h = hash_token(raw_token)
    expires_dt = datetime.now(timezone.utc) + timedelta(hours=SESSION_LIFETIME_HOURS)

    db_path = auth_db_path(db_path)
    conn = get_connection(db_path)
    try:
        cur = conn.cursor()
        cur.execute("BEGIN IMMEDIATE")
        if expected_epoch is not None:
            row = cur.execute("""SELECT o.is_active,COALESCE(s.auth_epoch,0) AS auth_epoch
                FROM operators o LEFT JOIN operator_security s ON s.operator_id=o.id WHERE o.id=?""", (operator_id,)).fetchone()
            if not row or not row["is_active"] or row["auth_epoch"] != expected_epoch:
                raise ValueError("Account changed during authentication.")
        cur.execute(
            """
            INSERT INTO operator_sessions (operator_id, session_token_hash, user_agent, ip_address, expires_at)
            VALUES (?, ?, ?, ?, ?);
            """,
            (operator_id, token_h, user_agent, ip_address, expires_dt.isoformat()),
        )
        conn.commit()
        return raw_token
    finally:
        conn.close()


def validate_session(
    token: str,
    db_path: Optional[Union[str, Path]] = None,
) -> Optional[Dict[str, Any]]:
    """Validate token hash, verify expiration, update last_seen, and return operator data."""
    if not token:
        return None

    token_h = hash_token(token)
    db_path = auth_db_path(db_path)
    if not db_path.is_file():
        return None
    conn = get_connection(db_path)
    try:
        if not conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='operator_security'").fetchone():
            conn.close()
            init_auth_db(db_path)
            conn = get_connection(db_path)
        cur = conn.cursor()
        cur.execute(
            """
            SELECT s.id AS session_id, s.expires_at, s.last_seen_at, o.id AS operator_id,
                   o.username, o.role, o.is_active, o.totp_enabled,
                   COALESCE(sec.must_change_password,0) AS must_change_password,
                   COALESCE(sec.must_enroll_totp,0) AS must_enroll_totp,
                   COALESCE(sec.auth_epoch,0) AS auth_epoch
            FROM operator_sessions s
            JOIN operators o ON s.operator_id = o.id
            LEFT JOIN operator_security sec ON sec.operator_id=o.id
            WHERE s.session_token_hash = ?;
            """,
            (token_h,),
        )
        row = cur.fetchone()
        if not row:
            return None

        data = dict(row)
        if not data["is_active"] or (not DEMO_MODE and data["username"].strip().casefold() in DEMO_USERNAMES):
            return None

        # Check expiration
        now_utc = datetime.now(timezone.utc)
        try:
            expires_dt = datetime.fromisoformat(data["expires_at"].replace("Z", "+00:00"))
            last_seen = datetime.fromisoformat(data["last_seen_at"].replace("Z", "+00:00"))
            if expires_dt.tzinfo is None:
                expires_dt = expires_dt.replace(tzinfo=timezone.utc)
            if last_seen.tzinfo is None:
                last_seen = last_seen.replace(tzinfo=timezone.utc)
            invalid = (now_utc >= expires_dt
                       or now_utc - last_seen >= timedelta(minutes=SESSION_IDLE_MINUTES)
                       or last_seen > now_utc + timedelta(seconds=60)
                       or last_seen > expires_dt)
        except (ValueError, TypeError, AttributeError, OverflowError):
            # Invalid persisted timestamps must never cause an authenticated request
            # to fail open or produce an unhandled server error.
            invalid = True
        if invalid:
            # Expired or corrupt session - purge
            cur.execute("DELETE FROM operator_sessions WHERE id = ?;", (data["session_id"],))
            conn.commit()
            return None

        # Slide last_seen_at
        cur.execute(
            "UPDATE operator_sessions SET last_seen_at = datetime('now', 'utc') WHERE id = ?;",
            (data["session_id"],),
        )
        conn.commit()
        if cur.rowcount != 1:
            # A concurrent revocation may have removed the session after lookup.
            return None

        return {
            "operator_id": data["operator_id"],
            "username": data["username"],
            "role": data["role"],
            "totp_enabled": bool(data["totp_enabled"]),
            "must_change_password": bool(data["must_change_password"]),
            "must_enroll_totp": enrollment_required(data["role"], data["totp_enabled"], data["must_enroll_totp"]),
            "auth_epoch": data["auth_epoch"],
        }
    finally:
        conn.close()


def revoke_session(
    token: str,
    db_path: Optional[Union[str, Path]] = None,
) -> bool:
    """Invalidate active session token in SQLite."""
    if not token:
        return False

    token_h = hash_token(token)
    db_path = auth_db_path(db_path)
    conn = get_connection(db_path)
    try:
        cur = conn.cursor()
        cur.execute("DELETE FROM operator_sessions WHERE session_token_hash = ?;", (token_h,))
        conn.commit()
        return cur.rowcount > 0
    finally:
        conn.close()


def has_permission(user_role: str, required_role: str) -> bool:
    """Check if user_role satisfies required_role in the hierarchy."""
    user_level = ROLE_HIERARCHY.get(user_role, 0)
    req_level = ROLE_HIERARCHY.get(required_role, 99)
    return user_level >= req_level
