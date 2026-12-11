"""TOTP replay protection and high-entropy, single-use recovery credentials."""
import hashlib
import hmac
import re
import secrets
from time import time

import pyotp

RECOVERY_CODE_COUNT = 8


def matching_totp_step(secret: str, code: str) -> int | None:
    """Find the newest matching 30-second counter in a bounded clock-skew window."""
    if not isinstance(code, str) or not re.fullmatch(r"[0-9]{6}", code):
        return None
    current = int(time()) // 30
    totp = pyotp.TOTP(secret)
    for step in (current + 1, current, current - 1):
        if hmac.compare_digest(totp.at(step * 30), code):
            return step
    return None


def consume_totp_step(conn, operator_id: int, step: int) -> bool:
    """Atomically accept only counters newer than the last accepted counter."""
    cur = conn.execute(
        """INSERT INTO operator_totp_usage(operator_id,last_step) VALUES(?,?)
        ON CONFLICT(operator_id) DO UPDATE SET last_step=excluded.last_step
        WHERE excluded.last_step > operator_totp_usage.last_step""",
        (operator_id, step),
    )
    return cur.rowcount == 1


def recovery_digest(code: str) -> str | None:
    """128-bit random codes need no expensive password hash; never log them."""
    if not isinstance(code, str) or not re.fullmatch(r"[0-9a-fA-F]{32}", code):
        return None
    return hashlib.sha256(("honeynet-recovery-v1:" + code.lower()).encode("ascii")).hexdigest()


def replace_recovery_codes(conn, operator_id: int) -> list[str]:
    """Inside the caller's transaction; plaintext returned once to the owner."""
    codes = [secrets.token_hex(16) for _ in range(RECOVERY_CODE_COUNT)]
    conn.execute("DELETE FROM operator_recovery_codes WHERE operator_id=?", (operator_id,))
    conn.executemany(
        "INSERT INTO operator_recovery_codes(operator_id,code_hash) VALUES(?,?)",
        ((operator_id, recovery_digest(code)) for code in codes),
    )
    return codes


def clear_factor_state(conn, operator_id: int) -> None:
    conn.execute("DELETE FROM operator_totp_usage WHERE operator_id=?", (operator_id,))
    conn.execute("DELETE FROM operator_recovery_codes WHERE operator_id=?", (operator_id,))
