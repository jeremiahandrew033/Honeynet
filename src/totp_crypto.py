"""Versioned authenticated encryption for stored TOTP secrets.

The key is a separate file, never a database column. Key creation is serialized
by the caller's SQLite write transaction. No plaintext fallback on login.
"""
import argparse
import base64
import binascii
import os
from pathlib import Path
import re
import stat

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from config import DB_PATH, DEMO_MODE, DEMO_ROOT
from database import auth_db_path

PREFIX = "enc:v1:"


class TotpStorageError(RuntimeError):
    """Generic error: never include a secret, ciphertext or key in messages."""


def key_path(db_path=None):
    db = Path(db_path if db_path is not None else DB_PATH).resolve()
    if DEMO_MODE:
        if DEMO_ROOT is None or not db.is_relative_to(DEMO_ROOT):
            raise TotpStorageError("Invalid demo database location.")
    elif db in (Path(DB_PATH).resolve(), auth_db_path(DB_PATH).resolve()) and os.getenv("HONEYNET_TOTP_KEY_PATH"):
        target = Path(os.environ["HONEYNET_TOTP_KEY_PATH"]).expanduser()
        if target.resolve() == db:
            raise TotpStorageError("Encryption key must be separate from the database.")
        return target
    return db.parent / ".secrets" / (db.name + ".totp.key")


def _read_key(path):
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    with os.fdopen(os.open(path, flags), "rb") as handle:
        metadata = os.fstat(handle.fileno())
        if not stat.S_ISREG(metadata.st_mode):
            raise TotpStorageError("Invalid authenticator key file.")
        if os.name != "nt" and metadata.st_mode & 0o077:
            raise TotpStorageError("Authenticator key permissions must be private.")
        key = handle.read(33)
    if len(key) != 32:
        raise TotpStorageError("Invalid authenticator key file.")
    return key


def _load_key(db_path=None, *, allow_create=False):
    path = key_path(db_path)
    try:
        try:
            return _read_key(path)
        except FileNotFoundError:
            if not allow_create:
                raise TotpStorageError("Authenticator encryption key unavailable.") from None
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
        try:
            fd = os.open(path, flags, 0o600)
        except FileExistsError:
            return _read_key(path)
        with os.fdopen(fd, "wb") as handle:
            handle.write(AESGCM.generate_key(bit_length=256))
            handle.flush()
            os.fsync(handle.fileno())
        return _read_key(path)
    except OSError:
        raise TotpStorageError("Authenticator encryption key unavailable.") from None


def _normalize_secret(secret):
    if not isinstance(secret, str) or not re.fullmatch(r"[A-Za-z2-7]{16,128}", secret):
        raise TotpStorageError("Invalid authenticator secret.")
    normalized = secret.upper()
    try:
        base64.b32decode(normalized + "=" * (-len(normalized) % 8))
    except (ValueError, binascii.Error):
        raise TotpStorageError("Invalid authenticator secret.") from None
    return normalized


def _aad(username):
    return b"honeynet-totp-v1\x00" + username.encode("utf-8")


def _encrypt(key, username, secret):
    nonce = os.urandom(12)
    encrypted = AESGCM(key).encrypt(nonce, _normalize_secret(secret).encode("ascii"), _aad(username))
    return PREFIX + base64.urlsafe_b64encode(nonce + encrypted).decode("ascii")


def _decrypt(key, username, stored):
    if not isinstance(stored, str) or not stored.startswith(PREFIX):
        raise TotpStorageError("Authenticator secret requires migration or recovery.")
    try:
        blob = base64.b64decode(stored[len(PREFIX):], altchars=b"-_", validate=True)
        if len(blob) < 29:
            raise ValueError("Invalid encrypted value")
        result = AESGCM(key).decrypt(blob[:12], blob[12:], _aad(username)).decode("ascii")
        return _normalize_secret(result)
    except (InvalidTag, ValueError, UnicodeError, binascii.Error):
        raise TotpStorageError("Authenticator secret could not be decrypted.") from None


def encrypt_for_operator(conn, username, secret, db_path=None):
    """Call only inside BEGIN IMMEDIATE; refuse to replace a lost existing key."""
    if not conn.in_transaction:
        raise TotpStorageError("Authenticator storage requires a write transaction.")
    existing = conn.execute(
        "SELECT username, totp_secret FROM operators WHERE totp_secret LIKE 'enc:%' LIMIT 1"
    ).fetchone()
    key = _load_key(db_path, allow_create=existing is None)
    if existing is not None:
        # Detect a wrong replacement key before adding mixed-key ciphertext.
        _decrypt(key, existing["username"], existing["totp_secret"])
    return _encrypt(key, username, secret)


def decrypt_for_operator(username, stored, db_path=None):
    if not isinstance(stored, str) or not stored.startswith(PREFIX):
        raise TotpStorageError("Authenticator secret requires migration or recovery.")
    return _decrypt(_load_key(db_path), username, stored)


def migrate_legacy(db_path=None):
    """Offline, transactional migration. Existing ciphertext is verified, not replaced."""
    from database import get_connection
    db = Path(db_path if db_path is not None else auth_db_path())
    if DEMO_MODE or not db.is_file():
        raise TotpStorageError("Migration requires an existing operational database.")
    conn = get_connection(db)
    try:
        conn.execute("PRAGMA secure_delete=ON")
        conn.execute("BEGIN IMMEDIATE")
        rows = conn.execute(
            "SELECT id, username, totp_secret, totp_enabled FROM operators "
            "WHERE totp_secret IS NOT NULL OR totp_enabled=1"
        ).fetchall()
        if not rows:
            conn.commit()
            return 0
        if any(not row["totp_secret"] for row in rows):
            raise TotpStorageError("Incomplete authenticator state; recover the affected account.")
        existing = any(row["totp_secret"].startswith("enc:") for row in rows)
        key = _load_key(db, allow_create=not existing)
        migrated = 0
        for row in rows:
            secret = row["totp_secret"]
            if secret.startswith("enc:"):
                _decrypt(key, row["username"], secret)
                continue
            encrypted = _encrypt(key, row["username"], secret)
            conn.execute("UPDATE operators SET totp_secret=? WHERE id=?", (encrypted, row["id"]))
            migrated += 1
        conn.commit()
        return migrated
    finally:
        conn.close()


def main():
    parser = argparse.ArgumentParser(description="Migrate legacy TOTP secrets to authenticated encryption.")
    parser.add_argument("command", choices=["migrate"])
    parser.add_argument("--db-path", type=Path, default=auth_db_path())
    args = parser.parse_args()
    try:
        count = migrate_legacy(args.db_path)
    except TotpStorageError as exc:
        parser.exit(1, f"Migration refused: {exc}\n")
    print(f"Authenticator migration completed: {count} legacy secret(s) encrypted.")


if __name__ == "__main__":
    main()
