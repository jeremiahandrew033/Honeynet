"""Offline, resumable split of a legacy combined database.

The destination is committed and verified before deleting source auth tables.
No cross-database atomic commit is assumed. If interrupted, rerun offline.
"""
import argparse
from contextlib import closing
from datetime import datetime, timezone
import os
from pathlib import Path
import sqlite3
from secrets import token_hex

from config import DB_PATH, DEMO_MODE
from database import AUTH_TABLES, auth_db_path, create_auth_schema, get_connection, init_runtime, table_names
from src.totp_crypto import TotpStorageError, _read_key, _decrypt, key_path

COPY_TABLES = tuple(t for t in AUTH_TABLES if t != "operator_sessions")


def _new_private_file(path, content=None):
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600), "wb") as f:
        if content is not None:
            f.write(content)
        f.flush()
        os.fsync(f.fileno())


def _snapshot(source, destination):
    folder = destination.parent / "backups"
    path = folder / ("pre-split-" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S") + "-" + token_hex(4) + ".db")
    _new_private_file(path)
    try:
        with closing(sqlite3.connect(source)) as src, closing(sqlite3.connect(path)) as dst:
            src.backup(dst)
            if dst.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
                raise RuntimeError("Backup verification failed.")
    except Exception:
        path.unlink(missing_ok=True)
        raise
    return path


def _rows(conn, table, columns):
    names = ",".join('"' + name + '"' for name in columns)
    # Sort by every column using SQLite's deterministic order.
    return conn.execute(f'SELECT {names} FROM "{table}" ORDER BY {names}').fetchall()


def _copy_or_verify(source, dest, source_tables):
    for table in COPY_TABLES:
        target_cols = [r["name"] for r in dest.execute(f'PRAGMA table_info("{table}")')]
        if table not in source_tables:
            if dest.execute(f'SELECT COUNT(*) FROM "{table}"').fetchone()[0]:
                raise RuntimeError("Destination contains unrelated identity state.")
            continue
        source_cols = [r["name"] for r in source.execute(f'PRAGMA table_info("{table}")')]
        if set(source_cols) != set(target_cols):
            raise RuntimeError("Unsupported legacy schema; use the preceding V3 release to upgrade it first.")
        expected = [tuple(r) for r in _rows(source, table, target_cols)]
        actual = [tuple(r) for r in _rows(dest, table, target_cols)]
        if actual and actual != expected:
            raise RuntimeError("Destination identity data differs; refusing to overwrite it.")
        if not actual and expected:
            names = ",".join('"' + name + '"' for name in target_cols)
            marks = ",".join("?" for _ in target_cols)
            dest.executemany(f'INSERT INTO "{table}" ({names}) VALUES ({marks})', expected)
        if [tuple(r) for r in _rows(dest, table, target_cols)] != expected:
            raise RuntimeError("Identity copy verification failed.")
    if "sqlite_sequence" in source_tables:
        for table in ("operators", "auth_audit_log"):
            row = source.execute("SELECT seq FROM sqlite_sequence WHERE name=?", (table,)).fetchone()
            if row:
                current = dest.execute("SELECT seq FROM sqlite_sequence WHERE name=?", (table,)).fetchone()
                if not current:
                    dest.execute("INSERT INTO sqlite_sequence(name,seq) VALUES(?,?)", (table, row[0]))
                elif current[0] < row[0]:
                    dest.execute("UPDATE sqlite_sequence SET seq=? WHERE name=?", (row[0], table))


def _copy_key(source, destination, conn):
    encrypted = conn.execute("SELECT username,totp_secret FROM operators WHERE totp_secret LIKE 'enc:%'").fetchall()
    if not encrypted:
        return None
    old, new = key_path(source), key_path(destination)
    key = _read_key(old)
    for row in encrypted:
        _decrypt(key, row["username"], row["totp_secret"])
    if old.resolve() != new.resolve():
        if not new.exists():
            _new_private_file(new, key)
        if _read_key(new) != key:
            raise TotpStorageError("Destination authenticator key differs.")
    return old if old.resolve() != new.resolve() else None


def split_database(source=None, destination=None):
    if DEMO_MODE:
        raise RuntimeError("Cannot migrate a demo database.")
    source = Path(source if source is not None else DB_PATH).resolve()
    destination = Path(destination if destination is not None else auth_db_path())
    if destination.is_symlink():
        raise RuntimeError('Identity database must not be a symlink.')
    destination = destination.resolve()
    if source == destination:
        raise RuntimeError("Source and destination must be distinct.")
    if not source.is_file():
        if destination.exists():
            raise RuntimeError("Source telemetry database missing while identity store exists.")
        return {"migrated": False, "accounts": 0, "backup": None}
    with closing(get_connection(source)) as src:
        src.execute("PRAGMA secure_delete=ON")
        src.execute("BEGIN IMMEDIATE")
        tables = table_names(src)
        if not tables.intersection(AUTH_TABLES):
            src.commit()
            return {"migrated": False, "accounts": 0, "backup": None}
        if "operators" not in tables:
            raise RuntimeError("Incomplete legacy identity schema.")
        backup = _snapshot(source, destination)
        if not destination.exists():
            _new_private_file(destination)
        with closing(get_connection(destination)) as dst:
            if table_names(dst).intersection({"raw_events","sessions","alerts","system_state"}):
                raise RuntimeError("Destination contains telemetry; refusing migration.")
            create_auth_schema(dst)
            dst.commit()
            dst.execute("BEGIN IMMEDIATE")
            _copy_or_verify(src, dst, tables)
            dst.execute("DELETE FROM operator_sessions")
            if dst.execute("PRAGMA foreign_key_check").fetchone():
                raise RuntimeError("Destination foreign-key check failed.")
            old_key = _copy_key(source, destination, dst)
            if dst.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
                raise RuntimeError("Destination integrity check failed.")
            count = dst.execute("SELECT COUNT(*) FROM operators").fetchone()[0]
            dst.commit()
        # Preserve the old key with the combined backup before removing tables.
        if old_key is not None and old_key.exists():
            _new_private_file(backup.with_suffix(".totp.key"), _read_key(old_key))
        # Destination is durable. Source retains telemetry and ingestion watermarks.
        for table in reversed(AUTH_TABLES):
            src.execute(f'DROP TABLE IF EXISTS "{table}"')
        src.commit()
        # Old key remains necessary for restoring the combined backup. Move it
        # out of the telemetry directory only after both commits succeeded.
        if old_key is not None and old_key.exists():
            old_key.unlink()
        return {"migrated": True, "accounts": count, "backup": str(backup)}


def main():
    parser = argparse.ArgumentParser(description="Offline migration of legacy identity tables.")
    parser.add_argument("command", choices=["split"])
    args = parser.parse_args()
    if args.command == "split":
        result = split_database()
        init_runtime()
        print(f"Identity migration completed; accounts copied: {result['accounts']}.")
        if result["backup"]:
            print("Protected combined-database backup:", result["backup"])
        print("All old sessions are revoked. Sign in again.")


if __name__ == "__main__":
    main()
