"""Command-line utility for provisioning and managing SOC operator accounts."""

import argparse
import getpass
import sys
from typing import Optional

from src.auth import create_operator, hash_password
from src.mfa import clear_factor_state
from config import DEMO_MODE, DEMO_USERNAMES
from database import get_connection, init_auth_db


def cmd_create_operator(args: argparse.Namespace) -> None:
    """Create a new operator account via interactive or parameterized CLI."""
    username = args.username.strip()
    role = args.role.strip().lower()
    password = args.password
    if password:
        print('Warning: command-line passwords may appear in shell history. Prefer the interactive prompt.', file=sys.stderr)

    if not password:
        password = getpass.getpass("Enter operator password (min 8 chars): ")
        confirm = getpass.getpass("Confirm operator password: ")
        if password != confirm:
            print("Error: Passwords do not match.", file=sys.stderr)
            sys.exit(1)

    try:
        op = create_operator(username=username, password=password, role=role, db_path=args.db_path)
        print(f"\n[+] Successfully created operator account:")
        print(f"    ID:       {op['id']}")
        print(f"    Username: {op['username']}")
        print(f"    Role:     {op['role']}")
        print(f"    2FA:      {'Enabled' if op['totp_enabled'] else 'Disabled'}\n")
    except Exception as exc:
        print(f"Error creating operator: {exc}", file=sys.stderr)
        sys.exit(1)


def cmd_list_operators(args: argparse.Namespace) -> None:
    """List existing operator accounts and roles."""
    target = init_auth_db(args.db_path)
    conn = get_connection(target)
    try:
        cur = conn.cursor()
        cur.execute(
            """
            SELECT id, username, role, totp_enabled, is_active, failed_login_attempts,
                   locked_until, created_at
            FROM operators
            ORDER BY id ASC;
            """
        )
        rows = cur.fetchall()
        if not rows:
            print("No operator accounts found in database.")
            return

        print("\n--- Registered SOC Operators ---")
        for r in rows:
            status = "ACTIVE" if r["is_active"] else "DISABLED"
            if r["is_active"] and r["failed_login_attempts"] >= 5:
                status = "ACTIVE (repeated authentication failures)"
            print(f"ID {r['id']} | User: {r['username']} | Role: {r['role'].upper()} | 2FA: {bool(r['totp_enabled'])} | Status: {status}")
        print()
    finally:
        conn.close()


def cmd_recover_admin(args: argparse.Namespace) -> None:
    """Trusted offline recovery; possession of the local DB is the security boundary."""
    username = args.username.strip()
    if DEMO_MODE or username.casefold() in DEMO_USERNAMES:
        sys.exit("Refusing operational recovery for demo accounts.")
    if input("Stop the API and monitor first. Type RECOVER to confirm local database-owner recovery: ") != "RECOVER":
        sys.exit("Recovery canceled.")
    temporary = getpass.getpass("Temporary password (min 12 characters): ")
    if len(temporary) < 12 or temporary != getpass.getpass("Confirm temporary password: "):
        sys.exit("Password too short or confirmation mismatch.")
    target = init_auth_db(args.db_path)
    conn = get_connection(target)
    try:
        conn.execute("BEGIN IMMEDIATE")
        row = conn.execute("SELECT id,role,is_active FROM operators WHERE username=?", (username,)).fetchone()
        if not row or row["role"] != "admin" or not row["is_active"]:
            sys.exit("Recovery requires an existing enabled administrator.")
        oid = row["id"]
        conn.execute("UPDATE operators SET password_hash=?, failed_login_attempts=0, locked_until=NULL, updated_at=datetime('now','utc') WHERE id=?", (hash_password(temporary),oid))
        conn.execute("""INSERT INTO operator_security(operator_id,must_change_password,auth_epoch) VALUES(?,1,1)
            ON CONFLICT(operator_id) DO UPDATE SET must_change_password=1,auth_epoch=auth_epoch+1""",(oid,))
        if args.reset_totp:
            clear_factor_state(conn, oid)
            conn.execute("UPDATE operators SET totp_secret=NULL,totp_enabled=0 WHERE id=?",(oid,))
            conn.execute("UPDATE operator_security SET must_enroll_totp=1 WHERE operator_id=?",(oid,))
        conn.execute("DELETE FROM operator_sessions WHERE operator_id=?",(oid,))
        conn.execute("INSERT INTO auth_audit_log(event_type,username,details) VALUES(?,?,?)",
                     ("OFFLINE_ADMIN_RECOVERY",username,f"Local DB owner recovery; factor reset: {args.reset_totp}"))
        conn.commit()
        print("Recovery saved. Sign in with the temporary password and complete required security setup.")
    finally:
        conn.close()


def main() -> None:
    """CLI parser setup."""
    parser = argparse.ArgumentParser(description="Honeynet SOC Operator Account Provisioning")
    subparsers = parser.add_subparsers(dest="command", required=True)

    # create-operator
    p_create = subparsers.add_parser("create-operator", help="Create an operator account")
    p_create.add_argument("--username", required=True, help="Operator username")
    p_create.add_argument("--role", choices=["admin", "analyst", "viewer"], default="analyst", help="Operator role")
    p_create.add_argument("--password", help="Account password (if omitted, will prompt)")
    p_create.add_argument("--db-path", help="Path to SQLite database")
    p_create.set_defaults(func=cmd_create_operator)

    # list-operators
    p_list = subparsers.add_parser("list-operators", help="List registered operators")
    p_list.add_argument("--db-path", help="Path to SQLite database")
    p_list.set_defaults(func=cmd_list_operators)

    p_recover = subparsers.add_parser("recover-admin", help="Offline recovery by a trusted local database owner")
    p_recover.add_argument("--username", required=True)
    p_recover.add_argument("--db-path", help="Path to SQLite database")
    p_recover.add_argument("--reset-totp", action="store_true", help="Invalidate lost authenticator and require new enrollment")
    p_recover.set_defaults(func=cmd_recover_admin)

    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
