"""Command-line utility for provisioning and managing SOC operator accounts."""

import argparse
import getpass
import sys
from typing import Optional

from src.auth import create_operator, log_audit_event
from database import get_connection, init_db


def cmd_create_operator(args: argparse.Namespace) -> None:
    """Create a new operator account via interactive or parameterized CLI."""
    username = args.username.strip()
    role = args.role.strip().lower()
    password = args.password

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
    init_db(args.db_path)
    conn = get_connection(args.db_path)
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
            if r["locked_until"]:
                status = f"LOCKED until {r['locked_until']}"
            print(f"ID {r['id']} | User: {r['username']} | Role: {r['role'].upper()} | 2FA: {bool(r['totp_enabled'])} | Status: {status}")
        print()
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

    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
