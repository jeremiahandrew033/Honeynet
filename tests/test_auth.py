"""Comprehensive automated test suite for Phase 4: Authentication, RBAC, and Security Hardening."""

from datetime import datetime, timedelta, timezone
import hashlib
from pathlib import Path
import tempfile
import unittest

from fastapi.testclient import TestClient

from database import get_connection, init_db
from src.api import app
from src.auth import (
    authenticate_operator,
    create_operator,
    create_session,
    hash_password,
    hash_token,
    has_permission,
    revoke_session,
    validate_session,
    verify_password,
)


class TestAuthenticationAndRBAC(unittest.TestCase):
    """Test suite verifying Argon2id hashing, lockout, token expiration, RBAC, and API security."""

    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.base_dir = Path(self.temp_dir.name)
        self.db_path = self.base_dir / "test_auth.db"
        init_db(self.db_path)

        # Provision test operators
        self.admin = create_operator("admin_user", "AdminP@ss123!", role="admin", db_path=self.db_path)
        self.analyst = create_operator("analyst_user", "AnalystP@ss123!", role="analyst", db_path=self.db_path)
        self.viewer = create_operator("viewer_user", "ViewerP@ss123!", role="viewer", db_path=self.db_path)

        self.client = TestClient(app)

    def tearDown(self) -> None:
        try:
            self.temp_dir.cleanup()
        except PermissionError:
            pass

    def test_argon2id_hashing_and_verification(self) -> None:
        """Verify Argon2id password hashing and validation."""
        raw_pw = "SuperSecurePassword123!"
        hashed = hash_password(raw_pw)
        self.assertTrue(hashed.startswith("$argon2id$"))
        self.assertTrue(verify_password(hashed, raw_pw))
        self.assertFalse(verify_password(hashed, "WrongPassword!"))

    def test_successful_authentication_and_session(self) -> None:
        """Verify valid credentials return session token and operator data."""
        success, err, data = authenticate_operator("analyst_user", "AnalystP@ss123!", db_path=self.db_path)
        self.assertTrue(success)
        self.assertIsNone(err)
        self.assertIsNotNone(data)
        self.assertEqual(data["username"], "analyst_user")
        self.assertEqual(data["role"], "analyst")

        # Session token creation and validation
        token = create_session(data["id"], ip_address="127.0.0.1", user_agent="TestAgent", db_path=self.db_path)
        session_info = validate_session(token, db_path=self.db_path)
        self.assertIsNotNone(session_info)
        self.assertEqual(session_info["username"], "analyst_user")
        self.assertEqual(session_info["role"], "analyst")

    def test_invalid_credentials_do_not_globally_lock_account(self) -> None:
        """Five wrong passwords are audited, not a global account freeze."""
        for _ in range(5):
            success, err, _ = authenticate_operator("analyst_user", "WrongPassword", db_path=self.db_path)
            self.assertFalse(success)
            self.assertIn("Invalid credentials", err)
        conn = get_connection(self.db_path)
        try:
            row = conn.execute("SELECT failed_login_attempts, locked_until FROM operators WHERE id=?",
                               (self.analyst["id"],)).fetchone()
            self.assertEqual(row["failed_login_attempts"], 5)
            self.assertIsNone(row["locked_until"])
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM auth_audit_log WHERE event_type='ACCOUNT_REPEATED_FAILURES'").fetchone()[0], 1)
            # Upgrade from the old schema must not leave a legacy hard lock active.
            conn.execute("UPDATE operators SET locked_until=? WHERE id=?",
                         ((datetime.now(timezone.utc) + timedelta(minutes=15)).isoformat(), self.analyst["id"]))
            conn.commit()
        finally:
            conn.close()
        success, _, _ = authenticate_operator("analyst_user", "AnalystP@ss123!", db_path=self.db_path)
        self.assertTrue(success)

    def test_session_token_is_stored_as_sha256_digest(self) -> None:
        token = create_session(self.viewer["id"], db_path=self.db_path)
        expected_digest = hashlib.sha256(token.encode("utf-8")).hexdigest()

        conn = get_connection(self.db_path)
        try:
            rows = conn.execute(
                "SELECT session_token_hash FROM operator_sessions WHERE operator_id=?",
                (self.viewer["id"],),
            ).fetchall()
        finally:
            conn.close()

        self.assertEqual([row["session_token_hash"] for row in rows], [expected_digest])

    def test_session_token_revocation(self) -> None:
        """Verify session token is invalidated upon logout."""
        _, _, data = authenticate_operator("admin_user", "AdminP@ss123!", db_path=self.db_path)
        token = create_session(data["id"], db_path=self.db_path)

        self.assertIsNotNone(validate_session(token, db_path=self.db_path))
        self.assertTrue(revoke_session(token, db_path=self.db_path))
        self.assertIsNone(validate_session(token, db_path=self.db_path))

    def test_logout_rejects_replayed_token_without_revoking_other_session(self) -> None:
        """Verify API logout invalidates only the current bearer session."""
        from unittest.mock import patch

        token = create_session(self.viewer["id"], db_path=self.db_path)
        other_token = create_session(self.viewer["id"], db_path=self.db_path)
        headers = {"Authorization": f"Bearer {token}"}
        other_headers = {"Authorization": f"Bearer {other_token}"}

        with patch("src.api.DB_PATH", self.db_path):
            self.assertEqual(self.client.get("/api/auth/me", headers=headers).status_code, 200)
            self.assertEqual(self.client.get("/api/auth/me", headers=other_headers).status_code, 200)

            response = self.client.post("/api/auth/logout", headers=headers)
            self.assertEqual(response.status_code, 200)
            self.assertEqual(response.json()["status"], "logged_out")

            for endpoint in ("/api/auth/me", "/api/overview"):
                with self.subTest(endpoint=endpoint):
                    replay = self.client.get(endpoint, headers=headers)
                    self.assertEqual(replay.status_code, 401)
                    self.assertEqual(replay.headers.get("WWW-Authenticate"), "Bearer")

            self.assertEqual(self.client.get("/api/auth/me", headers=other_headers).status_code, 200)

        self.assertIsNone(validate_session(token, db_path=self.db_path))
        self.assertIsNotNone(validate_session(other_token, db_path=self.db_path))

    def test_session_idle_and_absolute_expiration(self) -> None:
        now = datetime.now(timezone.utc)
        cases = (
            (now + timedelta(hours=1), now - timedelta(minutes=31)),
            (now - timedelta(seconds=1), now - timedelta(minutes=1)),
        )
        for expires, last_seen in cases:
            with self.subTest(expires=expires, last_seen=last_seen):
                token = create_session(self.viewer["id"], db_path=self.db_path)
                conn = get_connection(self.db_path)
                try:
                    conn.execute(
                        "UPDATE operator_sessions SET expires_at=?, last_seen_at=? WHERE session_token_hash=?",
                        (expires.isoformat(), last_seen.isoformat(), hash_token(token)),
                    )
                    conn.commit()
                    self.assertIsNone(validate_session(token, db_path=self.db_path))
                    self.assertIsNone(conn.execute(
                        "SELECT id FROM operator_sessions WHERE session_token_hash=?", (hash_token(token),)
                    ).fetchone())
                finally:
                    conn.close()

    def test_corrupt_or_future_session_timestamps_fail_closed(self) -> None:
        from unittest.mock import patch
        now = datetime.now(timezone.utc)
        cases = (
            ("not-a-date", now.isoformat()),
            ((now + timedelta(hours=1)).isoformat(), "not-a-date"),
            ((now + timedelta(hours=1)).isoformat(), (now + timedelta(minutes=10)).isoformat()),
        )
        for expires, last_seen in cases:
            with self.subTest(expires=expires, last_seen=last_seen):
                token = create_session(self.viewer["id"], db_path=self.db_path)
                conn = get_connection(self.db_path)
                try:
                    conn.execute(
                        "UPDATE operator_sessions SET expires_at=?, last_seen_at=? WHERE session_token_hash=?",
                        (expires, last_seen, hash_token(token)),
                    )
                    conn.commit()
                    with patch("src.api.DB_PATH", self.db_path):
                        response = self.client.get("/api/auth/me", headers={"Authorization": f"Bearer {token}"})
                    self.assertEqual(response.status_code, 401)
                    self.assertIsNone(conn.execute(
                        "SELECT id FROM operator_sessions WHERE session_token_hash=?", (hash_token(token),)
                    ).fetchone())
                finally:
                    conn.close()

    def test_legacy_naive_utc_session_timestamp(self) -> None:
        token = create_session(self.viewer["id"], db_path=self.db_path)
        conn = get_connection(self.db_path)
        try:
            now = datetime.now(timezone.utc).replace(tzinfo=None)
            conn.execute(
                "UPDATE operator_sessions SET expires_at=?, last_seen_at=? WHERE session_token_hash=?",
                ((now + timedelta(hours=1)).isoformat(), now.isoformat(), hash_token(token)),
            )
            conn.commit()
            self.assertIsNotNone(validate_session(token, db_path=self.db_path))
        finally:
            conn.close()

    def test_rbac_hierarchy(self) -> None:
        """Verify role permissions hierarchy: admin >= analyst >= viewer."""
        self.assertTrue(has_permission("admin", "admin"))
        self.assertTrue(has_permission("admin", "analyst"))
        self.assertTrue(has_permission("admin", "viewer"))

        self.assertFalse(has_permission("analyst", "admin"))
        self.assertTrue(has_permission("analyst", "analyst"))
        self.assertTrue(has_permission("analyst", "viewer"))

        self.assertFalse(has_permission("viewer", "admin"))
        self.assertFalse(has_permission("viewer", "analyst"))
        self.assertTrue(has_permission("viewer", "viewer"))

    def test_unauthenticated_api_request_fails(self) -> None:
        """Verify protected endpoints reject requests without a token with 401 Unauthorized."""
        response = self.client.get("/api/overview")
        self.assertEqual(response.status_code, 401)
        self.assertIn("Authentication required", response.json()["detail"])

    def test_role_enforcement_on_admin_endpoint(self) -> None:
        """Verify non-admin roles receive 403 Forbidden on administrative endpoints."""
        # 1. Login as viewer
        import pyotp
        enrolled_viewer = create_operator("enrolled_viewer", "test-password-only", role="viewer",
                                          totp_secret=pyotp.random_base32(), db_path=self.db_path)
        viewer_token = create_session(enrolled_viewer["id"], db_path=self.db_path)

        # Mock DB_PATH in api module for test database
        import src.api
        original_db = src.api.DB_PATH
        src.api.DB_PATH = self.db_path
        try:
            # Viewer accessing admin operators endpoint -> 403
            res_viewer = self.client.get(
                "/api/admin/operators",
                headers={"Authorization": f"Bearer {viewer_token}"},
            )
            self.assertEqual(res_viewer.status_code, 403)
            self.assertIn("Requires 'admin' privilege", res_viewer.json()["detail"])

            # 2. An enrolled admin can access the IAM API.
            import pyotp
            enrolled = create_operator("enrolled_admin", "test-password-only", role="admin",
                                       totp_secret=pyotp.random_base32(), db_path=self.db_path)
            admin_token = create_session(enrolled["id"], db_path=self.db_path)
            res_admin = self.client.get(
                "/api/admin/operators",
                headers={"Authorization": f"Bearer {admin_token}"},
            )
            self.assertEqual(res_admin.status_code, 200)
            operators = res_admin.json()
            usernames = [o["username"] for o in operators]
            self.assertIn("admin_user", usernames)
            self.assertIn("analyst_user", usernames)
        finally:
            src.api.DB_PATH = original_db

    def test_security_audit_logging(self) -> None:
        """Verify authentication audit log entries are generated."""
        authenticate_operator("admin_user", "AdminP@ss123!", ip_address="10.0.0.1", db_path=self.db_path)
        conn = get_connection(self.db_path)
        try:
            cur = conn.cursor()
            cur.execute("SELECT event_type, username, ip_address FROM auth_audit_log WHERE username = 'admin_user' AND event_type = 'LOGIN_SUCCESS';")
            row = cur.fetchone()
            self.assertIsNotNone(row)
            self.assertEqual(row["event_type"], "LOGIN_SUCCESS")
            self.assertEqual(row["ip_address"], "10.0.0.1")
        finally:
            conn.close()


if __name__ == "__main__":
    unittest.main()
