"""Phase 4B: step-up binding and privilege-change regressions."""
from contextlib import closing
from pathlib import Path
from secrets import token_urlsafe
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

import pyotp
from fastapi.testclient import TestClient

from database import get_connection, init_db
from src import api
from src.auth import create_operator, create_session


class TestPrivilegeHardening(TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name) / "security.db"
        init_db(self.path)
        for mock in (patch.object(api, "DB_PATH", self.path),
                     patch.object(api, "DEMO_MODE", False),
                     patch.dict(api.LOGIN_ATTEMPTS, {}, clear=True),
                     patch.dict(api._STEP_UP, {}, clear=True)):
            mock.start()
            self.addCleanup(mock.stop)
        self.password = token_urlsafe(24)
        self.secret = pyotp.random_base32()
        self.admin = create_operator("hardening_admin", self.password, role="admin",
                                     totp_secret=self.secret, db_path=self.path)
        self.viewer = create_operator("hardening_viewer", token_urlsafe(24),
                                      role="viewer", db_path=self.path)
        self.headers = self.session(self.admin)
        self.client = TestClient(api.app)
        self.addCleanup(self.client.close)
        self.target = f"/api/admin/operators/{self.viewer['id']}"

    def session(self, operator):
        return {"Authorization": "Bearer " + create_session(operator["id"], db_path=self.path)}

    def proof(self):
        response = self.client.post("/api/admin/reauth", headers=self.headers,
                                    json={"password": self.password,
                                          "totp_code": pyotp.TOTP(self.secret).now()})
        self.assertEqual(response.status_code, 200)
        return response.json()["proof"]

    def test_cross_session_rejection_does_not_consume_valid_proof(self):
        proof = self.proof()
        other = self.session(self.admin)
        denied = self.client.patch(self.target, headers={**other, "X-Step-Up": proof},
                                   json={"unlock": True})
        self.assertEqual(denied.status_code, 403)
        valid = {**self.headers, "X-Step-Up": proof}
        self.assertEqual(self.client.patch(self.target, headers=valid,
                                          json={"unlock": True}).status_code, 200)
        self.assertEqual(self.client.patch(self.target, headers=valid,
                                          json={"unlock": True}).status_code, 403)

    def test_expired_proof_is_denied_without_mutating_target(self):
        with patch.object(api, "_STEP_UP_TTL", -1):
            proof = self.proof()
        result = self.client.patch(self.target, headers={**self.headers, "X-Step-Up": proof},
                                   json={"is_active": False})
        self.assertEqual(result.status_code, 403)
        with closing(get_connection(self.path)) as conn:
            self.assertEqual(conn.execute("SELECT is_active FROM operators WHERE id=?",
                                         (self.viewer["id"],)).fetchone()[0], 1)

    def test_role_promotion_revokes_all_previous_sessions_and_requires_mfa(self):
        prior = [self.session(self.viewer), self.session(self.viewer)]
        self.assertEqual(self.client.patch(self.target,
                         headers={**self.headers, "X-Step-Up": self.proof()},
                         json={"role": "analyst"}).status_code, 200)
        for headers in prior:
            self.assertEqual(self.client.get("/api/auth/me", headers=headers).status_code, 401)
        limited = self.session(self.viewer)
        self.assertEqual(self.client.get("/api/overview", headers=limited).status_code, 403)
        self.assertEqual(self.client.get("/api/events", headers=limited).status_code, 403)

    def test_account_disable_revokes_all_previous_sessions(self):
        prior = [self.session(self.viewer), self.session(self.viewer)]
        self.assertEqual(self.client.patch(self.target,
                         headers={**self.headers, "X-Step-Up": self.proof()},
                         json={"is_active": False}).status_code, 200)
        for headers in prior:
            self.assertEqual(self.client.get("/api/auth/me", headers=headers).status_code, 401)
        with closing(get_connection(self.path)) as conn:
            count = conn.execute("SELECT COUNT(*) FROM operator_sessions WHERE operator_id=?",
                                 (self.viewer["id"],)).fetchone()[0]
            self.assertEqual(count, 0)

    def test_admin_write_rechecks_security_epoch_in_transaction(self):
        proof = self.proof()
        original = api.require_step_up
        def change_epoch_after_proof(request, admin, value):
            original(request, admin, value)
            with closing(get_connection(self.path)) as conn, conn:
                conn.execute("INSERT INTO operator_security(operator_id,auth_epoch) VALUES(?,1) "
                             "ON CONFLICT(operator_id) DO UPDATE SET auth_epoch=auth_epoch+1",
                             (self.admin["id"],))
        with patch.object(api, "require_step_up", side_effect=change_epoch_after_proof):
            response = self.client.patch(self.target,
                         headers={**self.headers, "X-Step-Up": proof}, json={"is_active": False})
        self.assertEqual(response.status_code, 403)
        with closing(get_connection(self.path)) as conn:
            self.assertEqual(conn.execute("SELECT is_active FROM operators WHERE id=?",
                                         (self.viewer["id"],)).fetchone()[0], 1)

    def test_reauth_refuses_stale_authentication_epoch(self):
        from src.auth import authenticate_operator
        def stale_result(*args, **kwargs):
            ok, error, data = authenticate_operator(*args, **kwargs)
            self.assertTrue(ok)
            return ok, error, {**data, "auth_epoch": data["auth_epoch"] + 1}
        with patch.object(api, "authenticate_operator", side_effect=stale_result):
            response = self.client.post("/api/admin/reauth", headers=self.headers,
                             json={"password": self.password,
                                   "totp_code": pyotp.TOTP(self.secret).now()})
        self.assertEqual(response.status_code, 403)
        self.assertFalse(api._STEP_UP)
