"""Integration regressions for required MFA, replay and recovery code lifecycle."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import pyotp
from fastapi.testclient import TestClient

from database import init_db, get_connection
from src import api
from src.auth import create_operator, create_session, authenticate_operator
from src.mfa import recovery_digest

BASE = 1800000000


class TestMFA(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.db = Path(directory.name) / "test.db"
        init_db(self.db)
        for mock in (patch.object(api, "DB_PATH", self.db),
                     patch.object(api, "DEMO_MODE", False),
                     patch("src.auth.DEMO_MODE", False),
                     patch.dict(api.LOGIN_ATTEMPTS, {}, clear=True),
                     patch.dict(api.LOGIN_PAIR_ATTEMPTS, {}, clear=True),
                     patch.object(api, "LOGIN_RATE_LIMIT", 100),
                     patch.object(api, "LOGIN_PAIR_LIMIT", 100)):
            mock.start()
            self.addCleanup(mock.stop)
        self.client = TestClient(api.app)
        self.addCleanup(self.client.close)
        self.password = "test-only-strong-password"

    def provision(self, name, role, secret=None):
        return create_operator(name, self.password, role=role, totp_secret=secret, db_path=self.db)

    def login(self, name, code=None):
        return self.client.post("/api/auth/login", json={"username": name, "password": self.password, "totp_code": code})

    def headers(self, response):
        self.assertEqual(response.status_code, 200, response.text)
        return {"X-CSRF-Token": response.json()["csrf_token"]}

    def enroll(self, name):
        headers = self.headers(self.login(name))
        begin = self.client.post("/api/auth/totp/begin", headers=headers, json={"password": self.password})
        self.assertEqual(begin.status_code, 200)
        secret = begin.json()["secret"]
        with patch("src.mfa.time", return_value=BASE):
            result = self.client.post("/api/auth/totp/confirm", headers=headers,
                                      json={"code": pyotp.TOTP(secret).at(BASE)})
        self.assertEqual(result.status_code, 200, result.text)
        codes = result.json()["recovery_codes"]
        self.assertEqual(len(set(codes)), 8)
        return secret, codes

    def test_operational_accounts_restricted_until_verified_enrollment(self):
        for role in ("admin", "analyst", "viewer"):
            with self.subTest(role=role):
                name = "required_" + role
                account = self.provision(name, role)
                # Existing bearer sessions must not bypass the new policy.
                token = create_session(account["id"], db_path=self.db)
                self.assertEqual(self.client.get("/api/overview", headers={"Authorization":"Bearer "+token}).status_code,403)
                response = self.login(name)
                headers = self.headers(response)
                self.assertTrue(response.json()["operator"]["must_enroll_totp"])
                self.assertEqual(self.client.get("/api/overview", headers=headers).status_code,403)
                secret, _ = self.enroll(name)
                with patch("src.mfa.time", return_value=BASE):
                    self.assertEqual(self.login(name, pyotp.TOTP(secret).at(BASE)).status_code,401)
                with patch("src.mfa.time", return_value=BASE+30):
                    response = self.login(name, pyotp.TOTP(secret).at(BASE+30))
                self.assertEqual(self.client.get("/api/overview", headers=self.headers(response)).status_code,200)

    def test_concurrent_replay_only_one_authentication_succeeds(self):
        secret = pyotp.random_base32()
        self.provision("parallel_viewer", "viewer", secret)
        code = pyotp.TOTP(secret).at(BASE)
        def attempt():
            return authenticate_operator("parallel_viewer", self.password, totp_code=code, db_path=self.db)[0]
        with patch("src.mfa.time", return_value=BASE), ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(lambda _: attempt(), range(2)))
        self.assertEqual(sum(results), 1)
        with patch("src.mfa.time", return_value=BASE):
            self.assertFalse(attempt())

    def test_recovery_code_hashes_and_forced_reenrollment(self):
        account = self.provision("recover_factor", "admin")
        secret, codes = self.enroll("recover_factor")
        with closing(get_connection(self.db)) as conn:
            hashes = {r[0] for r in conn.execute("SELECT code_hash FROM operator_recovery_codes WHERE operator_id=?", (account["id"],))}
        self.assertEqual(hashes, {recovery_digest(code) for code in codes})
        self.assertTrue(hashes.isdisjoint(codes))
        with patch("src.mfa.time", return_value=BASE+30):
            old = self.headers(self.login("recover_factor", pyotp.TOTP(secret).at(BASE+30)))
        old_cookie = self.client.cookies.get("honeynet_session")
        # Recovery credentials are never accepted for administrator step-up.
        self.assertEqual(self.client.post("/api/admin/reauth", headers=old, json={"password":self.password,"totp_code":codes[0]}).status_code,403)
        response = self.login("recover_factor", codes[0])
        headers = self.headers(response)
        self.assertTrue(response.json()["operator"]["must_enroll_totp"])
        self.assertFalse(response.json()["operator"]["totp_enabled"])
        self.assertEqual(self.client.get("/api/admin/stats", headers=headers).status_code,403)
        with TestClient(api.app) as prior:
            self.assertEqual(prior.get("/api/auth/me", headers={"Cookie":"honeynet_session="+old_cookie}).status_code,401)
        self.assertEqual(self.login("recover_factor", codes[0]).status_code,401)
        with closing(get_connection(self.db)) as conn:
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM operator_recovery_codes WHERE operator_id=?", (account["id"],)).fetchone()[0],0)

    def test_regeneration_requires_fresh_code_and_invalidates_old_codes(self):
        self.provision("rotate_factor", "viewer")
        secret, old_codes = self.enroll("rotate_factor")
        with patch("src.mfa.time", return_value=BASE+30):
            headers = self.headers(self.login("rotate_factor", pyotp.TOTP(secret).at(BASE+30)))
            payload = {"password": self.password, "totp_code": pyotp.TOTP(secret).at(BASE+30)}
            self.assertEqual(self.client.post("/api/auth/recovery-codes/regenerate", headers=headers, json=payload).status_code,403)
        with patch("src.mfa.time", return_value=BASE+60):
            payload["totp_code"] = pyotp.TOTP(secret).at(BASE+60)
            response = self.client.post("/api/auth/recovery-codes/regenerate", headers=headers, json=payload)
        self.assertEqual(response.status_code,200)
        codes = response.json()["recovery_codes"]
        self.assertTrue(set(codes).isdisjoint(old_codes))
        self.assertEqual(self.login("rotate_factor", old_codes[0]).status_code,401)
        self.assertTrue(self.login("rotate_factor", codes[0]).json()["operator"]["must_enroll_totp"])

    def test_viewer_password_only_requires_enrollment(self):
        self.provision("optional_viewer", "viewer")
        response = self.login("optional_viewer")
        self.assertTrue(response.json()["operator"]["must_enroll_totp"])
        self.assertEqual(self.client.get("/api/overview", headers=self.headers(response)).status_code,403)
