"""Account recovery integration tests with disposable SQLite state."""
import secrets
from base64 import b64decode
from contextlib import closing
import tempfile
from pathlib import Path
from unittest import TestCase
from unittest.mock import patch
import pyotp
from fastapi.testclient import TestClient
from database import init_db, get_connection
from src.auth import create_operator, create_session
from src.api import app, LOGIN_ATTEMPTS

class RecoveryTests(TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path=Path(tmp.name)/"test.db"
        init_db(self.path)
        db_patch=patch("src.api.DB_PATH",self.path)
        rate_patch=patch("src.api.LOGIN_RATE_LIMIT",100)
        db_patch.start();self.addCleanup(db_patch.stop)
        rate_patch.start();self.addCleanup(rate_patch.stop)
        LOGIN_ATTEMPTS.clear()
        self.admin_password=secrets.token_urlsafe(24)
        self.user_password=secrets.token_urlsafe(24)
        self.admin_secret=pyotp.random_base32()
        self.admin=create_operator("recovery_admin",self.admin_password,role="admin",totp_secret=self.admin_secret,db_path=self.path)
        self.user=create_operator("recovery_viewer",self.user_password,role="viewer",db_path=self.path)
        self.headers={"Authorization":"Bearer "+create_session(self.admin["id"],db_path=self.path)}
        self.client=TestClient(app)
    def proof(self):
        r=self.client.post("/api/admin/reauth",headers=self.headers,json={"password":self.admin_password,"totp_code":pyotp.TOTP(self.admin_secret).now()})
        self.assertEqual(r.status_code,200)
        return {**self.headers,"X-Step-Up":r.json()["proof"]}
    def login(self,password,code=None):
        return self.client.post("/api/auth/login",json={"username":"recovery_viewer","password":password,"totp_code":code})
    def csrf_headers(self,response):
        self.assertEqual(response.status_code,200)
        return {"X-CSRF-Token": response.json()["csrf_token"]}
    def test_password_reset_restricts_session_and_requires_new_password(self):
        old=self.csrf_headers(self.login(self.user_password))
        temporary=secrets.token_urlsafe(24)
        target=f"/api/admin/operators/{self.user['id']}"
        self.assertEqual(self.client.patch(target,headers=self.headers,json={"temporary_password":temporary}).status_code,403)
        self.assertEqual(self.client.patch(target,headers=self.proof(),json={"temporary_password":temporary}).status_code,200)
        self.assertEqual(self.client.get("/api/auth/me",headers=old).status_code,401)
        self.assertEqual(self.login(self.user_password).status_code,401)
        response=self.login(temporary)
        limited=self.csrf_headers(response)
        self.assertTrue(response.json()["operator"]["must_change_password"])
        self.assertEqual(self.client.get("/api/overview",headers=limited).status_code,403)
        self.assertEqual(self.client.post("/api/auth/totp/begin",headers=limited,json={"password":temporary}).status_code,409)
        new=secrets.token_urlsafe(24)
        self.assertEqual(self.client.post("/api/auth/password/change",headers=limited,json={"password":temporary,"new_password":new}).status_code,200)
        self.assertEqual(self.client.get("/api/auth/me",headers=limited).status_code,401)
        response=self.login(new)
        limited=self.csrf_headers(response)
        self.assertTrue(response.json()["operator"]["must_enroll_totp"])
        self.assertEqual(self.client.get("/api/overview",headers=limited).status_code,403)
        begin=self.client.post("/api/auth/totp/begin",headers=limited,json={"password":new})
        self.assertEqual(begin.status_code,200)
        secret=begin.json()["secret"]
        with patch("src.mfa.time",return_value=1800000000):
            self.assertEqual(self.client.post("/api/auth/totp/confirm",headers=limited,json={"code":pyotp.TOTP(secret).at(1800000000)}).status_code,200)
        with patch("src.mfa.time",return_value=1800000030):
            self.assertEqual(self.client.get("/api/overview",headers=self.csrf_headers(self.login(new,pyotp.TOTP(secret).at(1800000030)))).status_code,200)
    def test_totp_recovery_requires_verified_enrollment(self):
        old=self.csrf_headers(self.login(self.user_password))
        self.assertEqual(self.client.patch(f"/api/admin/operators/{self.user['id']}",headers=self.proof(),json={"reset_totp":True}).status_code,200)
        self.assertEqual(self.client.get("/api/auth/me",headers=old).status_code,401)
        limited=self.csrf_headers(self.login(self.user_password))
        self.assertEqual(self.client.get("/api/overview",headers=limited).status_code,403)
        begin=self.client.post("/api/auth/totp/begin",headers=limited,json={"password":self.user_password})
        self.assertEqual(begin.status_code,200)
        self.assertEqual(begin.headers["Cache-Control"],"no-store")
        self.assertTrue(begin.json()["qr_image"].startswith("data:image/png;base64,"))
        self.assertTrue(b64decode(begin.json()["qr_image"].split(",",1)[1],validate=True).startswith(b"\x89PNG\r\n\x1a\n"))
        self.assertGreater(begin.json()["expires_in"],0)
        secret=begin.json()["secret"]
        self.assertEqual(self.client.post("/api/auth/totp/confirm",headers=limited,json={"code":pyotp.TOTP(secret).now()}).status_code,200)
        self.assertEqual(self.client.get("/api/auth/me",headers=limited).status_code,401)
        with closing(get_connection(self.path)) as conn:
            stored = conn.execute("SELECT totp_secret FROM operators WHERE id=?", (self.user["id"],)).fetchone()[0]
            self.assertTrue(stored.startswith("enc:v1:"))
            self.assertNotIn(secret, stored)
        self.assertEqual(self.login(self.user_password).status_code,401)
        # Enrollment consumes its code; sign-in requires the next time step.
        import time
        with patch("src.mfa.time", return_value=time.time()+30):
            self.assertEqual(self.client.get("/api/overview",headers=self.csrf_headers(self.login(self.user_password,pyotp.TOTP(secret).at(time.time()+30)))).status_code,200)
        response=self.client.get("/api/admin/operators",headers=self.headers)
        self.assertNotIn("totp_secret",response.text)
        self.assertNotIn(secret,response.text)
    def test_stale_login_epoch_cannot_issue_session(self):
        from src.auth import authenticate_operator
        ok,_,data=authenticate_operator("recovery_viewer",self.user_password,db_path=self.path)
        self.assertTrue(ok)
        self.assertEqual(self.client.patch(f"/api/admin/operators/{self.user['id']}",headers=self.proof(),json={"revoke_sessions":True}).status_code,200)
        with self.assertRaises(ValueError):
            create_session(self.user["id"],db_path=self.path,expected_epoch=data["auth_epoch"])
    def test_security_migration_backup(self):
        with closing(get_connection(self.path)) as conn:
            with conn:
                conn.execute("DROP TABLE operator_security")
        init_db(self.path)
        snapshots=list((self.path.parent/"backups").glob("*.db"))
        self.assertEqual(len(snapshots),1)
        # sqlite3.Connection.__exit__ handles transactions, not file handles.
        # Explicitly close the snapshot before TemporaryDirectory cleanup on Windows.
        with closing(get_connection(snapshots[0])) as backup:
            self.assertEqual(backup.execute("PRAGMA integrity_check").fetchone()[0],"ok")
            self.assertEqual(backup.execute("SELECT COUNT(*) FROM operators").fetchone()[0],2)
        # The disposable backup must be removable immediately, not only after GC.
        snapshots[0].unlink()
        self.assertFalse(snapshots[0].exists())
