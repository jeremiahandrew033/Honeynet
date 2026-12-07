"""TOTP storage, migration and fail-closed regression tests."""
from contextlib import closing
from pathlib import Path
import os
import tempfile
import unittest
from unittest.mock import patch
import pyotp
from database import get_connection, init_db
from src.auth import authenticate_operator, create_operator
from src.totp_crypto import TotpStorageError, decrypt_for_operator, key_path, migrate_legacy


class TestTotpCrypto(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.db = Path(directory.name) / "auth.db"
        init_db(self.db)
        self.password = "sample-only-long-password"
        self.secret = pyotp.random_base32()

    def create(self, name="factor_user", secret=None):
        return create_operator(name, self.password, role="viewer",
                               totp_secret=secret, db_path=self.db)

    def stored(self, name="factor_user"):
        with closing(get_connection(self.db)) as conn:
            return conn.execute("SELECT totp_secret FROM operators WHERE username=?", (name,)).fetchone()[0]

    def login(self, name="factor_user"):
        return authenticate_operator(name, self.password, totp_code=pyotp.TOTP(self.secret).now(),
                                     db_path=self.db)[0]

    def test_provisioning_encrypts_and_preserves_authenticator(self):
        self.create(secret=self.secret)
        stored = self.stored()
        self.assertTrue(stored.startswith("enc:v1:"))
        self.assertNotIn(self.secret, stored)
        self.assertTrue(self.login())
        self.assertEqual(decrypt_for_operator("factor_user", stored, self.db), self.secret)
        self.create("other_user", self.secret)
        self.assertNotEqual(self.stored("other_user"), stored)
        with self.assertRaises(TotpStorageError):
            decrypt_for_operator("other_user", stored, self.db)
        if os.name != "nt":
            self.assertEqual(key_path(self.db).stat().st_mode & 0o777, 0o600)

    def test_missing_key_fails_closed_without_recreating(self):
        self.create(secret=self.secret)
        path = key_path(self.db)
        path.unlink()
        self.assertFalse(self.login())
        with self.assertRaises(TotpStorageError):
            self.create("another_user", self.secret)
        self.assertFalse(path.exists())

    def test_tampered_ciphertext_and_wrong_key_fail_closed(self):
        self.create(secret=self.secret)
        original = self.stored()
        with closing(get_connection(self.db)) as conn, conn:
            conn.execute("UPDATE operators SET totp_secret=? WHERE username=?",
                         (original[:7] + ("A" if original[7] != "A" else "B") + original[8:], "factor_user"))
        self.assertFalse(self.login())
        with closing(get_connection(self.db)) as conn, conn:
            conn.execute("UPDATE operators SET totp_secret=? WHERE username=?", (original, "factor_user"))
        key_path(self.db).write_bytes(os.urandom(32))
        self.assertFalse(self.login())
        with self.assertRaises(TotpStorageError):
            self.create("another_user", self.secret)

    def test_migration_is_transactional_and_idempotent(self):
        self.create()
        self.create("other_user")
        with closing(get_connection(self.db)) as conn, conn:
            conn.execute("UPDATE operators SET totp_secret=?,totp_enabled=1 WHERE username=?", (self.secret, "factor_user"))
            conn.execute("UPDATE operators SET totp_secret=?,totp_enabled=1 WHERE username=?", ("not-valid!", "other_user"))
        self.assertFalse(self.login())
        with self.assertRaises(TotpStorageError):
            migrate_legacy(self.db)
        self.assertEqual(self.stored(), self.secret)
        with closing(get_connection(self.db)) as conn, conn:
            conn.execute("UPDATE operators SET totp_secret=? WHERE username=?", (self.secret, "other_user"))
        self.assertEqual(migrate_legacy(self.db), 2)
        first = self.stored()
        self.assertTrue(self.login())
        self.assertEqual(migrate_legacy(self.db), 0)
        self.assertEqual(self.stored(), first)

    def test_demo_ignores_operational_key_override(self):
        with patch("src.totp_crypto.DEMO_MODE", True), patch("src.totp_crypto.DEMO_ROOT", self.db.parent.resolve()), patch.dict(os.environ, {"HONEYNET_TOTP_KEY_PATH": str(self.db.parent / "operational.key")}):
            self.assertEqual(key_path(self.db), self.db.parent.resolve() / ".secrets" / "auth.db.totp.key")
