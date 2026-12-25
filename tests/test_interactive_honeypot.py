"""Phase 13A tests for Cowrie interactive lab profile, duration_ms, and SSH client metadata."""

import configparser
import json
from pathlib import Path
import pickle
import stat
import tempfile
import unittest
from unittest.mock import patch

from database import get_connection, init_db
from src.cowrie_lab_profile import (
    A_CONTENTS,
    A_NAME,
    A_TYPE,
    LAB_ACCOUNTS,
    T_DIR,
    T_FILE,
    build_userdb,
    generate_disposable_passwords,
    write_cowrie_etc_bundle,
)
from src.dashboard_data import get_session_client_metadata
from src.ingestion import ingest_cowrie_logs
from src.ml.features import extract_features
from src.ml.semantic_attack import snapshot as semantic_snapshot
from src.session_builder import reconstruct_sessions


def _find_virtual(root, virtual_path: str):
    node = root
    for part in [p for p in virtual_path.strip("/").split("/") if p]:
        children = node[A_CONTENTS]
        if not isinstance(children, list):
            return None
        node = next((c for c in children if c[A_NAME] == part), None)
        if node is None:
            return None
    return node


class InteractiveHoneypotTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.db_path = self.root / "lab.db"
        self.log_path = self.root / "cowrie.json"
        self.key_path = self.root / ".hmac_key"

    def tearDown(self) -> None:
        self.temp.cleanup()

    def test_cowrie_etc_bundle_enforces_isolation_and_simulated_linux_tree(self) -> None:
        base_tree = [
            "/",
            T_DIR,
            0,
            0,
            4096,
            stat.S_IFDIR | 0o755,
            1700000000,
            [
                [".dockerenv", T_FILE, 0, 0, 0, stat.S_IFREG | 0o644, 1700000000, b"", None, None],
                [
                    "proc",
                    T_DIR,
                    0,
                    0,
                    4096,
                    stat.S_IFDIR | 0o555,
                    1700000000,
                    [["docker", T_DIR, 0, 0, 4096, stat.S_IFDIR | 0o555, 1700000000, [], None, None]],
                    None,
                    None,
                ],
                [
                    "home",
                    T_DIR,
                    0,
                    0,
                    4096,
                    stat.S_IFDIR | 0o755,
                    1700000000,
                    [["phil", T_DIR, 1000, 1000, 4096, stat.S_IFDIR | 0o755, 1700000000, [], None, None]],
                    None,
                    None,
                ],
            ],
            None,
            None,
        ]
        etc_dir = self.root / "etc"
        passwords = generate_disposable_passwords()
        written = write_cowrie_etc_bundle(etc_dir, base_tree, passwords)

        cfg = configparser.ConfigParser(interpolation=configparser.ExtendedInterpolation())
        cfg.read(written["cowrie.cfg"], encoding="utf-8")
        self.assertEqual(cfg.get("honeypot", "backend"), "shell")
        self.assertEqual(cfg.get("honeypot", "hostname"), "ops-staging-02")
        self.assertEqual(cfg.get("honeypot", "sensor_name"), "intelligent-honeypot")
        self.assertEqual(cfg.get("honeypot", "out_addr"), "127.0.0.1")
        self.assertEqual(cfg.get("ssh", "forwarding"), "false")
        self.assertEqual(cfg.get("ssh", "forward_redirect"), "false")
        self.assertEqual(cfg.get("ssh", "forward_tunnel"), "false")
        self.assertEqual(cfg.get("ssh", "sftp_enabled"), "true")
        self.assertEqual(cfg.get("telnet", "enabled"), "false")
        self.assertEqual(cfg.get("output_jsonlog", "enabled"), "true")

        userdb_text = written["userdb.txt"].read_text(encoding="ascii")
        self.assertTrue(userdb_text.strip().endswith("*:x:!*"))
        for username in passwords:
            self.assertIn(f"{username}:x:", userdb_text)
        with self.assertRaises(ValueError):
            build_userdb({"*": "wildcard"})

        with written["fs.pickle"].open("rb") as handle:
            tree = pickle.load(handle)

        # Container markers and default phil home removed
        self.assertIsNone(_find_virtual(tree, "/.dockerenv"))
        self.assertIsNone(_find_virtual(tree, "/proc/docker"))
        self.assertIsNone(_find_virtual(tree, "/home/phil"))

        # System identity and fictional users/files present
        passwd_node = _find_virtual(tree, "/etc/passwd")
        self.assertIsNotNone(passwd_node)
        passwd_text = passwd_node[A_CONTENTS].decode("utf-8")
        for username, _, _, _, home, _ in LAB_ACCOUNTS:
            self.assertIn(f"{username}:x:", passwd_text)
            self.assertIsNotNone(_find_virtual(tree, home))
        self.assertIn(b"ops-staging-02", _find_virtual(tree, "/etc/hostname")[A_CONTENTS])
        self.assertIn(b"6.1.0-21-amd64", _find_virtual(tree, "/proc/version")[A_CONTENTS])
        self.assertIsNotNone(_find_virtual(tree, "/home/labops/README-LAB.txt"))
        self.assertIsNotNone(_find_virtual(tree, "/home/svc_deploy/releases/manifest-2026.12.yaml"))
        self.assertIsNotNone(_find_virtual(tree, "/srv/staging/app-config.sample.ini"))
        self.assertTrue((written["txtcmds"] / "bin" / "ip").is_file())

    def test_modern_cowrie_duration_ms_client_metadata_and_redaction(self) -> None:
        with patch("database.DB_PATH", self.db_path):
            self._check_modern_cowrie_pipeline()

    def _check_modern_cowrie_pipeline(self) -> None:
        init_db(self.db_path, combined=False)
        secret_pw = "DisposableSecret!99"
        records = [
            {
                "eventid": "cowrie.session.connect",
                "session": "c0ffee123456",
                "src_ip": "127.0.0.1",
                "src_port": 54321,
                "sensor": "intelligent-honeypot",
                "protocol": "ssh",
                "timestamp": "2026-12-25T12:00:00.000000Z",
            },
            {
                "eventid": "cowrie.client.version",
                "session": "c0ffee123456",
                "src_ip": "127.0.0.1",
                "sensor": "intelligent-honeypot",
                "version": "SSH-2.0-OpenSSH_for_Windows_9.5",
                "timestamp": "2026-12-25T12:00:00.050000Z",
            },
            {
                "eventid": "cowrie.client.kex",
                "session": "c0ffee123456",
                "src_ip": "127.0.0.1",
                "sensor": "intelligent-honeypot",
                "hassh": "701158e75b508e76f0410d5d22ef9df0",
                "timestamp": "2026-12-25T12:00:00.100000Z",
            },
            {
                "eventid": "cowrie.login.failed",
                "session": "c0ffee123456",
                "src_ip": "127.0.0.1",
                "sensor": "intelligent-honeypot",
                "username": "root",
                "password": "WrongRootPassword1",
                "message": "login attempt [root/WrongRootPassword1] failed",
                "timestamp": "2026-12-25T12:00:01.000000Z",
            },
            {
                "eventid": "cowrie.login.success",
                "session": "c0ffee123456",
                "src_ip": "127.0.0.1",
                "sensor": "intelligent-honeypot",
                "username": "labops",
                "password": secret_pw,
                "message": f"login attempt [labops/{secret_pw}] succeeded",
                "timestamp": "2026-12-25T12:00:02.000000Z",
            },
            {
                "eventid": "cowrie.command.input",
                "session": "c0ffee123456",
                "src_ip": "127.0.0.1",
                "sensor": "intelligent-honeypot",
                "input": "uname -a",
                "timestamp": "2026-12-25T12:00:03.000000Z",
            },
            {
                "eventid": "cowrie.session.file_upload",
                "session": "c0ffee123456",
                "src_ip": "127.0.0.1",
                "sensor": "intelligent-honeypot",
                "filename": "probe.txt",
                "shasum": "a" * 64,
                "timestamp": "2026-12-25T12:00:04.000000Z",
            },
            {
                "eventid": "cowrie.session.file_download.failed",
                "session": "c0ffee123456",
                "src_ip": "127.0.0.1",
                "sensor": "intelligent-honeypot",
                "url": "http://192.0.2.9/sample.bin",
                "timestamp": "2026-12-25T12:00:05.000000Z",
            },
            {
                "eventid": "cowrie.session.closed",
                "session": "c0ffee123456",
                "src_ip": "127.0.0.1",
                "sensor": "intelligent-honeypot",
                "duration_ms": 6420,
                "timestamp": "2026-12-25T12:00:06.420000Z",
            },
        ]
        self.log_path.write_text("\n".join(json.dumps(r) for r in records) + "\n", encoding="utf-8")

        processed, inserted, _ = ingest_cowrie_logs(self.log_path, self.db_path, self.key_path)
        self.assertEqual((processed, inserted), (9, 9))
        reconstruct_sessions(self.db_path)

        conn = get_connection(self.db_path)
        try:
            payloads = [r[0] for r in conn.execute("SELECT raw_payload FROM raw_events").fetchall()]
            for raw in payloads:
                self.assertNotIn(secret_pw, raw)
                self.assertNotIn("WrongRootPassword1", raw)

            sess = dict(conn.execute("SELECT * FROM sessions WHERE session_id='c0ffee123456'").fetchone())
            self.assertEqual(sess["status"], "closed")
            self.assertAlmostEqual(sess["duration_sec"], 6.42)
            self.assertEqual(sess["login_attempts"], 2)
            self.assertEqual(sess["login_successes"], 1)
            self.assertEqual(sess["commands_count"], 1)
            self.assertEqual(sess["downloads_count"], 0)  # Uploads & failed downloads excluded from ML downloads_count
            self.assertEqual(sess["has_root_attempt"], 1)
            self.assertEqual(sess["has_recon_command"], 1)
            self.assertEqual(len(extract_features(sess)), 8)
        finally:
            conn.close()

        meta = get_session_client_metadata("c0ffee123456", self.db_path)
        self.assertEqual(meta["client_version"], "SSH-2.0-OpenSSH_for_Windows_9.5")
        self.assertEqual(meta["hassh"], "701158e75b508e76f0410d5d22ef9df0")
        self.assertEqual(meta["file_uploads"], 1)
        self.assertEqual(meta["file_download_failures"], 1)
        self.assertEqual(meta["file_downloads"], 0)

        # Verify local AI semantic snapshot compatibility (T1059.004, T1105, T1082)
        _, candidates, _, _ = semantic_snapshot(self.db_path, "c0ffee123456")
        tech_ids = {c["technique_id"] for c in candidates}
        self.assertIn("T1059.004", tech_ids)
        self.assertIn("T1105", tech_ids)
        self.assertIn("T1082", tech_ids)

    def test_malformed_client_banner_is_rejected(self) -> None:
        init_db(self.db_path, combined=False)
        records = [
            {
                "eventid": "cowrie.client.version",
                "session": "bad-banner",
                "version": "SSH-2.0-Evil\x1b[31mBanner; curl http://evil",
                "timestamp": "2026-12-25T12:00:00Z",
            },
            {
                "eventid": "cowrie.client.kex",
                "session": "bad-banner",
                "hassh": "NOT-A-VALID-MD5",
                "timestamp": "2026-12-25T12:00:01Z",
            },
        ]
        self.log_path.write_text("\n".join(json.dumps(r) for r in records) + "\n", encoding="utf-8")
        ingest_cowrie_logs(self.log_path, self.db_path, self.key_path)
        meta = get_session_client_metadata("bad-banner", self.db_path)
        self.assertIsNone(meta["client_version"])
        self.assertIsNone(meta["hassh"])


if __name__ == "__main__":
    unittest.main()
