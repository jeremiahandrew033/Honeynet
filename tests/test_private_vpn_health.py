"""Targeted regression tests for Phase 13B private VPN & isolation diagnostics."""

import pyotp
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient
from database import get_connection, init_db
from src.api import app
from src.auth import create_operator, create_session
from src.dashboard_data import get_control_center_telemetry

from src.private_vpn_health import (
    check_cowrie_container,
    check_docker_availability,
    check_log_freshness,
    check_ollama_status,
    check_private_forwarding,
    check_tailscale_vpn,
    classify_source_ip,
    collect_diagnostics,
)


class PrivateVpnHealthTests(unittest.TestCase):
    def test_distinguishes_healthy_offline_unavailable_and_unverified_states(self) -> None:
        self.assertEqual(check_docker_availability(runner=lambda *a, **k: (127, "", "command_not_found"))["state"], "unavailable")
        self.assertEqual(check_docker_availability(runner=lambda *a, **k: (1, "", "daemon down"))["state"], "offline")
        self.assertEqual(check_docker_availability(runner=lambda *a, **k: (0, "29.9.2", ""))["state"], "healthy")

        self.assertEqual(check_tailscale_vpn(runner=lambda *a, **k: (1, "", "stopped"))["state"], "offline")
        vpn_ok = check_tailscale_vpn(
            runner=lambda *a, **k: (0, '{"BackendState":"Running","Self":{"TailscaleIPs":["100.98.137.79"]}}', "")
        )
        self.assertEqual(vpn_ok["state"], "healthy")

        fwd_ok = check_private_forwarding(
            runner=lambda *a, **k: (0, "|-- tcp://100.98.137.79:2222\n|--> tcp://127.0.0.1:2222", "")
        )
        self.assertEqual(fwd_ok["state"], "healthy")

        fwd_leak = check_private_forwarding(
            runner=lambda *a, **k: (0, "|-- tcp://100.98.137.79:8001\n|--> tcp://127.0.0.1:8001", "")
        )
        self.assertEqual(fwd_leak["state"], "unverified")
        self.assertIn("8001", fwd_leak["exposed_private_ports"])

    def test_cowrie_container_loopback_binding_check(self) -> None:
        res = check_cowrie_container(
            runner=lambda *a, **k: (0, 'running|{"2222/tcp":[{"HostIp":"127.0.0.1","HostPort":"2222"}]}', "")
        )
        self.assertEqual(res["state"], "healthy")
        self.assertTrue(res["loopback_only_2222"])

    def test_source_ip_proxy_attribution_distinction(self) -> None:
        bridge = classify_source_ip("172.19.0.1")
        self.assertEqual(bridge["attribution"], "observed_proxy_address")
        loopback = classify_source_ip("127.0.0.1")
        self.assertEqual(loopback["attribution"], "observed_proxy_address")
        peer = classify_source_ip("100.98.137.80")
        self.assertEqual(peer["attribution"], "observed_peer_address")

    def test_monitoring_diagnostics_continue_when_vpn_and_ollama_offline(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "cowrie.json"
            log.write_text('{"eventid":"cowrie.session.connect"}\n', encoding="utf-8")
            with patch("src.private_vpn_health.check_ssh_listener", return_value={"state": "healthy", "banner": "SSH-2.0-OpenSSH_9.2p1"}):
                with patch("urllib.request.urlopen", side_effect=OSError("offline")):
                    report = collect_diagnostics(log_path=log, runner=lambda *a, **k: (1, "", "offline"))
            self.assertEqual(report["vpn"]["state"], "offline")
            self.assertEqual(report["ollama"]["state"], "offline")
            self.assertEqual(report["log_ingestion"]["state"], "healthy")
            self.assertEqual(check_log_freshness(Path(tmp) / "missing.json")["state"], "offline")

    def test_control_center_endpoint_rbac_and_exact_aggregates(self) -> None:
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
            db_path = Path(tmp) / "cc_test.db"
            init_db(db_path)
            with get_connection(db_path) as conn:
                conn.execute(
                    "INSERT INTO sessions(session_id,start_time,source_ip,status) VALUES(?,?,?,?)",
                    ("s-active", "2026-12-25T10:00:00Z", "172.19.0.1", "active"),
                )
                conn.execute(
                    "INSERT INTO raw_events(event_id,session_id,timestamp,event_type,source_ip,raw_payload) VALUES(?,?,?,?,?,?)",
                    ("e1", "s-active", "2026-12-25T10:00:01Z", "cowrie.login.failed", "172.19.0.1", "{}"),
                )
                conn.execute(
                    "INSERT INTO raw_events(event_id,session_id,timestamp,event_type,source_ip,raw_payload) VALUES(?,?,?,?,?,?)",
                    ("e2", "s-active", "2026-12-25T10:00:02Z", "cowrie.command.input", "172.19.0.1", "{}"),
                )
                conn.commit()

            tel = get_control_center_telemetry(db_path)
            self.assertEqual(tel["active_sessions"], 1)
            self.assertEqual(tel["total_sessions"], 1)
            self.assertEqual(tel["failed_logins"], 1)
            self.assertEqual(tel["command_activity"], 1)
            self.assertEqual(tel["unique_observed_ips"], 1)

            viewer_op = create_operator("cc_viewer", "ViewerPass#2026!", role="viewer", totp_secret=pyotp.random_base32(), db_path=db_path)
            analyst_op = create_operator("cc_analyst", "AnalystPass#2026!", role="analyst", totp_secret=pyotp.random_base32(), db_path=db_path)
            viewer_tok = create_session(viewer_op["id"], db_path=db_path)
            analyst_tok = create_session(analyst_op["id"], db_path=db_path)

            client = TestClient(app)
            with patch("src.api.DB_PATH", db_path), patch(
                "src.private_vpn_health.get_cached_network_diagnostics",
                return_value={
                    "vpn": {"state": "offline"},
                    "private_forwarding": {"state": "offline", "exposed_private_ports": []},
                    "ollama": {"state": "offline"},
                    "log_ingestion": {"state": "offline"},
                    "source_ip_limitation": "proxy",
                    "checked_at": "2026-12-25T10:00:05Z",
                },
            ):
                self.assertEqual(client.get("/api/control-center").status_code, 401)
                self.assertEqual(
                    client.get("/api/control-center", headers={"Authorization": f"Bearer {viewer_tok}"}).status_code,
                    403,
                )
                res = client.get("/api/control-center", headers={"Authorization": f"Bearer {analyst_tok}"})
                self.assertEqual(res.status_code, 200)
                body = res.json()
                self.assertEqual(body["infrastructure"]["docker"]["state"], "unverified")
                self.assertEqual(body["telemetry"]["failed_logins"], 1)
                self.assertEqual(body["network"]["remote_verification_status"], "pending_manual")


if __name__ == "__main__":
    unittest.main()
