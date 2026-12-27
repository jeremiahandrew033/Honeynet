"""Regression tests for start.py port selection, instance reuse, CLI flags, and cleanup."""
from contextlib import closing
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import socket
import subprocess
import sys
import threading
import unittest
from unittest.mock import patch

import start


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


class _MockHandler(BaseHTTPRequestHandler):
    routes: dict[str, tuple[int, str, bytes]] = {}

    def do_GET(self):  # noqa: N802
        entry = self.routes.get(self.path)
        if entry is None:
            self.send_response(404)
            self.end_headers()
            return
        status, ctype, body = entry
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format, *args):  # noqa: A002
        return


class TestLauncherPorts(unittest.TestCase):
    def test_select_available_port_skips_occupied_and_excluded(self):
        with socket.socket() as occupied:
            occupied.bind(("127.0.0.1", 0))
            occupied.listen(1)
            busy_port = occupied.getsockname()[1]
            chosen = start.select_available_port(busy_port, exclude={busy_port + 1})
            self.assertNotEqual(chosen, busy_port)
            self.assertNotEqual(chosen, busy_port + 1)
            self.assertTrue(start.port_available(chosen))

    def test_probe_honeynet_instance_distinguishes_modes_and_orphans(self):
        class Handler(_MockHandler):
            routes = {
                "/api/health": (
                    200,
                    "application/json",
                    json.dumps({
                        "status": "online",
                        "database_online": True,
                        "demo_mode": False,
                        "live_lab": True,
                    }).encode("utf-8"),
                ),
                "/workspace.html": (200, "text/html", b"<!doctype html><html></html>"),
            }

        server = HTTPServer(("127.0.0.1", 0), Handler)
        port = server.server_address[1]
        t = threading.Thread(target=server.serve_forever, daemon=True)
        t.start()
        try:
            self.assertTrue(start.probe_honeynet_instance(port, demo=False, combined=False, live_lab=True))
            self.assertFalse(start.probe_honeynet_instance(port, demo=False, combined=False, live_lab=False))
            self.assertFalse(start.probe_honeynet_instance(port, demo=True, combined=False, live_lab=False))
            self.assertFalse(start.probe_honeynet_instance(port, demo=False, combined=True, live_lab=False))
        finally:
            server.shutdown()
            server.server_close()

        # Orphaned Vite without /api/health must return False
        class OrphanHandler(_MockHandler):
            routes = {"/workspace.html": (200, "text/html", b"<html></html>")}

        orphan = HTTPServer(("127.0.0.1", 0), OrphanHandler)
        oport = orphan.server_address[1]
        t2 = threading.Thread(target=orphan.serve_forever, daemon=True)
        t2.start()
        try:
            self.assertFalse(start.probe_honeynet_instance(oport, demo=False, combined=False, live_lab=True))
        finally:
            orphan.shutdown()
            orphan.server_close()

    def test_repeated_startup_reuses_healthy_instance(self):
        class Handler(_MockHandler):
            routes = {
                "/api/health": (
                    200,
                    "application/json",
                    json.dumps({
                        "status": "online",
                        "database_online": True,
                        "demo_mode": False,
                        "live_lab": True,
                    }).encode("utf-8"),
                ),
                "/workspace.html": (200, "text/html", b"<!doctype html><html></html>"),
            }

        server = HTTPServer(("127.0.0.1", 0), Handler)
        port = server.server_address[1]
        t = threading.Thread(target=server.serve_forever, daemon=True)
        t.start()
        try:
            with (
                patch.object(sys, "argv", ["start.py", "--live-lab", "--ui-port", str(port)]),
                patch("start.webbrowser.open") as open_mock,
            ):
                rc = start.main()
            self.assertEqual(rc, 0)
            open_mock.assert_called_once_with(f"http://127.0.0.1:{port}/workspace.html")
        finally:
            server.shutdown()
            server.server_close()

    def test_invalid_port_flags_rejected(self):
        for flag in ("--ui-port", "--api-port"):
            with patch.object(sys, "argv", ["start.py", flag, "70000"]):
                with self.assertRaises(SystemExit) as ctx:
                    start.main()
                self.assertEqual(ctx.exception.code, 2)

    def test_cleanup_children_terminates_spawned_process(self):
        proc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
        self.assertIsNone(proc.poll())
        start._cleanup_children([proc])
        self.assertIsNotNone(proc.poll())


if __name__ == "__main__":
    unittest.main()
