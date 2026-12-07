"""Security response policy regression tests (not a browser CSP parser)."""
import re
import unittest
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient
from src import api

ROOT = Path(__file__).resolve().parents[1]


class TestSecurityHeaders(unittest.TestCase):
    def test_production_policy_matches_nginx_and_preview(self):
        nginx = (ROOT / "frontend/nginx.conf").read_text(encoding="utf-8")
        vite = (ROOT / "frontend/vite.config.ts").read_text(encoding="utf-8")
        policy = re.search(r'add_header Content-Security-Policy "([^"]+)" always;', nginx).group(1)
        preview = re.search(r'const productionCsp = "([^"]+)"', vite).group(1)
        self.assertEqual(policy, preview)
        directives = {entry.split()[0]: entry.split()[1:] for entry in policy.split(";") if entry.strip()}
        self.assertEqual(directives["script-src"], ["'self'"])
        self.assertEqual(directives["connect-src"], ["'self'"])
        for directive in ("default-src", "object-src", "base-uri", "frame-src", "frame-ancestors", "worker-src"):
            self.assertEqual(directives[directive], ["'none'"])
        self.assertNotIn("'unsafe-eval'", policy)
        self.assertNotIn("http:", policy)
        self.assertNotIn("https:", policy)

    def test_api_security_headers_on_unauthorized_response(self):
        with patch.object(api, "DEMO_MODE", False), TestClient(api.app) as client:
            response = client.get("/api/auth/me")
        self.assertEqual(response.status_code, 401)
        self.assertIn("default-src 'none'", response.headers["Content-Security-Policy"])
        self.assertIn("sandbox", response.headers["Content-Security-Policy"])
        self.assertEqual(response.headers["Cache-Control"], "no-store")
        self.assertEqual(response.headers["X-Frame-Options"], "DENY")
        self.assertEqual(response.headers["X-Content-Type-Options"], "nosniff")
        self.assertEqual(response.headers["Referrer-Policy"], "no-referrer")
        self.assertEqual(response.headers["X-XSS-Protection"], "0")

    def test_demo_host_rejection_also_has_security_headers(self):
        with patch.object(api, "DEMO_MODE", True), TestClient(api.app) as client:
            response = client.get("/api/health")
        self.assertEqual(response.status_code, 403)
        self.assertIn("frame-ancestors 'none'", response.headers["Content-Security-Policy"])
        self.assertEqual(response.headers["Cache-Control"], "no-store")
