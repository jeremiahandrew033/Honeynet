"""Capture candidate marketing images only from the isolated CI demo analyst session.

These files are review candidates, never automatically published to frontend/public.
Call only from verify_browser.py after disposable demo login.
"""
from io import BytesIO
from pathlib import Path
import hashlib
import json
import re

from PIL import Image
from playwright.sync_api import expect

VIEWS = (
    ("Threat Monitoring", "Live Sensor Monitoring", "monitoring"),
    ("Investigations", "Threat Detection & Session Drill-Down", "investigations"),
    ("ML Classifier", "Machine Learning Architecture & Benchmark", "classifier"),
)


def capture_showcase_candidates(page, destination: Path):
    destination.mkdir(parents=True, exist_ok=True)
    expect(page.get_by_text("DEMO MODE", exact=False).first).to_be_visible()
    # The only visible account is the fixture analyst. Never capture an admin,
    # account-security, login, recovery-code or enrollment view.
    assert page.evaluate("Boolean(sessionStorage.getItem('honeynet_demo_token'))")
    expect(page.get_by_text("demo_analyst", exact=True).first).to_be_visible()
    violations = []
    def guard(route):
        request = route.request
        url = request.url
        if not url.startswith("http://127.0.0.1:5173/") or (
            "/api/" in url and "/demo-api/" not in url
        ) or ("/demo-api/" in url and request.method not in ("GET", "HEAD")):
            violations.append((request.method, "non-demo or non-read request"))
            route.abort()
        else:
            route.continue_()

    page.route("**/*", guard)
    candidates = []
    try:
        for button, heading, slug in VIEWS:
            page.get_by_role("button", name=button, exact=True).click()
            expect(page.get_by_role("heading", name=heading, exact=True)).to_be_visible(timeout=30000)
            expect(page.get_by_text("DEMO MODE", exact=False).first).to_be_visible()
            expect(page.locator("input[type=password]")).to_have_count(0)
            expect(page.locator(".security-key,.security-recovery-grid")).to_have_count(0)
            if slug == "monitoring":
                expect(page.get_by_text("SYNTHETIC DEMO", exact=True).first).to_be_visible(timeout=30000)
            elif slug == "investigations":
                expect(page.get_by_text("192.0.2.1", exact=True).first).to_be_visible(timeout=30000)
            else:
                expect(page.get_by_text("SYNTHETIC BENCHMARK DISCLAIMER", exact=True)).to_be_visible()
            # Reject any unexpected IPv4 address in rendered text. Loopback
            # and RFC 5737 fixture ranges are the only permitted examples.
            body = page.locator("body").inner_text()
            addresses = re.findall(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])", body)
            assert all(ip == "127.0.0.1" or ip.startswith(("192.0.2.", "198.51.100.", "203.0.113.")) for ip in addresses), "Unexpected IP in showcase candidate"
            assert not violations, "Unexpected request during showcase capture"
            # Screenshot is the actual viewport including DEMO MODE banner.
            # Re-encode pixels into a fresh RGB image, excluding all metadata.
            raw = page.screenshot(type="png", animations="disabled", full_page=False)
            with Image.open(BytesIO(raw)) as original:
                clean = Image.new("RGB", original.size)
                clean.paste(original.convert("RGB"))
                name = f"blackgrid-{slug}.webp"
                path = destination / name
                clean.save(path, format="WEBP", quality=87, method=6)
            contents = path.read_bytes()
            assert len(contents) <= 2 * 1024 * 1024
            candidates.append({"filename": name, "view": heading, "width": clean.width,
                               "height": clean.height, "bytes": len(contents),
                               "sha256": hashlib.sha256(contents).hexdigest(),
                               "source": "isolated scripted demo; review required"})
        assert not violations, "Unexpected request during showcase capture"
        (destination / "manifest.json").write_text(json.dumps(candidates, indent=2) + "\n", encoding="utf-8")
    finally:
        page.unroute("**/*", guard)
