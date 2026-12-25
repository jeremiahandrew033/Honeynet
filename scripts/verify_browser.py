"""Isolated Chromium smoke checks. Run from the repository root; requires Playwright."""
import os
from pathlib import Path
import secrets
import pyotp
import subprocess
import sys
import tempfile
import time
import json
from urllib.request import urlopen

from playwright.sync_api import sync_playwright, expect
from src_showcase_capture import capture_showcase_candidates

ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / "docs" / "screenshots"
URL = "http://127.0.0.1:5173"

def check_investigation(page, width):
    if width <= 768:
        page.get_by_role("button", name="Open navigation menu", exact=True).click()
    page.get_by_role("button", name="Investigations", exact=True).click()
    search = page.get_by_label("Filter loaded sessions", exact=True)
    search.fill("demo-session-01")
    trigger = page.get_by_role("button", name="Inspect session demo-session-01", exact=True)
    trigger.click()
    inspector = page.get_by_role("dialog", name="Session evidence")
    expect(inspector).to_be_visible()
    timeline = inspector.get_by_role("list", name="Recorded events")
    expect(timeline.get_by_text("cowrie.session.connect", exact=True)).to_be_visible()
    slider = inspector.get_by_role("slider", name="Replay timeline")
    slider.focus()
    slider.press("ArrowRight")
    expect(slider).to_have_value("1")
    expect(slider).to_be_focused()
    expect(timeline.locator('[aria-current="true"]')).to_contain_text("cowrie.login.success")
    inspector.get_by_label("Replay event filter").select_option("cowrie.session.closed")
    expect(timeline.locator('[aria-current="true"]')).to_contain_text("cowrie.session.closed")
    expect(inspector.get_by_title("Play", exact=True)).to_be_disabled()
    assert inspector.evaluate("el => el.scrollWidth <= el.clientWidth")
    page.keyboard.press("Escape")
    expect(inspector).to_have_count(0)
    expect(trigger).to_be_focused()
    expect(search).to_have_value("demo-session-01")


def check_refresh(page, width):
    if width <= 768:
        page.get_by_role("button", name="Open navigation menu", exact=True).click()
    page.get_by_role("button", name="Security Alerts", exact=True).click()
    expect(page.get_by_role("heading", name="Security Alerts Log")).to_be_visible()
    expect(page.locator(".alert-workspace table")).to_be_visible()
    assert page.locator(".soc-content").evaluate("el => el.scrollWidth <= el.clientWidth + 1")
    if width != 1366:
        return

    # Model outages must be local to the classifier. A failed source query
    # should still allow the other datasets to populate on a cold reload.
    def unavailable(route):
        route.fulfill(status=503, json={})

    page.route("**/demo-api/attackers", unavailable)
    page.route("**/demo-api/ml-performance", unavailable)
    page.get_by_role("button", name="Technical Workspace", exact=True).click()
    expect(page.get_by_role("heading", name="Technical Workspace", exact=True)).to_be_visible()
    page.get_by_role("tab", name="Live Console", exact=True).click()
    page.reload()
    page.get_by_role("tab", name="Live Console", exact=True).click()
    expect(page.get_by_text("Could not refresh origins", exact=False)).to_be_visible()
    expect(page.locator(".tw-session-item")).to_have_count(12)
    page.unroute("**/demo-api/attackers", unavailable)
    retry = page.get_by_role("button", name="Retry connection")
    retry.click()
    expect(retry).to_have_count(0)

    page.get_by_role("button", name="ML Classifier", exact=True).click()
    retry_ml = page.get_by_role("button", name="Retry metrics")
    expect(retry_ml).to_be_visible()
    page.unroute("**/demo-api/ml-performance", unavailable)
    retry_ml.click()
    expect(page.get_by_text("Model Metadata Unavailable", exact=True)).to_be_visible()

    page.get_by_role("button", name="Reports", exact=True).click()
    page.get_by_label("Report type").select_option("custom")
    page.get_by_label("Export format").select_option("json")
    page.get_by_label("From (UTC)").fill("2020-01-01T00:00")
    page.get_by_label("Until (UTC, exclusive)").fill("2020-01-02T00:00")
    page.get_by_role("button", name="Generate Report", exact=True).click()
    row = page.get_by_role("row").filter(has_text="Custom Security Report").first
    with page.expect_download(timeout=10000) as download:
        row.get_by_role("button", name="Download", exact=True).click()
    report = json.loads(download.value.path().read_bytes())
    assert report["date_from"] == "2020-01-01T00:00:00Z"
    assert not any(report["metrics"].values()), "Empty period leaked retained metrics"


def check_intelligence(page, width):
    def navigate(name):
        if width <= 768:
            page.get_by_role("button", name="Open navigation menu", exact=True).click()
        page.get_by_role("button", name=name, exact=True).click()

    def capture(slug):
        panel = page.locator(".intelligence")
        assert panel.evaluate("el => el.scrollWidth <= el.clientWidth + 1"), slug
        page.screenshot(path=str(OUTPUT / f"{slug}-{width}.png"), animations="disabled")

    navigate("AI Intelligence")
    queue = page.get_by_role("group", name="Matching sessions")
    expect(queue.get_by_role("button")).to_have_count(12)
    page.get_by_role("button", name="Malicious 4", exact=True).click()
    expect(queue.get_by_role("button")).to_have_count(4)
    expect(queue.get_by_text("Unscored", exact=True)).to_have_count(4)
    capture("intelligence")
    queue.get_by_role("button").filter(has_text="demo-session-03").click()
    inspector = page.get_by_role("dialog", name="Session evidence")
    expect(inspector.get_by_text("Scripted label", exact=True)).to_be_visible()
    expect(inspector.get_by_role("heading", name="Rule findings · MITRE ATT&CK")).to_be_visible()
    page.keyboard.press("Escape")
    expect(inspector).to_have_count(0)
    page.get_by_label("Find session or IP").fill("demo-session-01")
    expect(page.get_by_text("No matches.", exact=False)).to_be_visible()
    page.get_by_role("button", name="Reset filters").click()
    expect(queue.get_by_role("button")).to_have_count(12)

    navigate("Behavior Analytics")
    page.get_by_role("button", name="7 days", exact=True).click()
    expect(page.get_by_text("Scripted suspicious or malicious", exact=True)).to_be_visible()
    plot = page.get_by_role("group", name="Session starts in UTC")
    expect(plot.get_by_role("button")).to_have_count(7)
    day = plot.get_by_role("button").last
    day.click()
    expect(day).to_have_attribute("aria-pressed", "true")
    page.get_by_role("button", name="Clear selection").click()
    page.get_by_role("button", name="Reconnaissance 4", exact=True).click()
    expect(queue.get_by_role("button")).to_have_count(4)
    capture("behavior")

    navigate("Threat Origins")
    scope = page.get_by_label("Profile type", exact=True)
    scope.select_option("malicious")
    expect(page.get_by_role("button", name="Profile for ")).to_have_count(4)
    scope.select_option("repeat")
    expect(page.get_by_text("No observed source IPs match this filter.", exact=True)).to_be_visible()
    scope.select_option("all")
    page.get_by_role("button", name="Profile for 192.0.2.1", exact=True).click()
    expect(queue.get_by_role("button")).to_have_count(1)
    expect(queue.get_by_text("demo-session-01", exact=True)).to_be_visible()
    if width == 1366:
        assert page.locator(".intel-sources .soc-ent-scroll").evaluate("el => el.scrollWidth <= el.clientWidth + 1")
    capture("origins")
    page.get_by_role("button", name="View events", exact=True).click()
    expect(page.get_by_label("Filter loaded events", exact=True)).to_have_value("ip:192.0.2.1")
    expect(page.get_by_text("192.0.2.1", exact=True).first).to_be_visible()
    expect(page.get_by_text("192.0.2.10", exact=True)).to_have_count(0)


def ready(url, processes, demo=None):
    for _ in range(160):
        if any(p.poll() is not None for p in processes):
            raise RuntimeError("Service exited before readiness.")
        try:
            with urlopen(url, timeout=1) as response:
                if response.status == 200 and (demo is None or json.load(response).get("demo_mode") is demo):
                    return
        except (OSError, ValueError):
            pass
        time.sleep(.5)
    raise RuntimeError("Service readiness failed.")

def check_lab(browser, env, directory, processes, password, base_url):
    """Use a separate, disposable store and a fixture log. No Docker required."""
    factor = pyotp.random_base32()
    lab_env = dict(env, HONEYNET_LAB_RUN="browser-test", HONEYNET_COMBINED="0",
                   HONEYNET_AUTH_DB_PATH=str(directory / "lab-auth.db"),
                   HONEYPOT_DB_PATH=str(directory / "lab.db"),
                   COWRIE_LOG_PATH=str(directory / "lab.json"))
    subprocess.run([sys.executable, "-c", """
import os
from database import init_runtime
from src.auth import create_operator
init_runtime()
create_operator('lab_analyst', os.environ['LAB_TEST_PASSWORD'], role='analyst',
                totp_secret=os.environ['LAB_TEST_FACTOR'])
"""], env=dict(lab_env, LAB_TEST_PASSWORD=password, LAB_TEST_FACTOR=factor),
                   cwd=ROOT, check=True, stdout=subprocess.DEVNULL)
    for args in (["uvicorn", "src.api:app", "--host", "127.0.0.1", "--port", "8001"],
                 ["src.monitor", "--daemon", "--incremental"]):
        processes.append(subprocess.Popen([sys.executable, "-m", *args], env=lab_env, cwd=ROOT))
    ready(base_url + "/api/health", processes, False)
    context = browser.new_context(viewport={"width": 1366, "height": 768}, reduced_motion="reduce")
    page = context.new_page()
    page.goto(base_url + "/workspace.html")
    expect(page.get_by_role("heading", name="Welcome back")).to_be_visible()
    expect(page.get_by_role("button", name="Fill Analyst credentials")).to_have_count(0)
    page.get_by_label("Username", exact=True).fill("lab_analyst")
    page.get_by_label("Password", exact=True).fill(password)
    page.get_by_role("button", name="Sign in", exact=True).click()
    page.get_by_label("Authenticator code", exact=True).fill(pyotp.TOTP(factor).now())
    page.get_by_role("button", name="Sign in", exact=True).click()
    strip = page.get_by_role("button", name="Live Lab")
    expect(strip).to_contain_text("No current sensor heartbeat", timeout=30000)
    strip.click()
    panel = page.get_by_role("region", name="Live Lab diagnostics")
    expect(panel).to_be_visible()
    # A real monitor consumes this explicitly synthetic, historical record.
    (directory / "sensor-heartbeat.json").write_text(json.dumps(
        {"schema": 1, "listener": True, "timestamp": time.time()}), encoding="utf-8")
    Path(lab_env["COWRIE_LOG_PATH"]).write_text(json.dumps({
        "timestamp": "2001-01-01T00:00:00Z", "session": "browser-lab-fixture",
        "eventid": "cowrie.session.connect", "sensor": "SYNTHETIC CI", "src_ip": "192.0.2.8"
    }) + "\n", encoding="utf-8")
    expect(panel).to_contain_text("Quiet or historical", timeout=30000)
    expect(panel).to_contain_text("2001-01-01 00:00:00")
    page.screenshot(path=str(OUTPUT / "lab-fixture.png"))
    page.get_by_role("button", name="Threat Monitoring", exact=True).click()
    expect(page.get_by_text("192.0.2.8", exact=True).first).to_be_visible(timeout=15000)
    expect(page.get_by_text("192.0.2.1", exact=True)).to_have_count(0)
    context.close()


def main():
    OUTPUT.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="honeynet-browser-test-") as runtime:
        env = dict(os.environ, HONEYNET_DEMO="0", HONEYNET_COMBINED="1",
                   HONEYPOT_DATA_DIR=runtime, HONEYPOT_DB_PATH=str(Path(runtime)/"normal.db"),
                   HONEYPOT_LOGS_DIR=runtime, HONEYPOT_HMAC_KEY_PATH=str(Path(runtime)/"key"),
                   HONEYPOT_MODEL_PATH=str(Path(runtime)/"model.joblib"), COWRIE_LOG_PATH=str(Path(runtime)/"log.json"))
        # Random, disposable credentials for the normal test database.
        password = secrets.token_urlsafe(24)
        # Each viewport uses its own enrolled account so a reused TOTP code cannot
        # turn a smoke test into an artificial replay failure.
        browser_secrets = {name: pyotp.random_base32() for name in ("1920", "1366", "390", "preview")}
        for name, factor in browser_secrets.items():
            seed_env = dict(env, HONEYNET_BROWSER_TEST_PASSWORD=password,
                            HONEYNET_BROWSER_TEST_USER="browser_admin_"+name, HONEYNET_BROWSER_TEST_TOTP=factor)
            subprocess.run([sys.executable, "-c", "import os; from src.auth import create_operator; create_operator(os.environ['HONEYNET_BROWSER_TEST_USER'], os.environ['HONEYNET_BROWSER_TEST_PASSWORD'], role='admin', totp_secret=os.environ['HONEYNET_BROWSER_TEST_TOTP'])"], env=seed_env, cwd=ROOT, check=True, stdout=subprocess.DEVNULL)
        # Dedicated disposable account for mandatory enrollment UI verification.
        subprocess.run([sys.executable, "-c", "import os; from src.auth import create_operator; create_operator('browser_enroll', os.environ['HONEYNET_BROWSER_TEST_PASSWORD'], role='admin')"], env=dict(env,HONEYNET_BROWSER_TEST_PASSWORD=password), cwd=ROOT, check=True, stdout=subprocess.DEVNULL)
        # Harmless markup marker: should appear as literal text, never as a DOM element.
        marker = '<img data-honeynet-render-probe="literal" src="invalid">'
        seed_script = """
from database import get_connection
import os
conn = get_connection()
try:
    conn.execute(
        "INSERT INTO raw_events(event_id,session_id,timestamp,event_type,source_ip,source_port,sensor,raw_payload) VALUES (?,?,?,?,?,?,?,?)",
        ("browser-render-probe", "render-session", "2026-11-08T12:00:00Z", "cowrie.session.connect", "192.0.2.1", 2222, os.environ["HONEYNET_RENDER_PROBE"], "{}"),
    )
    conn.execute(
        "INSERT INTO alerts(alert_type,severity,session_id,source_ip,fingerprint,details,timestamp) VALUES (?,?,?,?,?,?,?)",
        ("render_probe", "WARNING", "render-session", "192.0.2.1", "browser-render-probe", os.environ["HONEYNET_RENDER_PROBE"], "2026-11-08T12:00:00Z"),
    )
    conn.commit()
finally:
    conn.close()
"""
        subprocess.run([sys.executable, "-c", seed_script], env=dict(env, HONEYNET_RENDER_PROBE=marker), cwd=ROOT, check=True)
        processes = []
        try:
            processes.append(subprocess.Popen([sys.executable, "-m", "uvicorn", "src.api:app", "--host", "127.0.0.1", "--port", "8001"], cwd=ROOT, env=env))
            processes.append(subprocess.Popen([sys.executable, "-m", "src.demo_server"], cwd=ROOT, env=env))
            command = ["npm.cmd" if os.name == "nt" else "npm", "run", "dev", "--", "--host", "127.0.0.1", "--port", "5173", "--strictPort"]
            processes.append(subprocess.Popen(command, cwd=ROOT/"frontend", env=env, shell=os.name=="nt"))
            ready(URL+"/api/health", processes, False)
            ready(URL+"/demo-api/health", processes, True)
            with sync_playwright() as p:
                browser = p.chromium.launch()
                for width,height in [(1920,1080),(1366,768),(390,844)]:
                    context = browser.new_context(viewport={"width":width,"height":height}, reduced_motion="reduce")
                    page = context.new_page()
                    page.goto(URL)
                    sign_in = page.get_by_role("banner").get_by_role("link", name="Sign in", exact=True)
                    expect(sign_in).to_have_attribute("href", "/workspace.html")
                    sign_in.click()
                    expect(page).to_have_url(URL + "/workspace.html")
                    expect(page.get_by_role("heading", name="Welcome back")).to_be_visible(timeout=30000)
                    expect(page.get_by_role("button",name="Fill Viewer credentials")).to_be_visible()
                    page.get_by_label('Username',exact=True).focus()
                    page.keyboard.press('Tab')
                    expect(page.get_by_label('Password',exact=True)).to_be_focused()
                    page.screenshot(path=str(OUTPUT/f"login-{width}x{height}.png"), full_page=True)
                    for role in ("Viewer","Analyst","Admin"):
                        page.get_by_role("button",name=f"Fill {role} credentials").click()
                        page.get_by_role("button",name="Sign in",exact=True).click()
                        expect(page.get_by_text("DEMO MODE", exact=False).first).to_be_visible(timeout=30000)
                        if role == "Viewer":
                            page.get_by_role("button",name="Simulation Lab",exact=True).click()
                            writes=[]
                            def record(request):
                                if request.method in ("POST","PATCH","PUT","DELETE") and "/api/" in request.url.replace("/demo-api/","/api/"):
                                    writes.append(request.method)
                            page.on("request",record)
                            page.get_by_role("button",name="Launch demo").click()
                            for _ in range(3):
                                page.get_by_role("button",name="Next stage").click()
                            expect(page.get_by_text("Scripted result:",exact=False)).to_be_visible()
                            assert not writes, "Simulation made an API mutation"
                            page.remove_listener("request",record)
                        elif role=="Admin":
                            expect(page.get_by_role("heading",name="Identity & Access Management")).to_be_visible()
                            create=page.get_by_role("button",name="Create account",exact=True)
                            expect(create).to_be_visible()
                            create.focus()
                            page.keyboard.press("Enter")
                            expect(page.get_by_role("dialog")).to_be_visible()
                            page.keyboard.press("Escape")
                            expect(page.get_by_role("dialog")).not_to_be_visible()
                        else:
                            expect(page.get_by_role("heading", name="Technical Workspace", exact=True)).to_be_visible()
                            # Default view is Overview with operational metrics.
                            expect(page.get_by_role("region", name="Operational posture")).to_be_visible()
                            # Switch to Live Console and verify auto-selection + manual preservation.
                            page.get_by_role("tab", name="Live Console", exact=True).click()
                            explorer = page.get_by_role("complementary", name="Session Explorer")
                            expect(explorer).to_be_visible()
                            expect(page.locator(".tw-session-pill")).to_be_visible()
                            explorer.get_by_role("button").filter(has_text="demo-session-01").click()
                            log = page.get_by_role("log", name="Session telemetry log")
                            expect(log).to_be_visible()
                            expect(log.get_by_text("cowrie.session.connect", exact=True)).to_be_visible()
                            expect(log.get_by_text("cowrie.session.closed", exact=True)).to_be_visible()
                            assert log.evaluate("el => el.scrollWidth <= el.clientWidth")
                            page.get_by_role("tab", name="Overview", exact=True).click()
                            expect(page.get_by_role("region", name="Operational posture")).to_be_visible()
                            page.get_by_role("tab", name="Live Console", exact=True).click()
                            expect(page.locator(".tw-session-pill")).to_contain_text("demo-session-01")
                            # Polling should leave the manual refresh control quiet.
                            sync = page.get_by_role("button", name="Sync", exact=True)
                            expect(sync).to_have_attribute("aria-busy", "false")
                            expect(sync.locator(".spin")).to_have_count(0)
                        page.screenshot(path=str(OUTPUT/f"{role.lower()}-{width}x{height}.png"),full_page=True)
                        if role == "Analyst" and width == 1920:
                            capture_showcase_candidates(page, ROOT / "docs" / "showcase-candidates")
                        if role == "Analyst" and width in (1366, 390):
                            check_investigation(page, width)
                            check_intelligence(page, width)
                            check_refresh(page, width)
                        # On small screens the analyst/admin shell keeps sign-out
                        # in the off-canvas navigation drawer. Use the real mobile
                        # interaction rather than trying to click an off-screen button.
                        if width <= 768 and role != "Viewer":
                            page.get_by_role("button", name="Open navigation menu", exact=True).click()
                        sign_out = page.get_by_role("button", name="Sign out", exact=True)
                        expect(sign_out).to_be_in_viewport()
                        sign_out.click()
                        expect(page.get_by_role("heading",name="Welcome back")).to_be_visible(timeout=30000)
                        assert page.evaluate("location.hash") == "", "Previous operator's workspace route persisted"
                    page.get_by_label("Username",exact=True).fill("browser_admin_"+str(width))
                    page.get_by_label("Password",exact=True).fill(password)
                    page.get_by_role("button",name="Sign in",exact=True).click()
                    page.get_by_label("Authenticator code",exact=True).fill(pyotp.TOTP(browser_secrets[str(width)]).now())
                    page.get_by_role("button",name="Sign in",exact=True).click()
                    expect(page.get_by_role("heading",name="Identity & Access Management")).to_be_visible(timeout=30000)
                    expect(page.get_by_text("DEMO MODE",exact=False)).to_have_count(0)
                    assert page.evaluate("sessionStorage.getItem('honeynet_token')") is None
                    assert page.evaluate("sessionStorage.getItem('honeynet_demo_token')") is None
                    cookie = next(c for c in context.cookies(URL + "/api") if c["name"] == "honeynet_session")
                    assert cookie["httpOnly"] and cookie["sameSite"] == "Strict"
                    assert "honeynet_session=" not in page.evaluate("document.cookie")
                    page.reload()
                    expect(page.get_by_role("heading",name="Identity & Access Management")).to_be_visible(timeout=30000)
                    if width <= 768:
                        page.get_by_role("button", name="Open navigation menu", exact=True).click()
                    page.get_by_role("button", name="Account security settings", exact=True).click()
                    expect(page.get_by_role("heading",name="Account security",exact=True)).to_be_visible()
                    expect(page.get_by_role("button",name="Regenerate recovery codes",exact=True)).to_be_visible()
                    page.get_by_role("button",name="Back to dashboard",exact=True).click()
                    expect(page.get_by_role("heading",name="Identity & Access Management")).to_be_visible()
                    if width == 1920:
                        expect(page.get_by_role("button", name="Project Overview", exact=True)).to_have_count(0)
                        expect(page.get_by_role("button", name="Technical Workspace", exact=True)).to_be_visible()
                        page.keyboard.press("Control+k")
                        palette=page.get_by_role("dialog",name="Workspace commands")
                        expect(palette).to_be_visible()
                        expect(palette).to_have_css("animation-name", "none")
                        field=palette.get_by_label("Search workspace commands")
                        expect(field).to_be_focused()
                        field.fill("Behavior Analytics")
                        page.keyboard.press("Tab")
                        expect(palette.get_by_role("button",name="Behavior Analytics",exact=True)).to_be_focused()
                        page.keyboard.press("Enter")
                        expect(page.get_by_role("heading",name="Attack Behavioral Analytics")).to_be_visible()
                        for tab, heading in (("ML Classifier", "Machine Learning Architecture & Benchmark"),
                                             ("System Health", "System Health & Telemetry Diagnostics"),
                                             ("AI Intelligence", "AI Intelligence")):
                            page.get_by_role("button", name=tab, exact=True).click()
                            expect(page.get_by_role("heading", name=heading, exact=True)).to_be_visible()
                            expect(page.get_by_label("Filter attackers by source IP")).to_have_count(0)
                        expect(page.get_by_text("Local review disabled or configuration incomplete", exact=True)).to_be_visible()
                        expect(page.get_by_role("heading", name="Session evidence")).to_be_visible()
                        expect(palette).to_have_count(0)
                        # Check the same dialog with motion enabled, independent of frame timing.
                        page.emulate_media(reduced_motion="no-preference")
                        page.keyboard.press("Control+k")
                        expect(palette).to_be_visible()
                        expect(palette).not_to_have_css("animation-name", "none")
                        page.keyboard.press("Escape")
                        page.emulate_media(reduced_motion="reduce")
                        expect(palette).to_have_count(0)
                        page.get_by_role("button", name="Threat Monitoring", exact=True).click()
                        expect(page.get_by_role("cell", name=marker, exact=True)).to_be_visible(timeout=30000)
                        expect(page.locator("[data-honeynet-render-probe]")).to_have_count(0)
                        alerts_navigation = page.get_by_role("button", name="Security Alerts", exact=True)
                        alerts_navigation.click()
                        expect(alerts_navigation).to_have_attribute("aria-current", "page")
                        expect(page.get_by_role("heading", name="Security Alerts Log")).to_be_visible(timeout=30000)
                        # Identify the actual seeded alert; database row IDs are not a test contract.
                        seeded_row = page.get_by_role("row").filter(has=page.get_by_text(marker, exact=True))
                        expect(seeded_row).to_have_count(1)
                        expect(seeded_row).to_be_visible()
                        expect(page.locator("[data-honeynet-render-probe]")).to_have_count(0)
                        alert_id = int(seeded_row.get_by_role("cell").first.inner_text())
                        investigate = seeded_row.get_by_role("button", name=f"Investigate #{alert_id}", exact=True)
                        expect(investigate).to_be_enabled()
                        investigate.click()
                        expect(page.get_by_role("heading", name=f"Investigation #{alert_id}")).to_be_visible(timeout=30000)
                        expect(alerts_navigation).to_have_attribute("aria-current", "page")
                        page.get_by_label("Investigation note or reason").fill("Synthetic browser verification")
                        page.get_by_role("button", name="Update status", exact=True).click()
                        expect(page.get_by_text("Synthetic browser verification", exact=True)).to_be_visible(timeout=30000)
                        expect(page.get_by_text("ACKNOWLEDGED ·", exact=False)).to_be_visible()
                        # The investigation must survive a queue reload / telemetry refresh.
                        page.get_by_role("button", name="Refresh alerts", exact=True).click()
                        expect(seeded_row).to_be_visible()
                        expect(page.get_by_role("heading", name=f"Investigation #{alert_id}")).to_be_visible()
                        expect(alerts_navigation).to_have_attribute("aria-current", "page")
                        page.get_by_role("button", name="Detection policy", exact=True).click()
                        expect(page.get_by_role("heading", name="Detection policy", exact=True)).to_be_visible(timeout=30000)
                    context.close()
                # No enrollment screenshot: QR images and recovery codes are private.
                context = browser.new_context(viewport={"width":390,"height":844}, reduced_motion="reduce")
                page = context.new_page()
                page.goto(URL+"/workspace.html")
                page.get_by_label("Username",exact=True).fill("browser_enroll")
                page.get_by_label("Password",exact=True).fill(password)
                page.get_by_role("button",name="Sign in",exact=True).click()
                expect(page.get_by_role("heading",name="Set up authenticator")).to_be_visible(timeout=30000)
                page.get_by_label("Confirm your password",exact=True).fill(password)
                page.get_by_role("button",name="Generate setup key",exact=True).click()
                qr = page.get_by_role("img",name="Private Honeynet authenticator setup QR code. Manual setup is available below.")
                expect(qr).to_be_visible(timeout=30000)
                page.wait_for_function("Array.from(document.images).some(i=>i.alt.startsWith('Private Honeynet') && i.complete && i.naturalWidth>0)")
                expect(page.get_by_role("timer")).to_be_visible()
                expect(page.get_by_label("Authenticator code",exact=True)).to_be_focused()
                expect(page.locator(".security-key")).to_have_count(0)
                page.get_by_role("button",name="Show setup key").click()
                key = page.locator(".security-key").inner_text()
                page.get_by_role("button",name="Hide setup key").click()
                expect(page.locator(".security-key")).to_have_count(0)
                assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
                page.get_by_label("Authenticator code",exact=True).fill(pyotp.TOTP(key).now())
                page.get_by_role("button",name="Verify and enable 2FA").click()
                expect(page.get_by_role("heading",name="Save your recovery codes")).to_be_visible(timeout=30000)
                expect(page.locator(".security-recovery-grid code")).to_have_count(8)
                page.get_by_label("I have stored my recovery codes safely.").check()
                page.get_by_role("button",name="Continue to sign in").click()
                expect(page.get_by_role("heading",name="Welcome back")).to_be_visible(timeout=30000)
                context.close()
                # Start a fresh API process for the production-preview stage. The
                # earlier disposable enrollment consumed the real per-IP budget.
                # Do not weaken or mock production throttling.
                processes[0].terminate()
                processes[0].wait(timeout=15)
                preview_api = subprocess.Popen([sys.executable, '-m', 'uvicorn', 'src.api:app', '--host', '127.0.0.1', '--port', '8001'], cwd=ROOT, env=env)
                processes.append(preview_api)
                processes = [p for p in processes if p.poll() is None]
                # Verify the built bundle under the production policy, not dev HMR.
                preview_command = ["npm.cmd" if os.name == "nt" else "npm", "run", "preview", "--", "--host", "127.0.0.1", "--port", "4173", "--strictPort"]
                processes.append(subprocess.Popen(preview_command, cwd=ROOT/"frontend", env=env, shell=os.name=="nt"))
                preview_url = "http://127.0.0.1:4173"
                ready(preview_url+"/api/health", processes, False)
                context = browser.new_context(viewport={"width":1366,"height":768}, reduced_motion="reduce")
                page = context.new_page()
                response = page.goto(preview_url+'/workspace.html')
                assert response is not None
                policy = response.headers.get("content-security-policy", "")
                assert "script-src 'self';" in policy and "frame-ancestors 'none'" in policy
                expect(page.get_by_role("heading", name="Welcome back")).to_be_visible(timeout=30000)
                # Insert an inert test script; the browser must refuse its execution.
                page.evaluate("""() => {
                    window.__honeynetCspProbe = false;
                    window.__honeynetCspBlocked = false;
                    document.addEventListener('securitypolicyviolation', e => {
                        if (e.effectiveDirective === 'script-src-elem' && e.blockedURI === 'inline')
                            window.__honeynetCspBlocked = true;
                    });
                    const probe = document.createElement('script');
                    probe.textContent = 'window.__honeynetCspProbe = true;';
                    document.head.appendChild(probe);
                    probe.remove();
                }""")
                page.wait_for_function("window.__honeynetCspBlocked === true")
                assert page.evaluate("window.__honeynetCspProbe") is False
                page.get_by_label("Username",exact=True).fill("browser_admin_"+"preview")
                page.get_by_label("Password",exact=True).fill(password)
                page.get_by_role("button",name="Sign in",exact=True).click()
                page.get_by_label("Authenticator code",exact=True).fill(pyotp.TOTP(browser_secrets["preview"]).now())
                page.get_by_role("button",name="Sign in",exact=True).click()
                expect(page.get_by_role("heading",name="Identity & Access Management")).to_be_visible(timeout=30000)
                page.get_by_role("button", name="Threat Monitoring", exact=True).click()
                expect(page.get_by_role("cell", name=marker, exact=True)).to_be_visible(timeout=30000)
                page.get_by_role("button", name="Behavior Analytics", exact=True).click()
                expect(page.get_by_role("heading", name="Attack Behavioral Analytics")).to_be_visible(timeout=30000)
                page.get_by_role("button", name="Sign out", exact=False).first.click()
                expect(page.get_by_role("heading", name="Welcome back")).to_be_visible(timeout=30000)
                assert not any(c["name"] == "honeynet_session" for c in context.cookies())
                page.reload()
                expect(page.get_by_role("heading", name="Welcome back")).to_be_visible(timeout=30000)
                context.close()
                preview_api.terminate()
                preview_api.wait(timeout=15)
                processes.remove(preview_api)
                check_lab(browser, env, Path(runtime), processes, password, preview_url)
                browser.close()
            print("Browser smoke and production CSP checks completed; inspect screenshot artifacts for visual acceptance.")
        finally:
            for proc in reversed(processes):
                if proc.poll() is None:
                    if os.name == "nt":
                        subprocess.run(["taskkill","/PID",str(proc.pid),"/T","/F"],capture_output=True)
                    else:
                        proc.terminate()
                    try:
                        proc.wait(timeout=10)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait()

if __name__ == "__main__":
    main()
