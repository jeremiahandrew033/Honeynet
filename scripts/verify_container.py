"""CI-only runtime smoke: fresh Compose volumes, no live sensor or user data."""
import base64
import http.cookiejar
import json
import os
import secrets
import subprocess
import time
from urllib.error import HTTPError
from urllib.request import build_opener, HTTPCookieProcessor, Request

PROJECT = "honeynet-ci-runtime"
BASE = "http://127.0.0.1:5173"
COMPOSE = ["docker", "compose", "-p", PROJECT]


def compose(*args, **kwargs):
    return subprocess.run([*COMPOSE, *args], check=True, **kwargs)


def verify_container_security(service):
    """Validate actual Docker settings and effective process restrictions."""
    container_id = compose("ps", "-q", service, capture_output=True, text=True).stdout.strip()
    assert container_id, service
    config = json.loads(subprocess.check_output(["docker", "inspect", container_id], text=True))[0]
    host = config["HostConfig"]
    assert host["ReadonlyRootfs"], service
    assert "ALL" in host["CapDrop"], service
    assert any("no-new-privileges" in opt for opt in host["SecurityOpt"]), service
    assert host["Memory"] > 0 and host["PidsLimit"] > 0 and host["NanoCpus"] > 0, service
    compose("exec", "-T", service, "sh", "-c",
            "test $(id -u) -ne 0 && "
            "grep -Eq '^CapEff:[[:space:]]+0+$' /proc/self/status && "
            "grep -Eq '^NoNewPrivs:[[:space:]]+1$' /proc/self/status")


def main():
    if os.getenv("GITHUB_ACTIONS") != "true":
        raise SystemExit("CI-only smoke test; do not run against local operational volumes.")
    opener = build_opener(HTTPCookieProcessor(http.cookiejar.CookieJar()))
    deadline = time.monotonic() + 90
    while True:
        try:
            with opener.open(BASE + "/api/health", timeout=3) as response:
                if json.load(response)["database_online"]:
                    break
        except (OSError, ValueError, KeyError):
            pass
        if time.monotonic() >= deadline:
            raise RuntimeError("Container API did not become ready.")
        time.sleep(2)
    for service in ("api", "frontend"):
        verify_container_security(service)
    password = secrets.token_urlsafe(24)
    # Disposable factor, passed only through stdin; never committed or logged.
    factor = base64.b32encode(secrets.token_bytes(20)).decode('ascii')
    provision = (
        "from src.auth import create_operator; "
        "from database import auth_db_path, get_connection, table_names, AUTH_TABLES; "
        "from config import DB_PATH; "
        "import json, sys; "
        "fixture=json.load(sys.stdin); "
        "create_operator('ci_viewer',fixture['password'],role='viewer'); "
        "create_operator('ci_enrolled',fixture['password'],role='viewer',totp_secret=fixture['factor']); "
        "a=get_connection(auth_db_path()); t=get_connection(DB_PATH); "
        "assert set(AUTH_TABLES).issubset(table_names(a)); "
        "assert not set(AUTH_TABLES).intersection(table_names(t)); "
        "a.close(); t.close()"
    )
    compose("exec", "-T", "api", "python", "-c", provision,
            input=json.dumps({"password": password, "factor": factor}), text=True)
    def request(path, payload=None, csrf=None):
        headers = {"Origin": BASE}
        if payload is not None:
            headers["Content-Type"] = "application/json"
        if csrf:
            headers["X-CSRF-Token"] = csrf
        return opener.open(Request(BASE + path, data=json.dumps(payload).encode() if payload is not None else None, headers=headers), timeout=10)
    with request("/api/auth/login", {"username":"ci_viewer","password":password}) as response:
        assert "HttpOnly" in response.headers["Set-Cookie"]
        auth = json.load(response)
        assert "token" not in auth
    assert auth["operator"]["must_enroll_totp"] is True
    proof = auth["csrf_token"]
    # Password authentication alone issues a restricted enrollment session.
    try:
        with request("/api/overview", csrf=proof):
            raise AssertionError("Unenrolled viewer accessed operational telemetry.")
    except HTTPError as exc:
        assert exc.code == 403
        assert json.load(exc)["detail"] == "Complete account security setup first."
        exc.close()
    with request("/api/auth/logout", {}, proof) as response:
        assert response.status == 200

    # The enrolled fixture must still supply its factor on each fresh login.
    try:
        with request("/api/auth/login", {"username": "ci_enrolled", "password": password}):
            raise AssertionError("Enrolled viewer signed in without MFA.")
    except HTTPError as exc:
        assert exc.code == 401
        exc.close()
    code = compose(
        "exec", "-T", "api", "python", "-c",
        "import sys, pyotp; print(pyotp.TOTP(sys.stdin.read().strip()).now())",
        input=factor, capture_output=True, text=True,
    ).stdout.strip()
    assert len(code) == 6 and code.isdigit()
    with request("/api/auth/login", {"username": "ci_enrolled", "password": password,
                                     "totp_code": code}) as response:
        assert "HttpOnly" in response.headers["Set-Cookie"]
        auth = json.load(response)
        assert "token" not in auth
        assert auth["operator"]["totp_enabled"] is True
        assert auth["operator"]["must_enroll_totp"] is False
    proof = auth["csrf_token"]
    with request("/api/overview", csrf=proof) as response:
        assert "metrics" in json.load(response)
    with request("/api/auth/logout", {}, proof) as response:
        assert response.status == 200
    # Verify the same TOTP cannot be reused after a successful sign-in.
    try:
        with request("/api/auth/login", {"username": "ci_enrolled", "password": password,
                                         "totp_code": code}):
            raise AssertionError("Replayed MFA code was accepted.")
    except HTTPError as exc:
        assert exc.code == 401
        exc.close()
    with opener.open(BASE, timeout=10) as response:
        assert "script-src 'self';" in response.headers["Content-Security-Policy"]
    # Inspect the monitor container's actual filesystem and schema. It must
    # not mount identity storage or a private signing key.
    probe = (
        "from pathlib import Path; "
        "from config import DB_PATH,MODEL_PATH; "
        "from database import get_connection,table_names,AUTH_TABLES; "
        "from src.ml.artifact_security import trust_paths; "
        "import os, stat; "
        "assert os.geteuid() == 10001; "
        "status=Path('/proc/self/status').read_text().splitlines(); "
        "assert any(x.split()[-1]=='1' for x in status if x.startswith('NoNewPrivs:')); "
        "assert any(int(x.split()[-1],16)==0 for x in status if x.startswith('CapEff:')); "
        "assert not any(x.split()[4]=='/app/auth' for x in Path('/proc/self/mountinfo').read_text().splitlines()); "
        "assert not Path('/app/auth/auth.db').exists(); "
        "assert not trust_paths(MODEL_PATH)[0].exists(); "
        "c=get_connection(DB_PATH); "
        "assert not set(AUTH_TABLES).intersection(table_names(c)); c.close()"
    )
    compose("run", "--rm", "--no-deps", "monitor", "python", "-c", probe)
    compose("run", "--rm", "--no-deps", "monitor", "python", "-m", "src.monitor")
    key_probe = (
        "from pathlib import Path; import os,stat; "
        "from config import HMAC_KEY_PATH; "
        "p=Path(HMAC_KEY_PATH); "
        "assert p.stat().st_uid==10001 and stat.S_IMODE(p.stat().st_mode)==0o600; "
        "assert p.stat().st_size==32"
    )
    compose("run", "--rm", "--no-deps", "monitor", "python", "-c", key_probe)
    print("Fresh Compose non-root API, Nginx, monitor isolation and private key smoke passed.")


if __name__ == "__main__":
    main()
