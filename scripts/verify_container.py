"""CI-only runtime smoke: fresh Compose volumes, no live sensor or user data."""
import http.cookiejar
import json
import os
import secrets
import subprocess
import time
from urllib.request import build_opener, HTTPCookieProcessor, Request

PROJECT = "honeynet-ci-runtime"
BASE = "http://127.0.0.1:5173"
COMPOSE = ["docker", "compose", "-p", PROJECT]


def compose(*args, **kwargs):
    return subprocess.run([*COMPOSE, *args], check=True, **kwargs)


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
    password = secrets.token_urlsafe(24)
    provision = (
        "from src.auth import create_operator; "
        "from database import auth_db_path, get_connection, table_names, AUTH_TABLES; "
        "from config import DB_PATH; "
        "import sys; "
        "create_operator('ci_viewer',sys.stdin.read().strip(),role='viewer'); "
        "a=get_connection(auth_db_path()); t=get_connection(DB_PATH); "
        "assert set(AUTH_TABLES).issubset(table_names(a)); "
        "assert not set(AUTH_TABLES).intersection(table_names(t)); "
        "a.close(); t.close()"
    )
    compose("exec", "-T", "api", "python", "-c", provision, input=password, text=True)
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
    proof = auth["csrf_token"]
    with request("/api/overview", csrf=proof) as response:
        assert "metrics" in json.load(response)
    with request("/api/auth/logout", {}, proof) as response:
        assert response.status == 200
    with opener.open(BASE, timeout=10) as response:
        assert "script-src 'self';" in response.headers["Content-Security-Policy"]
    # Inspect the monitor container's actual filesystem and schema. It must
    # not mount identity storage or a private signing key.
    probe = (
        "from pathlib import Path; "
        "from config import DB_PATH,MODEL_PATH; "
        "from database import get_connection,table_names,AUTH_TABLES; "
        "from src.ml.artifact_security import trust_paths; "
        "assert not Path('/app/auth').exists(); "
        "assert not trust_paths(MODEL_PATH)[0].exists(); "
        "c=get_connection(DB_PATH); "
        "assert not set(AUTH_TABLES).intersection(table_names(c)); c.close()"
    )
    compose("run", "--rm", "--no-deps", "monitor", "python", "-c", probe)
    compose("run", "--rm", "--no-deps", "monitor", "python", "-m", "src.monitor")
    print("Fresh Compose API, cookie session, Nginx CSP and monitor isolation smoke passed.")


if __name__ == "__main__":
    main()
