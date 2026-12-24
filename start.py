"""Start Honeynet's local development API and UI together (Windows)."""
import argparse
from contextlib import closing
import json
import os
from pathlib import Path
import shutil
import sqlite3
import tempfile
import socket
import subprocess
import sys
import time
from urllib.request import urlopen
import webbrowser

from src.live_lab import lab_environment, wait_for_monitor

ROOT = Path(__file__).resolve().parent
HOST = "127.0.0.1"
API = f"http://{HOST}:8001"
UI = f"http://{HOST}:5173"


def port_available(port):
    with socket.socket() as sock:
        try:
            sock.bind((HOST, port))
            return True
        except OSError:
            return False


def wait_ready(url, processes, timeout=45, health=False, demo=None):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if any(proc.poll() is not None for proc in processes):
            raise RuntimeError("A service exited before becoming ready. Check the output above.")
        try:
            with urlopen(url, timeout=1) as response:
                if response.status == 200:
                    if not health:
                        return
                    payload = json.load(response)
                    if isinstance(payload, dict) and payload.get("status") == "online" and payload.get("database_online") is True and (demo is None or payload.get("demo_mode") is demo):
                        return
        except (OSError, ValueError):
            pass
        time.sleep(0.4)
    raise RuntimeError(f"Service did not become ready: {url}. For health checks, verify the database is available.")


def main():
    parser = argparse.ArgumentParser(description="Start Honeynet locally")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--demo", action="store_true", help="Legacy standalone synthetic demo")
    mode.add_argument("--live-lab", action="store_true", help="Isolated Cowrie telemetry, monitor, API and dashboard")
    mode.add_argument("--normal-only", action="store_true", help="Disable demonstration access")
    parser.add_argument("--cowrie-log", type=Path, help="Read an existing local cowrie.json with --live-lab")
    parser.add_argument("--check", action="store_true", help="Start services, verify readiness, then stop without opening a browser")
    args = parser.parse_args()
    if args.cowrie_log is not None and not args.live_lab:
        parser.error("--cowrie-log requires --live-lab")
    demo = args.demo
    combined = not demo and not args.normal_only and not args.live_lab
    api_port, ui_port = (8003, 5175) if demo else (8001, 5173)
    api_url, ui_url = f"http://{HOST}:{api_port}", f"http://{HOST}:{ui_port}"
    env = os.environ.copy()
    env.pop("HONEYNET_LAB_RUN", None)
    env["HONEYNET_DEMO"] = "1" if demo else "0"
    env["HONEYNET_COMBINED"] = "1" if combined else "0"
    npm = "npm.cmd" if os.name == "nt" else "npm"
    if not shutil.which(npm):
        print("Node.js/npm is required. Install it, then run npm ci in frontend.")
        return 1
    if not (ROOT / "frontend" / "node_modules").is_dir():
        print("Frontend dependencies missing. Run: npm --prefix frontend ci")
        return 1
    for port in ((api_port, ui_port, 8003) if combined else (api_port, ui_port)):
        if not port_available(port):
            print(f"Port {port} is in use. Stop the existing service and retry.")
            return 1
    children = []
    scratch = tempfile.TemporaryDirectory(prefix="honeynet-lab-check-") if args.live_lab and args.check else None
    try:
        if args.live_lab:
            env = lab_environment(scratch.name if scratch else ROOT, env, cowrie_log=args.cowrie_log)
        if not demo:
            initialize = ("from src.live_lab import bootstrap; bootstrap()" if args.live_lab and not args.check
                          else "from database import init_runtime; init_runtime()")
            result = subprocess.run([sys.executable, "-c", initialize], cwd=ROOT, env=env)
            if result.returncode != 0:
                raise RuntimeError("Database initialization or backup failed; operational startup refused.")
        process_options = {"creationflags": subprocess.CREATE_NEW_PROCESS_GROUP} if os.name == "nt" else {"start_new_session": True}
        if args.live_lab:
            monitor = subprocess.Popen([sys.executable, "-m", "src.monitor", "--daemon", "--incremental"],
                                       cwd=ROOT, env=env, **process_options)
            children.append(monitor)
            wait_for_monitor(env, monitor)
            if args.cowrie_log is not None:
                with closing(sqlite3.connect(env["HONEYPOT_DB_PATH"])) as db:
                    count = db.execute("SELECT COUNT(*) FROM raw_events").fetchone()[0]
                print(f"External Cowrie log ready. Stored events: {count}. Sensor heartbeat is not monitored.")
            else:
                print("Live Lab monitor ready. Cowrie is managed separately. Check System Health for sensor status.")
        backend = [sys.executable, "-m", "src.demo_server"] if demo else [sys.executable, "-m", "uvicorn", "src.api:app", "--host", HOST, "--port", str(api_port), "--reload"]
        frontend = [os.environ.get("COMSPEC", "cmd.exe"), "/d", "/c", f"npm run dev -- --host {HOST} --port {ui_port} --strictPort"] if os.name == "nt" else [npm, "run", "dev", "--", "--host", HOST, "--port", str(ui_port), "--strictPort"]
        children.append(subprocess.Popen(backend, cwd=ROOT, env=env, **process_options))
        if combined:
            children.append(subprocess.Popen([sys.executable, "-m", "src.demo_server"], cwd=ROOT, env=env, **process_options))
        children.append(subprocess.Popen(frontend, cwd=ROOT / "frontend", env=env, **process_options))
        wait_ready(api_url + "/api/health", children, health=True, demo=demo)
        wait_ready(ui_url + "/api/health", children, health=True, demo=demo)
        if combined:
            wait_ready(ui_url + "/demo-api/health", children, health=True, demo=True)
        wait_ready(ui_url, children)
        print(f"Honeynet {'DEMO (synthetic data)' if demo else 'local combined mode' if combined else 'Live Lab' if args.live_lab else 'normal mode'} is responding. Open {ui_url}.")
        print("Press Ctrl+C to stop the launcher services. Cowrie collection is managed separately.")
        if args.check:
            return 0
        webbrowser.open(ui_url + ('/workspace.html' if demo or args.live_lab else '/'))
        while all(proc.poll() is None for proc in children):
            time.sleep(0.5)
        raise RuntimeError("One service stopped unexpectedly.")
    except KeyboardInterrupt:
        print("\nStopping Honeynet services.")
        return 0
    except (OSError, RuntimeError, sqlite3.Error) as exc:
        print(f"Startup error: {exc}")
        return 1
    finally:
        for proc in reversed(children):
            if proc.poll() is None:
                # Stop only process trees created by this launcher.
                if os.name == "nt":
                    subprocess.run(["taskkill", "/PID", str(proc.pid), "/T", "/F"],
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
                    try:
                        proc.wait(timeout=10)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait()
                else:
                    import signal
                    try:
                        os.killpg(proc.pid, signal.SIGTERM)
                        proc.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        os.killpg(proc.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
        if scratch:
            scratch.cleanup()


if __name__ == "__main__":
    sys.exit(main())
