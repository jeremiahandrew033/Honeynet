"""Start Honeynet's local development API and UI together (Windows)."""
import argparse
from contextlib import closing
import json
import os
from pathlib import Path
import shutil
import signal
import sqlite3
import tempfile
import socket
import subprocess
import sys
import time
from urllib.request import urlopen
import webbrowser

from src.live_lab import lab_environment, load_local_lab_config, wait_for_monitor
from src.private_vpn_health import (
    check_cowrie_container,
    check_docker_availability,
    check_ollama_status,
    check_ssh_listener,
    check_tailscale_vpn,
)

ROOT = Path(__file__).resolve().parent
HOST = "127.0.0.1"
API = f"http://{HOST}:8001"
UI = f"http://{HOST}:5173"


def port_available(port):
    with socket.socket() as sock:
        # On POSIX, closed connections can remain in TIME_WAIT after shutdown.
        if os.name == "posix":
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            sock.bind((HOST, port))
            return True
        except OSError:
            return False


def select_available_port(preferred: int, exclude: set[int] | None = None) -> int:
    blocked = exclude or set()
    if preferred not in blocked and port_available(preferred):
        return preferred
    for candidate in range(preferred + 1, min(preferred + 101, 65536)):
        if candidate not in blocked and port_available(candidate):
            return candidate
    with socket.socket() as sock:
        sock.bind((HOST, 0))
        return int(sock.getsockname()[1])


def _fetch_health_json(url: str, timeout: float = 1.5) -> dict | None:
    try:
        with urlopen(url, timeout=timeout) as response:
            if response.status != 200:
                return None
            payload = json.load(response)
            return payload if isinstance(payload, dict) else None
    except (OSError, ValueError):
        return None


def _url_ok(url: str, timeout: float = 1.5) -> bool:
    try:
        with urlopen(url, timeout=timeout) as response:
            return response.status == 200
    except OSError:
        return False


def probe_honeynet_instance(ui_port: int, *, demo: bool, combined: bool, live_lab: bool) -> bool:
    base = f"http://{HOST}:{ui_port}"
    health = _fetch_health_json(f"{base}/api/health")
    if not health:
        return False
    if health.get("status") != "online" or health.get("database_online") is not True:
        return False
    if health.get("demo_mode") is not demo:
        return False
    if bool(health.get("live_lab")) is not live_lab:
        return False
    if combined:
        demo_health = _fetch_health_json(f"{base}/demo-api/health")
        if not demo_health or demo_health.get("demo_mode") is not True:
            return False
    return _url_ok(f"{base}/workspace.html")


def _cleanup_children(children: list[subprocess.Popen]) -> None:
    for proc in reversed(children):
        if proc.poll() is None:
            # Stop only process trees created by this launcher.
            if os.name == "nt":
                subprocess.run(
                    ["taskkill", "/PID", str(proc.pid), "/T", "/F"],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    check=False,
                )
                try:
                    proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
            else:
                try:
                    os.killpg(proc.pid, signal.SIGTERM)
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass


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


def _map_state(raw_state: str) -> str:
    return {
        "healthy": "Ready",
        "offline": "Offline",
        "unavailable": "Offline",
        "unverified": "Unverified",
        "disabled": "Disabled",
        "degraded": "Degraded",
        "verified": "Ready",
        "misconfigured": "Failed",
    }.get(raw_state.lower(), "Unverified")


def _print_lab_summary(summary: dict) -> None:
    print("\n--- Honeynet Live Lab Summary ---")
    for label in (
        "Docker",
        "Cowrie",
        "SSH listener",
        "VPN",
        "Log ingestion",
        "Database",
        "ML classifier",
        "Local AI",
        "Backend",
        "Frontend",
        "Dashboard URL",
    ):
        print(f"  {label:<15}: {summary.get(label, 'Unverified')}")
    print("---------------------------------\n")


def main():
    parser = argparse.ArgumentParser(description="Start Honeynet locally")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--demo", action="store_true", help="Legacy standalone synthetic demo")
    mode.add_argument("--live-lab", action="store_true", help="Isolated Cowrie telemetry, monitor, API and dashboard")
    mode.add_argument("--normal-only", action="store_true", help="Disable demonstration access")
    parser.add_argument("--cowrie-log", type=Path, help="Read an existing local cowrie.json with --live-lab")
    parser.add_argument("--ui-port", type=int, default=None, help="Preferred UI dev server port (127.0.0.1)")
    parser.add_argument("--api-port", type=int, default=None, help="Preferred backend API port (127.0.0.1)")
    parser.add_argument("--check", action="store_true", help="Start services, verify readiness, then stop without opening a browser")
    args = parser.parse_args()
    if args.cowrie_log is not None and not args.live_lab:
        parser.error("--cowrie-log requires --live-lab")
    for flag, val in (("--ui-port", args.ui_port), ("--api-port", args.api_port)):
        if val is not None and not (1 <= val <= 65535):
            parser.error(f"{flag} must be between 1 and 65535")
    demo = args.demo
    combined = not demo and not args.normal_only and not args.live_lab
    preferred_api_port = args.api_port if args.api_port is not None else (8003 if demo else 8001)
    preferred_ui_port = args.ui_port if args.ui_port is not None else (5175 if demo else 5173)
    preferred_demo_port = preferred_api_port if demo else 8003

    if not args.check and probe_honeynet_instance(
        preferred_ui_port,
        demo=demo,
        combined=combined,
        live_lab=bool(args.live_lab),
    ):
        reuse_url = f"http://{HOST}:{preferred_ui_port}"
        target_url = reuse_url + ("/workspace.html" if demo or args.live_lab else "/")
        mode_name = "DEMO (synthetic data)" if demo else "local combined mode" if combined else "Live Lab" if args.live_lab else "normal mode"
        print(f"Existing healthy Honeynet {mode_name} instance detected at {reuse_url}. Reusing existing workspace.")
        print(f"Dashboard URL: {reuse_url}/workspace.html")
        webbrowser.open(target_url)
        return 0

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

    used_ports: set[int] = set()
    api_port = select_available_port(preferred_api_port, used_ports)
    if api_port != preferred_api_port:
        print(f"Port {preferred_api_port} is occupied by another service; using loopback API port {api_port}.")
    used_ports.add(api_port)

    ui_port = select_available_port(preferred_ui_port, used_ports)
    if ui_port != preferred_ui_port:
        print(f"Port {preferred_ui_port} is occupied by another service; using loopback UI port {ui_port}.")
    used_ports.add(ui_port)

    if demo:
        demo_port = api_port
    elif combined:
        demo_port = select_available_port(preferred_demo_port, used_ports)
        if demo_port != preferred_demo_port:
            print(f"Port {preferred_demo_port} is occupied by another service; using loopback demo API port {demo_port}.")
        used_ports.add(demo_port)
    else:
        demo_port = preferred_demo_port

    api_url, ui_url = f"http://{HOST}:{api_port}", f"http://{HOST}:{ui_port}"
    env["HONEYNET_API_PORT"] = str(api_port)
    env["HONEYNET_UI_PORT"] = str(ui_port)
    env["HONEYNET_DEMO_PORT"] = str(demo_port)

    children: list[subprocess.Popen] = []

    def _on_sigterm(_signum, _frame):
        raise KeyboardInterrupt

    previous_sigterm = signal.getsignal(signal.SIGTERM)
    signal.signal(signal.SIGTERM, _on_sigterm)
    scratch = tempfile.TemporaryDirectory(prefix="honeynet-lab-check-") if args.live_lab and args.check else None
    lab_cfg = None
    try:
        if args.live_lab:
            lab_cfg = load_local_lab_config(ROOT, cli_cowrie_log=args.cowrie_log, env=env)
            env = lab_environment(scratch.name if scratch else ROOT, env, cowrie_log=lab_cfg["cowrie_log"])
            if lab_cfg["local_review_enabled"]:
                env["HONEYNET_LOCAL_REVIEW"] = "1"
                if lab_cfg["review_model"]:
                    env["HONEYNET_REVIEW_MODEL"] = lab_cfg["review_model"]
                if lab_cfg["review_digest"]:
                    env["HONEYNET_REVIEW_DIGEST"] = lab_cfg["review_digest"]
                if lab_cfg["review_stix"]:
                    env["HONEYNET_REVIEW_STIX"] = lab_cfg["review_stix"]
                if lab_cfg["review_stix_sha256"]:
                    env["HONEYNET_REVIEW_STIX_SHA256"] = lab_cfg["review_stix_sha256"]
        if not demo:
            initialize = ("from src.live_lab import bootstrap; bootstrap()" if args.live_lab and not args.check
                          else "from database import init_runtime; init_runtime()")
            result = subprocess.run([sys.executable, "-c", initialize], cwd=ROOT, env=env)
            if result.returncode != 0:
                raise RuntimeError("Database initialization or backup failed; operational startup refused.")
        process_options = {"creationflags": subprocess.CREATE_NEW_PROCESS_GROUP} if os.name == "nt" else {"start_new_session": True}
        if args.live_lab and lab_cfg is not None:
            docker_st = check_docker_availability()
            cowrie_st = check_cowrie_container(lab_cfg["cowrie_container"]) if docker_st["state"] == "healthy" else {"state": "offline"}
            if cowrie_st["state"] != "healthy" and lab_cfg["auto_start_cowrie"] and not args.check and docker_st["state"] == "healthy":
                subprocess.run(["docker", "start", lab_cfg["cowrie_container"]], cwd=ROOT, check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                cowrie_st = check_cowrie_container(lab_cfg["cowrie_container"])
            ollama_st = check_ollama_status()
            if ollama_st["state"] != "healthy" and lab_cfg["auto_start_ollama"] and not args.check and shutil.which("ollama"):
                ollama_env = dict(env, OLLAMA_HOST="127.0.0.1:11434")
                if lab_cfg["ollama_models_dir"]:
                    ollama_env["OLLAMA_MODELS"] = str(lab_cfg["ollama_models_dir"])
                children.append(subprocess.Popen(["ollama", "serve"], cwd=ROOT, env=ollama_env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, **process_options))
                time.sleep(1.0)
                ollama_st = check_ollama_status()
            monitor = subprocess.Popen([sys.executable, "-m", "src.monitor", "--daemon", "--incremental"],
                                       cwd=ROOT, env=env, **process_options)
            children.append(monitor)
            wait_for_monitor(env, monitor, timeout=lab_cfg["startup_timeout"])
            if lab_cfg["cowrie_log"] is not None:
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
        if args.live_lab and lab_cfg is not None:
            ssh_st = check_ssh_listener()
            vpn_st = check_tailscale_vpn() if lab_cfg["vpn_diagnostics"] else {"state": "disabled"}
            model_ok = Path(env["HONEYPOT_MODEL_PATH"]).is_file()
            _print_lab_summary({
                "Docker": _map_state(docker_st["state"]),
                "Cowrie": _map_state(cowrie_st["state"]),
                "SSH listener": _map_state(ssh_st["state"]),
                "VPN": _map_state(vpn_st["state"]),
                "Log ingestion": "Ready",
                "Database": "Ready",
                "ML classifier": "Ready" if model_ok else "Degraded",
                "Local AI": _map_state(ollama_st["state"]) if lab_cfg["local_review_enabled"] else "Disabled",
                "Backend": "Ready",
                "Frontend": "Ready",
                "Dashboard URL": f"{ui_url}/workspace.html",
            })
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
        signal.signal(signal.SIGTERM, previous_sigterm)
        _cleanup_children(children)
        if scratch:
            scratch.cleanup()


if __name__ == "__main__":
    sys.exit(main())
