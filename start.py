"""Start Honeynet's local development API and UI together (Windows)."""
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import time
from urllib.request import urlopen
import webbrowser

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


def wait_ready(url, processes, timeout=45, health=False):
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
                    if isinstance(payload, dict) and payload.get("status") == "online" and payload.get("database_online") is True:
                        return
        except (OSError, ValueError):
            pass
        time.sleep(0.4)
    raise RuntimeError(f"Service did not become ready: {url}. For health checks, verify the database is available.")


def main():
    if os.name != "nt":
        print("This launcher targets Windows. See README.md for manual startup.")
        return 1
    if not shutil.which("npm.cmd"):
        print("Node.js/npm is required. Install it, then run npm ci in frontend.")
        return 1
    if not (ROOT / "frontend" / "node_modules").is_dir():
        print("Frontend dependencies missing. Run: npm --prefix frontend ci")
        return 1
    for port in (8001, 5173):
        if not port_available(port):
            print(f"Port {port} is in use. Stop the existing service and retry.")
            return 1
    children = []
    try:
        flags = subprocess.CREATE_NEW_PROCESS_GROUP
        children.append(subprocess.Popen(
            [sys.executable, "-m", "uvicorn", "src.api:app", "--host", HOST, "--port", "8001", "--reload"],
            cwd=ROOT, creationflags=flags))
        children.append(subprocess.Popen(
            [os.environ.get("COMSPEC", "cmd.exe"), "/d", "/c", "npm run dev -- --host 127.0.0.1 --port 5173 --strictPort"],
            cwd=ROOT / "frontend", creationflags=flags))
        wait_ready(API + "/api/health", children, health=True)
        wait_ready(UI + "/api/health", children, health=True)
        wait_ready(UI, children)
        print(f"Honeynet API and frontend are responding. Open {UI}.")
        print("Press Ctrl+C to stop both services. Cowrie collection is managed separately.")
        webbrowser.open(UI)
        while all(proc.poll() is None for proc in children):
            time.sleep(0.5)
        raise RuntimeError("One service stopped unexpectedly.")
    except KeyboardInterrupt:
        print("\nStopping Honeynet services.")
        return 0
    except (OSError, RuntimeError) as exc:
        print(f"Startup error: {exc}")
        return 1
    finally:
        for proc in reversed(children):
            if proc.poll() is None:
                # Stop only process trees created by this launcher.
                subprocess.run(["taskkill", "/PID", str(proc.pid), "/T", "/F"],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)


if __name__ == "__main__":
    sys.exit(main())
