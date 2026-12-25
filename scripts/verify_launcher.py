"""Run real readiness-only launcher checks on a disposable database."""
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time

ROOT=Path(__file__).resolve().parents[1]

def wait_ports_free(ports):
    deadline=time.monotonic()+15
    while time.monotonic()<deadline:
        all_free=True
        for port in ports:
            with socket.socket() as sock:
                # On POSIX, closed connections can remain in TIME_WAIT after shutdown.
                if os.name == "posix":
                    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                try:
                    sock.bind(("127.0.0.1",port))
                except OSError:
                    all_free=False
        if all_free:
            return
        time.sleep(.5)
    raise RuntimeError("Launcher did not release all service ports.")

def main():
    wait_ports_free((5173,8001,8003))
    with tempfile.TemporaryDirectory(prefix="honeynet-launcher-test-") as directory:
        env=dict(os.environ,HONEYNET_DEMO="0",HONEYPOT_DB_PATH=str(Path(directory)/"normal.db"),
                 HONEYPOT_DATA_DIR=directory,HONEYPOT_LOGS_DIR=directory,
                 HONEYPOT_MODEL_PATH=str(Path(directory)/"model.joblib"),
                 HONEYPOT_HMAC_KEY_PATH=str(Path(directory)/"key"),COWRIE_LOG_PATH=str(Path(directory)/"log.json"))
        for mode in ([],["--normal-only"],["--live-lab"]):
            # The normal DB fixture uses log.json. Supplying that path in Live Lab
            # opts into external-log mode, which requires an existing cowrie.json.
            mode_env = env.copy()
            if "--live-lab" in mode:
                mode_env.pop("COWRIE_LOG_PATH", None)
            subprocess.run([sys.executable,"start.py","--check",*mode],cwd=ROOT,env=mode_env,timeout=150,check=True)
            wait_ports_free((5173,8001,8003))
        source = Path(directory) / "existing sensor" / "cowrie.json"
        source.parent.mkdir()
        fixture = b'{"eventid":"cowrie.session.connect","session":"check","timestamp":"2026-01-01T00:00:00Z","src_ip":"192.0.2.1"}\n'
        source.write_bytes(fixture)
        result = subprocess.run([sys.executable, "start.py", "--live-lab", "--check", "--cowrie-log", str(source)],
                                cwd=ROOT, env=env, timeout=150, check=True, stdout=subprocess.PIPE)
        if b"External Cowrie log ready. Stored events: 1." not in result.stdout or source.read_bytes() != fixture:
            raise RuntimeError("Live Lab external log readiness failed.")
        wait_ports_free((5173,8001,8003))
    print("Combined, normal-only, Live Lab and external Cowrie log checks passed.")

if __name__=="__main__":
    main()
