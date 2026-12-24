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
            subprocess.run([sys.executable,"start.py","--check",*mode],cwd=ROOT,env=env,timeout=150,check=True)
            wait_ports_free((5173,8001,8003))
    print("Combined, normal-only and Live Lab launcher readiness and port cleanup verified.")

if __name__=="__main__":
    main()
