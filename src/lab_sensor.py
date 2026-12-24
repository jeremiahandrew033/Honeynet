"""Manage only the isolated Honeynet lab Compose project. No host ports."""

import argparse
import os
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
COMPOSE = ["docker", "compose", "-p", "honeynet-live-lab", "-f", "docker-compose.sensor.yml"]
# A single connection to the sensor's own loopback listener. No login or data.
SELF_CHECK = ("import socket; "
              "socket.create_connection(('127.0.0.1', 2222), timeout=3).close()")


def sensor_command(action, image):
    if action == "start":
        if not re.fullmatch(r"cowrie/cowrie@sha256:[a-f0-9]{64}", image):
            raise ValueError("Set COWRIE_IMAGE to your reviewed cowrie/cowrie@sha256 digest.")
        return [*COMPOSE, "up", "-d", "--wait", "--wait-timeout", "90", "cowrie"]
    if action == "check":
        return [*COMPOSE, "exec", "-T", "cowrie", "/cowrie/cowrie-env/bin/python3", "-c", SELF_CHECK]
    if action == "stop":
        return [*COMPOSE, "stop", "cowrie"]
    raise ValueError("Unknown lab action")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("start", "check", "stop"))
    action = parser.parse_args().action
    image = os.environ.get("COWRIE_IMAGE", "")
    try:
        command = sensor_command(action, image)
        logs = ROOT / ".live-lab" / "logs"
        if logs.resolve() != logs:
            raise ValueError("Use a local lab log directory.")
        logs.mkdir(parents=True, mode=0o700, exist_ok=True)
        # exec / stop address the existing Compose service and never pull an image.
        env = dict(os.environ, HONEYNET_SENSOR_LOG_DIR="./.live-lab/logs",
                   COWRIE_IMAGE=image if action == "start" else "cowrie/cowrie:local-only")
        subprocess.run(command, cwd=ROOT, env=env, check=True)
    except (OSError, ValueError, subprocess.CalledProcessError) as exc:
        print(f"Lab sensor {action} failed. {exc}", file=sys.stderr)
        return 1
    if action == "check":
        print("Local connection opened and closed. Confirm the new event in Threat Monitoring.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
