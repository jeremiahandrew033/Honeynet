"""Cowrie container-local liveness check without generating fake SSH sessions."""
import json
import os
from pathlib import Path
import tempfile
import time


def listener_present(port=2222):
    for filename in ("/proc/net/tcp", "/proc/net/tcp6"):
        try:
            lines = Path(filename).read_text().splitlines()[1:]
        except OSError:
            continue
        for line in lines:
            fields = line.split()
            if len(fields) > 3 and fields[3] == "0A" and fields[1].rsplit(":", 1)[-1] == f"{port:04X}":
                return True
    return False


def main():
    if not listener_present():
        return 1
    target = Path("/cowrie/cowrie-git/var/log/cowrie/sensor-heartbeat.json")
    fd, temporary = tempfile.mkstemp(dir=target.parent, prefix=".heartbeat-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump({"schema": 1, "listener": True, "timestamp": time.time()}, stream)
        os.replace(temporary, target)
    finally:
        Path(temporary).unlink(missing_ok=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
