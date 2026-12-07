"""Read a bounded diagnostic heartbeat, never a Docker daemon socket."""
import json
import math
from pathlib import Path
from time import time


def read_sensor_heartbeat(log_path, *, now=None, stale_after=45):
    path = Path(log_path).parent / "sensor-heartbeat.json"
    base = {"status": "Unavailable", "component": "Sensor heartbeat",
            "note": "No sensor heartbeat. Docker socket access is disabled."}
    try:
        if path.is_symlink() or not path.is_file():
            return base
        with path.open("rb") as f:
            raw = f.read(1025)
        if len(raw) > 1024:
            raise ValueError("oversized heartbeat")
        data = json.loads(raw)
        if not isinstance(data, dict) or data.get("schema") != 1 or data.get("listener") is not True:
            raise ValueError("invalid heartbeat")
        timestamp = data.get("timestamp")
        if isinstance(timestamp, bool) or not isinstance(timestamp, (int, float)) or not math.isfinite(timestamp):
            raise ValueError("invalid timestamp")
        age = (time() if now is None else now) - timestamp
        if age < -5:
            raise ValueError("future heartbeat")
        if age > stale_after:
            return {**base, "status": "Stale", "note": "Sensor heartbeat is stale; listener state is unknown."}
        return {**base, "status": "Available", "note": "Recent sensor listener heartbeat (not a container attestation)."}
    except (OSError, ValueError, TypeError, OverflowError):
        return {**base, "status": "Invalid", "note": "Sensor heartbeat could not be validated."}
