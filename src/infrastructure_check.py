"""Read-only SQL and artifact verification for the configured local runtime."""
import json
import sqlite3
from contextlib import closing
from pathlib import Path

from config import DB_PATH, DEMO_MODE, MODEL_PATH, COWRIE_LOG_PATH
from database import AUTH_TABLES, auth_db_path, table_names
from src.ml.artifact_security import verified_model_bytes
from src.sensor_health import read_sensor_heartbeat
from src.totp_crypto import decrypt_for_operator

TELEMETRY_TABLES = {"raw_events", "sessions", "alerts", "system_state"}


def _inspect_database(path, expected, excluded, check_factors=False):
    if not path.is_file():
        return "Missing"
    try:
        with closing(sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True, timeout=5)) as conn:
            conn.execute("PRAGMA query_only=ON")
            tables = table_names(conn)
            if tables.intersection(excluded) or not set(expected).issubset(tables):
                return "Schema mismatch"
            if conn.execute("PRAGMA quick_check").fetchone()[0] != "ok":
                return "Integrity check failed"
            if check_factors:
                if conn.execute("PRAGMA foreign_key_check").fetchone():
                    return "Foreign key check failed"
                for username, secret, enabled in conn.execute("SELECT username,totp_secret,totp_enabled FROM operators"):
                    if secret or enabled:
                        decrypt_for_operator(username, secret, path)
        return "Verified"
    except Exception:
        return "Verification failed"


def check_infrastructure(telemetry=None, identity=None, model=None, log=None):
    if DEMO_MODE:
        raise RuntimeError("Run the infrastructure check outside demo mode.")
    telemetry = Path(telemetry if telemetry is not None else DB_PATH)
    identity = Path(identity if identity is not None else auth_db_path(DB_PATH))
    model = Path(model if model is not None else MODEL_PATH)
    log = Path(log if log is not None else COWRIE_LOG_PATH)
    if telemetry.resolve() == identity.resolve():
        raise RuntimeError("Identity and telemetry databases must be distinct.")
    result = {
        "telemetry_database": _inspect_database(telemetry, TELEMETRY_TABLES, set(AUTH_TABLES)),
        "identity_database": _inspect_database(identity, AUTH_TABLES, TELEMETRY_TABLES, check_factors=True),
        "model_integrity": "Missing",
        "sensor_heartbeat": read_sensor_heartbeat(log)["status"],
    }
    if model.is_file():
        try:
            verified_model_bytes(model)
            result["model_integrity"] = "Verified"
        except Exception:
            result["model_integrity"] = "Rejected"
    result["core_checks_passed"] = all(result[k] == "Verified" for k in
        ("telemetry_database", "identity_database", "model_integrity"))
    return result


if __name__ == "__main__":
    report = check_infrastructure()
    print(json.dumps(report, indent=2))
    raise SystemExit(0 if report["core_checks_passed"] else 1)
