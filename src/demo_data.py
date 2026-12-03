"""Public, scripted demonstration fixtures. Never use these accounts in normal mode."""
import json
from datetime import datetime, timedelta, timezone
from config import DEMO_MODE, DEMO_ROOT, DB_PATH

# These are deliberately public, disposable demo credentials, not operational secrets.
_ACCOUNTS = (
    ("Viewer", "demo_viewer", "ViewerDemo2026!", "viewer"),
    ("Analyst", "demo_analyst", "AnalystDemo2026!", "analyst"),
    ("Admin", "demo_admin", "AdminDemo2026!", "admin"),
)

def demo_accounts():
    return [{"label": label, "username": username, "password": password} for label, username, password, _ in _ACCOUNTS] if DEMO_MODE else []

def seed_demo():
    """Only seed the process-owned, freshly created demo runtime; never a caller's path."""
    if not DEMO_MODE or DEMO_ROOT is None or DB_PATH.resolve() != DEMO_ROOT / "data" / "demo.db":
        raise RuntimeError("Refusing to seed a non-demo database.")
    from database import get_connection, init_db
    from src.auth import create_operator

    init_db(DB_PATH)
    conn = get_connection(DB_PATH)
    try:
        marker = conn.execute("SELECT value FROM system_state WHERE key = 'demo_fixture_version'").fetchone()
        if marker and marker["value"] == "1":
            return
        for table in ("operators", "raw_events", "sessions", "alerts", "system_state"):
            if conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]:
                raise RuntimeError("Refusing to seed a nonempty or partially seeded database.")
    finally:
        conn.close()
    for _, username, password, role in _ACCOUNTS:
        create_operator(username, password, role=role, db_path=DB_PATH)
    now = datetime.now(timezone.utc)
    examples = (
        ("BENIGN", 1, 1, 0),
        ("SUSPICIOUS", 2, 6, 1),
        ("MALICIOUS", 24, 0, 0),
    )
    conn = get_connection(DB_PATH)
    try:
        with conn:
            for n in range(12):
                label, attempts, commands, recon = examples[n % len(examples)]
                sid = f"demo-session-{n+1:02d}"
                ip = f"192.0.2.{n+1}"
                began = now - timedelta(minutes=5 * (n+1))
                ended = began + timedelta(seconds=30)
                conn.execute("""INSERT INTO sessions (session_id, sensor, start_time, end_time, source_ip, source_port, protocol, status, duration_sec, login_attempts, login_successes, commands_count, has_recon_command, predicted_label, ml_score) VALUES (?, ?, ?, ?, ?, ?, 'ssh', 'closed', 30, ?, ?, ?, ?, ?, NULL)""",
                             (sid, "SYNTHETIC DEMO", began.isoformat(), ended.isoformat(), ip, 40000+n, attempts, int(label != "MALICIOUS"), commands, recon, label))
                events = ["cowrie.session.connect"] + ["cowrie.login.failed"] * (attempts if label == "MALICIOUS" else max(0, attempts-1))
                if label != "MALICIOUS":
                    events.append("cowrie.login.success")
                events += ["cowrie.command.input"] * commands + ["cowrie.session.closed"]
                for idx, event in enumerate(events):
                    timestamp = (began + timedelta(seconds=min(idx, 30))).isoformat()
                    conn.execute("""INSERT INTO raw_events (event_id, session_id, timestamp, event_type, source_ip, source_port, sensor, raw_payload) VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                                 (f"{sid}-{idx}", sid, timestamp, event, ip, 40000+n, "SYNTHETIC DEMO", json.dumps({"synthetic": True, "eventid": event})))
                if label != "BENIGN":
                    conn.execute("""INSERT INTO alerts (alert_type, severity, session_id, source_ip, fingerprint, details, timestamp) VALUES (?, ?, ?, ?, ?, ?, ?)""",
                                 ("DEMO_SCRIPTED", "HIGH" if label == "MALICIOUS" else "MEDIUM", sid, ip, f"demo-alert-{n}", "Scripted educational example; not an actual ML prediction.", ended.isoformat()))
            conn.execute("INSERT INTO system_state (key, value) VALUES ('demo_fixture_version', '1')")
    finally:
        conn.close()
