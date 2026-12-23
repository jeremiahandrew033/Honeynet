"""Hand-authored, metadata-only plus harmless command-text research fixtures."""
from contextlib import closing
import json
from pathlib import Path

from config import DEMO_MODE
from database import get_connection, init_db

# No commands are executed. Negative labels represent scenario assumptions,
# not observed real-world intent. Old three-technique fixture stays unchanged.
COMMAND = "cowrie.command.input"
FAILED = "cowrie.command.failed"
LOGIN = "cowrie.login.failed"
CONNECT = "cowrie.session.connect"
DOWNLOAD = "cowrie.session.file_download"
SCENARIOS = (
    ("connection_only", [(CONNECT, None)], []),
    ("assumed_guessing", [(LOGIN, None)] * 5, ["T1110"]),
    ("assumed_system_discovery", [(COMMAND, "uname -a")], ["T1059.004", "T1082"]),
    ("assumed_user_discovery", [(COMMAND, "whoami")], ["T1059.004", "T1033"]),
    ("assumed_directory_discovery", [(COMMAND, "ls -la")], ["T1059.004", "T1083"]),
    ("ordinary_system_query", [(COMMAND, "uname -a")], []),
    ("literal_text_not_system_query", [(COMMAND, "echo whoami")], ["T1059.004"]),
    ("cron_listing_not_persistence", [(COMMAND, "crontab -l")], ["T1059.004"]),
    ("failed_discovery_attempt", [(FAILED, "lscpu")], ["T1059.004", "T1082"]),
    ("assumed_download", [(DOWNLOAD, None)], ["T1105"]),
    ("assumed_multiple_discovery", [(COMMAND, "id"), (COMMAND, "ls /tmp"), (COMMAND, "uname -s")],
     ["T1059.004", "T1033", "T1083", "T1082"]),
    ("ordinary_directory_listing", [(COMMAND, "ls -la")], []),
)


def create_fixture(directory):
    if DEMO_MODE:
        raise ValueError("Semantic fixture disabled in demo mode")
    target = Path(directory)
    target.mkdir(mode=0o700, parents=True, exist_ok=False)
    db = target / "telemetry.db"
    init_db(db, combined=False)
    labels, scenarios = [], []
    with closing(get_connection(db)) as conn:
        for i, (name, events, truth) in enumerate(SCENARIOS, 1):
            session = f"semantic-{i:03d}"
            timestamp = "2026-01-01T00:00:00Z"
            conn.execute("INSERT INTO sessions(session_id,start_time,status) VALUES(?,?,'closed')",
                         (session, timestamp))
            for j, (kind, command) in enumerate(events, 1):
                payload = {} if command is None else {"input": command}
                conn.execute("""INSERT INTO raw_events(event_id,session_id,timestamp,event_type,raw_payload)
                                VALUES(?,?,?,?,?)""",
                             (f"{session}-{j}", session, timestamp, kind, json.dumps(payload)))
            labels.append({"session_id": session, "techniques": truth})
            scenarios.append({"session_id": session, "scenario": name})
        conn.commit()
    (target / "labels.json").write_text(json.dumps(labels, indent=2) + "\n", encoding="utf-8")
    (target / "scenarios.json").write_text(json.dumps({"fixture_version": "semantic-synthetic-v1",
        "disclaimer": "Hand-authored scenario assumptions, not independent ground truth.",
        "scenarios": scenarios}, indent=2) + "\n", encoding="utf-8")
    return {"fixture_version": "semantic-synthetic-v1", "sessions": len(labels),
            "database": str(db), "labels": str(target / "labels.json")}
