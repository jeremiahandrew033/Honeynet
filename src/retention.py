"""Offline, dry-run-first telemetry retention; never touches identity records."""
import argparse
from contextlib import closing
from pathlib import Path
from datetime import datetime, timedelta, timezone

from config import DB_PATH, DEMO_MODE
from database import get_connection


def prune_telemetry(db_path=None, *, days=30, batch=500, apply=False, now=None):
    if DEMO_MODE:
        raise RuntimeError("Retention is not supported in demo mode.")
    if not 1 <= days <= 3650 or not 1 <= batch <= 1000:
        raise ValueError("Invalid retention window or batch size.")
    path = Path(db_path if db_path is not None else DB_PATH)
    if not path.is_file():
        raise RuntimeError("Telemetry database missing.")
    cutoff = ((now or datetime.now(timezone.utc)) - timedelta(days=days)).strftime("%Y-%m-%d %H:%M:%S")
    with closing(get_connection(path)) as conn:
        conn.execute("PRAGMA secure_delete=ON")
        conn.execute("BEGIN IMMEDIATE" if apply else "BEGIN")
        # Select whole closed sessions using local arrival timestamps, not
        # attacker-supplied event timestamps. Preserve active/incomplete evidence.
        ids = [r[0] for r in conn.execute("""
            SELECT s.session_id FROM sessions s
            WHERE s.status='closed' AND julianday(s.created_at) < julianday(?)
              AND NOT EXISTS (SELECT 1 FROM raw_events e WHERE e.session_id=s.session_id
                              AND (julianday(e.created_at) IS NULL OR julianday(e.created_at)>=julianday(?)))
              AND NOT EXISTS (SELECT 1 FROM alerts a WHERE a.session_id=s.session_id
                              AND (julianday(a.created_at) IS NULL OR julianday(a.created_at)>=julianday(?)))
              AND NOT EXISTS (SELECT 1 FROM alerts a JOIN alert_cases c ON c.alert_id=a.id WHERE a.session_id=s.session_id)
            ORDER BY s.created_at, s.session_id LIMIT ?
        """, (cutoff, cutoff, cutoff, batch))]
        marks = ",".join("?" for _ in ids)
        counts = {"sessions": len(ids), "raw_events": 0, "alerts": 0}
        if ids:
            for table in ("raw_events", "alerts"):
                counts[table] = conn.execute(f"SELECT COUNT(*) FROM {table} WHERE session_id IN ({marks})", ids).fetchone()[0]
                if apply:
                    conn.execute(f"DELETE FROM {table} WHERE session_id IN ({marks})", ids)
            if apply:
                conn.execute(f"DELETE FROM sessions WHERE session_id IN ({marks})", ids)
        # Unknown-session events cannot be reconstructed. Bound these separately.
        unknown = [r[0] for r in conn.execute("""SELECT id FROM raw_events WHERE session_id='unknown'
            AND julianday(created_at)<julianday(?) ORDER BY id LIMIT ?""", (cutoff, batch))]
        counts["raw_events"] += len(unknown)
        if apply and unknown:
            conn.executemany("DELETE FROM raw_events WHERE id=?", ((x,) for x in unknown))
        if apply:
            conn.commit()
        else:
            conn.rollback()
        return {"applied": apply, "cutoff_utc": cutoff, **counts}


def main():
    parser = argparse.ArgumentParser(description="Offline telemetry retention; preview by default.")
    parser.add_argument("--days", type=int, default=30)
    parser.add_argument("--batch", type=int, default=500)
    parser.add_argument("--apply", action="store_true", help="Delete eligible records after a verified backup")
    args = parser.parse_args()
    print(prune_telemetry(days=args.days, batch=args.batch, apply=args.apply))


if __name__ == "__main__":
    main()
