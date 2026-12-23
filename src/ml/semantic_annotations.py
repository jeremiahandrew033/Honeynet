"""Prepare blinded sanitized review cohorts and calculate binary Cohen's kappa.

No model calls, predictions, credentials, raw command text or database writes.
"""
import argparse
from collections import Counter
from contextlib import closing
import hashlib
import hmac
import json
from pathlib import Path
import random
import secrets
import sqlite3

from src.ml import local_attack_llm as llm
from src.ml import semantic_attack as sem
from src.ml.research_benchmark import snapshot_digest

MAX_SCAN_SESSIONS = 10000
MAX_SEQUENCE = 256


def prepare(db_path, *, limit=120, second=30, seed=42):
    if not 1 <= limit <= 200 or not 0 <= second <= limit or not 0 <= seed <= 2**32-1:
        raise ValueError("Invalid cohort size or seed")
    before = snapshot_digest(db_path)
    # Hash exact observed command sequence in memory with an ephemeral key.
    # No command-derived hashes are exported; grouping is stable across runs.
    key = secrets.token_bytes(32)
    seen = set()
    buckets = {"short": [], "medium": [], "long": []}
    counts = Counter()
    with closing(sem.open_snapshot(db_path)) as conn:
        conn.execute("BEGIN")
        rows = conn.execute("SELECT session_id FROM sessions ORDER BY session_id LIMIT ?",
                            (MAX_SCAN_SESSIONS + 1,)).fetchall()
        if len(rows) > MAX_SCAN_SESSIONS:
            raise ValueError("Cohort snapshot exceeds session cap")
        for row in rows:
            session = row[0]
            counts["scanned"] += 1
            if not isinstance(session, str) or not session or session == "unknown" or len(session) > 256:
                counts["invalid_session"] += 1
                continue
            commands = []
            for kind in sem.COMMAND_EVENTS:
                commands.extend(conn.execute("""SELECT id,event_type,CASE WHEN length(raw_payload)<=?
                    THEN raw_payload ELSE NULL END AS payload FROM raw_events
                    WHERE session_id=? AND event_type=? ORDER BY id LIMIT ?""",
                    (sem.MAX_PAYLOAD_CHARS, session, kind, MAX_SEQUENCE + 1)).fetchall())
            if not commands:
                counts["no_commands"] += 1
                if conn.execute("""SELECT 1 FROM raw_events WHERE session_id=?
                    AND event_type='cowrie.login.failed' LIMIT 1""", (session,)).fetchone():
                    counts["no_commands_with_failed_login"] += 1
                continue
            if len(commands) > MAX_SEQUENCE:
                counts["oversized_sequence"] += 1
                continue
            commands.sort(key=lambda r: r["id"])
            sequence = [(r["event_type"], sem.read_command(r["payload"])) for r in commands]
            if any(command is None for _, command in sequence):
                counts["incomplete_sequence"] += 1
                continue
            fingerprint = hmac.new(key, json.dumps(sequence, ensure_ascii=True).encode(), hashlib.sha256).digest()
            if fingerprint in seen:
                counts["duplicate_sequence"] += 1
                continue
            seen.add(fingerprint)
            length = len(sequence)
            bucket = "short" if length <= 5 else ("medium" if length <= 20 else "long")
            buckets[bucket].append(session)
            counts["unique_command_sessions"] += 1
        rng = random.Random(seed)
        for group in buckets.values():
            rng.shuffle(group)
        selected = []
        while len(selected) < limit and any(buckets.values()):
            for bucket, group in buckets.items():
                if group and len(selected) < limit:
                    selected.append((bucket, group.pop()))
        reviews = []
        for bucket, session in selected:
            evidence, truncated = sem.collect(conn, session)
            reviews.append({"session_id": session, "length_group": bucket,
                            "evidence_sample_truncated": truncated,
                            "observations": [{k: e[k] for k in ("evidence_id", "event_type", "feature")} for e in evidence]})
    if snapshot_digest(db_path) != before:
        raise ValueError("Snapshot changed during cohort preparation")
    review2 = random.Random(seed + 1).sample(reviews, min(second, len(reviews)))
    return {"snapshot_sha256": before, "seed": seed, "counts": dict(counts),
            "selected": len(reviews), "second_review_count": len(review2),
            "reviewer_one": reviews, "reviewer_two": review2,
            "disclaimer": "No predictions or reference labels included. Exact command sequences deduplicated in memory; "
                          "no-command sessions excluded and counted separately, not equivalent to benign. "
                          "Abstractions alone may be ambiguous; use independently reviewed sanitized contextual evidence."}


def agreement(first, second):
    a, sha_a = llm.read_labels(first, catalog=sem.SEMANTIC_CATALOG)
    b, sha_b = llm.read_labels(second, catalog=sem.SEMANTIC_CATALOG)
    lookup = {r["session_id"]: set(r["techniques"]) for r in a}
    if any(r["session_id"] not in lookup for r in b):
        raise ValueError("Second-review sessions absent from first manifest")
    metrics = {}
    n = len(b)
    for technique in sem.SEMANTIC_CATALOG:
        both = a_only = b_only = neither = 0
        for row in b:
            x, y = technique in lookup[row["session_id"]], technique in row["techniques"]
            both += int(x and y)
            a_only += int(x and not y)
            b_only += int(y and not x)
            neither += int(not x and not y)
        observed = (both + neither) / n
        p_a, p_b = (both + a_only) / n, (both + b_only) / n
        expected = p_a * p_b + (1-p_a) * (1-p_b)
        metrics[technique] = {"both_positive": both, "first_only": a_only, "second_only": b_only,
                              "both_negative": neither, "agreement": observed,
                              "kappa": (observed - expected) / (1 - expected) if expected < 1 else None}
    return {"shared_sessions": n, "first_labels_sha256": sha_a, "second_labels_sha256": sha_b,
            "per_technique": metrics, "disclaimer": "Reviewer independence and label quality are not verified. "
            "Undefined kappa is null; adjudicate disagreements separately, without model predictions."}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="operation", required=True)
    prep = sub.add_parser("prepare")
    prep.add_argument("--db-path", required=True, type=Path)
    prep.add_argument("--limit", type=int, default=120)
    prep.add_argument("--second", type=int, default=30)
    prep.add_argument("--seed", type=int, default=42)
    agree = sub.add_parser("agreement")
    agree.add_argument("--first", required=True, type=Path)
    agree.add_argument("--second", required=True, type=Path)
    args = parser.parse_args()
    try:
        report = (prepare(args.db_path, limit=args.limit, second=args.second, seed=args.seed)
                  if args.operation == "prepare" else agreement(args.first, args.second))
        print(json.dumps(report, indent=2, allow_nan=False))
    except (ValueError, OSError, sqlite3.Error, RuntimeError):
        parser.exit(2, "Annotation preparation refused: check input snapshot or label manifests.\n")


if __name__ == "__main__":
    main()
