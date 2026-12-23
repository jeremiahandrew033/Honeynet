"""Read-only Phase 7 benchmark and synthetic fixture generator.

No production monitor changes, external downloads or automatic model calls.
"""
import argparse
from collections import defaultdict
from contextlib import closing
import hashlib
import json
import math
from pathlib import Path
import platform
import sqlite3
import statistics
import time

from config import DEMO_MODE
from database import get_connection, init_db
from src.attack_mapping import CATALOG, RULESET_VERSION
from src.ml import local_attack_llm as llm
from src.ml.attack_stix import SHA256, verify_catalog

FIXTURE_VERSION = "synthetic-behavior-v1"
MAX_DB_BYTES = 512 * 1024 * 1024
C = "cowrie.session.connect"
F = "cowrie.login.failed"
S = "cowrie.login.success"
I = "cowrie.command.input"
R = "cowrie.command.failed"
D = "cowrie.session.file_download"
X = "cowrie.session.file_download.failed"
U = "cowrie.session.file_upload"
# Hand-authored scenario assumptions, not observations of real attacks. Matching
# event sequences with different labels deliberately expose metadata ambiguity.
SCENARIOS = (
    ("connection_only", (C,), ()),
    ("ordinary_login", (C, S), ()),
    ("four_mistyped_logins", (C, F, F, F, F, S), ()),
    ("five_mistyped_logins", (C, F, F, F, F, F), ()),
    ("assumed_repeated_guessing", (C, F, F, F, F, F), ("T1110",)),
    ("assumed_repeated_guessing_long", (C, F, F, F, F, F, F, F, F), ("T1110",)),
    ("ordinary_shell_input", (C, S, I), ()),
    ("assumed_shell_abuse", (C, S, I), ("T1059.004",)),
    ("assumed_rejected_shell_abuse", (C, S, R), ("T1059.004",)),
    ("ordinary_file_download", (C, S, D), ()),
    ("assumed_tool_transfer", (C, S, D), ("T1105",)),
    ("assumed_failed_tool_transfer", (C, S, X), ("T1105",)),
    ("upload_only", (C, S, U), ()),
    ("assumed_shell_and_transfer", (C, S, I, D), ("T1059.004", "T1105")),
    ("assumed_combined_behaviors", (C, F, F, F, F, F, S, I, X),
     ("T1110", "T1059.004", "T1105")),
    ("no_supported_behavior", (C, F, S, U), ()),
)


def create_fixture(directory):
    """Create a fresh, isolated metadata-only DB and hand-authored label manifest."""
    if DEMO_MODE:
        raise ValueError("Research fixture is disabled in demo mode")
    target = Path(directory)
    target.mkdir(mode=0o700, parents=True, exist_ok=False)
    db = target / "telemetry.db"
    init_db(db, combined=False)
    labels, scenarios = [], []
    with closing(get_connection(db)) as conn:
        for index, (name, types, truth) in enumerate(SCENARIOS, 1):
            session = f"synthetic-{index:03d}"
            stamp = "2026-01-01T00:00:00Z"
            conn.execute("INSERT INTO sessions(session_id,start_time,status) VALUES(?,?,'closed')",
                         (session, stamp))
            for event_index, kind in enumerate(types, 1):
                conn.execute("""INSERT INTO raw_events(event_id,session_id,timestamp,event_type,raw_payload)
                                VALUES(?,?,?,?,?)""",
                             (f"{session}-{event_index}", session, stamp, kind, "{}"))
            labels.append({"session_id": session, "techniques": list(truth)})
            scenarios.append({"session_id": session, "scenario": name, "event_types": list(types)})
        conn.commit()
    (target / "labels.json").write_text(json.dumps(labels, indent=2) + "\n", encoding="utf-8")
    (target / "scenarios.json").write_text(json.dumps({
        "fixture_version": FIXTURE_VERSION,
        "disclaimer": "Synthetic scenario assumptions, not independently annotated or real-world ground truth.",
        "scenarios": scenarios}, indent=2) + "\n", encoding="utf-8")
    return {"fixture_version": FIXTURE_VERSION, "sessions": len(labels),
            "database": str(db), "labels": str(target / "labels.json")}


def snapshot_digest(path):
    """Hash a closed disposable snapshot, refusing a nonempty WAL sidecar."""
    path = Path(path).resolve(strict=True)
    if not path.is_file() or path.stat().st_size > MAX_DB_BYTES:
        raise ValueError("Missing or oversized telemetry snapshot")
    wal = Path(str(path) + "-wal")
    if wal.exists() and wal.stat().st_size:
        raise ValueError("Use a closed consistent snapshot without an uncheckpointed WAL")
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        total = 0
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            total += len(chunk)
            if total > MAX_DB_BYTES:
                raise ValueError("Snapshot exceeds limit")
            digest.update(chunk)
    return digest.hexdigest()


def latency(values):
    if not values:
        return None
    ordered = sorted(values)
    return {"samples": len(ordered), "median_ms": statistics.median(ordered),
            "p95_ms_nearest_rank": ordered[math.ceil(0.95 * len(ordered)) - 1]}


def benchmark(db_path, labels_path, *, label_source, model=None, model_digest=None,
              stix=None, stix_sha256=None, confirm_local_only=False):
    if DEMO_MODE:
        raise ValueError("Research benchmark is disabled in demo mode")
    if label_source not in ("synthetic", "operator-labeled"):
        raise ValueError("Specify declared label provenance")
    live = model is not None
    if live and (not confirm_local_only or not isinstance(model, str)
                 or not llm.MODEL_NAME.fullmatch(model) or "cloud" in model.lower()
                 or not isinstance(model_digest, str) or not SHA256.fullmatch(model_digest)
                 or stix is None or not isinstance(stix_sha256, str)):
        raise ValueError("Live mode requires a local model, catalog pins and explicit confirmation")
    if not live and any(value is not None for value in (model_digest, stix, stix_sha256)):
        raise ValueError("Model and STIX arguments require live mode")
    digest = snapshot_digest(db_path)
    labels, labels_digest = llm.read_labels(labels_path)
    catalog_digest = verify_catalog(stix, stix_sha256) if live else None
    blocked = False
    if live:
        try:
            llm._verify_installed_model(model, model_digest)
        except llm.ModelUnavailable:
            blocked = True
    records, baseline_times, model_times, scored = [], [], [], []
    groups = defaultdict(list)
    for index, label in enumerate(labels, 1):
        before = time.perf_counter_ns()
        evidence, baseline = llm.snapshot(db_path, label["session_id"])
        baseline_times.append((time.perf_counter_ns() - before) / 1_000_000)
        shape = tuple(e["event_type"] for e in evidence)
        groups[shape].append(frozenset(label["techniques"]))
        report = {"baseline": baseline, "validated_candidates": [], "status": "unavailable"}
        elapsed = None
        if live and not blocked:
            before = time.perf_counter_ns()
            try:
                proposal = llm.model_proposals(model, model_digest, evidence)
                report["validated_candidates"] = llm.validate_proposals(proposal, evidence, baseline)
                report["status"] = "validated" if report["validated_candidates"] else "abstained"
            except llm.ModelUnavailable:
                report["status"] = "unavailable"
            except ValueError:
                report["status"] = "rejected"
            elapsed = (time.perf_counter_ns() - before) / 1_000_000
            model_times.append(elapsed)
        scored.append((set(label["techniques"]), report))
        records.append({"case": index, "expected": sorted(label["techniques"]),
                        "baseline": sorted(m["technique_id"] for m in baseline),
                        "validated": sorted(m["technique_id"] for m in report["validated_candidates"])
                        if live and not blocked else None,
                        "model_status": report["status"] if live and not blocked else "not_run",
                        "baseline_ms": baseline_times[-1], "model_ms": elapsed})
    if snapshot_digest(db_path) != digest:
        raise ValueError("Snapshot changed during benchmark; discard results")
    scores = llm.score_reports(scored)
    model_scores = None
    if not live:
        status = "baseline_only"
    elif blocked:
        status = "blocked_model_unavailable"
    else:
        model_scores = {"per_technique": scores["per_technique"]["validated_candidates"],
                        "statuses": scores["statuses"], "response_coverage": scores["response_coverage"],
                        "candidate_coverage": scores["candidate_coverage"]}
        status = "complete" if scores["response_coverage"] == 1 else "partial_or_failed"
    return {
        "benchmark_version": "honeynet-research-v1",
        "run_status": status, "declared_label_source": label_source,
        "real_world_validated": False, "samples": len(labels),
        "ruleset_version": RULESET_VERSION, "prompt_version": llm.PROMPT_VERSION,
        "snapshot_sha256": digest, "labels_sha256": labels_digest,
        "stix_sha256": catalog_digest, "model": model, "expected_model_digest": model_digest,
        "platform": {"system": platform.system(), "machine": platform.machine(),
                     "python": platform.python_version()},
        "duplicate_evidence_shape_groups": sum(len(v) > 1 for v in groups.values()),
        "conflicting_label_shape_groups": sum(len(set(v)) > 1 for v in groups.values()),
        "baseline_metrics": scores["per_technique"]["baseline"],
        "model_metrics": model_scores,
        "baseline_latency": latency(baseline_times), "model_latency": latency(model_times),
        "cases": records,
        "disclaimer": "Declared labels are unverified; synthetic assumptions are not real-world evidence. "
                      "Validated model candidates are limited to baseline-supported behaviors. "
                      "Timings include local database or model transport and validation work; no model metrics are reported for unrun inference.",
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="operation", required=True)
    fixture = sub.add_parser("fixture")
    fixture.add_argument("--out", required=True, type=Path)
    catalog = sub.add_parser("catalog")
    catalog.add_argument("--stix", required=True, type=Path)
    catalog.add_argument("--stix-sha256", required=True)
    run = sub.add_parser("benchmark")
    run.add_argument("--db-path", required=True, type=Path)
    run.add_argument("--labels", required=True, type=Path)
    run.add_argument("--label-source", choices=["synthetic", "operator-labeled"], required=True)
    run.add_argument("--model")
    run.add_argument("--model-digest")
    run.add_argument("--stix", type=Path)
    run.add_argument("--stix-sha256")
    run.add_argument("--confirm-local-only", action="store_true")
    args = parser.parse_args()
    try:
        if args.operation == "fixture":
            result = create_fixture(args.out)
        elif args.operation == "catalog":
            result = {"stix_sha256": verify_catalog(args.stix, args.stix_sha256),
                      "validated_technique_ids": list(CATALOG), "scope": "supported_subset_only"}
        else:
            result = benchmark(args.db_path, args.labels, label_source=args.label_source,
                               model=args.model, model_digest=args.model_digest,
                               stix=args.stix, stix_sha256=args.stix_sha256,
                               confirm_local_only=args.confirm_local_only)
        print(json.dumps(result, indent=2, allow_nan=False))
        if result.get("run_status") in ("blocked_model_unavailable", "partial_or_failed"):
            raise SystemExit(3)
    except (ValueError, OSError, sqlite3.Error, RuntimeError):
        parser.exit(2, "Research benchmark refused: check inputs, snapshot and verified pins.\n")


if __name__ == "__main__":
    main()
