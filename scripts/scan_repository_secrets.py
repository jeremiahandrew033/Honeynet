"""Redacted Git snapshot/history checks. Never output matched bytes or file paths."""
import argparse
import json
from pathlib import Path
import re
import subprocess


MAX_BLOB_BYTES = 10 * 1024 * 1024
RULES = {
    "private-key-header": re.compile(rb"-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----"),
    "github-token": re.compile(rb"\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{35,})\b"),
    "aws-access-key": re.compile(rb"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"),
    "google-api-key": re.compile(rb"\bAIza[A-Za-z0-9_-]{35}\b"),
    "jwt-like": re.compile(rb"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
    "slack-token": re.compile(rb"\bxox[baprs]-[A-Za-z0-9-]{15,}\b"),
}
# Existing tracked artifacts: preserve bytes, report explicitly, prohibit changes
# or new sensitive paths without review. These are not secret-pattern exemptions.
LEGACY = {
    "data/model.joblib": "609aabc4a42722211509c0eeb7efc3d6609e386e",
    "data/model.json": "b36461a36ce2b74cefa28a30f55e3d62a69a60a6",
    "logs/cowrie.json": "671b4e8ea1c4d6497d48146f3a08ebc7b837e7b5",
}


def git(*args, cwd=None, input=None):
    return subprocess.run(["git", *args], cwd=cwd, input=input,
                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                          check=True).stdout


def sensitive_path(path):
    name = path.rsplit("/", 1)[-1].lower()
    if name == ".gitkeep":
        return False
    if path.lower().startswith(("logs/", "data/", "models/", "model-trust-public/")):
        return True
    if any(part in (".secrets", ".model-trust", "backups") for part in path.lower().split("/")):
        return True
    return (name == ".hmac_key" or
            (name.startswith(".env") and name not in (".env.example", ".env.sample")) or
            name.endswith((".key", ".pem", ".db", ".sqlite", ".sqlite3",
                           ".db-wal", ".db-shm", ".db-journal",
                           ".sqlite-wal", ".sqlite-shm", ".sqlite-journal",
                           ".sqlite3-wal", ".sqlite3-shm", ".sqlite3-journal")))


def scan_repository(cwd=None):
    # All reachable blobs in refs available to this clone, including HEAD.
    ids = git("rev-list", "--objects", "--all", "--no-object-names", "HEAD",
              cwd=cwd).splitlines()
    unique_ids = sorted(set(ids))
    info = git("cat-file", "--batch-check=%(objectname) %(objecttype) %(objectsize)",
               cwd=cwd, input=b"\n".join(unique_ids) + b"\n").splitlines()
    report = {"reachable_objects": len(unique_ids), "scanned_blobs": 0,
              "pattern_findings": [], "unscanned_blobs": [],
              "legacy_tracked_artifacts": [], "new_sensitive_paths": []}
    if len(info) != len(unique_ids):
        raise RuntimeError("Incomplete Git object metadata.")
    for row in info:
        oid, kind, size = row.decode("ascii").split()
        if kind != "blob":
            continue
        if int(size) > MAX_BLOB_BYTES:
            report["unscanned_blobs"].append({"object": oid, "bytes": int(size)})
            continue
        data = git("cat-file", "blob", oid, cwd=cwd)
        report["scanned_blobs"] += 1
        for name, pattern in RULES.items():
            if pattern.search(data):
                report["pattern_findings"].append({"object": oid, "rule": name})
    for entry in git("ls-tree", "-r", "-z", "HEAD", cwd=cwd).split(b"\0"):
        if not entry:
            continue
        metadata, raw_path = entry.split(b"\t", 1)
        _, kind, oid = metadata.decode("ascii").split()
        if kind != "blob":
            continue
        path = raw_path.decode("utf-8", errors="surrogateescape")
        if sensitive_path(path):
            if LEGACY.get(path) == oid:
                report["legacy_tracked_artifacts"].append({"object": oid, "rule": "legacy-tracked-artifact"})
            else:
                report["new_sensitive_paths"].append({"object": oid, "rule": "sensitive-tracked-path"})
    report["status"] = ("review-required" if report["pattern_findings"]
                        or report["unscanned_blobs"] or report["new_sensitive_paths"]
                        else "passed-with-legacy-review" if report["legacy_tracked_artifacts"]
                        else "passed")
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", type=Path, required=True)
    args = parser.parse_args()
    try:
        report = scan_repository()
    except Exception:
        # Avoid exposing subprocess diagnostics, raw paths or matched contents.
        report = {"status": "scan-error"}
    args.report.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print("Repository scan status:", report["status"])
    for key in ("pattern_findings", "unscanned_blobs", "legacy_tracked_artifacts", "new_sensitive_paths"):
        print(key + ":", len(report.get(key, [])))
    return 0 if report["status"] in ("passed", "passed-with-legacy-review") else 1


if __name__ == "__main__":
    raise SystemExit(main())
