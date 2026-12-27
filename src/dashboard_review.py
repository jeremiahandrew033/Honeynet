"""Bounded, opt-in dashboard review of a frozen session snapshot."""
import hashlib
import json
import os
import secrets
import sqlite3
from threading import Lock, Thread
from time import monotonic

from config import DEMO_MODE
from src.attack_mapping import session_attack_mapping
from src.ml import semantic_attack as sem
from src.ml.hybrid_attack import ReviewWorker


def settings():
    if DEMO_MODE or os.getenv("HONEYNET_LOCAL_REVIEW") != "1":
        return None
    values = tuple(os.getenv("HONEYNET_REVIEW_" + k) for k in
                   ("MODEL", "DIGEST", "STIX", "STIX_SHA256"))
    return values if all(values) else None


def snapshot(db, session):
    evidence, rules, _, truncated = sem.snapshot(db, session)
    revision = hashlib.sha256(json.dumps([session, evidence, rules, truncated],
                                         sort_keys=True).encode()).hexdigest()
    return evidence, rules, truncated, revision


def mapping(db, session):
    if not DEMO_MODE:
        try:
            _, rules, truncated, revision = snapshot(db, session)
            return {"ruleset_version": sem.RULESET_VERSION, "scope": "retained_cowrie_events",
                    "candidates": rules, "sample_truncated": truncated,
                    "disclaimer": "Behavioral candidates only. Intent and successful execution are unconfirmed.",
                    "review": {"session": session, "revision": revision,
                               "enabled": bool(settings())}}
        except (OSError, RuntimeError, ValueError, sqlite3.Error):
            pass
    return session_attack_mapping(db, session)


class Reviews:
    """Single process, one active job, short-lived operator-bound results."""
    def __init__(self):
        self.lock = Lock()
        self.active = False
        self.jobs = {}
        self.next_start = 0

    def start(self, owner, config, evidence, rules, audit, *, session_id=None):
        with self.lock:
            now = monotonic()
            if self.active or now < self.next_start:
                return None
            job = secrets.token_hex(16)
            audit("REQUESTED", job)
            self.active = True
            self.next_start = now + 5
            self.jobs = {k: v for k, v in self.jobs.items() if v[1] > now}
            if len(self.jobs) >= 64:
                del self.jobs[next(iter(self.jobs))]
            self.jobs[job] = (owner, now + 600, {"status": "running", "selected": []}, session_id)
            try:
                Thread(target=self._run, args=(job, owner, config, evidence, rules, audit, session_id),
                       daemon=True).start()
            except RuntimeError:
                self.active = False
                del self.jobs[job]
                audit("UNAVAILABLE", job)
                raise
            return job

    def _run(self, job, owner, config, evidence, rules, audit, session_id=None):
        result = {"status": "unavailable", "selected": []}
        try:
            model, digest, stix, sha = config
            with ReviewWorker(model, digest, stix=stix, stix_sha256=sha,
                              confirm_local_only=True) as worker:
                report = worker.submit(evidence, rules).result()
                result = {"status": report["status"],
                          "selected": [m["technique_id"] for m in report["validated_candidates"]]}
                if report["status"] in ("validated", "abstained") and "offered" in report:
                    result["offered"] = report["offered"]
                    result["model_ms"] = round(report["model_ms"])
        except Exception:
            # Never expose transport, file, or model errors to clients.
            pass
        finally:
            try:
                audit(result["status"].upper(), job)
            finally:
                with self.lock:
                    self.active = False
                    self.jobs[job] = (owner, monotonic() + 600, result, session_id)

    def get(self, owner, job):
        with self.lock:
            row = self.jobs.get(job)
            if row and row[0] == owner and row[1] > monotonic():
                return row[2]
            return None

    def latest_for_session(self, owner, session_id):
        if not owner or not session_id:
            return None
        with self.lock:
            now = monotonic()
            found = None
            for row in self.jobs.values():
                row_owner, exp, res = row[0], row[1], row[2]
                row_sess = row[3] if len(row) > 3 else None
                if row_owner == owner and row_sess == session_id and exp > now:
                    if isinstance(res, dict) and res.get("status") in ("validated", "abstained"):
                        found = dict(res)
            return found


reviews = Reviews()


def model_status():
    """Probe only the configured loopback inventory. Never run inference."""
    from src.ml import local_attack_llm as llm
    from src.ml.attack_stix import SHA256

    config = settings()
    if not config:
        return {"status": "disabled"}
    model, digest, _, _ = config
    if not llm.MODEL_NAME.fullmatch(model) or "cloud" in model.lower() or not SHA256.fullmatch(digest):
        return {"status": "misconfigured"}
    try:
        inventory = llm._request("GET", "/api/tags", timeout=4)
    except llm.ModelUnavailable:
        return {"status": "unavailable", "model": model}
    try:
        llm.validate_inventory(inventory, model, digest)
    except llm.InventoryMismatch as exc:
        return {"status": "unverified", "model": model, "reason": exc.reason}
    except llm.ModelUnavailable:
        return {"status": "unverified", "model": model}
    return {"status": "verified", "model": model}
