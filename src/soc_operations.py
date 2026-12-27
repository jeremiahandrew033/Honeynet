"""Auditable analyst triage; detector evidence stays separate from case state."""
from contextlib import closing
import json
from typing import Literal

from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict, Field, model_validator
from config import (ALERT_LOGIN_ATTEMPTS_THRESHOLD, ALERT_COMMANDS_THRESHOLD,
                    ALERT_DOWNLOADS_THRESHOLD, ALERT_ML_MALICIOUS_THRESHOLD,
                    ALERT_ML_SUSPICIOUS_MIN_THRESHOLD)
from database import get_connection

STATES = ("OPEN","ACKNOWLEDGED","INVESTIGATING","RESOLVED","FALSE_POSITIVE")
SEVERITIES = ("INFO","WARNING","HIGH","CRITICAL")
TRANSITIONS = {
    "OPEN": {"ACKNOWLEDGED","INVESTIGATING","FALSE_POSITIVE"},
    "ACKNOWLEDGED": {"INVESTIGATING","RESOLVED","FALSE_POSITIVE"},
    "INVESTIGATING": {"RESOLVED","FALSE_POSITIVE"},
    "RESOLVED": {"OPEN"},
    "FALSE_POSITIVE": {"OPEN"},
}
SELECT = """SELECT a.id,a.alert_type,a.severity AS detector_severity,a.session_id,a.source_ip,
 a.details,a.timestamp,a.created_at,COALESCE(c.status,'OPEN') AS status,
 c.assignee_id,c.assignee_name,COALESCE(c.version,0) AS version,c.updated_at,
 CASE WHEN c.severity_override IS NOT NULL AND
 (CASE c.severity_override WHEN 'CRITICAL' THEN 3 WHEN 'HIGH' THEN 2 WHEN 'WARNING' THEN 1 ELSE 0 END) >
 (CASE a.severity WHEN 'CRITICAL' THEN 3 WHEN 'HIGH' THEN 2 WHEN 'WARNING' THEN 1 ELSE 0 END)
 THEN c.severity_override ELSE a.severity END AS severity
 FROM alerts a LEFT JOIN alert_cases c ON a.id=c.alert_id"""


class CaseAction(BaseModel):
    model_config = ConfigDict(extra="forbid")
    version: int = Field(ge=0, strict=True)
    action: Literal["status","assign","note","escalate"]
    status: Literal["OPEN","ACKNOWLEDGED","INVESTIGATING","RESOLVED","FALSE_POSITIVE"] | None = None
    assignee_id: int | None = Field(default=None, ge=1, strict=True)
    severity: Literal["INFO","WARNING","HIGH","CRITICAL"] | None = None
    note: str = Field(default="", max_length=2000)

    @model_validator(mode="after")
    def validate_action(self):
        self.note = self.note.strip()
        if self.action == "status":
            if self.status is None or (self.status in ("RESOLVED","FALSE_POSITIVE","OPEN") and not self.note):
                raise ValueError("Resolution or reopening requires a reason.")
        elif self.action == "assign" and "assignee_id" not in self.model_fields_set:
            raise ValueError("Explicit assignee or null required.")
        elif self.action == "note" and not self.note:
            raise ValueError("Note required.")
        elif self.action == "escalate" and (not self.severity or not self.note):
            raise ValueError("Escalation requires a severity and reason.")
        return self


class DetectionSettings(BaseModel):
    model_config = ConfigDict(extra="forbid")
    login_attempts: int = Field(ge=1, le=10000, strict=True)
    commands: int = Field(ge=0, le=10000, strict=True)
    downloads: int = Field(ge=0, le=10000, strict=True)
    ml_malicious: float = Field(gt=0, le=1, allow_inf_nan=False)
    ml_suspicious_min: float = Field(ge=0, lt=1, allow_inf_nan=False)

    @model_validator(mode="after")
    def ordered(self):
        if self.ml_suspicious_min >= self.ml_malicious:
            raise ValueError("Suspicious minimum must be below malicious threshold.")
        return self


class PolicyChange(BaseModel):
    model_config = ConfigDict(extra="forbid")
    revision: int = Field(ge=0, strict=True)
    settings: DetectionSettings
    reason: str = Field(min_length=1, max_length=1000)

    @model_validator(mode="after")
    def reason_required(self):
        self.reason = self.reason.strip()
        if not self.reason:
            raise ValueError("Reason required.")
        return self


def policy(conn):
    row = conn.execute("SELECT revision,settings FROM detection_policy WHERE id=1").fetchone()
    if row:
        return {"revision":row["revision"],"settings":DetectionSettings.model_validate_json(row["settings"]).model_dump()}
    return {"revision":0,"settings":DetectionSettings(
        login_attempts=ALERT_LOGIN_ATTEMPTS_THRESHOLD, commands=ALERT_COMMANDS_THRESHOLD,
        downloads=ALERT_DOWNLOADS_THRESHOLD, ml_malicious=ALERT_ML_MALICIOUS_THRESHOLD,
        ml_suspicious_min=ALERT_ML_SUSPICIOUS_MIN_THRESHOLD).model_dump()}


def change_policy(db, payload, actor):
    with closing(get_connection(db)) as conn:
        conn.execute("BEGIN IMMEDIATE")
        current = policy(conn)
        if current["revision"] != payload.revision:
            raise HTTPException(409,"Policy changed; reload and retry.")
        revision = payload.revision + 1
        settings = payload.settings.model_dump_json()
        conn.execute("""INSERT INTO detection_policy(id,revision,settings) VALUES(1,?,?)
          ON CONFLICT(id) DO UPDATE SET revision=excluded.revision,settings=excluded.settings""",(revision,settings))
        conn.execute("INSERT INTO detection_policy_history(revision,actor_id,actor_name,settings,reason) VALUES(?,?,?,?,?)",
                     (revision,actor["operator_id"],actor["username"],settings,payload.reason))
        conn.commit()
        return policy(conn)


def list_cases(db, *, limit=25, before=None, severity=None, state=None, search=None, assignee=None, date_from=None, date_to=None):
    from database import datetime_to_epoch_us
    from src.dashboard_data import _parse_utc_timestamp

    clauses, args = [], []
    for col,value in (("severity",severity),("status",state),("assignee_id",assignee)):
        if value is not None:
            clauses.append(col+"=?")
            args.append(value)
    if before is not None:
        clauses.append("id<?")
        args.append(before)
    if search:
        clauses.append("(instr(lower(COALESCE(source_ip,'')),lower(?))>0 OR instr(lower(COALESCE(session_id,'')),lower(?))>0 OR instr(lower(alert_type),lower(?))>0)")
        args.extend([search]*3)
    ts_expr = "ts_us(COALESCE(NULLIF(timestamp, ''), created_at))"
    if date_from:
        dt_from = _parse_utc_timestamp(date_from)
        if dt_from is not None:
            clauses.append(f"{ts_expr} >= ?")
            args.append(datetime_to_epoch_us(dt_from))
    if date_to:
        dt_to = _parse_utc_timestamp(date_to)
        if dt_to is not None:
            clauses.append(f"{ts_expr} < ?")
            args.append(datetime_to_epoch_us(dt_to))
    where = " WHERE "+" AND ".join(clauses) if clauses else ""
    with closing(get_connection(db)) as conn:
        rows = [dict(r) for r in conn.execute("SELECT * FROM ("+SELECT+")"+where+" ORDER BY id DESC LIMIT ?",(*args,limit+1))]
    return {"items":rows[:limit],"next_before":rows[limit-1]["id"] if len(rows)>limit else None}


def case_detail(db, alert_id, before=None, limit=50):
    with closing(get_connection(db)) as conn:
        conn.execute("BEGIN")
        case = conn.execute(SELECT+" WHERE a.id=?",(alert_id,)).fetchone()
        if not case:
            raise HTTPException(404,"Alert not found.")
        rows = conn.execute("""SELECT id,actor_name,action,note,changes,created_at FROM alert_case_history
          WHERE alert_id=? AND (? IS NULL OR id<?) ORDER BY id DESC LIMIT ?""",(alert_id,before,before,limit+1)).fetchall()
        return {"case":dict(case),"history":[dict(r) for r in rows[:limit]],
                "next_history_before":rows[limit-1]["id"] if len(rows)>limit else None}


def apply_action(db, alert_id, payload, actor, assignee=None):
    with closing(get_connection(db)) as conn:
        conn.execute("BEGIN IMMEDIATE")
        row = conn.execute(SELECT+" WHERE a.id=?",(alert_id,)).fetchone()
        if not row:
            raise HTTPException(404,"Alert not found.")
        if row["version"] != payload.version:
            raise HTTPException(409,"Alert changed; reload before retrying.")
        conn.execute("INSERT OR IGNORE INTO alert_cases(alert_id) VALUES(?)",(alert_id,))
        changes = {}
        if payload.action == "status":
            if payload.status not in TRANSITIONS[row["status"]]:
                raise HTTPException(409,"Invalid status transition.")
            changes["status"] = [row["status"],payload.status]
            conn.execute("UPDATE alert_cases SET status=? WHERE alert_id=?",(payload.status,alert_id))
        elif payload.action == "assign":
            if row["status"] in ("RESOLVED","FALSE_POSITIVE"):
                raise HTTPException(409,"Reopen the alert before assignment.")
            changes["assignee"] = [row["assignee_id"],payload.assignee_id]
            conn.execute("UPDATE alert_cases SET assignee_id=?,assignee_name=? WHERE alert_id=?",
                         (payload.assignee_id,assignee,alert_id))
        elif payload.action == "escalate":
            if row["status"] in ("RESOLVED","FALSE_POSITIVE"):
                raise HTTPException(409,"Reopen the alert before escalation.")
            if SEVERITIES.index(payload.severity) <= SEVERITIES.index(row["severity"]):
                raise HTTPException(409,"Escalation must increase severity.")
            changes["severity"] = [row["severity"],payload.severity]
            conn.execute("UPDATE alert_cases SET severity_override=? WHERE alert_id=?",(payload.severity,alert_id))
        conn.execute("UPDATE alert_cases SET version=version+1,updated_at=datetime('now','utc') WHERE alert_id=?",(alert_id,))
        conn.execute("""INSERT INTO alert_case_history(alert_id,actor_id,actor_name,action,note,changes)
            VALUES(?,?,?,?,?,?)""",(alert_id,actor["operator_id"],actor["username"],payload.action,payload.note or None,json.dumps(changes)))
        conn.commit()
    return case_detail(db,alert_id)
