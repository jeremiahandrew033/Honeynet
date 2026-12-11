"""Alert workflow integration: versioning, RBAC, evidence, policy, and retention."""
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
import json

import pyotp
from fastapi.testclient import TestClient

from database import get_connection, init_db
from src import api
from src.auth import create_operator, create_session
from src.alerts import process_alerts_for_sessions
from src.retention import prune_telemetry


class TestSocOperations(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.db = Path(temp.name) / "soc.db"
        init_db(self.db)
        for mock in (patch.object(api,"DB_PATH",self.db),
                     patch.object(api,"DEMO_MODE",False),
                     patch.dict(api.LOGIN_ATTEMPTS,{},clear=True),
                     patch.dict(api.LOGIN_PAIR_ATTEMPTS,{},clear=True)):
            mock.start()
            self.addCleanup(mock.stop)
        self.password = "test-only-long-password"
        self.secret = pyotp.random_base32()
        self.accounts = {}
        self.headers = {}
        for role in ("viewer","analyst","admin"):
            op = create_operator("soc_"+role,self.password,role=role,
                                 totp_secret=self.secret if role != "viewer" else None,db_path=self.db)
            self.accounts[role] = op["id"]
            self.headers[role] = {"Authorization":"Bearer "+create_session(op["id"],db_path=self.db)}
        self.client=TestClient(api.app)
        self.addCleanup(self.client.close)
        with closing(get_connection(self.db)) as conn, conn:
            conn.execute("INSERT INTO sessions(session_id,start_time,status,created_at,login_attempts) VALUES('old','2020-01-01','closed','2020-01-01',3)")
            for i, severity in enumerate(("WARNING","HIGH","HIGH"),1):
                conn.execute("""INSERT INTO alerts(alert_type,severity,session_id,source_ip,fingerprint,details,timestamp,created_at)
                 VALUES(?,?,?,?,?,?,?,?)""",("test_rule",severity,"old","192.0.2.1","fp"+str(i),"original detector evidence","2020-01-01","2020-01-01"))

    def action(self,version,action,role="analyst",**kwargs):
        return self.client.post("/api/soc/alerts/1/actions",headers=self.headers[role],json={"version":version,"action":action,**kwargs})

    def test_lifecycle_and_original_evidence(self):
        self.assertEqual(self.action(0,"status",status="ACKNOWLEDGED").status_code,200)
        self.assertEqual(self.action(0,"note",note="stale").status_code,409)
        self.assertEqual(self.action(1,"assign",assignee_id=self.accounts["viewer"]).status_code,400)
        self.assertEqual(self.action(1,"assign",assignee_id=self.accounts["analyst"]).status_code,200)
        self.assertEqual(self.action(2,"status",status="INVESTIGATING").status_code,200)
        self.assertEqual(self.action(3,"note",note="<literal investigation>").status_code,200)
        self.assertEqual(self.action(4,"escalate",severity="CRITICAL",note="stronger evidence").status_code,200)
        self.assertEqual(self.action(5,"status",status="RESOLVED").status_code,422)
        result=self.action(5,"status",status="RESOLVED",note="review complete")
        self.assertEqual(result.status_code,200)
        data=result.json()
        self.assertEqual(data["case"]["status"],"RESOLVED")
        self.assertEqual(data["case"]["severity"],"CRITICAL")
        self.assertEqual(data["case"]["detector_severity"],"WARNING")
        self.assertEqual(len(data["history"]),6)
        self.assertEqual(self.action(6,"status",status="OPEN",note="additional evidence").status_code,200)
        with closing(get_connection(self.db)) as conn:
            self.assertEqual(tuple(conn.execute("SELECT severity,details FROM alerts WHERE id=1").fetchone()),("WARNING","original detector evidence"))
        self.assertEqual(prune_telemetry(self.db,now=datetime(2026,12,7,tzinfo=timezone.utc))["sessions"],0)

    def test_filters_and_cursor_before_limit(self):
        h=self.headers["analyst"]
        r=self.client.get("/api/soc/alerts?limit=1&severity=WARNING",headers=h).json()
        self.assertEqual([a["id"] for a in r["items"]],[1])
        first=self.client.get("/api/soc/alerts?limit=1",headers=h).json()
        second=self.client.get("/api/soc/alerts?limit=1&before="+str(first["next_before"]),headers=h).json()
        self.assertEqual([first["items"][0]["id"],second["items"][0]["id"]],[3,2])
        self.assertEqual(self.client.get("/api/alerts?limit=1&severity=WARNING",headers=h).json()[0]["id"],1)
        self.assertEqual(self.client.get("/api/soc/alerts?search=%25",headers=h).json()["items"],[])
        self.assertEqual(self.action(0,"assign",assignee_id=self.accounts["analyst"]).status_code,200)
        self.assertEqual([a["id"] for a in self.client.get("/api/soc/alerts?mine=true",headers=h).json()["items"]],[1])

    def test_permissions_and_cookie_csrf(self):
        self.assertEqual(self.client.get("/api/soc/alerts",headers=self.headers["viewer"]).status_code,403)
        self.assertEqual(self.action(0,"note",role="viewer",note="forbidden").status_code,403)
        login=self.client.post("/api/auth/login",json={"username":"soc_analyst","password":self.password,"totp_code":pyotp.TOTP(self.secret).now()})
        self.assertEqual(login.status_code,200,login.text)
        payload={"version":0,"action":"note","note":"authorized cookie note"}
        self.assertEqual(self.client.post("/api/soc/alerts/1/actions",json=payload).status_code,403)
        self.assertEqual(self.client.post("/api/soc/alerts/1/actions",json=payload,headers={"X-CSRF-Token":login.json()["csrf_token"]}).status_code,200)

    def test_policy_permissions_audit_and_monitor(self):
        h=self.headers["admin"]
        policy=self.client.get("/api/soc/policy",headers=h).json()
        policy["settings"]["login_attempts"]=3
        payload={**policy,"reason":"test detection policy"}
        self.assertEqual(self.client.put("/api/soc/policy",headers=self.headers["analyst"],json=payload).status_code,403)
        self.assertEqual(self.client.put("/api/soc/policy",headers=h,json=payload).status_code,403)
        proof=self.client.post("/api/admin/reauth",headers=h,json={"password":self.password,"totp_code":pyotp.TOTP(self.secret).now()})
        self.assertEqual(proof.status_code,200,proof.text)
        headers={**h,"X-Step-Up":proof.json()["proof"]}
        saved=self.client.put("/api/soc/policy",headers=headers,json=payload)
        self.assertEqual(saved.status_code,200,saved.text)
        self.assertEqual(saved.json()["revision"],1)
        self.assertEqual(self.client.put("/api/soc/policy",headers=headers,json=payload).status_code,403)
        audit=self.client.get("/api/soc/policy/history",headers=h).json()["items"]
        self.assertEqual(audit[0]["reason"],payload["reason"])
        summary=process_alerts_for_sessions(self.db,model_path=self.db.parent/"missing.joblib")
        self.assertEqual(summary["alerts_created"],1)
        self.assertEqual(process_alerts_for_sessions(self.db,model_path=self.db.parent/"missing.joblib")["alerts_created"],0)
        with closing(get_connection(self.db)) as conn:
            evidence=json.loads(conn.execute("SELECT details FROM alerts WHERE alert_type='brute_force'").fetchone()[0])
            self.assertEqual(evidence["policy_revision"],1)
            self.assertEqual(evidence["threshold"],3)

    def test_false_positive_reopen_and_history_pagination(self):
        self.assertEqual(self.action(0,"status",status="FALSE_POSITIVE",note="simulation").status_code,200)
        self.assertEqual(self.action(1,"escalate",severity="HIGH",note="closed").status_code,409)
        self.assertEqual(self.action(1,"status",status="OPEN",note="reconsider").status_code,200)
        for version in range(2,53):
            self.assertEqual(self.action(version,"note",note=f"note {version}").status_code,200)
        first=self.client.get("/api/soc/alerts/1",headers=self.headers["analyst"]).json()
        self.assertEqual(len(first["history"]),50)
        older=self.client.get("/api/soc/alerts/1?before="+str(first["next_history_before"]),headers=self.headers["analyst"]).json()
        self.assertEqual(len(older["history"]),3)
        self.assertTrue(set(h["id"] for h in first["history"]).isdisjoint(h["id"] for h in older["history"]))
