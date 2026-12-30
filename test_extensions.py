import os
import re
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

from database import db
from scanner.explanations import explain_scan


class ExtensionTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name) / "test.db"
        self.enterContext(patch.object(db, "DB_PATH", str(self.path)))
        from app import app
        db.init_db()
        app.testing = True
        self.app = app
        self.client = app.test_client()

    def submit(self, path, page="/", **data):
        token = re.search(rb'name="csrf_token" value="([^"]+)"', self.client.get(page).data)[1].decode()
        return self.client.post(path, data=dict(data, csrf_token=token))

    def test_feedback_and_role(self):
        from werkzeug.security import generate_password_hash
        user = db.create_user("user", generate_password_hash("password123"), None)
        admin = db.create_user("admin", generate_password_hash("password123"), None)
        self.assertTrue(db.promote_admin("admin"))
        self.assertEqual(self.client.get("/admin/feedback").location, "/login")
        self.assertEqual(self.client.post("/feedback", data={}).status_code, 400)
        data = dict(url="https://user:secret@example.com/login?token=private#fragment", label="0", consent="1")
        self.submit("/feedback", **data)
        self.submit("/feedback", **data)
        rows = db.list_feedback()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["url"], "https://example.com/login")
        self.assertEqual(rows[0]["status"], "pending")
        with self.client.session_transaction() as session:
            session["user_id"] = user
        self.assertEqual(self.client.get("/admin/feedback").status_code, 403)
        with self.client.session_transaction() as session:
            session["user_id"] = admin
        self.assertEqual(self.client.get("/admin/feedback").status_code, 200)
        self.submit("/admin/feedback/1", "/admin/feedback", decision="approved")
        self.assertEqual(db.list_feedback()[0]["status"], "approved")
        self.submit("/feedback", **dict(data, label="1"))
        self.assertFalse(db.review_feedback(2, admin, "approved"))

    def test_backup(self):
        legacy = self.path.with_name("legacy.db")
        with closing(sqlite3.connect(legacy)) as conn:
            conn.execute("CREATE TABLE users(id INTEGER PRIMARY KEY, username TEXT, password_hash TEXT)")
            conn.execute("INSERT INTO users VALUES(1,'legacy','hash')")
            conn.commit()
        with patch.object(db, "DB_PATH", str(legacy)):
            db.init_db()
            self.assertEqual(db.find_user("legacy")["role"], "user")
        backups = list(legacy.parent.glob("legacy.db.backup-*"))
        self.assertEqual(len(backups), 1)
        with closing(sqlite3.connect(backups[0])) as conn:
            self.assertEqual(conn.execute("SELECT username FROM users").fetchone()[0], "legacy")
            self.assertNotIn("role", [row[1] for row in conn.execute("PRAGMA table_info(users)")])

    @patch.dict(os.environ, {"WEBSHIELD_OLLAMA_ENABLED": "1"})
    @patch("scanner.explanations.requests.Session")
    def test_local_explanation_fallback(self, session):
        import requests
        session.return_value.__enter__.return_value.post.side_effect = requests.Timeout()
        result = explain_scan({"checks": [{"name":"HTTPS", "status":"fail"}]})
        self.assertIn("unavailable", result["method"])

    def test_pdf_and_explain_ownership(self):
        self.assertEqual(self.client.get("/report/1/pdf").location, "/login")
        with self.client.session_transaction() as session:
            session["user_id"] = 999
        self.assertEqual(self.client.get("/report/1/pdf").status_code, 404)

    def test_rate_limiter(self):
        from scanner.rate_limit import RateLimiter
        limit = RateLimiter()
        self.assertTrue(limit.allow("client", 2))
        self.assertTrue(limit.allow("client", 2))
        self.assertFalse(limit.allow("client", 2))
        self.assertTrue(limit.allow("another", 2))

    def test_governance_and_rollback(self):
        from database import governance
        from ML.retraining import candidate_path
        from ML.external_evaluation import sha256
        admin = db.create_user("reviewer","unused",None)
        user = db.create_user("member","unused",None)
        db.promote_admin("reviewer")
        governance.register_baseline()
        with self.client.session_transaction() as sess:
            sess["user_id"]=admin
        self.assertEqual(self.client.get("/admin").status_code,200)
        self.submit("/admin","/admin",action="block",target="example.org")
        self.assertEqual(governance.rule_for("example.org"),"block")
        self.assertIsNone(governance.rule_for("www.example.org"))
        self.submit("/admin","/admin",action="disable",target=str(user))
        self.assertTrue(db.find_user("member")["disabled"])
        version="candidate-"+"1"*20
        with patch("ML.retraining.ROOT", self.path.parent):
            path=candidate_path(version)
            path.parent.mkdir()
            path.write_bytes(b"test-only")
            with db._connect() as c:
                c.execute("INSERT INTO model_versions(name,state,metrics,digest) VALUES(?,?,?,?)",
                          (version,"rejected","{}",sha256(path)))
            with self.assertRaises(ValueError):
                governance.manage(admin,"activate",version)
            with db._connect() as c:
                c.execute("UPDATE model_versions SET state='validated' WHERE name=?",(version,))
            governance.manage(admin,"activate",version)
            self.assertEqual(governance.active(),version)
            governance.manage(admin,"activate","V3.1")
            self.assertEqual(governance.active(),"V3.1")
            path.write_bytes(b"changed")
            with self.assertRaises(ValueError):
                governance.manage(admin,"activate",version)

    def test_pdf_and_guidance(self):
        from scanner.privacy import redact_scan
        uid=db.create_user("owner","unused",None)
        other=db.create_user("other","unused",None)
        result=dict(url="https://example.org/path?token=private",final_url="https://example.org/",
                    hostname="example.org",score=91,risk="Low",status_code=200,passed=1,warnings=0,
                    failed=0,checks=[],ssl={},headers={},redirect_chain=[],
                    phishing=dict(score=0,level="Low",indicators=[]))
        redact_scan(result)
        self.assertNotIn("private",result["url"])
        db.save_scan(uid,result)
        with self.client.session_transaction() as sess:
            sess["user_id"]=uid
        with patch.dict(os.environ,{"WEBSHIELD_OLLAMA_ENABLED":"0"}):
            self.assertEqual(self.submit("/report/1/explain","/report/1").status_code,200)
        self.assertEqual(db.get_scan(uid,1)["result"]["explanation"]["method"],"predefined")
        pdf=self.client.get("/report/1/pdf")
        self.assertEqual(pdf.mimetype,"application/pdf")
        self.assertTrue(pdf.data.startswith(b"%PDF-"))
        with self.client.session_transaction() as sess:
            sess["user_id"]=other
        self.assertEqual(self.client.get("/report/1/pdf").status_code,404)
        self.assertEqual(self.submit("/report/1/explain").status_code,404)

    def test_passive_summary_and_redirect(self):
        from scanner import security_checks as checks
        from urllib3._collections import HTTPHeaderDict
        from unittest.mock import MagicMock
        note=checks.configuration_summary({"access-control-allow-origin":"*"},["sid=secret; HttpOnly; Secure"])
        self.assertNotIn("secret",str(note))
        self.assertIn("Wildcard",str(note))
        response=MagicMock(status=302,headers=HTTPHeaderDict({"Location":"http://127.0.0.1/"}))
        with patch.object(checks,"ALLOW_PRIVATE",False), patch.object(checks.socket,"getaddrinfo",
              side_effect=[[(2,1,6,"",("8.8.8.8",0))],[(2,1,6,"",("127.0.0.1",0))]]), patch.object(
              checks.urllib3,"HTTPSConnectionPool") as pool:
            pool.return_value.urlopen.return_value=response
            with self.assertRaises(checks.ScanError):
                checks.fetch_with_redirects("https://example.org/")
            self.assertEqual(pool.return_value.urlopen.call_count,1)

    def test_feedback_excludes_evaluation_domains(self):
        import pandas as pd
        from ML.retraining import eligible_feedback
        raw=pd.DataFrame({"URL":["alpha.com","beta.com","gamma.com"],"label":[0,1,1]})
        splits=pd.DataFrame({"source_index":[0,1,2],"split":["train","validation","test"]})
        rows=[{"url":host+"/new","proposed_label":1} for host in ("alpha.com","beta.com","gamma.com","unknown.com")]
        self.assertEqual(eligible_feedback(rows,raw,splits),[rows[0]])

    def test_external_pipeline_synthetic(self):
        import json
        from unittest.mock import MagicMock
        from ML import external_evaluation as ext
        fake=MagicMock()
        fake.metadata.num_rows=8
        fake.schema_arrow.names=["url","first_seen","label"]
        batch=MagicMock()
        batch.to_pylist.return_value=[dict(url=u,label=l,first_seen="2023-01-01") for u,l in [
            ("alpha.example.org","benign"),("https://alpha.example.org/","benign"),
            ("beta.example.net","phishing"),("example.com","benign"),("example.com","phishing"),
            ("known.co.uk","benign"),(None,"benign"),("sample.org","malware")]]
        fake.iter_batches.return_value=[batch]
        dest=self.path.parent/"results"
        with patch.object(ext,"read_parquet",return_value=fake),patch.object(
                ext,"known_domains",return_value={"known.co.uk"}),patch("builtins.print"),patch("socket.getaddrinfo",side_effect=AssertionError):
            ext.main(["--file",str(self.path),"--output",str(dest),"--benign","benign","--phishing","phishing"])
        stats=json.loads((dest/"inspection.json").read_text())["counts"]
        self.assertEqual([stats[k] for k in ["evaluated","conflicting_keys","duplicates","overlapping_domain_records"]],[2,1,2,1])
        self.assertEqual(len((dest/"external_metrics.csv").read_text().splitlines()),8)
