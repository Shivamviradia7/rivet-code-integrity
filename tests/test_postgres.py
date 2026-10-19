"""Optional real-driver SQL tests. Point only at an empty disposable loopback DB."""
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from urllib.parse import urlsplit

from app import ROOT
from rivet.auth import Auth
from rivet.engine import Engine
from rivet.migration import migrate
from rivet.storage import Store, PostgresStore, open_read_store


@unittest.skipUnless(os.getenv("RIVET_TEST_DATABASE_URL"),"Optional PostgreSQL test database is not configured")
class PostgresCase(unittest.TestCase):
    def setUp(self):
        dsn=os.environ["RIVET_TEST_DATABASE_URL"]
        if urlsplit(dsn).hostname not in {"127.0.0.1","localhost","::1"} or os.getenv("RIVET_TEST_DISPOSABLE")!="yes":
            self.skipTest("PostgreSQL tests require an explicitly disposable loopback database")
        self.temp=tempfile.TemporaryDirectory(prefix="rivet-pg-test-")
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
        self.store=PostgresStore(self.root/"data",dsn)
        if self.store.export_records():
            self.fail("Use an EMPTY disposable test database; no existing records were modified")
        self.addCleanup(self.clear_fixture)

    def clear_fixture(self):
        for row in self.store.export_records():
            self.store.delete(row["kind"],row["id"])

    def test_jsonb_record_contract_and_rollback(self):
        self.store.put("fixture",{"id":"one","nested":{"text":"Unicode λ","number":1.25}})
        self.assertEqual(self.store.get("fixture","one")["nested"]["number"],1.25)
        self.assertTrue(self.store.insert("fixture",{"id":"two"}))
        self.assertFalse(self.store.insert("fixture",{"id":"two","ignored":True}))
        self.assertEqual(self.store.all("fixture")[0]["id"],"two")
        with self.assertRaises(RuntimeError):
            with self.store.atomic():
                self.store.update("fixture","one",rolledBack=True)
                self.store.delete("fixture","two")
                raise RuntimeError("fixture rollback")
        self.assertNotIn("rolledBack",self.store.get("fixture","one"))
        self.assertIsNotNone(self.store.get("fixture","two"))

    def test_group_revisions_evidence_and_atomic_audit_on_jsonb(self):
        engine=Engine(self.store,ROOT);path=self.root/"source";path.mkdir();(path/"main.py").write_text("VALUE=1\n")
        repo=engine.add_repo({"path":str(path)});run=engine.start_scan(repo["id"],cloud=False,synchronous=True)
        self.assertEqual(run["status"],"completed",run)
        group=engine.groups.save({"reason":"SQL fixture revision","policy":{"name":"SQL group fixture","members":[repo["id"]],"enforce":True}})
        self.assertEqual(engine.groups.check(group["id"])["state"],"passed")
        prior=len(self.store.all("group_revisions"))
        with patch.object(self.store,"event",side_effect=RuntimeError("Authored audit rollback")):
            with self.assertRaises(RuntimeError):
                engine.groups.save({"id":group["id"],"expectedRevision":group["revisionId"],"reason":"Rollback fixture","policy":group["revision"]["policy"]})
        self.assertEqual(len(self.store.all("group_revisions")),prior)
        self.assertEqual(engine.groups.detail(group["id"])["revisionId"],group["revisionId"])

    def test_adversarial_attempt_admission_and_receipts_on_jsonb(self):
        from tests.test_adversarial import TARGET,answer
        import json
        engine=Engine(self.store,ROOT)
        with patch.dict(os.environ,{"RIVET_EVAL_TARGETS":json.dumps([TARGET])}):
            engine.adversarial.save({"targetId":"fixture","expectedRevision":0,"enabled":True,"authorized":True,"authorization":"Disposable SQL fixture authorization","intervalMs":100})
            preview=engine.adversarial.preview({"targetId":"fixture","caseIds":["control"]})
            with patch.object(engine.adversarial,"request",side_effect=answer):r=engine.adversarial.start({"previewId":preview["previewId"],"allowTestRequests":True},synchronous=True)
        self.assertEqual(r["state"],"passed");self.assertTrue(r["complete"])
        self.assertEqual(self.store.all("adversarial_usage")[0]["count"],1)
        self.assertEqual(self.store.all("adversarial_attempts")[0]["status"],"observed")

    def test_sqlite_postgres_migration_dry_commit_verify_reverse(self):
        source=Store(self.root/"sqlite")
        source.put("repos",{"id":"repo","path":"C:/fixture","nested":[1,2,"λ"]})
        source.put("patches",{"id":"patch","before":"line\r\n","after":"new\r\n"})
        source.put("secrets",{"id":"dummy","ciphertext":"opaque fixture"})
        dry=migrate(source,self.store)
        self.assertTrue(dry["verified"])
        self.assertEqual(self.store.export_records(),[])
        committed=migrate(source,self.store,commit=True)
        self.assertTrue(committed["committed"])
        self.assertTrue(migrate(source,self.store,verify_only=True)["verified"])
        self.assertEqual(self.store.all("secrets"),[])
        reverse=Store(self.root/"reverse")
        migrate(self.store,reverse,commit=True)
        self.assertEqual(reverse.all("patches"),source.all("patches"))
        self.assertEqual(reverse.all("repos"),source.all("repos"))

    def test_accounts_sessions_and_actual_scan_on_shared_backend(self):
        auth=Auth(self.store,True)
        member=auth.provision("fixture-owner","Fixture","temporary-test-passphrase","owner")
        token,user=auth.login("fixture-owner","temporary-test-passphrase","127.0.0.1")
        self.assertEqual(auth.resolve("rivet_session="+token)["user"]["id"],member["id"])
        engine=Engine(self.store,ROOT)
        source=self.root/"checkout";source.mkdir();(source/"app.py").write_text("eval(user)\n")
        with self.store.as_actor(user):
            repo=engine.add_repo({"path":str(source)})
            run=engine.start_scan(repo["id"],cloud=False,synchronous=True)
        self.assertEqual(run["status"],"completed")
        self.assertEqual(len(engine.findings(run["id"])),1)
        event=next(e for e in self.store.all("events") if e["action"]=="scan.completed")
        self.assertEqual(event["actor"]["id"],member["id"])

    def test_remote_tls_requirement_and_driver_error_redaction(self):
        with self.assertRaisesRegex(ValueError,"verify-full"):
            PostgresStore(self.root/"remote","postgresql://user:dummy-secret@remote.invalid/db")
        with self.assertRaisesRegex(ValueError,"verify-full"):
            PostgresStore(self.root/"remote","host=127.0.0.1 hostaddr=203.0.113.10 dbname=fixture sslmode=disable")
        with patch.object(self.store.driver,"connect",side_effect=RuntimeError("dsn dummy-secret")),self.assertRaises(ValueError) as failure:
            self.store.open_connection()
        self.assertNotIn("dummy-secret",str(failure.exception))

    def test_mcp_readonly_driver_connection_cannot_mutate_shared_store(self):
        self.store.put("fixture",{"id":"one","value":"evidence"})
        reader=open_read_store(self.root/"reader",os.environ["RIVET_TEST_DATABASE_URL"])
        self.assertEqual(reader.get("fixture","one")["value"],"evidence")
        self.assertFalse((self.root/"reader").exists())
        with self.assertRaises(ValueError):reader.update("fixture","one",value="blocked")
        with self.assertRaises(ValueError):
            with reader.connect() as db:db.execute("DELETE FROM rivet_records")
        self.assertIsNotNone(self.store.get("fixture","one"))


if __name__=="__main__":unittest.main()
