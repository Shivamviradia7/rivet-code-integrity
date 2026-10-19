import http.cookiejar
import contextlib
import getpass
import io
import json
import os
import shutil
import tempfile
import threading
import time
import unittest
import warnings
import urllib.error
import urllib.request
from pathlib import Path
from unittest.mock import patch

from app import ROOT, Server
from rivet.auth import Auth, ABSOLUTE_SECONDS, IDLE_SECONDS, password_record, verify_password
from rivet.engine import Engine
from rivet.inspection import digest
from rivet.migration import migrate
from rivet.storage import Store, open_store
import manage_team

PASSWORD="fixture-only-long-passphrase"


class AuthCase(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(prefix="rivet-team-")
        self.addCleanup(self.temp.cleanup)
        self.store=Store(self.temp.name)
        self.auth=Auth(self.store,True)
        self.owner=self.auth.provision("owner","Fixture owner",PASSWORD,"owner",bootstrap=True)

    def test_one_way_hash_salts_no_plaintext_and_bounded_passwords(self):
        first,second=password_record(PASSWORD),password_record(PASSWORD)
        self.assertNotEqual(first["salt"],second["salt"])
        self.assertTrue(verify_password(PASSWORD,first))
        self.assertFalse(verify_password("wrong",first))
        self.assertFalse(verify_password("x"*300,password_record("invalid-password-input")))
        self.assertNotIn(PASSWORD,json.dumps(self.store.all("members")))
        self.assertNotIn("password",self.owner)
        with self.assertRaises(ValueError):password_record("short")

    def test_last_owner_and_account_revision_revoke_sessions(self):
        token,_=self.auth.login("owner",PASSWORD,"127.0.0.1")
        cookie="rivet_session="+token
        self.assertIsNotNone(self.auth.resolve(cookie))
        with self.assertRaisesRegex(ValueError,"one active"):
            self.auth.change_member(self.owner["id"],{"role":"viewer"})
        other=self.auth.provision("other-owner","Second owner",PASSWORD,"owner")
        self.auth.change_member(self.owner["id"],{"role":"reviewer"})
        self.assertIsNone(self.auth.resolve(cookie))
        self.assertEqual(self.store.all("sessions"),[])
        self.auth.change_member(self.owner["id"],{"disabled":True})
        self.auth.provision("owner","Fixture owner",PASSWORD,"reviewer")
        self.assertTrue(self.store.get("members",self.owner["id"])["disabled"])

    def test_absolute_idle_expiration_restart_and_logout(self):
        token,_=self.auth.login("owner",PASSWORD,"127.0.0.1")
        self.assertNotIn(token,json.dumps(self.store.all("sessions")))
        self.assertIsNotNone(Auth(self.store,True).resolve("rivet_session="+token))
        with patch("rivet.auth.time.time",return_value=time.time()+IDLE_SECONDS+1):
            self.assertIsNone(self.auth.resolve("rivet_session="+token))
        token,_=self.auth.login("owner",PASSWORD,"127.0.0.1")
        record=self.store.get("sessions",digest(token))
        self.store.update("sessions",record["id"],expires=int(time.time())-1)
        self.assertIsNone(self.auth.resolve("rivet_session="+token))
        token,_=self.auth.login("owner",PASSWORD,"127.0.0.1")
        identity=self.auth.resolve("rivet_session="+token)
        self.auth.logout(identity)
        self.assertIsNone(self.auth.resolve("rivet_session="+token))

    def test_login_throttle_is_persisted_and_failure_messages_do_not_enumerate(self):
        failures=[]
        for name in ["owner","unknown"]:
            with self.assertRaises(ValueError) as failed:self.auth.login(name,"wrong","127.0.0.1")
            failures.append(str(failed.exception))
        self.assertEqual(failures[0],failures[1])
        self.assertEqual(len([e for e in self.store.all("events") if e["action"]=="auth.login_failed"]),2)
        for _ in range(7):
            with self.assertRaises(ValueError):self.auth.login("owner","wrong","127.0.0.1")
        with self.assertRaises(ValueError):Auth(self.store,True).login("owner",PASSWORD,"127.0.0.1")
        with patch("rivet.auth.time.time",return_value=time.time()+901):
            token,_=self.auth.login("owner",PASSWORD,"127.0.0.1")
            self.assertTrue(token)


class TeamHttpCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp=tempfile.TemporaryDirectory(prefix="rivet-team-http-")
        cls.root=Path(cls.temp.name)
        cls.engine=Engine(Store(cls.root/"db"),ROOT)
        shutil.copytree(ROOT/"examples"/"atlas-api",cls.root/"checkout",ignore=shutil.ignore_patterns("__pycache__"))
        cls.repo=cls.engine.add_repo({"path":str(cls.root/"checkout")})
        cls.fixture_run=cls.engine.start_scan(cls.repo["id"],cloud=False,synchronous=True)
        cls.finding=cls.engine.findings(cls.fixture_run["id"])[0]
        auth=Auth(cls.engine.store)
        cls.members={role:auth.provision(role,"Fixture "+role,PASSWORD,role) for role in ["owner","maintainer","reviewer","viewer"]}
        cls.server=Server(("127.0.0.1",0),cls.engine,team=True)
        cls.thread=threading.Thread(target=cls.server.serve_forever,daemon=True);cls.thread.start()
        cls.url=f"http://127.0.0.1:{cls.server.server_port}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown();cls.server.server_close();cls.thread.join();cls.temp.cleanup()

    def client(self,role=None):
        jar=http.cookiejar.CookieJar();opener=urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))
        if role:
            result,headers=self.request(opener,"/api/auth/login",{"username":role,"password":PASSWORD})
            self.assertTrue(result["ok"])
            self.assertIn("HttpOnly",headers["Set-Cookie"])
            self.assertIn("SameSite=Strict",headers["Set-Cookie"])
            boot,_=self.request(opener,"/api/bootstrap")
            return opener,boot["token"]
        return opener,None

    def request(self,opener,path,data=None,token=None,headers=None):
        h={"Origin":self.url,**(headers or {})}
        raw=None
        if data is not None:
            raw=json.dumps(data).encode();h["Content-Type"]="application/json"
            if token:h["X-Rivet-Token"]=token
        with opener.open(urllib.request.Request(self.url+path,raw,h),timeout=10) as response:
            return json.load(response),response.headers

    def test_no_unauthenticated_workspace_or_source_access(self):
        client,_=self.client()
        for path in ["/api/bootstrap","/api/runs/"+self.fixture_run["id"],"/api/findings/"+self.finding["id"]+"/source","/api/team"]:
            with self.assertRaises(urllib.error.HTTPError) as failure:self.request(client,path)
            self.assertEqual(failure.exception.code,401)
        state,_=self.request(client,"/api/auth/state")
        self.assertTrue(state["enabled"])
        self.assertIsNone(state["user"])

    def test_read_only_role_and_csrf_are_enforced_server_side(self):
        client,token=self.client("viewer")
        data,_=self.request(client,"/api/runs/"+self.fixture_run["id"])
        self.assertEqual(data["run"]["id"],self.fixture_run["id"])
        for path,data in [("/api/settings",{}),("/api/repositories",{}),("/api/evaluations",{}),("/api/findings/"+self.finding["id"]+"/feedback",{"action":"dismiss","reason":"fixture"})]:
            with self.assertRaises(urllib.error.HTTPError) as failure:self.request(client,path,data,token)
            self.assertEqual(failure.exception.code,403)
        maintainer,csrf=self.client("maintainer")
        with self.assertRaises(urllib.error.HTTPError) as failure:self.request(maintainer,"/api/patches/missing/apply",{},self.server.token)
        self.assertEqual(failure.exception.code,403)
        with self.assertRaises(urllib.error.HTTPError) as failure:self.request(maintainer,"/api/settings",{},csrf)
        self.assertEqual(failure.exception.code,403)
        with self.assertRaises(urllib.error.HTTPError) as failure:self.request(maintainer,"/api/team")
        self.assertEqual(failure.exception.code,403)

    def test_reviewer_feedback_shared_and_actor_attributed(self):
        client,token=self.client("reviewer")
        result,_=self.request(client,"/api/findings/"+self.finding["id"]+"/feedback",{"action":"dismiss","reason":"Known fixture"},token)
        self.assertEqual(result["feedbackAuthor"]["id"],self.members["reviewer"]["id"])
        viewer,_=self.client("viewer")
        result,_=self.request(viewer,"/api/runs/"+self.fixture_run["id"])
        self.assertEqual(next(f for f in result["findings"] if f["id"]==self.finding["id"])["status"],"dismissed")
        event=next(e for e in self.engine.store.all("events") if e["action"]=="finding.feedback")
        self.assertEqual(event["actor"]["role"],"reviewer")

    def test_workflow_writes_require_owner_including_publication_preview(self):
        for role in ["viewer","reviewer","maintainer"]:
            client,token=self.client(role)
            for path in ["/api/schedules","/api/schedules/missing/run","/api/context","/api/runner/test",
                         "/api/groups","/api/groups/missing/check","/api/groups/missing/baseline",
                         "/api/adversarial/profiles","/api/adversarial/preview","/api/adversarial/runs","/api/adversarial/runs/missing/cancel",
                         "/api/runs/missing/advisories",
                         "/api/patches/missing/publication-preview","/api/patches/missing/publish","/api/patches/missing/reproduction"]:
                with self.subTest(role=role,path=path),self.assertRaises(urllib.error.HTTPError) as failure:
                    self.request(client,path,{},token)
                self.assertEqual(failure.exception.code,403)

    def test_owner_admin_metadata_no_password_or_session_values_and_logout(self):
        client,token=self.client("owner")
        team,_=self.request(client,"/api/team")
        self.assertEqual(len(team["members"]),4)
        self.assertNotIn(PASSWORD,json.dumps(team))
        self.assertFalse(any("password" in m for m in team["members"]))
        self.request(client,"/api/auth/logout",{},token)
        with self.assertRaises(urllib.error.HTTPError) as failure:self.request(client,"/api/bootstrap")
        self.assertEqual(failure.exception.code,401)

    def test_cross_origin_login_and_mutation_refused(self):
        client,_=self.client()
        with self.assertRaises(urllib.error.HTTPError) as failure:self.request(client,"/api/auth/login",{"username":"owner","password":PASSWORD},headers={"Origin":"https://attacker.example"})
        self.assertEqual(failure.exception.code,403)

    def test_public_origin_adds_secure_cookie_and_per_session_csrf_cannot_be_reused(self):
        client,_=self.client()
        with patch.object(self.server,"public_origin","https://rivet.example"):
            result,headers=self.request(client,"/api/auth/login",{"username":"owner","password":PASSWORD},headers={"Host":"rivet.example","Origin":"https://rivet.example"})
            self.assertTrue(result["ok"])
            self.assertIn("; Secure",headers["Set-Cookie"])
            self.assertTrue(headers["Set-Cookie"].startswith("__Host-rivet_session="))
            self.assertIn("max-age=31536000",headers["Strict-Transport-Security"])
            public_cookie=headers["Set-Cookie"].split(";",1)[0]
            request_headers={"Host":"rivet.example","Origin":"https://rivet.example","Cookie":public_cookie}
            data,_=self.request(client,"/api/bootstrap",headers=request_headers)
            self.assertEqual(data["auth"]["user"]["role"],"owner")
            with self.assertRaises(urllib.error.HTTPError) as rejected:
                self.request(client,"/api/bootstrap",headers={**request_headers,"Cookie":public_cookie.replace("__Host-rivet_session=","rivet_session=")})
            self.assertEqual(rejected.exception.code,401)
        viewer,viewer_csrf=self.client("viewer")
        reviewer,_=self.client("reviewer")
        with self.assertRaises(urllib.error.HTTPError) as failure:
            self.request(reviewer,"/api/findings/"+self.finding["id"]+"/feedback",{"action":"restore","reason":"fixture"},viewer_csrf)
        self.assertEqual(failure.exception.code,403)

    def test_async_scan_preserves_initiating_actor(self):
        actor=self.members["reviewer"]
        with self.engine.store.as_actor(actor):
            result=self.engine.start_scan(self.repo["id"],cloud=False)
        deadline=time.time()+6
        while time.time()<deadline:
            run=self.engine.store.get("runs",result["id"])
            if run["status"]=="completed":break
            time.sleep(.03)
        event=next(e for e in self.engine.store.all("events") if e["action"]=="scan.completed" and e["runId"]==result["id"])
        self.assertEqual(event["actor"]["id"],actor["id"])

    def test_failed_audit_cannot_publish_a_completed_scan_or_repo_pointer(self):
        previous=self.engine.repository(self.repo["id"])["latestRun"]
        original=self.engine.store.event
        def fail_completion(action,**details):
            if action=="scan.completed":raise ValueError("Fixture audit write failure")
            return original(action,**details)
        with patch.object(self.engine.store,"event",side_effect=fail_completion):
            result=self.engine.start_scan(self.repo["id"],cloud=False,synchronous=True)
        self.assertEqual(result["status"],"failed")
        self.assertEqual(self.engine.repository(self.repo["id"])["latestRun"],previous)
        self.assertFalse(any(e.get("runId")==result["id"] and e["action"]=="scan.completed" for e in self.engine.store.all("events")))


class StorageMigrationCase(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(prefix="rivet-migration-");self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name);self.source=Store(self.root/"source");self.target=Store(self.root/"target")

    def test_nested_transaction_rolls_back_and_insert_claim_is_atomic(self):
        with self.assertRaises(RuntimeError):
            with self.source.atomic():
                self.source.put("test",{"id":"one","text":"data"})
                self.source.update("test","one",text="changed")
                raise RuntimeError("rollback")
        self.assertEqual(self.source.all("test"),[])
        self.assertTrue(self.source.insert("test",{"id":"one"}))
        self.assertFalse(self.source.insert("test",{"id":"one","other":1}))

    def test_dry_run_commit_exclusions_verify_and_reverse_round_trip(self):
        self.source.put("repos",{"id":"repo","name":"Fixture","path":"C:/fixture"})
        self.source.put("findings",{"id":"issue","evidence":"opaque source"})
        for kind in ["secrets","sessions","login_attempts"]:self.source.put(kind,{"id":"private","dummy":"do not migrate"})
        dry=migrate(self.source,self.target)
        self.assertTrue(dry["verified"]);self.assertFalse(dry["committed"])
        self.assertEqual(self.target.export_records(),[])
        done=migrate(self.source,self.target,commit=True)
        self.assertTrue(done["committed"])
        self.assertEqual(done["records"],2)
        for kind in ["secrets","sessions","login_attempts"]:self.assertEqual(self.target.all(kind),[])
        self.assertTrue(migrate(self.source,self.target,verify_only=True)["verified"])
        reverse=Store(self.root/"reverse")
        migrate(self.target,reverse,commit=True)
        self.assertEqual(reverse.all("findings"),self.source.all("findings"))
        with self.assertRaises(ValueError):migrate(self.source,self.target,commit=True)
        self.target.update("repos","repo",name="Changed")
        with self.assertRaises(ValueError):migrate(self.source,self.target,verify_only=True)

    def test_migration_fault_rolls_back_without_touching_source(self):
        self.source.put("a",{"id":"one"});self.source.put("b",{"id":"two"})
        original=self.target.put
        def fail(kind,record):
            if kind=="b":raise RuntimeError("fixture fault")
            return original(kind,record)
        with patch.object(self.target,"put",side_effect=fail),self.assertRaises(RuntimeError):migrate(self.source,self.target,commit=True)
        self.assertEqual(self.target.export_records(),[])
        self.assertEqual(len(self.source.export_records()),2)

    def test_remote_snapshots_share_feedback_scope_and_actor(self):
        engine=Engine(self.source,ROOT)
        repos=[]
        for number in range(2):
            root=self.root/str(number);root.mkdir();(root/"a.py").write_text("eval(user)\n")
            repo=engine.add_repo({"path":str(root)})
            repo.update(remote=True,connectionId="same-connection",source={"head":"a"*40})
            engine.store.put("repos",repo);repos.append(repo)
        source={"kind":"pull_request","paths":["a.py"],"head":"a"*40}
        first=engine.start_scan(repos[0]["id"],cloud=False,synchronous=True,source=source)
        finding=engine.findings(first["id"])[0]
        with self.source.as_actor({"id":"reviewer","name":"Fixture","role":"reviewer"}):
            engine.feedback(finding["id"],{"action":"dismiss","reason":"Reviewed fixture"})
        second=engine.start_scan(repos[1]["id"],cloud=False,synchronous=True,source=source)
        finding=engine.findings(second["id"])[0]
        self.assertEqual(finding["status"],"dismissed")
        self.assertEqual(finding["feedbackAuthor"]["id"],"reviewer")

    def test_public_origin_requires_team_and_secure_cookie_policy(self):
        engine=Engine(self.source,ROOT)
        with self.assertRaises(ValueError):Server(("127.0.0.1",0),engine,public_origin="https://rivet.example")
        with self.assertRaises(ValueError):Server(("127.0.0.1",0),engine,team=True,public_origin="http://rivet.example")


class TeamHelperCase(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(prefix="rivet-team-helper-");self.addCleanup(self.temp.cleanup)

    def invoke(self,inputs,tty=True):
        out=io.StringIO()
        with patch("manage_team.load_env"),patch("manage_team.sys.stdin.isatty",return_value=tty),patch("manage_team.getpass.getpass",side_effect=inputs),contextlib.redirect_stdout(out),contextlib.redirect_stderr(out):
            result=manage_team.main(["bootstrap","fixture-owner","--data-dir",self.temp.name])
        return result,out.getvalue()

    def test_hidden_owner_provisioning_no_password_output_and_no_overwrite(self):
        result,output=self.invoke([PASSWORD,PASSWORD])
        self.assertEqual(result,0)
        self.assertNotIn(PASSWORD,output)
        store=Store(self.temp.name)
        self.assertNotIn(PASSWORD,json.dumps(store.all("members")))
        self.assertEqual(store.all("members")[0]["role"],"owner")
        result,_=self.invoke([])
        self.assertEqual(result,1)

    def test_mismatch_and_echo_fallback_do_not_create_account(self):
        result,_=self.invoke([PASSWORD,"mismatch"])
        self.assertEqual(result,1)
        self.assertEqual(Store(self.temp.name).all("members"),[])
        def echoed(_):warnings.warn("No secure input",getpass.GetPassWarning)
        result,_=self.invoke(echoed)
        self.assertEqual(result,1)
        self.assertEqual(Store(self.temp.name).all("members"),[])

    def test_noninteractive_password_input_is_refused(self):
        with self.assertRaises(SystemExit):self.invoke([],False)


if __name__=="__main__":unittest.main()
