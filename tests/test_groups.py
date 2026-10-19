import contextlib
import copy
import io
import json
import tempfile
import time
import threading
import urllib.request
import urllib.error
import unittest
from pathlib import Path
from unittest.mock import patch

from app import ROOT, Server
from rivet.engine import Engine
from rivet.gates import quality_gate
from rivet.groups import source_path
from rivet.storage import Store
import rivet_groups_ci


class GroupCase(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(prefix="rivet-groups-");self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name);self.store=Store(self.root/"db");self.engine=Engine(self.store,ROOT)
        self.paths=[];self.repos=[]
        for name in ["provider","consumer"]:
            path=self.root/name;path.mkdir();(path/"schema.json").write_text('{"version":1}\n',encoding="utf-8")
            (path/"main.py").write_text('VALUE=1\n',encoding="utf-8")
            self.paths.append(path);self.repos.append(self.engine.add_repo({"path":str(path)}))
        a,b=[r["id"] for r in self.repos]
        self.policy={"name":"Catalog services","members":[a,b],"enforce":True,"maxAgeHours":24,"blockNewEdges":False,
            "security":{"threshold":"high","minConfidence":.8,"blockRules":[]},"boundaries":[],
            "contracts":[{"name":"Catalog schema","provider":{"repoId":a,"path":"schema.json"},"consumers":[{"repoId":b,"path":"schema.json"}]}]}

    def scan(self,index=0,**kwargs):
        run=self.engine.start_scan(self.repos[index]["id"],cloud=False,synchronous=True,**kwargs)
        self.assertEqual(run["status"],"completed",run)
        return run

    def scanned(self):return [self.scan(i) for i in range(2)]

    def save(self,**changes):
        if not hasattr(self,"group"):self.group=self.engine.groups.save({"policy":{**self.policy,**changes},"reason":"Authored policy acceptance"})
        else:self.group=self.engine.groups.save({"id":self.group["id"],"expectedRevision":self.group["revisionId"],"policy":{**self.group["revision"]["policy"],**changes},"reason":"Authored policy revision"})
        return self.group

    def check(self):return self.engine.groups.check(self.group["id"])

    def baseline(self):
        p=self.engine.groups.baseline_preview(self.group["id"])
        return self.engine.groups.baseline(self.group["id"],{"expectedRevision":p["revisionId"],"expectedInputHash":p["inputHash"],"reason":"Reviewed exact resolved edges"})

    def test_immutable_revisions_actor_parent_and_stale_editor(self):
        with self.store.as_actor({"id":"owner","name":"Owner fixture","role":"owner"}):first=self.save()
        old=copy.deepcopy(first["revision"]);second=self.save(name="Catalog v2")
        self.assertEqual(self.store.get("group_revisions",old["id"]),old)
        self.assertEqual(second["revision"]["parentId"],old["id"])
        self.assertEqual(old["actor"]["id"],"owner")
        with self.assertRaisesRegex(ValueError,"reload"):
            self.engine.groups.save({"id":first["id"],"expectedRevision":first["revisionId"],"policy":self.policy,"reason":"Stale editor"})
        self.assertEqual(len(second["history"]),2)

    def test_validation_rejects_unknown_members_remote_paths_and_unbounded_policies(self):
        for path in ["../schema.json","/schema.json","a\\schema.json",".env.json",".data/schema.json","a//b.json","a/./b.json","https://host/schema.json","a.txt"]:
            with self.subTest(path=path),self.assertRaises(ValueError):source_path(path)
        for changes in [{"members":["missing"]},{"members":[self.repos[0]["id"]]*2},{"maxAgeHours":0},{"enforce":"yes"},{"unexpected":True},
            {"security":{"threshold":"high","minConfidence":float('nan'),"blockRules":[]}},{"contracts":[{"name":"bad","provider":{"repoId":"outside","path":"schema.json"},"consumers":[]}]}]:
            with self.subTest(changes=changes),self.assertRaises(ValueError):self.engine.groups.validate({**self.policy,**changes})
        self.store.update("repos",self.repos[0]["id"],remote=True)
        with self.assertRaisesRegex(ValueError,"snapshots"):self.engine.groups.validate(self.policy)

    def test_missing_partial_and_old_model_evidence_never_green(self):
        self.save();self.assertEqual(self.check()["state"],"incomplete")
        runs=self.scanned();self.assertEqual(self.check()["state"],"passed")
        self.store.update("policy_evidence",runs[1]["id"],complete=False)
        self.assertEqual(self.check()["state"],"incomplete")
        self.store.update("policy_evidence",runs[1]["id"],complete=True,analysisPolicyHash="old-model")
        self.assertEqual(self.check()["state"],"incomplete")

    def test_exact_artifact_match_mismatch_missing_and_history(self):
        self.scanned();self.save();good=self.check();self.assertEqual(good["state"],"passed")
        (self.paths[1]/"schema.json").write_text('{"version":2}\n',encoding="utf-8");run=self.scan(1)
        self.assertEqual(quality_gate(run,[])["state"],"failed")
        bad=self.check();self.assertEqual(bad["state"],"failed")
        self.assertTrue(any(c["provider"]["hash"]!=c["consumer"]["hash"] for c in bad["checks"] if "provider" in c))
        (self.paths[1]/"schema.json").unlink();self.scan(1)
        self.assertEqual(self.check()["state"],"incomplete")
        history=self.engine.groups.detail(self.group["id"])["checks"]
        self.assertFalse(next(r for r in history if r["id"]==good["id"])["current"])
        self.assertEqual(self.store.get("group_checks",good["id"])["state"],"passed")

    def test_expired_evidence_and_retained_receipt_freshness(self):
        self.scanned();self.save();self.check()
        with patch("rivet.groups.time.time",return_value=time.time()+25*3600):
            self.assertEqual(self.check()["state"],"incomplete")
            self.assertFalse(self.engine.groups.detail(self.group["id"])["checks"][0]["current"])

    def test_feedback_does_not_waive_central_deterministic_security(self):
        (self.paths[0]/"main.py").write_text('import requests\nrequests.get(url,verify=False,timeout=3)\n',encoding="utf-8")
        runs=self.scanned();self.save()
        f=next(f for f in self.engine.findings(runs[0]["id"]) if f["rule"]=="security.tls-verification")
        self.engine.feedback(f["id"],{"action":"dismiss","reason":"Authored ordinary feedback"})
        self.assertEqual(self.check()["state"],"failed")
        self.scan();self.assertEqual(self.check()["state"],"failed")
        self.save(security={"threshold":"critical","minConfidence":1,"blockRules":["security.tls-verification"]})
        self.assertEqual(self.check()["state"],"failed")

    def test_changed_scope_retains_all_inventoried_policy_candidates(self):
        (self.paths[0]/"unsafe.py").write_text('import requests\nrequests.get(url,verify=False,timeout=3)\n',encoding="utf-8")
        self.scanned();self.save()
        run=self.scan(source={"kind":"pull_request","head":"a"*40,"paths":["main.py"]})
        self.assertFalse(any(f["path"]=="unsafe.py" for f in self.engine.findings(run["id"])))
        self.assertEqual(run["coverage"]["groupPolicies"]["state"],"failed")

    def test_import_boundaries_drift_and_versioned_baselines(self):
        self.scanned();self.save(blockNewEdges=True)
        self.assertEqual(self.check()["state"],"incomplete")
        first=self.baseline();self.assertEqual(self.check()["state"],"passed")
        (self.paths[0]/"main.py").write_text('import helper\n',encoding="utf-8");(self.paths[0]/"helper.py").write_text('VALUE=1\n',encoding="utf-8")
        self.scan();self.assertEqual(self.check()["state"],"failed")
        second=self.baseline();self.assertEqual(second["parentId"],first["id"])
        self.assertEqual(self.check()["state"],"passed")
        self.save(boundaries=[{"repoId":"*","from":"main.py","to":"helper.py","reason":"Reviewed forbidden import"}])
        self.assertEqual(self.check()["state"],"failed")
        self.assertEqual(self.store.get("group_baselines",first["id"]),first)

    def test_baseline_acceptance_binds_preview_and_membership(self):
        self.scanned();self.save();preview=self.engine.groups.baseline_preview(self.group["id"])
        self.scan(1)
        with self.assertRaisesRegex(ValueError,"preview"):
            self.engine.groups.baseline(self.group["id"],{"expectedRevision":preview["revisionId"],"expectedInputHash":preview["inputHash"],"reason":"Stale acceptance"})
        self.baseline();self.save(members=[self.repos[0]["id"]],contracts=[],blockNewEdges=True)
        self.assertEqual(self.check()["state"],"incomplete")

    def test_atomic_policy_check_and_baseline_audit_failures_roll_back(self):
        self.scanned()
        with patch.object(self.store,"event",side_effect=RuntimeError("audit fixture failure")):
            with self.assertRaises(RuntimeError):self.save()
        self.assertEqual(self.store.all("groups"),[]);self.assertEqual(self.store.all("group_revisions"),[])
        self.save()
        with patch.object(self.store,"event",side_effect=RuntimeError("audit fixture failure")):
            with self.assertRaises(RuntimeError):self.check()
            with self.assertRaises(RuntimeError):self.baseline()
        self.assertEqual(self.store.all("group_checks"),[]);self.assertEqual(self.store.all("group_baselines"),[])

    def proposal(self):
        (self.paths[0]/"main.py").write_text('import requests\nrequests.get(url,verify=False,timeout=3)\n',encoding="utf-8")
        run=self.scan();f=next(f for f in self.engine.findings(run["id"]) if f["rule"]=="security.tls-verification")
        return self.engine.patches.create(self.repos[0],f)

    def test_patch_passes_proposed_policy_and_peer_or_revision_changes_block_apply(self):
        self.scanned();self.save();proposed=self.proposal()
        ready=self.engine.patches.verify(self.repos[0],proposed)
        self.assertEqual(ready["status"],"ready",ready["verification"])
        self.assertEqual(ready["verification"]["groupPolicies"]["state"],"passed")
        self.scan(1)
        with self.assertRaisesRegex(ValueError,"Group policy"):self.engine.patches.apply(self.repos[0],ready)
        ready=self.engine.patches.verify(self.repos[0],ready);self.save(name="Policy revision")
        with self.assertRaisesRegex(ValueError,"Group policy"):self.engine.patches.apply(self.repos[0],ready)
        self.assertIn('verify=False',(self.paths[0]/"main.py").read_text())

    def test_patch_cannot_silently_change_declared_contract_artifact(self):
        self.scanned();self.save();proposed=self.proposal()
        body=(self.paths[0]/"main.py").read_text();(self.paths[1]/"main.py").write_text(body,encoding="utf-8");self.scan(1)
        contract={"name":"Exact shared source contract","provider":{"repoId":self.repos[0]["id"],"path":"main.py"},"consumers":[{"repoId":self.repos[1]["id"],"path":"main.py"}]}
        self.save(contracts=[contract],security={"threshold":"critical","minConfidence":1,"blockRules":[]})
        ready=self.engine.patches.verify(self.repos[0],proposed)
        self.assertEqual(ready["status"],"blocked")
        self.assertTrue(any(c["name"].startswith("Contract") and c["state"]=="failed" for c in ready["verification"]["groupPolicies"]["groups"][0]["checks"]))

    def test_policy_created_during_verification_invalidates_receipt(self):
        self.scanned();proposed=self.proposal()
        from rivet.inspection import analyze
        calls=[]
        def change_policy(*args,**kwargs):
            calls.append(1)
            if len(calls)==1:self.save()
            return analyze(*args,**kwargs)
        with patch("rivet.patching.analyze",side_effect=change_policy):
            result=self.engine.patches.verify(self.repos[0],proposed)
        self.assertEqual(result["status"],"blocked")
        self.assertTrue(any(c["name"]=="Stable group policies" for c in result["verification"]["checks"]))

    def test_remote_snapshots_override_mapped_member_and_connection_remap_invalidates(self):
        self.scanned();self.save()
        path=self.root/"remote";path.mkdir();(path/"schema.json").write_text('{"version":99}\n',encoding="utf-8")
        remote=self.engine.add_repo({"path":str(path)})
        self.store.put("connections",{"id":"connection-fixture","policyRepoId":self.repos[0]["id"]})
        remote.update(remote=True,connectionId="connection-fixture");self.store.put("repos",remote)
        before=self.engine.groups.fingerprint(remote)
        run=self.engine.start_scan(remote["id"],cloud=False,synchronous=True,source={"kind":"pull_request","head":"a"*40,"paths":["schema.json"]})
        self.assertEqual(run["coverage"]["groupPolicies"]["state"],"failed",run)
        self.assertEqual(self.check()["state"],"passed")
        self.store.update("connections","connection-fixture",policyRepoId=self.repos[1]["id"])
        self.assertNotEqual(before,self.engine.groups.fingerprint(remote))
        with self.assertRaisesRegex(ValueError,"rescan"):self.engine.groups.require_scan(run)

    def test_group_ci_exit_codes_and_no_source_network_or_provider_access(self):
        self.scanned();self.save()
        output=self.root/"receipt.json"
        with patch("rivet.inspection.inventory",side_effect=AssertionError("No source IO")),patch("rivet.providers.Provider",side_effect=AssertionError("No provider")),contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(rivet_groups_ci.main([self.group["id"],"--data-dir",str(self.store.directory),"--output",str(output)]),0)
        self.assertEqual(json.loads(output.read_text())["state"],"passed")
        (self.paths[1]/"schema.json").write_text('{}');self.scan(1)
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(rivet_groups_ci.main([self.group["id"],"--data-dir",str(self.store.directory)]),1)
            self.assertEqual(rivet_groups_ci.main(["missing","--data-dir",str(self.store.directory)]),2)

    def test_scan_status_receipt_expiry_and_policy_model_identity(self):
        self.scanned();self.save();run=self.scan();self.engine.groups.require_scan(run)
        with patch("rivet.groups.time.time",return_value=time.time()+25*3600):
            with self.assertRaisesRegex(ValueError,"expired"):self.engine.groups.require_scan(run)
        old_hash=self.engine.groups.fingerprint(self.repos[0])
        with patch("rivet.groups.identity",return_value="new-model"):
            self.assertNotEqual(old_hash,self.engine.groups.fingerprint(self.repos[0]))
        with self.assertRaisesRegex(ValueError,"passed receipt"):
            self.engine.groups.require_current(self.repos[0],{"groupPolicyHash":old_hash})

    def test_group_budget_marks_partial_comparisons_incomplete(self):
        runs=self.scanned()
        self.store.update("policy_evidence",runs[0]["id"],edges=[{"source":"main.py","target":"helper.py"}]*4000)
        self.save(boundaries=[{"repoId":"*","from":"main.py","to":"helper.py","reason":"Budget fixture"} for _ in range(30)])
        result=self.check()
        self.assertEqual(result["state"],"incomplete")
        self.assertTrue(any(c["name"]=="Policy budget" for c in result["checks"]))

    def test_actual_http_create_read_check_baseline_and_csrf(self):
        self.scanned();server=Server(("127.0.0.1",0),self.engine)
        thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
        url=f"http://127.0.0.1:{server.server_port}"
        def request(path,data=None,token=None):
            headers={"Origin":url,"Content-Type":"application/json"}
            if token:headers["X-Rivet-Token"]=token
            req=urllib.request.Request(url+"/api/"+path,json.dumps(data).encode() if data is not None else None,headers)
            with urllib.request.urlopen(req,timeout=10) as response:return json.load(response)
        try:
            with self.assertRaises(urllib.error.HTTPError) as denied:request("groups",{"policy":self.policy,"reason":"HTTP fixture"})
            self.assertEqual(denied.exception.code,403)
            token=request("bootstrap")["token"]
            group=request("groups",{"policy":self.policy,"reason":"HTTP fixture"},token)
            self.assertEqual(request("groups/"+group["id"])["revisionId"],group["revisionId"])
            self.assertEqual(request("groups/"+group["id"]+"/check",{},token)["state"],"passed")
            preview=request("groups/"+group["id"]+"/baseline-preview")
            request("groups/"+group["id"]+"/baseline",{"reason":"Reviewed HTTP baseline","expectedRevision":preview["revisionId"],"expectedInputHash":preview["inputHash"]},token)
            self.assertEqual(len(request("groups/"+group["id"])["baselines"]),1)
        finally:server.shutdown();server.server_close();thread.join()
