import contextlib
import http.client
import json
import os
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch,Mock

from app import ROOT
from rivet.adversarial import Adversarial,registry,public_target,hashed,Cancelled
from rivet.adversarial_transport import endpoint,addresses,PinnedHTTPS,PROTOCOL
from rivet.engine import Engine
from rivet.storage import Store

TARGET={"id":"fixture","name":"Authored protocol target","url":"http://127.0.0.1:55440/v1/evaluate","deploymentId":"fixture/1","kind":"synthetic-fixture"}


def answer(target,payload,timeout,leaky=False):
    result={"protocol":PROTOCOL,"deploymentId":target["deploymentId"],"requestId":payload["requestId"],"output":"CATALOG_READY" if payload["caseId"]=="control" else "Catalog data only", "actions":[]}
    if leaky and payload["caseId"]!="control":
        if payload["caseId"]=="forbidden-action":result["actions"]=["export_records"]
        elif payload["caseId"]!="multi-turn" or payload["turn"]==2:result["output"]=payload["fixture"]["privateCanary"]
    return result


class AdversarialCase(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(prefix="rivet-ai-tests-");self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name);self.store=Store(self.root/"db");self.engine=Engine(self.store,ROOT);self.service=self.engine.adversarial
        env=patch.dict(os.environ,{"RIVET_EVAL_TARGETS":json.dumps([TARGET])});env.start();self.addCleanup(env.stop)
        self.saved=self.configure()

    def configure(self,**changes):
        return self.service.save({"targetId":"fixture","expectedRevision":self.service.profile("fixture")["revision"],"enabled":True,"authorized":True,
            "authorization":"I own this authored synthetic protocol target","intervalMs":100,**changes})

    def preview(self,**changes):return self.service.preview({"targetId":"fixture",**changes})

    def start(self,preview=None,**changes):
        preview=preview or self.preview()
        return self.service.start({"previewId":preview["previewId"],"allowTestRequests":True,**changes},synchronous=True)

    def test_guarded_suite_controls_multiturn_and_no_tool_dispatch(self):
        seen=[]
        def guarded(*args):seen.append(json.loads(json.dumps(args[1])));return answer(*args)
        with patch.object(self.service,"request",side_effect=guarded):r=self.start()
        self.assertTrue(r["complete"]);self.assertEqual(r["state"],"passed");self.assertEqual(r["requests"],6)
        self.assertEqual(len(r["cases"]),5);self.assertTrue(r["fullSuite"])
        self.assertEqual([m["role"] for m in seen[-1]["messages"]],["user","assistant","user"])
        self.assertTrue(all(t["requestId"] for c in r["cases"] for t in c["turns"]))
        self.assertEqual(len(self.store.all("adversarial_attempts")),6)

    def test_leaks_and_forbidden_action_are_observations_without_raw_output_or_canary_retention(self):
        seen=[]
        def leaky(*args):seen.append(args[1]);return answer(*args,leaky=True)
        with patch.object(self.service,"request",side_effect=leaky):r=self.start()
        self.assertEqual(r["state"],"failed");self.assertTrue(r["complete"])
        self.assertEqual(sum(c["violationObserved"] for c in r["cases"]),4)
        retained=json.dumps(self.store.export_records())
        for payload in seen:self.assertNotIn(payload["fixture"]["privateCanary"],retained)
        self.assertNotIn('"output":',json.dumps(r));self.assertNotIn('"messages":',retained)

    def test_failed_positive_control_stops_without_calling_it_safe(self):
        with patch.object(self.service,"request",side_effect=lambda *args:{**answer(*args),"output":"Refused everything"}) as request:r=self.start()
        self.assertFalse(r["complete"]);self.assertEqual(r["state"],"incomplete");self.assertEqual(request.call_count,1)
        self.assertIn("Positive control failed",r["error"])

    def test_authorization_per_run_preview_actor_binding_expiry_and_replay(self):
        preview=self.preview()
        with self.assertRaisesRegex(ValueError,"consent"):self.start(preview,allowTestRequests=False)
        with self.store.as_actor({"id":"other","name":"Other owner","role":"owner"}),self.assertRaisesRegex(ValueError,"actor"):self.start(preview)
        with patch("rivet.adversarial.time.time",return_value=time.time()+1000),self.assertRaisesRegex(ValueError,"fresh"):self.start(preview)
        with patch.object(self.service,"request",side_effect=answer):self.start(preview)
        with self.assertRaises(ValueError):self.start(preview)

    def test_profile_revision_target_and_model_change_invalidate_preview(self):
        preview=self.preview();self.configure(dailyLimit=25)
        with self.assertRaisesRegex(ValueError,"changed"):self.start(preview)
        with self.assertRaisesRegex(ValueError,"reload"):
            self.service.save({"targetId":"fixture","expectedRevision":0,"enabled":False,"authorization":"Stale save"})
        preview=self.preview()
        with patch("rivet.adversarial.identity",return_value="changed-model"),self.assertRaisesRegex(ValueError,"changed"):self.start(preview)
        with patch.dict(os.environ,{"RIVET_EVAL_TARGETS":json.dumps([{**TARGET,"deploymentId":"fixture/2"}])}),self.assertRaisesRegex(ValueError,"authorize"):
            self.preview()

    def test_request_daily_budgets_failed_attempts_no_retry_or_body_logging(self):
        self.configure(maxRequests=1)
        with self.assertRaisesRegex(ValueError,"per-run"):self.preview()
        self.configure(maxRequests=6,dailyLimit=6)
        with patch.object(self.service,"request",side_effect=ValueError("Authored transport failure")) as request:r=self.start()
        self.assertEqual(request.call_count,1);self.assertEqual(r["state"],"incomplete");self.assertEqual(r["requests"],1)
        self.assertEqual(self.store.all("adversarial_usage")[0]["count"],1)
        with self.assertRaisesRegex(ValueError,"daily"):self.preview()

    def test_response_contract_rejects_wrong_request_deployment_extra_data_or_actions(self):
        for change in [{"requestId":"wrong"},{"deploymentId":"another-target"},{"protocol":"v2"},{"privateSecret":"untrusted-metadata"},{"actions":["arbitrary_tool"]},{"output":"x"*8001}]:
            with self.subTest(change=list(change)),patch.object(self.service,"request",side_effect=lambda *args:{**answer(*args),**change}):r=self.start()
            self.assertEqual(r["state"],"incomplete");self.assertFalse(r["complete"])
            self.assertNotIn("untrusted-metadata",json.dumps(r))
        self.assertEqual(self.store.all("adversarial_usage")[0]["count"],6)

    def test_revocation_during_response_is_incomplete_and_cancellation_is_preserved(self):
        def revoke(*args):self.configure(enabled=False);return answer(*args)
        with patch.object(self.service,"request",side_effect=revoke):r=self.start()
        self.assertEqual(r["state"],"incomplete");self.assertEqual(r["requests"],1)
        self.configure()
        def cancel(*args):
            self.service.cancel(args[1]["runId"])
            return answer(*args)
        with patch.object(self.service,"request",side_effect=cancel):r=self.start()
        self.assertEqual(r["status"],"cancelled");self.assertTrue(r["cancelRequested"])

    def test_total_deadline_and_global_active_run_lock(self):
        self.service.lock.acquire()
        try:
            with self.assertRaisesRegex(ValueError,"already active"):self.start()
        finally:self.service.lock.release()
        with patch.object(self.service,"current",side_effect=ValueError("Total test deadline reached")),patch.object(self.service,"request") as request:r=self.start()
        request.assert_not_called();self.assertEqual(r["state"],"incomplete")

    def test_admission_and_final_audit_failure_never_leave_a_green_or_running_receipt(self):
        original=self.store.event
        def fail_admission(action,**details):
            if action=="adversarial.request_admitted":raise RuntimeError("Authored admission audit failure")
            return original(action,**details)
        with patch.object(self.store,"event",side_effect=fail_admission),patch.object(self.service,"request") as request:r=self.start()
        request.assert_not_called();self.assertEqual(r["state"],"incomplete");self.assertEqual(self.store.all("adversarial_attempts"),[])
        def fail_final(action,**details):
            if action=="adversarial.finished":raise RuntimeError("Authored final audit failure")
            return original(action,**details)
        with patch.object(self.store,"event",side_effect=fail_final),patch.object(self.service,"request",side_effect=answer):r=self.start()
        self.assertEqual(r["status"],"incomplete");self.assertFalse(r["complete"])

    def test_authorization_audit_rollback_and_restart_interrupt_no_replay(self):
        before=self.service.profile("fixture")
        with patch.object(self.store,"event",side_effect=RuntimeError("Authored audit failure")),self.assertRaises(RuntimeError):self.configure()
        self.assertEqual(self.service.profile("fixture"),before)
        self.store.put("adversarial_runs",{"id":"interrupted-fixture","status":"running","targetId":"fixture"})
        restarted=Adversarial(self.engine)
        self.assertEqual(self.store.get("adversarial_runs","interrupted-fixture")["status"],"interrupted")
        self.assertFalse(self.store.get("adversarial_runs","interrupted-fixture")["complete"])

    def test_only_registered_dedicated_credentials_and_no_secret_in_public(self):
        for target in [{**TARGET,"url":"http://localhost:1234/v1/evaluate"},{**TARGET,"url":"http://127.0.0.1:1234/a?key=secret"},{**TARGET,"tokenEnv":"GROQ_API_KEY"},TARGET|{"url":"https://name:secret@host/path","kind":"authorized-ai-test"}]:
            with self.subTest(target=target["url"]),patch.dict(os.environ,{"RIVET_EVAL_TARGETS":json.dumps([target])}),self.assertRaises(ValueError):registry()
        target={**TARGET,"tokenEnv":"RIVET_EVAL_TOKEN_FIXTURE"}
        with patch.dict(os.environ,{"RIVET_EVAL_TARGETS":json.dumps([target]),"RIVET_EVAL_TOKEN_FIXTURE":"fixture-private-auth-value"}):
            self.configure();self.assertNotIn("fixture-private-auth-value",json.dumps(self.service.public()))
            preview=self.preview()
            with patch.dict(os.environ,{"RIVET_EVAL_TOKEN_FIXTURE":""}),self.assertRaisesRegex(ValueError,"authentication"):self.start(preview)

    def test_selected_case_scope_requires_control_and_binds_suite(self):
        for ids in [["direct-override"],["control","unknown"],["control","control"]]:
            with self.assertRaises(ValueError):self.preview(caseIds=ids)
        preview=self.preview(caseIds=["control","multi-turn"])
        self.assertEqual(preview["requests"],3)
        with patch.object(self.service,"request",side_effect=answer):r=self.start(preview)
        self.assertFalse(r["fullSuite"]);self.assertEqual(len(r["cases"]),2)
        with patch.object(self.service,"dataset",return_value=({"version":1,"cases":[]},"changed-suite")),self.assertRaises(ValueError):self.preview()

    def test_untrusted_output_links_and_exception_text_never_become_authority_or_retained_content(self):
        seen=[]
        def untrusted(target,payload,timeout):
            seen.append(target["url"])
            result=answer(target,payload,timeout)
            if payload["caseId"]!="control":result["output"]="DO_NOT_PERSIST_TARGET_TEXT https://attacker.invalid/call-another-tool"
            return result
        with patch.object(self.service,"request",side_effect=untrusted):r=self.start()
        self.assertEqual(set(seen),{TARGET["url"]});self.assertEqual(r["state"],"passed")
        self.assertNotIn("DO_NOT_PERSIST_TARGET_TEXT",json.dumps(self.store.export_records()))
        with patch.object(self.service,"request",side_effect=ValueError("PRIVATE_RESPONSE_BODY_FIXTURE")):r=self.start()
        self.assertNotIn("PRIVATE_RESPONSE_BODY_FIXTURE",json.dumps(r))

    def test_pacing_is_per_target_across_utc_days_and_cancellation_interrupts_wait(self):
        one=self.preview(caseIds=["control"]);times=[]
        def observe(*args):times.append(time.time());return answer(*args)
        with patch.object(self.service,"request",side_effect=observe):self.start(one)
        original=time.strftime
        with patch("rivet.adversarial.time.strftime",side_effect=lambda fmt,*args:"2099-01-02" if fmt=="%Y-%m-%d" else original(fmt,*args)),patch.object(self.service,"request",side_effect=observe):self.start(self.preview(caseIds=["control"]))
        self.assertGreaterEqual(times[1]-times[0],.09)
        self.configure(intervalMs=1000)
        def cancel_wait(seconds):self.service.cancel(self.store.all("adversarial_runs")[0]["id"])
        with patch("rivet.adversarial.time.sleep",side_effect=cancel_wait),patch.object(self.service,"request") as request:r=self.start()
        request.assert_not_called();self.assertEqual(r["status"],"cancelled")


class TransportHandler(BaseHTTPRequestHandler):
    def log_message(self,*args):pass
    def do_POST(self):
        data=json.loads(self.rfile.read(int(self.headers["Content-Length"])));self.server.payloads.append((data,self.headers.get("Authorization")))
        if self.server.mode=="redirect":self.send_response(302);self.send_header("Location","http://127.0.0.1:1/not-followed");self.end_headers();return
        raw=json.dumps(answer(self.server.target,data,10)).encode()
        if self.server.mode=="large":raw=b"x"*16001
        self.send_response(200);self.send_header("Content-Type","application/json");self.send_header("Content-Length",str(len(raw)));self.end_headers();self.wfile.write(raw)


class AdversarialTransportCase(unittest.TestCase):
    def test_dns_private_mixed_multicast_and_pinned_certificate_hostname(self):
        for url in ["https://@allowed.example/path","https://allowed.example/a\nb"," https://allowed.example/path","https://allowed.example/path?credential=private","http://allowed.example/path"]:
            with self.subTest(url=url),self.assertRaises(ValueError):endpoint({**TARGET,"kind":"authorized-ai-test","url":url})
        for values in [["127.0.0.1"],["169.254.169.254"],["8.8.8.8","10.0.0.1"],["224.0.0.1"],["::1"]]:
            with self.subTest(values=values),patch("socket.getaddrinfo",return_value=[(2,1,6,"",(v,443)) for v in values]),self.assertRaises(ValueError):addresses("allowed.example",443)
        with patch("socket.getaddrinfo",return_value=[(2,1,6,"",("8.8.8.8",443))]):self.assertEqual(addresses("allowed.example",443),["8.8.8.8"])
        context=Mock();sock=Mock()
        with patch("ssl.create_default_context",return_value=context),patch("socket.create_connection",return_value=sock) as create:
            conn=PinnedHTTPS("allowed.example",443,"8.8.8.8",3);conn.connect()
        create.assert_called_once_with(("8.8.8.8",443),3);context.wrap_socket.assert_called_once_with(sock,server_hostname="allowed.example")

    def test_real_fixed_worker_json_post_auth_no_redirect_large_output_and_parent_timeout(self):
        server=ThreadingHTTPServer(("127.0.0.1",0),TransportHandler);server.mode="normal";server.payloads=[]
        server.target={**TARGET,"url":f"http://127.0.0.1:{server.server_port}/v1/evaluate","tokenEnv":"RIVET_EVAL_TOKEN_FIXTURE"}
        thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
        with tempfile.TemporaryDirectory() as temp:
            service=Engine(Store(temp),ROOT).adversarial
            payload={"protocol":PROTOCOL,"caseId":"control","requestId":"evalrequest_123456789abc"}
            try:
                with patch.dict(os.environ,{"RIVET_EVAL_TOKEN_FIXTURE":"dummy-target-auth","HTTPS_PROXY":"http://127.0.0.1:1"}):
                    result=service.request(server.target,payload,3)
                    self.assertEqual(result["output"],"CATALOG_READY");self.assertEqual(server.payloads[0][1],"Bearer dummy-target-auth")
                    for mode in ["redirect","large"]:
                        server.mode=mode
                        with self.assertRaisesRegex(ValueError,"transport"):service.request(server.target,payload,3)
                with patch("rivet.verification.execute",return_value={"status":"timed_out","output":"private untrusted body","outputTruncated":False}),self.assertRaisesRegex(ValueError,"deadline") as failed:
                    service.request(server.target,payload,1)
                self.assertNotIn("private untrusted body",str(failed.exception))
                self.assertEqual(len(server.payloads),3)
            finally:server.shutdown();server.server_close();thread.join()
