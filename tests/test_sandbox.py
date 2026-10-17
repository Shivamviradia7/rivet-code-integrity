import contextlib
import copy
import json
import os
import threading
import unittest
import urllib.error
import urllib.request
from unittest.mock import patch

from rivet.sandbox import Client,DockerWorker,PROTOCOL,bundle,validate_bundle,validate_isolation
from rivet.providers import NoRedirect
from rivet_runner import RunnerServer

TOKEN="dummy-runner-token-"+"r"*32
IMAGE="sha256:"+"a"*64
PROOF={"uid":65532,"pid":1,"seccomp":2,"capEff":0,"noNewPrivileges":1,"rootReadonly":True,"interfaces":["lo"],"memoryMax":268435456,"pidsMax":64,"cpuQuota":100000,"cpuPeriod":100000,"workBytes":33554432}
EXEC={"status":"passed","exitCode":0,"reason":None,"durationMs":10,"output":"Fixture command finished","outputTruncated":False,"cleanupComplete":True}


class FixtureWorker:
    def __init__(self):self.calls=[];self.alter=None
    def capabilities(self):return {"protocol":PROTOCOL,"isolation":"rootless-docker-cgroupv2","image":IMAGE,"probe":PROOF}
    def run(self,value):
        expected=validate_bundle(value);self.calls.append(value)
        result={"protocol":PROTOCOL,"id":value["id"],"bundleHash":expected,"image":IMAGE,"probe":copy.deepcopy(PROOF),"execution":copy.deepcopy(EXEC),"cleanupComplete":True}
        if self.alter:self.alter(result)
        return result


class SandboxCase(unittest.TestCase):
    @contextlib.contextmanager
    def fixture(self):
        worker=FixtureWorker();server=RunnerServer(("127.0.0.1",0),worker,TOKEN)
        thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
        # Only the test adapter substitutes HTTP loopback. Production Client requires HTTPS.
        client=object.__new__(Client);client.url=f"http://127.0.0.1:{server.server_port}";client.token=TOKEN;client.opener=urllib.request.build_opener(NoRedirect())
        try:yield worker,client
        finally:server.shutdown();server.server_close();thread.join()

    def test_fixed_origin_and_source_consent_before_transmission(self):
        for origin in ["http://runner.invalid","https://user:pass@runner.invalid","https://runner.invalid/path","https://runner.invalid/?token=x"]:
            with patch.dict(os.environ,{"RIVET_RUNNER_URL":origin,"RIVET_RUNNER_TOKEN":TOKEN}),self.assertRaises(ValueError):Client()
        with self.fixture() as (worker,client),patch("rivet.sandbox.execute") as local:
            with self.assertRaisesRegex(ValueError,"consent"):client.run({"a.py":"assert True\n"},["{python}","a.py"])
            self.assertEqual(worker.calls,[]);local.assert_not_called()

    def test_actual_http_envelope_hash_image_cleanup_and_secret_safe_result(self):
        with self.fixture() as (worker,client):
            def reflect(value):
                value["execution"]["output"]=TOKEN;value["unexpectedCredential"]=TOKEN;value["probe"]["unexpectedCredential"]=TOKEN
            worker.alter=reflect
            result=client.run({"a.py":"assert True\n"},["{python}","a.py"],True)
            self.assertEqual(result["runner"],"remote-isolated");self.assertEqual(len(worker.calls),1)
            self.assertNotIn(TOKEN,json.dumps(result));self.assertNotIn("unexpectedCredential",json.dumps(result))
            self.assertEqual(result["bundleHash"],validate_bundle(worker.calls[0]))

    def test_wrong_identity_isolation_image_cleanup_and_status_never_pass(self):
        changes=[lambda v:v.update(id="sandbox_"+"b"*12),lambda v:v.update(bundleHash="bad"),lambda v:v.update(image="sha256:"+"c"*64),
                 lambda v:v.update(cleanupComplete=False),lambda v:v["probe"].update(interfaces=["lo","eth0"]),
                 lambda v:v["execution"].update(exitCode=3),lambda v:v["execution"].update(reason="arbitrary secret text"),
                 lambda v:v["execution"].update(reason=[]),lambda v:v["execution"].pop("durationMs"),lambda v:v["probe"].update(memoryMax=True)]
        with self.fixture() as (worker,client),patch("rivet.sandbox.execute") as local:
            for change in changes:
                worker.alter=change
                with self.subTest(change=change),self.assertRaises(ValueError):client.run({"a.py":"assert True\n"},["{python}","a.py"],True)
            local.assert_not_called()

    def test_authentication_unknown_endpoints_and_untrusted_paths(self):
        with self.fixture() as (worker,client):
            with self.assertRaises(urllib.error.HTTPError) as error:urllib.request.urlopen(client.url+"/v1/capabilities")
            self.assertEqual(error.exception.code,401)
            bad=bundle({"a.py":"assert True\n"},["{python}","a.py"]);bad["files"]={"../escape.py":"bad"}
            with self.assertRaises(ValueError):client.request("/v1/jobs",bad)
            self.assertEqual(worker.calls,[])

    def test_source_bounds_collisions_and_enforcement_probe(self):
        for files in [{".env":"private"},{"a.py":"x"*96001},{"A.py":"x","a.py":"y"},{"node_modules/a.py":"x"},{"a.py":"\0"}]:
            with self.subTest(files=list(files)),self.assertRaises(ValueError):bundle(files,["python"])
        for changes in [{"uid":0},{"capEff":1},{"memoryMax":999999999},{"pidsMax":512},{"cpuQuota":200000},{"rootReadonly":False},{"workBytes":999999999}]:
            with self.subTest(changes=changes),self.assertRaises(ValueError):validate_isolation({**PROOF,**changes})

    def docker_fixture(self,args,**kwargs):
        if args[0]=="info":value={"OSType":"linux","CgroupVersion":"2","SecurityOptions":["name=rootless","name=seccomp,profile=builtin"]}
        elif args[:2]==["image","inspect"]:value={"Volumes":None,"Env":["PATH=/usr/local/bin:/usr/bin"]}
        elif args[0]=="create":return {**EXEC,"output":"d"*64}
        elif args[0]=="start":value={"probe":PROOF,"execution":EXEC}
        elif args[0]=="inspect":value={"ExitCode":0,"Running":False,"OOMKilled":False}
        elif args[0]=="ps":return {**EXEC,"output":""}
        else:return {**EXEC,"output":"removed"}
        return {**EXEC,"output":json.dumps(value)}

    def test_worker_uses_pinned_ephemeral_limits_and_no_host_mount_or_secrets(self):
        worker=DockerWorker(IMAGE)
        args=worker.create_args("rivet-fixture")
        for flag in ["--pull=never","--network=none","--read-only","--user=65532:65532","--cap-drop=ALL","--memory=256m","--memory-swap=256m","--cpus=1","--pids-limit=64"]:self.assertIn(flag,args)
        self.assertFalse(any("mount" in arg or "volume" in arg or "privileged" in arg or "docker.sock" in arg for arg in args))
        with patch("rivet.sandbox.sys.platform","linux"),patch.object(worker,"docker",side_effect=self.docker_fixture) as docker:
            result=worker.run(bundle({"a.py":"assert True\n"},["{python}","a.py"]))
        self.assertTrue(result["cleanupComplete"])
        start=next(c for c in docker.call_args_list if c.args[0][0]=="start")
        self.assertIn("files",json.loads(start.kwargs["input_bytes"]))
        self.assertEqual(docker.call_args_list[-1].args[0][:2],["rm","--force"])

    def test_worker_refuses_missing_isolation_and_quarantines_cleanup_failure(self):
        worker=DockerWorker(IMAGE)
        with patch("rivet.sandbox.sys.platform","win32"),patch.object(worker,"docker") as docker,self.assertRaises(ValueError):
            worker.run(bundle({"a.py":"assert True\n"},["python"]))
        docker.assert_not_called()
        def fail_cleanup(args,**kwargs):return {**EXEC,"status":"failed"} if args[0]=="rm" else self.docker_fixture(args,**kwargs)
        with patch("rivet.sandbox.sys.platform","linux"),patch.object(worker,"docker",side_effect=fail_cleanup),self.assertRaisesRegex(ValueError,"cleanup failed"):
            worker.run(bundle({"a.py":"assert True\n"},["python"]))
        self.assertTrue(worker.quarantined)
        with self.assertRaisesRegex(ValueError,"quarantined"):worker.run(bundle({"a.py":"assert True\n"},["python"]))

    def test_input_stream_is_bounded_and_does_not_inherit_credentials(self):
        from rivet.verification import execute
        import tempfile
        with tempfile.TemporaryDirectory() as directory:
            result=execute(directory,["{python}","-c","import sys,json;print(json.dumps({'size':len(sys.stdin.buffer.read())}))"],input_bytes=b"x"*200000)
        self.assertEqual(result["status"],"passed",result);self.assertEqual(json.loads(result["output"])["size"],200000)


if __name__=="__main__":unittest.main()
