"""Opt-in remote execution protocol and rootless Docker worker. No local fallback."""
import json
import os
import re
import sys
import threading
import urllib.error
import urllib.request
from pathlib import Path
from urllib.parse import urlsplit

from .inspection import MAX_FILES, MAX_FILE, MAX_TOTAL, SOURCE_EXT, digest
from .integrations import safe_source_path
from .providers import NoRedirect, redact
from .storage import uid
from .verification import execute

PROTOCOL="rivet-sandbox/1"
MEMORY=268_435_456
IMAGE=re.compile(r"(?:[a-zA-Z0-9./:_-]+@)?sha256:[a-f0-9]{64}\Z")
ISOLATION_FIELDS={"uid","pid","seccomp","capEff","noNewPrivileges","rootReadonly","interfaces","memoryMax","pidsMax","cpuQuota","cpuPeriod","workBytes"}


def bundle(files,argv,identifier=None):
    value={"protocol":PROTOCOL,"id":identifier or uid("sandbox"),"files":files,"argv":argv}
    validate_bundle(value)
    return value


def validate_bundle(value):
    if not isinstance(value,dict) or set(value)!={"protocol","id","files","argv"} or value["protocol"]!=PROTOCOL:
        raise ValueError("Invalid sandbox protocol envelope")
    if not isinstance(value["id"],str) or not re.fullmatch(r"sandbox_[a-f0-9]{12}",value["id"]):raise ValueError("Invalid sandbox request identifier")
    files,argv=value["files"],value["argv"]
    if not isinstance(files,dict) or not 1<=len(files)<=MAX_FILES:raise ValueError("Sandbox source file limit exceeded")
    total=0
    for path,source in files.items():
        if not safe_source_path(path) or Path(path).suffix not in SOURCE_EXT or not isinstance(source,str) or "\0" in source:
            raise ValueError("Sandbox bundle contains unsupported source")
        size=len(source.encode());total+=size
        if size>MAX_FILE or total>MAX_TOTAL:raise ValueError("Sandbox source byte budget exceeded")
    if len({p.casefold() for p in files})!=len(files):raise ValueError("Sandbox paths collide")
    if not isinstance(argv,list) or not 1<=len(argv)<=30 or any(not isinstance(a,str) or not a or len(a)>300 or "\0" in a for a in argv):
        raise ValueError("Sandbox command must be a bounded argument array")
    return digest(json.dumps(value,sort_keys=True))


def validate_isolation(value):
    try:
        numeric=ISOLATION_FIELDS-{"rootReadonly","interfaces"}
        okay=(all(type(value[k]) is int for k in numeric) and value["uid"]==65532 and value["pid"]==1 and value["seccomp"]==2 and value["capEff"]==0 and value["noNewPrivileges"]==1 and value["rootReadonly"] is True
              and value["interfaces"]==["lo"] and 0<int(value["memoryMax"])<=MEMORY and 0<int(value["pidsMax"])<=64
              and 0<value["cpuQuota"]/value["cpuPeriod"]<=1 and 0<value["workBytes"]<=33_554_432)
    except (KeyError,TypeError,ValueError,ZeroDivisionError):okay=False
    if not okay:raise ValueError("Worker did not establish the required isolation limits")
    return {k:value[k] for k in ISOLATION_FIELDS}


class Client:
    def __init__(self):
        self.url=os.getenv("RIVET_RUNNER_URL","").rstrip("/")
        self.token=os.getenv("RIVET_RUNNER_TOKEN","")
        parsed=urlsplit(self.url)
        if not self.url or len(self.url)>300 or parsed.scheme!="https" or not parsed.hostname or parsed.username or parsed.password or parsed.path or parsed.query or parsed.fragment:
            raise ValueError("Configure an exact HTTPS RIVET_RUNNER_URL origin on the server")
        if len(self.token)<32 or len(self.token)>4096 or any(c.isspace() for c in self.token):raise ValueError("Configure a private RIVET_RUNNER_TOKEN of at least 32 characters")
        self.opener=urllib.request.build_opener(NoRedirect())

    def request(self,path,payload=None):
        raw=None if payload is None else json.dumps(payload).encode()
        if raw is not None and len(raw)>4_000_000:raise ValueError("Encoded sandbox bundle exceeded 4 MB")
        try:
            request=urllib.request.Request(self.url+path,raw,{"Authorization":"Bearer "+self.token,"Content-Type":"application/json","User-Agent":"Rivet-sandbox/1"})
            with self.opener.open(request,timeout=75) as response:data=response.read(256_001)
            if len(data)>256_000:raise ValueError()
            return json.loads(data)
        except (urllib.error.URLError,OSError,ValueError,TypeError):raise ValueError("Remote runner request failed; check private configuration, isolation health and limits") from None

    def capabilities(self):
        value=self.request("/v1/capabilities")
        if not isinstance(value,dict) or value.get("protocol")!=PROTOCOL or value.get("isolation")!="rootless-docker-cgroupv2" or not isinstance(value.get("image"),str) or not IMAGE.fullmatch(value["image"]):
            raise ValueError("Remote runner has an unsupported isolation contract")
        proof=validate_isolation(value.get("probe",{}))
        return {"protocol":PROTOCOL,"isolation":value["isolation"],"image":value["image"],"probe":proof}

    def run(self,files,argv,source_consent=False,expected_image=None):
        if source_consent is not True:raise ValueError("Explicit source-sharing consent is required for remote execution")
        payload=bundle(files,argv);expected=validate_bundle(payload)
        capabilities=self.capabilities()
        if expected_image is not None and capabilities["image"]!=expected_image:
            raise ValueError("Runner image differs from the operator-reviewed pin")
        value=self.request("/v1/jobs",payload)
        if not isinstance(value,dict) or value.get("protocol")!=PROTOCOL or value.get("id")!=payload["id"] or value.get("bundleHash")!=expected or value.get("image")!=capabilities["image"] or value.get("cleanupComplete") is not True:
            raise ValueError("Remote result identity, image or cleanup did not match the submitted bundle")
        proof=validate_isolation(value.get("probe",{}))
        result=value.get("execution",{})
        if not isinstance(result,dict) or result.get("status") not in ("passed","failed") or result.get("status")=="passed" and (type(result.get("exitCode")) is not int or result["exitCode"]!=0 or result.get("reason") is not None or result.get("cleanupComplete") is not True):
            raise ValueError("Remote execution result is malformed")
        if not {"status","exitCode","reason","durationMs","output","outputTruncated","cleanupComplete"}<=set(result) or result["exitCode"] is not None and type(result["exitCode"]) is not int:
            raise ValueError("Remote execution fields are incomplete")
        if not isinstance(result.get("output"),str) or len(result["output"].encode())>64_000:raise ValueError("Remote output exceeded its bound")
        if result.get("reason") not in (None,"timeout","output_limit","launch_failed") or type(result.get("durationMs")) is not int or not 0<=result["durationMs"]<=75_000 or type(result.get("outputTruncated")) is not bool or type(result.get("cleanupComplete")) is not bool:
            raise ValueError("Remote execution metadata is malformed")
        clean={k:result[k] for k in ["status","exitCode","reason","durationMs","outputTruncated","cleanupComplete"]}
        clean.update(command=argv,output=redact(result["output"].replace(self.token,"[REDACTED]")))
        return {"protocol":PROTOCOL,"id":payload["id"],"bundleHash":expected,"image":capabilities["image"],"probe":proof,
                "cleanupComplete":True,"execution":clean,"runner":"remote-isolated",
                "caveat":"Evidence from a trusted remote worker and reviewed command; container isolation is not a proof of patch correctness."}


class DockerWorker:
    def __init__(self,image,host=None):
        if not isinstance(image,str) or not IMAGE.fullmatch(image):raise ValueError("Pin the runner image to an immutable sha256 digest")
        if host and not re.fullmatch(r"unix:///[-A-Za-z0-9_./]{1,200}",host):raise ValueError("Only an explicitly selected local Unix Docker socket is supported")
        self.image=image;self.prefix=["docker"]+(["--host",host] if host else [])
        self.guard=threading.Lock()
        self.quarantined=False

    def docker(self,args,timeout=10,input_bytes=None):
        return execute(Path.cwd(),self.prefix+args,timeout=timeout,input_bytes=input_bytes,output_limit=256_000,retain_limit=128_000)

    def preflight(self):
        if sys.platform!="linux":raise ValueError("The isolated worker requires a dedicated Linux host with rootless Docker")
        result=self.docker(["info","--format","{{json .}}"])
        try:
            info=json.loads(result["output"])
            security=info.get("SecurityOptions",[])
            okay=result["status"]=="passed" and info.get("OSType")=="linux" and str(info.get("CgroupVersion"))=="2" and any("rootless" in s for s in security) and any("seccomp" in s for s in security)
        except (ValueError,TypeError):okay=False
        if not okay:raise ValueError("Rootless Docker, cgroup v2 and seccomp are required; no host execution fallback exists")
        inspected=self.docker(["image","inspect","--format","{{json .Config}}",self.image])
        try:
            config=json.loads(inspected["output"])
            okay=inspected["status"]=="passed" and not config.get("Volumes") and not any(re.search(r"TOKEN|PASSWORD|SECRET|API_KEY",s.split("=",1)[0],re.I) for s in config.get("Env",[]))
        except (ValueError,TypeError):okay=False
        if not okay:raise ValueError("Runner image must have no implicit volumes or credential-like environment settings")
        stale=self.docker(["ps","--all","--filter","label=org.rivet.sandbox=1","--format","{{.ID}}"])
        if stale["status"]!="passed" or stale["output"].strip():raise ValueError("Unfinished Rivet containers require operator cleanup before admitting jobs")

    def create_args(self,name):
        return ["create","--name",name,"--label=org.rivet.sandbox=1","--pull=never","--network=none","--ipc=none","--cgroupns=private","--read-only","--user=65532:65532",
            "--cap-drop=ALL","--security-opt=no-new-privileges:true","--memory=256m","--memory-swap=256m","--cpus=1","--pids-limit=64",
            "--tmpfs=/work:rw,noexec,nosuid,nodev,size=32m,mode=1777","--tmpfs=/tmp:rw,noexec,nosuid,nodev,size=16m,mode=1777",
            "--ulimit=nofile=128:128","--ulimit=fsize=8388608:8388608","--log-driver=none","--workdir=/work",
            "--env=PYTHONDONTWRITEBYTECODE=1","--env=PYTHONIOENCODING=utf-8","--entrypoint=/usr/local/bin/python","-i",self.image,"-I","/opt/rivet/entry.py"]

    def run(self,payload):
        expected=validate_bundle(payload)
        if self.quarantined:raise ValueError("Worker is quarantined after cleanup failure; operator repair is required")
        if not self.guard.acquire(blocking=False):raise ValueError("Worker is busy; retry explicitly after the active job finishes")
        name="rivet-"+uid("job");attempted=False;removed=False
        try:
            self.preflight()
            attempted=True
            created_result=self.docker(self.create_args(name))
            if created_result["status"]!="passed" or not re.fullmatch(r"[a-f0-9]{64}",created_result["output"].strip()):
                raise ValueError("Cannot create the pinned sandbox image with its required limits")
            started=self.docker(["start","--attach","--interactive",name],timeout=60,input_bytes=json.dumps(payload).encode())
            state=self.docker(["inspect","--format","{{json .State}}",name])
            try:
                entry=json.loads(started["output"]);actual=json.loads(state["output"])
                if started["status"]!="passed" or state["status"]!="passed" or type(actual.get("ExitCode")) is not int or actual["ExitCode"]!=0 or actual.get("Running") is not False or actual.get("OOMKilled") is not False:raise ValueError()
                validate_isolation(entry["probe"])
                result=entry["execution"]
            except (ValueError,KeyError,TypeError):raise ValueError("Sandbox execution or isolation evidence was incomplete") from None
            cleanup=self.docker(["rm","--force",name]);removed=cleanup["status"]=="passed"
            if not removed:raise ValueError("Sandbox cleanup failed; worker needs operator attention")
            return {"protocol":PROTOCOL,"id":payload["id"],"bundleHash":expected,"image":self.image,"probe":entry["probe"],"execution":result,"cleanupComplete":True}
        finally:
            if attempted and not removed:
                try:self.quarantined=self.docker(["rm","--force",name])["status"]!="passed"
                except Exception:self.quarantined=True
            self.guard.release()

    def capabilities(self):
        result=self.run(bundle({"probe.py":"assert True\n"},["{python}","probe.py"]))
        if result["execution"].get("status")!="passed":raise ValueError("The sandbox health probe failed")
        return {"protocol":PROTOCOL,"isolation":"rootless-docker-cgroupv2","image":self.image,"probe":result["probe"]}
