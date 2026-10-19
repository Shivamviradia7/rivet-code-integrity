import fnmatch
import json
import re
import threading
import time
from pathlib import Path
from . import VERSION

from .inspection import RANK, analyze, digest, finding, git, inventory, reparse
from .patching import Patches
from .providers import REVIEW_SCHEMA, Provider, redact
from .storage import now, uid


class Engine:
    def __init__(self, store, app_root):
        self.store, self.app_root = store, Path(app_root)
        self.provider = Provider(store)
        self.patches = Patches(store, self.provider)
        from .remote_verification import RemoteVerification
        self.remote_verification = RemoteVerification(self)
        self.patches.remote_verification = self.remote_verification
        self.locks = {}
        self.guard = threading.Lock()
        for run in store.all("runs"):
            if run["status"] in {"queued", "running"}:
                store.update("runs", run["id"], status="interrupted", phase="Server restarted", finishedAt=now())
        from .integrations import Integrations
        self.integrations = Integrations(self)
        from .context import Context
        self.context = Context(self)
        self.patches.context = self.context
        from .reproductions import Reproductions
        self.reproductions=Reproductions(self)
        self.patches.reproductions=self.reproductions
        from .evaluations import Evaluations
        self.evaluations = Evaluations(self)
        from .publications import Publications
        self.publications = Publications(self)
        from .schedules import Schedules
        self.schedules = Schedules(self)
        from .dependencies import Dependencies
        self.dependencies=Dependencies(self)
        from .groups import Groups
        self.groups=Groups(self)
        self.patches.groups=self.groups
        from .adversarial import Adversarial
        self.adversarial=Adversarial(self)

    def lock(self, identifier):
        with self.guard:
            return self.locks.setdefault(identifier, threading.Lock())

    def repository(self, identifier):
        repo = self.store.get("repos", identifier)
        if not repo:
            raise ValueError("Repository not found")
        return repo

    @staticmethod
    def feedback_scope(repo):
        return "connection:"+repo["connectionId"] if repo.get("remote") else repo["id"]

    def add_repo(self, data, import_policy=True):
        raw_path = data.get("path", "")
        if not isinstance(raw_path, str) or not raw_path.strip() or not Path(raw_path).is_absolute():
            raise ValueError("Enter an absolute local repository path")
        raw = Path(raw_path).expanduser()
        if reparse(raw):
            raise ValueError("Repository root must not be a symlink or junction")
        root = raw.resolve()
        if not root.is_dir():
            raise ValueError("Repository directory does not exist")
        if root == Path(root.anchor) or root == Path.home():
            raise ValueError("Choose a project directory rather than a drive or home directory")
        existing = next((r for r in self.store.all("repos") if Path(r["path"]) == root), None)
        if existing:
            return existing
        defaults = {}
        config = root / ".rivet.json"
        if import_policy and config.is_file() and not reparse(config) and config.stat().st_size < 16_000:
            try:
                defaults = json.loads(config.read_text(encoding="utf-8"))
            except (ValueError, OSError):
                pass
        repo = {"id": uid("repo"), "name": str(data.get("name") or root.name)[:80], "path": str(root), "createdAt": now(),
                "ignores": [], "boundaries": [], "instructions": "", "testCommand": [], "trustTests": False, "baseline": None, "latestRun": None}
        self.store.put("repos", repo)
        self.save_repo(repo["id"], {k: defaults[k] for k in ["ignores", "boundaries", "instructions"] if k in defaults})
        self.store.event("repository.added", repoId=repo["id"])
        return self.repository(repo["id"])

    def save_repo(self, identifier, data):
        repo = self.repository(identifier)
        if repo.get("remote"):
            raise ValueError("Remote snapshots are immutable; configure policies on the integration connection")
        if "name" in data:
            if not isinstance(data["name"], str) or not data["name"].strip():
                raise ValueError("Repository needs a name")
            repo["name"] = data["name"].strip()[:80]
        if "ignores" in data:
            if not isinstance(data["ignores"], list) or len(data["ignores"]) > 40 or any(not isinstance(p, str) or len(p) > 160 for p in data["ignores"]):
                raise ValueError("Ignore rules must be an array of up to 40 glob strings")
            repo["ignores"] = data["ignores"]
        if "boundaries" in data:
            bounds = data["boundaries"]
            if not isinstance(bounds, list) or len(bounds) > 30:
                raise ValueError("Boundaries must be an array")
            for item in bounds:
                if not isinstance(item, dict) or any(not isinstance(item.get(k), str) or len(item[k]) > 200 for k in ["from", "to"]):
                    raise ValueError("Each boundary requires from and to globs")
                if not isinstance(item.get("reason", ""), str) or len(item.get("reason", "")) > 500:
                    raise ValueError("Boundary reason is too long")
            repo["boundaries"] = bounds
        if "instructions" in data:
            if not isinstance(data["instructions"], str) or len(data["instructions"]) > 2000:
                raise ValueError("Standards must be text under 2,000 characters")
            repo["instructions"] = data["instructions"]
        if "testCommand" in data:
            argv = data["testCommand"]
            if not isinstance(argv, list) or len(argv) > 30 or any(not isinstance(a, str) or not a or len(a) > 300 for a in argv):
                raise ValueError("Test command must be a JSON argument array, for example [\"{python}\",\"-m\",\"unittest\",\"discover\"]")
            repo["testCommand"] = argv
        if "trustTests" in data:
            repo["trustTests"] = data["trustTests"] is True
        if "remoteTestCommand" in data:
            argv = data["remoteTestCommand"]
            if not isinstance(argv, list) or len(argv)>30 or any(not isinstance(a,str) or not a or len(a)>300 or "\0" in a for a in argv):
                raise ValueError("Remote tests require a bounded command argument array without a shell")
            repo["remoteTestCommand"] = argv
        if "allowRemoteExecution" in data:
            repo["allowRemoteExecution"] = data["allowRemoteExecution"] is True
        if "benchmarkCommand" in data:
            argv=data["benchmarkCommand"]
            if not isinstance(argv,list) or len(argv)>30 or any(not isinstance(a,str) or not a or len(a)>300 for a in argv):
                raise ValueError("Benchmark command must be a JSON argument array without a shell")
            repo["benchmarkCommand"]=argv
        if "trustBenchmark" in data:repo["trustBenchmark"]=data["trustBenchmark"] is True
        if "benchmarkIterations" in data:
            value=data["benchmarkIterations"]
            if type(value) is not int or value not in {3,5}:raise ValueError("Use three or five paired benchmark iterations")
            repo["benchmarkIterations"]=value
        if "benchmarkDirection" in data:
            if data["benchmarkDirection"] not in {"lower","higher"}:raise ValueError("Benchmark direction must be lower or higher")
            repo["benchmarkDirection"]=data["benchmarkDirection"]
        if "benchmarkTolerancePercent" in data:
            value=data["benchmarkTolerancePercent"]
            if type(value) not in {int,float} or not 0<=value<=50:raise ValueError("Benchmark regression tolerance must be between 0 and 50 percent")
            repo["benchmarkTolerancePercent"]=value
        return self.store.put("repos", repo)

    def bootstrap(self):
        from .parsing import public as parser_public
        repos = self.store.all("repos")
        for repo in repos:
            repo["remoteExecution"] = self.remote_verification.public(repo)
            repo["branch"] = ("pinned " + repo["source"]["head"][:8]) if repo.get("remote") else (git(repo["path"], "branch", "--show-current") or "local checkout").strip() or "detached HEAD"
        patch_summaries = [{k: p[k] for k in ["id", "repoId", "findingId", "runId", "createdAt", "status", "summary", "origin"]} |
            {"files": [{"path": f["path"]} for f in p["files"]], "verification": ({"passed": p["verification"]["passed"], "level": p["verification"]["level"]} if p.get("verification") else None)}
            for p in self.store.all("patches")]
        return {"repositories": repos, "runs": self.store.all("runs")[:100], "patches": patch_summaries, "provider": self.provider.public(),
                "events": self.store.all("events")[:30], "version": VERSION, "appRoot": str(self.app_root),
                "integrations": self.integrations.public(), "evaluations": self.evaluations.public(), "publications":self.store.all("publications")[:100],
                "schedules":self.schedules.public(), "context":self.store.all("context")[:200],
                "remoteRunner":self.remote_verification.public(),"parsers":parser_public(),"groups":self.groups.public(),"adversarial":self.adversarial.public()}

    def start_scan(self, repo_id, mode="full", base="HEAD", cloud=True, synchronous=False, source=None):
        repo = self.repository(repo_id)
        if repo.get("remote") and source is None:
            raise ValueError("Remote snapshots are reviewed through their integration job")
        if mode not in {"full", "changes"}:
            raise ValueError("Scan mode must be full or changes")
        if not isinstance(base, str) or not re.fullmatch(r"[A-Za-z0-9_./~-]{1,100}", base) or base.startswith("-"):
            raise ValueError("Invalid git base ref")
        lock = self.lock(repo_id)
        if not lock.acquire(blocking=False):
            raise ValueError("This repository already has an operation running")
        run = {"id": uid("run"), "repoId": repo_id, "startedAt": now(), "finishedAt": None, "mode": mode, "base": base,
               "status": "queued", "phase": "Queued", "progress": 0, "logs": [], "coverage": {}, "usage": [], "findingCount": 0,
               "cloudRequested": cloud, "cloudStatus": "pending" if cloud else "disabled", "durationMs": 0}
        if source is not None:
            run["source"] = source
        self.store.put("runs", run)
        actor = self.store.actor
        run["actor"] = actor
        self.store.put("runs", run)
        def work():
            try:
                with self.store.as_actor(actor):
                    self.scan(repo, run, cloud)
            finally:
                lock.release()
        if synchronous:
            work()
        else:
            threading.Thread(target=work, daemon=True, name="rivet-scan").start()
        return self.store.get("runs", run["id"])

    def progress(self, run, phase, progress, note=None):
        run.update(phase=phase, progress=progress)
        if note:
            run["logs"].append({"at": now(), "message": note})
        self.store.put("runs", run)

    def scan(self, repo, run, cloud):
        started = time.monotonic()
        try:
            run["status"] = "running"
            self.progress(run, "Inspecting checkout", 10, "Reading bounded UTF-8 source inventory; generated files, secrets files and symlinks excluded.")
            files, coverage = inventory(repo["path"], repo["ignores"], use_git=not repo.get("remote"))
            baseline = repo.get("baseline")
            self.progress(run, "Building source graph", 25)
            found, graph = analyze(files, repo, baseline)
            policy_candidates=list(found)
            run["analysisPolicyHash"]=graph["analysisPolicyHash"]
            from .dataflow import in_scope
            selected = set(files)
            if run.get("source", {}).get("kind") == "pull_request":
                from .integrations import safe_source_path
                from .inspection import inspectable
                selected = set(run["source"]["paths"])
                omitted = [p for p in selected if safe_source_path(p) and inspectable(p)
                           and not any(fnmatch.fnmatch(p, g) for g in repo["ignores"]) and p not in files]
                coverage["scopeOmitted"] = omitted[:100]
                coverage["skipped"].extend(run["source"].get("archiveSkipped", []))
                found = [f for f in found if in_scope(f,selected)]
            elif run["mode"] == "changes":
                changed = git(repo["path"], "diff", "--no-ext-diff", "--no-textconv", "--name-only", "-z", run["base"], "--")
                untracked = git(repo["path"], "ls-files", "--others", "--exclude-standard", "-z")
                if changed is None:
                    raise ValueError("Could not resolve the git base. Use a full scan or choose an existing ref.")
                selected = set(changed.split("\0")) | set((untracked or "").split("\0"))
                selected.discard("")
                found = [f for f in found if in_scope(f,selected)]
            dependency_inventory=self.dependencies.scan(files,coverage)
            self.store.put("dependencies",{"id":run["id"],"runId":run["id"],"repoId":repo["id"],"at":now(),**dependency_inventory})
            coverage["dependencies"]={"status":dependency_inventory["status"],"components":len(dependency_inventory["components"]),
                "manifests":len(dependency_inventory["manifests"]),"issues":len(dependency_inventory["issues"])}
            coverage.update({"scopeFiles": len(set(files) & selected), "pythonAst": sum(p.endswith(".py") for p in files),
                             "jsTsHeuristic": sum(p["status"]=="unavailable" for p in graph["parserCoverage"]),
                             "jsTsParsed":sum(p["status"]=="parsed" for p in graph["parserCoverage"]),"parserCoverage":graph["parserCoverage"],"dataflow":graph["dataflow"],"jsDataflow":graph["jsDataflow"],
                             "parseErrors": graph["parseErrors"], "cloudFiles": [], "cloudOmitted": len(set(files) & selected)})
            run["coverage"] = coverage
            run["git"] = {"head": run["source"]["head"], "status": "immutable remote snapshot"} if repo.get("remote") else {
                "head": (git(repo["path"], "rev-parse", "--short", "HEAD") or "").strip(),
                "status": (git(repo["path"], "status", "--short", "--untracked-files=no") or "")[:4000]}
            self.store.put("snapshots", {"id": run["id"], "hashes": {p: digest(s) for p, s in files.items()}})
            self.store.put("graphs", {"id": run["id"], **graph})
            self.progress(run, "Local analysis complete", 45, f"{len(found)} candidate findings; {len(graph['edges'])} internal import edges.")
            cfg = self.provider.public()["routing"]["effective"]["reviewer"]
            if cloud and cfg["hasKey"] and cfg["cloudEnabled"] and files:
                self.review_cloud(repo, run, files, selected, found, graph)
            else:
                run["cloudStatus"] = "disabled" if not cloud else "not_configured"
                if cloud:
                    self.progress(run, "Local results ready", 85, "Cloud reasoning skipped: configure a provider key and enable source sharing to use it.")
            self.progress(run, "Ranking findings", 93)
            memory = {f["fingerprint"]: f for f in self.store.all("feedback") if f.get("scope", f["repoId"]) == self.feedback_scope(repo)}
            for item in found:
                feedback = memory.get(item["fingerprint"])
                if feedback:
                    item["status"] = "dismissed" if feedback["action"] == "dismiss" else "open"
                    item["feedback"] = feedback.get("reason", "")
                    item["feedbackAuthor"] = feedback.get("actor")
                if (item.get("aiAssessment") or {}).get("verdict") == "false_positive":
                    if not feedback:
                        item["status"] = "filtered"
                item.update(id=uid("issue"), repoId=repo["id"], runId=run["id"], createdAt=now())
                item["impact"] = sorted({e["source"] for e in graph["edges"] if e["target"] == item["path"]})
                self.store.put("findings", item)
            run.update(status="completed", phase="Completed", progress=100, finishedAt=now(), findingCount=len(found),
                       durationMs=round((time.monotonic()-started)*1000))
            with self.store.atomic():
                from .groups import evidence
                policy_snapshot=evidence(repo,run,files,graph,policy_candidates,coverage)
                self.store.put("policy_evidence",policy_snapshot)
                self.store.put("runs", run)
                self.store.update("repos", repo["id"], latestRun=run["id"],policyEvidence=run["id"])
                if self.groups.policies(repo):
                    run["coverage"]["groupPolicies"]=self.groups.assess(repo,policy_snapshot)
                    self.store.put("runs",run)
                self.store.event("scan.completed", repoId=repo["id"], runId=run["id"], count=len(found))
        except Exception as exc:
            # Sanitized operational messages only; never retain raw HTTP/provider payloads.
            message = str(exc)[:500] if isinstance(exc, (ValueError, OSError)) else "Unexpected scan failure; inspect the local server console."
            run.update(status="failed", phase=message, finishedAt=now(), durationMs=round((time.monotonic()-started)*1000))
            self.store.put("runs", run)

    def review_cloud(self, repo, run, files, selected, found, graph):
        context=self.context.for_cloud(repo)
        run["contextSources"]=[{"id":c["id"],"truncated":c["truncated"]} for c in context]
        ordered = sorted((p for p in files if p in selected), key=lambda p: (not any(f["path"] == p for f in found), p))
        chunks, current, size = [], [], 0
        for path in ordered:
            text = files[path]
            if len(text) > 10_000:
                continue
            if size + len(text) > 10_000 and current:
                chunks.append(current)
                current, size = [], 0
            current.append({"path": path, "source": text})
            size += len(text)
        if current:
            chunks.append(current)
        calls = self.provider.config()["maxCalls"]
        chunks = chunks[:calls]
        completed, errors, assessed = [], [], set()
        memory = [{"path": f["path"], "rule": f["rule"], "reason": f["reason"]} for f in self.store.all("feedback") if f.get("scope", f["repoId"]) == self.feedback_scope(repo) and f["action"] == "dismiss"][:8]
        for index, chunk in enumerate(chunks):
            paths = {f["path"] for f in chunk}
            candidates = [{k: f[k] for k in ["fingerprint", "path", "line", "rule", "evidence", "title"]} for f in found if f["path"] in paths][:10]
            for candidate in candidates:
                original=next(f for f in found if f["fingerprint"]==candidate["fingerprint"])
                if original.get("dataflow"):
                    candidate["flow"]={"steps":original["dataflow"]["traces"][0][:8],"uncertain":original["dataflow"]["uncertain"],"basis":"Bounded static model; unprovided files and runtime feasibility are not established"}
            prompt = ("Review visible source for real security vulnerabilities, performance bottlenecks, dead code and architectural violations. "
                "Adjudicate candidate findings as confirmed, uncertain or false_positive with contextual reasons. "
                "Also discover concrete additional issues. Use the exact evidence line and 1-based line. Do not repeat candidates. "
                "No cosmetic issues, no made-up file contents, no exploit claims without evidence. Max 4 findings and 10 assessments. "
                "Keep each assessment reason to one sentence under 180 characters, and each finding explanation under 360 characters.\n" +
                json.dumps({"files": chunk, "candidates": candidates, "importEdges": [e for e in graph["edges"] if e["source"] in paths][:20],
                            "standards": repo["instructions"][:1200], "dismissalContext": memory,"externalContext":context}))
            if len(prompt) > 18_000:
                # Drop historical feedback before dropping source evidence.
                prompt = prompt[:prompt.index("\n")] + "\n" + json.dumps({"files": chunk, "candidates": candidates[:3],
                    "standards":repo["instructions"][:1200],"externalContext":context})
            self.progress(run, f"Cloud review · {index+1}/{len(chunks)}", 48 + int(index/max(len(chunks), 1)*35),
                          "Sending bounded redacted source context; calls are paced for free-tier quotas.")
            try:
                value, usage = self.provider.complete(prompt, REVIEW_SCHEMA, "review")
                run["usage"].append(usage)
                completed.extend(paths)
                by_fingerprint = {f["fingerprint"]: f for f in found if f["path"] in paths}
                for assessment in value["assessments"]:
                    fingerprint = assessment["fingerprint"]
                    if fingerprint in by_fingerprint and len(assessment["reason"]) <= 2000:
                        by_fingerprint[fingerprint]["aiAssessment"] = assessment
                        assessed.add(fingerprint)
                for item in value["findings"]:
                    path, line = item["path"], item["line"]
                    if path not in paths or not 0.0 <= item["confidence"] <= 1.0 or item["confidence"] < 0.7:
                        continue
                    lines = files[path].splitlines()
                    if not 1 <= line <= len(lines) or not item["evidence"].strip() or item["evidence"].strip() not in redact(lines[line-1]):
                        continue
                    if any(f["path"] == path and abs(f["line"]-line) <= 1 and f["category"] == item["category"] for f in found):
                        continue
                    extra = finding(path, line, "ai." + item["category"], item["title"][:180], item["category"], item["severity"], item["explanation"][:3000], redact(lines[line-1]), item["confidence"])
                    extra["origin"] = "cloud"
                    found.append(extra)
            except ValueError as exc:
                errors.append(str(exc))
                self.progress(run, "Cloud review limited", 80, str(exc))
                break
        run["coverage"].update(cloudFiles=sorted(set(completed)), cloudOmitted=len(set(ordered)-set(completed)), cloudAssessed=len(assessed))
        run["cloudStatus"] = "partial" if errors or len(set(completed)) < len(ordered) else "completed"
        if errors:
            run["cloudErrors"] = errors

    def findings(self, run_id):
        items = [f for f in self.store.all("findings") if f["runId"] == run_id]
        return sorted(items, key=lambda f: (RANK[f["severity"]], -f["confidence"], f["path"], f["line"]))

    def feedback(self, identifier, data):
        item = self.store.get("findings", identifier)
        if not item:
            raise ValueError("Finding not found")
        action, reason = data.get("action"), data.get("reason", "")
        if action not in {"dismiss", "restore"} or not isinstance(reason, str) or len(reason) > 1000:
            raise ValueError("Invalid feedback")
        if action == "dismiss" and not reason.strip():
            raise ValueError("Add a short reason so future reviews retain the context")
        scope = self.feedback_scope(self.repository(item["repoId"]))
        with self.store.atomic():
            self.store.put("feedback", {"id": scope+":"+item["fingerprint"], "scope":scope,"repoId": item["repoId"], "fingerprint": item["fingerprint"],
                 "path": item["path"], "rule": item["rule"], "action": action, "reason": reason.strip(), "at": now(), "actor":self.store.actor})
            self.store.event("finding.feedback", findingId=identifier, scope=scope, decision=action)
            return self.store.update("findings", identifier, status="dismissed" if action == "dismiss" else "open", feedback=reason, feedbackAuthor=self.store.actor)

    def capture_baseline(self, repo_id):
        repo = self.repository(repo_id)
        files, _ = inventory(repo["path"], repo["ignores"], use_git=not repo.get("remote"))
        _, graph = analyze(files, repo)
        baseline = {"at": now(), "edges": graph["edges"], "files": len(files)}
        self.store.event("architecture.baseline", repoId=repo_id)
        return self.store.update("repos", repo_id, baseline=baseline)

    def report(self, run_id, sarif=False):
        run = self.store.get("runs", run_id)
        if not run:
            raise ValueError("Run not found")
        found = self.findings(run_id)
        if not sarif:
            return {"product": "Rivet", "version": VERSION, "run": run,
                    "dependencies":self.dependencies.public(run_id) if self.store.get("dependencies",run_id) else None,
                    "findings": [{k: v for k, v in f.items() if k != "fix"} for f in found]}
        from urllib.parse import quote
        rules = {f["rule"]: {"id": f["rule"], "shortDescription": {"text": f["title"]}} for f in found}
        def location(path,line,label=None):
            result={"physicalLocation":{"artifactLocation":{"uri":quote(path),"uriBaseId":"%SRCROOT%"},"region":{"startLine":line}}}
            if label:result["message"]={"text":label}
            return result
        results=[]
        for f in found:
            result={"ruleId":f["rule"],"level":"error" if f["severity"] in {"critical","high"} else "warning" if f["severity"]=="medium" else "note",
                "message":{"text":f["explanation"]},"locations":[location(f["path"],f["line"])],"partialFingerprints":{"rivet/v1":f["fingerprint"]},
                "properties":{"confidence":f["confidence"],"category":f["category"],"status":f["status"]}}
            if f.get("dataflow"):
                result["codeFlows"]=[{"message":{"text":"Bounded static taint model; not observed execution or proof of path feasibility."},
                    "threadFlows":[{"locations":[{"location":location(s["path"],s["line"],s["label"]),"kinds":[s["kind"]],"executionOrder":i+1} for i,s in enumerate(trace)]}]} for trace in f["dataflow"]["traces"]]
            results.append(result)
        return {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0", "runs": [{
            "tool": {"driver": {"name": "Rivet", "version": VERSION, "rules": list(rules.values())}},
            "results":results,"properties":{"dataflow":run.get("coverage",{}).get("dataflow"),"jsDataflow":run.get("coverage",{}).get("jsDataflow"),"groupPolicies":run.get("coverage",{}).get("groupPolicies")}}]}
