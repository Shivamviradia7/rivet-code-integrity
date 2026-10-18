"""Pre-build dependency evidence. Never resolve, install or import checkout packages."""
import ast
import json
import re
import time
import tomllib
import urllib.error
import urllib.request
from pathlib import PurePosixPath
from urllib.parse import quote, urlsplit

from .inspection import digest
from .storage import now, uid

MAX_COMPONENTS=300
MAX_IMPORT_NODES=100_000
OSV_URL="https://api.osv.dev/v1/query"
VERSION_RE=r"[A-Za-z0-9][A-Za-z0-9.+!_-]{0,99}"
NAME_RE={"PyPI":r"[A-Za-z0-9][A-Za-z0-9._-]{0,159}","npm":r"(?:@[a-z0-9._-]+/)?[a-z0-9][a-z0-9._-]{0,159}"}


def canonical(ecosystem,name):
    return re.sub(r"[-_.]+","-",name).lower() if ecosystem=="PyPI" else name


def exact_version(ecosystem,value):
    if not isinstance(value,str) or not re.fullmatch(VERSION_RE,value) or not re.match(r"\d",value):return None
    if ecosystem=="npm" and not re.fullmatch(r"\d+\.\d+\.\d+(?:-[A-Za-z0-9.-]+)?(?:\+[A-Za-z0-9.-]+)?",value):return None
    if ecosystem=="PyPI" and not re.fullmatch(r"(?:\d+!)?\d+(?:\.\d+)*(?:[-_.]?(?:a|b|rc|alpha|beta|pre|preview)[-_.]?\d*)?(?:[-_.]?(?:post|rev|r)[-_.]?\d*|-\d+)?(?:[-_.]?dev[-_.]?\d*)?(?:\+[A-Za-z0-9]+(?:[-_.][A-Za-z0-9]+)*)?",value,re.I):return None
    return value


def purl(component):
    kind="pypi" if component["ecosystem"]=="PyPI" else "npm"
    name="/".join(quote(p,safe="") for p in component["name"].split("/"))
    return "pkg:"+kind+"/"+name+("@"+quote(component["version"],safe="") if component["version"] else "")


class Inventory:
    def __init__(self,files,coverage):
        self.files=files;self.components={};self.edges={};self.manifests=[];self.issues=[];self.locations={};self.roots={}
        self.started=time.monotonic();self.source_coverage=coverage

    def issue(self,path,reason):
        if len(self.issues)<80 and {"path":path,"reason":reason} not in self.issues:self.issues.append({"path":path,"reason":reason})

    def add(self,path,eco,name,version,location="",line=1,direct=None,conditional=False):
        if not isinstance(name,str) or not re.fullmatch(NAME_RE[eco],name):
            self.issue(path,"Unsupported or invalid package identity");return None
        name=canonical(eco,name)
        version=exact_version(eco,version)
        key=digest(json.dumps([path,eco,name,version,location]))[:24]
        if key not in self.components:
            if len(self.components)>=MAX_COMPONENTS:self.issue(path,"Component budget exceeded");return None
            self.components[key]={"id":key,"ecosystem":eco,"name":name,"version":version,"path":path,"line":line,
                "location":location,"direct":direct,"conditional":conditional,"provenance":"resolved lock entry" if location else "declared requirement",
                "reachability":{"state":"unknown","imports":[],"reason":"No runtime or vulnerable-symbol reachability proof"}}
        if not version:self.issue(path,"Some requirements have no exact registry version; no resolver was run")
        return key

    def requirement(self,path,text,line=1,conditional=False):
        # Intentionally bounded PEP 508 subset; never inspect URL credentials/options.
        text=re.split(r"\s+#",text,1)[0].strip()
        if not text or text.startswith("#"):return
        if text.startswith(("-r ","--requirement ","-c ","--constraint ")):
            target=text.split(None,1)[1].strip()
            parent=PurePosixPath(path).parent
            candidate=(parent/target).as_posix()
            if ".." in PurePosixPath(target).parts or candidate not in self.files:self.issue(path,"Included requirement/constraint is outside the bounded inventory")
            else:self.issue(path,"Included requirements are inventoried separately; constraint merging is not resolved")
            return
        if text.startswith("-"):
            self.issue(path,"Installer options/editable references are not resolved");return
        match=re.fullmatch(r"([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[A-Za-z0-9_,.-]+\])?\s*(.*)",text)
        if not match:self.issue(path,"Unsupported requirement expression");return
        name,tail=match.groups();spec,_,marker=tail.partition(";")
        spec=re.split(r"\s+--hash(?:=|\s)",spec,1)[0].strip()
        exact=re.fullmatch(r"==\s*("+VERSION_RE+r")",spec)
        self.add(path,"PyPI",name,exact.group(1) if exact else None,line=line,direct=None if PurePosixPath(path).name.startswith("constraints") else True,conditional=bool(conditional or marker or "[" in text))

    def npm(self,path,data):
        if data.get("lockfileVersion") not in {2,3} or not isinstance(data.get("packages"),dict):
            self.issue(path,"Only npm package-lock/shrinkwrap v2/v3 package locations are supported");return
        packages=data["packages"];root=packages.get("",{});locations={};direct_names=set()
        if not isinstance(root,dict):raise ValueError()
        for field in ["dependencies","devDependencies","optionalDependencies"]:
            values=root.get(field,{})
            if not isinstance(values,dict):raise ValueError()
            direct_names.update(values)
        for location,item in packages.items():
            if not location:continue
            if not isinstance(item,dict) or not isinstance(location,str):raise ValueError()
            parts=PurePosixPath(location).parts
            if ".." in parts or location.startswith("/") or "node_modules" not in parts or item.get("link"):
                self.issue(path,"Workspace links/non-registry locations require runtime resolution");continue
            default=location.rsplit("node_modules/",1)[-1]
            name=item.get("name",default)
            version=item.get("version")
            if item.get("resolved","").startswith(("git", "file:","http://")):version=None
            key=self.add(path,"npm",name,version,location,direct=location=="node_modules/"+name and name in direct_names,
                conditional=bool(item.get("optional") or item.get("os") or item.get("cpu")))
            if key:locations[location]=key
        self.locations[path]=locations
        def resolve(location,name):
            current=location
            while True:
                candidate=(current+"/" if current else "")+"node_modules/"+name
                if candidate in locations:return locations[candidate]
                if not current:return None
                current=current.rsplit("/node_modules/",1)[0] if "/node_modules/" in current else ""
        self.roots[path]=[]
        for location,item in packages.items():
            if location and location not in locations:continue
            refs=[]
            for field in ["dependencies","optionalDependencies","peerDependencies"]+(["devDependencies"] if not location else []):
                deps=item.get(field,{})
                if not isinstance(deps,dict):raise ValueError()
                for name in deps:
                    target=resolve(location,name)
                    if target:refs.append(target)
                    else:self.issue(path,"Some dependency edges could not be resolved from lock locations")
            if location:self.edges[locations[location]]=sorted(set(refs))
            else:self.roots[path]=sorted(set(refs))

    def parse(self,path,text):
        name=PurePosixPath(path).name
        self.manifests.append(path)
        try:
            if name in {"package-lock.json","npm-shrinkwrap.json"}:self.npm(path,json.loads(text))
            elif name=="package.json":
                data=json.loads(text)
                siblings=[str(PurePosixPath(path).with_name(n)) for n in ["package-lock.json","npm-shrinkwrap.json"]]
                locked=next((p for p in siblings if p in self.files),None)
                if locked:
                    root=json.loads(self.files[locked]).get("packages",{}).get("",{})
                    for field in ["dependencies","devDependencies","optionalDependencies","peerDependencies"]:
                        if data.get(field,{})!=root.get(field,{}):self.issue(path,"Manifest and lock root declarations differ; regenerate and review the lock")
                    return
                for field in ["dependencies","devDependencies","optionalDependencies","peerDependencies"]:
                    deps=data.get(field,{})
                    if not isinstance(deps,dict):raise ValueError()
                    for package,spec in deps.items():self.add(path,"npm",package,spec if isinstance(spec,str) and re.fullmatch(VERSION_RE,spec) else None,direct=True)
                self.issue(path,"Manifest declarations do not establish the transitive or installed dependency graph")
            elif name.endswith((".txt",".in")):
                text=re.sub(r"\\\r?\n","",text)
                for line,value in enumerate(text.splitlines(),1):self.requirement(path,value,line)
                self.issue(path,"Requirements declarations do not establish transitive dependencies or installation")
            elif name in {"uv.lock","poetry.lock"} or name.startswith("pylock.") and name.endswith(".toml"):
                data=tomllib.loads(text);items=data.get("packages" if name.startswith("pylock.") else "package")
                if not isinstance(items,list):raise ValueError()
                for index,item in enumerate(items):
                    if not isinstance(item,dict):raise ValueError()
                    source=item.get("source",{})
                    registry=(not source or isinstance(source,dict) and bool(source.get("registry")) or isinstance(source,dict) and source.get("type")=="legacy")
                    if any(k in item for k in ["vcs","directory","archive"]):registry=False
                    self.add(path,"PyPI",item.get("name"),item.get("version") if registry else None,"package:"+str(index),conditional=True)
                self.issue(path,"Python lock environments, dependency edges and selected extras are not fully resolved")
            elif name=="pyproject.toml":
                data=tomllib.loads(text);project=data.get("project",{})
                siblings=[str(PurePosixPath(path).with_name(n)) for n in ["uv.lock","poetry.lock","pylock.toml"]]
                if any(p in self.files for p in siblings):return
                for value in project.get("dependencies",[]):self.requirement(path,value)
                for values in project.get("optional-dependencies",{}).values():
                    for value in values:self.requirement(path,value,conditional=True)
                if data.get("tool",{}).get("poetry"):self.issue(path,"Poetry project declarations without a supported lock are not resolved")
                self.issue(path,"Project metadata/build tools and transitive dependency resolution are incomplete")
            else:self.issue(path,"Dependency format is recognized but not supported by this inventory")
        except (ValueError,TypeError,AttributeError,KeyError,RecursionError):self.issue(path,"Malformed or unsupported dependency document; inventory is incomplete")

    def imports(self):
        evidence=[];nodes=0
        from .parsing import scan
        js=scan(self.files)
        for path,text in self.files.items():
            if time.monotonic()-self.started>4:self.issue(path,"Dependency/import analysis time budget exceeded");break
            if path.endswith(".py"):
                try:
                    for node in ast.walk(ast.parse(text)):
                        nodes+=1
                        if nodes>MAX_IMPORT_NODES:self.issue(path,"Import traversal budget exceeded");return evidence
                        if isinstance(node,ast.Import):
                            evidence.extend(("PyPI",a.name.split(".")[0],path,node.lineno,"distribution-name candidate") for a in node.names)
                        elif isinstance(node,ast.ImportFrom) and node.level==0 and node.module:
                            evidence.append(("PyPI",node.module.split(".")[0],path,node.lineno,"distribution-name candidate"))
                except (SyntaxError,RecursionError):self.issue(path,"Python import evidence unavailable for invalid/deep syntax")
            elif path in js:
                if js[path]["status"]!="parsed":self.issue(path,"Native JavaScript/TypeScript imports unavailable or incomplete");continue
                for item in js[path]["imports"]:
                    module=item["module"]
                    if module.startswith((".","/","#","node:")) or ":" in module:continue
                    name="/".join(module.split("/")[:2]) if module.startswith("@") else module.split("/")[0]
                    evidence.append(("npm",name,path,item["line"],"literal package import"))
        return evidence

    def run(self):
        from .inspection import dependency_file
        for path,text in sorted(self.files.items()):
            if dependency_file(path):self.parse(path,text)
        if self.components:
            imports=self.imports()
            for c in self.components.values():
                parent=PurePosixPath(c["path"]).parent
                matches=[{"path":p,"line":line,"basis":basis} for eco,name,p,line,basis in imports
                    if eco==c["ecosystem"] and canonical(eco,name)==c["name"] and PurePosixPath(p).is_relative_to(parent)][:12]
                c["reachability"]={"state":"import-observed" if matches else "unknown","imports":matches,
                    "reason":"Static package/import-name candidate only; version binding, vulnerable function and runtime execution are not established" if matches else "No matching import found; dynamic loading, transitive use and distribution/import naming remain unknown"}
                c["purl"]=purl(c)
        if self.source_coverage.get("skipped"):self.issue("*","Bounded source inventory omitted files; dependency coverage may be incomplete")
        return {"components":list(self.components.values()),"edges":self.edges,"roots":self.roots,"manifests":self.manifests,
            "issues":self.issues,"status":"incomplete" if self.issues else "inventoried" if self.manifests else "not-detected",
            "sourceHash":digest(json.dumps(self.files,sort_keys=True)),"sourceHashes":{p:digest(s) for p,s in self.files.items()},
            "limits":{"components":MAX_COMPONENTS,"importNodes":MAX_IMPORT_NODES,"seconds":4},
            "basis":"Pre-build declarations/locks; not an installed environment or complete reachability analysis"}


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):raise ValueError("OSV redirects are refused")


def fetch(query,timeout=10):
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect())
    request=urllib.request.Request(OSV_URL,data=json.dumps(query).encode(),headers={"Content-Type":"application/json","Accept":"application/json","User-Agent":"Rivet/0.3 dependency-review"})
    try:
        with opener.open(request,timeout=timeout) as response:
            raw=response.read(512_001)
            if len(raw)>512_000:raise ValueError("OSV response exceeds the bounded body limit")
            return json.loads(raw)
    except (OSError,urllib.error.URLError,ValueError) as exc:
        if isinstance(exc,ValueError) and str(exc).startswith("OSV"):raise
        raise ValueError("OSV request failed or returned invalid JSON; no clean result is available") from None


def normalize_advisory(value,component):
    from .providers import redact
    if not isinstance(value,dict) or not isinstance(value.get("id"),str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,159}",value["id"]):raise ValueError("OSV returned an invalid advisory identity")
    fixes=[];matched=False
    affected=value.get("affected",[])
    if not isinstance(affected,list) or len(affected)>100:raise ValueError("OSV affected-package data exceeds limits")
    for item in affected:
        if not isinstance(item,dict):raise ValueError("OSV returned malformed affected-package data")
        package=item.get("package",{})
        if package.get("ecosystem")!=component["ecosystem"] or canonical(component["ecosystem"],str(package.get("name","")))!=component["name"]:continue
        matched=True
        ranges=item.get("ranges",[])
        if not isinstance(ranges,list) or len(ranges)>40:raise ValueError("OSV affected ranges exceed the bounded model")
        for span in ranges:
            if span.get("type") not in {"SEMVER","ECOSYSTEM"}:continue
            events=span.get("events",[])
            if not isinstance(events,list) or len(events)>80:raise ValueError("OSV fixed-event coverage exceeds the bounded model")
            for event in events:
                fixed=event.get("fixed")
                if isinstance(fixed,str) and re.fullmatch(VERSION_RE,fixed):fixes.append(fixed)
    if not matched:raise ValueError("OSV advisory package identity did not match the query")
    links=[]
    for item in value.get("references",[])[:12]:
        link=item.get("url","") if isinstance(item,dict) else ""
        try:parsed=urlsplit(link)
        except ValueError:continue
        if parsed.scheme=="https" and parsed.hostname and not parsed.username and not parsed.password and len(link)<1000 and not any(ord(c)<33 for c in link):links.append(link)
    severity=[]
    for entry in value.get("severity",[])[:4]:
        if isinstance(entry,dict) and isinstance(entry.get("score"),str):severity.append({"type":str(entry.get("type",""))[:40],"score":redact(entry["score"][:200])})
    return {"id":value["id"],"summary":redact(str(value.get("summary") or "Advisory reported by OSV")[:500]),
        "modified":str(value.get("modified",""))[:40],"withdrawn":bool(value.get("withdrawn")),"fixedVersions":sorted(set(fixes)),
        "severity":severity,"references":links,"url":"https://osv.dev/vulnerability/"+quote(value["id"],safe=""),
        "remediation":"Upstream fixed-version events only; applicability, upgrade compatibility and lock regeneration require review and tests"}


class Dependencies:
    def __init__(self,engine):
        self.engine,self.store=engine,engine.store
        for record in self.store.all("advisory-reviews"):
            if record["status"]=="running":self.store.update("advisory-reviews",record["id"],status="interrupted",gate="incomplete")

    def scan(self,files,coverage):return Inventory(files,coverage).run()

    def record(self,run_id):
        record=self.store.get("dependencies",run_id)
        if not record:raise ValueError("This run has no dependency inventory; run a fresh analysis")
        return record

    def public(self,run_id):
        record=self.record(run_id)
        return {k:v for k,v in record.items() if k!="sourceHashes"} | {"advisories":[r for r in self.store.all("advisory-reviews") if r["runId"]==run_id][:20]}

    def review(self,run_id,data):
        if data.get("consent") is not True:raise ValueError("Select exact package coordinates and explicitly consent to sending them to api.osv.dev")
        run=self.store.get("runs",run_id)
        if not run or run["status"]!="completed":raise ValueError("Wait for a completed analysis")
        record=self.record(run_id);ids=data.get("componentIds")
        if len([r for r in self.store.all("advisory-reviews") if r["runId"]==run_id])>=20:raise ValueError("This run has twenty retained reviews; start a fresh analysis")
        if not isinstance(ids,list) or not 1<=len(ids)<=20 or any(not isinstance(i,str) for i in ids) or len(set(ids))!=len(ids):raise ValueError("Select one to twenty unique exact components")
        components=[c for c in record["components"] if c["id"] in ids]
        if len(components)!=len(ids) or any(not c["version"] for c in components):raise ValueError("Only exact inventoried versions can be queried")
        result={"id":uid("advisories"),"runId":run_id,"repoId":run["repoId"],"at":now(),"sourceHash":record["sourceHash"],
            "actor":self.store.actor,"service":OSV_URL,"requests":0,"status":"running","results":[]}
        with self.store.atomic():
            self.store.put("advisory-reviews",result)
            self.store.update("runs",run_id,coverage={**run.get("coverage",{}),"advisories":{"reviewId":result["id"],"state":"running"}})
            self.store.event("dependencies.advisories-started",runId=run_id,reviewId=result["id"],components=len(components))
        started=time.monotonic();cache={}
        for component in components:
            key=(component["ecosystem"],component["name"],component["version"])
            item={"componentId":component["id"],"name":component["name"],"ecosystem":component["ecosystem"],"version":component["version"],"status":"complete","advisories":[],"error":None}
            if key in cache:
                result["results"].append({**cache[key],"componentId":component["id"]});continue
            token=None;seen=set();advisories={}
            try:
                for page in range(3):
                    remaining=60-(time.monotonic()-started)
                    if remaining<=0 or result["requests"]>=40:raise ValueError("OSV review request/time budget exceeded")
                    query={"package":{"ecosystem":key[0],"name":key[1]},"version":key[2]}
                    if token:query["page_token"]=token
                    result["requests"]+=1
                    self.store.put("advisory-reviews",result)
                    value=fetch(query,timeout=min(10,remaining))
                    if not isinstance(value,dict) or set(value)-{"vulns","next_page_token"}:raise ValueError("OSV returned an unexpected query response")
                    vulns=value.get("vulns",[])
                    if not isinstance(vulns,list) or len(vulns)>100:raise ValueError("OSV advisory count exceeds the per-page limit")
                    for raw in vulns:
                        advisory=normalize_advisory(raw,component)
                        advisories[advisory["id"]]=advisory
                    if len(advisories)>100:raise ValueError("OSV advisory budget exceeded")
                    token=value.get("next_page_token")
                    if not token:break
                    if not isinstance(token,str) or len(token)>4000 or token in seen:raise ValueError("OSV pagination token is invalid or repeated")
                    seen.add(token)
                if token:raise ValueError("OSV pagination budget exceeded; additional advisories are unknown")
            except (ValueError,TypeError,AttributeError) as exc:
                item.update(status="incomplete",error=str(exc)[:300] if isinstance(exc,ValueError) else "OSV returned malformed advisory data")
            item["advisories"]=list(advisories.values());cache[key]=item;result["results"].append(item)
        result["status"]="complete" if all(i["status"]=="complete" for i in result["results"]) else "incomplete"
        result["scopeComplete"]=len(components)==len(record["components"]) and all(c["version"] for c in record["components"])
        result["gate"]="incomplete" if result["status"]!="complete" or not result["scopeComplete"] or record["issues"] else "failed" if any(not a["withdrawn"] for i in result["results"] for a in i["advisories"]) else "passed"
        result["durationMs"]=round((time.monotonic()-started)*1000)
        with self.store.atomic():
            self.store.put("advisory-reviews",result)
            coverage=run.get("coverage",{})
            coverage["advisories"]={"reviewId":result["id"],"state":result["gate"],"selected":len(components),"components":len(record["components"]),
                "basis":"All returned non-withdrawn advisories require review; no severity or exploitability inference"}
            self.store.update("runs",run_id,coverage=coverage)
            self.store.event("dependencies.advisories-reviewed",runId=run_id,reviewId=result["id"],status=result["status"],requests=result["requests"])
        return result

    def sbom(self,run_id):
        record=self.record(run_id);root="rivet-snapshot:"+record["sourceHash"]
        components=[]
        for c in record["components"]:
            component={"type":"library","bom-ref":c["id"],"name":c["name"],"purl":c["purl"],
                "properties":[{"name":"rivet:manifest","value":c["path"]},{"name":"rivet:location","value":c["location"]},
                    {"name":"rivet:reachability","value":c["reachability"]["state"]},{"name":"rivet:provenance","value":c["provenance"]}]}
            if c["version"]:component["version"]=c["version"]
            components.append(component)
        roots=sorted({key for values in record["roots"].values() for key in values}|{c["id"] for c in record["components"] if c["direct"] is True})
        return {"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"metadata":{"timestamp":now(),
            "component":{"type":"application","bom-ref":root,"name":"Rivet pre-build snapshot"},
            "properties":[{"name":"rivet:sourceHash","value":record["sourceHash"]},{"name":"rivet:coverage","value":record["status"]},
                {"name":"rivet:scope","value":record["basis"]}]},"components":components,
            "dependencies":[{"ref":root,"dependsOn":roots}]+[{"ref":key,"dependsOn":targets} for key,targets in record["edges"].items()],
            "compositions":[{"aggregate":"incomplete","assemblies":[root]}]}
