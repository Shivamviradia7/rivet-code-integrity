"""Pinned vendor APIs and durable review jobs. Remote source is never executed."""
import base64
import fnmatch
import hashlib
import hmac
import io
import json
import os
import re
import stat
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from pathlib import Path, PurePosixPath

from .gates import quality_gate
from .inspection import MAX_FILE, MAX_FILES, MAX_TOTAL, SKIP, SOURCE_EXT, digest, inspectable
from .providers import NoRedirect
from .storage import now, uid

SHA = re.compile(r"[a-f0-9]{40,64}\Z")
ENV = re.compile(r"RIVET_SCM_[A-Z0-9_]{1,70}\Z")
SLUG = re.compile(r"[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+){1,7}\Z")
TERMINAL = {"completed", "failed", "interrupted", "superseded"}


class SCMError(ValueError):
    def __init__(self, status):
        self.status = status
        super().__init__(f"Repository API rejected the request (HTTP {status}); check access and limits")


def branch_name(value):
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_./-]{0,149}", value) or ".." in value or "//" in value or value.endswith(("/", ".", ".lock")):
        raise ValueError("The source branch name is not supported for publication")
    return value


def env_secret(name):
    if not isinstance(name, str) or not ENV.fullmatch(name):
        raise ValueError("Credentials must reference a RIVET_SCM_ environment variable")
    return os.getenv(name, "")


def check_sha(value):
    if not isinstance(value, str) or not SHA.fullmatch(value):
        raise ValueError("Provider did not supply a full commit SHA")
    return value


def safe_source_path(value):
    if not isinstance(value, str) or not value or len(value) > 500 or "\\" in value or ":" in value or "\0" in value:
        return False
    parts = value.split("/")
    # Exclude dot paths and Windows special/device names on every OS.
    return not any(not p or p.startswith(".") or p in SKIP or p.rstrip(". ") != p or
                   re.fullmatch(r"(?i)(con|prn|aux|nul|com[0-9]|lpt[0-9])(?:\..*)?", p) for p in parts)


def unpack_sources(raw, destination, ignores=()):
    """Never extractall: bounded UTF-8 source only, no links or trust config."""
    if len(raw) > 16_000_000:
        raise ValueError("Repository archive exceeds 16 MB; use a scoped CI checkout")
    files, skipped, total = {}, [], 0
    try:
        with zipfile.ZipFile(io.BytesIO(raw)) as archive:
            infos = archive.infolist()
            if len(infos) > 12_000 or sum(i.file_size for i in infos) > 128_000_000:
                raise ValueError("Repository archive exceeds entry or expansion limits")
            roots = {i.filename.split("/")[0] for i in infos}
            if len(roots) != 1 or not safe_source_path(next(iter(roots))):
                raise ValueError("Repository archive must have one safe root directory")
            for info in sorted(infos, key=lambda i: i.filename):
                if info.is_dir():
                    continue
                _, sep, relative = info.filename.partition("/")
                if not sep or not safe_source_path(relative):
                    continue
                if not inspectable(relative) or any(fnmatch.fnmatch(relative, g) for g in ignores):
                    continue
                mode = info.external_attr >> 16
                if stat.S_ISLNK(mode) or mode & 0o170000 not in (0, stat.S_IFREG):
                    skipped.append(relative + " (non-regular archive entry)")
                    continue
                if info.file_size > MAX_FILE or total + info.file_size > MAX_TOTAL or len(files) >= MAX_FILES:
                    skipped.append(relative + " (inventory limit)")
                    continue
                try:
                    content = archive.read(info)
                    if b"\0" in content:
                        skipped.append(relative + " (binary source)")
                        continue
                    text = content.decode("utf-8")
                except (UnicodeError, RuntimeError, zipfile.BadZipFile):
                    skipped.append(relative + " (unreadable source)")
                    continue
                if relative.casefold() in {p.casefold() for p in files}:
                    raise ValueError("Repository archive contains colliding source paths")
                files[relative] = text
                total += len(content)
        destination = Path(destination)
        destination.mkdir(parents=True, exist_ok=False)
        for relative, text in files.items():
            target = destination.joinpath(*relative.split("/"))
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(text.encode("utf-8"))
        return {"files": len(files), "bytes": total, "skipped": skipped[:100]}
    except (zipfile.BadZipFile, OSError) as exc:
        raise ValueError("Cannot read bounded repository archive") from None


class SCM:
    """Fixed HTTPS origins, no implicit redirects or raw error-body forwarding."""
    def __init__(self, connection):
        self.connection = connection
        self.kind = connection["provider"]
        self.root = "https://api.github.com" if self.kind == "github" else "https://gitlab.com/api/v4"
        self.token = env_secret(connection["tokenEnv"])
        self.opener = urllib.request.build_opener(NoRedirect())
        if not self.token and self.kind == "github":
            self.token = self.installation_token()
        if not self.token:
            raise ValueError("Repository API credentials are not configured")
        if not isinstance(self.token, str) or len(self.token) > 4096 or any(c.isspace() for c in self.token):
            raise ValueError("Repository API credential format is invalid")

    def installation_token(self):
        c = self.connection
        app_id = os.getenv("RIVET_SCM_GITHUB_APP_ID", "")
        key_path = os.getenv("RIVET_SCM_GITHUB_PRIVATE_KEY_FILE", "")
        if not app_id or not key_path or not c.get("installationId"):
            return ""
        try:
            from cryptography.hazmat.primitives import hashes, serialization
            from cryptography.hazmat.primitives.asymmetric import padding
        except ImportError:
            raise ValueError("GitHub App JWT signing requires the optional cryptography package") from None
        def b64(value):
            return base64.urlsafe_b64encode(value).rstrip(b"=")
        issued = int(time.time())
        message = b".".join([b64(b'{"alg":"RS256","typ":"JWT"}'),
                             b64(json.dumps({"iat": issued-60, "exp": issued+480, "iss": app_id}).encode())])
        try:
            key = serialization.load_pem_private_key(Path(key_path).read_bytes(), password=None)
            jwt = message + b"." + b64(key.sign(message, padding.PKCS1v15(), hashes.SHA256()))
        except Exception:
            raise ValueError("Cannot sign GitHub App JWT; check the private key file") from None
        self.token = jwt.decode()
        permissions = {"contents": "write" if c.get("publishPatches") else "read",
                       "pull_requests": "write" if c.get("publishPatches") else "read"}
        if c["publishChecks"]: permissions["checks"] = "write"
        if c.get("issueContext"): permissions["issues"] = "read"
        value = self.request("POST", f"/app/installations/{c['installationId']}/access_tokens",
                             {"repository_ids": [int(c["repositoryId"])], "permissions": permissions})
        return value.get("token", "")

    def request(self, method, path, data=None, binary=False):
        if not path.startswith("/") or path.startswith("//") or "\r" in path or "\n" in path:
            raise ValueError("Invalid provider API path")
        headers = {"User-Agent": "Rivet/0.2", "Accept": "application/vnd.github+json" if self.kind == "github" else "application/json"}
        if self.kind == "github":
            headers.update({"Authorization": "Bearer " + self.token, "X-GitHub-Api-Version": "2026-03-10"})
        else:
            headers["PRIVATE-TOKEN"] = self.token
        payload = None if data is None else json.dumps(data).encode()
        if payload is not None:
            headers["Content-Type"] = "application/json"
        try:
            request = urllib.request.Request(self.root + path, payload, headers, method=method)
            try:
                response = self.opener.open(request, timeout=45)
            except urllib.error.HTTPError as exc:
                if exc.code == 302 and binary and self.kind == "github":
                    # Archive redirect only, strip authentication; never follow arbitrary hosts.
                    location = exc.headers.get("Location", "")
                    parsed = urllib.parse.urlsplit(location)
                    if parsed.scheme != "https" or parsed.hostname != "codeload.github.com" or parsed.port not in (None, 443) or parsed.username or parsed.password:
                        raise ValueError("Repository archive redirect was refused") from None
                    response = self.opener.open(urllib.request.Request(location, headers={"User-Agent": "Rivet/0.2"}), timeout=45)
                else:
                    raise
            with response:
                raw = response.read((16_000_000 if binary else 2_000_000) + 1)
            if len(raw) > (16_000_000 if binary else 2_000_000):
                raise ValueError("Repository API response exceeded size limit")
            return raw if binary else json.loads(raw)
        except urllib.error.HTTPError as exc:
            raise SCMError(exc.code) from None
        except (urllib.error.URLError, OSError, TimeoutError):
            raise ValueError("Repository API could not be reached") from None
        except (ValueError, TypeError):
            # urllib errors can contain a rejected header value. Never propagate them.
            raise ValueError("Repository API returned invalid data or an unsafe redirect") from None

    @property
    def prefix(self):
        c = self.connection
        return "/repos/" + c["repository"] if self.kind == "github" else "/projects/" + c["repositoryId"]

    def metadata(self, number):
        path = f"{self.prefix}/pulls/{number}" if self.kind == "github" else f"{self.prefix}/merge_requests/{number}"
        item = self.request("GET", path)
        c = self.connection
        try:
            if self.kind == "github":
                base_repo, head_repo = item["base"]["repo"], item["head"]["repo"]
                if str(base_repo["id"]) != c["repositoryId"] or base_repo["full_name"].lower() != c["repository"].lower():
                    raise ValueError("Pull request repository identity does not match the connection")
                result = {"head": check_sha(item["head"]["sha"]), "base": check_sha(item["base"]["sha"]),
                          "fork": head_repo["id"] != base_repo["id"], "open": item["state"] == "open",
                          "title": str(item["title"])[:180], "number": number, "changedCount": item["changed_files"]}
                result["branch"] = item["head"].get("ref")
            else:
                if str(item["target_project_id"]) != c["repositoryId"]:
                    raise ValueError("Merge request project identity does not match the connection")
                if not re.fullmatch(r"[1-9][0-9]{0,18}", str(item["source_project_id"])):
                    raise ValueError("Invalid merge request source project")
                result = {"head": check_sha(item["diff_refs"]["head_sha"]), "base": check_sha(item["diff_refs"]["base_sha"]),
                          "fork": item["source_project_id"] != item["target_project_id"], "open": item["state"] == "opened",
                          "title": str(item["title"])[:180], "number": number, "sourceProject": str(item["source_project_id"])}
                result["branch"] = item.get("source_branch")
            return result
        except (KeyError, TypeError):
            raise ValueError("Repository API returned incomplete review metadata") from None

    def changed_paths(self, meta):
        result = []
        for page in range(1, 5):
            if self.kind == "github":
                items = self.request("GET", f"{self.prefix}/pulls/{meta['number']}/files?per_page=100&page={page}")
            else:
                items = self.request("GET", f"{self.prefix}/merge_requests/{meta['number']}/diffs?per_page=100&page={page}")
            if not isinstance(items, list):
                raise ValueError("Repository API returned malformed changed files")
            for f in items:
                if self.kind == "github":
                    if f.get("status") != "removed":
                        result.append(f.get("filename", ""))
                else:
                    if f.get("too_large") or f.get("collapsed"):
                        raise ValueError("Merge request diff was truncated; run a scoped CI scan")
                    if not f.get("deleted_file"):
                        result.append(f.get("new_path", ""))
            if len(items) < 100:
                if self.kind == "github" and meta.get("changedCount", 0) > (page-1)*100 + len(items):
                    raise ValueError("Pull request changed-file list was truncated")
                return sorted(set(result))
        raise ValueError("Change exceeds 400 files; use a scoped CI checkout")

    def archive(self, meta):
        if self.kind == "github":
            return self.request("GET", f"{self.prefix}/zipball/{meta['head']}", binary=True)
        return self.request("GET", f"/projects/{meta['sourceProject']}/repository/archive.zip?sha={meta['head']}", binary=True)

    def publish(self, meta, gate, job_id):
        summary = gate["summary"] + "\n" + "\n".join(f"{f['path']}:{f['line']} {f['severity']} · {f['title']}" for f in gate["blocking"][:25])
        if self.kind == "github":
            value = self.request("POST", self.prefix + "/check-runs", {"name": "Rivet / quality gate", "head_sha": meta["head"],
                "status": "completed", "conclusion": {"passed": "success", "failed": "failure", "incomplete": "neutral"}[gate["state"]],
                "external_id": job_id, "output": {"title": "Rivet: " + gate["state"], "summary": summary[:12000]}})
        else:
            value = self.request("POST", f"{self.prefix}/statuses/{meta['head']}", {"name": "Rivet / quality gate",
                "state": "success" if gate["state"] == "passed" else "failed", "description": gate["summary"][:255]})
        return {"id": str(value.get("id", "")), "publishedAt": now(), "head": meta["head"]}

    def optional(self, path):
        try:
            return self.request("GET", path)
        except SCMError as exc:
            if exc.status == 404:
                return None
            raise

    def file(self, path, ref):
        quoted = urllib.parse.quote(path, safe="/" if self.kind=="github" else "")
        endpoint = f"{self.prefix}/contents/{quoted}?ref={ref}" if self.kind == "github" else f"{self.prefix}/repository/files/{quoted}?ref={ref}"
        item = self.request("GET", endpoint)
        try:
            if item.get("encoding") != "base64" or self.kind == "github" and item.get("type") != "file":
                raise ValueError("Expected a regular source file")
            raw = base64.b64decode(item["content"], validate=False)
            if len(raw) > MAX_FILE:
                raise ValueError("Remote source exceeds the file budget")
            return raw.decode("utf-8")
        except (KeyError, TypeError, UnicodeError, ValueError):
            raise ValueError("Provider returned invalid source content") from None

    def branch(self, name):
        encoded = urllib.parse.quote(branch_name(name), safe="/" if self.kind=="github" else "")
        value = self.optional(f"{self.prefix}/git/ref/heads/{encoded}" if self.kind == "github" else f"{self.prefix}/repository/branches/{encoded}")
        if not value:
            return None
        try:
            return check_sha(value["object"]["sha"] if self.kind == "github" else value["commit"]["id"])
        except (KeyError, TypeError):
            raise ValueError("Provider returned malformed branch metadata") from None

    def existing_draft(self, branch, target, commit):
        query = urllib.parse.urlencode({"state":"all","head":self.connection["repository"].split("/")[0]+":"+branch,"base":target,"per_page":100}) if self.kind == "github" else urllib.parse.urlencode({"state":"all","source_branch":branch,"target_branch":target,"per_page":100})
        items = self.request("GET",self.prefix+("/pulls?" if self.kind == "github" else "/merge_requests?")+query)
        if not isinstance(items,list) or len(items)>=100:
            raise ValueError("Cannot safely reconcile the remediation request list")
        for item in items:
            head = item.get("head",{}).get("sha") if self.kind == "github" else item.get("sha")
            if head == commit:
                number = item.get("number") if self.kind == "github" else item.get("iid")
                if type(number) is not int or number<1:
                    raise ValueError("Invalid remediation request identifier")
                return {"number":number,"url":self.review_url(number)}
        return None

    def review_url(self, number):
        return f"https://github.com/{self.connection['repository']}/pull/{number}" if self.kind == "github" else f"https://gitlab.com/{self.connection['repository']}/-/merge_requests/{number}"

    def create_patch_branch(self, patch, meta, branch, checkpoint):
        for f in patch["files"]:
            if self.file(f["path"],meta["head"]) != f["before"]:
                raise ValueError("Remote preimage changed; rescan and regenerate the patch")
        existing = self.branch(branch)
        if existing:
            commit = self.request("GET",f"{self.prefix}/git/commits/{existing}" if self.kind == "github" else f"{self.prefix}/repository/commits/{existing}")
            parents = [p["sha"] for p in commit.get("parents",[])] if self.kind == "github" else commit.get("parent_ids",[])
            if parents != [meta["head"]]:
                raise ValueError("Existing remediation branch has an unexpected parent; it was not overwritten")
            for f in patch["files"]:
                if self.file(f["path"],existing) != f["after"]:
                    raise ValueError("Existing remediation branch does not match the reviewed patch")
            if self.kind == "github":
                if not checkpoint.get("tree") or commit.get("tree",{}).get("sha") != checkpoint["tree"]:
                    raise ValueError("Existing branch tree does not match the publication receipt")
            else:
                diffs = self.request("GET",f"{self.prefix}/repository/commits/{existing}/diff?per_page=100")
                if not isinstance(diffs,list) or {d.get("new_path") for d in diffs} != {f["path"] for f in patch["files"]} or any(
                    d.get("too_large") or d.get("collapsed") or d.get("new_file") or d.get("deleted_file") or d.get("renamed_file") or
                    d.get("old_path") != d.get("new_path") or d.get("a_mode") not in {"100644","100755"} or d.get("a_mode") != d.get("b_mode") for d in diffs):
                    raise ValueError("Existing branch includes unreviewed or truncated changes")
            return existing
        if self.kind == "github":
            original = self.request("GET",f"{self.prefix}/git/commits/{meta['head']}")
            tree = check_sha(original.get("tree",{}).get("sha"))
            trees, changes = {}, []
            for f in patch["files"]:
                current = tree
                bits = f["path"].split("/")
                for index, bit in enumerate(bits):
                    if current not in trees:
                        trees[current] = self.request("GET",f"{self.prefix}/git/trees/{current}")
                    value = trees[current]
                    if value.get("truncated"):
                        raise ValueError("Remote tree was truncated; no commit was created")
                    entry = next((x for x in value.get("tree",[]) if x.get("path")==bit),None)
                    if not entry:
                        raise ValueError("Remote source path is missing from the pinned tree")
                    if index < len(bits)-1:
                        if entry.get("type")!="tree":raise ValueError("Remote source has a non-directory ancestor")
                        current=check_sha(entry["sha"])
                    elif entry.get("type")!="blob" or entry.get("mode") not in {"100644","100755"}:
                        raise ValueError("Only existing regular source files can be published")
                changes.append({"path":f["path"],"mode":entry["mode"],"type":"blob","content":f["after"]})
            new_tree=check_sha(self.request("POST",self.prefix+"/git/trees",{"base_tree":tree,"tree":changes}).get("sha"))
            checkpoint["tree"]=new_tree
            checkpoint["save"]({"tree":new_tree})
            commit=check_sha(self.request("POST",self.prefix+"/git/commits",{"message":"Rivet: "+patch["summary"][:120],"tree":new_tree,"parents":[meta["head"]]}).get("sha"))
            checkpoint["save"]({"commit":commit})
            self.request("POST",self.prefix+"/git/refs",{"ref":"refs/heads/"+branch,"sha":commit})
            return commit
        value=self.request("POST",self.prefix+"/repository/commits",{"branch":branch,"start_sha":meta["head"],
            "commit_message":"Rivet: "+patch["summary"][:120],"actions":[{"action":"update","file_path":f["path"],"content":f["after"]} for f in patch["files"]]})
        commit=check_sha(value.get("id"))
        checkpoint["save"]({"commit":commit})
        return commit

    def create_draft(self, branch, target, title, body, commit):
        prior=self.existing_draft(branch,target,commit)
        if prior:return prior
        payload={"head":branch,"base":target,"title":title,"body":body,"draft":True} if self.kind == "github" else {
            "source_branch":branch,"target_branch":target,"title":"Draft: "+title,"description":body,"remove_source_branch":True}
        item=self.request("POST",self.prefix+("/pulls" if self.kind == "github" else "/merge_requests"),payload)
        number=item.get("number") if self.kind == "github" else item.get("iid")
        if type(number) is not int or number<1:raise ValueError("Provider did not return a remediation request identifier")
        return {"number":number,"url":self.review_url(number)}


class Integrations:
    def __init__(self, engine):
        self.engine, self.store = engine, engine.store
        self.guard = threading.RLock()
        self.stop_event = threading.Event()
        self.thread = None
        for job in self.store.all("review_jobs"):
            if job["status"] in {"running", "publishing"}:
                self.store.update("review_jobs", job["id"], status="interrupted", error="Service restarted; retry review explicitly")

    def public_connection(self, connection):
        result = dict(connection)
        result["hasToken"] = bool(env_secret(connection["tokenEnv"])) or bool(connection.get("installationId") and os.getenv("RIVET_SCM_GITHUB_APP_ID") and os.getenv("RIVET_SCM_GITHUB_PRIVATE_KEY_FILE"))
        result["hasWebhookSecret"] = bool(env_secret(connection["secretEnv"]))
        result["hookPath"] = "/hooks/" + connection["provider"] + "/" + connection["id"]
        return result

    def public(self):
        return {"connections": [self.public_connection(c) for c in self.store.all("connections")],
                "jobs": self.store.all("review_jobs")[:100], "receiverEnabled": bool(getattr(self, "receiver_port", None)),
                "receiverPort": getattr(self, "receiver_port", None)}

    def save(self, data):
        with self.guard:
            old = self.store.get("connections", data.get("id", ""), {})
            provider = data.get("provider", old.get("provider", "github"))
            slug = data.get("repository", old.get("repository", ""))
            remote_id = str(data.get("repositoryId", old.get("repositoryId", "")))
            if provider not in {"github", "gitlab"} or not isinstance(slug, str) or not SLUG.fullmatch(slug) or any(p.startswith(".") or p.endswith(".") for p in slug.split("/")):
                raise ValueError("Choose GitHub/GitLab and a repository such as owner/project")
            if provider == "github" and slug.count("/") != 1 or not re.fullmatch(r"[1-9][0-9]{0,18}", remote_id):
                raise ValueError("Enter the provider's numeric repository/project ID")
            if old and any(old[k] != v for k, v in [("provider", provider), ("repository", slug), ("repositoryId", remote_id)]):
                raise ValueError("Repository identity is immutable; create a new connection")
            c = {"id": old.get("id", uid("conn")), "provider": provider, "repository": slug, "repositoryId": remote_id,
                 "createdAt": old.get("createdAt", now()), "updatedAt": now()}
            for field, suffix in [("tokenEnv", "TOKEN"), ("secretEnv", "WEBHOOK_SECRET")]:
                name = data.get(field, old.get(field, f"RIVET_SCM_{provider.upper()}_{suffix}"))
                env_secret(name)
                c[field] = name
            installation = str(data.get("installationId", old.get("installationId", "")))
            if installation and not re.fullmatch(r"[1-9][0-9]{0,18}", installation):
                raise ValueError("Installation ID must be numeric")
            c["installationId"] = installation
            for field in ["enabled", "cloud", "publishChecks", "allowForks", "publishPatches", "issueContext"]:
                c[field] = data.get(field, old.get(field, False)) is True
            c["threshold"] = data.get("threshold", old.get("threshold", "high"))
            if c["threshold"] not in {"critical", "high", "medium", "low"}:
                raise ValueError("Invalid gate threshold")
            policy_id = data.get("policyRepoId", old.get("policyRepoId", ""))
            if policy_id:
                self.engine.repository(policy_id)
            c["policyRepoId"] = policy_id
            if c["enabled"] and (len(env_secret(c["secretEnv"])) < 32 or not self.public_connection(c)["hasToken"]):
                raise ValueError("Configure API credentials and a webhook secret of at least 32 characters before enabling")
            self.store.put("connections", c)
            self.store.event("integration.saved", connectionId=c["id"], enabled=c["enabled"])
            return self.public_connection(c)

    def receive(self, provider, identifier, raw, headers):
        c = self.store.get("connections", identifier)
        if not c or not c["enabled"] or c["provider"] != provider:
            raise ValueError("Webhook connection is not enabled")
        secret = env_secret(c["secretEnv"])
        if len(secret) < 32:
            raise ValueError("Webhook authentication is not configured")
        if provider == "github":
            expected = "sha256=" + hmac.new(secret.encode(), raw, hashlib.sha256).hexdigest()
            valid = hmac.compare_digest(expected.encode(), headers.get("X-Hub-Signature-256", "").encode())
            delivery, event = headers.get("X-GitHub-Delivery", ""), headers.get("X-GitHub-Event", "")
        else:
            valid = hmac.compare_digest(secret.encode(), headers.get("X-Gitlab-Token", "").encode())
            delivery, event = headers.get("X-Gitlab-Event-UUID", ""), headers.get("X-Gitlab-Event", "")
        if not valid:
            raise ValueError("Webhook authentication failed")
        if not re.fullmatch(r"[A-Za-z0-9_-]{8,160}", delivery):
            raise ValueError("A valid webhook delivery ID is required")
        try:
            payload = json.loads(raw)
            if not isinstance(payload, dict):
                raise ValueError("Expected an event object")
            if provider == "github":
                if event == "ping":
                    return {"accepted": True, "ignored": "ping"}
                if event != "pull_request" or payload.get("action") not in {"opened", "synchronize", "reopened", "ready_for_review"}:
                    return {"accepted": True, "ignored": "unsupported event"}
                identity = str(payload["repository"]["id"])
                number = payload["number"]
                head = check_sha(payload["pull_request"]["head"]["sha"])
            else:
                if event != "Merge Request Hook" or payload.get("object_kind") != "merge_request":
                    return {"accepted": True, "ignored": "unsupported event"}
                item = payload["object_attributes"]
                if item.get("action") not in {"open", "update", "reopen"} or item.get("state") != "opened":
                    return {"accepted": True, "ignored": "unsupported action"}
                identity, number = str(payload["project"]["id"]), item["iid"]
                head = check_sha(item["last_commit"]["id"])
            if identity != c["repositoryId"] or type(number) is not int or not 1 <= number < 10**9:
                raise ValueError("Webhook repository or review number does not match")
        except (KeyError, TypeError, json.JSONDecodeError):
            raise ValueError("Malformed repository event") from None
        with self.guard, self.store.atomic():
            delivery_id = digest(identifier + ":" + delivery)
            prior = self.store.get("deliveries", delivery_id)
            if prior:
                if prior["bodyHash"] != digest(raw):
                    raise ValueError("Delivery ID reused with a different body")
                return {"accepted": True, "duplicate": True, "jobId": prior["jobId"]}
            job_id = "review_" + digest(f"{identifier}:{number}:{head}")[:24]
            self.store.insert("review_jobs", {"id": job_id, "connectionId": identifier, "provider": provider,
                "repository": c["repository"], "number": number, "head": head, "status": "queued", "createdAt": now(), "phase": "Awaiting worker"})
            self.store.insert("deliveries", {"id": delivery_id, "bodyHash": digest(raw), "jobId": job_id, "at": now()})
            return {"accepted": True, "jobId": job_id}

    def start(self):
        if self.thread and self.thread.is_alive():
            return
        self.thread = threading.Thread(target=self.worker, daemon=True, name="rivet-integrations")
        self.thread.start()

    def worker(self):
        while not self.stop_event.is_set():
            for job in reversed(self.store.all("review_jobs")):
                if self.stop_event.is_set():
                    return
                if job["status"] == "queued":
                    self.process(job["id"])
            self.stop_event.wait(1)

    def retry(self, identifier):
        with self.guard:
            job = self.store.get("review_jobs", identifier)
            if not job or job["status"] not in TERMINAL - {"completed"}:
                raise ValueError("Only a failed, interrupted or superseded review can be retried")
            # A new snapshot is made; prior run receipts remain intact.
            return self.store.update("review_jobs", identifier, status="queued", phase="Retry queued", error=None)

    def process(self, identifier):
        with self.guard:
            job = self.store.get("review_jobs", identifier)
            if not job or job["status"] != "queued":
                return
            self.store.update("review_jobs", identifier, status="running", phase="Fetching pinned review metadata")
        try:
            c = self.store.get("connections", job["connectionId"])
            if not c or not c["enabled"]:
                raise ValueError("Connection is disabled")
            scm = SCM(c)
            meta = scm.metadata(job["number"])
            if not meta["open"] or meta["head"] != job["head"]:
                self.store.update("review_jobs", identifier, status="superseded", phase="Review closed or head advanced")
                return
            if meta["fork"] and not c["allowForks"]:
                raise ValueError("Fork review is disabled for this connection")
            changed = scm.changed_paths(meta)
            destination = self.store.directory / "snapshots" / uid("checkout")
            policy = self.engine.repository(c["policyRepoId"]) if c.get("policyRepoId") else {}
            extraction = unpack_sources(scm.archive(meta), destination, policy.get("ignores", []))
            latest = scm.metadata(job["number"])
            if latest["head"] != meta["head"] or latest["base"] != meta["base"] or not latest["open"]:
                self.store.update("review_jobs", identifier, status="superseded", phase="Review changed during snapshot download")
                return
            repo = self.engine.add_repo({"path": str(destination), "name": f"{c['repository']} #{job['number']} · {meta['head'][:7]}"})
            repo.update({k: policy[k] for k in ["ignores", "boundaries", "instructions"] if k in policy})
            repo.update(remote=True, connectionId=c["id"], trustTests=False, testCommand=[], source={"kind": "pull_request", **meta})
            self.store.put("repos", repo)
            self.store.update("review_jobs", identifier, phase="Reviewing changed files", repoId=repo["id"], title=meta["title"], base=meta["base"])
            run = self.engine.start_scan(repo["id"], cloud=c["cloud"], synchronous=True,
                source={"kind": "pull_request", **meta, "paths": changed, "archiveSkipped": extraction["skipped"]})
            gate = quality_gate(run, self.engine.findings(run["id"]), c["threshold"])
            self.store.update("review_jobs", identifier, status="completed", phase="Review completed", runId=run["id"], gate=gate, finishedAt=now())
            self.store.event("integration.reviewed", connectionId=c["id"], jobId=identifier, runId=run["id"], gate=gate["state"])
            if c["publishChecks"]:
                self.publish(identifier, scm)
        except Exception as exc:
            message = str(exc)[:350] if isinstance(exc, ValueError) else "Repository review failed; retry after checking configuration"
            self.store.update("review_jobs", identifier, status="failed", phase="Review failed", error=message, finishedAt=now())

    def publish(self, identifier, scm=None):
        with self.guard:
            job = self.store.get("review_jobs", identifier)
            if not job or job["status"] != "completed" or not job.get("gate"):
                raise ValueError("A completed review is required")
            if job.get("publication"):
                return job
            c = self.store.get("connections", job["connectionId"])
            if not c or not c["enabled"] or not c["publishChecks"]:
                raise ValueError("Enable status publication for this connection first")
            scm = scm or SCM(c)
            self.engine.groups.require_scan(self.store.get("runs",job["runId"]))
            meta = scm.metadata(job["number"])
            if meta["head"] != job["head"] or meta["base"] != job["base"] or not meta["open"]:
                self.store.update("review_jobs", identifier, status="superseded", phase="Status withheld: review head changed")
                raise ValueError("Review head changed; scan the new head before publishing")
            # Guard serializes publication within this service. Ambiguous upstream failures
            # are recorded for explicit retry rather than silently creating duplicates.
            self.store.update("review_jobs", identifier, status="publishing")
            try:
                receipt = scm.publish(meta, job["gate"], identifier)
            except Exception:
                self.store.update("review_jobs", identifier, status="completed", publishError="Status publication failed; check the provider before retrying")
                raise
            self.store.event("integration.status_published", jobId=identifier, head=meta["head"])
            return self.store.update("review_jobs", identifier, status="completed", publication=receipt, publishError=None)
