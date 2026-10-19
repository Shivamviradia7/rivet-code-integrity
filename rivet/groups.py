"""Explicit cross-repository policies over saved evidence; no source or network reads."""
import fnmatch
import json
import re
import time
from datetime import datetime
from pathlib import Path, PurePosixPath

from .inspection import RANK, SKIP, digest, inspectable
from .storage import now, uid

MODEL_HASH = digest(Path(__file__).read_bytes())


def hashed(value):
    return digest(json.dumps(value, sort_keys=True, separators=(",", ":")))


def identity():
    if digest(Path(__file__).read_bytes()) != MODEL_HASH:
        raise ValueError("Group policy code changed; restart Rivet before checking or applying")
    return MODEL_HASH


def text(value, maximum=200):
    if not isinstance(value, str) or not value.strip() or len(value) > maximum or any(ord(c) < 32 for c in value):
        raise ValueError("Policy text must be nonempty, bounded text without control characters")
    return value.strip()


def source_path(value):
    value = text(value)
    parts = PurePosixPath(value).parts
    if "\\" in value or ":" in value or value.startswith("/") or any(p in {"", ".", ".."} or p in SKIP or p.startswith(".env") for p in value.split("/")) or not inspectable(value):
        raise ValueError("Contracts require an inventoried repository-relative source/config path")
    if not parts: raise ValueError("Missing contract path")
    return value


def evidence(repo, run, files, graph, findings, coverage):
    from .parsing import fingerprint
    complete = not (coverage.get("skipped") or coverage.get("scopeOmitted") or graph.get("parseErrors") or
        graph.get("dataflow", {}).get("budgetExceeded") or graph.get("jsDataflow", {}).get("budgetExceeded") or len(findings) > 2000 or len(graph["edges"])>4000)
    result = {"id": run["id"], "repoId": repo["id"], "at": now(), "complete": complete,
        "analysisPolicyHash": graph.get("analysisPolicyHash"), "hashes": {p: digest(s) for p, s in files.items()},
        "parserPolicyHash":fingerprint(),"coverage":{k:graph.get(k) for k in ["dataflow","jsDataflow","parserCoverage","parseErrors"]},
        "edges": graph["edges"][:4000], "findings": [{k: f[k] for k in ["path", "line", "rule", "category", "severity", "confidence"]} for f in findings[:2000]],
        "scope": "All inventoried source; deterministic candidates before feedback or cloud filtering"}
    result["hash"] = hashed(result)
    return result


class Groups:
    def __init__(self, engine):
        self.engine, self.store = engine, engine.store

    def member_id(self, repo):
        if repo.get("remote"):
            connection = self.store.get("connections", repo.get("connectionId"), {})
            return connection.get("policyRepoId") or repo["id"]
        return repo["id"]

    def revision(self, group):
        revision = self.store.get("group_revisions", group["revisionId"])
        if not revision: raise ValueError("Group policy revision is missing")
        return revision

    def policies(self, repo, enforced=True):
        member = self.member_id(repo)
        return [(g, self.revision(g)) for g in self.store.all("groups")
            if member in self.revision(g)["policy"]["members"] and (not enforced or self.revision(g)["policy"]["enforce"])]

    def validate(self, data):
        allowed = {"name", "members", "enforce", "maxAgeHours", "security", "boundaries", "contracts", "blockNewEdges"}
        if not isinstance(data, dict) or set(data) - allowed: raise ValueError("Unknown group policy fields")
        p = {"name": text(data.get("name"), 80), "members": data.get("members"), "enforce": data.get("enforce", False),
            "maxAgeHours": data.get("maxAgeHours", 24), "blockNewEdges": data.get("blockNewEdges", False),
            "security": data.get("security", {"threshold": "high", "minConfidence": .8, "blockRules": []}),
            "boundaries": data.get("boundaries", []), "contracts": data.get("contracts", [])}
        members = p["members"]
        if not isinstance(members, list) or not 1 <= len(members) <= 20 or any(not isinstance(m, str) for m in members) or len(set(members)) != len(members):
            raise ValueError("Choose 1–20 distinct registered repositories")
        for member in members:
            if self.engine.repository(member).get("remote"): raise ValueError("Choose policy repositories, not disposable remote snapshots")
        for key in ["enforce", "blockNewEdges"]:
            if type(p[key]) is not bool: raise ValueError("Policy switches must be booleans")
        if type(p["maxAgeHours"]) is not int or not 1 <= p["maxAgeHours"] <= 168: raise ValueError("Evidence freshness must be 1–168 hours")
        security = p["security"]
        if not isinstance(security, dict) or set(security) != {"threshold", "minConfidence", "blockRules"} or security["threshold"] not in RANK:
            raise ValueError("Security policy requires threshold, minConfidence and blockRules")
        if type(security["minConfidence"]) not in {int, float} or not 0 <= security["minConfidence"] <= 1: raise ValueError("Invalid minimum confidence")
        rules = security["blockRules"]
        if not isinstance(rules, list) or len(rules) > 40 or any(not isinstance(r, str) or not re.fullmatch(r"[a-zA-Z0-9_.-]{1,100}", r) for r in rules):
            raise ValueError("Use up to 40 exact blocked rule IDs")
        if not isinstance(p["boundaries"], list) or len(p["boundaries"]) > 30: raise ValueError("Use up to 30 group boundaries")
        for b in p["boundaries"]:
            if not isinstance(b, dict) or set(b) != {"repoId", "from", "to", "reason"} or b["repoId"] not in members + ["*"]:
                raise ValueError("Each boundary needs a member repoId (or *), from, to and reason")
            for key in ["from", "to", "reason"]: text(b[key])
        if not isinstance(p["contracts"], list) or len(p["contracts"]) > 20: raise ValueError("Use up to 20 exact-artifact contracts")
        names = set()
        for c in p["contracts"]:
            if not isinstance(c, dict) or set(c) != {"name", "provider", "consumers"}: raise ValueError("A contract needs name, provider and consumers")
            name = text(c["name"], 80)
            if name in names: raise ValueError("Contract names must be distinct")
            names.add(name)
            if not isinstance(c["consumers"], list) or not 1 <= len(c["consumers"]) <= 20: raise ValueError("Choose 1–20 contract consumers")
            endpoints = [c["provider"]] + c["consumers"]
            for e in endpoints:
                if not isinstance(e, dict) or set(e) != {"repoId", "path"} or e["repoId"] not in members: raise ValueError("Contract endpoints must belong to this group")
                source_path(e["path"])
            if len({(e["repoId"], e["path"]) for e in endpoints}) != len(endpoints): raise ValueError("Contract endpoints must be distinct")
        if len(json.dumps(p).encode()) > 16_000: raise ValueError("Group policy exceeds 16 KB")
        return p

    def save(self, data):
        policy = self.validate(data.get("policy"))
        reason = text(data.get("reason"), 500)
        with self.store.atomic():
            group = self.store.get("groups", data.get("id")) if data.get("id") else None
            if data.get("id") and not group: raise ValueError("Group not found")
            if group and data.get("expectedRevision") != group["revisionId"]: raise ValueError("Policy changed; reload before saving a new revision")
            if not group and len(self.store.all("groups")) >= 30: raise ValueError("Workspace group limit reached (30)")
            prior = self.revision(group) if group else None
            group = group or {"id": uid("group"), "createdAt": now(), "baselineId": None}
            revision = {"id": uid("policy"), "groupId": group["id"], "number": prior["number"] + 1 if prior else 1,
                "parentId": prior["id"] if prior else None, "at": now(), "actor": self.store.actor, "reason": reason, "policy": policy, "hash": hashed(policy)}
            self.store.put("group_revisions", revision)
            group.update(name=policy["name"], revisionId=revision["id"], updatedAt=now())
            self.store.put("groups", group)
            self.store.event("group.policy_saved", groupId=group["id"], revisionId=revision["id"], parentId=revision["parentId"], policyHash=revision["hash"], enforce=policy["enforce"])
        return self.detail(group["id"])

    def latest(self, member):
        repo = self.engine.repository(member)
        run_id = repo.get("policyEvidence")
        run = self.store.get("runs", run_id) if run_id else None
        return self.store.get("policy_evidence", run_id) if run and run["status"] == "completed" else None

    def inputs(self, policy, override=None):
        return {m: override[m] if override and m in override else self.latest(m) for m in policy["members"]}

    def material_hash(self, group, revision, inputs):
        from .dataflow import policy_hash
        from .parsing import fingerprint
        return hashed({"model": identity(),"analysis":policy_hash(),"parsers":fingerprint(), "revision": revision["id"], "baseline": group.get("baselineId"),
            "inputs": {m: {"id": e["id"], "hash": e["hash"]} if e else None for m, e in inputs.items()}})

    def evaluate(self, group, revision=None, override=None):
        from .dataflow import policy_hash
        from .parsing import fingerprint
        analysis_identity=policy_hash();parser_identity=fingerprint()
        revision = revision or self.revision(group)
        p = revision["policy"]; inputs = self.inputs(p, override); checks = []; expires = time.time() + p["maxAgeHours"] * 3600
        operations=0;exhausted=False;started=time.monotonic()
        def edges(e):
            nonlocal operations,exhausted
            for edge in e["edges"]:
                operations+=1
                if operations>100_000 or time.monotonic()-started>3:
                    exhausted=True;return
                yield edge
        def check(name, state, detail, **extra): checks.append({"name": name, "state": state, "detail": detail, **extra})
        for member, e in inputs.items():
            fresh = False
            if e:
                try:
                    deadline = datetime.fromisoformat(e["at"].replace("Z", "+00:00")).timestamp() + p["maxAgeHours"] * 3600
                    expires = min(expires, deadline); fresh = deadline-p["maxAgeHours"]*3600 <= time.time()+300 and time.time() <= deadline
                except (ValueError, TypeError): pass
            complete = bool(e and e["complete"] and fresh and e.get("analysisPolicyHash")==analysis_identity and e.get("parserPolicyHash")==parser_identity)
            check("Snapshot coverage", "passed" if complete else "incomplete", "Complete saved bounded analysis" if complete else "Rescan this member: saved evidence is missing, partial or expired", repoId=member, runId=e["id"] if e else None)
            if not e: continue
            s = p["security"]
            blocked = [f for f in e["findings"] if (f["category"] == "security" and RANK.get(f["severity"], 99) <= RANK[s["threshold"]] and f["confidence"] >= s["minConfidence"]) or f["rule"] in s["blockRules"]]
            check("Security policy", "failed" if blocked else "passed", f"{len(blocked)} deterministic candidates require policy review", repoId=member, evidence=blocked[:20])
            violations=[];count=0
            for b in p["boundaries"]:
                if b["repoId"] not in {member,"*"}:continue
                for edge in edges(e):
                    if fnmatch.fnmatchcase(edge["source"],b["from"]) and fnmatch.fnmatchcase(edge["target"],b["to"]):
                        count+=1
                        if len(violations)<20:violations.append({"source":edge["source"],"target":edge["target"],"reason":b["reason"]})
            check("Import boundaries", "failed" if count else "passed", f"{count} forbidden resolved import edges", repoId=member, evidence=violations)
        baseline = self.store.get("group_baselines", group.get("baselineId")) if group.get("baselineId") else None
        if p["blockNewEdges"]:
            if not baseline or set(baseline["edges"]) != set(p["members"]):
                check("Architecture drift", "incomplete", "Accept a complete baseline for the current membership first")
            else:
                for member, e in inputs.items():
                    if not e: continue
                    old = {(x["source"], x["target"]) for x in baseline["edges"][member]}
                    added = [x for x in edges(e) if (x["source"], x["target"]) not in old]
                    check("Architecture drift", "failed" if added else "passed", f"{len(added)} new resolved edges since the accepted baseline", repoId=member, evidence=added[:20])
        for contract in p["contracts"]:
            provider = contract["provider"]; source = inputs.get(provider["repoId"]); before = source["hashes"].get(provider["path"]) if source else None
            for consumer in contract["consumers"]:
                target = inputs.get(consumer["repoId"]); after = target["hashes"].get(consumer["path"]) if target else None
                state = "incomplete" if not before or not after else "passed" if before == after else "failed"
                check("Contract · " + contract["name"], state, "Exact inventoried UTF-8 bytes match" if state == "passed" else "Artifact bytes differ" if state == "failed" else "Declared artifact missing from saved inventory",
                    provider={**provider, "hash": before}, consumer={**consumer, "hash": after})
        if exhausted:check("Policy budget","incomplete","Group interpretation exceeded 100,000 edge comparisons or three seconds")
        state = "incomplete" if any(c["state"] == "incomplete" for c in checks) else "failed" if any(c["state"] == "failed" for c in checks) else "passed"
        return {"id": uid("groupcheck"), "groupId": group["id"], "revisionId": revision["id"], "policyHash": revision["hash"], "baselineId": group.get("baselineId"),
            "at": now(), "actor": self.store.actor, "state": state, "checks": checks, "expires": expires,"operations":operations,
            "inputHash": self.material_hash(group, revision, inputs), "inputs": [{"repoId": m, "runId": e["id"] if e else None, "hash": e["hash"] if e else None} for m, e in inputs.items()],
            "limit": "Saved bounded static snapshots; exact-artifact equality is not semantic API compatibility or runtime reachability"}

    def detail(self, identifier):
        group = self.store.get("groups", identifier)
        if not group: raise ValueError("Group not found")
        revision = self.revision(group)
        history = [r for r in self.store.all("group_revisions") if r["groupId"] == identifier][:100]
        checks = [r for r in self.store.all("group_checks") if r["groupId"] == identifier][:20]
        current = self.material_hash(group, revision, self.inputs(revision["policy"]))
        for c in checks: c["current"] = c["inputHash"] == current and c["expires"] >= time.time()
        return {**group, "revision": revision, "history": history, "checks": checks,
            "baselines": [r for r in self.store.all("group_baselines") if r["groupId"] == identifier][:20]}

    def public(self):
        return [{**g, "revision": self.revision(g)} for g in self.store.all("groups")]

    def check(self, identifier):
        with self.store.atomic():
            group = self.store.get("groups", identifier)
            if not group: raise ValueError("Group not found")
            receipt = self.evaluate(group)
            self.store.put("group_checks", receipt)
            self.store.event("group.checked", groupId=identifier, checkId=receipt["id"], revisionId=receipt["revisionId"], state=receipt["state"], inputHash=receipt["inputHash"])
        return receipt

    def baseline(self, identifier, data):
        reason = text(data.get("reason"), 500)
        with self.store.atomic():
            group = self.store.get("groups", identifier)
            if not group: raise ValueError("Group not found")
            if data.get("expectedRevision") != group["revisionId"]: raise ValueError("Reload the current policy before accepting a baseline")
            revision = self.revision(group); inputs = self.inputs(revision["policy"])
            review = self.evaluate(group)
            if data.get("expectedInputHash")!=review["inputHash"]:
                raise ValueError("Member evidence changed; review the current baseline preview first")
            if any(c["state"] != "passed" for c in review["checks"] if c["name"] == "Snapshot coverage"):
                raise ValueError("Complete fresh saved analysis is required for every member")
            baseline = {"id": uid("architecture"), "groupId": identifier, "revisionId": revision["id"], "parentId": group.get("baselineId"),
                "at": now(), "actor": self.store.actor, "reason": reason, "inputs": review["inputs"], "edges": {m: e["edges"] for m, e in inputs.items()}}
            baseline["hash"] = hashed(baseline)
            self.store.put("group_baselines", baseline)
            self.store.update("groups", identifier, baselineId=baseline["id"])
            self.store.event("group.baseline_accepted", groupId=identifier, baselineId=baseline["id"], hash=baseline["hash"])
        return baseline

    def baseline_preview(self, identifier):
        with self.store.atomic():
            group=self.store.get("groups",identifier)
            if not group:raise ValueError("Group not found")
            revision=self.revision(group);inputs=self.inputs(revision["policy"]);review=self.evaluate(group)
            return {"revisionId":revision["id"],"inputHash":review["inputHash"],"inputs":review["inputs"],
                "edges":{m:e["edges"] if e else None for m,e in inputs.items()},
                "complete":all(c["state"]=="passed" for c in review["checks"] if c["name"]=="Snapshot coverage")}

    def fingerprint(self, repo):
        policies = self.policies(repo)
        if not policies: return None
        return hashed({"member":self.member_id(repo),"groups":sorted((g["id"], self.material_hash(g, r, self.inputs(r["policy"]))) for g, r in policies)})

    def assess(self, repo, candidate=None):
        override = {self.member_id(repo): candidate} if candidate else None
        receipts = [self.evaluate(g, r, override) for g, r in self.policies(repo)]
        state = "incomplete" if any(r["state"] == "incomplete" for r in receipts) else "failed" if any(r["state"] == "failed" for r in receipts) else "passed"
        return {"state": state, "groups": receipts, "policyInputHash": self.fingerprint(repo)}

    def require_current(self, repo, receipt):
        if receipt.get("groupPolicyHash") != self.fingerprint(repo): raise ValueError("Group policy, baseline or member evidence changed; verify again")
        if self.policies(repo):
            expected={g["id"] for g,r in self.policies(repo)}
            retained=receipt.get("groupPolicies") or {}
            if {g["groupId"] for g in retained.get("groups",[])}!=expected or retained.get("state")!="passed":
                raise ValueError("A passed receipt for every enforced group is required")
            if any(c["state"] != "passed" for r in receipt.get("groupPolicies", {}).get("groups", []) for c in r["checks"] if c["name"] == "Snapshot coverage"):
                raise ValueError("Group evidence was incomplete during verification")
            if any(r["expires"] < time.time() for r in receipt.get("groupPolicies", {}).get("groups", [])):
                raise ValueError("Group evidence expired; rescan and verify again")

    def require_scan(self, run):
        repo=self.engine.repository(run["repoId"])
        retained=run.get("coverage",{}).get("groupPolicies",{})
        if retained.get("policyInputHash")!=self.fingerprint(repo):
            raise ValueError("Group policy or member evidence changed; rescan before publishing status")
        if any(r["expires"]<time.time() for r in retained.get("groups",[])):
            raise ValueError("Group evidence expired; rescan before publishing status")
