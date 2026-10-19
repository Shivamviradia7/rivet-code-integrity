"""Owner-reviewed, commit-bound draft remediation requests. No direct branch updates."""
import json
import threading
import time

from .inspection import digest, inventory
from .patching import policy_digest
from .providers import redact
from .integrations import SCM, branch_name, safe_source_path
from .storage import now, uid


class Publications:
    def __init__(self, engine):
        self.engine,self.store=engine,engine.store
        self.lock=threading.Lock()
        for p in self.store.all("publications"):
            if p["status"]=="publishing":
                self.store.update("publications",p["id"],status="uncertain",error="Service restarted; review and reconcile before retrying")

    def validate(self, patch_id):
        patch=self.store.get("patches",patch_id)
        if not patch or patch["status"]!="ready" or not patch.get("verification",{}).get("passed"):
            raise ValueError("A verified ready patch is required for publication")
        repo=self.engine.repository(patch["repoId"])
        if not repo.get("remote"):
            raise ValueError("Draft publication requires an integration-backed remote snapshot")
        connection=self.store.get("connections",repo["connectionId"])
        if not connection or not connection["enabled"] or not connection.get("publishPatches"):
            raise ValueError("Enable draft remediation publication on the repository connection first")
        run=self.store.get("runs",patch["runId"])
        coverage=run.get("coverage",{})
        if run["status"]!="completed" or coverage.get("parseErrors") or coverage.get("skipped") or coverage.get("scopeOmitted"):
            raise ValueError("Resolve incomplete source coverage before publishing")
        files,coverage=inventory(repo["path"],repo["ignores"],use_git=False)
        receipt=patch["verification"]
        self.engine.remote_verification.require_current(repo,receipt)
        self.engine.groups.require_current(repo,receipt)
        from .dataflow import require_current as current_analysis
        current_analysis(receipt)
        from .parsing import require_current
        require_current(receipt)
        if receipt.get("reproductionHash") and receipt["reproductionHash"]!=self.engine.reproductions.fingerprint(patch_id):
            raise ValueError("Reproduction changed after verification; verify again")
        if receipt.get("externalContextHash",digest("[]"))!=self.engine.patches.context_hash(repo):
            raise ValueError("External context changed after verification; verify again")
        if coverage["skipped"] or receipt["contextHash"]!=digest(json.dumps(files,sort_keys=True)) or receipt["policyHash"]!=policy_digest(repo):
            raise ValueError("Snapshot or policy changed after verification; verify again")
        if patch["origin"]=="cloud" and receipt.get("reviewPolicyHash")!=self.engine.provider.review_policy_hash():
            raise ValueError("Reviewer policy changed; verify the AI patch again")
        for f in patch["files"]:
            if not safe_source_path(f["path"]) or digest(files.get(f["path"],""))!=f["beforeHash"] or digest(f["after"])!=f["afterHash"]:
                raise ValueError("Patch preimages or proposed bytes changed; regenerate")
        return patch,repo,connection

    def material(self, patch_id):
        patch,repo,c=self.validate(patch_id)
        scm=SCM(c)
        meta=scm.metadata(repo["source"]["number"])
        if meta["fork"] or not meta["open"] or any(meta[k]!=repo["source"][k] for k in ["head","base"]):
            raise ValueError("Review head/base changed or is a fork; rescan the current in-repository contribution")
        target=branch_name(meta.get("branch"))
        title=redact("Rivet: "+patch["summary"])[:150].replace("\n"," ").replace("@","＠")
        body=redact(f"Remediation for #{meta['number']}.\n\n{patch['rationale'][:2500]}\n\n"
                    f"Verification: **{patch['verification']['level']}**.\nHead: `{meta['head']}`\n"
                    f"Patch: `{patch['id']}`\n\n{patch['regressionPlan'][:1500]}\n\n"
                    "This is a draft proposal. Structural checks and model judgments are not proof of production correctness.").replace("@","＠")
        manifest=digest(json.dumps({"patch":patch,"connection":c,"meta":meta,"title":title,"body":body},sort_keys=True))
        return patch,repo,c,scm,meta,target,title,body,manifest

    def preview(self,patch_id):
        prior=self.store.get("publications",patch_id)
        if prior and prior["status"]=="published":return prior
        patch,repo,c,scm,meta,target,title,body,manifest=self.material(patch_id)
        preview={"id":uid("preview"),"patchId":patch_id,"manifest":manifest,"expires":time.time()+900,"actor":self.store.actor["id"]}
        self.store.put("publication_previews",preview)
        return {"previewId":preview["id"],"patchId":patch_id,"repository":c["repository"],"provider":c["provider"],"head":meta["head"],
                "base":meta["base"],"target":target,"branch":"rivet/"+patch_id,"title":title,"body":body,
                "files":[{"path":f["path"],"beforeHash":f["beforeHash"],"afterHash":f["afterHash"]} for f in patch["files"]],
                "verification":patch["verification"]["level"],"priorStatus":prior["status"] if prior else None}

    def publish(self,patch_id,preview_id):
        if not self.lock.acquire(blocking=False):raise ValueError("Another draft publication is in progress")
        try:
            prior=self.store.get("publications",patch_id)
            if prior and prior["status"]=="published":return prior
            preview=self.store.get("publication_previews",preview_id)
            if not preview or preview["patchId"]!=patch_id or preview["actor"]!=self.store.actor["id"] or preview["expires"]<time.time():
                raise ValueError("Review a fresh publication preview before publishing")
            patch,repo,c,scm,meta,target,title,body,manifest=self.material(patch_id)
            if manifest!=preview["manifest"]:raise ValueError("Patch, policy or review changed after preview; review again")
            if prior and prior.get("manifest")!=manifest:raise ValueError("An earlier publication has different reviewed content; inspect its receipt")
            record={"id":patch_id,"status":"publishing","manifest":manifest,"branch":"rivet/"+patch_id,"head":meta["head"],"target":target,
                    "connectionId":c["id"],"repoId":repo["id"],"createdAt":prior["createdAt"] if prior else now(),"actor":self.store.actor,
                    **({k:prior[k] for k in ["tree","commit"] if k in prior} if prior else {})}
            self.store.put("publications",record)
            def save(changes):self.store.update("publications",patch_id,**changes)
            checkpoint={**record,"save":save}
            try:
                commit=scm.create_patch_branch(patch,meta,record["branch"],checkpoint)
                save({"commit":commit})
                latest=scm.metadata(meta["number"])
                _,_,active=self.validate(patch_id)
                if active!=c:raise ValueError("Connection permissions changed during publication; draft creation withheld")
                if any(latest[k]!=meta[k] for k in ["head","base","branch"]) or not latest["open"]:
                    raise ValueError("Review changed during publication; draft creation withheld")
                result=scm.create_draft(record["branch"],target,title,body,commit)
                self.store.event("patch.draft_published",patchId=patch_id,connectionId=c["id"],number=result["number"],head=meta["head"])
                self.store.delete("publication_previews",preview_id)
                return self.store.update("publications",patch_id,status="published",**result,publishedAt=now(),error=None)
            except Exception as exc:
                message=str(exc)[:350] if isinstance(exc,ValueError) else "Draft publication failed; inspect the provider before retrying"
                self.store.update("publications",patch_id,status="uncertain",error=message)
                raise ValueError(message) from None
        finally:self.lock.release()
