"""Explicit issue and MCP-resource context. Content is untrusted review data."""
import json

from .inspection import digest
from .integrations import SCM
from .providers import redact
from .storage import now, uid


class Context:
    def __init__(self,engine):self.engine,self.store=engine,engine.store

    def scope(self,repo):return self.engine.feedback_scope(repo)

    def items(self,repo):
        return [r for r in self.store.all("context") if r["scope"]==self.scope(repo)]

    def fingerprint(self,repo):
        return digest(json.dumps(self.items(repo),sort_keys=True))

    def for_cloud(self,repo):
        result=[];budget=2000
        for item in self.items(repo):
            if not item["enabled"] or not item["includeCloud"]:continue
            text=item["text"][:min(700,budget)]
            if not text:break
            result.append({"id":item["id"],"source":item["kind"],"title":item["title"],"text":text,"truncated":len(text)<len(item["text"])})
            budget-=len(text)
            if budget<=0:break
        return result

    def save(self,data):
        repo=self.engine.repository(data.get("repoId",""))
        prior=self.store.get("context",data.get("id",""),{})
        if prior and prior["scope"]!=self.scope(repo):raise ValueError("Context belongs to a different repository")
        if not prior and len(self.items(repo))>=12:raise ValueError("Keep at most twelve context sources per repository")
        kind=data.get("kind",prior.get("kind","note"))
        if kind not in {"note","issue","mcp"}:raise ValueError("Choose note, issue or MCP resource context")
        title=data.get("title",prior.get("title",""));text=data.get("text",prior.get("text",""))
        source={}
        if data.get("fetchIssue") is True:
            c=self.store.get("connections",data.get("connectionId",""))
            number=data.get("number")
            if kind!="issue" or not c or not c["enabled"] or not c.get("issueContext") or repo.get("remote") and c["id"]!=repo["connectionId"] or type(number) is not int or not 1<=number<10**9:
                raise ValueError("Enable issue context reads on the repository connection and choose a valid issue number")
            value=SCM(c).request("GET",f"/repos/{c['repository']}/issues/{number}" if c["provider"]=="github" else f"/projects/{c['repositoryId']}/issues/{number}")
            title=str(value.get("title",""))[:160]
            text=str(value.get("body") or value.get("description") or "")[:5000]
            source={"connectionId":c["id"],"number":number,"url":f"https://github.com/{c['repository']}/issues/{number}" if c["provider"]=="github" else f"https://gitlab.com/{c['repository']}/-/issues/{number}"}
        if not isinstance(title,str) or not 1<=len(title.strip())<=160 or not isinstance(text,str) or not 1<=len(text)<=5000:
            raise ValueError("Enter a title and up to 5,000 characters of context")
        if kind=="mcp" and data.get("parseMcp") is True:
            try:
                value=json.loads(text)
                contents=value.get("contents")
                if not isinstance(contents,list) or not 1<=len(contents)<=8:raise ValueError()
                text="\n\n".join(c["text"] for c in contents if isinstance(c,dict) and isinstance(c.get("text"),str))
                if not text or len(text)>5000:raise ValueError()
            except (ValueError,TypeError,AttributeError):raise ValueError("Paste a bounded MCP resources/read result with text contents") from None
        item={"id":prior.get("id",uid("context")),"repoId":repo["id"],"scope":self.scope(repo),"kind":kind,"title":redact(title.strip()),
              "text":redact(text),"enabled":data.get("enabled",True) is True,"includeCloud":data.get("includeCloud",False) is True,
              "source":source or prior.get("source",{}),"updatedAt":now(),"revision":uid("ctxrev"),"actor":self.store.actor}
        self.store.put("context",item)
        self.store.event("context.saved",contextId=item["id"],scope=item["scope"],kind=kind,includeCloud=item["includeCloud"])
        return item
