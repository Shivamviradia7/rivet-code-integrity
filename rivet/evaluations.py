"""Reproducible labeled review evaluations; source is data and never executed."""
import json
import threading
import time
from pathlib import Path

from .inspection import analyze, digest
from .storage import now, uid
from . import VERSION, parsing
from . import dataflow


def score(findings, expected):
    remaining = list(expected)
    false_positives, matched = [], []
    for finding in findings:
        if finding.get("status", "open") != "open":
            continue
        label = next((e for e in remaining if e["path"] == finding["path"] and e["line"] == finding["line"] and
                      (e.get("rule") == finding["rule"] or finding["origin"] == "cloud" and e.get("category") == finding["category"])), None)
        if label is not None:
            remaining.remove(label)
            matched.append(label)
        else:
            false_positives.append({k: finding[k] for k in ["path", "line", "rule", "title"]})
    return {"truePositive": len(matched), "falsePositive": len(false_positives), "falseNegative": len(remaining),
            "unexpected": false_positives, "missed": remaining}


class Evaluations:
    def __init__(self, engine):
        self.engine, self.store = engine, engine.store
        self.lock = threading.Lock()
        self.path = engine.app_root / "evaluations" / "review_cases.json"
        for record in self.store.all("evaluations"):
            if record["status"] == "running":
                self.store.update("evaluations", record["id"], status="interrupted", finishedAt=now())

    def dataset(self):
        raw = self.path.read_bytes()
        data = json.loads(raw)
        return data, digest(raw)

    def public(self):
        data, fingerprint = self.dataset()
        return {"dataset": {"version": data["version"], "hash": fingerprint, "cases": len(data["cases"]), "description": data["description"]},
                "runs": self.store.all("evaluations")[:40]}

    def start(self, cloud=False, limit=28, synchronous=False):
        if type(limit) is not int or not 1 <= limit <= 28:
            raise ValueError("Choose 1–24 evaluation cases")
        if not self.lock.acquire(blocking=False):
            raise ValueError("An evaluation is already running")
        try:
            data, fingerprint = self.dataset()
        except Exception:
            self.lock.release()
            raise ValueError("The bundled evaluation dataset could not be loaded") from None
        record = {"id": uid("eval"), "status": "running", "mode": "cloud" if cloud else "local", "createdAt": now(),
                  "engineVersion":VERSION,"parser":parsing.public(),"parserPolicyHash":parsing.fingerprint(),"analysisPolicyHash":dataflow.policy_hash(),
                  "datasetHash": fingerprint, "datasetVersion": data["version"], "caseLimit": limit, "cases": [], "usage": [], "complete": False,
                  "fullSuite": limit == len(data["cases"]), "reviewer": {k:v for k,v in self.engine.provider.route("review").items() if k in {"provider","model"}} if cloud else None}
        self.store.put("evaluations", record)
        actor = self.store.actor
        def work():
            try:
                with self.store.as_actor(actor):
                    self.run(record, data["cases"][:limit], cloud)
            finally:
                self.lock.release()
        if synchronous:
            work()
        else:
            threading.Thread(target=work, daemon=True, name="rivet-evaluation").start()
        return self.store.get("evaluations", record["id"])

    def run(self, record, cases, cloud):
        started = time.monotonic()
        try:
            for case in cases:
                if record["parserPolicyHash"]!=parsing.fingerprint():
                    raise ValueError("Parser configuration changed during evaluation")
                if record["analysisPolicyHash"]!=dataflow.policy_hash():raise ValueError("Analysis models changed during evaluation")
                if cloud and record["reviewer"] != {k:v for k,v in self.engine.provider.route("review").items() if k in {"provider","model"}}:
                    raise ValueError("Reviewer routing changed during evaluation")
                repo = {"id": "evaluation_"+case["id"], "instructions": "", "ignores": [], **case.get("policies", {})}
                found, graph = analyze(case["files"], repo)
                run = {"id": record["id"], "coverage": {}, "logs": [], "usage": [], "cloudStatus": "disabled"}
                if cloud:
                    self.engine.review_cloud(repo, run, case["files"], set(case["files"]), found, graph)
                    for item in found:
                        if (item.get("aiAssessment") or {}).get("verdict") == "false_positive":
                            item["status"] = "filtered"
                outcome = score(found, case["expected"])
                record["usage"].extend(run["usage"])
                record["cases"].append({"id": case["id"], **outcome, "complete": not graph["parseErrors"] and not graph.get("dataflow",{}).get("budgetExceeded") and not graph.get("jsDataflow",{}).get("budgetExceeded") and (not cloud or run["cloudStatus"] == "completed"),
                                        "cloudStatus": run["cloudStatus"],"jsDataflow":graph.get("jsDataflow"), "errors": run.get("cloudErrors", [])+[e["path"]+": "+e["error"] for e in graph["parseErrors"]]+["Dataflow: "+reason for reason in graph.get("dataflow",{}).get("reasons",[])]+["JS/TS dataflow: "+reason for reason in graph.get("jsDataflow",{}).get("reasons",[])]})
                self.store.put("evaluations", record)
            counts = {key: sum(c[key] for c in record["cases"]) for key in ["truePositive", "falsePositive", "falseNegative"]}
            tp, fp, fn = [counts[k] for k in ["truePositive", "falsePositive", "falseNegative"]]
            record.update(status="completed", finishedAt=now(), durationMs=round((time.monotonic()-started)*1000),
                          complete=all(c["complete"] for c in record["cases"]), metrics={**counts,
                              "precision": tp/(tp+fp) if tp+fp else None, "recall": tp/(tp+fn) if tp+fn else None,
                              "f1": 2*tp/(2*tp+fp+fn) if 2*tp+fp+fn else None})
        except Exception:
            record.update(status="failed", error="Evaluation could not complete; inspect dataset and provider configuration", finishedAt=now())
        self.store.put("evaluations", record)
        self.store.event("evaluation.completed", evaluationId=record["id"], mode=record["mode"], complete=record["complete"])
