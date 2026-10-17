"""Opt-in app-local scan schedules; no tests, file writes or publication."""
import re
import threading
import time

from .gates import quality_gate
from .storage import now, uid


class Schedules:
    def __init__(self,engine):
        self.engine,self.store=engine,engine.store
        self.guard=threading.RLock()
        self.stop_event=threading.Event()
        self.thread=None

    def public(self):
        return {"items":self.store.all("schedules"),"receipts":self.store.all("schedule_receipts")[:100]}

    def save(self,data):
        with self.guard,self.store.atomic():
            old=self.store.get("schedules",data.get("id",""),{})
            if not old and len(self.store.all("schedules"))>=10:raise ValueError("Up to ten schedules are supported")
            repo=self.engine.repository(data.get("repoId",old.get("repoId","")))
            if repo.get("remote"):raise ValueError("Schedule a local checkout; remote review snapshots use verified webhook events")
            interval=data.get("intervalMinutes",old.get("intervalMinutes",1440))
            if type(interval) is not int or not 15<=interval<=10080:raise ValueError("Choose an interval between 15 minutes and one week")
            mode=data.get("mode",old.get("mode","full"))
            base=data.get("base",old.get("base","HEAD"))
            if mode not in {"full","changes"} or not isinstance(base,str) or not re.fullmatch(r"[A-Za-z0-9_./~-]{1,100}",base) or base.startswith("-"):
                raise ValueError("Invalid scan mode or git base")
            name=data.get("name",old.get("name",repo["name"]+" review"))
            if not isinstance(name,str) or not 1<=len(name.strip())<=80 or any(ord(c)<32 for c in name):raise ValueError("Enter a schedule name under 80 characters")
            enabled=data.get("enabled",old.get("enabled",False)) is True
            record={"id":old.get("id",uid("schedule")),"repoId":repo["id"],"name":name.strip(),"intervalMinutes":interval,"mode":mode,"base":base,
                    "cloud":data.get("cloud",old.get("cloud",False)) is True,"enabled":enabled,"createdAt":old.get("createdAt",now()),
                    "updatedAt":now(),"configuredBy":self.store.actor,"nextDue":time.time()+interval*60 if enabled else None,
                    "lastReceipt":old.get("lastReceipt")}
            self.store.put("schedules",record)
            self.store.event("schedule.saved",scheduleId=record["id"],enabled=enabled,repoId=repo["id"])
            return record

    def trigger(self,identifier,manual=False,stamp=None):
        stamp=time.time() if stamp is None else stamp
        with self.guard,self.store.atomic():
            item=self.store.get("schedules",identifier)
            if not item or not manual and (not item["enabled"] or item["nextDue"]>stamp):return None
            repo=self.engine.repository(item["repoId"])
            if repo.get("remote"):raise ValueError("Remote snapshots cannot be scheduled")
            active=any(r["scheduleId"]==identifier and r["status"] in {"queued","running"} for r in self.store.all("schedule_receipts"))
            if active or self.engine.lock(repo["id"]).locked():
                if not manual:self.store.update("schedules",identifier,nextDue=stamp+item["intervalMinutes"]*60)
                if manual:raise ValueError("This schedule or repository already has an active operation")
                self.store.event("schedule.busy_skipped",scheduleId=identifier)
                return None
            actor=self.store.actor if manual else {"id":identifier,"name":"Schedule: "+item["name"],"role":"service"}
            receipt={"id":uid("scheduled"),"scheduleId":identifier,"repoId":repo["id"],"status":"queued","startedAt":now(),"manual":manual,"actor":actor}
            self.store.put("schedule_receipts",receipt)
            self.store.update("schedules",identifier,nextDue=stamp+item["intervalMinutes"]*60 if item["enabled"] else None,lastReceipt=receipt["id"])
            with self.store.as_actor(actor):
                run=self.engine.start_scan(repo["id"],item["mode"],item["base"],item["cloud"],source={"kind":"schedule","scheduleId":identifier,"name":item["name"]})
                self.store.event("schedule.started",scheduleId=identifier,runId=run["id"],manual=manual)
            return self.store.update("schedule_receipts",receipt["id"],runId=run["id"],status="running")

    def tick(self,stamp=None):
        stamp=time.time() if stamp is None else stamp
        with self.guard:
            for receipt in self.store.all("schedule_receipts"):
                if receipt["status"] not in {"queued","running"}:continue
                run=self.store.get("runs",receipt.get("runId",""))
                if not run or run["status"] in {"failed","interrupted","completed"}:
                    gate=quality_gate(run or {"status":"interrupted"},self.engine.findings(run["id"]) if run else [])
                    self.store.update("schedule_receipts",receipt["id"],status=run["status"] if run else "interrupted",finishedAt=now(),gate=gate)
            for item in self.store.all("schedules"):
                if item["enabled"] and item["nextDue"]<=stamp:
                    try:self.trigger(item["id"],stamp=stamp)
                    except ValueError:
                        self.store.update("schedules",item["id"],nextDue=stamp+item["intervalMinutes"]*60)
                        self.store.event("schedule.start_failed",scheduleId=item["id"])

    def start(self):
        if self.thread and self.thread.is_alive():return
        def work():
            while not self.stop_event.is_set():
                try:self.tick()
                except Exception:pass  # State is durable; transient store failures retry on the next tick.
                self.stop_event.wait(10)
        self.thread=threading.Thread(target=work,daemon=True,name="rivet-schedules")
        self.thread.start()
