import ast
import json
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest.mock import patch

from app import ROOT,Server
from rivet.dataflow import analyze as flow_analysis
from rivet.engine import Engine
from rivet.gates import quality_gate
from rivet.inspection import analyze
from rivet.storage import Store

API='from flask import request\nfrom db import search\ndef route(connection):\n    value=request.args.get("q")\n    return search(connection,value)\n'
DB='def search(connection,value):\n    query = "SELECT * FROM users WHERE name = " + value\n    return connection.execute(query)\n'
FIX='def search(connection,value):\n    return connection.execute("SELECT * FROM users WHERE name = ?", (value,))\n'


class DataflowCase(unittest.TestCase):
    def flow(self,source,others=None):
        files={"a.py":source,**(others or {})}
        return flow_analysis({p:ast.parse(s) for p,s in files.items()})

    def test_cross_file_source_assignment_argument_and_sql_sink(self):
        findings,graph=analyze({"api.py":API,"db.py":DB})
        issue=next(f for f in findings if f.get("dataflow"))
        self.assertEqual((issue["path"],issue["line"],issue["rule"]),("db.py",3,"security.sql-interpolation"))
        steps=issue["dataflow"]["traces"][0]
        self.assertEqual(steps[0]["path"],"api.py")
        self.assertEqual(steps[-1]["path"],"db.py")
        self.assertIn("argument",[s["kind"] for s in steps])
        self.assertEqual(graph["dataflow"]["status"],"bounded")

    def test_return_summary_alias_imports_relative_imports_and_keywords(self):
        files={"pkg/api.py":'from flask import request as req\nfrom .helpers import decorate as wrap\nfrom builtins import eval as execute\ndef route():\n    expression=wrap(value=req.json["q"])\n    return execute(expression)\n',
               "pkg/helpers.py":'def decorate(value):\n    result="(" + value + ")"\n    return result\n'}
        findings,graph=analyze(files)
        issue=next(f for f in findings if f.get("dataflow"))
        self.assertEqual(issue["rule"],"security.dynamic-execution")
        self.assertEqual(len([f for f in findings if f["rule"]==issue["rule"]]),1)
        self.assertIn("return",[s["kind"] for s in issue["dataflow"]["traces"][0]])

    def test_parameterized_query_literal_overwrite_and_constant_helper_cut_flow(self):
        for source in ['def run(request,cursor):\n value=request.GET["q"]\n cursor.execute("SELECT ?",(value,))\n',
                       'value=input()\nvalue="fixed"\neval(value)\n',
                       'def fixed(x):\n return "fixed"\neval(fixed(input()))\n']:
            issues,_=self.flow(source)
            self.assertEqual(issues,[],source)

    def test_branches_join_and_early_returns_are_distinguished(self):
        unsafe='value="safe"\nif condition:\n value=input()\neval(value)\n'
        safe='def f():\n return "safe"\n eval(input())\nf()\n'
        self.assertTrue(self.flow(unsafe)[0])
        self.assertEqual(self.flow(safe)[0],[])

    def test_branch_callable_aliases_and_python_local_shadowing(self):
        source='import json\nif condition:\n parse=eval\nelse:\n parse=json.loads\nparse(input())\n'
        issues,_=self.flow(source)
        self.assertTrue(any(f["rule"]=="security.dynamic-execution" for f in issues))
        self.assertEqual(self.flow('def f():\n value=input()\n input=lambda: "safe"\n eval(value)\nf()\n')[0],[])
        for source in ['False and eval(input())\n','True or eval(input())\n','eval(input()) if False else "fixed"\n']:
            self.assertEqual(self.flow(source)[0],[])

    def test_unknown_sanitizer_preserves_uncertainty_and_no_model_for_generic_parameters(self):
        issues,_=self.flow('def route():\n value=input()\n cleaned=sanitize(value)\n return eval(cleaned)\n')
        self.assertTrue(issues[0]["dataflow"]["uncertain"])
        self.assertIn("unknown-call",[s["kind"] for s in issues[0]["dataflow"]["traces"][0]])
        self.assertEqual(self.flow('def parse(value):\n return eval(value)\n')[0],[])

    def test_request_data_transforms_do_not_invent_callable_or_source_identities(self):
        source='from flask import request\ndef route(cursor):\n value=request.args.get("q")\n query="SELECT " + value\n rows=cursor.execute(query).fetchall()\n return eval(str(rows))\n'
        issues,_=self.flow(source)
        dynamic=next(f for f in issues if f["rule"]=="security.dynamic-execution")
        trace=dynamic["dataflow"]["traces"][0]
        sources=[s for s in trace if s["kind"]=="source"]
        self.assertEqual([(s["path"],s["line"]) for s in sources],[("a.py",3)])
        self.assertFalse(any("execute" in s["label"] or "fetchall" in s["label"] for s in sources))

    def test_shell_loader_pickle_template_and_safe_call_variants(self):
        positive=['import subprocess as s\ns.run(args=input(),shell=True)\n',
                  'import pickle as p\np.loads(input())\n',
                  'from flask import render_template_string as render\nrender(input())\n',
                  'import yaml\nyaml.load(input(),Loader=yaml.UnsafeLoader)\n']
        for source in positive:self.assertTrue(self.flow(source)[0],source)
        for source in ['import subprocess\nsubprocess.run(["echo",input()],shell=False)\n',
                       'import yaml\nyaml.load(input(),Loader=yaml.SafeLoader)\n',
                       'def execute(value):\n return str(value)\nexecute(input())\n',
                       'def eval(value):\n return value\neval(input())\n']:
            self.assertEqual(self.flow(source)[0],[],source)

    def test_default_arguments_expanded_keywords_and_variadic_containers(self):
        for source in ['def run(x=input()):\n eval(x)\nrun()\n',
                       'def run(x):\n eval(x)\nrun(**{"x":input()})\n',
                       'def run(*values):\n eval(values[0])\nrun(input())\n']:
            issues,_=self.flow(source)
            self.assertTrue(issues,source)

    def test_budget_and_recursive_boundaries_are_explicit(self):
        with patch("rivet.dataflow.MAX_OPERATIONS",2):
            issues,coverage=self.flow('eval(input())\n')
            self.assertTrue(coverage["budgetExceeded"])
        _,coverage=self.flow('def again(value):\n return again(value)\nagain(input())\n')
        self.assertTrue(coverage["budgetExceeded"])
        gate=quality_gate({"status":"completed","coverage":{"dataflow":coverage}},[])
        self.assertEqual(gate["state"],"incomplete")

    def test_loop_fixed_point_and_no_source_execution(self):
        issues,coverage=self.flow('a=""\nb=""\nfor item in values:\n a=b\n b=input()\neval(a)\n')
        self.assertTrue(issues)
        with tempfile.TemporaryDirectory() as directory:
            marker=Path(directory)/"must-not-exist"
            source='from pathlib import Path\nPath('+repr(str(marker))+').write_text("must not execute")\neval(input())\n'
            self.assertTrue(self.flow(source)[0]);self.assertFalse(marker.exists())


class DataflowWorkflowCase(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(prefix="rivet-flow-workflow-");self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name);self.checkout=self.root/"checkout";self.checkout.mkdir()
        for path,source in {"api.py":API,"db.py":DB}.items():(self.checkout/path).write_bytes(source.encode())
        self.engine=Engine(Store(self.root/"db"),ROOT);self.repo=self.engine.add_repo({"path":str(self.checkout)})

    def proposed(self):
        run=self.engine.start_scan(self.repo["id"],cloud=False,synchronous=True)
        self.assertEqual(run["status"],"completed",run)
        finding=next(f for f in self.engine.findings(run["id"]) if f.get("dataflow"))
        finding["fix"]={"path":"db.py","old":DB,"new":FIX}
        return self.engine.patches.create(self.repo,finding),finding

    def test_unchanged_sink_remains_in_review_when_changed_source_reaches_it(self):
        run=self.engine.start_scan(self.repo["id"],cloud=False,synchronous=True,source={"kind":"pull_request","head":"a"*40,"paths":["api.py"]})
        findings=self.engine.findings(run["id"])
        self.assertTrue(any(f["path"]=="db.py" and f.get("dataflow") for f in findings))
        self.assertEqual(run["coverage"]["scopeFiles"],1)
        report=self.engine.report(run["id"],True)
        exported=next(r for r in report["runs"][0]["results"] if r.get("codeFlows"))
        locations=exported["codeFlows"][0]["threadFlows"][0]["locations"]
        self.assertEqual(locations[0]["location"]["physicalLocation"]["artifactLocation"]["uri"],"api.py")
        self.assertEqual(locations[-1]["location"]["physicalLocation"]["artifactLocation"]["uri"],"db.py")
        self.assertIn("not observed",exported["codeFlows"][0]["message"]["text"])

    def test_patch_rule_recheck_model_hash_and_incomplete_coverage_gate(self):
        proposed,_=self.proposed()
        ready=self.engine.patches.verify(self.repo,proposed)
        self.assertEqual(ready["status"],"ready",ready)
        with patch("rivet.dataflow.policy_hash",return_value="new-model"):
            with self.assertRaisesRegex(ValueError,"Analysis engine"):self.engine.patches.apply(self.repo,ready)
        with patch("rivet.dataflow.MAX_OPERATIONS",2):
            blocked=self.engine.patches.verify(self.repo,proposed)
            self.assertEqual(blocked["status"],"blocked")
            self.assertTrue(any(c["name"]=="Analysis coverage" and c["status"]=="unavailable" for c in blocked["verification"]["checks"]))

    def test_loaded_models_cannot_claim_updated_disk_code_without_restart(self):
        proposed,_=self.proposed()
        ready=self.engine.patches.verify(self.repo,proposed)
        original=Path.read_bytes
        def edited(path):
            raw=original(path)
            return raw+b"\n# simulated deployed edit" if path.name=="dataflow.py" else raw
        with patch.object(Path,"read_bytes",edited):
            with self.assertRaisesRegex(ValueError,"restart Rivet"):self.engine.patches.apply(self.repo,ready)
        self.assertEqual((self.checkout/"db.py").read_bytes(),DB.encode())

    def test_real_baseline_patched_contracts_and_approved_security_probe(self):
        tests=self.checkout/"tests";tests.mkdir()
        (tests/"test_contract.py").write_bytes(b'import unittest\nfrom db import search\nclass Fake:\n def execute(self,query,parameters=None): return {"query":query,"parameters":parameters}\nclass Contract(unittest.TestCase):\n def test_returns_result(self):\n  self.assertIn("SELECT",search(Fake(),"Alice")["query"])\n')
        self.repo=self.engine.save_repo(self.repo["id"],{"testCommand":["{python}","-m","unittest","discover","-s","tests"],"trustTests":True})
        proposed,_=self.proposed()
        source='from db import search\nclass Fake:\n def execute(self,query,parameters=None): return parameters\nvalue="x OR 1=1"\nassert search(Fake(),value)==(value,), "Value is not bound as a parameter"\n'
        record=self.engine.reproductions.save(proposed,{"source":source,"basis":"Observe bound parameters with a fake connection; no DB or network","expectedFailure":"Value is not bound"})
        self.engine.reproductions.approve(proposed,{"revision":record["revision"],"sourceHash":record["sourceHash"],"allowLocalExecution":True})
        ready=self.engine.patches.verify(self.repo,proposed,True,False,True)
        self.assertEqual(ready["status"],"ready",ready)
        self.assertEqual(ready["verification"]["reproduction"]["verdict"],"reproduced-and-fixed")
        self.assertEqual((self.checkout/"db.py").read_bytes(),DB.encode())

    def test_trace_source_api_only_reads_recorded_snapshot_locations_and_reports_drift(self):
        _,finding=self.proposed()
        (self.checkout/".env").write_text("DUMMY_PRIVATE_VALUE=never-show-this-fixture",encoding="utf-8")
        server=Server(("127.0.0.1",0),self.engine);thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
        try:
            url=f"http://127.0.0.1:{server.server_port}/api/findings/{finding['id']}/trace"
            with urllib.request.urlopen(url+'?trace=0&step=0&path=.env') as response:value=json.load(response)
            self.assertEqual(value["path"],"api.py");self.assertFalse(value["stale"])
            self.assertNotIn("never-show-this-fixture",json.dumps(value))
            with self.assertRaises(urllib.error.HTTPError) as invalid:urllib.request.urlopen(url+'?step=999')
            self.assertEqual(invalid.exception.code,400)
            (self.checkout/"api.py").write_bytes((API+'# changed\n').encode())
            with urllib.request.urlopen(url) as response:self.assertTrue(json.load(response)["stale"])
        finally:server.shutdown();server.server_close();thread.join()
