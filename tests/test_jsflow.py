import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from app import ROOT
from rivet import jsflow, parsing
from rivet.engine import Engine
from rivet.gates import quality_gate
from rivet.inspection import analyze
from rivet.storage import Store

NATIVE=parsing.public()["available"]


@unittest.skipUnless(NATIVE,"Optional native grammar wheels are not installed")
class NativeJavaScriptFlowCase(unittest.TestCase):
    def inspect(self,files):
        findings,graph=analyze(files)
        self.assertEqual(graph["jsDataflow"]["status"],"bounded",graph["jsDataflow"])
        return [f for f in findings if f.get("dataflow",{}).get("kind")=="bounded-js-ts-taint"],graph

    def test_cross_file_typescript_named_alias_arguments_returns_and_dom_sink(self):
        findings,graph=self.inspect({"api.ts":"import { render as show } from './view';\nexport function handler(req: Request, el: Element) {const message=req.query.name; return show(el,message);}\n",
            "view.ts":"export function render(el: Element, value: string) { const result=value; el.innerHTML=result; return result;}\n"})
        self.assertEqual(len(findings),1,findings)
        trace=findings[0]["dataflow"]["traces"][0]
        self.assertEqual(trace[0]["path"],"api.ts");self.assertEqual(trace[-1]["path"],"view.ts")
        self.assertTrue(any(s["kind"]=="argument" for s in trace));self.assertTrue(findings[0]["dataflow"]["uncertain"])
        self.assertGreaterEqual(findings[0]["confidence"],.8)

    def test_default_namespace_commonjs_exports_and_destructured_require(self):
        for files in [
            {"api.js":"import render from './view'; export const handle=(req,el)=>render(el,req.body.value);","view.js":"export default function render(el, value) {el.innerHTML=value;}"},
            {"api.js":"import * as view from './view'; function handle(req,el) {view.render(el,req.query.name);}","view.js":"export const render=(el,value)=>{el.outerHTML=value;};"},
            {"api.cjs":"const { render: show }=require('./view.cjs'); module.exports=(req,el)=>show(el,req.params.name);","view.cjs":"const render=(el,value)=>{el.innerHTML=value;}; module.exports={render};"},
            {"api.js":"import {show} from './bridge'; function handle(req,el){show(el,req.query.x);}","bridge.js":"export {render as show} from './view';","view.js":"export function render(el,value){el.innerHTML=value;}"},
            {"api.cjs":"const show=require('./view.cjs'); module.exports=(req,el)=>show(el,req.body.html);","view.cjs":"module.exports=function(el,value){el.innerHTML=value;};"},
        ]:
            with self.subTest(files=list(files)):
                findings,_=self.inspect(files);self.assertTrue(any(f["rule"]=="security.dom-html" for f in findings),findings)

    def test_explicit_browser_and_process_sources_and_unknown_transformations(self):
        cases=["eval(location.search)","eval(window.location.hash)","eval(process.argv[2])",
            "globalThis.eval(globalThis.location.search)", "window.document.write(window.location.hash)",
            "const p=new URLSearchParams(location.search); eval(p.get('code'))", "const data=prompt('Enter'); eval(sanitize(data))"]
        for source in cases:
            with self.subTest(source=source):
                findings,_=self.inspect({"main.js":source});expected="security.dom-html" if "document.write" in source else "security.js-eval"
                self.assertTrue(any(f["rule"]==expected for f in findings),findings)
        findings,_=self.inspect({"api.js":"import {decorate} from './helper'; function handler(req){eval(decorate(req.query.code));}","helper.js":"export function decorate(x){return '['+x+']';}"})
        trace=findings[0]["dataflow"]["traces"][0]
        self.assertIn("return",[s["kind"] for s in trace]);self.assertIn("call-return",[s["kind"] for s in trace])

    def test_parameterized_queries_argument_array_processes_and_literals_do_not_make_flows(self):
        findings,_=self.inspect({"main.js":"import {spawn,execFile} from 'node:child_process'; function handle(req,db) {const value=req.query.name; db.query('SELECT * FROM users WHERE name=?',[value]); spawn('echo',[value]); execFile('echo',[value]); const safe='literal'; eval(safe);}"})
        self.assertEqual(findings,[])

    def test_generic_parameters_shadowed_globals_builtins_and_request_fields_are_not_sources(self):
        sources=["function show(value,el){el.innerHTML=value;}",
            "function run(location,process,window){eval(location.search);eval(process.argv[2]);eval(window.location.hash);}",
            "function eval(x) {return x}; eval(location.search)",
            "const req={query:{name:'safe'}}; eval(req.query.name)",
            "function f(){ const require=(x)=>({exec:()=>1}); const cp=require('child_process'); cp.exec(location.search); }"]
        for source in sources:
            with self.subTest(source=source):self.assertEqual(self.inspect({"main.js":source})[0],[])

    def test_lexical_branch_shadowing_early_returns_and_literal_short_circuit(self):
        positive="function run(req,flag){let x=req.query.x; if(flag){let x='safe';} eval(x); }"
        self.assertTrue(self.inspect({"main.js":positive})[0])
        for source in ["function run(req){let x=req.query.x; x='safe'; eval(x);}",
            "function run(req){if(true){return 'safe';} eval(req.query.x);}",
            "const x=false && location.search; eval(x)", "const x=true ? 'safe' : location.search; eval(x)",
            "const x=false ?? location.search; eval(x)","const x='safe' || location.search; eval(x)","while(false){eval(location.search)}"]:
            with self.subTest(source=source):self.assertEqual(self.inspect({"main.js":source})[0],[])

    def test_destructured_request_alias_await_and_typescript_wrappers_preserve_flow(self):
        findings,_=self.inspect({"main.ts":"export async function handler(request: Request, el: Element) {const {query: {name}}=request; const value = (await name) as string; el.innerHTML=value!; }"})
        self.assertTrue(any(f["rule"]=="security.dom-html" for f in findings))

    def test_shell_and_vm_import_identity_and_literal_shell_options(self):
        for source,rule in [
            ("import {exec as launch} from 'node:child_process'; launch(location.search)","security.js-shell-injection"),
            ("const cp=require('child_process'); cp.spawn(location.search,[],{shell:true});","security.js-shell-injection"),
            ("import vm from 'node:vm'; vm.runInNewContext(location.hash,{})","security.js-vm-execution"),
            ("const Fn=Function; new Fn(location.search)","security.js-eval"),
            ("function handler(req,db){const query='SELECT '+req.query.name; db.query(query);}","security.js-sql-injection"),
        ]:
            with self.subTest(source=source):self.assertTrue(any(f["rule"]==rule for f in self.inspect({"main.js":source})[0]))

    def test_jsx_unsafe_html_is_distinct_from_normal_text_children(self):
        unsafe="export const View=(req:any)=><main dangerouslySetInnerHTML={{__html:req.body.html}}/>;"
        self.assertTrue(any(f["rule"]=="security.dom-html" for f in self.inspect({"view.tsx":unsafe})[0]))
        self.assertEqual(self.inspect({"view.tsx":"export const View=(req:any)=><main>{req.body.html}</main>;"})[0],[])

    def test_callable_alternatives_and_unknown_sanitizers_are_conservative(self):
        findings,_=self.inspect({"main.js":"const run=flag ? eval : (x)=>x; run(location.search);"})
        self.assertTrue(any(f["rule"]=="security.js-eval" for f in findings))
        findings,_=self.inspect({"main.js":"import escape from 'some-sanitizer'; document.write(escape(location.hash));"})
        self.assertTrue(findings[0]["dataflow"]["uncertain"])

    def test_checkout_code_is_never_imported_or_executed_and_labels_omit_literals(self):
        with tempfile.TemporaryDirectory() as temp:
            marker=Path(temp)/"must-not-exist"
            source="const fs=require('fs'); fs.writeFileSync("+json.dumps(str(marker)) +",'bad'); const value=getCallable('DUMMY_SECRET_LITERAL').convert(location.search); eval(value);"
            findings,_=self.inspect({"main.js":source,"tree_sitter.py":"raise AssertionError('do not import checkout')"})
            self.assertFalse(marker.exists())
            self.assertNotIn("DUMMY_SECRET_LITERAL",json.dumps([f["dataflow"] for f in findings]))

    def test_native_node_budget_and_recursion_prevent_green_gate(self):
        findings,graph=analyze({"a.js":"const a=["+"1,"*32_000+"];", "b.js":"const b=["+"1,"*32_000+"];"})
        self.assertTrue(graph["jsDataflow"]["budgetExceeded"],graph["jsDataflow"])
        self.assertEqual(quality_gate({"status":"completed","coverage":{"jsDataflow":graph["jsDataflow"]}},[])["state"],"incomplete")
        _,graph=analyze({"main.js":"function repeat(x){return repeat(x)}; repeat(location.search);"})
        self.assertTrue(graph["jsDataflow"]["budgetExceeded"])
        _,graph=analyze({"many.js":"\n".join("function f"+str(i)+"(){return 1}" for i in range(301))})
        self.assertTrue(graph["jsDataflow"]["budgetExceeded"])

    def test_incomplete_native_flow_withholds_evaluation_and_partial_dialect_scope(self):
        original=analyze
        def incomplete(*args,**kwargs):
            findings,graph=original(*args,**kwargs)
            graph["jsDataflow"]={"budgetExceeded":True,"reasons":["authored worker exhaustion fixture"]}
            return findings,graph
        with tempfile.TemporaryDirectory() as temp,patch("rivet.evaluations.analyze",side_effect=incomplete):
            engine=Engine(Store(temp),ROOT);record=engine.evaluations.start(limit=1,synchronous=True)
            self.assertFalse(record["complete"])
            self.assertTrue(any("JS/TS dataflow" in error for error in record["cases"][0]["errors"]))
        result=jsflow.scan({"available.js":"const a=1;","missing.ts":"const b=2;"},{"available.js":{"status":"parsed"},"missing.ts":{"status":"unavailable"}})
        self.assertEqual(result["coverage"]["status"],"incomplete");self.assertTrue(result["coverage"]["budgetExceeded"])


class JavaScriptWorkerContractCase(unittest.TestCase):
    def test_missing_native_support_is_explicit_without_execution(self):
        with patch("rivet.verification.execute") as execution:
            result=jsflow.scan({"main.ts":"const a=1"},{"main.ts":{"status":"unavailable"}})
        self.assertEqual(result["coverage"]["status"],"unavailable");execution.assert_not_called()

    def test_worker_failure_malformed_or_unbound_locations_are_incomplete(self):
        valid={"issues":[],"coverage":{"status":"bounded","budgetExceeded":False}}
        for response in [{"status":"failed","output":"","outputTruncated":False},
            {"status":"passed","output":json.dumps({**valid,"issues":[{"path":"../secret","line":1}]}),"outputTruncated":False},
            {"status":"passed","output":json.dumps(valid),"outputTruncated":True}]:
            with self.subTest(response=response["status"]),patch("rivet.verification.execute",return_value=response),patch.object(jsflow,"CACHE",{}):
                result=jsflow.scan({"main.ts":"const a=1"},{"main.ts":{"status":"parsed"}})
                self.assertEqual(result["coverage"]["status"],"incomplete")


@unittest.skipUnless(NATIVE,"Optional native grammar wheels are not installed")
class JavaScriptPatchCase(unittest.TestCase):
    def test_cross_file_patch_recheck_sarif_and_worker_identity_apply_guard(self):
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp);source=root/"repo";source.mkdir()
            (source/"api.ts").write_text("import {render} from './view'; export function handler(req: Request,el: Element){render(el,req.query.value);}",encoding="utf-8")
            before="export function render(el: Element,value: string){el.innerHTML=value;}"
            (source/"view.ts").write_text(before,encoding="utf-8")
            engine=Engine(Store(root/"db"),ROOT);repo=engine.add_repo({"path":str(source)})
            run=engine.start_scan(repo["id"],cloud=False,synchronous=True,source={"kind":"pull_request","head":"a"*40,"paths":["api.ts"]})
            finding=next(f for f in engine.findings(run["id"]) if f.get("dataflow"))
            self.assertEqual(finding["path"],"view.ts")
            self.assertTrue(engine.report(run["id"],True)["runs"][0]["results"][0].get("codeFlows"))
            finding["fix"]={"path":"view.ts","old":before,"new":before.replace("innerHTML","textContent")}
            proposed=engine.patches.create(repo,finding)
            ready=engine.patches.verify(repo,proposed)
            self.assertEqual(ready["status"],"ready",ready)
            with patch("rivet.jsflow.fingerprint",return_value="different-worker"):
                with self.assertRaisesRegex(ValueError,"Analysis engine"):engine.patches.apply(repo,ready)
            original=Path.read_bytes
            def changed(path):return original(path)+b"\n# authored deployment drift" if path.name=="jsflow.py" else original(path)
            with patch.object(Path,"read_bytes",changed):
                with self.assertRaisesRegex(ValueError,"restart Rivet"):engine.patches.apply(repo,ready)
            self.assertEqual((source/"view.ts").read_text(),before)


if __name__=="__main__":unittest.main()
