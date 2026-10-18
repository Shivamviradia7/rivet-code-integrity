import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from app import ROOT
from rivet import parsing
from rivet.engine import Engine
from rivet.inspection import analyze
from rivet.storage import Store

NATIVE=parsing.public()["available"]
MISSING={"versions":{k:None for k in ["tree-sitter","tree-sitter-javascript","tree-sitter-typescript"]},"available":False,"mode":"optional-native-subprocess"}


class ParserCase(unittest.TestCase):
    def setUp(self):
        parsing.CACHE.clear()
        self.temp=tempfile.TemporaryDirectory(prefix="rivet-parser-test-");self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)

    @unittest.skipUnless(NATIVE,"Optional grammar wheels are not installed")
    def test_real_jsx_tsx_typescript_and_error_recovery_is_not_success(self):
        files={"a.jsx":"export const A=()=> <div>Hello</div>;","b.tsx":"import React from 'react'; export const B=()=> <span/>;",
            "c.ts":"export function count(x: number): number { return x + 1; }","bad.ts":"const broken: = ;","bad.tsx":"export const B = () => <div>"}
        result=parsing.scan(files)
        for path in ["a.jsx","b.tsx","c.ts"]:self.assertEqual(result[path]["status"],"parsed",result[path])
        for path in ["bad.ts","bad.tsx"]:self.assertEqual(result[path]["status"],"invalid",result[path])
        self.assertEqual(result["b.tsx"]["imports"][0]["module"],"react")

    @unittest.skipUnless(NATIVE,"Optional grammar wheels are not installed")
    def test_comments_and_strings_do_not_become_findings_or_import_edges(self):
        source='''// import ghost from "./ghost"; eval(user)
const text = "eval(user) element.innerHTML = data readFileSync(path)";
import {value} from "./real";
function show(data: string) { element.innerHTML = data; }
'''
        files={"a.ts":source,"ghost.ts":"export const ghost=1;","real.ts":"export const value=1;"}
        findings,graph=analyze(files)
        self.assertEqual([(e["target"],e["line"]) for e in graph["edges"]],[("real.ts",3)])
        self.assertEqual([(f["rule"],f["line"]) for f in findings],[("security.dom-html",4)])
        self.assertTrue(all(c["status"]=="parsed" for c in graph["parserCoverage"]))

    @unittest.skipUnless(NATIVE,"Optional grammar wheels are not installed")
    def test_source_and_checkout_shadow_modules_are_not_executed(self):
        marker=self.root/"must-not-exist"
        source="require('fs').writeFileSync("+json.dumps(str(marker))+", 'bad');"
        result=parsing.scan({"danger.js":source,"tree_sitter.py":"raise RuntimeError('must not import source')"})
        self.assertEqual(result["danger.js"]["status"],"parsed")
        self.assertFalse(marker.exists())

    def test_absent_parser_is_explicit_and_keeps_existing_heuristic_workflow(self):
        with patch("rivet.parsing.public",return_value=MISSING),patch("rivet.parsing.execute") as execution:
            findings,graph=analyze({"a.ts":"element.innerHTML = value;"})
            self.assertEqual(graph["parserCoverage"][0]["status"],"unavailable")
            self.assertEqual(findings[0]["rule"],"security.dom-html")
            execution.assert_not_called()

    def test_worker_failure_and_malformed_records_are_incomplete(self):
        available={**MISSING,"versions":{k:"fixture" for k in MISSING["versions"]},"available":True}
        for execution in [{"status":"failed","outputTruncated":False,"output":""},
                          {"status":"passed","outputTruncated":False,"output":json.dumps({"a.ts":{"status":"parsed","parser":"fixture","imports":[{"line":True,"module":"x","kind":"import"}],"symbols":[],"risks":[],"diagnostics":[]}})}]:
            with patch("rivet.parsing.public",return_value=available),patch("rivet.parsing.execute",return_value=execution):
                self.assertEqual(parsing.scan({"a.ts":"const x=1;"})["a.ts"]["status"],"incomplete")

    def test_evaluation_with_failed_parse_withholds_complete_metrics(self):
        engine=Engine(Store(self.root/"db"),ROOT)
        original=analyze
        def incomplete(*args,**kwargs):
            found,graph=original(*args,**kwargs)
            graph["parseErrors"].append({"path":"fixture.ts","error":"Parser timed out"})
            return found,graph
        with patch("rivet.evaluations.analyze",side_effect=incomplete):
            result=engine.evaluations.start(limit=1,synchronous=True)
        self.assertFalse(result["complete"])
        self.assertIn("Parser timed out",result["cases"][0]["errors"][0])

    @unittest.skipUnless(NATIVE,"Optional grammar wheels are not installed")
    def test_large_tree_exhaustion_is_visible_without_a_clean_result(self):
        result=parsing.scan({"large.js":";"*60_000})["large.js"]
        self.assertEqual(result["status"],"incomplete",result)
        self.assertIn("budget",result["diagnostics"][0]["message"])

    def proposal(self,after):
        checkout=self.root/"checkout";checkout.mkdir()
        source="export function show(value: string) { element.innerHTML = value; }\n"
        (checkout/"view.tsx").write_bytes(source.encode("utf-8"))
        engine=Engine(Store(self.root/"db"),ROOT)
        repo=engine.add_repo({"path":str(checkout)})
        run=engine.start_scan(repo["id"],cloud=False,synchronous=True)
        finding=next(f for f in engine.findings(run["id"]) if f["rule"]=="security.dom-html")
        finding["fix"]={"path":"view.tsx","old":source,"new":after}
        proposed=engine.patches.create(repo,finding)
        return engine,repo,proposed

    def test_missing_tsx_grammar_blocks_application(self):
        with patch("rivet.parsing.public",return_value=MISSING):
            engine,repo,proposed=self.proposal("export function show(value: string) { element.textContent = value; }\n")
            blocked=engine.patches.verify(repo,proposed)
            self.assertEqual(blocked["status"],"blocked")
            self.assertTrue(any(c["status"]=="unavailable" for c in blocked["verification"]["checks"]))
            with self.assertRaises(ValueError):engine.patches.apply(repo,blocked)

    @unittest.skipUnless(NATIVE,"Optional grammar wheels are not installed")
    def test_tsx_patch_syntax_and_stale_grammar_apply_guard(self):
        engine,repo,proposed=self.proposal("export function show(value: string) { element.textContent = value; }\n")
        ready=engine.patches.verify(repo,proposed)
        self.assertEqual(ready["status"],"ready",ready)
        self.assertIn("tree_sitter_typescript",next(c["detail"] for c in ready["verification"]["checks"] if c["name"].startswith("Syntax")))
        with patch("rivet.parsing.fingerprint",return_value="changed"):
            with self.assertRaisesRegex(ValueError,"Parser runtime"):engine.patches.apply(repo,ready)
        engine.patches.apply(repo,ready)
        self.assertIn("textContent",(self.root/"checkout/view.tsx").read_text())

    @unittest.skipUnless(NATIVE,"Optional grammar wheels are not installed")
    def test_invalid_tsx_patch_is_blocked(self):
        engine,repo,proposed=self.proposal("export function show(value: string) { element.textContent = value; \n")
        blocked=engine.patches.verify(repo,proposed)
        self.assertEqual(blocked["status"],"blocked")
        with self.assertRaises(ValueError):engine.patches.apply(repo,blocked)
