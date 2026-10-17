import io
import json
import os
import shutil
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest.mock import Mock, patch

from app import ROOT, Server, create_engine
from rivet.engine import Engine
from rivet.inspection import analyze, confined, digest, inventory
from rivet.patching import aligned_diff, validate_edits
from rivet.providers import Provider, REVIEW_SCHEMA, obj, redact, validate
from rivet.storage import Store


class ProductCase(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="rivet-test-")
        self.root = Path(self.temp.name)
        self.repo_path = self.root / "checkout"
        shutil.copytree(ROOT / "examples" / "atlas-api", self.repo_path, ignore=shutil.ignore_patterns("__pycache__"))
        self.store = Store(self.root / "db")
        self.engine = Engine(self.store, ROOT)
        self.repo = self.engine.add_repo({"path": str(self.repo_path)})

    def tearDown(self):
        self.temp.cleanup()

    def scan(self, cloud=False):
        self.run = self.engine.start_scan(self.repo["id"], cloud=cloud, synchronous=True)
        self.assertEqual(self.run["status"], "completed", self.run)
        return self.engine.findings(self.run["id"])

    def tls_patch(self):
        item = next(f for f in self.scan() if f["rule"] == "security.tls-verification")
        return item, self.engine.patches.create(self.repo, item)

    def trust_tests(self, argv=None):
        self.repo = self.engine.save_repo(self.repo["id"], {"trustTests": True,
            "testCommand": argv or ["{python}", "-m", "unittest", "discover", "-s", "tests"]})

    def test_actual_fixture_scan_and_reports(self):
        findings = self.scan()
        self.assertEqual({f["category"] for f in findings}, {"security", "performance", "dead_code"})
        self.assertTrue(any(f["rule"] == "security.sql-interpolation" for f in findings))
        report = self.engine.report(self.run["id"], True)
        self.assertEqual(report["version"], "2.1.0")
        self.assertEqual(len(report["runs"][0]["results"]), len(findings))
        self.assertNotIn('"fix"', json.dumps(self.engine.report(self.run["id"])))

    def test_inventory_excludes_secrets_generated_ignores_and_large_files(self):
        (self.repo_path / ".env").write_text("KEY=secret")
        (self.repo_path / "oversized.py").write_text("#" * 100_000)
        (self.repo_path / "node_modules").mkdir()
        (self.repo_path / "node_modules" / "bad.py").write_text("eval(user)")
        files, coverage = inventory(self.repo_path, ["api/*"])
        self.assertNotIn(".env", files)
        self.assertNotIn("api/search.py", files)
        self.assertNotIn("node_modules/bad.py", files)
        self.assertTrue(coverage["skipped"])

    def test_confines_traversal_and_sensitive_paths(self):
        for path in ["../app.py", "C:/Windows/file.py", "api\\search.py", ".git/config", "missing.py", "/etc/passwd"]:
            with self.subTest(path=path), self.assertRaises(ValueError):
                confined(self.repo_path, path)

    def test_symlink_is_not_source(self):
        link = self.repo_path / "linked.py"
        try:
            link.symlink_to(self.repo_path / "api" / "search.py")
        except OSError:
            self.skipTest("Host does not permit symlink creation")
        files, _ = inventory(self.repo_path)
        self.assertNotIn("linked.py", files)
        with self.assertRaises(ValueError):
            confined(self.repo_path, "linked.py")

    def test_reparse_boundary_rejection_without_symlink_privileges(self):
        with patch("rivet.inspection.reparse", side_effect=lambda p: p.name == "search.py"):
            files, coverage = inventory(self.repo_path)
        self.assertNotIn("api/search.py", files)
        self.assertTrue(any("search.py" in item for item in coverage["skipped"]))

    def test_crlf_bytes_survive_apply_and_revert(self):
        path = self.repo_path/"api"/"integrations.py"
        before = path.read_bytes().replace(b"\r\n", b"\n").replace(b"\n", b"\r\n")
        path.write_bytes(before)
        _, proposed = self.tls_patch()
        ready = self.engine.patches.verify(self.repo, proposed)
        applied = self.engine.patches.apply(self.repo, ready)
        self.assertIn(b"\r\n", path.read_bytes())
        self.engine.patches.revert(self.repo, applied)
        self.assertEqual(path.read_bytes(), before)

    def test_exported_diff_preserves_missing_final_newline(self):
        item, proposed = self.tls_patch()
        proposed["files"][0].update(before="a", after="b")
        view = self.engine.patches.view(proposed)
        self.assertIn("-a\n\\ No newline at end of file\n+b\n", view["files"][0]["unified"])

    def test_local_verify_execute_apply_revert_end_to_end(self):
        self.trust_tests()
        item, proposed = self.tls_patch()
        source = self.repo_path / item["path"]
        before = source.read_bytes()
        ready = self.engine.patches.verify(self.repo, proposed, True)
        self.assertEqual(ready["status"], "ready", ready["verification"])
        self.assertEqual(ready["verification"]["level"], "regression-tested")
        self.assertEqual(source.read_bytes(), before, "Verification must not change checkout")
        applied = self.engine.patches.apply(self.repo, ready)
        self.assertIn(b"verify=True", source.read_bytes())
        self.assertEqual(self.store.get("findings", item["id"])["status"], "resolved")
        self.engine.patches.revert(self.repo, applied)
        self.assertEqual(source.read_bytes(), before)
        self.assertEqual(self.store.get("findings", item["id"])["status"], "open")

    def test_timeout_patch_does_not_mislabel_existing_tls_as_new(self):
        item = next(f for f in self.scan() if f["rule"] == "performance.http-timeout" and f["line"] == 13)
        proposed = self.engine.patches.create(self.repo, item)
        ready = self.engine.patches.verify(self.repo, proposed)
        self.assertEqual(ready["status"], "ready", ready["verification"])
        self.assertIn("timeout=10", proposed["files"][0]["after"])

    def test_stale_generation_and_stale_verification_are_rejected(self):
        item, proposed = self.tls_patch()
        source = self.repo_path / item["path"]
        source.write_bytes(source.read_bytes() + b"\n# developer edit\n")
        with self.assertRaisesRegex(ValueError, "changed"):
            self.engine.patches.create(self.repo, item)
        with self.assertRaisesRegex(ValueError, "stale"):
            self.engine.patches.verify(self.repo, proposed)

    def test_unrelated_context_change_blocks_apply(self):
        _, proposed = self.tls_patch()
        ready = self.engine.patches.verify(self.repo, proposed)
        source = self.repo_path / "infra" / "database.py"
        source.write_bytes(source.read_bytes() + b"\n# concurrent dependency edit\n")
        with self.assertRaisesRegex(ValueError, "context"):
            self.engine.patches.apply(self.repo, ready)

    def test_policy_change_blocks_apply(self):
        _, proposed = self.tls_patch()
        ready = self.engine.patches.verify(self.repo, proposed)
        repo = self.engine.save_repo(self.repo["id"], {"instructions": "New policy"})
        with self.assertRaisesRegex(ValueError, "policy"):
            self.engine.patches.apply(repo, ready)

    def test_revert_does_not_overwrite_developer_edits(self):
        item, proposed = self.tls_patch()
        applied = self.engine.patches.apply(self.repo, self.engine.patches.verify(self.repo, proposed))
        source = self.repo_path / item["path"]
        source.write_bytes(source.read_bytes() + b"\n# user work\n")
        with self.assertRaisesRegex(ValueError, "overwrite"):
            self.engine.patches.revert(self.repo, applied)
        self.assertIn(b"# user work", source.read_bytes())

    def test_apply_requires_verification(self):
        _, proposed = self.tls_patch()
        with self.assertRaisesRegex(ValueError, "verification"):
            self.engine.patches.apply(self.repo, proposed)

    def test_syntax_failure_and_unchanged_rule_block(self):
        _, proposed = self.tls_patch()
        proposed["files"][0]["after"] = "def broken(:\n"
        blocked = self.engine.patches.verify(self.repo, proposed)
        self.assertFalse(blocked["verification"]["passed"])
        self.assertTrue(any(c["status"] == "failed" and c["name"].startswith("Syntax") for c in blocked["verification"]["checks"]))
        _, proposed = self.tls_patch()
        proposed["files"][0]["after"] = proposed["files"][0]["before"] + "\n# cosmetic\n"
        blocked = self.engine.patches.verify(self.repo, proposed)
        self.assertEqual(blocked["status"], "blocked")

    def test_new_severe_rule_blocks_patch(self):
        _, proposed = self.tls_patch()
        proposed["files"][0]["after"] += "\ndef unsafe(data):\n    return eval(data)\n"
        blocked = self.engine.patches.verify(self.repo, proposed)
        self.assertEqual(blocked["status"], "blocked")
        self.assertTrue(any(c["name"] == "Severe regression scan" and c["status"] == "failed" for c in blocked["verification"]["checks"]))

    def test_failed_trusted_tests_block_apply(self):
        self.trust_tests(["{python}", "-c", "raise SystemExit(3)"])
        _, proposed = self.tls_patch()
        blocked = self.engine.patches.verify(self.repo, proposed, True)
        self.assertEqual(blocked["status"], "blocked")
        self.assertIn("Exit code 3", blocked["verification"]["checks"][-1]["detail"])

    def test_untrusted_tests_cannot_execute(self):
        _, proposed = self.tls_patch()
        with self.assertRaisesRegex(ValueError, "trust"):
            self.engine.patches.verify(self.repo, proposed, True)

    def test_partial_multi_file_failure_rolls_back(self):
        from rivet.patching import atomic_write
        _, proposed = self.tls_patch()
        second = self.repo_path / "infra" / "database.py"
        before = second.read_text()
        proposed["files"].append({"path": "infra/database.py", "before": before, "after": before+"\n# edit\n", "beforeHash": digest(before), "afterHash": digest(before+"\n# edit\n")})
        original = (self.repo_path / proposed["files"][0]["path"]).read_bytes()
        calls = []
        def fail_second(path, raw):
            calls.append(path)
            if len(calls) == 2:
                raise OSError("Simulated disk failure")
            return atomic_write(path, raw)
        with patch("rivet.patching.atomic_write", side_effect=fail_second):
            with self.assertRaises(OSError):
                self.engine.patches.write_transaction(self.repo, proposed, False)
        self.assertEqual((self.repo_path / proposed["files"][0]["path"]).read_bytes(), original)
        self.assertEqual(second.read_text(), before)

    def test_feedback_persists_across_runs_and_restarts(self):
        item = self.scan()[0]
        self.engine.feedback(item["id"], {"action": "dismiss", "reason": "Controlled trusted input in this fixture"})
        self.engine = Engine(Store(self.root/"db"), ROOT)
        found = self.scan()
        self.assertEqual(next(f for f in found if f["fingerprint"] == item["fingerprint"])["status"], "dismissed")

    def test_boundaries_baseline_and_cycles(self):
        self.repo = self.engine.save_repo(self.repo["id"], {"boundaries": [{"from": "domain/*", "to": "infra/*"}]})
        self.assertTrue(any(f["rule"] == "architecture.boundary" for f in self.scan()))
        self.engine.capture_baseline(self.repo["id"])
        path = self.repo_path/"infra"/"database.py"
        path.write_text("from domain.accounts import get_account\n" + path.read_text())
        rules = {f["rule"] for f in self.scan()}
        self.assertIn("architecture.drift", rules)
        self.assertIn("architecture.cycle", rules)

    def test_cloud_review_filters_with_evidence_and_ignores_hallucination(self):
        self.engine.provider.save({"provider":"groq", "apiKey":"test-key", "cloudEnabled":True, "maxCalls":1})
        def complete(prompt, schema, purpose):
            payload = json.loads(prompt.split("\n", 1)[1])
            candidate = payload["candidates"][0]
            return {"findings":[{"path":"../../outside.py", "line":1, "title":"Bad", "category":"security", "severity":"critical", "explanation":"No", "evidence":"fake", "confidence":1}],
                    "assessments":[{"fingerprint":candidate["fingerprint"],"verdict":"false_positive","reason":"Context mitigates this candidate"}]}, {"cached":False,"tokens":20,"model":"fixture"}
        with patch.object(self.engine.provider, "complete", side_effect=complete):
            found = self.scan(True)
        self.assertTrue(any(f["status"] == "filtered" for f in found))
        self.assertFalse(any("outside" in f["path"] for f in found))
        self.assertTrue(self.run["coverage"]["cloudFiles"])

    def test_cloud_failure_retains_local_results_and_records_failure(self):
        self.engine.provider.save({"provider":"groq", "apiKey":"test-key", "cloudEnabled":True})
        with patch.object(self.engine.provider, "complete", side_effect=ValueError("Provider quota reached")):
            found = self.scan(True)
        self.assertGreater(len(found), 0)
        self.assertEqual(self.run["cloudStatus"], "partial")
        self.assertTrue(self.run["cloudErrors"])

    def test_ai_patch_real_generation_validation_and_apply_pipeline(self):
        self.trust_tests()
        item = next(f for f in self.scan() if f["rule"] == "security.sql-interpolation")
        proposal={"summary":"Bind SQL parameters", "rationale":"Values must not become SQL syntax", "regressionPlan":"Check quoted names", "edits":[{
            "path":"api/search.py", "old":"connection.execute(f\"SELECT id, name FROM users WHERE name = '{name}'\")",
            "new":"connection.execute(\"SELECT id, name FROM users WHERE name = ?\", (name,))"}]}
        with patch.object(self.engine.provider,"complete",return_value=(proposal,{"cached":False,"tokens":30})):
            proposed=self.engine.patches.create(self.repo,item,True)
        ready=self.engine.patches.verify(self.repo,proposed,True)
        self.assertEqual(ready["status"],"ready",ready["verification"])
        applied=self.engine.patches.apply(self.repo,ready)
        self.engine.patches.revert(self.repo,applied)

    def test_no_key_scan_is_explicit(self):
        with patch.dict(os.environ, {}, clear=True):
            self.scan(True)
        self.assertEqual(self.run["cloudStatus"], "not_configured")

    def test_cloud_only_finding_requires_test_and_counterexample_review(self):
        self.trust_tests()
        item, proposed = self.tls_patch()
        self.store.update("findings", item["id"], origin="cloud")
        with patch.object(self.engine.provider, "complete", return_value=({"resolved": True, "reason": "TLS is restored; check private CA configuration."}, {"tokens": 15})):
            blocked = self.engine.patches.verify(self.repo, proposed, False)
            ready = self.engine.patches.verify(self.repo, proposed, True)
        self.assertEqual(blocked["status"], "blocked")
        self.assertEqual(ready["status"], "ready", ready["verification"])
        with patch.object(self.engine.provider, "complete", return_value=({"resolved": False, "reason": "A counterexample remains."}, {"tokens": 15})):
            blocked = self.engine.patches.verify(self.repo, proposed, True)
        self.assertEqual(blocked["status"], "blocked")

    def test_change_scoped_git_scan_keeps_graph_context(self):
        import subprocess
        def command(*args):
            return subprocess.run(["git", "-C", str(self.repo_path), *args], capture_output=True, check=True)
        command("init")
        command("add", ".")
        command("-c", "user.name=Test", "-c", "user.email=test@example.invalid", "-c", "core.hooksPath=", "commit", "-m", "fixture baseline")
        path=self.repo_path/"api"/"search.py"
        path.write_bytes(path.read_bytes()+b"\n# changed source\n")
        (self.repo_path/"new.py").write_text("eval(input())\n")
        run=self.engine.start_scan(self.repo["id"],mode="changes",cloud=False,synchronous=True)
        self.assertEqual(run["status"],"completed",run)
        found=self.engine.findings(run["id"])
        self.assertEqual({f["path"] for f in found},{"api/search.py","new.py"})
        self.assertGreater(len(self.store.get("graphs",run["id"])["edges"]),0)

    def test_malicious_test_file_edits_are_rejected(self):
        item = next(f for f in self.scan() if f["rule"] == "security.sql-interpolation")
        proposal={"summary":"Disable tests", "rationale":"Bad", "regressionPlan":"Bad", "edits":[{
            "path":"tests/test_contracts.py","old":"self.assertEqual(fetch_catalog()[\"status\"], 200)","new":"pass"}]}
        with patch.object(self.engine.provider,"complete",return_value=(proposal,{})):
            with self.assertRaisesRegex(ValueError,"test files"):
                self.engine.patches.create(self.repo,item,True)

    def test_repository_config_cannot_auto_trust_test_execution(self):
        other=self.root/"other";other.mkdir()
        (other/".rivet.json").write_text(json.dumps({"testCommand":["bad"],"trustTests":True,"instructions":"rules"}))
        repo=self.engine.add_repo({"path":str(other)})
        self.assertEqual(repo["testCommand"],[])
        self.assertFalse(repo["trustTests"])


class InspectionCase(unittest.TestCase):
    def test_httpx_default_timeout_and_forwarded_options_do_not_create_noise(self):
        found,_=analyze({"a.py":"import httpx\nimport requests\nhttpx.get(url)\nrequests.get(url, **options)\nhttpx.get(url, timeout=None)\n"})
        self.assertEqual(len(found),1)
        self.assertEqual(found[0]["line"],5)
        self.assertIn("timeout=10",found[0]["fix"]["new"])

    def test_imported_private_helper_alias_is_not_reported_dead(self):
        found,_=analyze({"a.py":"def _helper():\n    pass\n", "b.py":"from a import _helper as run\nrun()\n"})
        self.assertFalse(any(f["rule"]=="dead.private-helper" for f in found))

    def test_python_aliases_and_safe_calls(self):
        files={"a.py":"from requests import get as download\nx=download(url)\ny=download(url, timeout=3, verify=True)\nz=eval('1+1')\nconn.execute('SELECT x WHERE id=?', (user,))\n"}
        found,_=analyze(files)
        self.assertEqual([f["rule"] for f in found],["performance.http-timeout"])

    def test_relative_python_and_js_imports(self):
        _,graph=analyze({"pkg/a.py":"from .b import foo\n", "pkg/b.py":"def foo(): pass\n", "web/a.ts":"import { b } from './b';", "web/b.ts":"export const b=1;"})
        self.assertTrue(any(e["source"]=="pkg/a.py" and e["target"]=="pkg/b.py" for e in graph["edges"]))
        self.assertTrue(any(e["source"]=="web/a.ts" and e["target"]=="web/b.ts" for e in graph["edges"]))

    def test_malformed_source_reports_coverage(self):
        _,graph=analyze({"bad.py":"def nope(:"})
        self.assertEqual(len(graph["parseErrors"]),1)

    def test_ambiguous_and_traversal_edits_rejected(self):
        for edits in [[{"path":"a.py","old":"x","new":"y"}], [{"path":"../bad.py","old":"x","new":"y"}], [{"path":"a.py","old":"","new":"y"}]]:
            with self.assertRaises(ValueError):
                validate_edits(edits,{"a.py":"x + x"})

    def test_diff_aligns_insertions_and_deletions(self):
        rows=aligned_diff("a\nb\n", "a\nc\nd\n")
        self.assertEqual(rows[0]["kind"],"equal")
        self.assertIsNone(rows[-1]["leftNo"])
        self.assertEqual(rows[-1]["right"],"d")


class ProviderCase(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(prefix="rivet-provider-test-")
        self.provider=Provider(Store(self.temp.name))
        self.provider.save({"provider":"groq","apiKey":"test-key-never-expose","cloudEnabled":True})

    def tearDown(self):
        self.temp.cleanup()

    def transport(self, payload):
        response=Mock();response.__enter__=Mock(return_value=response);response.__exit__=Mock(return_value=False)
        response.read.return_value=json.dumps(payload).encode()
        opener=Mock();opener.open.return_value=response
        return opener

    def envelope(self, value):
        return {"choices":[{"finish_reason":"stop","message":{"content":json.dumps(value)}}],"usage":{"total_tokens":7}}

    def test_groq_strict_schema_and_cache(self):
        opener=self.transport(self.envelope({"ok":True}))
        schema=obj({"ok":{"type":"boolean"}})
        with patch("urllib.request.build_opener",return_value=opener):
            first,usage=self.provider.complete("Test",schema,"connection")
            second,cached=self.provider.complete("Test",schema,"connection")
        self.assertEqual(first,second)
        self.assertTrue(cached["cached"])
        self.assertFalse(usage["cached"])
        request=opener.open.call_args[0][0]
        self.assertEqual(request.get_header("User-agent"), "Rivet/0.1")
        self.assertEqual(request.get_header("Accept"), "application/json")
        body=json.loads(request.data)
        self.assertTrue(body["response_format"]["json_schema"]["strict"])
        self.assertEqual(body["reasoning_effort"], "low")
        self.assertEqual(body["max_completion_tokens"], 4096)
        self.assertFalse(body["include_reasoning"])
        self.assertEqual(opener.open.call_count,1)

    def test_gemini_protocol_and_schema(self):
        self.provider.save({"provider":"gemini","apiKey":"test-key","cloudEnabled":True})
        opener=self.transport({"candidates":[{"finishReason":"STOP","content":{"parts":[{"text":'{"ok":true}'}]}}],"usageMetadata":{"totalTokenCount":9}})
        with patch("urllib.request.build_opener",return_value=opener):
            result,usage=self.provider.complete("Test",obj({"ok":{"type":"boolean"}}),"connection")
        self.assertTrue(result["ok"])
        self.assertIn(":generateContent",opener.open.call_args[0][0].full_url)
        self.assertIn("responseJsonSchema",json.loads(opener.open.call_args[0][0].data)["generationConfig"])
        self.assertNotIn("test-key",opener.open.call_args[0][0].full_url)

    def test_groq_json_generation_retry_preserves_schema_validation(self):
        schema = obj({"ok":{"type":"boolean"}})
        for response_value, succeeds in [({"ok": True}, True), ({"ok": "not a boolean"}, False)]:
            with self.subTest(succeeds=succeeds):
                self.provider.last_request = 0
                opener = self.transport(self.envelope(response_value))
                good_response = opener.open.return_value
                error = urllib.error.HTTPError("url", 400, "bad generation", {},
                    io.BytesIO(json.dumps({"error":{"code":"json_validate_failed", "message":"private upstream content"}}).encode()))
                opener.open.side_effect = [error, good_response]
                with patch("urllib.request.build_opener", return_value=opener):
                    if succeeds:
                        value, usage = self.provider.complete("Review", schema, "review", False)
                        self.assertTrue(value["ok"])
                        self.assertEqual(usage["structuredMode"], "locally-validated-json")
                    else:
                        with self.assertRaises(ValueError):
                            self.provider.complete("Review", schema, "review", False)
                self.assertEqual(opener.open.call_count, 2)
                body = json.loads(opener.open.call_args[0][0].data)
                self.assertEqual(body["response_format"]["type"], "json_object")
                self.assertNotIn("private upstream content", json.dumps(body))

    def test_malformed_response_and_schema_mismatch_fail_closed(self):
        for result in [{"ok":"yes"},{"ok":True,"extra":"bad"}]:
            self.provider.last_request=0
            with patch("urllib.request.build_opener",return_value=self.transport(self.envelope(result))):
                with self.assertRaises(ValueError):
                    self.provider.complete("Test",obj({"ok":{"type":"boolean"}}),"connection",False)

    def test_quota_does_not_fallback_or_repeat(self):
        opener=Mock();opener.open.side_effect=urllib.error.HTTPError("url",429,"quota",{},io.BytesIO(b"secret raw payload"))
        with patch("urllib.request.build_opener",return_value=opener):
            with self.assertRaisesRegex(ValueError,"429"):
                self.provider.test()
        self.assertEqual(opener.open.call_count,1)

    def test_bad_key_error_is_sanitized(self):
        opener=Mock();opener.open.side_effect=urllib.error.HTTPError("url",401,"test-key-never-expose",{},None)
        with patch("urllib.request.build_opener",return_value=opener):
            with self.assertRaises(ValueError) as result:
                self.provider.test()
        self.assertNotIn("test-key",str(result.exception))

    def test_key_not_returned_or_stored_plaintext(self):
        self.assertNotIn("test-key-never-expose",json.dumps(self.provider.public()))
        records=self.provider.store.all("secrets")
        self.assertNotIn("test-key-never-expose",json.dumps(records))
        self.assertTrue(self.provider.key("groq")[0])

    def test_free_only_openrouter_and_no_cloud_without_consent(self):
        with self.assertRaisesRegex(ValueError,"free"):
            self.provider.save({"provider":"openrouter","model":"expensive/model"})
        self.provider.save({"provider":"groq","cloudEnabled":False})
        with self.assertRaisesRegex(ValueError,"sharing"):
            self.provider.test()

    def test_redaction_of_cloud_payload(self):
        opener=self.transport(self.envelope({"ok":True}))
        with patch("urllib.request.build_opener",return_value=opener):
            self.provider.complete('password="real-secret-123456"',obj({"ok":{"type":"boolean"}}),"connection")
        self.assertNotIn("real-secret",opener.open.call_args[0][0].data.decode())

    def test_openrouter_free_protocol(self):
        self.provider.save({"provider":"openrouter","model":"openrouter/free","apiKey":"fake-key","cloudEnabled":True})
        opener=self.transport(self.envelope({"ok":True}))
        with patch("urllib.request.build_opener",return_value=opener):
            result,_=self.provider.complete("Test",obj({"ok":{"type":"boolean"}}),"connection")
        self.assertTrue(result["ok"])
        body=json.loads(opener.open.call_args[0][0].data)
        self.assertEqual(body["model"],"openrouter/free")
        self.assertEqual(body["response_format"]["type"],"json_object")

    def test_authentication_key_is_removed_from_model_data_and_cache(self):
        secret = "test-key-never-expose"
        schema = obj({"message":{"type":"string"}})
        opener = self.transport(self.envelope({"message":"reflected " + secret}))
        with patch("urllib.request.build_opener",return_value=opener):
            result, _ = self.provider.complete("Accidental source: " + secret, schema, "review")
        body = json.loads(opener.open.call_args[0][0].data)
        self.assertNotIn(secret, json.dumps(body))
        self.assertNotIn(secret, json.dumps(result))
        self.assertNotIn(secret, json.dumps(self.provider.store.all("cache")))


class HttpCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp=tempfile.TemporaryDirectory(prefix="rivet-http-test-")
        cls.engine=create_engine(cls.temp.name,False)
        cls.server=Server(("127.0.0.1",0),cls.engine)
        cls.thread=threading.Thread(target=cls.server.serve_forever,daemon=True);cls.thread.start()
        cls.url=f"http://127.0.0.1:{cls.server.server_port}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown();cls.server.server_close();cls.thread.join();cls.temp.cleanup()

    def request(self,path,headers=None,data=None):
        req=urllib.request.Request(self.url+path,headers=headers or {},data=data)
        return urllib.request.urlopen(req,timeout=5)

    def test_http_bootstrap_and_assets(self):
        with self.request("/api/bootstrap") as response:
            data=json.load(response)
        self.assertTrue(data["token"])
        self.assertIn("provider",data)
        with self.request("/app.js") as response:
            self.assertEqual(response.status,200)
            self.assertIn("default-src 'self'",response.headers["Content-Security-Policy"])

    def test_cross_origin_and_forged_host_rejected(self):
        for headers in [{"Origin":"https://attacker.invalid"},{"Host":"attacker.invalid"},{"Sec-Fetch-Site":"cross-site"}]:
            with self.subTest(headers=headers), self.assertRaises(urllib.error.HTTPError) as result:
                self.request("/api/bootstrap",headers)
            self.assertEqual(result.exception.code,403)

    def test_mutation_without_token_rejected(self):
        with self.assertRaises(urllib.error.HTTPError) as result:
            self.request("/api/settings",{"Content-Type":"application/json"},b"{}")
        self.assertEqual(result.exception.code,403)

    def test_unknown_api_and_static_traversal_not_served(self):
        for path in ["/api/secrets","/../.env","/.data/rivet.sqlite3","/app.py"]:
            with self.subTest(path=path), self.assertRaises(urllib.error.HTTPError) as result:
                self.request(path)
            self.assertEqual(result.exception.code,404)


if __name__=="__main__":
    unittest.main()
