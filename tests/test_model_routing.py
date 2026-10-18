import io
import json
import math
import os
import shutil
import tempfile
import threading
import unittest
import urllib.error
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import Mock, patch

from app import ROOT
from rivet.engine import Engine
from rivet.evaluations import score
from rivet.providers import Provider, obj, validate
from rivet.storage import Store


class RoutingCase(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="rivet-routing-")
        self.addCleanup(self.temp.cleanup)
        self.store = Store(self.temp.name)
        self.provider = Provider(self.store)

    def configure(self, provider="openai", paid=True, **extra):
        return self.provider.save({"provider": provider, "apiKey": "dummy-key-for-"+provider,
            "cloudEnabled": True, "paidEnabled": paid, **extra})

    def transport(self, value, provider="openai", **updates):
        if provider == "openai":
            payload = {"status": "completed", "output": [{"type": "message", "content": [{"type":"output_text", "text":json.dumps(value)}]}],
                       "usage": {"total_tokens": 17}}
        else:
            payload = {"stop_reason":"end_turn", "content":[{"type":"text", "text":json.dumps(value)}], "usage":{"input_tokens":8,"output_tokens":9}}
        payload.update(updates)
        response=Mock();response.__enter__=Mock(return_value=response);response.__exit__=Mock(return_value=False)
        response.read.return_value=json.dumps(payload).encode()
        opener=Mock();opener.open.return_value=response
        return opener

    def test_paid_requests_are_off_by_default_even_with_a_key(self):
        self.configure(paid=False)
        with patch("urllib.request.build_opener") as transport, self.assertRaisesRegex(ValueError,"paid API consent"):
            self.provider.test()
        transport.assert_not_called()
        self.assertEqual(self.store.all("paid_budgets"), [])

    def test_openai_responses_strict_json_no_store_and_usage(self):
        self.configure()
        transport=self.transport({"ok":True})
        with patch("urllib.request.build_opener",return_value=transport):
            value,usage=self.provider.complete("Test",obj({"ok":{"type":"boolean"}}),"connection")
        request=transport.open.call_args[0][0]
        body=json.loads(request.data)
        self.assertEqual(request.full_url,"https://api.openai.com/v1/responses")
        self.assertFalse(body["store"])
        self.assertTrue(body["text"]["format"]["strict"])
        self.assertEqual(body["max_output_tokens"],4096)
        self.assertNotIn("tools",body)
        self.assertTrue(value["ok"])
        self.assertEqual(usage["tokens"],17)
        self.assertEqual(self.provider.public()["paidAttemptsToday"],1)

    def test_anthropic_messages_and_output_config(self):
        self.configure("anthropic")
        transport=self.transport({"ok":True},"anthropic")
        with patch("urllib.request.build_opener",return_value=transport):
            value,usage=self.provider.complete("Test",obj({"ok":{"type":"boolean"}}),"connection")
        request=transport.open.call_args[0][0]
        body=json.loads(request.data)
        self.assertEqual(request.full_url,"https://api.anthropic.com/v1/messages")
        self.assertEqual(request.get_header("Anthropic-version"),"2023-06-01")
        self.assertEqual(body["output_config"]["format"]["type"],"json_schema")
        self.assertEqual(body["max_tokens"],4096)
        self.assertNotIn("temperature",body)
        self.assertEqual(usage["tokens"],17)
        self.assertTrue(value["ok"])

    def test_paid_daily_limit_counts_failures_and_retries_without_cache_charges(self):
        self.configure(maxPaidCallsPerDay=2)
        transport=self.transport({"ok":True})
        error=urllib.error.HTTPError("https://api.openai.com/",500,"bad",{},io.BytesIO(b"dummy-key-secret"))
        transport.open.side_effect=[error,transport.open.return_value]
        with patch("urllib.request.build_opener",return_value=transport), patch("rivet.providers.time.sleep"):
            self.provider.complete("One",obj({"ok":{"type":"boolean"}}),"connection")
            _,usage=self.provider.complete("One",obj({"ok":{"type":"boolean"}}),"connection")
            self.assertTrue(usage["cached"])
            with self.assertRaisesRegex(ValueError,"Daily paid-request limit"):
                self.provider.complete("Two",obj({"ok":{"type":"boolean"}}),"connection")
        self.assertEqual(transport.open.call_count,2)
        self.assertEqual(self.provider.public()["paidAttemptsToday"],2)

    def test_paid_budget_is_atomic_across_concurrent_operations(self):
        self.configure(maxPaidCallsPerDay=2)
        transport=self.transport({"ok":True})
        def request(n):
            try:
                self.provider.complete(str(n),obj({"ok":{"type":"boolean"}}),"connection",False)
                return True
            except ValueError:
                return False
        with patch("urllib.request.build_opener",return_value=transport),ThreadPoolExecutor(max_workers=6) as pool:
            results=list(pool.map(request,range(6)))
        self.assertEqual(sum(results),2)
        self.assertEqual(transport.open.call_count,2)

    def test_refusal_truncation_malformed_schema_and_nonfinite_numbers_rejected(self):
        self.configure(maxPaidCallsPerDay=10)
        variants=[self.transport({"ok":True},status="incomplete"),self.transport({"ok":True},output=[{"type":"message","content":[{"type":"refusal","refusal":"private"}]}]),
                  self.transport({"ok":"yes"}),self.transport({"ok":True},"anthropic",stop_reason="max_tokens")]
        for n,transport in enumerate(variants):
            if n==3:self.configure("anthropic")
            with patch("urllib.request.build_opener",return_value=transport),self.assertRaises(ValueError):
                self.provider.complete(str(n),obj({"ok":{"type":"boolean"}}),"connection",False)
        with self.assertRaises(ValueError):
            validate(float("nan"),{"type":"number"})

    def test_route_specific_consent_and_no_automatic_fallback(self):
        self.configure("groq",paid=False)
        # Protected keys can be saved privately without changing default provider.
        self.provider.memory["openai"]="dummy-key-openai"
        self.provider.save_routing({"author":{"provider":"openai","model":"gpt-6-astra","sourceConsent":False,"paidEnabled":True},"reviewer":None})
        with patch("urllib.request.build_opener") as transport,self.assertRaisesRegex(ValueError,"sharing"):
            self.provider.complete("Test",obj({"ok":{"type":"boolean"}}),"patch")
        transport.assert_not_called()
        self.assertEqual(self.provider.route("review")["provider"],"groq")

    def test_separate_author_reviewer_routes_and_cross_key_scrubbing(self):
        self.configure("groq",paid=False)
        self.provider.memory["openai"]="dummy-key-openai"
        routing=self.provider.save_routing({"author":{"provider":"openai","model":"gpt-6-astra","sourceConsent":True,"paidEnabled":True},
            "reviewer":{"provider":"groq","model":"openai/gpt-oss-120b","sourceConsent":True},"requireIndependent":True})
        self.assertNotIn("dummy-key",json.dumps(routing))
        self.provider.ensure_independent({"provider":"openai","model":"gpt-6-astra"})
        transport=self.transport({"message":"dummy-key-for-groq reflected dummy-key-openai"})
        with patch("urllib.request.build_opener",return_value=transport):
            value,usage=self.provider.complete("source dummy-key-for-groq and dummy-key-openai",obj({"message":{"type":"string"}}),"patch")
        self.assertEqual(usage["role"],"author")
        self.assertNotIn("dummy-key",json.dumps(value))
        self.assertNotIn("dummy-key",transport.open.call_args[0][0].data.decode())
        self.assertNotIn("dummy-key",json.dumps(self.store.all("cache")))
        with self.assertRaisesRegex(ValueError,"different provider/model"):
            self.provider.ensure_independent({"provider":"groq","model":"openai/gpt-oss-120b"})
        with self.assertRaisesRegex(ValueError,"different author"):
            self.provider.save_routing({"requireIndependent":True})

    def test_bad_environment_key_cannot_leak_in_header_errors(self):
        self.provider.save({"provider":"openai","paidEnabled":True,"cloudEnabled":True})
        with patch.dict(os.environ,{"OPENAI_API_KEY":"secret-with\nnewline"}),patch("urllib.request.build_opener") as transport,self.assertRaises(ValueError) as failure:
            self.provider.test()
        self.assertNotIn("secret-with",str(failure.exception))
        transport.assert_not_called()


class RoutingWorkflowCase(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(prefix="rivet-review-workflow-")
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
        self.engine=Engine(Store(self.root/"db"),ROOT)
        shutil.copytree(ROOT/"examples"/"atlas-api",self.root/"checkout",ignore=shutil.ignore_patterns("__pycache__"))
        self.repo=self.engine.add_repo({"path":str(self.root/"checkout")})

    def test_independent_review_challenges_ai_patch_for_local_findings_and_invalidates_changed_policy(self):
        engine=self.engine
        run=engine.start_scan(self.repo["id"],cloud=False,synchronous=True)
        item=next(f for f in engine.findings(run["id"]) if f["rule"]=="security.tls-verification")
        proposed=engine.patches.create(self.repo,item)
        proposed.update(origin="cloud",usage={"provider":"openai","model":"gpt-6-astra"})
        engine.store.put("patches",proposed)
        engine.provider.save_routing({"author":{"provider":"openai","model":"gpt-6-astra","sourceConsent":True,"paidEnabled":True},"reviewer":None,"requireIndependent":True})
        with patch.object(engine.provider,"complete",return_value=({"resolved":True,"reason":"Checked the exact change."},{"provider":"groq","model":"openai/gpt-oss-120b"})) as completion:
            ready=engine.patches.verify(self.repo,proposed,False)
        self.assertEqual(ready["status"],"ready")
        self.assertEqual(completion.call_args[0][2],"challenge")
        engine.provider.save_routing({"author":None,"reviewer":None})
        with self.assertRaisesRegex(ValueError,"routing changed"):
            engine.patches.apply(self.repo,ready)

    def test_reviewer_aliasing_author_after_patch_generation_blocks_verification(self):
        engine=self.engine
        run=engine.start_scan(self.repo["id"],cloud=False,synchronous=True)
        item=next(f for f in engine.findings(run["id"]) if f["rule"]=="security.tls-verification")
        proposed=engine.patches.create(self.repo,item)
        proposed.update(origin="cloud",usage={"provider":"groq","model":"openai/gpt-oss-120b"})
        engine.store.put("patches",proposed)
        engine.provider.save_routing({"author":{"provider":"openai","model":"gpt-6-astra","sourceConsent":True},"reviewer":None,"requireIndependent":True})
        with patch.object(engine.provider,"complete") as completion:
            blocked=engine.patches.verify(self.repo,proposed,False)
        self.assertEqual(blocked["status"],"blocked")
        completion.assert_not_called()

    def test_default_model_change_or_mid_verification_policy_change_invalidates_ai_receipt(self):
        engine=self.engine
        run=engine.start_scan(self.repo["id"],cloud=False,synchronous=True)
        item=next(f for f in engine.findings(run["id"]) if f["rule"]=="security.tls-verification")
        proposed=engine.patches.create(self.repo,item)
        proposed.update(origin="cloud",usage={"provider":"openai","model":"gpt-6-astra"})
        engine.store.put("patches",proposed)
        ready=engine.patches.verify(self.repo,proposed,False)
        engine.provider.save({**engine.provider.config(),"model":"openai/gpt-oss-20b"})
        with self.assertRaisesRegex(ValueError,"routing changed"):
            engine.patches.apply(self.repo,ready)
        engine.provider.save_routing({"author":{"provider":"openai","model":"gpt-6-astra","sourceConsent":True},"reviewer":None,"requireIndependent":True})
        def challenge(*args):
            engine.provider.save_routing({"author":None,"reviewer":None})
            return {"resolved":True,"reason":"Test verdict"},{"provider":"groq","model":"openai/gpt-oss-20b"}
        with patch.object(engine.provider,"complete",side_effect=challenge):
            blocked=engine.patches.verify(self.repo,proposed,False)
        self.assertEqual(blocked["status"],"blocked")
        self.assertTrue(any(c["name"]=="Stable reviewer policy" and c["status"]=="failed" for c in blocked["verification"]["checks"]))

    def test_measured_dataset_exposes_known_limits_instead_of_claiming_perfection(self):
        result=self.engine.evaluations.start(synchronous=True)
        self.assertTrue(result["complete"])
        self.assertEqual(len(result["cases"]),28)
        self.assertEqual(result["usage"],[])
        self.assertEqual(result["metrics"]["truePositive"],12)
        versions=result["parser"]["versions"]
        native=bool(versions["tree-sitter"] and versions["tree-sitter-javascript"])
        self.assertEqual(result["metrics"]["falsePositive"],1 if native else 2)
        self.assertTrue(result["parserPolicyHash"])
        self.assertEqual(result["metrics"]["falseNegative"],2)

    def test_cloud_evaluation_does_not_report_local_results_as_a_complete_cloud_benchmark(self):
        with patch.object(self.engine.provider,"complete",side_effect=ValueError("Provider not configured")):
            result=self.engine.evaluations.start(True,1,synchronous=True)
        self.assertFalse(result["complete"])
        self.assertEqual(result["cases"][0]["cloudStatus"],"partial")

    def test_scoring_is_one_to_one_and_accounts_for_filtered_findings(self):
        found={"path":"a.py","line":1,"rule":"security.test","origin":"local","title":"Test","status":"open"}
        result=score([found,found],[{"path":"a.py","line":1,"rule":"security.test"}])
        self.assertEqual((result["truePositive"],result["falsePositive"]),(1,1))
        result=score([{**found,"status":"filtered"}],[{"path":"a.py","line":1,"rule":"security.test"}])
        self.assertEqual(result["falseNegative"],1)


if __name__=="__main__":
    unittest.main()
