import json
import os
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from app import ROOT
from rivet.engine import Engine
from rivet.storage import Store
from rivet.verification import execute, compare_tests, compare_benchmark, metric


class DifferentialCase(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(prefix="rivet-differential-");self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name);self.checkout=self.root/"checkout"
        shutil.copytree(ROOT/"examples"/"atlas-api",self.checkout,ignore=shutil.ignore_patterns("__pycache__"))
        self.engine=Engine(Store(self.root/"db"),ROOT)
        self.repo=self.engine.add_repo({"path":str(self.checkout)})

    def proposed(self):
        run=self.engine.start_scan(self.repo["id"],cloud=False,synchronous=True)
        finding=next(f for f in self.engine.findings(run["id"]) if f["rule"]=="security.tls-verification")
        return self.engine.patches.create(self.repo,finding)

    def trust(self,command=None,**data):
        self.repo=self.engine.save_repo(self.repo["id"],{"testCommand":command or ["{python}","-m","unittest","discover","-s","tests"],"trustTests":True,**data})

    def test_actual_baseline_and_patched_contract_tests_preserve_checkout(self):
        self.trust();proposed=self.proposed();before={p:p.read_bytes() for p in self.checkout.rglob("*.py")}
        ready=self.engine.patches.verify(self.repo,proposed,True)
        self.assertEqual(ready["status"],"ready",ready["verification"])
        receipt=ready["verification"]["differential"]
        self.assertEqual(receipt["verdict"],"passed")
        self.assertIn("Ran 6 tests",receipt["baseline"]["detail"])
        self.assertIn("Ran 6 tests",receipt["patched"]["detail"])
        self.assertNotEqual(receipt["sourceHash"],receipt["patchedHash"])
        self.assertEqual({p:p.read_bytes() for p in before},before)

    def test_baseline_failure_blocks_even_if_patch_passes(self):
        command=["{python}","-c","from pathlib import Path; raise SystemExit(2 if 'verify=False' in Path('api/integrations.py').read_text() else 0)"]
        self.trust(command);proposed=self.proposed()
        blocked=self.engine.patches.verify(self.repo,proposed,True)
        comparison=blocked["verification"]["differential"]
        self.assertEqual(comparison["verdict"],"baseline-failed")
        self.assertEqual(comparison["patched"]["status"],"passed")
        self.assertEqual(blocked["status"],"blocked")
        with self.assertRaises(ValueError):self.engine.patches.apply(self.repo,blocked)

    def test_new_regression_is_classified_separately(self):
        command=["{python}","-c","from pathlib import Path; raise SystemExit(3 if 'verify=True' in Path('api/integrations.py').read_text() else 0)"]
        self.trust(command);blocked=self.engine.patches.verify(self.repo,self.proposed(),True)
        self.assertEqual(blocked["verification"]["differential"]["verdict"],"regression")

    def test_test_side_effects_do_not_contaminate_the_other_copy(self):
        files={"a.py":"value=1\n"};updated={"a.py":"value=2\n"}
        argv=["{python}","-c","from pathlib import Path; p=Path('side_effect'); assert not p.exists(); p.write_text('created')"]
        self.assertEqual(compare_tests(files,updated,argv)["verdict"],"passed")

    def test_local_runner_bounds_logs_time_and_environment(self):
        with patch.dict(os.environ,{"RIVET_PRIVATE_FIXTURE":"do-not-inherit","HOME":"do-not-inherit"}):
            result=execute(self.checkout,["{python}","-c","import os; assert 'RIVET_PRIVATE_FIXTURE' not in os.environ; assert 'HOME' not in os.environ; print('ok')"])
        self.assertEqual(result["status"],"passed",result)
        noisy=execute(self.checkout,["{python}","-c","print('x'*200000)"])
        self.assertEqual(noisy["reason"],"output_limit");self.assertTrue(noisy["outputTruncated"])
        self.assertLessEqual(len(noisy["output"]),16000)
        timed=execute(self.checkout,["{python}","-c","import time;time.sleep(10)"],timeout=.2)
        self.assertEqual(timed["reason"],"timeout");self.assertEqual(timed["status"],"failed")

    def test_policy_change_during_test_blocks_receipt_and_old_receipt_apply(self):
        self.trust();proposed=self.proposed();original=self.engine.patches.run_tests;calls=[]
        def changed(*args):
            result=original(*args);calls.append(1)
            if len(calls)==1:self.engine.save_repo(self.repo["id"],{"benchmarkTolerancePercent":15})
            return result
        with patch.object(self.engine.patches,"run_tests",changed):blocked=self.engine.patches.verify(self.repo,proposed,True)
        self.assertEqual(blocked["status"],"blocked")
        self.assertTrue(any(c["name"]=="Stable repository policy" for c in blocked["verification"]["checks"]))

    def test_benchmark_trust_and_regression_test_gates(self):
        proposed=self.proposed()
        with self.assertRaisesRegex(ValueError,"separately configured"):
            self.engine.patches.verify(self.repo,proposed,False,True)
        for data in [{"benchmarkCommand":"python x.py"},{"benchmarkIterations":4},{"benchmarkDirection":"auto"},{"benchmarkTolerancePercent":float('nan')}]:
            with self.subTest(data=data),self.assertRaises(ValueError):self.engine.save_repo(self.repo["id"],data)
        self.assertNotIn("benchmarkCommand",self.engine.repository(self.repo["id"]))

    def benchmark_repo(self,value=100,direction="lower"):
        script="import json;from pathlib import Path; print(json.dumps({'metric':'latency','unit':'ms','value': %s if Path('a.py').read_text()=='before' else %s}))"%(100,value)
        return {"benchmarkCommand":["{python}","-c",script],"benchmarkIterations":3,"benchmarkDirection":direction,"benchmarkTolerancePercent":10}

    def test_actual_benchmark_protocol_samples_and_directional_regression(self):
        for value,direction,verdict in [(80,"lower","within-budget"),(130,"lower","regression"),(130,"higher","within-budget")]:
            with self.subTest(value=value,direction=direction):
                receipt=compare_benchmark({"a.py":"before"},{"a.py":"after"},self.benchmark_repo(value,direction))
                self.assertEqual(receipt["verdict"],verdict,receipt)
                self.assertEqual(receipt["samples"]["baseline"],[100]*3)
                self.assertEqual(receipt["samples"]["patched"],[value]*3)
                self.assertEqual([r["side"] for r in receipt["executions"]],["baseline","patched","patched","baseline","baseline","patched"])

    def test_benchmark_malformed_metric_and_noise_are_not_passing(self):
        for value in ['{}','{"metric":"x","unit":"ms","value":true}','{"metric":"x","unit":"ms","value":NaN}','{"metric":"x","unit":"ms","value":0}']:
            with self.subTest(value=value),self.assertRaises(ValueError):metric(value)
        repo=self.benchmark_repo()
        with patch("rivet.verification.execute",return_value={"status":"passed","output":"invalid","outputTruncated":False}):
            receipt=compare_benchmark({"a.py":"before"},{"a.py":"after"},repo)
        self.assertEqual(receipt["status"],"incomplete")
        values=iter([1,1,100,100,200,200])
        with patch("rivet.verification.execute",side_effect=lambda *a,**k:{"status":"passed","output":json.dumps({"metric":"latency","unit":"ms","value":next(values)}),"outputTruncated":False}):
            noisy=compare_benchmark({"a.py":"before"},{"a.py":"after"},repo)
        self.assertEqual(noisy["verdict"],"noisy")

    def test_benchmark_regression_blocks_patch_and_persists_samples(self):
        command=["{python}","-c","import json;from pathlib import Path;print(json.dumps({'metric':'latency','unit':'ms','value':150 if 'verify=True' in Path('api/integrations.py').read_text() else 100}))"]
        self.trust(benchmarkCommand=command,trustBenchmark=True,benchmarkIterations=3,benchmarkDirection="lower",benchmarkTolerancePercent=10)
        blocked=self.engine.patches.verify(self.repo,self.proposed(),True,True)
        self.assertEqual(blocked["verification"]["benchmark"]["verdict"],"regression")
        self.assertEqual(blocked["status"],"blocked")
        self.assertEqual(self.engine.store.get("patches",blocked["id"])["verification"]["benchmark"]["samples"]["patched"],[150]*3)

    def test_passing_benchmark_receipt_is_bound_to_tolerance_policy(self):
        command=["{python}","-c","import json;print(json.dumps({'metric':'latency','unit':'ms','value':100}))"]
        self.trust(benchmarkCommand=command,trustBenchmark=True,benchmarkIterations=3,benchmarkDirection="lower",benchmarkTolerancePercent=10)
        ready=self.engine.patches.verify(self.repo,self.proposed(),True,True)
        self.assertEqual(ready["status"],"ready",ready["verification"])
        self.assertEqual(ready["verification"]["benchmark"]["verdict"],"within-budget")
        self.repo=self.engine.save_repo(self.repo["id"],{"benchmarkTolerancePercent":0})
        with self.assertRaisesRegex(ValueError,"policy changed"):self.engine.patches.apply(self.repo,ready)

    def test_benchmark_total_deadline_and_metric_identity_are_enforced(self):
        with patch("rivet.verification.time.monotonic",side_effect=[0,121,122]),patch("rivet.verification.execute") as run:
            receipt=compare_benchmark({"a.py":"before"},{"a.py":"after"},self.benchmark_repo())
        run.assert_not_called();self.assertEqual(receipt["status"],"incomplete")
        samples=iter(["ms","seconds"])
        with patch("rivet.verification.execute",side_effect=lambda *a,**k:{"status":"passed","output":json.dumps({"metric":"latency","unit":next(samples),"value":10}),"outputTruncated":False}):
            receipt=compare_benchmark({"a.py":"before"},{"a.py":"after"},self.benchmark_repo())
        self.assertEqual(receipt["status"],"incomplete");self.assertIn("unit changed",receipt["error"])


if __name__=="__main__":unittest.main()
