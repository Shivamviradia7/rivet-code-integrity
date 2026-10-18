import json
import os
from unittest import TestCase
from unittest.mock import patch

from tests import test_verification as verification_fixtures
from tests import test_sandbox as sandbox_fixtures


class RemoteVerificationCase(TestCase):
    setUp = verification_fixtures.DifferentialCase.setUp
    proposed = verification_fixtures.DifferentialCase.proposed

    def allow(self):
        self.repo = self.engine.save_repo(self.repo["id"], {"remoteTestCommand": ["{python}", "-m", "unittest", "discover", "-s", "tests"], "allowRemoteExecution": True})

    def fixture(self):
        return sandbox_fixtures.SandboxCase.fixture(self)

    def test_two_bound_jobs_and_guarded_apply_without_local_execution_permission(self):
        self.allow(); proposed = self.proposed()
        before = (self.checkout/"api/integrations.py").read_bytes()
        with self.fixture() as (worker, client), patch.object(self.engine.remote_verification, "configuration", return_value=(client,sandbox_fixtures.IMAGE)), patch.object(self.engine.patches,"run_tests") as local:
            ready = self.engine.patches.verify(self.repo,proposed,True,runner="remote",remote_consent=True)
            self.assertEqual(ready["status"],"ready",ready)
            d = ready["verification"]["differential"]
            self.assertEqual((d["runner"],d["verdict"]),("remote-isolated","passed"))
            self.assertEqual(len(worker.calls),2)
            self.assertNotEqual(worker.calls[0]["id"],worker.calls[1]["id"])
            self.assertNotEqual(d["sourceHash"],d["patchedHash"])
            self.assertEqual((self.checkout/"api/integrations.py").read_bytes(),before)
            self.assertNotIn(sandbox_fixtures.TOKEN,json.dumps(self.engine.bootstrap()))
            self.assertNotIn(sandbox_fixtures.TOKEN,json.dumps(ready))
            self.engine.patches.apply(self.repo,ready)
            local.assert_not_called()

    def test_consent_command_and_configuration_are_required_before_source(self):
        proposed=self.proposed()
        with self.fixture() as (worker,client), patch.object(self.engine.remote_verification,"configuration",return_value=(client,sandbox_fixtures.IMAGE)), patch.object(self.engine.patches,"run_tests") as local:
            with self.assertRaisesRegex(ValueError,"consent"):
                self.engine.patches.verify(self.repo,proposed,True,runner="remote")
            with self.assertRaisesRegex(ValueError,"owner"):
                self.engine.patches.verify(self.repo,proposed,True,runner="remote",remote_consent=True)
            self.allow()
            for extra in [{"run_benchmarks":True},{"run_reproduction":True},{"runner":[]}]:
                with self.assertRaises(ValueError):
                    self.engine.patches.verify(self.repo,proposed,True,**{"runner":"remote","remote_consent":True,**extra})
            self.assertEqual(worker.calls,[]);local.assert_not_called()
        with patch.dict(os.environ,{"RIVET_RUNNER_URL":"https://runner.invalid","RIVET_RUNNER_TOKEN":sandbox_fixtures.TOKEN,"RIVET_RUNNER_IMAGE":""}):
            with self.assertRaisesRegex(ValueError,"Pin"):
                self.engine.remote_verification.configuration()

    def test_image_mismatch_refuses_source_and_missing_cleanup_blocks_receipt(self):
        self.allow();proposed=self.proposed()
        with self.fixture() as (worker,client),patch.object(self.engine.remote_verification,"configuration",return_value=(client,"sha256:"+"b"*64)),patch.object(self.engine.patches,"run_tests") as local:
            blocked=self.engine.patches.verify(self.repo,proposed,True,runner="remote",remote_consent=True)
            self.assertEqual(blocked["status"],"blocked");self.assertEqual(worker.calls,[])
            local.assert_not_called()
        with self.fixture() as (worker,client),patch.object(self.engine.remote_verification,"configuration",return_value=(client,sandbox_fixtures.IMAGE)):
            worker.alter=lambda result:result.update(cleanupComplete=False)
            blocked=self.engine.patches.verify(self.repo,proposed,True,runner="remote",remote_consent=True)
            self.assertEqual(blocked["verification"]["differential"]["verdict"],"incomplete")
            self.assertEqual(len(worker.calls),1)

    def test_baseline_failure_and_patched_regression_are_distinct(self):
        self.allow();proposed=self.proposed()
        for failed_side,verdict in [(0,"baseline-failed"),(1,"regression")]:
            with self.fixture() as (worker,client),patch.object(self.engine.remote_verification,"configuration",return_value=(client,sandbox_fixtures.IMAGE)):
                def alter(result):
                    if len(worker.calls)-1==failed_side:result["execution"].update(status="failed",exitCode=1)
                worker.alter=alter
                blocked=self.engine.patches.verify(self.repo,proposed,True,runner="remote",remote_consent=True)
                self.assertEqual(blocked["verification"]["differential"]["verdict"],verdict)
                self.assertEqual(blocked["status"],"blocked")

    def test_permission_revocation_during_and_after_jobs_invalidates_receipts(self):
        self.allow();proposed=self.proposed()
        with self.fixture() as (worker,client),patch.object(self.engine.remote_verification,"configuration",return_value=(client,sandbox_fixtures.IMAGE)):
            worker.alter=lambda result:self.engine.save_repo(self.repo["id"],{"allowRemoteExecution":False})
            blocked=self.engine.patches.verify(self.repo,proposed,True,runner="remote",remote_consent=True)
            self.assertEqual(blocked["status"],"blocked");self.assertEqual(len(worker.calls),1)
            self.allow();worker.alter=None
            ready=self.engine.patches.verify(self.repo,proposed,True,runner="remote",remote_consent=True)
            self.assertEqual(ready["status"],"ready")
            client.url="http://changed.invalid"
            with self.assertRaisesRegex(ValueError,"changed"):self.engine.patches.apply(self.repo,ready)

    def test_remote_snapshot_uses_live_owner_policy_and_cannot_run_locally(self):
        self.allow();proposed=self.proposed()
        policy_id=self.repo["id"]
        remote={**self.repo,"id":"remote-fixture","remote":True,"connectionId":"connection-fixture","trustTests":False,"testCommand":[]}
        self.engine.store.put("repos",remote)
        self.engine.store.put("connections",{"id":"connection-fixture","enabled":True,"policyRepoId":policy_id})
        proposed={**proposed,"repoId":remote["id"]}
        self.engine.store.put("patches",proposed)
        with self.fixture() as (worker,client),patch.object(self.engine.remote_verification,"configuration",return_value=(client,sandbox_fixtures.IMAGE)):
            with self.assertRaisesRegex(ValueError,"Remote source"):
                self.engine.patches.verify(remote,proposed,True)
            ready=self.engine.patches.verify(remote,proposed,True,runner="remote",remote_consent=True)
            self.assertEqual(ready["status"],"ready")
            self.engine.store.update("connections","connection-fixture",enabled=False)
            with self.assertRaisesRegex(ValueError,"enabled connection"):
                self.engine.remote_verification.require_current(remote,ready["verification"])

    def test_metadata_and_health_never_expose_authentication(self):
        self.allow()
        with self.fixture() as (worker,client),patch.object(self.engine.remote_verification,"configuration",return_value=(client,sandbox_fixtures.IMAGE)):
            public=self.engine.remote_verification.public(self.repo)
            self.assertTrue(public["configured"]);self.assertTrue(public["allowed"])
            self.assertNotIn(sandbox_fixtures.TOKEN,json.dumps(public))
            health=self.engine.remote_verification.health()
            self.assertIn("not cryptographic",health["caveat"])
            self.assertEqual(worker.calls,[])
