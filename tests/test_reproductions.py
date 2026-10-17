import json
from unittest import TestCase
from unittest.mock import patch

from tests import test_verification as verification_fixtures
from rivet.reproductions import compare_probe

SOURCE='from api.integrations import fetch_account\nresult = fetch_account("fixture")\nassert result["options"].get("verify", True) is not False, "Transport still disables certificate verification"\n'


class ReproductionCase(TestCase):
    setUp=verification_fixtures.DifferentialCase.setUp
    proposed=verification_fixtures.DifferentialCase.proposed
    trust=verification_fixtures.DifferentialCase.trust

    def save(self,proposed,source=SOURCE):
        return self.engine.reproductions.save(proposed,{"source":source,"basis":"Observe the fixture transport options without network","expectedFailure":"TLS option remains false"})

    def approve(self,proposed,record):
        return self.engine.reproductions.approve(proposed,{"revision":record["revision"],"sourceHash":record["sourceHash"],"allowLocalExecution":True})

    def test_manual_save_and_approval_execute_nothing_then_actual_fail_first_probe(self):
        self.trust();proposed=self.proposed()
        with patch("rivet.reproductions.execute") as run:
            record=self.save(proposed)
            self.assertIsNone(record["approval"])
            with self.assertRaisesRegex(ValueError,"owner must review"):self.engine.patches.verify(self.repo,proposed,True,False,True)
            self.approve(proposed,record);run.assert_not_called()
        before=(self.checkout/"api"/"integrations.py").read_bytes()
        ready=self.engine.patches.verify(self.repo,proposed,True,False,True)
        proof=ready["verification"]["reproduction"]
        self.assertEqual(ready["status"],"ready",ready["verification"])
        self.assertEqual(proof["verdict"],"reproduced-and-fixed")
        self.assertEqual(proof["baseline"]["outcome"],"assertion_failed")
        self.assertEqual(proof["patched"]["outcome"],"passed")
        self.assertEqual((self.checkout/"api"/"integrations.py").read_bytes(),before)

    def test_ai_draft_uses_author_route_and_never_approves_or_executes(self):
        proposed=self.proposed()
        data={"source":SOURCE,"basis":"Observe transport option","expectedFailure":"False verification flag"}
        with patch.object(self.engine.provider,"complete",return_value=(data,{"provider":"dummy","model":"fixture","role":"author"})) as complete,patch("rivet.reproductions.execute") as execute:
            record=self.engine.reproductions.save(proposed,{"generate":True})
        self.assertEqual(complete.call_args.args[2],"reproduction")
        self.assertEqual(self.engine.provider.route("reproduction")["role"],"author")
        self.assertEqual(record["origin"],"cloud");self.assertIsNone(record["approval"]);execute.assert_not_called()

    def test_exact_revision_hash_and_risk_acknowledgment_required(self):
        proposed=self.proposed();record=self.save(proposed)
        for data in [{"revision":"old","sourceHash":record["sourceHash"],"allowLocalExecution":True},
                     {"revision":record["revision"],"sourceHash":"bad","allowLocalExecution":True},
                     {"revision":record["revision"],"sourceHash":record["sourceHash"]}]:
            with self.subTest(data=data),self.assertRaises(ValueError):self.engine.reproductions.approve(proposed,data)
        self.assertIsNone(self.engine.store.get("reproductions",proposed["id"])["approval"])

    def test_edited_probe_clears_approval_and_invalidates_selected_receipt(self):
        self.trust();proposed=self.proposed();record=self.save(proposed);self.approve(proposed,record)
        ready=self.engine.patches.verify(self.repo,proposed,True,False,True)
        record=self.save(proposed,SOURCE+"\n# revised\n")
        self.assertIsNone(record["approval"])
        with self.assertRaisesRegex(ValueError,"Reproduction changed"):self.engine.patches.apply(self.repo,ready)
        with self.assertRaisesRegex(ValueError,"owner must review"):self.engine.patches.verify(self.repo,ready,True,False,True)

    def test_context_change_and_remote_source_refuse_local_approval(self):
        proposed=self.proposed();record=self.save(proposed)
        (self.checkout/"new.py").write_text("value = 1\n")
        with self.assertRaisesRegex(ValueError,"Source or external context changed"):self.approve(proposed,record)
        (self.checkout/"new.py").unlink()
        self.engine.store.update("repos",self.repo["id"],remote=True,connectionId="fixture")
        # Remote scope differs; save a fresh artifact then refuse its local execution approval.
        record=self.save(proposed)
        with self.assertRaisesRegex(ValueError,"isolated runner"):self.approve(proposed,record)

    def test_invalid_source_has_no_artifact_and_reserved_paths_are_rejected(self):
        proposed=self.proposed()
        for source in ["def broken(:\n","value = True\n","#"*20_001]:
            with self.subTest(source=source[:10]),self.assertRaises(ValueError):self.save(proposed,source)
        self.assertIsNone(self.engine.store.get("reproductions",proposed["id"]))
        (self.checkout/"rivet_reproduction.py").write_text("# existing source\n")
        record=self.save(proposed)
        with self.assertRaisesRegex(ValueError,"Reserved reproduction"):self.approve(proposed,record)

    def test_nonassertion_failure_no_failure_and_still_failing_are_not_proof(self):
        for source,expected in [("assert True\n","not-reproduced"),("assert False\n","still-failing"),
                                ("import missing_fixture_module\nassert True\n","inconclusive"),
                                ("print('extra output')\nassert False\n","inconclusive")]:
            with self.subTest(expected=expected):
                proof=compare_probe({"a.py":"value=1\n"},{"a.py":"value=2\n"},{"source":source,"sourceHash":"fixture","revision":"one","basis":"fixture"})
                self.assertEqual(proof["verdict"],expected,proof)

    def test_reproduction_cannot_replace_compatibility_tests(self):
        proposed=self.proposed();record=self.save(proposed);self.approve(proposed,record)
        with self.assertRaisesRegex(ValueError,"compatibility tests"):self.engine.patches.verify(self.repo,proposed,False,False,True)
