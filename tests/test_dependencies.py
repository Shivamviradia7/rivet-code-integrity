import json
import tempfile
import threading
import urllib.error
import urllib.request
import unittest
from pathlib import Path
from unittest.mock import patch, Mock

from app import ROOT, Server
from rivet.dependencies import Inventory, Dependencies, NoRedirect, normalize_advisory, fetch
from rivet.engine import Engine
from rivet.gates import quality_gate
from rivet.inspection import inventory, inspectable
from rivet.storage import Store


def lock(packages=None):
    return json.dumps({"lockfileVersion":3,"packages":packages or {"":{"dependencies":{"lodash":"^4.17.20"}},
        "node_modules/lodash":{"version":"4.17.20"}}})


def advisory(name="lodash",ecosystem="npm",identifier="GHSA-test-1234"):
    return {"id":identifier,"summary":"Authored advisory fixture", "modified":"2026-01-01T00:00:00Z",
        "affected":[{"package":{"name":name,"ecosystem":ecosystem},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"4.17.21"}]}]}],
        "references":[{"url":"https://example.com/advisory"}]}


class DependencyInventoryCase(unittest.TestCase):
    def scan(self,files,coverage=None):return Inventory(files,coverage or {}).run()

    def test_npm_nested_versions_edges_scoped_names_and_exact_only(self):
        data={"":{"dependencies":{"a":"^1","@org/b":"^2"}},"node_modules/a":{"version":"1.0.0","dependencies":{"c":"^2"}},
            "node_modules/a/node_modules/c":{"version":"2.0.0"},"node_modules/@org/b":{"version":"2.0.0","dependencies":{"c":"^1"}},
            "node_modules/c":{"version":"1.0.0"}}
        record=self.scan({"package-lock.json":lock(data)})
        self.assertEqual(record["status"],"inventoried",record)
        parts={(c["name"],c["version"]):c for c in record["components"]}
        self.assertEqual(record["edges"][parts[("a","1.0.0")]["id"]],[parts[("c","2.0.0")]["id"]])
        self.assertIn("%40org/b@2.0.0",parts[("@org/b","2.0.0")]["purl"])
        unknown=self.scan({"package.json":'{"dependencies":{"a":"latest","b":"^1.2.3","c":"1.2.3"}}'})
        self.assertEqual([c["version"] for c in unknown["components"]],[None,None,"1.2.3"])

    def test_requirement_constraints_markers_hashes_and_secrets_are_not_expanded(self):
        files={"requirements.txt":"Requests[security]==2.31.0 ; python_version < '4'\nfoo>=1\n-r ../../private.txt\n--index-url https://dummy:private@invalid.test\nbar @ https://dummy:private@invalid.test/file\nhashed==1.0 --hash=sha256:abc\n"}
        record=self.scan(files)
        self.assertEqual([(c["name"],c["version"]) for c in record["components"]],[("requests","2.31.0"),("foo",None),("bar",None),("hashed","1.0")])
        self.assertTrue(record["components"][0]["conditional"])
        self.assertNotIn("dummy:private",json.dumps(record))
        self.assertEqual(record["status"],"incomplete")

    def test_uv_poetry_pylock_registry_entries_and_unresolved_sources(self):
        files={"uv.lock":'version=1\n[[package]]\nname="requests"\nversion="2.31.0"\nsource={registry="https://pypi.org/simple"}\n[[package]]\nname="local"\nversion="1.0"\nsource={editable="."}\n',
            "other/poetry.lock":'[[package]]\nname="Flask"\nversion="2.0.0"\n',
            "third/pylock.toml":'lock-version="1.0"\n[[packages]]\nname="werkzeug"\nversion="2.0.0"\n'}
        parts={c["name"]:c for c in self.scan(files)["components"]}
        self.assertEqual(parts["requests"]["version"],"2.31.0");self.assertIsNone(parts["local"]["version"])
        self.assertEqual(parts["flask"]["version"],"2.0.0");self.assertEqual(parts["werkzeug"]["version"],"2.0.0")

    def test_malformed_unsupported_missing_edges_and_limits_are_not_clean(self):
        for name,text in [("package-lock.json","{"),("yarn.lock","a@1:"),("package-lock.json",'{"lockfileVersion":1,"dependencies":{}}')]:
            with self.subTest(name=name):self.assertEqual(self.scan({name:text})["status"],"incomplete")
        with patch("rivet.dependencies.MAX_COMPONENTS",1):
            limited=self.scan({"requirements.txt":"a==1\nb==2\n"})
        self.assertEqual(len(limited["components"]),1)
        self.assertTrue(any("budget" in i["reason"] for i in limited["issues"]))
        self.assertEqual(self.scan({"package-lock.json":lock()}, {"skipped":["omitted"]})["status"],"incomplete")

    def test_import_candidates_do_not_claim_vulnerable_symbol_or_absence_safe(self):
        record=self.scan({"requirements.txt":"requests==2.31.0\nbeautifulsoup4==4.12.0\n", "main.py":"import requests\nimport bs4\n"})
        parts={c["name"]:c for c in record["components"]}
        self.assertEqual(parts["requests"]["reachability"]["state"],"import-observed")
        self.assertEqual(parts["beautifulsoup4"]["reachability"]["state"],"unknown")
        self.assertIn("runtime",parts["requests"]["reachability"]["reason"])

    def test_inventory_only_adds_recognized_dependency_files_and_keeps_boundaries(self):
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp)
            for name in ["requirements.txt","uv.lock","notes.txt",".env","Cargo.lock"]:(root/name).write_text("dummy",encoding="utf-8")
            (root/"bun.lockb").write_bytes(b"\0binary fixture")
            files,coverage=inventory(root,use_git=False)
            self.assertEqual(set(files),{"requirements.txt","uv.lock","Cargo.lock"})
            self.assertTrue(any("bun.lockb" in entry and "binary" in entry for entry in coverage["skipped"]))
            self.assertEqual(self.scan(files,coverage)["status"],"incomplete")
            self.assertFalse(inspectable("unrelated.lock"))

    def test_lock_consistency_optional_declarations_and_invalid_versions(self):
        record=self.scan({"package.json":'{"dependencies":{"lodash":"4.17.21"}}',"package-lock.json":lock()})
        self.assertTrue(any("differ" in i["reason"] for i in record["issues"]))
        record=self.scan({"pyproject.toml":'[project.optional-dependencies]\ntest=["foo==1.0"]\n',"requirements.txt":"bad==1potato\n"})
        parts={c["name"]:c for c in record["components"]}
        self.assertTrue(parts["foo"]["conditional"]);self.assertIsNone(parts["bad"]["version"])


class AdvisoryCase(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.root=Path(self.temp.name);self.checkout=self.root/"repo";self.checkout.mkdir()
        (self.checkout/"package-lock.json").write_text(lock(),encoding="utf-8")
        self.engine=Engine(Store(self.root/"db"),ROOT)
        self.repo=self.engine.add_repo({"path":str(self.checkout)})
        self.run=self.engine.start_scan(self.repo["id"],cloud=False,synchronous=True)
        self.assertEqual(self.run["status"],"completed",self.run)
        self.record=self.engine.dependencies.record(self.run["id"]);self.ids=[c["id"] for c in self.record["components"]]

    def tearDown(self):self.temp.cleanup()

    def review(self,**kwargs):return self.engine.dependencies.review(self.run["id"],{"componentIds":self.ids,"consent":True,**kwargs})

    def test_default_scan_offline_explicit_selection_consent_and_no_source_transmission(self):
        with patch("rivet.dependencies.fetch",return_value={"vulns":[advisory()]}) as fetch:
            for data in [{"consent":False},{"componentIds":[]},{"componentIds":["unknown"]}]:
                with self.assertRaises(ValueError):self.review(**data)
            fetch.assert_not_called()
            review=self.review()
            query=fetch.call_args.args[0]
            self.assertEqual(query,{"package":{"ecosystem":"npm","name":"lodash"},"version":"4.17.20"})
            self.assertNotIn("source",json.dumps(query));self.assertEqual(review["gate"],"failed")
            self.assertEqual(quality_gate(self.engine.store.get("runs",self.run["id"]),[])["state"],"failed")
            remote=self.engine.start_scan(self.repo["id"],cloud=False,synchronous=True,source={"kind":"pull_request","head":"a"*40,
                "paths":["package-lock.json"],"archiveSkipped":["uv.lock (size limit)"]})
            self.assertEqual(self.engine.dependencies.record(remote["id"])["status"],"incomplete")
            self.assertTrue(any("omitted" in i["reason"] for i in self.engine.dependencies.record(remote["id"])["issues"]))
            self.assertEqual(fetch.call_count,1)

    def test_all_pages_are_bound_to_same_coordinate_and_duplicate_ids_merge(self):
        with patch("rivet.dependencies.fetch",side_effect=[{"vulns":[advisory()],"next_page_token":"page2"},{"vulns":[advisory(),advisory(identifier="GHSA-other")]}]) as fetch:
            result=self.review()
        self.assertEqual(result["status"],"complete");self.assertEqual(result["requests"],2)
        self.assertEqual(len(result["results"][0]["advisories"]),2)
        self.assertEqual(fetch.call_args_list[1].args[0]["page_token"],"page2")

    def test_error_repeated_token_malformed_and_exhaustion_retain_partial_not_green(self):
        responses=[ValueError("OSV network fixture"),{"vulns":"wrong"},{"vulns":[advisory(name="different")]},
            {"next_page_token":"same"}]
        for response in responses:
            with self.subTest(response=type(response).__name__),patch("rivet.dependencies.fetch",side_effect=response if isinstance(response,Exception) else None,return_value=response):
                result=self.review()
                self.assertEqual(result["status"],"incomplete");self.assertEqual(result["gate"],"incomplete")
        with patch("rivet.dependencies.fetch",side_effect=[{"vulns":[advisory()],"next_page_token":"2"},ValueError("OSV unavailable")]):
            result=self.review()
        self.assertEqual(len(result["results"][0]["advisories"]),1)
        self.assertEqual(quality_gate(self.engine.store.get("runs",self.run["id"]),[])["state"],"incomplete")

    def test_redirect_refusal_and_untrusted_links_withdrawn_and_fixed_events(self):
        with self.assertRaisesRegex(ValueError,"redirect"):NoRedirect().redirect_request(None,None,None,None,None,None)
        value=advisory();value["withdrawn"]="2026-01-02T00:00:00Z"
        value["references"].extend([{"url":"javascript:alert(1)"},{"url":"https://dummy:private@example.com"}])
        normalized=normalize_advisory(value,self.record["components"][0])
        self.assertEqual(normalized["references"],["https://example.com/advisory"])
        self.assertEqual(normalized["fixedVersions"],["4.17.21"]);self.assertTrue(normalized["withdrawn"])
        self.assertIn("require review",normalized["remediation"])

    def test_clean_selected_scope_and_interrupted_request_are_distinct(self):
        with patch("rivet.dependencies.fetch",return_value={}):result=self.review()
        self.assertEqual(result["gate"],"passed")
        with patch("rivet.dependencies.fetch",side_effect=RuntimeError("simulated process interruption")):
            with self.assertRaises(RuntimeError):self.review()
        self.assertEqual(quality_gate(self.engine.store.get("runs",self.run["id"]),[])["state"],"incomplete")
        Dependencies(self.engine)
        self.assertIn("interrupted",[r["status"] for r in self.engine.dependencies.public(self.run["id"])["advisories"]])

    def test_sbom_uses_inventory_refs_known_edges_and_explicit_incomplete_composition(self):
        bom=self.engine.dependencies.sbom(self.run["id"])
        self.assertEqual(bom["specVersion"],"1.6")
        self.assertEqual(bom["components"][0]["bom-ref"],self.ids[0])
        self.assertEqual(bom["compositions"][0]["aggregate"],"incomplete")
        self.assertNotIn("licenses",bom["components"][0]);self.assertNotIn("hashes",bom["components"][0])
        self.assertNotIn("sourceHashes",self.engine.dependencies.public(self.run["id"]))
        uncertain={**self.record["components"][0],"direct":None}
        self.engine.store.put("dependencies",{**self.record,"components":[uncertain],"roots":{},"edges":{}})
        unknown=self.engine.dependencies.sbom(self.run["id"])
        self.assertEqual(unknown["dependencies"],[{"ref":unknown["metadata"]["component"]["bom-ref"],"dependsOn":[]}])

    def test_http_exports_consent_and_csrf_and_snapshot_binding(self):
        server=Server(("127.0.0.1",0),self.engine);thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
        base=f"http://127.0.0.1:{server.server_port}/api/runs/{self.run['id']}"
        try:
            with urllib.request.urlopen(base+'/sbom') as response:bom=json.load(response)
            self.assertEqual(bom["components"][0]["name"],"lodash")
            with urllib.request.urlopen(base+'/dependencies') as response:record=json.load(response)
            self.assertEqual(record["sourceHash"],self.record["sourceHash"])
            body=json.dumps({"consent":True,"componentIds":self.ids}).encode()
            with self.assertRaises(urllib.error.HTTPError) as rejected:urllib.request.urlopen(urllib.request.Request(base+'/advisories',body,{'Content-Type':'application/json'}))
            self.assertEqual(rejected.exception.code,403)
            (self.checkout/"package-lock.json").write_text(lock({"":{"dependencies":{"different":"1.0.0"}},"node_modules/different":{"version":"1.0.0"}}),encoding="utf-8")
            with patch("rivet.dependencies.fetch",return_value={}) as fetch:
                with urllib.request.urlopen(urllib.request.Request(base+'/advisories',body,{'Content-Type':'application/json','X-Rivet-Token':server.token})) as response:result=json.load(response)
            self.assertEqual(fetch.call_args.args[0]["package"]["name"],"lodash")
            self.assertEqual(result["sourceHash"],self.record["sourceHash"])
        finally:server.shutdown();server.server_close();thread.join()

    def test_coordinate_deduplication_subset_scope_and_fixed_event_exhaustion(self):
        record=self.record
        copy={**record["components"][0],"id":"duplicate-location"}
        self.engine.store.put("dependencies",{**record,"components":record["components"]+[copy]})
        with patch("rivet.dependencies.fetch",return_value={}) as fetch:
            result=self.review(componentIds=self.ids+[copy["id"]])
        self.assertEqual(fetch.call_count,1);self.assertEqual(len(result["results"]),2)
        with patch("rivet.dependencies.fetch",return_value={}):result=self.review()
        self.assertEqual(result["gate"],"incomplete");self.assertFalse(result["scopeComplete"])
        value=advisory();value["affected"][0]["ranges"][0]["events"]=[{"fixed":"1.0.0"}]*81
        with self.assertRaisesRegex(ValueError,"coverage"):normalize_advisory(value,record["components"][0])

    def test_transport_fixed_origin_no_proxy_or_credentials_and_body_failure_bounds(self):
        response=Mock();response.__enter__=Mock(return_value=response);response.__exit__=Mock(return_value=False)
        response.read.return_value=b'{}';opener=Mock();opener.open.return_value=response
        with patch("rivet.dependencies.urllib.request.build_opener",return_value=opener) as build:
            self.assertEqual(fetch({"package":{"name":"lodash","ecosystem":"npm"},"version":"4.17.20"}),{})
        request=opener.open.call_args.args[0]
        self.assertEqual(request.full_url,"https://api.osv.dev/v1/query")
        self.assertEqual(build.call_args.args[0].proxies,{})
        self.assertEqual(set(k.lower() for k in request.headers),{"content-type","accept","user-agent"})
        response.read.assert_called_once_with(512_001)
        response.read.return_value=b'x'*512_001
        with patch("rivet.dependencies.urllib.request.build_opener",return_value=opener),self.assertRaisesRegex(ValueError,"body limit"):fetch({})

    def test_failed_audit_cannot_claim_completion_or_transmit_before_start_receipt(self):
        original=self.engine.store.event
        def reject_start(action,**data):
            if action=="dependencies.advisories-started":raise OSError("simulated audit failure")
            return original(action,**data)
        with patch.object(self.engine.store,"event",side_effect=reject_start),patch("rivet.dependencies.fetch") as transport:
            with self.assertRaises(OSError):self.review()
            transport.assert_not_called()
        self.assertEqual(self.engine.store.all("advisory-reviews"),[])
        def reject_completion(action,**data):
            if action=="dependencies.advisories-reviewed":raise OSError("simulated audit failure")
            return original(action,**data)
        with patch.object(self.engine.store,"event",side_effect=reject_completion),patch("rivet.dependencies.fetch",return_value={}):
            with self.assertRaises(OSError):self.review()
        self.assertEqual(self.engine.store.all("advisory-reviews")[0]["status"],"running")
        self.assertEqual(quality_gate(self.engine.store.get("runs",self.run["id"]),[])["state"],"incomplete")


if __name__=="__main__":unittest.main()
