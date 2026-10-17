import contextlib
import hashlib
import hmac
import io
import json
import os
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

from app import ROOT, Server
from rivet.engine import Engine
from rivet.gates import quality_gate
from rivet.integrations import Integrations, SCM, unpack_sources
from rivet.storage import Store
from rivet.webhooks import WebhookServer

HEAD, BASE = "a" * 40, "b" * 40
SECRET = "dummy-hook-secret-with-at-least-32-characters"


def archive(files):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as z:
        for path, text in files.items():
            z.writestr("project-root/" + path, text)
    return buffer.getvalue()


class VendorHandler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        s = self.server
        s.calls.append(("GET", self.path))
        if "/zipball/" in self.path or "/archive.zip?" in self.path:
            raw = s.archive
        elif "/files?" in self.path:
            raw = json.dumps([{"filename": p, "status": "modified"} for p in s.paths]).encode()
        elif "/diffs?" in self.path:
            raw = json.dumps([{"new_path": p, "deleted_file": False} for p in s.paths]).encode()
        else:
            raw = json.dumps(s.meta).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_POST(self):
        s = self.server
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        s.calls.append(("POST", self.path, body))
        raw = b'{"id":123}'
        self.send_response(201)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


class IntegrationsCase(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="rivet-integration-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.engine = Engine(Store(self.root / "db"), ROOT)
        self.service = self.engine.integrations
        self.env = patch.dict(os.environ, {"RIVET_SCM_GITHUB_TOKEN": "dummy-token", "RIVET_SCM_GITLAB_TOKEN": "dummy-token",
            "RIVET_SCM_GITHUB_WEBHOOK_SECRET": SECRET, "RIVET_SCM_GITLAB_WEBHOOK_SECRET": SECRET})
        self.env.start()
        self.addCleanup(self.env.stop)

    def connection(self, provider="github", **extra):
        return self.service.save({"provider": provider, "repository": "team/project", "repositoryId": "101", "enabled": True, **extra})

    def event(self, connection, head=HEAD, delivery="delivery-1234", **updates):
        if connection["provider"] == "github":
            body = {"action": "opened", "repository": {"id": 101}, "number": 7, "pull_request": {"head": {"sha": head}}}
            body.update(updates)
            raw = json.dumps(body).encode()
            headers = {"X-GitHub-Delivery": delivery, "X-GitHub-Event": "pull_request",
                "X-Hub-Signature-256": "sha256=" + hmac.new(SECRET.encode(), raw, hashlib.sha256).hexdigest()}
        else:
            body = {"object_kind": "merge_request", "project": {"id": 101}, "object_attributes": {
                "action": "open", "state": "opened", "iid": 7, "last_commit": {"id": head}}}
            body.update(updates)
            raw = json.dumps(body).encode()
            headers = {"X-Gitlab-Event-UUID": delivery, "X-Gitlab-Event": "Merge Request Hook", "X-Gitlab-Token": SECRET}
        return raw, headers

    def queue(self, c, **kwargs):
        raw, headers = self.event(c, **kwargs)
        return self.service.receive(c["provider"], c["id"], raw, headers)["jobId"]

    @contextlib.contextmanager
    def vendor(self, provider="github", files=None, paths=None, fork=False):
        server = ThreadingHTTPServer(("127.0.0.1", 0), VendorHandler)
        if provider == "github":
            server.meta = {"base": {"sha": BASE, "repo": {"id": 101, "full_name": "team/project"}},
                "head": {"sha": HEAD, "repo": {"id": 202 if fork else 101}}, "state": "open", "title": "Review sample", "changed_files": len(paths or ["api.py"])}
        else:
            server.meta = {"target_project_id": 101, "source_project_id": 202 if fork else 101, "state": "opened",
                "diff_refs": {"head_sha": HEAD, "base_sha": BASE}, "title": "Review sample"}
        server.archive = archive(files or {"api.py": "def run(value):\n    return eval(value)\n", "context.py": "OK = 1\n"})
        server.paths, server.calls = paths or ["api.py"], []
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        origin = f"http://127.0.0.1:{server.server_port}"
        class FixtureSCM(SCM):
            def __init__(self, connection):
                super().__init__(connection)
                self.root = origin
        try:
            with patch("rivet.integrations.SCM", FixtureSCM):
                yield server
        finally:
            server.shutdown()
            server.server_close()
            thread.join()

    def test_both_vendors_webhook_to_real_snapshot_scan_gate_and_status(self):
        for provider in ("github", "gitlab"):
            with self.subTest(provider=provider), self.vendor(provider) as vendor:
                c = self.connection(provider, publishChecks=True)
                identifier = self.queue(c)
                self.service.process(identifier)
                job = self.engine.store.get("review_jobs", identifier)
                self.assertEqual(job["status"], "completed", job)
                self.assertEqual(job["gate"]["state"], "failed")
                self.assertEqual(len(job["gate"]["blocking"]), 1)
                self.assertEqual(job["publication"]["head"], HEAD)
                run = self.engine.store.get("runs", job["runId"])
                self.assertEqual(run["coverage"]["files"], 2)
                self.assertEqual(run["coverage"]["scopeFiles"], 1)
                self.assertEqual(run["source"]["base"], BASE)
                repo = self.engine.repository(job["repoId"])
                self.assertTrue(repo["remote"])
                self.assertFalse(repo["trustTests"])
                writes = [call for call in vendor.calls if call[0] == "POST"]
                self.assertEqual(len(writes), 1)
                self.assertEqual(writes[0][2].get("conclusion", writes[0][2].get("state")), "failure" if provider == "github" else "failed")
                # A second publication request is idempotent in the service.
                self.service.publish(identifier)
                self.assertEqual(len([call for call in vendor.calls if call[0] == "POST"]), 1)

    def test_no_publication_by_default_and_clean_gate(self):
        with self.vendor(files={"api.py": "value = 1\n"}) as vendor:
            identifier = self.queue(self.connection())
            self.service.process(identifier)
            job = self.engine.store.get("review_jobs", identifier)
            self.assertEqual(job["gate"]["state"], "passed")
            self.assertNotIn("publication", job)
            self.assertFalse(any(c[0] == "POST" for c in vendor.calls))
            with self.assertRaises(ValueError):
                self.service.publish(identifier)

    def test_authentication_identity_replays_and_semantic_deduplication(self):
        for provider in ("github", "gitlab"):
            c = self.connection(provider)
            raw, headers = self.event(c)
            bad = dict(headers)
            bad["X-Hub-Signature-256" if provider == "github" else "X-Gitlab-Token"] = "bad"
            with self.assertRaises(ValueError):
                self.service.receive(provider, c["id"], raw, bad)
            first = self.service.receive(provider, c["id"], raw, headers)
            second = self.service.receive(provider, c["id"], raw, headers)
            self.assertTrue(second["duplicate"])
            self.assertEqual(first["jobId"], second["jobId"])
            third = self.queue(c, delivery="another-delivery")
            self.assertEqual(first["jobId"], third)
            with self.assertRaises(ValueError):
                changed, signed = self.event(c, head="c"*40)
                self.service.receive(provider, c["id"], changed, signed)
            changes = {"repository": {"id": 999}} if provider == "github" else {"project": {"id": 999}}
            with self.assertRaises(ValueError):
                self.queue(c, delivery="wrong-repository", **changes)
        self.assertEqual(len(self.engine.store.all("review_jobs")), 2)

    def test_connection_secret_metadata_and_immutable_identity(self):
        c = self.connection()
        self.assertNotIn(SECRET, json.dumps(self.service.public()))
        self.assertNotIn("dummy-token", json.dumps(self.service.public()))
        with self.assertRaises(ValueError):
            self.service.save({**c, "repositoryId": "999"})
        with self.assertRaises(ValueError):
            self.service.save({**c, "tokenEnv": "GROQ_API_KEY"})
        with patch.dict(os.environ, {c["secretEnv"]: "short"}), self.assertRaises(ValueError):
            self.service.save(c)

    def test_stale_head_and_base_never_publish(self):
        for change in ("head", "base"):
            with self.vendor() as vendor:
                c = self.connection()
                identifier = self.queue(c)
                self.service.process(identifier)
                self.service.save({**c, "publishChecks": True})
                vendor.meta[change]["sha"] = "c" * 40
                with self.assertRaises(ValueError):
                    self.service.publish(identifier)
                self.assertFalse(any(c[0] == "POST" for c in vendor.calls))
                self.assertEqual(self.engine.store.get("review_jobs", identifier)["status"], "superseded")

    def test_forks_disabled_and_closed_reviews_not_scanned(self):
        with self.vendor(fork=True):
            identifier = self.queue(self.connection())
            self.service.process(identifier)
            self.assertEqual(self.engine.store.get("review_jobs", identifier)["status"], "failed")
            self.assertEqual(self.engine.store.all("runs"), [])
        with self.vendor() as vendor:
            identifier = self.queue(self.connection(), delivery="new-delivery")
            vendor.meta["state"] = "closed"
            self.service.process(identifier)
            self.assertEqual(self.engine.store.get("review_jobs", identifier)["status"], "superseded")

    def test_omitted_changed_source_and_unconfigured_cloud_are_incomplete(self):
        for cloud in (False, True):
            with self.vendor(files={"context.py": "VALUE=1\n"}):
                c = self.connection(cloud=cloud)
                identifier = self.queue(c)
                self.service.process(identifier)
                job = self.engine.store.get("review_jobs", identifier)
                self.assertEqual(job["gate"]["state"], "incomplete", job)
                self.assertIn("Changed source was omitted", job["gate"]["summary"])

    def test_remote_source_cannot_supply_policy_or_run_tests_or_apply(self):
        with self.vendor(files={"api.py": "import requests\nrequests.get(url, verify=False)\n", ".rivet.json": '{"trustTests":true,"testCommand":["bad"]}', "tests/test_bad.py": "raise RuntimeError('must never execute')\n"}):
            identifier = self.queue(self.connection())
            self.service.process(identifier)
            job = self.engine.store.get("review_jobs", identifier)
            repo = self.engine.repository(job["repoId"])
            item = next(f for f in self.engine.findings(job["runId"]) if f["rule"] == "security.tls-verification")
            proposed = self.engine.patches.create(repo, item)
            with self.assertRaises(ValueError):
                self.engine.patches.verify(repo, proposed, True)
            with self.assertRaises(ValueError):
                self.engine.patches.apply(repo, proposed)
            with self.assertRaises(ValueError):
                self.engine.save_repo(repo["id"], {"trustTests": True})
            with self.assertRaises(ValueError):
                self.engine.start_scan(repo["id"], cloud=False)
            self.assertFalse(self.engine.lock(repo["id"]).locked())
            self.assertFalse((Path(repo["path"])/".rivet.json").exists())

    def test_archive_boundaries_and_collision(self):
        raw = archive({"../escape.py": "bad", ".env.json": "secret", "node_modules/x.py": "bad", "safe.py": "VALUE=1\n", "large.py": "#"*100000})
        target = self.root / "extracted"
        receipt = unpack_sources(raw, target)
        self.assertEqual([p.name for p in target.iterdir()], ["safe.py"])
        self.assertEqual(len(receipt["skipped"]), 1)
        self.assertFalse((self.root/"escape.py").exists())
        with self.assertRaises(ValueError):
            unpack_sources(archive({"A.py": "x", "a.py": "y"}), self.root/"collision")
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as z:
            link = zipfile.ZipInfo("project-root/link.py")
            link.external_attr = (stat.S_IFLNK | 0o777) << 16
            z.writestr(link, "../outside.py")
        receipt = unpack_sources(buffer.getvalue(), self.root/"links")
        self.assertEqual(receipt["files"], 0)
        self.assertTrue(receipt["skipped"])

    def test_remote_inventory_is_independent_of_parent_git_checkout(self):
        with self.vendor(files={"api.py": "import requests\nrequests.get(url, verify=False)\n"}):
            identifier = self.queue(self.connection())
            with patch("rivet.inspection.git", side_effect=AssertionError("Remote snapshots must not consult parent git")):
                self.service.process(identifier)
                job = self.engine.store.get("review_jobs", identifier)
                self.assertEqual(job["status"], "completed", job)
                repo = self.engine.repository(job["repoId"])
                item = next(f for f in self.engine.findings(job["runId"]) if f["rule"] == "security.tls-verification")
                proposed = self.engine.patches.create(repo, item)
                self.assertEqual(proposed["files"][0]["path"], "api.py")
                self.assertEqual(self.engine.bootstrap()["repositories"][0]["branch"], "pinned " + HEAD[:8])

    def test_invalid_credential_headers_are_not_exposed(self):
        c = self.connection()
        with patch.dict(os.environ, {c["tokenEnv"]: "dummy-secret\nmalformed"}), self.assertRaises(ValueError) as failure:
            SCM(c)
        self.assertNotIn("dummy-secret", str(failure.exception))
        client = SCM(c)
        with patch.object(client.opener, "open", side_effect=ValueError("Invalid header: dummy-secret")), self.assertRaises(ValueError) as failure:
            client.metadata(7)
        self.assertNotIn("dummy-secret", str(failure.exception))

    def test_github_app_jwt_and_repository_scoped_installation_token(self):
        try:
            from cryptography.hazmat.primitives import hashes, serialization
            from cryptography.hazmat.primitives.asymmetric import padding, rsa
        except ImportError:
            self.skipTest("Optional GitHub App cryptography package is not installed")
        import base64
        import time
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        key_path = self.root / "dummy-app.pem"
        key_path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        c = self.connection(installationId="500", publishChecks=True)
        def token_exchange(client, method, path, data=None, binary=False):
            self.assertEqual((method, path), ("POST", "/app/installations/500/access_tokens"))
            header, payload, signature = client.token.split(".")
            decode = lambda value: base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
            key.public_key().verify(decode(signature), (header+"."+payload).encode(), padding.PKCS1v15(), hashes.SHA256())
            claims = json.loads(decode(payload))
            self.assertEqual(claims["iss"], "123")
            self.assertLess(claims["exp"] - int(time.time()), 600)
            self.assertEqual(data["repository_ids"], [101])
            self.assertEqual(data["permissions"], {"contents":"read", "pull_requests":"read", "checks":"write"})
            return {"token": "dummy-short-lived-installation-token"}
        with patch.dict(os.environ, {c["tokenEnv"]:"", "RIVET_SCM_GITHUB_APP_ID":"123", "RIVET_SCM_GITHUB_PRIVATE_KEY_FILE":str(key_path)}), patch.object(SCM, "request", token_exchange):
            client = SCM(c)
            self.assertEqual(client.token, "dummy-short-lived-installation-token")
        def issue_exchange(client,method,path,data=None,binary=False):
            self.assertEqual(data["permissions"],{"contents":"write","pull_requests":"write","issues":"read"})
            return {"token":"dummy-short-lived-installation-token"}
        c.update(publishChecks=False,publishPatches=True,issueContext=True)
        with patch.dict(os.environ, {c["tokenEnv"]:"", "RIVET_SCM_GITHUB_APP_ID":"123", "RIVET_SCM_GITHUB_PRIVATE_KEY_FILE":str(key_path)}), patch.object(SCM,"request",issue_exchange):
            SCM(c)

    def test_restart_marks_active_jobs_interrupted_and_explicit_retry(self):
        identifier = self.queue(self.connection())
        self.engine.store.update("review_jobs", identifier, status="running")
        restarted = Integrations(self.engine)
        self.assertEqual(self.engine.store.get("review_jobs", identifier)["status"], "interrupted")
        restarted.retry(identifier)
        self.assertEqual(self.engine.store.get("review_jobs", identifier)["status"], "queued")

    def test_isolated_http_ingress_has_no_workbench_routes(self):
        c = self.connection()
        server = WebhookServer(("127.0.0.1", 0), self.service)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            root = f"http://127.0.0.1:{server.server_port}"
            for path in ("/", "/api/bootstrap", "/api/settings"):
                with self.assertRaises(urllib.error.HTTPError) as failure:
                    urllib.request.urlopen(root + path)
                self.assertEqual(failure.exception.code, 404)
            raw, headers = self.event(c)
            request = urllib.request.Request(root + c["hookPath"], raw, {**headers, "Content-Type": "application/json"})
            with urllib.request.urlopen(request) as response:
                self.assertEqual(response.status, 202)
                self.assertIn("jobId", json.load(response))
            with self.assertRaises(urllib.error.HTTPError) as failure:
                urllib.request.urlopen(urllib.request.Request(root+c["hookPath"], raw, {"Content-Type":"application/json"}))
            self.assertEqual(failure.exception.code, 403)
        finally:
            server.shutdown()
            server.server_close()
            thread.join()

    def test_provider_errors_do_not_echo_payload_or_credential(self):
        c = self.connection()
        client = SCM(c)
        error = urllib.error.HTTPError("https://api.github.com/", 403, "bad", {}, io.BytesIO(b"dummy-token secret upstream"))
        with patch.object(client.opener, "open", side_effect=error), self.assertRaises(ValueError) as failure:
            client.metadata(7)
        self.assertNotIn("dummy-token", str(failure.exception))
        self.assertNotIn("secret upstream", str(failure.exception))

    def test_archive_redirect_rejects_other_hosts_without_auth_forwarding(self):
        c = self.connection()
        client = SCM(c)
        for location in ["https://evil.example/zip", "http://codeload.github.com/zip", "https://user@codeload.github.com/zip"]:
            error = urllib.error.HTTPError("url", 302, "redirect", {"Location": location}, None)
            with patch.object(client.opener, "open", side_effect=error) as transport, self.assertRaises(ValueError):
                client.archive({"head": HEAD})
            self.assertEqual(transport.call_count, 1)


class GateCICase(unittest.TestCase):
    def test_incomplete_overrides_no_blocking_findings(self):
        for coverage, cloud, status in [({"skipped": ["big.py"]}, False, "completed"), ({"parseErrors": [{}]}, False, "completed"), ({}, True, "completed"), ({}, False, "failed")]:
            gate = quality_gate({"status": status, "coverage": coverage, "cloudRequested": cloud, "cloudStatus": "partial"}, [])
            self.assertEqual(gate["state"], "incomplete")

    def test_ci_exit_codes_reports_and_untrusted_policy_not_imported(self):
        with tempfile.TemporaryDirectory(prefix="rivet-ci-test-") as work:
            root = Path(work)
            (root/"api.py").write_text("def run(v):\n    return eval(v)\n")
            (root/".rivet.json").write_text('{"ignores":["*"],"trustTests":true,"testCommand":["bad"]}')
            output = root/"report.json"
            env = {k:v for k,v in os.environ.items() if k not in {"GROQ_API_KEY", "GEMINI_API_KEY", "OPENROUTER_API_KEY"}}
            def invoke(*args):
                return subprocess.run([sys.executable, str(ROOT/"rivet_ci.py"), str(root), *args], capture_output=True, text=True, env=env, timeout=25)
            result = invoke("--output", str(output))
            self.assertEqual(result.returncode, 1, result.stderr)
            self.assertEqual(json.loads(output.read_text())["qualityGate"]["state"], "failed")
            # Keep generated report outside the scanned project for following cases.
            output.unlink()
            (root/"api.py").write_text("VALUE=1\n")
            self.assertEqual(invoke().returncode, 0)
            self.assertEqual(invoke("--cloud").returncode, 2)
            (root/"api.py").write_text("def (\n")
            self.assertEqual(invoke().returncode, 2)


if __name__ == "__main__":
    unittest.main()
