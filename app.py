#!/usr/bin/env python3
"""Run with Python 3.11+: python app.py. No pip install or build step."""
import argparse
import json
import mimetypes
import os
import secrets
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from rivet.engine import Engine
from rivet import VERSION
from rivet.providers import load_env
from rivet.storage import Store, open_store
from rivet.auth import Auth, ROLES, permission, ABSOLUTE_SECONDS

ROOT = Path(__file__).resolve().parent


class Server(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, address, engine, team=False, public_origin=None):
        self.engine = engine
        self.token = secrets.token_urlsafe(32)
        self.auth = Auth(engine.store, team)
        self.public_origin = public_origin
        if public_origin:
            parsed = urlsplit(public_origin)
            if not team or parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password or parsed.path or parsed.query or parsed.fragment:
                raise ValueError("A public origin requires team mode and an exact HTTPS origin without a path")
        super().__init__(address, Handler)


class Handler(BaseHTTPRequestHandler):
    server_version = "Rivet/" + VERSION

    def log_message(self, fmt, *args):
        # No request bodies or credential material in logs.
        if len(args) > 1 and str(args[1]).startswith("5"):
            sys.stderr.write("Rivet HTTP server error\n")

    def headers_ok(self, mutation=False):
        port = self.server.server_port
        hosts = {f"127.0.0.1:{port}", f"localhost:{port}"}
        origins = {"http://" + h for h in hosts}
        if self.server.public_origin:
            hosts.add(urlsplit(self.server.public_origin).netloc)
            origins.add(self.server.public_origin)
        if self.headers.get("Host", "") not in hosts:
            self.respond(403, {"error": "Loopback Host required"})
            return False
        origin = self.headers.get("Origin")
        if origin and origin not in origins:
            self.respond(403, {"error": "Cross-origin requests are not permitted"})
            return False
        if self.headers.get("Sec-Fetch-Site") == "cross-site":
            self.respond(403, {"error": "Cross-site requests are not permitted"})
            return False
        path = urlsplit(self.path).path
        self.identity = self.server.auth.resolve(self.headers.get("Cookie"), "__Host-rivet_session" if self.server.public_origin else "rivet_session")
        public = path in {"/api/auth/state", "/api/auth/login", "/api/health"} or not path.startswith("/api/")
        if path == "/api/auth/login" and mutation:
            if not origin or origin not in origins:
                self.respond(403, {"error":"A same-origin sign-in request is required"})
                return False
            return True
        if self.server.auth.enabled and not public:
            if not self.identity:
                self.respond(401, {"error":"Sign in to this workspace", "loginRequired":True})
                return False
            needed = permission("POST" if mutation else "GET", path.strip("/").split("/"))
            if ROLES[self.identity["user"]["role"]] < ROLES[needed]:
                with self.server.engine.store.as_actor(self.identity["user"]):
                    self.server.engine.store.event("access.denied", requiredRole=needed, route="/".join(path.split("/")[:3]))
                self.respond(403, {"error":"Your workspace role does not permit this action"})
                return False
        expected = self.identity["csrf"] if self.server.auth.enabled and self.identity else self.server.token
        if mutation and not secrets.compare_digest(self.headers.get("X-Rivet-Token", "").encode(), expected.encode()):
            self.respond(403, {"error": "Session token required; refresh the app"})
            return False
        return True

    def respond(self, code, value, content_type="application/json; charset=utf-8", filename=None, cookie=None):
        raw = json.dumps(value, ensure_ascii=False).encode() if content_type.startswith("application/json") else value
        if isinstance(raw, str):
            raw = raw.encode()
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Frame-Options", "DENY")
        if cookie:
            self.send_header("Set-Cookie", cookie)
        if self.server.public_origin:
            self.send_header("Strict-Transport-Security", "max-age=31536000")
        self.send_header("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; font-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'; object-src 'none'")
        if filename:
            self.send_header("Content-Disposition", f'attachment; filename="{filename}"')
        self.end_headers()
        try:
            self.wfile.write(raw)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def do_GET(self):
        if not self.headers_ok():
            return
        try:
            self.get_route()
        except ValueError as exc:
            self.respond(400, {"error": str(exc)[:500]})
        except Exception:
            import traceback
            traceback.print_exc()
            self.respond(500, {"error": "Local server error. See the terminal for diagnostics."})

    def get_route(self):
        engine = self.server.engine
        url = urlsplit(self.path)
        parts = url.path.strip("/").split("/")
        query = parse_qs(url.query)
        if url.path == "/api/bootstrap":
            self.respond(200, {**engine.bootstrap(), "token": self.identity["csrf"] if self.server.auth.enabled else self.server.token,
                              "auth":self.server.auth.public(self.identity), "storage":engine.store.backend})
        elif url.path == "/api/auth/state":
            self.respond(200, self.server.auth.public(self.identity))
        elif url.path == "/api/team":
            self.respond(200, self.server.auth.team())
        elif url.path == "/api/audit":
            self.respond(200, {"events":engine.store.all("events")[:200]})
        elif url.path == "/api/health":
            self.respond(200, {"ok": True, "version": VERSION})
        elif url.path == "/api/integrations":
            self.respond(200, engine.integrations.public())
        elif url.path == "/api/evaluations":
            self.respond(200, engine.evaluations.public())
        elif url.path == "/api/schedules":
            self.respond(200,engine.schedules.public())
        elif url.path == "/api/groups":
            self.respond(200,engine.groups.public())
        elif url.path == "/api/adversarial":
            self.respond(200,engine.adversarial.public())
        elif len(parts)==4 and parts[:3]==["api","adversarial","runs"]:
            record=engine.store.get("adversarial_runs",parts[3])
            if not record:raise ValueError("AI-system test run not found")
            self.respond(200,record,filename="rivet-ai-system-test.json")
        elif len(parts)==3 and parts[:2]==["api","groups"]:
            self.respond(200,engine.groups.detail(parts[2]))
        elif len(parts)==4 and parts[:2]==["api","groups"] and parts[3]=="baseline-preview":
            self.respond(200,engine.groups.baseline_preview(parts[2]))
        elif len(parts) == 3 and parts[:2] == ["api", "runs"]:
            run = engine.store.get("runs", parts[2])
            if not run:
                raise ValueError("Run not found")
            self.respond(200, {"run": run, "findings": engine.findings(parts[2]),
                "dependencies":engine.dependencies.public(parts[2]) if engine.store.get("dependencies",parts[2]) else None,
                "graph": engine.store.get("graphs", parts[2], {"nodes": [], "edges": []}),
                "patches": [engine.patches.view(p) for p in engine.store.all("patches") if p["runId"] == parts[2]]})
        elif len(parts) == 4 and parts[:2] == ["api", "runs"] and parts[3] == "export":
            sarif = query.get("format", ["json"])[0] == "sarif"
            self.respond(200, engine.report(parts[2], sarif), filename="rivet-report." + ("sarif" if sarif else "json"))
        elif len(parts)==4 and parts[:2]==["api","runs"] and parts[3] in {"dependencies","sbom"}:
            self.respond(200,engine.dependencies.sbom(parts[2]) if parts[3]=="sbom" else engine.dependencies.public(parts[2]),
                filename="rivet-cyclonedx-1.6.json" if parts[3]=="sbom" else None)
        elif len(parts) == 3 and parts[:2] == ["api", "patches"]:
            patch = engine.store.get("patches", parts[2])
            if not patch:
                raise ValueError("Patch not found")
            view = engine.patches.view(patch)
            if query.get("format") == ["diff"]:
                self.respond(200, "".join(f["unified"] for f in view["files"]), "text/plain; charset=utf-8", "rivet-" + patch["id"] + ".patch")
            else:
                self.respond(200, view)
        elif len(parts) == 4 and parts[:2] == ["api", "findings"] and parts[3] in {"source","trace"}:
            from rivet.inspection import confined, digest
            item = engine.store.get("findings", parts[2])
            if not item:
                raise ValueError("Finding not found")
            location={"path":item["path"],"line":item["line"]}
            if parts[3]=="trace":
                traces=item.get("dataflow",{}).get("traces",[])
                trace=int(query.get("trace",["0"])[0]);step=int(query.get("step",["0"])[0])
                if not 0<=trace<len(traces) or not 0<=step<len(traces[trace]):raise ValueError("Trace step not found")
                location=traces[trace][step]
                snapshot=engine.store.get("snapshots",item["runId"],{})
                if location["path"] not in snapshot.get("hashes",{}):raise ValueError("Trace source is outside the inspected snapshot")
            repo = engine.repository(item["repoId"])
            path = confined(repo["path"], location["path"])
            if path.stat().st_size > 96_000:
                raise ValueError("Source exceeds the inspection limit")
            text = path.read_bytes().decode("utf-8")
            snapshot = engine.store.get("snapshots", item["runId"], {})
            from rivet.providers import redact
            start = max(1, location["line"] - 5)
            end = location["line"] + 6
            self.respond(200, {"path": location["path"], "line":location["line"],"start": start, "lines": redact(text).splitlines()[start-1:end],
                "stale": snapshot.get("hashes", {}).get(location["path"]) != digest(text)})
        elif url.path == "/api/research":
            self.respond(200, {"research": (ROOT/"docs"/"RESEARCH.md").read_text(encoding="utf-8"),
                               "checklist": (ROOT/"CHECKLIST.md").read_text(encoding="utf-8")})
        elif url.path.startswith("/api/"):
            self.respond(404, {"error": "API route not found"})
        else:
            static = {"/": "index.html", "/app.js": "app.js", "/styles.css": "styles.css", "/favicon.svg": "favicon.svg"}
            name = static.get(url.path)
            if not name:
                self.respond(404, "Not found", "text/plain; charset=utf-8")
                return
            path = ROOT / "web" / name
            content_type = {".js": "text/javascript", ".css": "text/css", ".svg": "image/svg+xml", ".html": "text/html"}[path.suffix]
            self.respond(200, path.read_bytes(), content_type + "; charset=utf-8")

    def do_POST(self):
        if not self.headers_ok(True):
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if not 0 <= length <= 32_000 or not self.headers.get("Content-Type", "").startswith("application/json"):
                raise ValueError("Expected a bounded JSON request")
            data = json.loads(self.rfile.read(length) or b"{}")
            if not isinstance(data, dict):
                raise ValueError("Expected a JSON object")
            actor = self.identity["user"] if self.identity else {"id":"anonymous","name":"Anonymous","role":"anonymous"}
            with self.server.engine.store.as_actor(actor):
                self.post_route(data)
        except (ValueError, TypeError) as exc:
            self.respond(400, {"error": str(exc)[:500]})
        except Exception:
            import traceback
            traceback.print_exc()
            self.respond(500, {"error": "Local server error. See terminal diagnostics."})

    def post_route(self, data):
        engine, store = self.server.engine, self.server.engine.store
        parts = urlsplit(self.path).path.strip("/").split("/")
        if parts == ["api", "auth", "login"]:
            token, user = self.server.auth.login(data.get("username"), data.get("password"), self.client_address[0])
            self.respond(200, {"ok":True,"user":user}, cookie=self.session_cookie(token))
        elif parts == ["api", "auth", "logout"]:
            self.server.auth.logout(self.identity)
            self.respond(200, {"ok":True}, cookie=self.session_cookie("", clear=True))
        elif len(parts) == 4 and parts[:2] == ["api", "team"] and parts[3] == "access":
            self.respond(200, self.server.auth.change_member(parts[2], data))
        elif parts == ["api", "repositories"]:
            self.respond(200, engine.add_repo(data))
        elif parts == ["api","groups"]:
            self.respond(200,engine.groups.save(data))
        elif parts==["api","adversarial","profiles"]:
            self.respond(200,engine.adversarial.save(data))
        elif parts==["api","adversarial","preview"]:
            self.respond(200,engine.adversarial.preview(data))
        elif parts==["api","adversarial","runs"]:
            self.respond(202,engine.adversarial.start(data))
        elif len(parts)==5 and parts[:3]==["api","adversarial","runs"] and parts[4]=="cancel":
            self.respond(200,engine.adversarial.cancel(parts[3]))
        elif len(parts)==4 and parts[:2]==["api","groups"]:
            if parts[3]=="check":self.respond(200,engine.groups.check(parts[2]))
            elif parts[3]=="baseline":self.respond(200,engine.groups.baseline(parts[2],data))
            else:raise ValueError("Unknown group operation")
        elif len(parts)==4 and parts[:2]==["api","runs"] and parts[3]=="advisories":
            run=store.get("runs",parts[2])
            if not run:raise ValueError("Run not found")
            lock=engine.lock(run["repoId"])
            if not lock.acquire(blocking=False):raise ValueError("Repository operation in progress")
            try:self.respond(200,engine.dependencies.review(parts[2],data))
            finally:lock.release()
        elif parts == ["api", "integrations"]:
            self.respond(200, engine.integrations.save(data))
        elif len(parts) == 4 and parts[:2] == ["api", "review-jobs"]:
            if parts[3] == "retry":
                self.respond(202, engine.integrations.retry(parts[2]))
            elif parts[3] == "publish":
                self.respond(200, engine.integrations.publish(parts[2]))
            else:
                raise ValueError("Unknown review job operation")
        elif parts == ["api", "settings"]:
            self.respond(200, engine.provider.save(data))
        elif parts == ["api", "settings", "test"]:
            self.respond(200, engine.provider.test(data.get("role", "default")))
        elif parts == ["api", "settings", "routing"]:
            self.respond(200, engine.provider.save_routing(data))
        elif parts == ["api", "runner", "test"]:
            self.respond(200, engine.remote_verification.health())
        elif parts == ["api", "evaluations"]:
            self.respond(202, engine.evaluations.start(data.get("cloud") is True, data.get("limit", 28)))
        elif parts == ["api", "schedules"]:
            self.respond(200,engine.schedules.save(data))
        elif parts == ["api","context"]:
            self.respond(200,engine.context.save(data))
        elif len(parts)==4 and parts[:2]==["api","schedules"] and parts[3]=="run":
            self.respond(202,engine.schedules.trigger(parts[2],manual=True))
        elif len(parts) == 4 and parts[:2] == ["api", "repositories"]:
            identifier, action = parts[2:]
            if action == "scan":
                self.respond(202, engine.start_scan(identifier, data.get("mode", "full"), data.get("base", "HEAD"), data.get("cloud", True) is True))
                return
            lock = engine.lock(identifier)
            if not lock.acquire(blocking=False):
                raise ValueError("Repository operation in progress; wait for completion")
            try:
                if action == "settings":
                    result = engine.save_repo(identifier, data)
                elif action == "baseline":
                    result = engine.capture_baseline(identifier)
                else:
                    raise ValueError("Unknown repository operation")
                self.respond(200, result)
            finally:
                lock.release()
        elif len(parts) == 4 and parts[:2] == ["api", "findings"]:
            identifier, action = parts[2:]
            item = store.get("findings", identifier)
            if not item:
                raise ValueError("Finding not found")
            if action == "feedback":
                self.respond(200, engine.feedback(identifier, data))
            elif action == "patch":
                lock = engine.lock(item["repoId"])
                if not lock.acquire(blocking=False):
                    raise ValueError("Repository operation in progress")
                try:
                    patch = engine.patches.create(engine.repository(item["repoId"]), item, cloud=data.get("cloud") is True)
                    self.respond(200, engine.patches.view(patch))
                finally:
                    lock.release()
            else:
                raise ValueError("Unknown finding operation")
        elif len(parts) == 4 and parts[:2] == ["api", "patches"]:
            identifier, action = parts[2:]
            patch = store.get("patches", identifier)
            if not patch:
                raise ValueError("Patch not found")
            repo = engine.repository(patch["repoId"])
            lock = engine.lock(repo["id"])
            if not lock.acquire(blocking=False):
                raise ValueError("Repository operation in progress")
            try:
                if action == "verify":
                    result = engine.patches.verify(repo, patch, data.get("runTests") is True, data.get("runBenchmarks") is True, data.get("runReproduction") is True,
                        runner=data.get("runner","local"),remote_consent=data.get("remoteSourceConsent") is True)
                elif action == "reproduction":
                    if data.get("approve") is True:engine.reproductions.approve(patch,data)
                    else:engine.reproductions.save(patch,data)
                    self.respond(200,engine.patches.view(patch));return
                elif action == "publication-preview":
                    self.respond(200,engine.publications.preview(identifier))
                    return
                elif action == "publish":
                    self.respond(200,engine.publications.publish(identifier,data.get("previewId","")))
                    return
                elif action == "apply":
                    result = engine.patches.apply(repo, patch)
                elif action == "revert":
                    result = engine.patches.revert(repo, patch)
                else:
                    raise ValueError("Unknown patch operation")
                self.respond(200, engine.patches.view(result))
            finally:
                lock.release()
        else:
            self.respond(404, {"error": "API route not found"})

    def session_cookie(self, token, clear=False):
        secure = "; Secure" if self.server.public_origin else ""
        name = "__Host-rivet_session" if self.server.public_origin else "rivet_session"
        return f"{name}={token}; Path=/; HttpOnly; SameSite=Strict; Max-Age={0 if clear else ABSOLUTE_SECONDS}{secure}"


def create_engine(data_dir=None, seed=True):
    load_env(ROOT/".env")
    engine = Engine(open_store(data_dir or os.getenv("RIVET_DATA_DIR") or ROOT/".data", os.getenv("RIVET_DATABASE_URL")), ROOT)
    if seed and not engine.store.all("repos"):
        repo = engine.add_repo({"path": str(ROOT/"examples"/"atlas-api"), "name": "atlas-api"})
        engine.save_repo(repo["id"], {"testCommand": ["{python}", "-m", "unittest", "discover", "-s", "tests"], "trustTests": True,
            "boundaries": [{"from": "domain/*", "to": "infra/*", "reason": "Domain logic must not depend directly on infrastructure adapters."}]})
        engine.start_scan(repo["id"], cloud=False, synchronous=True)
    return engine


def main():
    load_env(ROOT/".env")
    parser = argparse.ArgumentParser(description="Rivet local code integrity workbench")
    parser.add_argument("--port", type=int, default=int(os.getenv("RIVET_PORT", "4783")))
    parser.add_argument("--no-demo", action="store_true", help="Start without the bundled sample repository")
    parser.add_argument("--data-dir", help="Override the local SQLite directory")
    parser.add_argument("--webhook-port", type=int, default=int(os.getenv("RIVET_WEBHOOK_PORT", "0")), help="Optional separate loopback webhook listener; 0 disables it")
    parser.add_argument("--team", action="store_true", default=os.getenv("RIVET_TEAM_MODE", "false").lower()=="true", help="Require workspace accounts and role-based access")
    parser.add_argument("--public-origin", default=os.getenv("RIVET_PUBLIC_ORIGIN"), help="Exact HTTPS reverse-proxy origin; requires --team")
    args = parser.parse_args()
    engine = create_engine(args.data_dir, not args.no_demo)
    server = Server(("127.0.0.1", args.port), engine, team=args.team, public_origin=args.public_origin)
    hooks = None
    if args.webhook_port:
        from rivet.webhooks import WebhookServer
        hooks = WebhookServer(("127.0.0.1", args.webhook_port), engine.integrations)
        threading.Thread(target=hooks.serve_forever, daemon=True, name="rivet-hooks").start()
    engine.integrations.start()
    engine.schedules.start()
    print(f"\n  RIVET  /  Code integrity workbench\n  Local: http://127.0.0.1:{server.server_port}\n  Storage: {engine.store.directory}\n  Ctrl+C to stop.\n", flush=True)
    try:
        server.serve_forever(poll_interval=0.25)
    except KeyboardInterrupt:
        print("\nRivet stopped.")
    finally:
        engine.integrations.stop_event.set()
        engine.schedules.stop_event.set()
        if hooks:
            hooks.shutdown()
            hooks.server_close()
        server.server_close()


if __name__ == "__main__":
    main()
