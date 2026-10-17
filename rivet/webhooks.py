"""Isolated ingress: no UI, source, settings or general-purpose API routes."""
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit


class WebhookServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, address, integrations):
        self.integrations = integrations
        super().__init__(address, WebhookHandler)
        integrations.receiver_port = self.server_port


class WebhookHandler(BaseHTTPRequestHandler):
    server_version = "RivetHooks/0.2"

    def log_message(self, *args):
        pass

    def setup(self):
        super().setup()
        self.connection.settimeout(10)

    def reply(self, status, data):
        raw = json.dumps(data).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        self.reply(404, {"error": "Webhook endpoint only"})

    def do_POST(self):
        parts = urlsplit(self.path).path.strip("/").split("/")
        if len(parts) != 3 or parts[0] != "hooks" or parts[1] not in {"github", "gitlab"}:
            self.reply(404, {"error": "Webhook endpoint only"})
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if not 0 < length <= 1_000_000 or self.headers.get("Transfer-Encoding") or not self.headers.get("Content-Type", "").startswith("application/json"):
                self.reply(413, {"error": "Expected bounded JSON webhook body"})
                return
            raw = self.rfile.read(length)
            if len(raw) != length:
                raise ValueError("Incomplete webhook body")
            result = self.server.integrations.receive(parts[1], parts[2], raw, self.headers)
            self.reply(202, result)
        except ValueError:
            # Reject safely without echoing signatures, payloads or secrets.
            self.reply(403, {"error": "Event rejected; verify connection, identity and webhook authentication"})
        except Exception:
            self.reply(500, {"error": "Webhook could not be queued; retry delivery"})
