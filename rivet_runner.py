#!/usr/bin/env python3
"""Dedicated rootless Linux Docker worker. Bind loopback behind operator-managed TLS."""
import argparse
import hmac
import json
import os
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer

from rivet.sandbox import DockerWorker


class RunnerServer(ThreadingHTTPServer):
    daemon_threads=True
    def __init__(self,address,worker,token):
        if len(token)<32 or len(token)>4096 or any(c.isspace() for c in token):raise ValueError("Set a private RIVET_RUNNER_TOKEN of at least 32 characters")
        self.worker,self._token=worker,token
        super().__init__(address,RunnerHandler)


class RunnerHandler(BaseHTTPRequestHandler):
    def setup(self):
        super().setup();self.connection.settimeout(10)
    def log_message(self,*args):pass
    def reply(self,status,value):
        raw=json.dumps(value).encode()
        self.send_response(status);self.send_header("Content-Type","application/json");self.send_header("Content-Length",str(len(raw)))
        self.send_header("Cache-Control","no-store");self.end_headers()
        try:self.wfile.write(raw)
        except OSError:pass
    def authorized(self):
        if self.headers.get("Origin") or not hmac.compare_digest(self.headers.get("Authorization","").encode(),("Bearer "+self.server._token).encode()):
            self.reply(401,{"error":"Runner authentication required"});return False
        return True
    def do_GET(self):
        if not self.authorized():return
        if self.path!="/v1/capabilities":self.reply(404,{"error":"Unknown runner endpoint"});return
        try:self.reply(200,self.server.worker.capabilities())
        except Exception:self.reply(503,{"error":"Required isolation is unavailable; no fallback execution occurred"})
    def do_POST(self):
        if not self.authorized():return
        if self.path!="/v1/jobs":self.reply(404,{"error":"Unknown runner endpoint"});return
        try:
            length=int(self.headers.get("Content-Length","0"))
            if not 1<=length<=4_000_000 or not self.headers.get("Content-Type","").startswith("application/json"):raise ValueError()
            payload=json.loads(self.rfile.read(length))
            result=self.server.worker.run(payload)
            self.reply(200,result)
        except (ValueError,TypeError):self.reply(400,{"error":"Job rejected: verify source bounds, command, isolation and worker availability"})
        except Exception:self.reply(503,{"error":"Worker could not finish and validate the isolated job"})


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port",type=int,default=4790)
    parser.add_argument("--image",required=True,help="Prebuilt local image pinned to sha256 digest; never pulled automatically")
    args=parser.parse_args()
    worker=DockerWorker(args.image,os.getenv("RIVET_SANDBOX_DOCKER_HOST"))
    worker.preflight()
    server=RunnerServer(("127.0.0.1",args.port),worker,os.getenv("RIVET_RUNNER_TOKEN",""))
    print(f"Rivet isolated worker on loopback port {args.port}; route only through authenticated HTTPS.",flush=True)
    try:server.serve_forever(poll_interval=.25)
    except KeyboardInterrupt:pass
    finally:server.server_close()


if __name__=="__main__":main()
