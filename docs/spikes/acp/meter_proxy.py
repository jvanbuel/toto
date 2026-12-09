#!/usr/bin/env python3
"""Pass-through metering proxy for the ACP spike: what toto's proxy would do in this mode.

It forwards the agent's own credential unchanged (it adds none and stores none), allows only
the Messages API paths, counts the tokens in what comes back and reads the rate-limit headers.

  meter_proxy.py <listen port> <upstream url> <meter file>
"""
import json, sys, urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PORT, UPSTREAM, METER = int(sys.argv[1]), sys.argv[2].rstrip("/"), sys.argv[3]
ALLOWED = ("/v1/messages", "/v1/messages/count_tokens")
state = {"requests": 0, "refused": [], "input_tokens": 0, "output_tokens": 0, "models": [], "credential_kinds": [], "unified_5h_utilization": None}


def save():
    json.dump(state, open(METER, "w"), indent=1)


class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def refuse(self):
        state["refused"].append(f"{self.command} {self.path.split('?')[0]}")
        save()
        self.send_response(403)
        self.send_header("content-length", "0")
        self.end_headers()

    do_GET = do_PUT = do_DELETE = refuse

    def do_POST(self):
        path = self.path.split("?")[0]
        if path not in ALLOWED:
            return self.refuse()
        body = self.rfile.read(int(self.headers.get("content-length", 0)))
        try:
            model = json.loads(body).get("model")
        except Exception:
            model = None
        kind = "bearer" if self.headers.get("authorization") else "api-key" if self.headers.get("x-api-key") else "none"
        headers = {k: v for k, v in self.headers.items() if k.lower() not in ("host", "content-length", "accept-encoding", "connection")}
        with urllib.request.urlopen(urllib.request.Request(UPSTREAM + self.path, data=body, headers=headers, method="POST"), timeout=120) as r:
            out = r.read()
            util = r.headers.get("anthropic-ratelimit-unified-5h-utilization")
            ctype = r.headers.get("content-type", "application/json")
        usage = {}
        for line in out.decode("utf-8", "replace").splitlines():
            if line.startswith("data: "):
                e = json.loads(line[6:])
                usage.update((e.get("message", {}).get("usage") or {}) if e.get("type") == "message_start" else (e.get("usage") or {}))
        if not usage and ctype.startswith("application/json"):
            usage = json.loads(out).get("usage") or {}
        state["requests"] += 1
        state["input_tokens"] += usage.get("input_tokens", 0)
        state["output_tokens"] += usage.get("output_tokens", 0)
        if model not in state["models"]:
            state["models"].append(model)
        if kind not in state["credential_kinds"]:
            state["credential_kinds"].append(kind)
        state["unified_5h_utilization"] = util
        save()
        self.send_response(200)
        self.send_header("content-type", ctype)
        self.send_header("content-length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)


save()
ThreadingHTTPServer(("127.0.0.1", PORT), H).serve_forever()
