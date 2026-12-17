#!/usr/bin/env python3
"""lab_target: a two-identity target for proving the broker discriminates.

Identity A's token may read /admin and /ok. Identity B's token may read /ok only.
Anything else gets 403. The tokens are generated per run and written to files with 0600,
never printed.
"""

import http.server
import json
import os
import secrets
import sys

TOKENS = {}


class Handler(http.server.BaseHTTPRequestHandler):
    def _token(self):
        auth = self.headers.get("Authorization", "")
        if auth.startswith("Bearer "):
            return auth[len("Bearer "):].strip()
        return ""

    def _send(self, code, payload):
        body = json.dumps(payload).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        token = self._token()
        who = TOKENS.get(token)
        if who is None:
            self._send(401, {"error": "unknown token"})
            return
        if self.path == "/ok":
            self._send(200, {"identity": who, "resource": "/ok", "data": "readable by both identities"})
            return
        if self.path == "/admin":
            if who == "A":
                self._send(200, {"identity": who, "resource": "/admin", "data": "identity A only"})
            else:
                self._send(403, {"identity": who, "resource": "/admin", "error": "forbidden for this identity"})
            return
        self._send(404, {"error": "no such path"})

    def log_message(self, fmt, *args):
        sys.stderr.write("target: " + (fmt % args) + "\n")


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else "/tmp/token-broker"
    token_a = "A-" + secrets.token_urlsafe(24)
    token_b = "B-" + secrets.token_urlsafe(24)
    TOKENS[token_a] = "A"
    TOKENS[token_b] = "B"
    for name, value in (("A.key", token_a), ("B.key", token_b)):
        path = os.path.join(out, name)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(value + "\n")
        os.chmod(path, 0o600)
    port = int(os.environ.get("LAB_PORT", "18099"))
    server = http.server.HTTPServer(("127.0.0.1", port), Handler)
    print(f"listening on 127.0.0.1:{port}; credentials written to {out}/A.key and {out}/B.key", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
