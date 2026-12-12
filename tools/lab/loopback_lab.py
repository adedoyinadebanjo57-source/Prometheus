# SPDX-License-Identifier: AGPL-3.0-only
"""Deliberately vulnerable loopback fixture for owned-lab acceptance runs.

This is not a product component and not a scanner target. It exists so the
end-to-end acceptance can be reproduced without Docker or a third-party image.

Deliberate weaknesses, each in one small handler:

* the pages omit security headers and a content security policy;
* ``/search`` reflects the query string unencoded into an HTML paragraph;
* ``/api/accounts/<id>`` returns any account to an unauthenticated caller;
* ``/login`` redirects to the caller-supplied ``next`` value without an allowlist.

It binds loopback only and refuses to start on any other address. It logs
nothing. Run it yourself; never expose it:

    python tools/lab/loopback_lab.py --port 3000
"""

from __future__ import annotations

import argparse
import json
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

ACCOUNTS = {
    "1": {"id": 1, "email": "alice@lab.example.test", "plan": "free"},
    "2": {"id": 2, "email": "bob@lab.example.test", "plan": "pro"},
}

HOME = """<!doctype html>
<html><head><title>Lab shop</title></head>
<body>
<h1>Lab shop</h1>
<p>Owned test application. Search the catalogue:</p>
<form action="/search" method="get"><input name="q" value=""><button>Search</button></form>
<ul>
  <li><a href="/search?q=widget">Widgets</a></li>
  <li><a href="/api/accounts/1">Account 1</a></li>
  <li><a href="/api/accounts/2">Account 2</a></li>
  <li><a href="/login?next=/account">Sign in</a></li>
</ul>
</body></html>
"""


class LabHandler(BaseHTTPRequestHandler):
    server_version = "OwnedLab/1.0"

    def _send(self, status: int, body: str, content_type: str = "text/html; charset=utf-8", extra: dict | None = None):
        payload = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(payload)))
        # Deliberately no CSP, nosniff or frame guidance.
        for name, value in (extra or {}).items():
            self.send_header(name, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(payload)

    def do_HEAD(self):  # noqa: N802 - stdlib handler naming
        self.route()

    def do_GET(self):  # noqa: N802 - stdlib handler naming
        self.route()

    def route(self):
        parsed = urlsplit(self.path)
        query = parse_qs(parsed.query)
        if parsed.path == "/":
            self._send(200, HOME)
        elif parsed.path == "/search":
            term = query.get("q", [""])[0]
            # Deliberate reflected XSS: the term is interpolated without encoding.
            self._send(200, f"<html><body><p>Results for {term}</p></body></html>")
        elif parsed.path.startswith("/api/accounts/"):
            account = ACCOUNTS.get(parsed.path.rsplit("/", 1)[-1])
            if account is None:
                self._send(404, json.dumps({"error": "not found"}), "application/json")
            else:
                # Deliberate IDOR: no caller identity or ownership check.
                self._send(200, json.dumps(account), "application/json")
        elif parsed.path == "/login":
            target = query.get("next", ["/"])[0]
            # Deliberate open redirect: no allowlist on the next value.
            self._send(302, "", extra={"Location": target})
        else:
            self._send(404, "<html><body>Not found</body></html>")

    def log_message(self, format, *args):  # noqa: A002 - stdlib signature
        sys.stderr.write("fixture: " + (format % args) + "\n")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Owned vulnerable loopback fixture")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=3000)
    args = parser.parse_args(argv)
    if args.host not in {"127.0.0.1", "::1", "localhost"}:
        parser.error("the fixture refuses non-loopback addresses")
    server = ThreadingHTTPServer((args.host, args.port), LabHandler)
    print(f"owning lab fixture on http://{args.host}:{server.server_port}/", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
