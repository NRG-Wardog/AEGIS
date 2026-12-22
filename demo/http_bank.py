"""Private synthetic HTTP bank. Ordinary business checks, no AEGIS rules."""

import argparse
import hmac
import json
import os
import sys
from pathlib import Path
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from demo.bank_state import init, execute
from generic_policy import strict_json


def run(path, port):
    token = os.environ["BANK_BACKEND_TOKEN"]
    if len(token) < 24:
        raise ValueError("strong backend token required")
    init(path)

    class Handler(BaseHTTPRequestHandler):
        def setup(self):
            super().setup()
            self.connection.settimeout(5)

        def log_message(self, *args):
            pass

        def reply(self, code, payload):
            data = json.dumps(payload).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def authorized(self):
            headers = self.headers.get_all("Authorization", [])
            return len(headers) == 1 and hmac.compare_digest(headers[0], "Bearer " + token)

        def do_GET(self):
            if not self.authorized():
                return self.reply(401, {"error": "unauthorized"})
            return (
                self.reply(200, {"ok": True})
                if self.path == "/healthz"
                else self.reply(404, {"error": "route"})
            )

        def do_POST(self):
            if not self.authorized():
                return self.reply(401, {"error": "unauthorized"})
            actions = {
                "/api/transfers": "wire_transfer",
                "/api/customer-export": "export_customer_data",
            }
            if self.path not in actions:
                return self.reply(404, {"error": "route"})
            try:
                lengths = self.headers.get_all("Content-Length", [])
                if (
                    len(lengths) != 1
                    or self.headers.get("Transfer-Encoding")
                    or self.headers.get("Content-Encoding")
                ):
                    raise ValueError("framing")
                n = int(lengths[0])
                if not 0 < n <= 131072 or self.headers.get_content_type() != "application/json":
                    raise ValueError("body")
                raw = self.rfile.read(n)
                if len(raw) != n:
                    raise ValueError("body")
                result = execute(path, actions[self.path], strict_json(raw.decode()))
            except (ValueError, TypeError, UnicodeError):
                return self.reply(400, {"error": "invalid business request"})
            return self.reply(200, result)

    ThreadingHTTPServer(("127.0.0.1", port), Handler).serve_forever()


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--db", required=True, type=Path)
    p.add_argument("--port", required=True, type=int)
    a = p.parse_args()
    run(a.db, a.port)
