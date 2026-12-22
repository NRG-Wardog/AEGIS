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


ACTIONS_BY_ROUTE = {
    "/api/transfers": "wire_transfer",
    "/api/customer-export": "export_customer_data",
}
MIN_TOKEN_LENGTH = 24
MAX_BODY_BYTES = 128 * 1024
SOCKET_TIMEOUT_SECONDS = 5


class BankServer(ThreadingHTTPServer):
    def __init__(self, port, database, token):
        super().__init__(("127.0.0.1", port), BankHandler)
        self.database, self.token = database, token


class BankHandler(BaseHTTPRequestHandler):
    def setup(self):
        super().setup()
        self.connection.settimeout(SOCKET_TIMEOUT_SECONDS)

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
        return len(headers) == 1 and hmac.compare_digest(headers[0], "Bearer " + self.server.token)

    def read_json_body(self):
        """Accept exactly one unambiguous framing, to rule out request smuggling."""
        lengths = self.headers.get_all("Content-Length", [])
        if (
            len(lengths) != 1
            or self.headers.get("Transfer-Encoding")
            or self.headers.get("Content-Encoding")
        ):
            raise ValueError("framing")
        length = int(lengths[0])
        if (
            not 0 < length <= MAX_BODY_BYTES
            or self.headers.get_content_type() != "application/json"
        ):
            raise ValueError("body")
        raw = self.rfile.read(length)
        if len(raw) != length:
            raise ValueError("body")
        return strict_json(raw.decode())

    def do_GET(self):
        if not self.authorized():
            return self.reply(401, {"error": "unauthorized"})
        if self.path != "/healthz":
            return self.reply(404, {"error": "route"})
        return self.reply(200, {"ok": True})

    def do_POST(self):
        if not self.authorized():
            return self.reply(401, {"error": "unauthorized"})
        action = ACTIONS_BY_ROUTE.get(self.path)
        if action is None:
            return self.reply(404, {"error": "route"})
        try:
            result = execute(self.server.database, action, self.read_json_body())
        except (ValueError, TypeError, UnicodeError):
            return self.reply(400, {"error": "invalid business request"})
        return self.reply(200, result)


def run(path, port):
    token = os.environ["BANK_BACKEND_TOKEN"]
    if len(token) < MIN_TOKEN_LENGTH:
        raise ValueError("strong backend token required")
    init(path)
    BankServer(port, path, token).serve_forever()


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--db", required=True, type=Path)
    p.add_argument("--port", required=True, type=int)
    a = p.parse_args()
    run(a.db, a.port)
