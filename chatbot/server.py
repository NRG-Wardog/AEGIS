"""Local web server for the policy chatbot (stdlib only).

Binds to 127.0.0.1 only. Run from chatbot/:  python3 server.py [--port 8765]

API (interface v2: the whole policy document goes to the compiler):
  GET  /api/greeting  -> {"message", "modes"}
  POST /api/compile   {"document", "answers"?, "choices"?}
                      -> {"result": DocumentResult, "message"}
  GET  /samples/bank-policy.txt -> synthetic example policy (text/plain)

This file authorizes and routes requests; the work is done in studio/.
"""

import argparse
import os
import sys
from urllib.parse import urlsplit

# Keep first: importing the adapter puts the repository root on sys.path.
from adapter import compile_document
from config import ConfigError, Settings, load_settings
import roles
from aegis_limits import MAX_DOCUMENT_CHARS
from policy_custody import StaleReview
from studio.authority import shared_authority
from studio.compiling import compile_policy
from studio.operator_actions import OPERATOR_ACTIONS, run_operator_action
from studio.publishing import (
    check_catalog_gates,
    publish_local,
    publish_shared,
    require_independent_approval,
)
from studio.reviews import consume_review
from studio.startup import configure_server
from studio.views import GET_ROUTES, STATIC_DIR, static_content
from studio.web import HOST, MAX_BODY_BYTES, BadRequest, LocalServer, StudioRequestHandler

__all__ = [
    "DEFAULT_PORT",
    "HOST",
    "MAX_BODY_BYTES",
    "MAX_DOCUMENT_CHARS",
    "STATIC_DIR",
    "Handler",
    "compile_document",
    "main",
    "make_server",
]

DEFAULT_PORT = 8765


class Handler(StudioRequestHandler):
    def do_GET(self) -> None:
        self._handle(self._get)

    def do_HEAD(self) -> None:
        self._handle(self._get)

    def do_POST(self) -> None:
        self._handle(self._post)

    def _handle(self, route) -> None:
        # Parsed outside the try: an unparsable target drops the connection, not a 500.
        path = urlsplit(self.path).path
        permission = roles.permission_for(self.command, path)
        try:
            if self._authorize(permission):
                route(path)
        except BadRequest as exc:
            self._send_json(exc.status, {"error": str(exc)})
        except StaleReview as exc:
            self._send_json(409, {"error": str(exc)})
        except Exception:
            self._send_json(500, {"error": "internal error"})

    def _authorize(self, permission) -> bool:
        """Check host, identity, role and fetch site, in that order.

        False means the request was already answered with 401.
        """
        self._check_host()
        self.identity = roles.authenticate_request(
            self.headers.get_all("Authorization", []),
            getattr(self.server, "studio_users", None),
            self.server.author_name,
            self.server.author_token,
        )
        if self.identity is None:
            self._send_unauthorized()
            return False
        if not roles.allowed(self.identity, permission):
            self._reject(403, "forbidden for role " + self.identity["role"])
        if self.headers.get("Sec-Fetch-Site") == "cross-site":
            self._reject(403, "cross-site request")
        return True

    def _get(self, path) -> None:
        route = GET_ROUTES.get(path)
        if route is not None and route.available(self.server):
            self._send_json(200, route.build(self.server))
        else:
            content, content_type = static_content(self.server, path)
            self._send(200, content, content_type)

    def _post(self, path) -> None:
        action = self.POST_ROUTES.get(path)
        if action is None:
            self._reject(404, "not found")
        action(self, path, self._read_json())

    def _compile(self, path, body) -> None:
        # compile_document is looked up here so that tests can replace it on this module.
        payload = compile_policy(self.server, self.identity["name"], body, compile_document)
        self._send_json(200, payload)

    def _confirm(self, path, body) -> None:
        review = consume_review(self.server, body)
        require_independent_approval(self.server, review, self.identity["name"])
        with self.server.compiler_lock:
            check_catalog_gates(review, body)
            shared = shared_authority(self.server)
            if shared is not None:
                # The shared authority answers while the lock is still held.
                self._send_json(200, publish_shared(self.server, shared, review, body))
                return
            receipt = publish_local(self.server, review, body)
        self._send_json(200, receipt)

    def _operate(self, path, body) -> None:
        run_operator_action(self.server, path, body, lambda payload: self._send_json(200, payload))

    POST_ROUTES = {
        "/api/compile": _compile,
        "/api/confirm": _confirm,
        **dict.fromkeys(OPERATOR_ACTIONS, _operate),
    }


def make_server(settings: Settings, port: int = DEFAULT_PORT, quiet: bool = False):
    os.environ["COMPILER_MODE"] = settings.compiler_mode  # read by adapter.compile_document
    server = LocalServer((HOST, port), Handler)
    configure_server(server, settings)
    server.quiet = quiet
    return server


def main() -> int:
    parser = argparse.ArgumentParser(description="Policy chatbot (local only)")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT)
    args = parser.parse_args()
    try:
        settings = load_settings()
    except ConfigError as exc:
        print(f"Configuration error: {exc}", file=sys.stderr)
        return 2
    server = make_server(settings, args.port)
    print(
        f"Policy chatbot on http://{HOST}:{server.server_address[1]}  "
        f"(compiler={settings.compiler_mode}, llm={settings.llm_mode})"
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
