"""Local web server for the policy chatbot (stdlib only).

Binds to 127.0.0.1 only. Run from chatbot/:  python3 server.py [--port 8765]

API (interface v2: the whole policy document goes to the compiler):
  GET  /api/greeting  -> {"message", "modes"}
  POST /api/compile   {"document", "answers"?, "choices"?}
                      -> {"result": DocumentResult, "message"}
  GET  /samples/bank-policy.txt -> synthetic example policy (text/plain)
"""

import argparse
import base64
import hmac
import json
import sqlite3
import os
import sys
import secrets
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

from adapter import compile_document, real
from config import ConfigError, Settings, load_settings
import roles
from llm import LLM
from policy_custody import read_revision, StaleReview, private_key
from generic_policy import strict_json

HOST = "127.0.0.1"
DEFAULT_PORT = 8765
BASE_DIR = Path(__file__).resolve().parent
STATIC_DIR = BASE_DIR / "static"
STATIC_FILES = {  # fixed allowlist: URL path -> (file, content type)
    "/": (STATIC_DIR / "index.html", "text/html; charset=utf-8"),
    "/index.html": (STATIC_DIR / "index.html", "text/html; charset=utf-8"),
    "/styles.css": (STATIC_DIR / "styles.css", "text/css; charset=utf-8"),
    "/app.js": (STATIC_DIR / "app.js", "text/javascript; charset=utf-8"),
    "/samples/bank-policy.txt": (
        BASE_DIR / "samples" / "bank-policy.txt",
        "text/plain; charset=utf-8",
    ),
}
from aegis_limits import MAX_DOCUMENT_CHARS, MAX_STUDIO_BODY, MAX_RULES

MAX_BODY_BYTES = MAX_STUDIO_BODY
MAX_ANSWERS = MAX_RULES * 4
MAX_CHOICES = MAX_RULES
MAX_VALUE_CHARS = 500
MAX_ID_CHARS = 64

SECURITY_HEADERS = {
    "Content-Security-Policy": (
        "default-src 'self'; script-src 'self'; style-src 'self'; "
        "img-src 'self' data:; connect-src 'self'; "
        "frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
    ),
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "X-Frame-Options": "DENY",
    "Cache-Control": "no-store",
}


class BadRequest(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status


def _is_short_str(value, limit: int) -> bool:
    return isinstance(value, str) and len(value) <= limit


def _check_document(body: dict) -> str:
    document = body.get("document")
    if not isinstance(document, str) or not document.strip():
        raise BadRequest(400, "'document' must be a non-empty string")
    if len(document) > MAX_DOCUMENT_CHARS:
        raise BadRequest(400, f"'document' is longer than {MAX_DOCUMENT_CHARS} characters")
    return document


def _check_answers(body: dict) -> list[dict]:
    answers = body.get("answers", [])
    if not isinstance(answers, list) or len(answers) > MAX_ANSWERS:
        raise BadRequest(400, f"'answers' must be a list of at most {MAX_ANSWERS} items")
    for item in answers:
        if not (
            isinstance(item, dict)
            and set(item) == {"rule_id", "id", "value"}
            and _is_short_str(item["rule_id"], MAX_ID_CHARS)
            and _is_short_str(item["id"], MAX_ID_CHARS)
            and _is_short_str(item["value"], MAX_VALUE_CHARS)
        ):
            raise BadRequest(400, 'each answer must be {"rule_id": str, "id": str, "value": str}')
    return answers


def _check_choices(body: dict) -> list[dict]:
    choices = body.get("choices", [])
    if not isinstance(choices, list) or len(choices) > MAX_CHOICES:
        raise BadRequest(400, f"'choices' must be a list of at most {MAX_CHOICES} items")
    for item in choices:
        if not (
            isinstance(item, dict)
            and set(item) == {"rule_id", "option_id"}
            and _is_short_str(item["rule_id"], MAX_ID_CHARS)
            and _is_short_str(item["option_id"], MAX_ID_CHARS)
        ):
            raise BadRequest(400, 'each choice must be {"rule_id": str, "option_id": str}')
    return choices


class LocalServer(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 16

    def __init__(self, *args, **kwargs):
        self.slots = threading.BoundedSemaphore(12)
        super().__init__(*args, **kwargs)

    def process_request(self, request, address):
        if not self.slots.acquire(False):
            try:
                request.settimeout(0.5)
                request.sendall(
                    b"HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
                )
            except OSError:
                pass
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, address)
        except BaseException:
            self.slots.release()
            raise

    def process_request_thread(self, request, address):
        try:
            super().process_request_thread(request, address)
        finally:
            self.slots.release()


class Handler(BaseHTTPRequestHandler):
    def setup(self):
        super().setup()
        self.connection.settimeout(8)

    server_version = "PolicyChatbot"
    sys_version = ""

    # --- helpers -----------------------------------------------------------------

    def _origins(self) -> set[str]:
        port = self.server.server_address[1]
        return {f"{HOST}:{port}", f"localhost:{port}"}

    def _send(self, status: int, body: bytes, content_type: str) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        for name, value in SECURITY_HEADERS.items():
            self.send_header(name, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _send_json(self, status: int, payload: dict) -> None:
        self._send(status, json.dumps(payload).encode("utf-8"), "application/json")

    def _drain_body(self) -> None:
        """Consume a bounded unread request body before answering early.

        Without this the client can be still writing when the connection is
        closed, which Windows reports as an aborted connection instead of the
        intended 4xx response.
        """
        lengths = self.headers.get_all("Content-Length", [])
        if self.headers.get("Transfer-Encoding") or len(lengths) != 1:
            return
        try:
            length = int(lengths[0])
        except ValueError:
            return
        if 0 <= length <= MAX_BODY_BYTES:
            try:
                self.rfile.read(length)
            except OSError:
                pass

    def _identity(self):
        token = self.server.author_token
        headers = self.headers.get_all("Authorization", [])
        directory = getattr(self.server, "studio_users", None)
        if directory is not None:
            try:
                return roles.authenticate(headers, directory)
            except ValueError:
                pass
        elif not token:
            return roles.legacy_identity(self.server.author_name)
        else:
            expected = (
                "Basic "
                + base64.b64encode((self.server.author_name + ":" + token).encode()).decode()
            )
            if len(headers) == 1 and hmac.compare_digest(headers[0].encode(), expected.encode()):
                return roles.legacy_identity(self.server.author_name)
        self._drain_body()
        self.send_response(401)
        self.send_header("WWW-Authenticate", 'Basic realm="AEGIS Policy Studio"')
        self.send_header("Content-Length", "0")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        return None

    def _pg(self):
        return getattr(self.server, "pg_state", None)

    def _active_version(self) -> int:
        shared = self._pg()
        if shared is not None:
            return shared.status()["version"]
        return (
            read_revision(self.server.policy_db)
            if self.server.settings.compiler_mode == "real"
            else 0
        )

    def _check_host(self) -> None:
        # Blocks DNS-rebinding: only requests addressed to this local server are served.
        if self.headers.get("Host", "") not in self._origins():
            raise BadRequest(403, "forbidden host")

    def _read_json(self) -> dict:
        if (
            self.headers.get("Transfer-Encoding")
            or len(self.headers.get_all("Content-Length", [])) != 1
        ):
            raise BadRequest(400, "ambiguous request framing")
        origin = self.headers.get("Origin")
        if origin is not None and origin.removeprefix("http://") not in self._origins():
            self._drain_body()
            raise BadRequest(403, "forbidden origin")
        try:
            length = int(self.headers.get("Content-Length", ""))
        except ValueError:
            raise BadRequest(411, "Content-Length required") from None
        if length < 0 or length > MAX_BODY_BYTES:
            raise BadRequest(413, "request body too large")
        content_type = self.headers.get("Content-Type", "").split(";")[0].strip().lower()
        if content_type != "application/json":
            # Drain the already bounded body before answering; otherwise the
            # client can see a TCP reset instead of the 415.
            self.rfile.read(length)
            raise BadRequest(415, "Content-Type must be application/json")
        try:
            body = strict_json(self.rfile.read(length).decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            raise BadRequest(400, "body must be valid JSON") from None
        if not isinstance(body, dict):
            raise BadRequest(400, "body must be a JSON object")
        return body

    def _handle(self, route, permission="read") -> None:
        try:
            try:
                self._check_host()
            except BadRequest:
                self._drain_body()
                raise
            self.identity = self._identity()
            if self.identity is None:
                return
            if not roles.allowed(self.identity, permission):
                self._drain_body()
                raise BadRequest(403, "forbidden for role " + self.identity["role"])
            if self.headers.get("Sec-Fetch-Site") == "cross-site":
                self._drain_body()
                raise BadRequest(403, "cross-site request")
            route()
        except BadRequest as exc:
            self._send_json(exc.status, {"error": str(exc)})
        except StaleReview as exc:
            self._send_json(409, {"error": str(exc)})
        except Exception:
            self._send_json(500, {"error": "internal error"})

    # --- routes ------------------------------------------------------------------

    def do_GET(self) -> None:
        path = urlsplit(self.path).path
        self._handle(self._get, roles.permission_for("GET", path))

    def do_HEAD(self) -> None:
        path = urlsplit(self.path).path
        self._handle(self._get, roles.permission_for("HEAD", path))

    def do_POST(self) -> None:
        path = urlsplit(self.path).path
        self._handle(self._post, roles.permission_for("POST", path))

    def _get(self) -> None:
        path = urlsplit(self.path).path
        if path == "/api/greeting":
            settings: Settings = self.server.settings
            self._send_json(
                200,
                {
                    "message": self.server.llm.message("greeting"),
                    "modes": {"compiler": settings.compiler_mode, "llm": settings.llm_mode},
                },
            )
            return
        if path == "/api/users":
            directory = getattr(self.server, "studio_users", None)
            if directory is None:
                return self._send_json(
                    200,
                    {
                        "users": [
                            {"name": self.server.author_name, "role": "admin", "tenant": None}
                        ],
                        "require_independent_approval": False,
                        "tenant": None,
                        "legacy": True,
                    },
                )
            return self._send_json(
                200,
                {
                    "users": [
                        {"name": u["name"], "role": u["role"], "tenant": u["tenant"]}
                        for u in directory["users"]
                    ],
                    "require_independent_approval": directory["require_independent_approval"],
                    "tenant": directory["tenant"],
                },
            )
        if path == "/api/status":
            shared = self._pg()
            version = self._active_version()
            extra = {"principal": self.identity}
            if shared is not None:
                state = shared.status()
                extra = {
                    "authority": "postgresql",
                    "paused": state["paused"],
                    "authority_revision": state["revision"],
                    "authority_reason": state["reason"],
                }
            else:
                extra = {"authority": "sqlite"}
            return self._send_json(
                200,
                {
                    "active_version": version,
                    "signed_authoring": self.server.policy_signer is not None,
                    "llm_status": self.server.llm.availability,
                    "llm_model": self.server.settings.llm_model
                    if self.server.settings.llm_mode == "real"
                    else None,
                    "catalog_size": len(self.server.registry["tools"])
                    if self.server.registry
                    else None,
                    **extra,
                },
            )
        if path == "/api/history" and self.server.registry is not None:
            shared = self._pg()
            if shared is not None:
                return self._send_json(
                    200, {"revisions": shared.history(), "authority": "postgresql"}
                )
            from generic_store import history

            verifier = self.server.policy_signer.public_key() if self.server.policy_signer else None
            return self._send_json(
                200, {"revisions": history(self.server.policy_db, verifier), "authority": "sqlite"}
            )
        if path == "/api/operations" and (
            self.server.operations is not None or self._pg() is not None
        ):
            shared = self._pg()
            if shared is not None:
                state = shared.status()
                pending = [
                    {
                        **item,
                        "created": item["created_ns"] / 1e9,
                        "expires": item["expires_ns"] / 1e9,
                    }
                    for item in shared.pending()
                ]
                control = {
                    "paused": state["paused"],
                    "revision": state["revision"],
                    "reason": state["reason"],
                    "changed": state["changed_ns"] / 1e9,
                }
                return self._send_json(
                    200,
                    {
                        "control": control,
                        "pending": pending,
                        "policy_version": state["version"],
                        "authority": "postgresql",
                    },
                )
            version = read_revision(self.server.policy_db)
            return self._send_json(
                200,
                {
                    "control": self.server.operations.status(),
                    "pending": self.server.operations.pending(version),
                    "policy_version": version,
                    "authority": "sqlite",
                },
            )
        if path == "/api/audit" and (self.server.audit_db is not None or self._pg() is not None):
            shared = self._pg()
            if shared is not None:
                try:
                    chain = shared.verify_audit()
                    verified = True
                    detail = chain
                except Exception as exc:
                    verified = False
                    detail = {"error": type(exc).__name__}
                decisions = [
                    {**d, "policy_version": d["version"]} for d in shared.recent_decisions()
                ]
                return self._send_json(
                    200,
                    {
                        "decisions": decisions,
                        "verified": verified,
                        "checkpoint": detail,
                        "authority": "postgresql",
                    },
                )
            from audit_view import recent_decisions

            return self._send_json(
                200,
                {
                    "decisions": recent_decisions(self.server.audit_db),
                    "verified": False,
                    "note": "Read-only operational projection; use the separate HMAC verifier for integrity evidence.",
                },
            )
        if path == "/api/deployment" and self.server.manifest_path:
            from dynamic_catalog import load_manifest, changes

            candidate = load_manifest(self.server.manifest_path)
            active = None
            shared = self._pg()
            if self._active_version():
                if shared is not None:
                    active = shared.active_bundle()["payload"].get("deployment")
                else:
                    from dynamic_store import DynamicLive

                    with DynamicLive(
                        self.server.policy_db, self.server.policy_signer.public_key()
                    ).admission() as (_, _, _, active):
                        pass
            return self._send_json(
                200, {"candidate": candidate, "changes": changes(active, candidate)}
            )
        if (
            path == "/api/control-catalog"
            and self.server.registry is not None
            and self.server.policy_signer is not None
        ):
            shared = self._pg()
            if shared is not None:
                try:
                    bundle = shared.active_bundle()
                except ValueError as exc:
                    raise BadRequest(409, "No valid signed catalog available") from exc
                return self._send_json(200, bundle)
            from control_catalog import export_active

            try:
                if self.server.manifest_path:
                    from dynamic_store import DynamicLive

                    with DynamicLive(
                        self.server.policy_db, self.server.policy_signer.public_key()
                    ).admission() as (_, registry, _, manifest):
                        bundle = export_active(
                            self.server.policy_db, registry, self.server.policy_signer.public_key()
                        )
                else:
                    bundle = export_active(
                        self.server.policy_db,
                        self.server.registry,
                        self.server.policy_signer.public_key(),
                    )
            except (ValueError, OSError, sqlite3.Error, KeyError, TypeError) as exc:
                raise BadRequest(409, "No valid signed catalog available") from exc
            return self._send_json(200, bundle)
        if path == "/api/registry" and self.server.registry is not None:
            if self.server.manifest_path:
                from dynamic_catalog import load_manifest, validate_manifest

                return self._send_json(
                    200, validate_manifest(load_manifest(self.server.manifest_path))
                )
            return self._send_json(200, self.server.registry)
        entry = STATIC_FILES.get(path)
        if path == "/samples/bank-policy.txt" and self.server.registry is not None:
            first = next(iter(self.server.registry["tools"]))
            return self._send(
                200, ("Agents may call " + first + ".\n").encode(), "text/plain; charset=utf-8"
            )
        if path == "/samples/bank-policy.txt" and self.server.settings.compiler_mode == "real":
            entry = (BASE_DIR / "samples" / "gateway-policy.txt", "text/plain; charset=utf-8")
        if not entry or not entry[0].is_file():
            raise BadRequest(404, "not found")
        self._send(200, entry[0].read_bytes(), entry[1])

    def _post(self) -> None:
        path = urlsplit(self.path).path
        if path not in (
            "/api/compile",
            "/api/confirm",
            "/api/history/load",
            "/api/simulate",
            "/api/operations/pause",
            "/api/operations/review",
        ):
            self._drain_body()
            raise BadRequest(404, "not found")
        body = self._read_json()
        if path not in ("/api/compile", "/api/confirm"):
            return self._operator_action(path, body)
        if path == "/api/confirm":
            token = body.get("review_token")
            if self.server.settings.compiler_mode != "real" or not isinstance(token, str):
                raise BadRequest(409, "no real policy to activate")
            from policy_scenarios import check_expectations

            with self.server.review_lock:
                entry = self.server.reviews.get(token)
                if entry is None or entry[0] < time.monotonic():
                    raise BadRequest(409, "review expired; compile the policy again")
                if entry[2]["ignored"] and body.get("acknowledged_ignored") is not True:
                    raise BadRequest(400, "Review and explicitly acknowledge all non-rule text.")
                try:
                    mismatches = check_expectations(entry[3], body.get("expectations"))
                except ValueError as exc:
                    raise BadRequest(400, str(exc)) from None
                if mismatches:
                    raise BadRequest(
                        409,
                        "Scenario expectations disagree with the compiled policy. Revise the rules.",
                    )
                self.server.reviews.pop(token)
            directory = getattr(self.server, "studio_users", None)
            if (
                directory is not None
                and directory["require_independent_approval"]
                and len(entry) > 8
                and entry[8] == self.identity["name"]
            ):
                raise BadRequest(
                    403, "independent approval required: another principal must confirm"
                )
            with self.server.compiler_lock:
                gates = entry[7] if len(entry) > 7 else None
                if gates is not None:
                    if gates.get("blocked"):
                        raise BadRequest(
                            409,
                            "Catalog change blocks activation for: " + ", ".join(gates["blocked"]),
                        )
                    if not gates.get("allowed") and body.get("acknowledged_expansion") is not True:
                        raise BadRequest(400, "Explicit privilege-expansion review required")
                shared = self._pg()
                if shared is not None:
                    if entry[6] is None:
                        raise BadRequest(409, "shared authority requires a deployment manifest")
                    if body.get("acknowledged_catalog") is not True:
                        raise BadRequest(400, "Explicit catalog review required")
                    if entry[4] != shared.status()["version"]:
                        raise BadRequest(409, "Shared policy changed; compile and review again")
                    from generic_store import build_payload, signed_bundle

                    try:
                        payload = build_payload(
                            entry[1],
                            entry[2],
                            entry[5],
                            entry[3],
                            body["expectations"],
                            author=self.server.author_name,
                            deployment=entry[6],
                            signer=self.server.policy_signer,
                        )
                        bundle = signed_bundle(
                            payload, entry[4] + 1, entry[4], entry[5], self.server.policy_signer
                        )
                        version = shared.install(bundle)
                    except ValueError as exc:
                        raise BadRequest(409, "Shared publication rejected: " + str(exc)) from None
                    self._send_json(
                        200,
                        {
                            "policy_version": version,
                            "authority": "postgresql",
                            "message": "Approved policy installed in the shared PostgreSQL authority.",
                        },
                    )
                    return
                if self.server.registry is not None:
                    from generic_store import publish

                    if self.server.manifest_path:
                        from dynamic_catalog import load_manifest

                        if body.get("acknowledged_catalog") is not True:
                            raise BadRequest(400, "Explicit catalog review required")
                        if load_manifest(self.server.manifest_path) != entry[6]:
                            raise BadRequest(
                                409, "Action catalog changed; compile and review again"
                            )
                    version = publish(
                        self.server.policy_db,
                        entry[1],
                        entry[2],
                        entry[5],
                        entry[3],
                        body["expectations"],
                        expected_version=entry[4],
                        signer=self.server.policy_signer,
                        author=self.server.author_name,
                        deployment=entry[6],
                    )
                else:
                    from policy_store import publish

                    version = publish(
                        self.server.policy_db,
                        entry[1],
                        entry[2],
                        scenarios=entry[3],
                        expectations=body["expectations"],
                        expected_version=entry[4],
                    )
            self._send_json(
                200,
                {
                    "policy_version": version,
                    "authority": "sqlite",
                    "message": "Approved policy saved. The DB-backed gateway checks the active version at each new admission.",
                },
            )
            return
        document = _check_document(body)
        answers, choices = _check_answers(body), _check_choices(body)
        with self.server.compiler_lock:
            candidate = None
            registry = self.server.registry
            catalog_changes = None
            if self.server.manifest_path:
                from dynamic_catalog import load_manifest, validate_manifest, changes

                candidate = load_manifest(self.server.manifest_path)
                registry = validate_manifest(candidate)
                active = None
                shared = self._pg()
                if self._active_version():
                    if shared is not None:
                        active = shared.active_bundle()["payload"].get("deployment")
                    else:
                        from dynamic_store import DynamicLive

                        with DynamicLive(
                            self.server.policy_db, self.server.policy_signer.public_key()
                        ).admission() as (_, _, _, active):
                            pass
                catalog_changes = changes(active, candidate)
            baseline = self._active_version()
            if self.server.registry is not None:
                from adapter import generic, check_response
                from adapter.types import failure

                try:
                    result = check_response(
                        generic.compile_document(
                            document, registry, answers, choices, self.server.llm
                        )
                    ) or failure(document)
                except (ValueError, TypeError, KeyError, RuntimeError):
                    result = failure(document)
            else:
                result = compile_document(document, answers, choices)
            scenarios = []
            catalog_gates = None
            if (
                self.server.settings.compiler_mode == "real"
                and result["document_status"] == "ready"
            ):
                from policy_scenarios import generate_scenarios

                try:
                    if self.server.registry is not None:
                        from generic_smt import scenarios as generic_scenarios
                        from generic_store import previous_rules
                        from action_registry import sha

                        verifier = (
                            self.server.policy_signer.public_key()
                            if self.server.policy_signer
                            else None
                        )
                        shared = self._pg()
                        if shared is not None:
                            previous = []
                            if baseline:
                                payload = shared.active_bundle()["payload"]
                                previous = (
                                    payload["rules"]
                                    if payload.get("registry_sha256") == sha(registry)
                                    else None
                                )
                        else:
                            previous = previous_rules(
                                self.server.policy_db, registry, baseline, verifier
                            )
                        if previous is None:
                            result["policy_findings"].append(
                                {
                                    "severity": "warning",
                                    "kind": "schema_change",
                                    "rules": [r["id"] for r in result["rules"]],
                                    "message": "Previous catalog or policy format differs; exact privilege delta cannot be computed. Review every scenario.",
                                }
                            )
                        scenarios = generic_scenarios(
                            registry,
                            [(r["id"], r["result"]["ir"]["params"]) for r in result["rules"]],
                            previous=previous,
                        )
                    else:
                        scenarios = generate_scenarios(
                            [(r["id"], r["result"]["ir"]) for r in result["rules"]]
                        )
                    if not scenarios:
                        raise ValueError("no scenario witnesses")
                    changed_catalog = bool(
                        catalog_changes
                        and (
                            catalog_changes["added"]
                            or catalog_changes["removed"]
                            or catalog_changes["changed"]
                            or catalog_changes.get("renamed")
                            or catalog_changes["context_changed"]
                        )
                    )
                    # The first publication has no baseline to expand from; it is
                    # an explicit full review, not a catalog evolution.
                    if changed_catalog and baseline:
                        from policy_evolution import affected_rules, diff_manifests, expansion_gate

                        typed = [
                            (r["id"], r["result"]["ir"]["params"])
                            for r in result["rules"]
                            if r["result"]["status"] == "ok"
                        ]
                        if active is not None and previous is not None:
                            old_registry = validate_manifest(active)
                            catalog_diff = diff_manifests(active, candidate)
                            gates = {
                                action: expansion_gate(
                                    action,
                                    catalog_diff,
                                    previous,
                                    typed,
                                    old_registry=old_registry,
                                    new_registry=registry,
                                )
                                for action in sorted({rule["action"] for _, rule in typed})
                            }
                            catalog_gates = {
                                "available": True,
                                "allowed": all(g["allowed"] for g in gates.values()),
                                "blocked": sorted(
                                    a for a, g in gates.items() if g["status"] == "blocked"
                                ),
                                "expansion": sorted(
                                    a
                                    for a, g in gates.items()
                                    if g["status"] in ("expansion_witness", "inconclusive")
                                ),
                                "gates": gates,
                            }
                            impact = affected_rules(typed, catalog_diff)
                        else:
                            impact = None
                            catalog_gates = {
                                "available": False,
                                "allowed": False,
                                "blocked": [],
                                "expansion": [],
                                "reason": "no compatible baseline for expansion analysis",
                            }
                        result["policy_findings"].append(
                            {
                                "severity": "error" if catalog_gates["blocked"] else "warning",
                                "kind": "catalog_evolution",
                                "rules": (impact or {}).get("affected_ids", []),
                                "message": (
                                    "Catalog evolution: "
                                    + str(catalog_changes.get("classification", "unknown"))
                                    + ". Affected rules: "
                                    + (", ".join((impact or {}).get("affected_ids", [])) or "none")
                                    + ". Blocked actions: "
                                    + (", ".join(catalog_gates["blocked"]) or "none")
                                    + ". Possible expansion: "
                                    + (", ".join(catalog_gates["expansion"]) or "none")
                                    + "."
                                ),
                            }
                        )
                except (ValueError, RuntimeError):
                    result["document_status"] = "incomplete"
                    result["policy_findings"].append(
                        {
                            "severity": "error",
                            "kind": "scenario_verification",
                            "rules": [r["id"] for r in result["rules"]],
                            "message": "Could not verify executable policy scenarios. No activation is possible.",
                        }
                    )
        token = None
        if self.server.settings.compiler_mode == "real" and result["document_status"] == "ready":
            token = secrets.token_urlsafe(32)
            now = time.monotonic()
            with self.server.review_lock:
                self.server.reviews = {k: v for k, v in self.server.reviews.items() if v[0] > now}
                if len(self.server.reviews) >= 64:
                    self.server.reviews.pop(next(iter(self.server.reviews)))
                self.server.reviews[token] = (
                    now + 1800,
                    document,
                    result,
                    scenarios,
                    baseline,
                    registry,
                    candidate,
                    catalog_gates,
                    self.identity["name"],
                )
        # Status is security-relevant; do not let model prose imply approval.
        if self.server.settings.compiler_mode == "real":
            from llm import FIXED_MESSAGES

            message = FIXED_MESSAGES[result["document_status"]]
        else:
            message = self.server.llm.message(result["document_status"])
        self._send_json(
            200,
            {
                "result": result,
                "review_token": token,
                "scenarios": scenarios,
                "llm_status": self.server.llm.availability,
                "baseline_version": baseline,
                "catalog_changes": catalog_changes,
                "catalog_gates": catalog_gates,
                "confirmation_required": self.server.settings.compiler_mode == "real",
                "message": message,
            },
        )

    def _operator_action(self, path, body):
        if self.server.registry is None:
            raise BadRequest(404, "generic mode required")
        from generic_store import GenericLive, revision_document
        from generic_policy import decide, need

        verifier = self.server.policy_signer.public_key() if self.server.policy_signer else None
        from contextlib import contextmanager

        shared = self._pg()

        @contextmanager
        def active():
            if shared is not None:
                with shared.admission() as (v, reg, rules, deployment):
                    yield v, reg, rules
            elif self.server.manifest_path:
                from dynamic_store import DynamicLive

                with DynamicLive(self.server.policy_db, verifier).admission() as (v, reg, rules, _):
                    yield v, reg, rules
            else:
                with GenericLive(self.server.policy_db, verifier=verifier).admission(
                    self.server.registry
                ) as (v, rules):
                    yield v, self.server.registry, rules

        try:
            if path == "/api/history/load":
                need(set(body) == {"version"}, "invalid request")
                doc = (
                    shared.revision_document(body["version"])
                    if shared is not None
                    else revision_document(self.server.policy_db, body["version"], verifier)
                )
                return self._send_json(200, {"document": doc, "version": body["version"]})
            if path == "/api/simulate":
                need(set(body) == {"action", "args", "context"}, "invalid simulation")
                with active() as (v, reg, rules):
                    allowed, reason = decide(
                        reg, rules, body["action"], body["args"], body["context"]
                    )
                return self._send_json(
                    200,
                    {
                        "outcome": "ALLOW" if allowed else "DENY",
                        "reason": reason,
                        "policy_version": v,
                        "simulation_only": True,
                    },
                )
            ops = self.server.operations
            if ops is None and shared is None:
                raise BadRequest(404, "operator control not configured")
            if path == "/api/operations/pause":
                need(set(body) == {"paused", "revision", "reason"}, "invalid control request")
                control = shared if shared is not None else ops
                return self._send_json(
                    200,
                    control.set_pause(
                        body["paused"], body["revision"], self.server.author_name, body["reason"]
                    ),
                )
            need(set(body) == {"id", "version", "approve"}, "invalid review")
            if shared is not None:
                return self._send_json(
                    200,
                    shared.review(
                        body["id"], body["version"], self.server.author_name, body["approve"]
                    ),
                )
            with active() as (v, reg, rules):
                need(v == body["version"], "policy changed")

                def check(subject, action, args, snapshot):
                    fields = reg["context"]
                    ctx = {k: v for k, v in snapshot.items() if k in fields}
                    if "subject" in fields:
                        ctx["subject"] = subject
                    if "request_approved" in fields:
                        ctx["request_approved"] = True
                    return decide(reg, rules, action, args, ctx)[0]

                result = ops.review(
                    body["id"],
                    v,
                    self.server.author_name,
                    body["approve"],
                    check,
                    with_context=True,
                )
            return self._send_json(200, result)
        except (ValueError, TypeError, KeyError) as exc:
            raise BadRequest(409, "Operation rejected: " + str(exc)) from None

    def log_message(self, format, *args) -> None:
        # Request line and status only; bodies (policy text, answers) are never logged.
        if not getattr(self.server, "quiet", False):
            super().log_message(format, *args)


def make_server(settings: Settings, port: int = DEFAULT_PORT, quiet: bool = False):
    os.environ["COMPILER_MODE"] = settings.compiler_mode  # read by adapter.compile_document
    server = LocalServer((HOST, port), Handler)
    server.settings = settings
    server.llm = LLM(settings)
    server.registry = None
    registry_path = os.environ.get("ACTION_REGISTRY")
    server.manifest_path = os.environ.get("AEGIS_DEPLOYMENT_MANIFEST")
    if server.manifest_path:
        if (
            registry_path
            or settings.compiler_mode != "real"
            or not os.environ.get("AEGIS_SIGNING_KEY")
        ):
            server.server_close()
            raise ValueError("dynamic mode requires signed real compiler and no static registry")
        from dynamic_catalog import load_manifest, validate_manifest

        server.registry = validate_manifest(load_manifest(server.manifest_path))
    if registry_path:
        if settings.compiler_mode != "real":
            server.server_close()
            raise ValueError("ACTION_REGISTRY requires COMPILER_MODE=real")
        from generic_policy import read_registry

        server.registry = read_registry(registry_path)
    real.configure(server.llm)
    server.review_lock = threading.Lock()
    server.compiler_lock = threading.Lock()  # serialize shared Z3 context use
    server.reviews = {}
    server.policy_db = Path(
        os.environ.get("POLICY_DB", str(BASE_DIR.parent / "policy-state" / "policies.sqlite3"))
    )
    signing_path = os.environ.get("AEGIS_SIGNING_KEY")
    if signing_path and server.registry is None:
        server.server_close()
        raise ValueError("signed policy mode requires a generic registry")
    server.author_name = os.environ.get("AEGIS_AUTHOR_NAME", "operator")
    server.author_token = os.environ.get("AEGIS_AUTHOR_TOKEN", "")
    server.studio_users = None
    users_path = os.environ.get("AEGIS_STUDIO_USERS")
    if users_path:
        server.studio_users = roles.load_users(users_path)
    if (
        signing_path
        and server.studio_users is None
        and (len(server.author_token) < 24 or not server.author_token.isascii())
    ):
        server.server_close()
        raise ValueError(
            "signed authoring requires a strong AEGIS_AUTHOR_TOKEN or AEGIS_STUDIO_USERS"
        )
    if not server.author_name or ":" in server.author_name or len(server.author_name) > 128:
        server.server_close()
        raise ValueError("invalid author identity")
    server.policy_signer = private_key(signing_path) if signing_path else None
    # Optional shared PostgreSQL authority: the Studio then displays and mutates
    # the same state the gateway uses, instead of a second local operator state.
    server.pg_state = None
    state_dsn = os.environ.get("AEGIS_STATE_DSN")
    if state_dsn:
        if server.policy_signer is None:
            server.server_close()
            raise ValueError("shared authority requires signed authoring")
        audit_key_path = os.environ.get("AEGIS_AUDIT_KEY")
        if not audit_key_path or not Path(audit_key_path).is_file():
            server.server_close()
            raise ValueError("shared authority requires AEGIS_AUDIT_KEY")
        from pg_state import PGState
        from audit_chain import read_key
        from policy_custody import HighWater

        watermark = os.environ.get("AEGIS_STUDIO_WATERMARK")
        server.pg_state = PGState(
            state_dsn,
            server.policy_signer.public_key(),
            read_key(audit_key_path),
            HighWater(watermark) if watermark else None,
        )
        server.pg_state.status()
        server.pg_state.verify_audit()
    authority_path = os.environ.get("AEGIS_AUTHORITY_DB")
    server.operations = None
    audit_path = os.environ.get("AEGIS_AUDIT_DB")
    server.audit_db = Path(audit_path) if audit_path and server.policy_signer else None
    if authority_path and server.pg_state is None:
        if (
            server.policy_signer is None
            or Path(authority_path).resolve() == server.policy_db.resolve()
        ):
            server.server_close()
            raise ValueError("operator control requires signed authoring and distinct authority DB")
        from operations import Operations
        from deployment_state import require_state

        require_state(
            authority_path,
            {"operator_control", "request_approvals", "pending_requests", "operator_events"},
            control=True,
        )
        server.operations = Operations(authority_path)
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
