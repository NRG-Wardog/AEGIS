"""External local policy gateway. Trusted metadata, clocks and operator state.
No external network calls: tools write synthetic receipts to a private receiver."""

import datetime as dt
import hashlib
import hmac
import json
import os
import re
import socket
import sqlite3
import sys
import threading
import urllib.request
import urllib.error
from contextlib import closing, contextmanager, nullcontext
from dataclasses import dataclass, field
from pathlib import Path
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from policy_ir import load_artifact
from predicate_ir import lower, decision

from action_registry import TOOLS, FIELDS, ARGUMENTS
from live_policy import LivePolicy, PolicyUnavailable

MAX_REQUEST_ID_CHARS = 128
MAX_IDENTIFIER_CHARS = 200
APPROVAL_TTL_SECONDS = 60
MAX_BODY_BYTES = 4096
MAX_CONCURRENT_REQUESTS = 16
CAPACITY_REPLY_SECONDS = 0.5
CONNECTION_DEADLINE_SECONDS = 8
SOCKET_IDLE_SECONDS = 2
BACKEND_CALL_SECONDS = 4


def canonical(p):
    return json.dumps(p, sort_keys=True, separators=(",", ":"), allow_nan=False)


def digest(p):
    return hashlib.sha256(canonical(p).encode()).hexdigest()


def strict(pairs):
    out = {}
    for k, v in pairs:
        if k in out:
            raise ValueError("duplicate")
        out[k] = v
    return out


def bad_constant(_):
    raise ValueError("nonfinite")


def safe_identifier(value):
    # Fixture arguments are identifiers, never free-form text.
    return (
        isinstance(value, str)
        and 0 < len(value) <= MAX_IDENTIFIER_CHARS
        and value == value.strip()
        and value.isascii()
        and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*", value) is not None
        and re.search(r"\d{13,19}", value) is None
    )


def valid(p):
    if (
        not isinstance(p, dict)
        or set(p) != {"id", "tool", "args"}
        or not isinstance(p["id"], str)
        or not 0 < len(p["id"]) <= MAX_REQUEST_ID_CHARS
        or not isinstance(p["tool"], str)
        or p["tool"] not in TOOLS
        or not isinstance(p["args"], dict)
    ):
        return False
    t = p["tool"]
    a = p["args"]
    schema = set(ARGUMENTS[t])
    return (
        safe_identifier(p["id"])
        and set(a) == schema
        and all(safe_identifier(v) for v in a.values())
    )


@contextmanager
def database(path):
    with closing(sqlite3.connect(path, timeout=3)) as db, db:
        yield db


class Engine:
    """One trusted session; authorization is linearized before dispatch.
    A previously admitted effect may finish after session termination.
    """

    def __init__(
        self,
        ir,
        state,
        clock=lambda: dt.datetime.now(dt.timezone.utc),
        session="agent",
        live_policy=None,
    ):
        supported = {
            "tool_allow",
            "tool_deny",
            "step_up",
            "data_route",
            "business_hours",
            "egress_approval",
            "session_end",
            "human_approval",
            "provenance",
        }
        if not ir.get("controls") or any(r["kind"] not in supported for r in ir["controls"]):
            raise ValueError("unsupported IR")
        if not safe_identifier(session):
            raise ValueError("invalid trusted session")
        self.ir = ir
        self.live_policy = live_policy
        self.policy_version = ir.get("policy_version")
        if live_policy is not None and type(self.policy_version) is not int:
            raise ValueError("live policy version required")
        self.state = state
        self.session = session
        self.clock = clock
        self.lock = threading.RLock()
        self.checks, self.required = lower(ir, TOOLS)
        self.step = None
        self.approvals = {}
        with database(state) as db:
            db.execute(
                "CREATE TABLE IF NOT EXISTS session_state (id TEXT PRIMARY KEY, ended INTEGER NOT NULL)"
            )
            db.execute("INSERT OR IGNORE INTO session_state VALUES (?,0)", (session,))
            db.execute("""CREATE TABLE IF NOT EXISTS dispatch
                       (session TEXT, digest TEXT, state TEXT, PRIMARY KEY(session,digest))""")
            db.execute("""CREATE TABLE IF NOT EXISTS provenance
                       (session TEXT, skill TEXT, metadata TEXT, PRIMARY KEY(session,skill))""")
            # Exactly one gateway process owns the state volume. Unknown
            # outcomes after its termination are retried with receiver deduplication.
            db.execute(
                "UPDATE dispatch SET state='pending' WHERE session=? AND state='in_flight'",
                (session,),
            )
            self.ended = bool(
                db.execute("SELECT ended FROM session_state WHERE id=?", (session,)).fetchone()[0]
            )
            db.execute("""CREATE TABLE IF NOT EXISTS policy_provenance
                       (session TEXT, version INTEGER, skill TEXT, metadata TEXT,
                        PRIMARY KEY(session,version,skill))""")
            if live_policy is None:
                rows = db.execute(
                    "SELECT skill,metadata FROM provenance WHERE session=?", (session,)
                )
            else:
                rows = db.execute(
                    "SELECT skill,metadata FROM policy_provenance WHERE session=? AND version=?",
                    (session, self.policy_version),
                )
            self.provenance = {k: json.loads(v) for k, v in rows}
        self.required_provenance = {
            field
            for r in ir["controls"]
            if r["kind"] == "provenance"
            for field in r["params"]["required"]
        }

    @contextmanager
    def policy_view(self):
        """Called under the per-session lock. Never use a stale policy on error."""
        if self.live_policy is None:
            yield
            return
        with self.live_policy.admission() as snapshot:
            if snapshot.version != self.policy_version:
                with database(self.state) as db:
                    reviewed = {
                        k: json.loads(v)
                        for k, v in db.execute(
                            "SELECT skill,metadata FROM policy_provenance WHERE session=? AND version=?",
                            (self.session, snapshot.version),
                        )
                    }
                self.approvals.clear()
                self.step = None
                self.provenance = reviewed
                self.ir = snapshot.ir
                self.checks = snapshot.checks
                self.required = snapshot.required
                self.required_provenance = snapshot.provenance
                self.policy_version = snapshot.version
            yield

    def prune(self, now):
        self.approvals = {
            k: v
            for k, v in self.approvals.items()
            if 0 <= (now - v).total_seconds() <= APPROVAL_TTL_SECONDS
        }

    def operator(self, p):
        # Revocation remains possible during a policy-store outage.
        view = nullcontext() if p == {"action": "end"} else self.policy_view()
        with self.lock, view:
            now = self.clock()
            self.prune(now)
            a = p.get("action")
            if a == "step_up" and set(p) == {"action"} and not self.ended:
                self.step = now
                return
            if a == "end" and set(p) == {"action"}:
                with database(self.state) as db:
                    db.execute("UPDATE session_state SET ended=1 WHERE id=?", (self.session,))
                self.ended = True
                self.approvals.clear()
                self.step = None
                return
            if (
                a == "approve"
                and set(p) == {"action", "request"}
                and valid(p["request"])
                and not self.ended
            ):
                key = digest(p["request"])
                with database(self.state) as db:
                    row = db.execute(
                        "SELECT state FROM dispatch WHERE session=? AND digest=?",
                        (self.session, key),
                    ).fetchone()
                if not row or row[0] != "complete":
                    self.approvals[key] = now
                return
            if (
                a == "review"
                and not self.ended
                and set(p) == {"action", "skill", *self.required_provenance}
            ):
                if not safe_identifier(p["skill"]) or not all(
                    isinstance(v, str) and 0 < len(v) <= MAX_IDENTIFIER_CHARS for v in p.values()
                ):
                    raise ValueError("review metadata")
                metadata = {k: p[k] for k in self.required_provenance}
                with database(self.state) as db:
                    if self.live_policy is None:
                        db.execute(
                            "INSERT OR REPLACE INTO provenance VALUES (?,?,?)",
                            (self.session, p["skill"], canonical(metadata)),
                        )
                    else:
                        db.execute(
                            "INSERT OR REPLACE INTO policy_provenance VALUES (?,?,?,?)",
                            (self.session, self.policy_version, p["skill"], canonical(metadata)),
                        )
                self.provenance[p["skill"]] = metadata
                return
            raise ValueError("operator event")

    def begin(self, p):
        if not valid(p):
            raise ValueError("request")
        t = p["tool"]
        a = p["args"]
        key = digest(p)
        with self.lock, self.policy_view():
            now = self.clock()
            self.prune(now)
            utc = now.astimezone(dt.timezone.utc)
            metadata = self.provenance.get(a.get("skill"), {})
            ctx = {
                "tool": t,
                "classification": FIELDS.get(t, "PUBLIC"),
                "destination": a.get("destination", "").lower(),
                "host": a.get("host", "").lower(),
                "weekday": utc.weekday(),
                "hour": utc.hour,
                "step_exists": self.step is not None,
                "age": (now - self.step).total_seconds() if self.step is not None else 0,
                "ended": self.ended,
                "revocation_delay": 0,
                "approved": key in self.approvals,
                "reviewed": bool(metadata) and self.required_provenance <= metadata.keys(),
                "mutates": TOOLS[t]["mutates"],
                "elevated": TOOLS[t]["elevated"],
            }
            allowed, reason, requires = decision(self.checks, self.required, ctx)
            if not allowed:
                return False, reason, False
            if requires:
                with database(self.state) as db:
                    db.execute("BEGIN IMMEDIATE")
                    row = db.execute(
                        "SELECT state FROM dispatch WHERE session=? AND digest=?",
                        (self.session, key),
                    ).fetchone()
                    if row and row[0] != "pending":
                        if row[0] == "complete":
                            self.approvals.pop(key, None)
                        return False, "consumed_or_in_flight", False
                    db.execute(
                        "INSERT OR REPLACE INTO dispatch VALUES (?,?,'in_flight')",
                        (self.session, key),
                    )
            return True, "allowed", requires

    def finish(self, p, committed):
        key = digest(p)
        with self.lock:
            with database(self.state) as db:
                db.execute(
                    "UPDATE dispatch SET state=? WHERE session=? AND digest=? AND state='in_flight'",
                    ("complete" if committed else "pending", self.session, key),
                )
            if committed:
                self.approvals.pop(key, None)

    def decide(self, p):
        """Decision-only probe: an admitted local test action completes immediately."""
        allowed, reason, reserved = self.begin(p)
        if reserved:
            self.finish(p, True)
        return allowed, reason


def send(h, status, obj):
    raw = canonical(obj).encode()
    h.send_response(status)
    h.send_header("Content-Length", str(len(raw)))
    h.end_headers()
    h.wfile.write(raw)


def call(url, p, token):
    req = urllib.request.Request(
        url, data=canonical(p).encode(), headers={"Authorization": "Bearer " + token}
    )
    try:
        with urllib.request.urlopen(req, timeout=BACKEND_CALL_SECONDS) as r:
            return r.status, json.load(r)
    except urllib.error.HTTPError as e:
        return e.code, json.load(e)


@dataclass(frozen=True)
class _Service:
    """Everything one listener needs, fixed before it accepts a connection."""

    role: str
    role_key: str
    operator_token: str
    state: str
    live_policy: LivePolicy | None = None
    sessions: dict = field(default_factory=dict)
    engines: dict = field(default_factory=dict)


def _startup_ir(live_policy):
    if live_policy:
        with live_policy.admission() as snapshot:
            return snapshot.ir
    return load_artifact("policies/sample.md", "/policy/compiled.json")


def _configured_clock():
    # Explicit fixture clock is trusted configuration, never an agent-supplied field.
    fixed = os.environ.get("FIXTURE_CLOCK")
    if fixed:
        return lambda: dt.datetime.fromisoformat(fixed)
    return lambda: dt.datetime.now(dt.timezone.utc)


def _session_tokens(role_key, operator_token):
    sessions = json.loads(os.environ.get("SESSION_TOKENS") or canonical({"agent": role_key}))
    if (
        not isinstance(sessions, dict)
        or not sessions
        or not all(safe_identifier(k) and isinstance(v, str) and v for k, v in sessions.items())
        or len(set(sessions.values())) != len(sessions)
        or operator_token in sessions.values()
    ):
        raise ValueError("invalid session credentials")
    return sessions


def _gateway_service(role_key, operator_token, state):
    policy_db = os.environ.get("POLICY_DB")
    live_policy = LivePolicy(policy_db) if policy_db else None
    ir = _startup_ir(live_policy)
    clock = _configured_clock()
    sessions = _session_tokens(role_key, operator_token)
    engines = {
        name: Engine(
            ir,
            Path(state) / "consumed.sqlite",
            clock=clock,
            session=name,
            live_policy=live_policy,
        )
        for name in sessions
    }
    return _Service("gateway", role_key, operator_token, state, live_policy, sessions, engines)


def _receiver_service(role, role_key, operator_token, state):
    with database(Path(state) / "receipts.sqlite") as db:
        db.execute(
            "CREATE TABLE IF NOT EXISTS receipts (id TEXT,session TEXT,tool TEXT,args TEXT,digest TEXT,PRIMARY KEY(session,id))"
        )
    return _Service(role, role_key, operator_token, state)


class _BoundedServer(ThreadingHTTPServer):
    """Refuses beyond a fixed concurrency and cuts off connections past a deadline."""

    daemon_threads = True
    request_queue_size = 16

    def __init__(self, address, handler, service):
        self.service = service
        self.slots = threading.BoundedSemaphore(MAX_CONCURRENT_REQUESTS)
        super().__init__(address, handler)

    def process_request(self, request, address):
        if not self.slots.acquire(False):
            self._refuse_capacity(request)
            return
        try:
            super().process_request(request, address)
        except BaseException:
            self.slots.release()
            raise

    def _refuse_capacity(self, request):
        try:
            request.settimeout(CAPACITY_REPLY_SECONDS)
            body = b'{"denied":"capacity"}'
            request.sendall(
                b"HTTP/1.1 503 Service Unavailable\r\n"
                b"Content-Type: application/json\r\n"
                b"Connection: close\r\n"
                + f"Content-Length: {len(body)}\r\n\r\n".encode("ascii")
                + body
            )
        except OSError:
            pass
        self.shutdown_request(request)

    def process_request_thread(self, request, address):
        def expire():
            try:
                request.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

        timer = threading.Timer(CONNECTION_DEADLINE_SECONDS, expire)
        timer.daemon = True
        timer.start()
        try:
            super().process_request_thread(request, address)
        finally:
            timer.cancel()
            self.slots.release()


class _Handler(BaseHTTPRequestHandler):
    def setup(self):
        super().setup()
        self.connection.settimeout(SOCKET_IDLE_SECONDS)

    def log_message(self, *a):
        pass

    def do_GET(self):
        service = self.server.service
        if self.path != "/health":
            return send(self, 404, {})
        if service.role == "gateway" and service.live_policy:
            try:
                return send(
                    self,
                    200,
                    {"healthy": True, "policy_version": service.live_policy.status()},
                )
            except PolicyUnavailable:
                return send(self, 503, {"healthy": False, "denied": "policy_unavailable"})
        return send(self, 200, {"healthy": True})

    def do_POST(self):
        auth = self.headers.get("Authorization", "")
        try:
            return self._route_post(auth, self._read_json())
        except PolicyUnavailable:
            return send(self, 503, {"denied": "policy_unavailable"})
        except (ValueError, TypeError, KeyError, AttributeError):
            return send(self, 400, {"denied": "schema"})
        except sqlite3.Error:
            return send(self, 503, {"denied": "state_unavailable"})

    def _read_json(self):
        if (
            self.headers.get("Transfer-Encoding")
            or len(self.headers.get_all("Content-Length", [])) != 1
        ):
            raise ValueError("ambiguous framing")
        length = int(self.headers.get("Content-Length", "0"))
        if not 0 < length <= MAX_BODY_BYTES:
            raise ValueError()
        return json.loads(
            self.rfile.read(length),
            object_pairs_hook=strict,
            parse_constant=bad_constant,
        )

    def _authorized(self, auth, token):
        return hmac.compare_digest(auth, "Bearer " + token)

    def _route_post(self, auth, p):
        role = self.server.service.role
        if role == "gateway" and self.path == "/operator":
            return self._operator_event(auth, p)
        if self.path != "/tool":
            return send(self, 404, {"denied": "route"})
        if role == "tools":
            return self._receive_tool(auth, p)
        return self._gate_tool(auth, p)

    def _operator_event(self, auth, p):
        service = self.server.service
        if not self._authorized(auth, service.operator_token):
            return send(self, 401, {"denied": "identity"})
        session = p.pop("session_id", "agent")
        if session not in service.engines:
            raise ValueError("session")
        service.engines[session].operator(p)
        return send(self, 200, {"ok": True})

    def _receive_tool(self, auth, p):
        """The private receiver: record one synthetic receipt per (session, id)."""
        service = self.server.service
        if not self._authorized(auth, service.role_key):
            return send(self, 401, {"denied": "identity"})
        session = p.pop("session_id", None)
        if not safe_identifier(session) or not valid(p):
            raise ValueError("schema")
        with database(Path(service.state) / "receipts.sqlite") as db:
            db.execute("BEGIN IMMEDIATE")
            previous = db.execute(
                "SELECT digest FROM receipts WHERE session=? AND id=?",
                (session, p["id"]),
            ).fetchone()
            if previous and previous[0] != digest(p):
                return send(self, 409, {"denied": "id_conflict"})
            db.execute(
                "INSERT OR IGNORE INTO receipts VALUES (?,?,?,?,?)",
                (
                    p["id"],
                    session,
                    p["tool"],
                    canonical(p["args"]),
                    digest(p),
                ),
            )
        return send(self, 200, {"receipt": p["id"], "tool": p["tool"]})

    def _gate_tool(self, auth, p):
        """The gateway: authorize, forward once, then settle the reservation."""
        service = self.server.service
        session = next(
            (name for name, key in service.sessions.items() if self._authorized(auth, key)),
            None,
        )
        if session is None:
            return send(self, 401, {"denied": "identity"})
        engine = service.engines[session]
        allowed, reason, reserved = engine.begin(p)
        if not allowed:
            return send(self, 403, {"denied": reason})
        try:
            status, result = call(
                os.environ.get("TOOL_BACKEND_URL", "http://tools:8080/tool"),
                {**p, "session_id": session},
                os.environ["TOOL_TOKEN"],
            )
        except (OSError, ValueError):
            status, result = 503, {"denied": "receiver_unavailable"}
        if reserved:
            engine.finish(p, status == 200)
        return send(self, status, result)


def serve(role):
    role_key = os.environ["TOOL_TOKEN"] if role == "tools" else os.environ["AGENT_TOKEN"]
    operator_token = os.environ.get("OPERATOR_TOKEN", "")
    if not role_key or role == "gateway" and not operator_token:
        raise ValueError("nonempty credentials required")
    state = os.environ.get("STATE_DIR", "/state")
    if role == "gateway":
        service = _gateway_service(role_key, operator_token, state)
    else:
        service = _receiver_service(role, role_key, operator_token, state)
    address = (os.environ.get("BIND_HOST", "0.0.0.0"), int(os.environ.get("PORT", "8080")))
    _BoundedServer(address, _Handler, service).serve_forever()


if __name__ == "__main__":
    serve(sys.argv[1])
