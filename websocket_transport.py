"""A registered-action WebSocket protocol, not a transparent arbitrary tunnel.

Every complete frame is a request that traverses the same active
catalog/admission/dispatch path. Authentication is repeated for each request
so expired or revoked credentials cannot keep a session. Without a contract
the legacy {id, action, arguments} envelope is unchanged; with an operator
contract (websocket_contract) the envelope, subprotocol, message mapping,
server events and connection limits are declarative.
"""

import asyncio
import json
from enum import Enum, auto

from aegis_limits import MAX_WS_MESSAGE_BYTES, WS_IDLE_SECONDS
from auth_providers import CURRENT
from generic_policy import need, strict_json, validate_values
from protocol_parser import header_map, host_allowed
from websocket_contract import negotiate, validate_contract

MAX_ID_CHARS = 128

GOING_AWAY = 1001
UNSUPPORTED_DATA = 1003
POLICY_VIOLATION = 1008
MESSAGE_TOO_BIG = 1009


def parse(text):
    need(
        isinstance(text, str) and len(text.encode("utf-8")) <= MAX_WS_MESSAGE_BYTES,
        "invalid WS message",
    )
    obj = strict_json(text)
    need(
        isinstance(obj, dict) and set(obj) == {"id", "action", "arguments"},
        "invalid WS request envelope",
    )
    need(
        isinstance(obj["id"], str)
        and 0 < len(obj["id"]) <= MAX_ID_CHARS
        and isinstance(obj["action"], str)
        and isinstance(obj["arguments"], dict),
        "invalid WS request",
    )
    return obj


async def close(send, code):
    await send({"type": "websocket.close", "code": code})


async def handle(scope, receive, send, proxy, authenticate, hosts, *, contract=None, events=None):
    headers = header_map(scope)
    first = await receive()
    if first["type"] != "websocket.connect":
        return
    if (
        scope.get("path") != "/ws"
        or scope.get("raw_path") != b"/ws"
        or scope.get("query_string")
        or headers.get(b"origin")
        or not host_allowed(headers, hosts)
    ):
        return await close(send, POLICY_VIOLATION)
    try:
        identity = await authenticate(headers, scope)
    except Exception:
        return await close(send, POLICY_VIOLATION)
    if contract is None:
        contract = getattr(proxy, "websocket_contract", None)
    accept = {"type": "websocket.accept"}
    if contract is not None:
        try:
            validate_contract(contract)
            subprotocol = negotiate(contract, scope, headers)
        except Exception:
            return await close(send, POLICY_VIOLATION)
        if subprotocol is not None:
            accept["subprotocol"] = subprotocol
    await send(accept)
    if contract is None:
        return await legacy(scope, receive, send, proxy, authenticate, headers)
    return await contracted(
        scope, receive, send, proxy, authenticate, headers, contract, identity, events
    )


async def legacy(scope, receive, send, proxy, authenticate, headers):
    while True:
        try:
            event = await asyncio.wait_for(receive(), WS_IDLE_SECONDS)
        except TimeoutError:
            return await close(send, GOING_AWAY)
        if event["type"] == "websocket.disconnect":
            return
        if event["type"] != "websocket.receive" or event.get("bytes") is not None:
            return await close(send, UNSUPPORTED_DATA)
        try:
            obj = parse(event.get("text"))
            ident = await authenticate(headers, scope)
        except Exception:
            return await close(send, POLICY_VIOLATION)
        marker = CURRENT.set(ident)
        try:
            result = await proxy.call_websocket(obj["action"], obj["arguments"])
            out = json.dumps(
                {
                    "id": obj["id"],
                    "error": bool(result.isError),
                    "content": [c.model_dump(mode="json") for c in result.content],
                },
                allow_nan=False,
            )
            if len(out.encode("utf-8")) > MAX_WS_MESSAGE_BYTES:
                return await close(send, MESSAGE_TOO_BIG)
            await send({"type": "websocket.send", "text": out})
        finally:
            CURRENT.reset(marker)


def event_reader(source):
    """A next-event coroutine from a queue, async iterator or async generator."""
    if source is None:
        return None
    if callable(source):
        source = source()
    if hasattr(source, "__aiter__"):
        return source.__aiter__().__anext__
    if hasattr(source, "get"):
        return source.get
    return None


def pending_request(result):
    """The trusted approval request id carried by a denied CallToolResult."""
    for item in getattr(result, "content", None) or []:
        if getattr(item, "type", None) != "text":
            continue
        try:
            value = strict_json(item.text)
        except Exception:
            continue
        if (
            isinstance(value, dict)
            and isinstance(value.get("request_id"), str)
            and value["request_id"]
        ):
            return value["request_id"], str(value.get("denied", "approval required"))
    return None


def envelope(contract, obj):
    fields = contract["envelope"]
    need(
        isinstance(obj, dict) and set(obj) <= {fields["id"], fields["type"], fields["payload"]},
        "invalid WS envelope",
    )
    need(fields["id"] in obj and fields["type"] in obj, "invalid WS envelope")
    ident, kind = obj[fields["id"]], obj[fields["type"]]
    need(isinstance(ident, str) and 0 < len(ident) <= MAX_ID_CHARS, "invalid WS request id")
    need(isinstance(kind, str) and 0 < len(kind) <= MAX_ID_CHARS, "invalid WS message type")
    return ident, kind, obj.get(fields["payload"])


class _Flow(Enum):
    """What the session loop does after one client frame."""

    STOP = auto()
    # The frame was answered inline: poll again before handling other sources.
    RESTART = auto()
    # Also handle completions and server events from this same wake-up.
    PROCEED = auto()


class _ContractSession:
    """One accepted socket speaking an operator contract.

    Client frames, finished dispatches and server events are multiplexed onto a
    single sender, so only this object ever writes to the socket.
    """

    def __init__(self, scope, receive, send, proxy, authenticate, headers, contract):
        self.scope = scope
        self.receive = receive
        self.send = send
        self.proxy = proxy
        self.authenticate = authenticate
        self.headers = headers
        self.contract = contract
        self.fields = contract["envelope"]
        self.limit = contract["maxMessageBytes"]
        self.requests = contract["requests"]
        self.event_types = contract["events"]
        self.messages = contract["messages"]
        self.outbox = asyncio.Queue()
        self.inflight = {}
        self.subscriptions = {}
        self.next_event = None
        self.receive_task = self.outbox_task = self.event_task = None

    async def run(self, events):
        self.next_event = event_reader(
            events if events is not None else getattr(self.proxy, "websocket_events", None)
        )
        self.receive_task = asyncio.ensure_future(self.receive())
        self.outbox_task = asyncio.ensure_future(self.outbox.get())
        self.event_task = asyncio.ensure_future(self.next_event()) if self.next_event else None
        try:
            while await self._step():
                pass
        finally:
            await self._shutdown()

    async def _step(self):
        """Wait for and handle one wake-up. False ends the session."""
        tasks = {self.receive_task, self.outbox_task}
        if self.event_task is not None:
            tasks.add(self.event_task)
        done, _ = await asyncio.wait(
            tasks, timeout=self.contract["idleSeconds"], return_when=asyncio.FIRST_COMPLETED
        )
        if not done:
            await close(self.send, GOING_AWAY)
            return False
        if self.receive_task in done:
            flow = await self._on_receive()
            if flow is not _Flow.PROCEED:
                return flow is _Flow.RESTART
        if self.outbox_task in done and not await self._on_completion():
            return False
        if self.event_task is not None and self.event_task in done:
            return await self._on_server_event()
        return True

    async def _shutdown(self):
        sources = (self.receive_task, self.outbox_task, self.event_task)
        for task in sources:
            if task is not None:
                task.cancel()
        waiting = list(self.inflight.values())
        for task in waiting:
            task.cancel()
        if waiting:
            await asyncio.gather(*waiting, return_exceptions=True)
        await asyncio.gather(
            *(task for task in sources if task is not None), return_exceptions=True
        )

    async def _close(self, code):
        await close(self.send, code)
        return _Flow.STOP

    def _frame(self, kind, correlation, payload):
        message = {self.fields["type"]: kind, self.fields["payload"]: payload}
        if correlation is not None:
            message[self.fields["correlation"]] = correlation
        return message

    async def _emit(self, message):
        """Send one message. False means it was oversized and the socket is closed."""
        text = json.dumps(message, allow_nan=False, separators=(",", ":"))
        if len(text.encode("utf-8")) > self.limit:
            await close(self.send, MESSAGE_TOO_BIG)
            return False
        await self.send({"type": "websocket.send", "text": text})
        return True

    async def _report(self, request_id, code, reason):
        """Answer a refused request without ending the session."""
        sent = await self._emit(
            self._frame(
                self.messages["error"],
                request_id,
                {"error": True, "code": code, "reason": reason},
            )
        )
        return _Flow.RESTART if sent else _Flow.STOP

    async def _on_receive(self):
        try:
            event = self.receive_task.result()
        except Exception:
            return _Flow.STOP
        self.receive_task = asyncio.ensure_future(self.receive())
        if event["type"] == "websocket.disconnect":
            return _Flow.STOP
        if event["type"] != "websocket.receive":
            return await self._close(UNSUPPORTED_DATA)
        binary = event.get("bytes") is not None
        raw = event.get("bytes") if binary else event.get("text")
        code = self._size_violation(raw, binary)
        if code is not None:
            return await self._close(code)
        try:
            request_id, kind, payload = self._decode(raw, binary)
        except Exception:
            return await self._close(POLICY_VIOLATION)
        if kind == self.messages.get("reauth"):
            return await self._reauthenticate(request_id, payload, binary)
        return await self._on_request(request_id, kind, payload, binary)

    def _size_violation(self, raw, binary):
        """The close code for a missing or oversized frame, else None."""
        if raw is None:
            return UNSUPPORTED_DATA
        try:
            size = len(raw) if binary else len(raw.encode("utf-8"))
        except (TypeError, AttributeError):
            return UNSUPPORTED_DATA
        if size > self.limit:
            return MESSAGE_TOO_BIG
        return None

    def _decode(self, raw, binary):
        if binary:
            need(isinstance(raw, (bytes, bytearray)), "invalid WS frame")
            obj = strict_json(bytes(raw).decode("utf-8"))
        else:
            need(isinstance(raw, str), "invalid WS frame")
            obj = strict_json(raw)
        return envelope(self.contract, obj)

    async def _reauthenticate(self, request_id, payload, binary):
        if binary or payload not in (None, {}):
            return await self._close(UNSUPPORTED_DATA if binary else POLICY_VIOLATION)
        try:
            await self.authenticate(self.headers, self.scope)
        except Exception:
            return await self._close(POLICY_VIOLATION)
        acknowledged = await self._emit(
            self._frame(self.messages["response"], request_id, {"reauth": True})
        )
        return _Flow.RESTART if acknowledged else _Flow.STOP

    async def _on_request(self, request_id, kind, payload, binary):
        entry = self.requests.get(kind)
        if binary and (entry is None or not entry.get("binary")):
            return await self._close(UNSUPPORTED_DATA)
        if entry is None:
            return await self._report(request_id, "unknown_message_type", "unknown message type")
        if request_id in self.inflight:
            return await self._report(request_id, "duplicate_request_id", "duplicate request id")
        if len(self.inflight) >= self.contract["maxInflight"]:
            return await self._report(request_id, "too_many_inflight", "in-flight request limit")
        if payload is None:
            return await self._close(POLICY_VIOLATION)
        try:
            validate_values({"payload": entry["schema"]}, {"payload": payload})
        except Exception:
            return await self._report(
                request_id, "invalid_payload", "payload does not match schema"
            )
        try:
            identity = await self.authenticate(self.headers, self.scope)
        except Exception:
            return await self._close(POLICY_VIOLATION)
        self.inflight[request_id] = asyncio.ensure_future(
            self._dispatch(request_id, entry, payload, identity)
        )
        return _Flow.PROCEED

    async def _dispatch(self, request_id, entry, payload, identity):
        """Run one registered action and queue its reply for the sender."""
        marker = None
        try:
            marker = CURRENT.set(identity)
            result = await self.proxy.call_websocket(entry["action"], payload)
            pending = pending_request(result)
            if pending is not None:
                await self.outbox.put(
                    ("approval", request_id, {"request_id": pending[0], "reason": pending[1]})
                )
            else:
                await self.outbox.put(
                    (
                        "response",
                        request_id,
                        {
                            "error": bool(result.isError),
                            "content": [item.model_dump(mode="json") for item in result.content],
                        },
                    )
                )
                if entry.get("subscription") and not result.isError:
                    self.subscriptions[request_id] = entry["action"]
        except asyncio.CancelledError:
            raise
        except Exception:
            await self.outbox.put(
                (
                    "error",
                    request_id,
                    {"error": True, "code": "request_failed", "reason": "request failed"},
                )
            )
        finally:
            if marker is not None:
                CURRENT.reset(marker)

    async def _on_completion(self):
        # The queued kind is one of the contract's own message keys.
        kind, request_id, payload = self.outbox_task.result()
        self.outbox_task = asyncio.ensure_future(self.outbox.get())
        self.inflight.pop(request_id, None)
        return await self._emit(self._frame(self.messages[kind], request_id, payload))

    async def _on_server_event(self):
        try:
            item = self.event_task.result()
            self.event_task = asyncio.ensure_future(self.next_event())
        except Exception:
            # Exhausted or failed source: stop listening, keep serving requests.
            item = None
            self.event_task = None
        if item is None:
            return True
        try:
            return await self._forward_event(item)
        except Exception:
            # An invalid or unsendable event is dropped, never fatal.
            return True

    async def _forward_event(self, item):
        need(isinstance(item, dict), "invalid server event")
        kind = item.get("type")
        payload = item.get("payload", {})
        correlation = item.get("correlation")
        need(
            isinstance(kind, str) and (correlation is None or isinstance(correlation, str)),
            "invalid server event",
        )
        schema = self.event_types.get(kind)
        if schema is None or not self.subscriptions:
            return True
        validate_values({"payload": schema}, {"payload": payload})
        return await self._emit(self._frame(kind, correlation, payload))


async def contracted(
    scope, receive, send, proxy, authenticate, headers, contract, identity, events
):
    session = _ContractSession(scope, receive, send, proxy, authenticate, headers, contract)
    await session.run(events)
