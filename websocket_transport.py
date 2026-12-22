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

from aegis_limits import MAX_WS_MESSAGE_BYTES, WS_IDLE_SECONDS
from auth_providers import CURRENT
from generic_policy import need, strict_json, validate_values
from websocket_contract import negotiate, validate_contract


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
        and 0 < len(obj["id"]) <= 128
        and isinstance(obj["action"], str)
        and isinstance(obj["arguments"], dict),
        "invalid WS request",
    )
    return obj


async def close(send, code):
    await send({"type": "websocket.close", "code": code})


def host_allowed(headers, hosts):
    host = headers.get(b"host", [])
    return len(host) == 1 and any(
        host[0].decode("ascii", errors="replace") == h
        or (h.endswith(":*") and host[0].decode("ascii", errors="replace").startswith(h[:-1]))
        for h in hosts
    )


async def handle(scope, receive, send, proxy, authenticate, hosts, *, contract=None, events=None):
    headers = {}
    for k, v in scope.get("headers", []):
        headers.setdefault(k, []).append(v)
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
        return await close(send, 1008)
    try:
        identity = await authenticate(headers, scope)
    except Exception:
        return await close(send, 1008)
    if contract is None:
        contract = getattr(proxy, "websocket_contract", None)
    accept = {"type": "websocket.accept"}
    if contract is not None:
        try:
            validate_contract(contract)
            subprotocol = negotiate(contract, scope, headers)
        except Exception:
            return await close(send, 1008)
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
            return await close(send, 1001)
        if event["type"] == "websocket.disconnect":
            return
        if event["type"] != "websocket.receive" or event.get("bytes") is not None:
            return await close(send, 1003)
        try:
            obj = parse(event.get("text"))
            ident = await authenticate(headers, scope)
        except Exception:
            return await close(send, 1008)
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
                return await close(send, 1009)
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
    need(isinstance(ident, str) and 0 < len(ident) <= 128, "invalid WS request id")
    need(isinstance(kind, str) and 0 < len(kind) <= 128, "invalid WS message type")
    return ident, kind, obj.get(fields["payload"])


async def contracted(
    scope, receive, send, proxy, authenticate, headers, contract, identity, events
):
    fields = contract["envelope"]
    limit = contract["maxMessageBytes"]
    requests, event_types, messages = contract["requests"], contract["events"], contract["messages"]
    reauth = messages.get("reauth")
    outbox = asyncio.Queue()
    inflight = {}
    subscriptions = {}
    next_event = event_reader(
        events if events is not None else getattr(proxy, "websocket_events", None)
    )
    receive_task = asyncio.ensure_future(receive())
    outbox_task = asyncio.ensure_future(outbox.get())
    event_task = asyncio.ensure_future(next_event()) if next_event else None

    def frame(kind, correlation, payload):
        message = {fields["type"]: kind, fields["payload"]: payload}
        if correlation is not None:
            message[fields["correlation"]] = correlation
        return message

    async def emit(message):
        text = json.dumps(message, allow_nan=False, separators=(",", ":"))
        if len(text.encode("utf-8")) > limit:
            await close(send, 1009)
            return False
        await send({"type": "websocket.send", "text": text})
        return True

    async def dispatch(request_id, entry, payload, ident):
        marker = None
        try:
            marker = CURRENT.set(ident)
            result = await proxy.call_websocket(entry["action"], payload)
            pending = pending_request(result)
            if pending is not None:
                await outbox.put(
                    ("approval", request_id, {"request_id": pending[0], "reason": pending[1]})
                )
            else:
                await outbox.put(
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
                    subscriptions[request_id] = entry["action"]
        except asyncio.CancelledError:
            raise
        except Exception:
            await outbox.put(
                (
                    "error",
                    request_id,
                    {"error": True, "code": "request_failed", "reason": "request failed"},
                )
            )
        finally:
            if marker is not None:
                CURRENT.reset(marker)

    try:
        while True:
            tasks = {receive_task, outbox_task}
            if event_task is not None:
                tasks.add(event_task)
            done, _ = await asyncio.wait(
                tasks, timeout=contract["idleSeconds"], return_when=asyncio.FIRST_COMPLETED
            )
            if not done:
                await close(send, 1001)
                break
            if receive_task in done:
                try:
                    event = receive_task.result()
                except Exception:
                    break
                receive_task = asyncio.ensure_future(receive())
                if event["type"] == "websocket.disconnect":
                    break
                if event["type"] != "websocket.receive":
                    await close(send, 1003)
                    break
                binary = event.get("bytes") is not None
                raw = event.get("bytes") if binary else event.get("text")
                if raw is None:
                    await close(send, 1003)
                    break
                try:
                    size = len(raw) if binary else len(raw.encode("utf-8"))
                except (TypeError, AttributeError):
                    await close(send, 1003)
                    break
                if size > limit:
                    await close(send, 1009)
                    break
                try:
                    if binary:
                        need(isinstance(raw, (bytes, bytearray)), "invalid WS frame")
                        obj = strict_json(bytes(raw).decode("utf-8"))
                    else:
                        need(isinstance(raw, str), "invalid WS frame")
                        obj = strict_json(raw)
                    request_id, kind, payload = envelope(contract, obj)
                except Exception:
                    await close(send, 1008)
                    break
                if kind == reauth:
                    if binary or payload not in (None, {}):
                        await close(send, 1003 if binary else 1008)
                        break
                    try:
                        identity = await authenticate(headers, scope)
                    except Exception:
                        await close(send, 1008)
                        break
                    if not await emit(frame(messages["response"], request_id, {"reauth": True})):
                        break
                    continue
                entry = requests.get(kind)
                if binary and (entry is None or not entry.get("binary")):
                    await close(send, 1003)
                    break
                if entry is None:
                    if not await emit(
                        frame(
                            messages["error"],
                            request_id,
                            {
                                "error": True,
                                "code": "unknown_message_type",
                                "reason": "unknown message type",
                            },
                        )
                    ):
                        break
                    continue
                if request_id in inflight:
                    if not await emit(
                        frame(
                            messages["error"],
                            request_id,
                            {
                                "error": True,
                                "code": "duplicate_request_id",
                                "reason": "duplicate request id",
                            },
                        )
                    ):
                        break
                    continue
                if len(inflight) >= contract["maxInflight"]:
                    if not await emit(
                        frame(
                            messages["error"],
                            request_id,
                            {
                                "error": True,
                                "code": "too_many_inflight",
                                "reason": "in-flight request limit",
                            },
                        )
                    ):
                        break
                    continue
                if payload is None:
                    await close(send, 1008)
                    break
                try:
                    validate_values({"payload": entry["schema"]}, {"payload": payload})
                except Exception:
                    if not await emit(
                        frame(
                            messages["error"],
                            request_id,
                            {
                                "error": True,
                                "code": "invalid_payload",
                                "reason": "payload does not match schema",
                            },
                        )
                    ):
                        break
                    continue
                try:
                    identity = await authenticate(headers, scope)
                except Exception:
                    await close(send, 1008)
                    break
                inflight[request_id] = asyncio.ensure_future(
                    dispatch(request_id, entry, payload, identity)
                )
            if outbox_task in done:
                kind, request_id, payload = outbox_task.result()
                outbox_task = asyncio.ensure_future(outbox.get())
                inflight.pop(request_id, None)
                message_type = (
                    messages["response"]
                    if kind == "response"
                    else messages["approval"]
                    if kind == "approval"
                    else messages["error"]
                )
                if not await emit(frame(message_type, request_id, payload)):
                    break
            if event_task is not None and event_task in done:
                try:
                    item = event_task.result()
                    event_task = asyncio.ensure_future(next_event())
                except StopAsyncIteration:
                    item = None
                    event_task = None
                except Exception:
                    item = None
                    event_task = None
                if item is not None:
                    try:
                        need(isinstance(item, dict), "invalid server event")
                        kind = item.get("type")
                        payload = item.get("payload", {})
                        correlation = item.get("correlation")
                        need(
                            isinstance(kind, str)
                            and (correlation is None or isinstance(correlation, str)),
                            "invalid server event",
                        )
                        schema = event_types.get(kind)
                        if schema is not None and subscriptions:
                            validate_values({"payload": schema}, {"payload": payload})
                            if not await emit(frame(kind, correlation, payload)):
                                break
                    except Exception:
                        pass
    finally:
        for task in (receive_task, outbox_task, event_task):
            if task is not None:
                task.cancel()
        waiting = list(inflight.values())
        for task in waiting:
            task.cancel()
        if waiting:
            await asyncio.gather(*waiting, return_exceptions=True)
        await asyncio.gather(
            *(task for task in (receive_task, outbox_task, event_task) if task is not None),
            return_exceptions=True,
        )
