"""Declarative WebSocket contract and handle() integration regression tests."""

import asyncio
import copy
import json
import tempfile
import unittest
from pathlib import Path

from aegis_limits import MAX_PENDING_REQUESTS, MAX_WS_MESSAGE_BYTES, WS_IDLE_SECONDS
from auth_providers import CURRENT, Identity
from mcp.types import CallToolResult, TextContent
from websocket_contract import (
    compile_contract,
    fingerprint,
    negotiate,
    read_contract,
    validate_contract,
)
from websocket_transport import handle


def object_schema(**props):
    return {
        "type": "object",
        "properties": props,
        "required": sorted(props),
        "additionalProperties": False,
    }


def base_document():
    return {
        "format": "aegis-ws-v1",
        "version": 1,
        "subprotocols": ["aegis.ws.v1"],
        "defaultSubprotocol": "aegis.ws.v1",
        "envelope": {
            "id": "id",
            "type": "type",
            "payload": "payload",
            "correlation": "correlation",
        },
        "requests": {
            "pay": {"action": "bank__pay", "schema": object_schema(amount={"type": "integer"})},
            "upload": {
                "action": "files__upload",
                "schema": object_schema(name={"type": "string"}),
                "binary": True,
            },
            "watch": {"action": "events__watch", "schema": object_schema(), "subscription": True},
        },
        "events": {
            "tick": {
                "type": "object",
                "properties": {"n": {"type": "integer"}},
                "required": ["n"],
                "additionalProperties": False,
            }
        },
        "messages": {
            "response": "response",
            "error": "error",
            "approval": "approval_required",
            "reauth": "reauth",
        },
        "maxMessageBytes": 4096,
        "maxInflight": 2,
        "idleSeconds": 5,
    }


def document(**changes):
    doc = base_document()
    doc.update(changes)
    return compile_contract(doc)


def result(text="ok", error=False):
    return CallToolResult(isError=error, content=[TextContent(type="text", text=text)])


def approval(request_id, reason="needs approval"):
    return result(json.dumps({"status": 403, "denied": reason, "request_id": request_id}), True)


class ContractTests(unittest.TestCase):
    def test_compile_is_canonical_and_stable(self):
        contract = document()
        self.assertEqual(validate_contract(contract), contract)
        self.assertEqual(fingerprint(contract), fingerprint(document()))
        self.assertRegex(fingerprint(contract), r"^[0-9a-f]{64}$")
        self.assertNotEqual(fingerprint(contract), fingerprint(document(maxInflight=3)))

    def test_defaults_are_normalized_to_canonical_form(self):
        raw = base_document()
        raw["requests"]["pay"]["binary"] = False
        with self.assertRaises(ValueError):
            validate_contract(raw)
        compiled = compile_contract(raw)
        self.assertNotIn("binary", compiled["requests"]["pay"])
        self.assertIs(compiled["requests"]["upload"]["binary"], True)
        self.assertNotIn("subscription", compiled["requests"]["pay"])

    def test_reject_invalid_documents(self):
        cases = []

        def case(mutate):
            doc = copy.deepcopy(base_document())
            mutate(doc)
            cases.append(doc)

        case(lambda d: d.update(extra=1))
        case(lambda d: d.pop("events"))
        case(lambda d: d.update(format="other"))
        case(lambda d: d.update(version=True))
        case(lambda d: d.update(version=2))
        case(lambda d: d.update(subprotocols=[]))
        case(lambda d: d.update(subprotocols=["a", "a"]))
        case(lambda d: d.update(subprotocols=["bad token"]))
        case(lambda d: d.update(defaultSubprotocol="missing"))
        case(lambda d: d["envelope"].update(id="type"))
        case(lambda d: d["envelope"].pop("correlation"))
        case(lambda d: d["requests"].clear())
        case(
            lambda d: d["requests"].update(
                {"bad": {"action": "not valid", "schema": object_schema()}}
            )
        )
        case(
            lambda d: d["requests"].update(
                {"bad": {"action": "x__y", "schema": object_schema(), "extra": 1}}
            )
        )
        case(
            lambda d: d["requests"].update(
                {
                    "bad": {
                        "action": "x__y",
                        "schema": {
                            "type": "object",
                            "properties": {"x": {"type": "string"}},
                            "additionalProperties": True,
                        },
                    }
                }
            )
        )
        case(
            lambda d: d["requests"].update({"tick": {"action": "x__y", "schema": object_schema()}})
        )
        case(lambda d: d["messages"].update(reauth="pay"))
        case(lambda d: d["messages"].pop("error"))
        case(lambda d: d["events"].update(tick={"type": "object", "additionalProperties": True}))
        case(lambda d: d.update(maxMessageBytes=0))
        case(lambda d: d.update(maxMessageBytes=MAX_WS_MESSAGE_BYTES + 1))
        case(lambda d: d.update(maxMessageBytes="8"))
        case(lambda d: d.update(maxInflight=0))
        case(lambda d: d.update(maxInflight=MAX_PENDING_REQUESTS + 1))
        case(lambda d: d.update(idleSeconds=0))
        case(lambda d: d.update(idleSeconds=WS_IDLE_SECONDS + 1))
        for doc in cases:
            with self.subTest(doc=doc):
                with self.assertRaises(ValueError):
                    compile_contract(doc)

    def test_negotiation(self):
        contract = document()
        self.assertEqual(negotiate(contract, {"subprotocols": ["aegis.ws.v1"]}), "aegis.ws.v1")
        self.assertEqual(
            negotiate(contract, {"subprotocols": ["other", "aegis.ws.v1"]}), "aegis.ws.v1"
        )
        self.assertEqual(negotiate(contract, {"subprotocols": []}), None)
        self.assertIsNone(negotiate(document(defaultSubprotocol=None), {"subprotocols": []}))
        self.assertEqual(
            negotiate(contract, {}, {b"sec-websocket-protocol": [b"other, aegis.ws.v1"]}),
            "aegis.ws.v1",
        )
        with self.assertRaises(ValueError):
            negotiate(contract, {"subprotocols": ["other"]})
        with self.assertRaises(ValueError):
            negotiate(contract, {}, {b"sec-websocket-protocol": [b"other"]})

    def test_read_contract_file(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "ws.json"
            path.write_text(json.dumps(base_document()), encoding="utf-8")
            self.assertEqual(read_contract(path), document())


class Connection:
    def __init__(self, subprotocols=None, host=b"127.0.0.1:8766", path="/ws"):
        self.inbox = asyncio.Queue()
        self.sent = []
        self.scope = {
            "type": "websocket",
            "path": path,
            "raw_path": path.encode(),
            "query_string": b"",
            "headers": [(b"host", host)],
            "subprotocols": [] if subprotocols is None else subprotocols,
        }

    async def receive(self):
        return await self.inbox.get()

    async def send(self, message):
        self.sent.append(message)

    async def push(self, event):
        await self.inbox.put(event)

    def frames(self):
        return [json.loads(m["text"]) for m in self.sent if m["type"] == "websocket.send"]

    def closes(self):
        return [m["code"] for m in self.sent if m["type"] == "websocket.close"]

    def accepts(self):
        return [m for m in self.sent if m["type"] == "websocket.accept"]


class Auth:
    def __init__(self):
        self.calls = 0
        self.subject = "agent"
        self.fail_next = False

    async def __call__(self, headers, scope):
        self.calls += 1
        if self.fail_next:
            self.fail_next = False
            raise ValueError("unauthorized")
        return Identity(self.subject, "agent", "bearer", "127.0.0.1")


class Proxy:
    def __init__(self, contract=None):
        self.websocket_contract = contract
        self.calls = []
        self.identities = []
        self.gate = asyncio.Event()
        self.gate.set()
        self.results = asyncio.Queue()
        self.events = asyncio.Queue()
        self.websocket_events = self.events
        self.cancelled = []
        self.default = result()

    async def call_websocket(self, action, arguments):
        self.calls.append((action, arguments))
        identity = CURRENT.get()
        self.identities.append(identity.subject if identity is not None else None)
        try:
            await self.gate.wait()
            if not self.results.empty():
                return await self.results.get()
            return self.default
        except asyncio.CancelledError:
            self.cancelled.append(action)
            raise


class HandleTests(unittest.IsolatedAsyncioTestCase):
    async def settle(self, count=30):
        for _ in range(count):
            await asyncio.sleep(0)

    async def until(self, predicate, count=200):
        for _ in range(count):
            if predicate():
                return
            await asyncio.sleep(0)
        raise AssertionError("condition not reached")

    async def start(self, conn, proxy, auth, contract=None, events=None):
        task = asyncio.ensure_future(
            handle(
                conn.scope,
                conn.receive,
                conn.send,
                proxy,
                auth,
                ["127.0.0.1:*"],
                contract=contract,
                events=events,
            )
        )
        await conn.push({"type": "websocket.connect"})
        await self.until(lambda: conn.sent)
        return task

    async def finish(self, task, conn):
        if not task.done():
            await conn.push({"type": "websocket.disconnect"})
        await asyncio.wait_for(task, 2)

    async def test_handshake_subprotocol(self):
        auth, proxy = Auth(), Proxy()
        conn = Connection(["aegis.ws.v1"])
        task = await self.start(conn, proxy, auth, document())
        self.assertEqual(conn.accepts()[0].get("subprotocol"), "aegis.ws.v1")
        await self.finish(task, conn)

    async def test_handshake_default_and_none(self):
        auth, proxy = Auth(), Proxy()
        conn = Connection([])
        task = await self.start(conn, proxy, auth, document())
        self.assertNotIn("subprotocol", conn.accepts()[0])  # client offered none
        await self.finish(task, conn)
        conn = Connection([])
        task = await self.start(conn, proxy, auth, document(defaultSubprotocol=None))
        self.assertNotIn("subprotocol", conn.accepts()[0])
        await self.finish(task, conn)

    async def test_handshake_unsupported_subprotocol(self):
        conn = Connection(["other"])
        task = await self.start(conn, Proxy(), Auth(), document())
        await asyncio.wait_for(task, 2)
        self.assertEqual(conn.closes(), [1008])
        self.assertEqual(conn.accepts(), [])

    async def test_contract_from_proxy_attribute(self):
        conn = Connection(["aegis.ws.v1"])
        task = await self.start(conn, Proxy(document()), Auth())
        self.assertEqual(conn.accepts()[0].get("subprotocol"), "aegis.ws.v1")
        await self.finish(task, conn)

    async def test_legacy_envelope_unchanged(self):
        proxy = Proxy()
        conn = Connection()
        task = await self.start(conn, proxy, Auth())
        await conn.push(
            {
                "type": "websocket.receive",
                "text": json.dumps({"id": "1", "action": "bank__pay", "arguments": {"amount": 2}}),
            }
        )
        await self.until(lambda: conn.frames())
        self.assertEqual(proxy.calls, [("bank__pay", {"amount": 2})])
        self.assertEqual(conn.frames()[0]["id"], "1")
        self.assertFalse(conn.frames()[0]["error"])
        await conn.push(
            {
                "type": "websocket.receive",
                "text": json.dumps({"id": "2", "action": "a", "arguments": {}, "approved": True}),
            }
        )
        await asyncio.wait_for(task, 2)
        self.assertEqual(conn.closes(), [1008])

    async def test_legacy_binary_rejected(self):
        conn = Connection()
        task = await self.start(conn, Proxy(), Auth())
        await conn.push({"type": "websocket.receive", "bytes": b"{}"})
        await asyncio.wait_for(task, 2)
        self.assertEqual(conn.closes(), [1003])

    async def test_contract_mapping_and_correlation(self):
        proxy = Proxy()
        conn = Connection()
        task = await self.start(conn, proxy, Auth(), document())
        await conn.push(
            {
                "type": "websocket.receive",
                "text": json.dumps({"id": "r1", "type": "pay", "payload": {"amount": 2}}),
            }
        )
        await self.until(lambda: conn.frames())
        self.assertEqual(proxy.calls, [("bank__pay", {"amount": 2})])
        frame = conn.frames()[0]
        self.assertEqual((frame["type"], frame["correlation"]), ("response", "r1"))
        self.assertFalse(frame["payload"]["error"])
        await self.finish(task, conn)

    async def test_unknown_message_type_is_correlated_and_not_forwarded(self):
        proxy = Proxy()
        conn = Connection()
        task = await self.start(conn, proxy, Auth(), document())
        await conn.push(
            {
                "type": "websocket.receive",
                "text": json.dumps({"id": "u1", "type": "mystery", "payload": {}}),
            }
        )
        await self.until(lambda: conn.frames())
        frame = conn.frames()[0]
        self.assertEqual((frame["type"], frame["correlation"]), ("error", "u1"))
        self.assertEqual(frame["payload"]["code"], "unknown_message_type")
        self.assertEqual(proxy.calls, [])
        await conn.push(
            {
                "type": "websocket.receive",
                "text": json.dumps({"id": "r1", "type": "pay", "payload": {"amount": 1}}),
            }
        )
        await self.until(lambda: len(conn.frames()) == 2)
        self.assertEqual(len(proxy.calls), 1)
        await self.finish(task, conn)

    async def test_binary_declared_and_undeclared(self):
        proxy = Proxy()
        conn = Connection()
        task = await self.start(conn, proxy, Auth(), document())
        await conn.push(
            {
                "type": "websocket.receive",
                "bytes": json.dumps(
                    {"id": "b1", "type": "upload", "payload": {"name": "x"}}
                ).encode(),
            }
        )
        await self.until(lambda: conn.frames())
        self.assertEqual(proxy.calls, [("files__upload", {"name": "x"})])
        await conn.push(
            {
                "type": "websocket.receive",
                "bytes": json.dumps({"id": "b2", "type": "pay", "payload": {"amount": 1}}).encode(),
            }
        )
        await asyncio.wait_for(task, 2)
        self.assertEqual(conn.closes(), [1003])

    async def test_duplicate_request_id(self):
        proxy = Proxy()
        proxy.gate.clear()
        conn = Connection()
        task = await self.start(conn, proxy, Auth(), document())
        message = {"id": "same", "type": "pay", "payload": {"amount": 1}}
        await conn.push({"type": "websocket.receive", "text": json.dumps(message)})
        await self.until(lambda: len(proxy.calls) == 1)
        await conn.push(
            {"type": "websocket.receive", "text": json.dumps({**message, "payload": {"amount": 2}})}
        )
        await self.until(lambda: conn.frames())
        self.assertEqual(conn.frames()[0]["payload"]["code"], "duplicate_request_id")
        self.assertEqual(len(proxy.calls), 1)
        proxy.gate.set()
        await self.until(lambda: len(conn.frames()) == 2)
        self.assertEqual(conn.frames()[1]["type"], "response")
        await self.finish(task, conn)

    async def test_in_flight_bound_is_backpressure(self):
        proxy = Proxy()
        proxy.gate.clear()
        conn = Connection()
        task = await self.start(conn, proxy, Auth(), document(maxInflight=1))
        await conn.push(
            {
                "type": "websocket.receive",
                "text": json.dumps({"id": "a", "type": "pay", "payload": {"amount": 1}}),
            }
        )
        await self.until(lambda: len(proxy.calls) == 1)
        await conn.push(
            {
                "type": "websocket.receive",
                "text": json.dumps({"id": "b", "type": "pay", "payload": {"amount": 2}}),
            }
        )
        await self.until(lambda: conn.frames())
        self.assertEqual(conn.frames()[0]["payload"]["code"], "too_many_inflight")
        self.assertEqual(len(proxy.calls), 1)
        proxy.gate.set()
        await self.until(lambda: len(conn.frames()) == 2)
        await self.finish(task, conn)

    async def test_reauth_updates_session_identity(self):
        auth, proxy = Auth(), Proxy()
        conn = Connection()
        task = await self.start(conn, proxy, auth, document())
        auth.subject = "first"
        await conn.push(
            {
                "type": "websocket.receive",
                "text": json.dumps({"id": "r1", "type": "pay", "payload": {"amount": 1}}),
            }
        )
        await self.until(lambda: conn.frames())
        self.assertEqual(proxy.identities, ["first"])
        auth.subject = "second"
        await conn.push(
            {"type": "websocket.receive", "text": json.dumps({"id": "auth2", "type": "reauth"})}
        )
        await self.until(lambda: len(conn.frames()) == 2)
        self.assertEqual(conn.frames()[1]["payload"], {"reauth": True})
        self.assertEqual(conn.frames()[1]["correlation"], "auth2")
        await conn.push(
            {
                "type": "websocket.receive",
                "text": json.dumps({"id": "r2", "type": "pay", "payload": {"amount": 2}}),
            }
        )
        await self.until(lambda: len(conn.frames()) == 3)
        self.assertEqual(proxy.identities, ["first", "second"])
        self.assertEqual(auth.calls, 4)
        await self.finish(task, conn)

    async def test_failed_reauth_closes(self):
        auth = Auth()
        conn = Connection()
        task = await self.start(conn, Proxy(), auth, document())
        auth.fail_next = True
        await conn.push(
            {"type": "websocket.receive", "text": json.dumps({"id": "auth2", "type": "reauth"})}
        )
        await asyncio.wait_for(task, 2)
        self.assertEqual(conn.closes(), [1008])

    async def test_server_event_gating(self):
        proxy = Proxy()
        conn = Connection()
        task = await self.start(conn, proxy, Auth(), document())
        await proxy.events.put({"type": "tick", "payload": {"n": 1}})
        await self.settle()
        self.assertEqual(conn.frames(), [])
        await conn.push(
            {
                "type": "websocket.receive",
                "text": json.dumps({"id": "s1", "type": "watch", "payload": {}}),
            }
        )
        await self.until(lambda: conn.frames())
        await proxy.events.put({"type": "tick", "payload": {"n": 2}})
        await self.until(lambda: len(conn.frames()) == 2)
        self.assertEqual(conn.frames()[1], {"type": "tick", "payload": {"n": 2}})
        await proxy.events.put({"type": "hidden", "payload": {}})
        await proxy.events.put({"type": "tick", "payload": {"n": "bad"}})
        await self.settle()
        self.assertEqual(len(conn.frames()), 2)
        await self.finish(task, conn)

    async def test_approval_frame_is_correlated_and_not_auto_approved(self):
        proxy = Proxy()
        proxy.results.put_nowait(approval("req-9"))
        conn = Connection()
        task = await self.start(conn, proxy, Auth(), document())
        await conn.push(
            {
                "type": "websocket.receive",
                "text": json.dumps({"id": "r1", "type": "pay", "payload": {"amount": 1}}),
            }
        )
        await self.until(lambda: conn.frames())
        frame = conn.frames()[0]
        self.assertEqual((frame["type"], frame["correlation"]), ("approval_required", "r1"))
        self.assertEqual(frame["payload"]["request_id"], "req-9")
        self.assertEqual(len(proxy.calls), 1)
        await self.finish(task, conn)

    async def test_policy_is_re_evaluated_per_message(self):
        proxy = Proxy()
        proxy.results.put_nowait(result())
        proxy.results.put_nowait(result(json.dumps({"status": 403, "denied": "blocked"}), True))
        conn = Connection()
        task = await self.start(conn, proxy, Auth(), document())
        for ident in ("one", "two"):
            await conn.push(
                {
                    "type": "websocket.receive",
                    "text": json.dumps({"id": ident, "type": "pay", "payload": {"amount": 1}}),
                }
            )
        await self.until(lambda: len(conn.frames()) == 2)
        self.assertEqual(len(proxy.calls), 2)
        decisions = {frame["correlation"]: frame["payload"]["error"] for frame in conn.frames()}
        self.assertEqual(decisions, {"one": False, "two": True})
        await self.finish(task, conn)

    async def test_invalid_payload_is_correlated_and_not_forwarded(self):
        proxy = Proxy()
        conn = Connection()
        task = await self.start(conn, proxy, Auth(), document())
        await conn.push(
            {
                "type": "websocket.receive",
                "text": json.dumps({"id": "p1", "type": "pay", "payload": {"amount": "x"}}),
            }
        )
        await self.until(lambda: conn.frames())
        self.assertEqual(conn.frames()[0]["payload"]["code"], "invalid_payload")
        self.assertEqual(proxy.calls, [])
        await self.finish(task, conn)

    async def test_oversize_inbound_and_outbound_close_1009(self):
        proxy = Proxy()
        conn = Connection()
        task = await self.start(conn, proxy, Auth(), document(maxMessageBytes=64))
        await conn.push(
            {
                "type": "websocket.receive",
                "text": json.dumps(
                    {"id": "x", "type": "pay", "payload": {"amount": 1, "pad": "a" * 100}}
                ),
            }
        )
        await asyncio.wait_for(task, 2)
        self.assertEqual(conn.closes(), [1009])
        proxy = Proxy()
        proxy.default = result("z" * 200)
        conn = Connection()
        task = await self.start(conn, proxy, Auth(), document(maxMessageBytes=64))
        await conn.push(
            {
                "type": "websocket.receive",
                "text": json.dumps({"id": "x", "type": "pay", "payload": {"amount": 1}}),
            }
        )
        await asyncio.wait_for(task, 2)
        self.assertEqual(conn.closes(), [1009])

    async def test_disconnect_cancels_in_flight(self):
        proxy = Proxy()
        proxy.gate.clear()
        conn = Connection()
        task = await self.start(conn, proxy, Auth(), document())
        await conn.push(
            {
                "type": "websocket.receive",
                "text": json.dumps({"id": "c1", "type": "pay", "payload": {"amount": 1}}),
            }
        )
        await self.until(lambda: len(proxy.calls) == 1)
        await conn.push({"type": "websocket.disconnect"})
        await asyncio.wait_for(task, 2)
        self.assertEqual(proxy.cancelled, ["bank__pay"])

    async def test_malformed_envelope_closes_1008(self):
        conn = Connection()
        task = await self.start(conn, Proxy(), Auth(), document())
        await conn.push(
            {
                "type": "websocket.receive",
                "text": json.dumps(
                    {"id": "m1", "type": "pay", "payload": {"amount": 1}, "extra": True}
                ),
            }
        )
        await asyncio.wait_for(task, 2)
        self.assertEqual(conn.closes(), [1008])


if __name__ == "__main__":
    unittest.main()
