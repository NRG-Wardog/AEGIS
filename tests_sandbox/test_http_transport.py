import unittest
import json
import httpx
from http_contract import compile_contracts
from http_transport import HTTPUpstream, read_body
from tests_sandbox.test_http_contract import document


class HTTPTransportTests(unittest.IsolatedAsyncioTestCase):
    async def test_wire_reconstruction(self):
        _, contracts = compile_contracts(document(), "https://example.invalid:443")
        recorded = []

        async def receiver(request):
            recorded.append(
                (
                    request.method,
                    request.url.path,
                    dict(request.url.params),
                    request.headers.get("x-tenant"),
                    request.content,
                )
            )
            return httpx.Response(
                201,
                headers={
                    "Content-Type": "application/json",
                    "Set-Cookie": "bad=x",
                    "X-AEGIS-Decision": "deny",
                },
                json={"ok": True},
            )

        async with httpx.AsyncClient(
            transport=httpx.MockTransport(receiver), follow_redirects=False
        ) as client:
            backend = HTTPUpstream(contracts, "https://example.invalid:443", client)
            r = await backend.dispatch("patch", {"item": "abc", "amount": 5, "x_tenant": "corp"})
            self.assertEqual(r.status, 201)
            self.assertEqual(json.loads(r.body), {"ok": True})
            self.assertEqual(recorded[0][:4], ("PATCH", "/v1/items/abc", {}, "corp"))
            self.assertEqual(json.loads(recorded[0][4]), {"amount": 5})
            self.assertNotIn("set-cookie", r.headers)
            self.assertNotIn("x-aegis-decision", r.headers)
            await backend.dispatch("read", {"item": "abc", "limit": 3})
            self.assertEqual(recorded[1][:3], ("GET", "/v1/items/abc", {"limit": "3"}))
            self.assertEqual(recorded[1][4], b"")

    async def test_redirect_is_not_followed(self):
        _, contracts = compile_contracts(document(), "https://example.invalid:443")
        calls = []

        async def receiver(request):
            calls.append(request.url.path)
            return httpx.Response(307, headers={"Location": "/elsewhere"})

        async with httpx.AsyncClient(
            transport=httpx.MockTransport(receiver), follow_redirects=False
        ) as client:
            with self.assertRaises(ValueError):
                await HTTPUpstream(contracts, "https://example.invalid:443", client).dispatch(
                    "delete", {"item": "a"}
                )
            self.assertEqual(calls, ["/v1/items/a"])

    async def test_body_framing(self):
        async def receive():
            return {"type": "http.request", "body": b"{}", "more_body": False}

        self.assertEqual(await read_body(receive, {b"transfer-encoding": [b"chunked"]}), b"{}")
        for headers in [
            {b"content-length": [b"2", b"2"]},
            {b"content-length": [b"2"], b"transfer-encoding": [b"chunked"]},
            {b"content-length": [b"3"]},
            {b"content-encoding": [b"gzip"]},
        ]:
            with self.assertRaises(ValueError):
                await read_body(receive, headers)
