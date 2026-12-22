"""Independent byte-level payload tests; no backend calls or external providers."""

import io
import unittest
import zipfile
from generic_policy import decide
from http_contract import compile_contracts
from dynamic_catalog import build_manifest, validate_manifest
from protocol_parser import HTTPRequest, parse_mcp, normalized
from payload_spool import Quota, Spool, stage, PayloadLimit
from payload_codecs import encode


def operation(media, schema):
    return {
        "openapi": "3.1.0",
        "info": {"title": "test", "version": "1"},
        "paths": {
            "/upload": {
                "post": {
                    "operationId": "upload",
                    "requestBody": {"required": True, "content": {media: {"schema": schema}}},
                    "responses": {},
                }
            }
        },
    }


def object_schema(properties, required=None):
    return {
        "type": "object",
        "properties": properties,
        "required": list(properties) if required is None else required,
        "additionalProperties": False,
    }


def fixture(media, schema):
    origin = "http://127.0.0.1:8080"
    raw, contracts = compile_contracts(operation(media, schema), origin)
    manifest = build_manifest(
        {
            "files": {
                "kind": "rest",
                "origin": origin,
                "spec": "/trusted/spec",
                "token_env": "TEST",
                "ingress_prefix": "/",
            }
        },
        {"files": (raw["tools"], contracts)},
        raw["contextSchema"],
    )
    return validate_manifest(manifest), manifest


class PayloadTests(unittest.TestCase):
    def decode(self, media, schema, data):
        registry, manifest = fixture(media.split(";")[0], schema)
        p = Spool(Quota(64 * 1024 * 1024))
        self.addCleanup(p.close)
        for i in range(0, len(data), 65536):
            p.write(data[i : i + 65536])
        p.seal()
        request = HTTPRequest("POST", "/upload", b"", {b"content-type": [media.encode()]}, p)
        return registry, manifest, normalized(request, registry, manifest)

    def test_file_size_zip_and_exact_digest(self):
        # Real ZIP with a stored member, rather than a fabricated MIME label.
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_STORED) as z:
            z.writestr("dummy", b"x" * 10_000_000)
        data = buf.getvalue()
        registry, manifest, r = self.decode(
            "application/octet-stream", {"type": "string", "format": "binary"}, data
        )
        self.assertEqual(r.arguments["file"]["detected_format"], "zip")
        self.assertEqual(r.arguments["file"]["size_bytes"], len(data))
        self.assertEqual(r.arguments["file"]["content_type"], "application/octet-stream")
        condition = {
            "op": "not",
            "arg": {
                "op": "and",
                "args": [
                    {
                        "op": "eq",
                        "left": {"field": "arg.file.detected_format"},
                        "right": {"value": "zip"},
                    },
                    {
                        "op": "gt",
                        "left": {"field": "arg.file.size_bytes"},
                        "right": {"value": 10_000_000},
                    },
                ],
            },
        }
        rule = {"action": "files__upload", "effect": "allow_only", "condition": condition}
        self.assertFalse(decide(registry, [("r1", rule)], r.action, r.arguments, {})[0])
        with self.assertRaises(ValueError):
            normalized(parse_mcp(r.action, r.arguments), registry, manifest)
        self.assertEqual(r.payload["file"].facts(), r.arguments["file"])

    def test_multipart_metadata_and_text(self):
        boundary = "abc123"
        schema = object_schema(
            {"category": {"type": "string"}, "attachment": {"type": "string", "format": "binary"}}
        )
        raw = (
            b'--abc123\r\nContent-Disposition: form-data; name="category"\r\n\r\ninternal\r\n'
            b'--abc123\r\nContent-Disposition: form-data; name="attachment"; filename="archive.txt"\r\n'
            b"Content-Type: application/octet-stream\r\n\r\nPK\x03\x04stuff\r\n--abc123--\r\n"
        )
        _, _, r = self.decode("multipart/form-data; boundary=" + boundary, schema, raw)
        self.assertEqual(r.arguments["category"], "internal")
        self.assertEqual(r.arguments["attachment"]["detected_format"], "zip")
        self.assertEqual(r.arguments["attachment"]["size_bytes"], 9)
        encoded = encode(r.binding["http_contract"], r.arguments, r.payload)
        self.assertEqual({k for k, _ in encoded["files"]}, {"category", "attachment"})
        with self.assertRaises(ValueError):
            self.decode("multipart/form-data; boundary=" + boundary, schema, raw[:-8])

    def test_file_array(self):
        schema = object_schema(
            {
                "attachments": {
                    "type": "array",
                    "minItems": 1,
                    "maxItems": 2,
                    "items": {"type": "string", "format": "binary"},
                }
            }
        )
        part = lambda name, data: (
            b'--abc123\r\nContent-Disposition: form-data; name="attachments"; filename="'
            + name
            + b'"\r\nContent-Type: application/octet-stream\r\n\r\n'
            + data
            + b"\r\n"
        )
        raw = part(b"a.zip", b"PK\x03\x04") + part(b"b.txt", b"hello") + b"--abc123--\r\n"
        _, _, r = self.decode("multipart/form-data; boundary=abc123", schema, raw)
        self.assertEqual([p["size_bytes"] for p in r.arguments["attachments"]], [4, 5])
        self.assertEqual(
            len(encode(r.binding["http_contract"], r.arguments, r.payload)["files"]), 2
        )
        with self.assertRaises(ValueError):
            self.decode(
                "multipart/form-data; boundary=abc123",
                schema,
                part(b"a", b"a") * 3 + b"--abc123--\r\n",
            )

    def test_form_and_nested_json(self):
        schema = object_schema(
            {
                "amounts": {"type": "array", "items": {"type": "integer"}, "maxItems": 4},
                "memo": {"type": "string"},
            },
            ["amounts"],
        )
        _, _, r = self.decode("application/x-www-form-urlencoded", schema, b"amounts=1&amounts=2")
        self.assertEqual(r.arguments, {"amounts": [1, 2]})
        self.assertEqual(
            encode(r.binding["http_contract"], r.arguments, {})["content"], b"amounts=1&amounts=2"
        )
        nested = object_schema(
            {
                "customer": object_schema(
                    {"id": {"type": "integer"}, "note": {"type": "string", "nullable": True}},
                    ["id"],
                )
            }
        )
        _, _, r = self.decode("application/json", nested, b'{"customer":{"id":2,"note":null}}')
        self.assertEqual(r.arguments, {"customer": {"id": 2, "note": None}})
        _, _, r = self.decode(
            "application/json",
            {"type": "array", "items": {"type": "integer"}, "maxItems": 5},
            b"[1,2]",
        )
        self.assertEqual(r.arguments, {"body": [1, 2]})

    def test_xml_and_entity_block(self):
        schema = object_schema({"id": {"type": "integer"}, "label": {"type": "string"}})
        _, _, r = self.decode(
            "application/xml", schema, b"<body><id>5</id><label>sample</label></body>"
        )
        self.assertEqual(r.arguments, {"id": 5, "label": "sample"})
        self.assertEqual(
            encode(r.binding["http_contract"], r.arguments, {})["content"],
            b"<body><id>5</id><label>sample</label></body>",
        )
        from defusedxml.common import DefusedXmlException

        with self.assertRaises((ValueError, DefusedXmlException)):
            self.decode(
                "application/xml",
                schema,
                b'<!DOCTYPE body [<!ENTITY a "x">]><body><id>5</id><label>&a;</label></body>',
            )


class StagingTests(unittest.IsolatedAsyncioTestCase):
    async def test_quota_and_no_per_request_limit(self):
        q = Quota(12)
        events = iter(
            [
                {"type": "http.request", "body": b"abcdef", "more_body": True},
                {"type": "http.request", "body": b"ghij", "more_body": False},
            ]
        )

        async def receive():
            return next(events)

        p = await stage(receive, {b"transfer-encoding": [b"chunked"]}, limit=0, quota=q)
        self.assertEqual(p.size, 10)
        self.assertEqual(q.used, 10)
        with self.assertRaises(PayloadLimit):
            with p.child() as other:
                other.write(b"123")
        p.close()
        self.assertEqual(q.used, 0)

    async def test_oversize_aborts_and_releases(self):
        q = Quota(32)
        events = iter(
            [
                {"type": "http.request", "body": b"1234", "more_body": True},
                {"type": "http.request", "body": b"5678", "more_body": False},
            ]
        )

        async def receive():
            return next(events)

        with self.assertRaises(PayloadLimit):
            await stage(receive, {}, limit=5, quota=q)
        self.assertEqual(q.used, 0)
