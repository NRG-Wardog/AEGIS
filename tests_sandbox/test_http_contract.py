"""Independent protocol and OpenAPI normalization regression tests."""

import copy
import unittest
from generic_policy import decide
from http_contract import compile_contracts, encode_arguments, validate_routes
from protocol_parser import classify, parse_mcp, HTTPRequest, normalized
from dynamic_catalog import build_manifest, validate_manifest


def parameter(name, loc, kind):
    return {"name": name, "in": loc, "required": True, "schema": {"type": kind}}


def body():
    return {
        "required": True,
        "content": {
            "application/json": {
                "schema": {
                    "type": "object",
                    "properties": {"amount": {"type": "integer", "minimum": 1}},
                    "required": ["amount"],
                    "additionalProperties": False,
                }
            }
        },
    }


def document():
    return {
        "openapi": "3.1.0",
        "info": {"title": "Fixture", "version": "1"},
        "paths": {
            "/v1/items/{item}": {
                "parameters": [parameter("item", "path", "string")],
                "get": {
                    "operationId": "read",
                    "parameters": [parameter("limit", "query", "integer")],
                    "responses": {},
                },
                "put": {"operationId": "replace", "requestBody": body(), "responses": {}},
                "patch": {
                    "operationId": "patch",
                    "requestBody": body(),
                    "parameters": [parameter("x-tenant", "header", "string")],
                    "responses": {},
                },
                "delete": {"operationId": "delete", "responses": {}},
                "head": {"operationId": "head", "responses": {}},
                "options": {"operationId": "options", "responses": {}},
            },
            "/v1/items": {
                "post": {"operationId": "create", "requestBody": body(), "responses": {}}
            },
        },
    }


class HTTPContracts(unittest.TestCase):
    def setUp(self):
        self.raw, self.contracts = compile_contracts(document(), "http://127.0.0.1:8888")
        target = {
            "kind": "rest",
            "origin": "http://127.0.0.1:8888",
            "spec": "/trusted/spec.json",
            "token_env": "TEST_TOKEN",
            "ingress_prefix": "/",
        }
        self.manifest = build_manifest(
            {"assets": target},
            {"assets": (self.raw["tools"], self.contracts)},
            self.raw["contextSchema"],
        )
        self.registry = validate_manifest(self.manifest)

    def resolve(self, method, path, query=b"", body=b"", headers=None):
        return normalized(
            HTTPRequest(method, path, query, headers or {}, body), self.registry, self.manifest
        )

    def test_all_methods(self):
        cases = [
            ("GET", "/v1/items/a", b"limit=7", b"", {}, {"item": "a", "limit": 7}, "read"),
            ("POST", "/v1/items", b"", b'{"amount":1}', {}, {"amount": 1}, "create"),
            ("PUT", "/v1/items/a", b"", b'{"amount":2}', {}, {"item": "a", "amount": 2}, "replace"),
            (
                "PATCH",
                "/v1/items/a",
                b"",
                b'{"amount":3}',
                {b"x-tenant": [b"corp"]},
                {"item": "a", "amount": 3, "x_tenant": "corp"},
                "patch",
            ),
            ("DELETE", "/v1/items/a", b"", b"", {}, {"item": "a"}, "delete"),
            ("HEAD", "/v1/items/a", b"", b"", {}, {"item": "a"}, "head"),
            ("OPTIONS", "/v1/items/a", b"", b"", {}, {"item": "a"}, "options"),
        ]
        for method, path, q, b, h, args, op in cases:
            with self.subTest(method=method):
                r = self.resolve(method, path, q, b, h)
                self.assertEqual((r.action, r.arguments), ("assets__" + op, args))
                self.assertEqual(
                    normalized(parse_mcp(r.action, args), self.registry, self.manifest), r
                )
                self.assertEqual(encode_arguments(r.binding["http_contract"], args)[0], path)

    def test_independent_policy(self):
        rules = [
            (
                "r1",
                {
                    "effect": "allow_only",
                    "action": "assets__read",
                    "condition": {
                        "op": "lt",
                        "left": {"field": "arg.limit"},
                        "right": {"value": 10},
                    },
                },
            )
        ]
        for limit in (-1, 0, 9, 10, 11, 100):
            req = self.resolve("GET", "/v1/items/a", ("limit=" + str(limit)).encode())
            self.assertEqual(
                decide(self.registry, rules, req.action, req.arguments, {})[0], limit < 10
            )
        req = self.resolve("DELETE", "/v1/items/a")
        self.assertFalse(decide(self.registry, rules, req.action, req.arguments, {})[0])

    def test_adversarial(self):
        for method, path, query, raw, headers in [
            ("GET", "/v1/items/a", b"limit=1&limit=2", b"", {}),
            ("GET", "/v1/items/a", b"limit=1&unexpected=x", b"", {}),
            ("GET", "/v1/items/a", b"limit=%ZZ", b"", {}),
            ("GET", "/v1/items/a", b"limit=1", b"{}", {}),
            ("GET", "/v1/items/..", b"limit=1", b"", {}),
            ("GET", "/v1/items/a%2Fb", b"limit=1", b"", {}),
            ("POST", "/v1/items/a", b"", b'{"amount":1}', {}),
            ("PUT", "/v1/items/a", b"", b'{"amount":1,"amount":2}', {}),
            ("PUT", "/v1/items/a", b"", b'{"amount":1,"ctx.request_approved":true}', {}),
            ("PATCH", "/v1/items/a", b"", b'{"amount":1}', {b"x-tenant": [b"a", b"b"]}),
            ("PATCH", "/v1/items/a", b"", b'{"amount":1}', {b"x-tenant": [b"a\r\nx:1"]}),
            ("TRACE", "/v1/items/a", b"", b"", {}),
        ]:
            with self.subTest(method=method, path=path, query=query):
                with self.assertRaises(ValueError):
                    self.resolve(method, path, query, raw, headers)

    def test_contract_binding_tamper(self):
        m = copy.deepcopy(self.manifest)
        m["bindings"]["assets__read"]["http_contract"]["fields"]["limit"]["schema"]["type"] = (
            "string"
        )
        with self.assertRaises(ValueError):
            validate_manifest(m)

    def test_route_conflicts_and_reserved(self):
        for pairs in [
            [("GET", "/v1/items/{id}"), ("GET", "/v1/items/latest")],
            [("GET", "/{route}")],
            [("POST", "/mcp")],
        ]:
            with self.assertRaises(ValueError):
                validate_routes(pairs)
        validate_routes([("GET", "/v1/items/{id}"), ("DELETE", "/v1/items/{name}")])

    def test_cookie_parameters_are_explicit_and_scoped(self):
        from http_contract import decode_arguments

        doc = {
            "openapi": "3.1.0",
            "info": {"title": "Cookie", "version": "1"},
            "paths": {
                "/v1/session": {
                    "post": {
                        "operationId": "session",
                        "parameters": [
                            {
                                "name": "tenant",
                                "in": "cookie",
                                "required": True,
                                "schema": {"type": "string", "maxLength": 8},
                            },
                            {
                                "name": "trace",
                                "in": "cookie",
                                "required": False,
                                "schema": {"type": "integer"},
                            },
                        ],
                        "responses": {},
                    }
                }
            },
        }
        _, contracts = compile_contracts(doc, "http://127.0.0.1:8888")
        c = contracts["session"]
        args = decode_arguments(c, {}, b"", {b"cookie": [b"tenant=acme; other=secret"]}, {})
        self.assertEqual(args, {"tenant": "acme"})  # undeclared cookies are never exposed
        path, query, headers, body = encode_arguments(c, args)
        self.assertEqual(
            (path, query, headers, body), ("/v1/session", {}, {"Cookie": "tenant=acme"}, None)
        )
        args = decode_arguments(c, {}, b"", {b"cookie": [b"tenant=acme; trace=7"]}, {})
        self.assertEqual(args, {"tenant": "acme", "trace": 7})
        with self.assertRaises(ValueError):
            decode_arguments(c, {}, b"", {b"cookie": [b"tenant=a; tenant=b"]}, {})
        with self.assertRaises(ValueError):
            encode_arguments(c, {"tenant": "a;b"})

    def test_openapi_30_dialect_normalization(self):
        doc = document()
        doc["openapi"] = "3.0.3"
        schema = doc["paths"]["/v1/items"]["post"]["requestBody"]["content"]["application/json"][
            "schema"
        ]
        schema["properties"]["amount"].update(exclusiveMinimum=True, example=3)
        _, contracts = compile_contracts(doc, "http://127.0.0.1:8888")
        spec = contracts["create"]["fields"]["amount"]["schema"]
        self.assertEqual(spec["exclusiveMinimum"], 1)
        self.assertNotIn("minimum", spec)
        self.assertNotIn("example", spec)
        schema["properties"]["amount"] = {
            "type": "integer",
            "minimum": 2,
            "exclusiveMinimum": False,
        }
        _, contracts = compile_contracts(doc, "http://127.0.0.1:8888")
        spec = contracts["create"]["fields"]["amount"]["schema"]
        self.assertEqual(spec["minimum"], 2)
        self.assertNotIn("exclusiveMinimum", spec)
        schema["properties"]["amount"] = {"type": "integer", "exclusiveMinimum": True}
        with self.assertRaises(ValueError):
            compile_contracts(doc, "http://127.0.0.1:8888")

    def test_classifier(self):
        for path, expected in [("/mcp", "mcp"), ("/v1/items/a", "http"), ("/readyz", "control")]:
            self.assertEqual(
                classify({"path": path, "raw_path": path.encode()}, rest=True, all_paths=True),
                expected,
            )
        with self.assertRaises(ValueError):
            classify({"path": "/mcp", "raw_path": b"/%6dcp"}, rest=True, all_paths=True)

    def test_bounded_recursive_local_schema(self):
        doc = document()
        ref = {"$ref": "#/components/schemas/Node"}
        doc["components"] = {
            "schemas": {
                "Node": {
                    "type": "object",
                    "properties": {"value": {"type": "integer"}, "next": ref},
                    "required": ["value"],
                    "additionalProperties": False,
                }
            }
        }
        schema = doc["paths"]["/v1/items"]["post"]["requestBody"]["content"]["application/json"][
            "schema"
        ]
        schema["properties"]["amount"] = ref
        raw, contracts = compile_contracts(doc, "https://example.invalid:443")
        spec = contracts["create"]["fields"]["amount"]["schema"]
        self.assertIn("next", spec["properties"])
        self.assertNotIn("next", spec["properties"]["next"]["properties"])
        from generic_policy import validate_values

        validate_values({"amount": spec}, {"amount": {"value": 1, "next": {"value": 2}}})
        with self.assertRaises(ValueError):
            validate_values(
                {"amount": spec},
                {"amount": {"value": 1, "next": {"value": 2, "next": {"value": 3}}}},
            )

    def test_refs_and_unsupported_inputs(self):
        doc = document()
        doc["components"] = {"schemas": {"Amount": {"type": "integer", "minimum": 1}}}
        doc["paths"]["/v1/items"]["post"]["requestBody"]["content"]["application/json"]["schema"][
            "properties"
        ]["amount"] = {"$ref": "#/components/schemas/Amount"}
        self.assertEqual(
            compile_contracts(doc, "https://example.invalid:443")[1]["create"]["fields"]["amount"][
                "schema"
            ],
            {"type": "integer", "minimum": 1},
        )
        for change in ("invalid_path", "nested", "header", "external_ref"):
            doc = document()
            # invalid_path targets the inherited path parameter; optional
            # query parameters are a supported contract feature.
            item = doc["paths"]["/v1/items/{item}"]
            p = item["parameters"][0] if change == "invalid_path" else item["get"]["parameters"][0]
            if change == "invalid_path":
                p["required"] = False
            elif change == "nested":
                p["schema"] = {
                    "type": "object",
                    "properties": {"v": {"type": "integer"}},
                    "required": ["v"],
                    "additionalProperties": False,
                }
            elif change == "header":
                p.update(
                    name="X-HTTP-Method-Override", **{"in": "header", "schema": {"type": "string"}}
                )
            else:
                p["schema"] = {"$ref": "https://example.invalid/schema"}
            with self.assertRaises(ValueError):
                compile_contracts(doc, "https://example.invalid:443")


if __name__ == "__main__":
    unittest.main()
