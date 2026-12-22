import copy
import unittest
from rest_registry import compile_openapi
from generic_policy import load_registry, sha, decide


def spec():
    return {
        "openapi": "3.1.0",
        "info": {"title": "Test", "version": "1"},
        "paths": {
            "/api/pay": {
                "post": {
                    "operationId": "pay",
                    "requestBody": {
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
                    },
                    "responses": {"200": {"description": "ok"}},
                }
            }
        },
    }


class RestRegistryTests(unittest.TestCase):
    def test_identity_and_conditions(self):
        raw, paths = compile_openapi(spec(), "http://127.0.0.1:9999")
        self.assertEqual(paths, {"/api/pay": "pay"})
        reg = load_registry(raw)
        rules = [
            (
                "r1",
                {
                    "effect": "allow_only",
                    "action": "pay",
                    "condition": {
                        "op": "lt",
                        "left": {"field": "arg.amount"},
                        "right": {"value": 5},
                    },
                },
            )
        ]
        self.assertTrue(decide(reg, rules, "pay", {"amount": 4}, {})[0])
        self.assertFalse(decide(reg, rules, "pay", {"amount": 5}, {})[0])
        self.assertNotEqual(
            sha(reg), sha(load_registry(compile_openapi(spec(), "http://127.0.0.1:9998")[0]))
        )

    def test_path_binding(self):
        a = spec()
        b = copy.deepcopy(a)
        b["paths"]["/api/other"] = b["paths"].pop("/api/pay")
        self.assertNotEqual(
            sha(load_registry(compile_openapi(a, "http://localhost:9999")[0])),
            sha(load_registry(compile_openapi(b, "http://localhost:9999")[0])),
        )

    def test_unsupported(self):
        for mode in ("query", "ref", "extra", "get", "template", "server"):
            d = spec()
            op = d["paths"]["/api/pay"]["post"]
            if mode == "query":
                op["parameters"] = []
            elif mode == "ref":
                op["requestBody"]["content"]["application/json"]["schema"] = {"$ref": "#/x"}
            elif mode == "extra":
                op["requestBody"]["content"]["application/json"]["schema"][
                    "additionalProperties"
                ] = True
            elif mode == "get":
                d["paths"]["/api/pay"]["get"] = op
            elif mode == "template":
                d["paths"]["/api/{id}"] = d["paths"].pop("/api/pay")
            else:
                d["servers"] = [{"url": "https://untrusted.example"}]
            with self.assertRaises(ValueError):
                compile_openapi(d, "http://localhost:9999")
        for url in (
            "http://example.com:9999",
            "http://localhost:9999/path",
            "https://x@y:9999",
            "http://localhost",
        ):
            with self.assertRaises(ValueError):
                compile_openapi(spec(), url)


if __name__ == "__main__":
    unittest.main()
