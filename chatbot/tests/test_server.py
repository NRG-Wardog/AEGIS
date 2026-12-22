"""Server tests (interface v2): a real server on 127.0.0.1 with a free port, mock compiler and mock LLM."""

import http.client
import json
import os
import re
import sys
import threading
import unittest
from pathlib import Path
from unittest import mock as patch

CHATBOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(CHATBOT))

import llm  # noqa: E402
import server  # noqa: E402
from config import Settings  # noqa: E402

SAMPLE = (CHATBOT / "samples" / "bank-policy.txt").read_text(encoding="utf-8")
READY_ANSWERS = [
    {"rule_id": "r3", "id": "timezone", "value": "UTC"},
    {"rule_id": "r3", "id": "hours", "value": "09:00-17:00"},
]
READY_CHOICES = [{"rule_id": "r4", "option_id": "a"}]


class ServerTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.env = patch.patch.dict(os.environ, {})
        cls.env.start()  # make_server sets COMPILER_MODE; restore it afterwards
        cls.httpd = server.make_server(Settings(), port=0, quiet=True)
        cls.port = cls.httpd.server_address[1]
        cls.thread = threading.Thread(target=cls.httpd.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.httpd.server_close()
        cls.env.stop()

    def request(self, method, path, body=None, headers=None, raw=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        all_headers = {"Content-Type": "application/json"} if body is not None or raw else {}
        all_headers.update(headers or {})
        data = raw if raw is not None else (json.dumps(body) if body is not None else None)
        conn.request(method, path, body=data, headers=all_headers)
        response = conn.getresponse()
        content = response.read()
        conn.close()
        is_json = response.getheader("Content-Type") == "application/json"
        return response, (json.loads(content) if is_json else content)

    def compile(self, body, **kwargs):
        return self.request("POST", "/api/compile", body, **kwargs)

    # --- happy paths ---------------------------------------------------------------

    def test_binds_to_localhost_only(self):
        self.assertEqual(self.httpd.server_address[0], "127.0.0.1")

    def test_greeting(self):
        response, data = self.request("GET", "/api/greeting")
        self.assertEqual(response.status, 200)
        self.assertEqual(data["message"], llm.FIXED_MESSAGES["greeting"])
        self.assertEqual(data["modes"], {"compiler": "mock", "llm": "mock"})

    def test_compile_whole_document(self):
        response, data = self.compile({"document": SAMPLE})
        self.assertEqual(response.status, 200)
        result = data["result"]
        self.assertEqual(result["interface_version"], 2)
        self.assertEqual(result["document_status"], "incomplete")
        self.assertEqual(len(result["rules"]), 7)
        self.assertEqual(len(result["ignored"]), 2)
        self.assertEqual(data["message"], llm.FIXED_MESSAGES["incomplete"])

    def test_answers_and_choices_make_it_ready(self):
        _, data = self.compile(
            {"document": SAMPLE, "answers": READY_ANSWERS, "choices": READY_CHOICES}
        )
        self.assertEqual(data["result"]["document_status"], "ready")
        self.assertEqual(data["message"], llm.FIXED_MESSAGES["ready"])

    def test_llm_never_receives_the_document(self):
        with patch.patch.object(self.httpd.llm, "message", wraps=self.httpd.llm.message) as spy:
            self.compile({"document": SAMPLE})
        spy.assert_called_once_with("incomplete")

    def test_sample_file_is_served(self):
        response, body = self.request("GET", "/samples/bank-policy.txt")
        self.assertEqual(response.status, 200)
        self.assertEqual(response.getheader("Content-Type"), "text/plain; charset=utf-8")
        self.assertEqual(body.decode("utf-8"), SAMPLE)

    def test_static_files_are_served(self):
        for path, content_type, marker in (
            ("/", "text/html; charset=utf-8", b"Policy Studio"),
            ("/index.html", "text/html; charset=utf-8", b"/app.js"),
            ("/styles.css", "text/css; charset=utf-8", b"--accent"),
            ("/app.js", "text/javascript; charset=utf-8", b"/api/compile"),
        ):
            response, body = self.request("GET", path)
            self.assertEqual(response.status, 200, path)
            self.assertEqual(response.getheader("Content-Type"), content_type)
            self.assertIn(marker, body)

    def test_ui_is_offline_and_never_uses_innerhtml(self):
        for name in ("index.html", "styles.css", "app.js"):
            text = (server.STATIC_DIR / name).read_text(encoding="utf-8")
            # The only absolute URL allowed is the SVG namespace identifier.
            urls = [
                u
                for u in re.findall(r"https?://[^\s\"')]+", text)
                if u != "http://www.w3.org/2000/svg"
            ]
            self.assertEqual(urls, [], name)
        script = (server.STATIC_DIR / "app.js").read_text(encoding="utf-8")
        self.assertNotIn("innerHTML =", script)
        self.assertNotIn("insertAdjacentHTML", script)
        self.assertNotIn("eval(", script)

    def test_security_headers(self):
        response, _ = self.request("GET", "/api/greeting")
        self.assertIn("default-src 'self'", response.getheader("Content-Security-Policy"))
        self.assertEqual(response.getheader("X-Content-Type-Options"), "nosniff")
        self.assertEqual(response.getheader("Cache-Control"), "no-store")

    # --- rejections ----------------------------------------------------------------

    def test_foreign_host_is_rejected(self):
        response, _ = self.request(
            "GET", "/api/greeting", headers={"Host": f"evil.example.test:{self.port}"}
        )
        self.assertEqual(response.status, 403)

    def test_foreign_origin_is_rejected(self):
        response, _ = self.compile(
            {"document": "x"}, headers={"Origin": "http://evil.example.test"}
        )
        self.assertEqual(response.status, 403)

    def test_same_origin_is_accepted(self):
        response, _ = self.compile(
            {"document": "x"}, headers={"Origin": f"http://localhost:{self.port}"}
        )
        self.assertEqual(response.status, 200)

    def test_wrong_content_type(self):
        response, _ = self.request(
            "POST",
            "/api/compile",
            raw="document=x",
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        self.assertEqual(response.status, 415)

    def test_body_too_large(self):
        # Only the declared length matters: the server refuses before reading the body.
        response, _ = self.request(
            "POST",
            "/api/compile",
            raw="x",
            headers={"Content-Length": str(server.MAX_BODY_BYTES + 1)},
        )
        self.assertEqual(response.status, 413)

    def test_invalid_bodies(self):
        long_doc = "x" * (server.MAX_DOCUMENT_CHARS + 1)
        cases = [
            {"raw": "{not json"},
            {"raw": "[1, 2]"},
            {"body": {"text": "old v1 field"}},
            {"body": {"document": 5}},
            {"body": {"document": "   "}},
            {"body": {"document": long_doc}},
            {"body": {"document": "x", "answers": "UTC"}},
            {"body": {"document": "x", "answers": [{"id": "timezone", "value": "UTC"}]}},
            {"body": {"document": "x", "answers": [{"rule_id": "r1", "id": "a", "value": 5}]}},
            {
                "body": {
                    "document": "x",
                    "answers": [{"rule_id": "r1", "id": "a", "value": "v" * 501}],
                }
            },
            {"body": {"document": "x", "choices": {"r1": "a"}}},
            {"body": {"document": "x", "choices": [{"rule_id": "r1"}]}},
            {"body": {"document": "x", "choices": [{"rule_id": "r1", "option_id": "a", "x": 1}]}},
        ]
        for case in cases:
            response, data = self.compile(case.get("body"), raw=case.get("raw"))
            self.assertEqual(response.status, 400, case if "raw" in case else list(case["body"]))
            self.assertIn("error", data)

    def test_removed_and_unknown_paths(self):
        for path in (
            "/nope",
            "/config.py",
            "/../config.py",
            "/static/../server.py",
            "/.env",
            "/%2e%2e/config.py",
            "/samples/conflicting-policy.txt",
            "/samples/../server.py",
        ):
            response, _ = self.request("GET", path)
            self.assertEqual(response.status, 404, path)
        for path in ("/api/chat", "/api/nope"):
            response, _ = self.request("POST", path, {"document": "x"})
            self.assertEqual(response.status, 404, path)

    def test_internal_error_does_not_leak(self):
        with patch.patch.object(
            server, "compile_document", side_effect=RuntimeError("secret detail")
        ):
            response, data = self.compile({"document": "x"})
        self.assertEqual(response.status, 500)
        self.assertEqual(data, {"error": "internal error"})


if __name__ == "__main__":
    unittest.main()
