"""Tests for config.py and llm.py. No network: the HTTP opener is replaced by a fake."""

import io
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock as patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import llm  # noqa: E402
from config import ConfigError, Settings, load_settings, parse_env_file  # noqa: E402

FAKE_KEY = "synthetic-test-key-000"  # not a real key


_TMP = tempfile.TemporaryDirectory()


def tearDownModule():
    _TMP.cleanup()


def write_env(text: str) -> Path:
    path = Path(_TMP.name) / f"test-{len(list(Path(_TMP.name).iterdir()))}.env"
    path.write_text(text, encoding="utf-8")
    return path


def real_settings(**overrides) -> Settings:
    values = dict(llm_mode="real", llm_base_url="https://llm.example.test/v1",
                  llm_model="test-model", llm_api_key=FAKE_KEY)
    values.update(overrides)
    return Settings(**values)


class ConfigTest(unittest.TestCase):
    def test_defaults_without_env_file(self):
        settings = load_settings(Path("/nonexistent/.env"), environ={})
        self.assertEqual((settings.compiler_mode, settings.llm_mode), ("mock", "mock"))

    def test_parse_comments_quotes_and_unknown_keys(self):
        path = write_env('# comment\nLLM_MODE="mock"\nexport COMPILER_MODE=real\n'
                         "OTHER=ignored\nnot a line\n")
        self.assertEqual(parse_env_file(path), {"LLM_MODE": "mock", "COMPILER_MODE": "real"})

    def test_environment_overrides_file(self):
        path = write_env("COMPILER_MODE=real\n")
        settings = load_settings(path, environ={"COMPILER_MODE": "mock"})
        self.assertEqual(settings.compiler_mode, "mock")

    def test_invalid_mode_is_rejected(self):
        with self.assertRaises(ConfigError):
            load_settings(Path("/nonexistent"), environ={"LLM_MODE": "maybe"})

    def test_real_mode_needs_all_values_and_never_shows_the_key(self):
        with self.assertRaises(ConfigError) as ctx:
            load_settings(Path("/nonexistent"),
                          environ={"LLM_MODE": "real", "LLM_API_KEY": FAKE_KEY})
        self.assertIn("LLM_BASE_URL", str(ctx.exception))
        self.assertNotIn(FAKE_KEY, str(ctx.exception))

    def test_plain_http_only_for_localhost(self):
        base = {"LLM_MODE": "real", "LLM_API_KEY": FAKE_KEY, "LLM_MODEL": "m"}
        with self.assertRaises(ConfigError):
            load_settings(Path("/nonexistent"),
                          environ={**base, "LLM_BASE_URL": "http://llm.example.test/v1"})
        settings = load_settings(Path("/nonexistent"),
                                 environ={**base, "LLM_BASE_URL": "http://127.0.0.1:8000/v1/"})
        self.assertEqual(settings.llm_base_url, "http://127.0.0.1:8000/v1")

    def test_repr_hides_key(self):
        self.assertNotIn(FAKE_KEY, repr(real_settings()))


class FakeResponse(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.close()


class LLMTest(unittest.TestCase):
    def test_mock_mode_returns_fixed_messages_without_network(self):
        model = llm.LLM(Settings())
        with patch.patch.object(llm._OPENER, "open", side_effect=AssertionError("network")):
            for event in llm.EVENTS:
                self.assertEqual(model.message(event), llm.FIXED_MESSAGES[event])

    def test_unknown_event_never_claims_ready(self):
        self.assertEqual(llm.LLM(Settings()).message("nope"), llm.FIXED_MESSAGES["incomplete"])

    def test_real_mode_sends_expected_request(self):
        reply = {"choices": [{"message": {"content": "  Please   check the card. "}}]}
        with patch.patch.object(llm._OPENER, "open",
                                return_value=FakeResponse(json.dumps(reply).encode())) as opened:
            text = llm.LLM(real_settings()).message("ready")
        self.assertEqual(text, "Please check the card.")
        request = opened.call_args.args[0]
        self.assertEqual(request.full_url, "https://llm.example.test/v1/chat/completions")
        self.assertEqual(request.get_header("Authorization"), "Bearer " + FAKE_KEY)
        body = json.loads(request.data)
        self.assertEqual(body["model"], "test-model")
        self.assertEqual(json.loads(body["messages"][1]["content"])["event"], "ready")

    def test_real_mode_failure_falls_back_without_leaking(self):
        with patch.patch.object(llm._OPENER, "open", side_effect=OSError("boom " + FAKE_KEY)):
            model = llm.LLM(real_settings())
            self.assertEqual(model.message("ready"), llm.FIXED_MESSAGES["ready"])
            with self.assertRaises(llm.LLMError) as ctx:
                model.chat([{"role": "user", "content": "x"}])
        self.assertNotIn(FAKE_KEY, str(ctx.exception))
        self.assertIsNone(ctx.exception.__cause__)

    def test_bad_reply_shape_falls_back(self):
        for reply in ({}, {"choices": []}, {"choices": [{"message": {"content": None}}]}):
            with patch.patch.object(llm._OPENER, "open",
                                    return_value=FakeResponse(json.dumps(reply).encode())):
                self.assertEqual(llm.LLM(real_settings()).message("ready"),
                                 llm.FIXED_MESSAGES["ready"])

    def test_redirects_are_refused(self):
        handler = llm._NoRedirect()
        self.assertIsNone(handler.redirect_request(None, None, 302, "Found", {},
                                                   "https://elsewhere.example.test"))


if __name__ == "__main__":
    unittest.main()
