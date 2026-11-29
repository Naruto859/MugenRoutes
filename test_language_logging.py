#!/usr/bin/env python3
"""Translator failures must be visible in the gateway request logs."""
import asyncio
import json
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, "/root/gw-preview/repo")
from app import forwarder as F
from app import language_translate as L


class TranslatorLogTests(unittest.TestCase):
    def setUp(self):
        self.tgt = {
            "name": "agentrouter.org",
            "mode": "anthropic",
            "fx_flags": '{"fx_translate_language":"1"}',
            "custom_proxies": '["http://phone-proxy"]',
            "proxy_priority": '["custom_0"]',
        }
        self.body = json.dumps(
            {"messages": [{"role": "user", "content": "नमस्ते, केवल OK बोलो"}]},
            ensure_ascii=False,
        ).encode()

    def test_translator_failure_is_logged_and_blocks_request(self):
        async def failing_details(texts, proxy_urls=None, source_languages=None):
            raise RuntimeError("429 Too Many Requests via http://phone-proxy")

        logs = []
        with patch.object(L, "_google_translate_details_batch", side_effect=failing_details):
            with self.assertRaises(L.LanguageTranslationError) as raised:
                asyncio.run(F._prepare_request(
                    self.body, "anthropic", self.tgt,
                    log=lambda **kw: logs.append(kw)))
        self.assertIn("429 Too Many Requests", str(raised.exception))
        self.assertEqual(len(logs), 1)
        row = logs[0]
        self.assertEqual(row["status"], 0)
        self.assertEqual(row["endpoint"], "agentrouter.org")
        self.assertIn("translator failed", row["note"])
        self.assertIn("request blocked", row["note"])
        self.assertNotIn("original request forwarded", row["note"])
        self.assertIn("RuntimeError", row["detail"])
        self.assertIn("429 Too Many Requests", row["detail"])
        self.assertIn("http://phone-proxy", row["detail"])
        self.assertFalse(row.get("final"))

    def test_unexpected_translate_report_exception_is_normalized_and_logged(self):
        logs = []
        with patch.object(L, "translate_request_report",
                          side_effect=RuntimeError("unexpected translator crash")):
            with self.assertRaises(L.LanguageTranslationError) as raised:
                asyncio.run(F._prepare_request(
                    self.body, "anthropic", self.tgt,
                    log=lambda **kw: logs.append(kw)))
        self.assertIn("RuntimeError", str(raised.exception))
        self.assertIn("unexpected translator crash", str(raised.exception))
        self.assertEqual(len(logs), 1)
        self.assertIn("request blocked", logs[0]["note"])
        self.assertIn("upstream_contacted=false", logs[0]["note"])
        self.assertIn("RuntimeError", logs[0]["detail"])

    def test_translator_success_is_logged(self):
        async def ok_details(texts, proxy_urls=None, source_languages=None):
            if source_languages:
                return [(text, language) for text, language in
                        zip(texts, source_languages)]
            return [("Hello, just say OK", "hi") for _ in texts]

        logs = []
        with patch.object(L, "_google_translate_details_batch", side_effect=ok_details):
            out, fmt, lang = asyncio.run(F._prepare_request(
                self.body, "anthropic", self.tgt, log=lambda **kw: logs.append(kw)))
        self.assertTrue(lang)
        self.assertEqual(json.loads(out)["messages"][0]["content"], "Hello, just say OK")
        self.assertEqual(len(logs), 1)
        self.assertIn("translated", logs[0]["note"])
        self.assertIn("hi", logs[0]["detail"])

    def test_translate_request_exposes_error_without_raising(self):
        async def failing_details(texts, proxy_urls=None, source_languages=None):
            raise ValueError("translator returned empty text")

        with patch.object(L, "_google_translate_details_batch", side_effect=failing_details):
            result = asyncio.run(L.translate_request_report(self.body, "anthropic"))
        self.assertEqual(result.body, self.body)
        self.assertFalse(result.changed)
        self.assertIn("ValueError", result.error)
        self.assertIn("translator returned empty text", result.error)

    def test_translation_error_response_is_explicit_503(self):
        response = F._translation_error_response(
            L.LanguageTranslationError("TimeoutError"))
        self.assertEqual(response.status_code, 503)
        payload = json.loads(response.body)
        message = payload["error"]["message"]
        self.assertIn("original request was not forwarded", message)
        self.assertIn("TimeoutError", message)


if __name__ == "__main__":
    unittest.main(verbosity=2)
