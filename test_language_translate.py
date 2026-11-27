#!/usr/bin/env python3
"""Behavior tests for per-endpoint any-language translation."""
import asyncio
import json
import re
import sys
import unicodedata
import unittest
from unittest.mock import patch


from app import language_translate as L


class FakeTranslator:
    def __init__(self):
        self.seen = []

    async def __call__(self, text):
        self.seen.append(text)
        return "EN<" + text + ">"


class DetectionTests(unittest.TestCase):
    def test_detects_devanagari(self):
        self.assertTrue(L.needs_translation("AgentRouter \u0938\u093f\u0930\u094d\u092b Hindi \u0930\u094b\u0915\u0924\u093e \u0939\u0948"))

    def test_detects_roman_hinglish(self):
        self.assertTrue(L.needs_translation("kal mujhe result bata dena"))

    def test_detects_multiple_non_english_scripts(self):
        samples = [
            "\u8bf7\u68c0\u67e5\u8fd9\u4e2a\u8def\u7531",       # Chinese
            "\u3053\u306e\u30eb\u30fc\u30c8\u3092\u78ba\u8a8d\u3057\u3066",  # Japanese
            "\u062a\u062d\u0642\u0642 \u0645\u0646 \u0647\u0630\u0627 \u0627\u0644\u0645\u0633\u0627\u0631",    # Arabic
            "\u098f\u0987 \u09b0\u09c1\u099f\u099f\u09bf \u09aa\u09b0\u09c0\u0995\u09cd\u09b7\u09be \u0995\u09b0\u09c1\u09a8", # Bengali
            "\u041f\u0440\u043e\u0432\u0435\u0440\u044c \u044d\u0442\u043e\u0442 \u043c\u0430\u0440\u0448\u0440\u0443\u0442",  # Russian
        ]
        for text in samples:
            with self.subTest(text=text):
                self.assertTrue(L.needs_translation(text))

    def test_detects_latin_script_non_english(self):
        samples = [
            "Por favor revisa esta ruta",       # Spanish
            "Veuillez v\u00e9rifier cette route",    # French
            "Bitte \u00fcberpr\u00fcfe diese Route",      # German
        ]
        for text in samples:
            with self.subTest(text=text):
                self.assertTrue(L.needs_translation(text))

    def test_preserves_detected_source_language_instruction(self):
        body = {"messages": [{"role": "user", "content": "\u8bf7\u68c0\u67e5\u8fd9\u4e2a\u8def\u7531"}]}
        async def fake_details(parts, proxy_urls=None, source_languages=None):
            if source_languages:
                return [(part, language) for part, language in
                        zip(parts, source_languages)]
            return [("Check this route", "zh") for _ in parts]
        with patch.object(L, "_google_translate_details_batch", side_effect=fake_details):
            raw, changed = asyncio.run(L.translate_request(
                json.dumps(body, ensure_ascii=False).encode(), "anthropic"))
        self.assertTrue(changed)
        self.assertIn("Respond in Chinese", json.loads(raw)["system"])
        self.assertNotIn("Hindi/Hinglish", json.loads(raw)["system"])

    def test_detects_obscure_latin_script_language_without_dictionary_words(self):
        # Swahili: dynamic translation cannot depend on a small hard-coded vocabulary.
        self.assertTrue(L.needs_translation("Tafadhali angalia njia hii"))

    def test_response_instruction_names_latest_user_language(self):
        body = {"messages": [
            {"role": "user", "content": "\u092a\u0939\u0932\u0947 \u0935\u093e\u0932\u093e \u0938\u0902\u0926\u0947\u0936"},
            {"role": "assistant", "content": "\u0920\u0940\u0915 \u0939\u0948"},
            {"role": "user", "content": "\u8bf7\u68c0\u67e5\u8fd9\u4e2a\u8def\u7531"},
        ]}
        async def fake_details(parts, proxy_urls=None, source_languages=None):
            if source_languages:
                return [(part, language) for part, language in
                        zip(parts, source_languages)]
            languages = ["hi", "hi", "zh"]
            return [("English", language) for language in languages]
        with patch.object(L, "_google_translate_details_batch", side_effect=fake_details):
            raw, changed = asyncio.run(L.translate_request(
                json.dumps(body, ensure_ascii=False).encode(), "anthropic"))
        self.assertTrue(changed)
        self.assertIn("Chinese", json.loads(raw)["system"])

    def test_latest_english_user_gets_english_response_instruction(self):
        body = {"messages": [
            {"role": "user", "content": "\u092a\u0939\u0932\u0947 \u0935\u093e\u0932\u093e \u0938\u0902\u0926\u0947\u0936"},
            {"role": "assistant", "content": "\u0920\u0940\u0915 \u0939\u0948"},
            {"role": "user", "content": "Now explain the result clearly in English."},
        ]}
        async def fake_details(parts, proxy_urls=None, source_languages=None):
            if source_languages:
                return [(part, language) for part, language in
                        zip(parts, source_languages)]
            self.assertEqual(parts, ["\u092a\u0939\u0932\u0947 \u0935\u093e\u0932\u093e \u0938\u0902\u0926\u0947\u0936", "\u0920\u0940\u0915 \u0939\u0948",
                                     "Now explain the result clearly in English."])
            return [("English", "hi"), ("English", "hi"),
                    (parts[2], "en")]
        with patch.object(L, "_google_translate_details_batch", side_effect=fake_details):
            raw, changed = asyncio.run(L.translate_request(
                json.dumps(body, ensure_ascii=False).encode(), "anthropic"))
        self.assertTrue(changed)
        self.assertIn("Respond in English", json.loads(raw)["system"])
        self.assertNotIn("Respond in Hindi", json.loads(raw)["system"])

    def test_latest_user_language_is_not_overridden_by_later_tool_schema(self):
        body = {
            "messages": [{"role": "user", "content": "Gracias"}],
            "tools": [{"name": "check", "description": "\u092e\u093e\u0930\u094d\u0917 \u091c\u093e\u0902\u091a\u0947\u0902"}],
        }

        async def fake_details(parts, proxy_urls=None, source_languages=None):
            if source_languages:
                return [(part, language) for part, language in
                        zip(parts, source_languages)]
            self.assertEqual(parts, ["Gracias", "\u092e\u093e\u0930\u094d\u0917 \u091c\u093e\u0902\u091a\u0947\u0902"])
            return [("Thank you", "es"), ("Check route", "hi")]

        with patch.object(L, "_google_translate_details_batch", side_effect=fake_details):
            raw, changed = asyncio.run(L.translate_request(
                json.dumps(body, ensure_ascii=False).encode(), "anthropic"))
        self.assertTrue(changed)
        self.assertIn("Respond in Spanish", json.loads(raw)["system"])

    def test_openai_response_language_update_preserves_system_prompt(self):
        body = {"messages": [
            {"role": "system", "content": "\u0906\u092a \u0938\u0939\u093e\u092f\u0915 \u0939\u0948\u0902"},
            {"role": "user", "content": "Gracias"},
        ]}

        async def fake_details(parts, proxy_urls=None, source_languages=None):
            if source_languages:
                return [(part, language) for part, language in
                        zip(parts, source_languages)]
            self.assertEqual(parts, ["\u0906\u092a \u0938\u0939\u093e\u092f\u0915 \u0939\u0948\u0902", "Gracias"])
            return [("You are an assistant", "hi"), ("Thank you", "es")]

        with patch.object(L, "_google_translate_details_batch", side_effect=fake_details):
            raw, changed = asyncio.run(L.translate_request(
                json.dumps(body, ensure_ascii=False).encode(), "openai"))
        self.assertTrue(changed)
        system = json.loads(raw)["messages"][0]["content"]
        self.assertIn("You are an assistant", system)
        self.assertIn("Respond in Spanish", system)

    def test_does_not_mistake_technical_english_for_hinglish(self):
        for text in (
            "Fix auth middleware",
            "Use the main API route and keep this key unchanged.",
            "Use GitHub Docker Redis GraphQL Linux Python API ID-123.",
        ):
            with self.subTest(text=text):
                self.assertFalse(L.needs_translation(text))

    def test_long_input_has_no_detection_sampling_blind_spot(self):
        prefix = "This is ordinary English context. " * 250
        suffix = "More ordinary English context. " * 550
        text = prefix + " danke " + suffix
        self.assertGreater(text.find("danke"), L._DETECTION_SAMPLE_SIZE)
        self.assertTrue(L.needs_translation(text))

    def test_foreign_word_straddling_detection_boundaries_is_seen(self):
        filler = ("ordinary English context " * 1200)
        for offset in (5997, 5998, 5999, 11997, 11998, 11999,
                       17997, 17998, 17999):
            with self.subTest(offset=offset):
                text = filler[:offset] + "danke " + filler[offset:23467]
                self.assertEqual(text.find("danke"), offset)
                self.assertTrue(L.needs_translation(text))

    def test_default_path_auto_detects_short_foreign_text_diluted_by_english(self):
        prefix = "ordinary technical English context " * 250
        suffix = " more ordinary technical English context" * 450
        for foreign, language in (
            ("oui", "fr"), ("nein", "de"), ("tak", "pl"),
            ("tafadhali", "sw"), ("tafadhali angalia njia hii", "sw"),
        ):
            with self.subTest(foreign=foreign):
                source = prefix + foreign + suffix
                raw = json.dumps({"messages": [
                    {"role": "user", "content": source},
                ]}).encode()
                calls = []

                async def details(parts, proxy_urls=None, source_languages=None):
                    calls.extend(parts)
                    if source_languages:
                        return [(part, item) for part, item in
                                zip(parts, source_languages)]
                    return [("Fully translated English text", language)
                            for _ in parts]

                with patch.object(L, "_google_translate_details_batch",
                                  side_effect=details):
                    report = asyncio.run(
                        L.translate_request_report(raw, "anthropic"))
                self.assertTrue(calls)
                self.assertTrue(report.changed)
                self.assertEqual(report.error, "")

    def test_regional_google_source_codes_are_normalized(self):
        class FakeResponse:
            def raise_for_status(self):
                return None
            def json(self):
                return [[['Hello', '\u4f60\u597d', None, None]], None, 'zh-CN']

        class FakeClient:
            async def __aenter__(self):
                return self
            async def __aexit__(self, *_args):
                return None
            async def post(self, *_args, **_kwargs):
                return FakeResponse()

        with patch.object(L.httpx, 'AsyncClient', return_value=FakeClient()):
            details = asyncio.run(L._google_translate_details_batch(['\u4f60\u597d']))
        self.assertEqual(details, [('Hello', 'zh')])

    def test_responses_string_input_instructions_and_tool_output_translate(self):
        raw = json.dumps({
            "model": "x",
            "instructions": "\u0915\u0920\u094b\u0930 \u0928\u093f\u092f\u092e \u092e\u093e\u0928\u094b",
            "input": [
                {"role": "user", "content": [{"type": "input_text", "text": "\u0928\u092e\u0938\u094d\u0924\u0947"}]},
                {"type": "function_call", "call_id": "call_exact", "name": "terminal",
                 "arguments": '{"command":"echo \u0928\u092e\u0938\u094d\u0924\u0947"}'},
                {"type": "function_call_output", "call_id": "call_exact",
                 "output": "\u0915\u093e\u092e \u092a\u0942\u0930\u093e \u0939\u0941\u0906"},
            ],
        }, ensure_ascii=False).encode()
        seen = []

        async def translator(text):
            seen.append(text)
            return "EN<" + text + ">"

        report = asyncio.run(L.translate_request_report(
            raw, "responses", translator=translator))
        self.assertTrue(report.changed)
        self.assertEqual(report.error, "")
        out = json.loads(report.body)
        self.assertTrue(out["instructions"].startswith("EN<\u0915\u0920\u094b\u0930 \u0928\u093f\u092f\u092e \u092e\u093e\u0928\u094b>"))
        self.assertEqual(out["input"][0]["content"][0]["text"], "EN<\u0928\u092e\u0938\u094d\u0924\u0947>")
        self.assertEqual(out["input"][1]["call_id"], "call_exact")
        self.assertEqual(out["input"][1]["arguments"], '{"command":"echo \u0928\u092e\u0938\u094d\u0924\u0947"}')
        self.assertEqual(out["input"][2]["call_id"], "call_exact")
        self.assertEqual(out["input"][2]["output"], "EN<\u0915\u093e\u092e \u092a\u0942\u0930\u093e \u0939\u0941\u0906>")
        self.assertIn("\u0915\u0920\u094b\u0930 \u0928\u093f\u092f\u092e \u092e\u093e\u0928\u094b", seen)
        self.assertIn("\u0915\u093e\u092e \u092a\u0942\u0930\u093e \u0939\u0941\u0906", seen)

    def test_responses_top_level_string_input_translates(self):
        raw = json.dumps({"model": "x", "input": "\u0928\u092e\u0938\u094d\u0924\u0947"},
                         ensure_ascii=False).encode()

        async def translator(text):
            return "Hello"

        report = asyncio.run(L.translate_request_report(
            raw, "responses", translator=translator))
        self.assertTrue(report.changed)
        self.assertEqual(report.error, "")
        self.assertEqual(json.loads(report.body)["input"], "Hello")

    def test_invalid_source_metadata_type_or_code_fails_atomically(self):
        source = "Bitte pr\u00fcfe diese Route"
        raw = json.dumps({"messages": [
            {"role": "user", "content": source},
        ]}, ensure_ascii=False).encode()
        class HostileLanguage(str):
            def __hash__(self): return hash("en")
            def __eq__(self, other): return other in ("en", "zz")

        for invalid in (None, "", 7, True, {}, [], "zz", HostileLanguage("zz")):
            with self.subTest(metadata=repr(invalid)):
                async def details(parts, proxy_urls=None, source_languages=None):
                    return [("Check this route", invalid) for _ in parts]

                with patch.object(L, "_google_translate_details_batch",
                                  side_effect=details):
                    report = asyncio.run(
                        L.translate_request_report(raw, "anthropic"))
                self.assertFalse(report.changed)
                self.assertEqual(report.body, raw)
                self.assertTrue(report.error)
                self.assertTrue(
                    "source-language metadata" in report.error
                    or "invalid detail" in report.error)

    def test_adversarial_container_and_string_subclasses_fail_closed(self):
        class ListSub(list): pass
        class StringSub(str): pass
        class EmptyHostile(str):
            def strip(self, *args, **kwargs): return "deceptively-nonempty"

        with self.assertRaises(ValueError):
            asyncio.run(L._validate_translations(
                ["source"], ListSub(["English"]), ["de"]))
        with self.assertRaises(ValueError):
            asyncio.run(L._validate_translations(
                ["source"], [EmptyHostile("")], ["de"]))
        with self.assertRaises(ValueError):
            asyncio.run(L._validate_translations(
                ["source"], ["English"], ListSub(["de"])))

    def test_translate_collected_rejects_subclass_and_malformed_details(self):
        class ListSub(list): pass
        class TupleSub(tuple): pass
        class StringSub(str): pass
        invalid_parts = (
            ("source",), ListSub(["source"]), {"source": 1},
            [StringSub("source")], [b"source"], [["source"]],
        )
        for parts in invalid_parts:
            with self.subTest(parts=repr(parts)):
                with self.assertRaises(ValueError):
                    asyncio.run(L._translate_collected(parts))

        invalid_details = (
            (("English", "de"),),
            ListSub([("English", "de")]),
            [["English", "de"]],
            [TupleSub(("English", "de"))],
            [{"English": "de"}],
            [(StringSub("English"), "de")],
        )
        for details in invalid_details:
            with self.subTest(details=repr(details)):
                async def fake(_parts, proxy_urls=None, source_languages=None):
                    return details
                with patch.object(L, "_google_translate_details_batch",
                                  side_effect=fake):
                    with self.assertRaises(ValueError):
                        asyncio.run(L._translate_collected(["source"]))

    def test_google_payload_segments_are_strictly_shaped(self):
        class ListSub(list): pass
        class StringSub(str): pass
        malformed = (
            None, {}, [], [None, None, "de"],
            [["Hello"], None, "de"],
            [[None], None, "de"],
            [[[7]], None, "de"],
            [[["Hello"]], None, 7],
            ListSub([[['Hello']], None, "de"]),
            [ListSub([["Hello"]]), None, "de"],
            [[ListSub(["Hello"])], None, "de"],
            [[[StringSub("Hello")]], None, "de"],
            [[['Hello']], None, "DE"],
            [[['Hello']], None, " de "],
        )

        class FakeResponse:
            def __init__(self, payload): self.payload = payload
            def raise_for_status(self): return None
            def json(self): return self.payload

        for payload in malformed:
            with self.subTest(payload=repr(payload)):
                class FakeClient:
                    def __init__(self, *args, **kwargs): pass
                    async def __aenter__(self): return self
                    async def __aexit__(self, *args): return False
                    async def post(self, *_args, **_kwargs):
                        return FakeResponse(payload)

                with patch.object(L.httpx, "AsyncClient", side_effect=FakeClient):
                    with self.assertRaises(RuntimeError):
                        asyncio.run(L._google_translate_details_batch(["Hallo"]))

    def test_default_path_all_english_is_byte_exact_noop(self):
        raw = b'{"messages":[{"role":"user","content":"Use GitHub and Docker."}]}'

        async def details(parts, proxy_urls=None, source_languages=None):
            return [(part, language) for part, language in
                    zip(parts, source_languages or ["en"] * len(parts))]

        with patch.object(L, "_google_translate_details_batch",
                          side_effect=details):
            report = asyncio.run(
                L.translate_request_report(raw, "anthropic"))
        self.assertFalse(report.changed)
        self.assertEqual(report.body, raw)
        self.assertEqual(report.error, "")

    def test_unchanged_foreign_text_mislabeled_en_fails_atomically(self):
        cases = (
            ("Bitte pr\u00fcfe diese Route", "de"),
            ("Veuillez v\u00e9rifier cette route", "fr"),
            ("Tafadhali angalia njia hii", "sw"),
            ("kal mujhe result bata dena", "hi"),
            ("Por favor revisa esta ruta", "es"),
        )
        for source, actual_language in cases:
            with self.subTest(language=actual_language):
                raw = json.dumps({"messages": [
                    {"role": "user", "content": source},
                ]}, ensure_ascii=False).encode()

                async def details(parts, proxy_urls=None, source_languages=None):
                    if source_languages:
                        return [(("English translation"
                                  if language == actual_language else part), language)
                                for part, language in zip(parts, source_languages)]
                    return [(part, "en") for part in parts]

                with patch.object(L, "_google_translate_details_batch",
                                  side_effect=details):
                    report = asyncio.run(
                        L.translate_request_report(raw, "anthropic"))
                self.assertFalse(report.changed)
                self.assertEqual(report.body, raw)
                self.assertIn("invalid English metadata", report.error)

    def test_long_english_chunk_whitespace_is_preserved(self):
        source = ("Use GitHub Docker Redis GraphQL Linux Python API ID-123. " * 100)
        raw = json.dumps({"messages": [
            {"role": "user", "content": source},
        ]}).encode()

        async def details(parts, proxy_urls=None, source_languages=None):
            # Forced-source translation may alter individual cognates/names;
            # full English context must remain unchanged across the field.
            if source_languages:
                return [(part, language) for part, language in
                        zip(parts, source_languages)]
            return [(part, "en") for part in parts]

        with patch.object(L, "_google_translate_details_batch",
                          side_effect=details):
            report = asyncio.run(
                L.translate_request_report(raw, "anthropic"))
        self.assertFalse(report.changed)
        self.assertEqual(report.body, raw)
        self.assertEqual(report.error, "")

    def test_english_validation_call_budget_is_bounded_per_field(self):
        raw = json.dumps({"messages": [
            {"role": "user", "content": "Use GitHub and Docker."},
        ]}).encode()
        calls = []

        async def details(parts, proxy_urls=None, source_languages=None):
            calls.append((list(parts), list(source_languages or [])))
            return [(part, language) for part, language in
                    zip(parts, source_languages or ["en"] * len(parts))]

        with patch.object(L, "_google_translate_details_batch",
                          side_effect=details):
            report = asyncio.run(
                L.translate_request_report(raw, "anthropic"))
        self.assertFalse(report.changed)
        self.assertEqual(report.error, "")
        self.assertLessEqual(len(calls), 1 + len(L._VALIDATION_LANGUAGES))

    def test_many_english_fields_validation_is_batched(self):
        raw = json.dumps({"messages": [
            {"role": "user", "content": f"English technical field {index}."}
            for index in range(100)
        ]}).encode()
        calls = []

        async def details(parts, proxy_urls=None, source_languages=None):
            calls.append((list(parts), list(source_languages or [])))
            return [(part, language) for part, language in
                    zip(parts, source_languages or ["en"] * len(parts))]

        with patch.object(L, "_google_translate_details_batch",
                          side_effect=details):
            report = asyncio.run(
                L.translate_request_report(raw, "anthropic"))
        self.assertFalse(report.changed)
        self.assertEqual(report.error, "")
        # One 24-item wave per auto/forced-source pass, not fields   languages.
        waves = (100 + L._WAVE_CHUNK_LIMIT - 1) // L._WAVE_CHUNK_LIMIT
        self.assertLessEqual(len(calls), waves * (1 + len(L._VALIDATION_LANGUAGES)))

    def test_realistic_english_cognates_do_not_false_block(self):
        cases = (
            "This Gift is ready.",
            "Be kind to users.",
            "The chef prepared dinner.",
            "Watch Die Hard tonight.",
            "Deploy Spring Boot now.",
            "The gifted engineer kindly reviewed the Docker API migration in Berlin.",
            "Paris-based developer Fran\u00e7ois checked the Linux routing configuration.",
            "Roman Polanski and Heidi Klum discussed the Gift protocol in Berlin.",
            "Gabriel Garc\u00eda M\u00e1rquez inspired Isabel Allende during the Bogot\u00e1 conference.",
        )
        for source in cases:
            with self.subTest(source=source):
                raw = json.dumps({"messages": [
                    {"role": "user", "content": source},
                ]}).encode()

                async def details(parts, proxy_urls=None, source_languages=None):
                    # A real backend translates whole prose. For valid English,
                    # forced-source validation must preserve the full sentence;
                    # isolated cognate/name changes are not valid field output.
                    return [(part, language) for part, language in
                            zip(parts, source_languages or ["en"] * len(parts))]

                with patch.object(L, "_google_translate_details_batch",
                                  side_effect=details):
                    report = asyncio.run(
                        L.translate_request_report(raw, "anthropic"))
                self.assertFalse(report.changed)
                self.assertEqual(report.body, raw)
                self.assertEqual(report.error, "")

    def test_foreign_text_cannot_bypass_with_english_anchors_or_api_terms(self):
        cases = (
            ("Bitte pr\u00fcfe the Route", "de"),
            ("Veuillez v\u00e9rifier the route", "fr"),
            ("Tafadhali angalia the route", "sw"),
            ("kal the result bata dena", "hi"),
            ("Por favor revisa the ruta", "es"),
            ("Bitte pr\u00fcfe API Docker jetzt", "de"),
            ("Veuillez v\u00e9rifier API Docker maintenant", "fr"),
            ("Tafadhali angalia API Docker sasa", "sw"),
            ("kal API Docker check karo", "hi"),
            ("Revisa API Docker ahora", "es"),
            ("GitHub Redis server abhi kaam nahi kar raha and the endpoint band hai", "hi"),
            ("Kubernetes Linux deployment aaj test karo and fix the bug jaldi", "hi"),
            ("The engineer reviewed Docker; tafadhali angalia Redis na urekebishe route sasa", "sw"),
            ("Please deploy Kubernetes, kisha hakikisha huduma inafanya kazi vizuri", "sw"),
            ("The backend engineer reviewed Docker, but bittte pr\u00fcfend Redis jetztt", "de"),
            ("The developer reviewed the API avecc mercis; verifiez Redis maintenant", "fr"),
            ("Please inspect Docker pourr cettes route and bonjours from Paris", "fr"),
            ("The engineer reviewed Docker; tafadhalis angalie Redis na urekebishwe sasa", "sw"),
            ("Please deploy Kubernetes, kishaa hakikishaa huduma inafanyaa kazi vizuri", "sw"),
            ("The engineer reviewed Docker but abhii result bataanaa aur jaldii karoo", "hi"),
            ("Please deploy Redis; mujhee nayaa config chahiyes and verify it now", "hi"),
        )
        for source, actual_language in cases:
            with self.subTest(source=source):
                raw = json.dumps({"messages": [
                    {"role": "user", "content": source},
                ]}, ensure_ascii=False).encode()

                async def details(parts, proxy_urls=None, source_languages=None):
                    if source_languages:
                        return [(("English translation"
                                  if language == actual_language else part), language)
                                for part, language in zip(parts, source_languages)]
                    return [(part, "en") for part in parts]

                with patch.object(L, "_google_translate_details_batch",
                                  side_effect=details):
                    report = asyncio.run(
                        L.translate_request_report(raw, "anthropic"))
                self.assertFalse(report.changed)
                self.assertEqual(report.body, raw)
                self.assertIn("invalid English metadata", report.error)

    def test_detects_required_short_latin_foreign_inputs(self):
        for text in (
            "Oui", "Nein", "Tak", "Prego", "Salut", "Ahoj", "Hej",
            "Shalom", "Szia", "Privet", "Namaste", "Tafadhali",
            "Hello, amigo", "Please check, gracias",
        ):
            with self.subTest(text=text):
                self.assertTrue(L.needs_translation(text))

    def test_default_detection_translates_short_foreign_and_preserves_technical_english(self):
        body = {"messages": [
            {"role": "user", "content": "Gracias"},
            {"role": "assistant", "content": "Fix auth middleware"},
        ]}

        async def fake_details(texts, proxy_urls=None, source_languages=None):
            if source_languages:
                return [(text, language) for text, language in
                        zip(texts, source_languages)]
            self.assertEqual(texts, ["Gracias", "Fix auth middleware"])
            return [("Thank you", "es"), (texts[1], "en")]

        with patch.object(L, "_google_translate_details_batch", side_effect=fake_details):
            raw, changed = asyncio.run(L.translate_request(
                json.dumps(body, ensure_ascii=False).encode(), "anthropic"))
        self.assertTrue(changed)
        out = json.loads(raw)
        self.assertEqual(out["messages"][0]["content"], "Thank you")
        self.assertEqual(out["messages"][1]["content"], "Fix auth middleware")
        self.assertIn("Spanish", out["system"])

    def test_real_google_batch_handles_mixed_source_languages_independently(self):
        samples = ["hello world", "Por favor revisa esta ruta", "\u8bf7\u68c0\u67e5\u8fd9\u4e2a\u8def\u7531"]
        output = asyncio.run(L._google_translate_batch(samples))
        self.assertEqual(output, ["hello world", "Please check this route", "Please check this route"])

    def test_real_google_translator_handles_hindi_and_hinglish(self):
        samples = [
            "\u0906\u092a Avery \u0939\u0948\u0902 \u0914\u0930 context \u0938\u0941\u0930\u0915\u094d\u0937\u093f\u0924 \u0930\u0916\u094b\u0964",
            "AgentRouter \u0938\u093f\u0930\u094d\u092b Hindi block karta hai.",
            "\u0915\u0932 \u092e\u0941\u091d\u0947 result \u092c\u0924\u093e\u0928\u093e\u0964",
        ]
        output = asyncio.run(L._google_translate_batch(samples))
        self.assertEqual(len(output), len(samples))
        self.assertTrue(all(L.needs_translation(x) is False for x in output))


class RequestTranslationTests(unittest.TestCase):
    def run_translate(self, body, kind="anthropic"):
        fake = FakeTranslator()
        raw, changed = asyncio.run(L.translate_request(
            json.dumps(body, ensure_ascii=False).encode(), kind, translator=fake))
        return json.loads(raw), changed, fake.seen

    def test_responses_provider_executed_tools_are_dropped_not_fatal(self):
        # Codex always sends built-in `web_search` (provider-executed) plus a
        # `namespace` tool; these cannot be executed by an Anthropic-dialect
        # upstream, so format translation must DROP them and keep the function
        # tools instead of failing closed (which killed every Codex request).
        import importlib
        fmt = importlib.import_module("app.translate")
        body = {
            "model": "x",
            "input": [{"role": "user", "content": "hi"}],
            "tools": [
                {"type": "function", "name": "exec_command",
                 "description": "Run a command",
                 "parameters": {"type": "object", "properties": {}}},
                {"type": "web_search"},
                {"type": "namespace", "name": "multi_agent_v1"},
            ],
        }
        out = fmt.request_to("responses", "anthropic", body)
        names = [t.get("name") for t in out["tools"]]
        self.assertEqual(names, ["exec_command"])
        types = [t.get("type") for t in out["tools"]]
        self.assertNotIn("web_search", types)
        self.assertNotIn("namespace", types)

    def test_anthropic_translates_natural_language_but_preserves_protocol(self):
        body = {
            "model": "claude-opus-4-8",
            "system": "\u0906\u092a Avery \u0939\u0948\u0902. Keep API names exact.",
            "messages": [
                {"role": "user", "content": [
                    {"type": "text", "text": "\u092f\u0947 URL https://example.com \u0914\u0930 `max_tokens` \u092e\u0924 \u092c\u0926\u0932\u0928\u093e"},
                    {"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": "AAAA"}},
                ]},
                {"role": "assistant", "content": [
                    {"type": "text", "text": "\u0920\u0940\u0915 \u0939\u0948"},
                    {"type": "tool_use", "id": "toolu_exact", "name": "read_file", "input": {"path": "/tmp/\u0939\u093f\u0902\u0926\u0940.txt"}},
                ]},
                {"role": "user", "content": [
                    {"type": "tool_result", "tool_use_id": "toolu_exact", "content": "\u092b\u093e\u0907\u0932 \u0928\u0939\u0940\u0902 \u092e\u093f\u0932\u0940"}
                ]},
            ],
        }
        out, changed, seen = self.run_translate(body)
        self.assertTrue(changed)
        self.assertTrue(out["system"].startswith("EN<"))
        self.assertIn("https://example.com", out["messages"][0]["content"][0]["text"])
        self.assertIn("`max_tokens`", out["messages"][0]["content"][0]["text"])
        tool = out["messages"][1]["content"][1]
        self.assertEqual(tool["id"], "toolu_exact")
        self.assertEqual(tool["input"], {"path": "/tmp/\u0939\u093f\u0902\u0926\u0940.txt"})
        result = out["messages"][2]["content"][0]
        self.assertEqual(result["tool_use_id"], "toolu_exact")
        self.assertTrue(result["content"].startswith("EN<"))
        instructions = out["system"] if isinstance(out["system"], list) else [out["system"]]
        self.assertTrue(any("Respond in Hindi" in str(s) for s in instructions))

    def test_openai_preserves_tool_call_arguments_and_translates_tool_output(self):
        body = {"messages": [
            {"role": "system", "content": "\u0906\u092a Avery \u0939\u0948\u0902"},
            {"role": "user", "content": "kal mujhe bata dena"},
            {"role": "assistant", "content": "\u0915\u0930 \u0930\u0939\u0940 \u0939\u0942\u0901", "tool_calls": [{
                "id": "call_exact", "type": "function",
                "function": {"name": "search", "arguments": '{"q":"\u0939\u093f\u0902\u0926\u0940"}'},
            }]},
            {"role": "tool", "tool_call_id": "call_exact", "content": "\u0928\u0924\u0940\u091c\u093e \u092e\u093f\u0932\u093e"},
        ]}
        out, changed, _ = self.run_translate(body, "openai")
        self.assertTrue(changed)
        self.assertEqual(out["messages"][2]["tool_calls"][0]["id"], "call_exact")
        self.assertEqual(out["messages"][2]["tool_calls"][0]["function"]["arguments"], '{"q":"\u0939\u093f\u0902\u0926\u0940"}')
        self.assertTrue(out["messages"][3]["content"].startswith("EN<"))

    def test_english_only_body_is_byte_exact(self):
        raw = b'{"model":"x","messages":[{"role":"user","content":"hello world"}]}'
        fake = FakeTranslator()
        out, changed = asyncio.run(L.translate_request(raw, "anthropic", translator=fake))
        self.assertFalse(changed)
        self.assertEqual(out, raw)
        self.assertEqual(fake.seen, [])

    def test_default_path_batches_many_context_fields_into_one_call(self):
        body = {"system": "\u0906\u092a Avery \u0939\u0948\u0902", "messages": [
            {"role": "user", "content": f"\u092e\u0941\u091d\u0947 result \u092c\u0924\u093e\u0928\u093e {i}"} for i in range(20)
        ]}
        calls = []
        async def fake_details(parts, proxy_urls=None, source_languages=None):
            if source_languages:
                return [(part, language) for part, language in
                        zip(parts, source_languages)]
            calls.append(list(parts))
            return [("English " + str(i), "hi") for i, _ in enumerate(parts)]
        with patch.object(L, "_google_translate_details_batch", side_effect=fake_details):
            raw, changed = asyncio.run(L.translate_request(
                json.dumps(body, ensure_ascii=False).encode(), "anthropic"))
        self.assertTrue(changed)
        self.assertEqual(len(calls), 1)
        self.assertEqual(len(json.loads(raw)["messages"]), 20)

    def test_english_context_does_not_exhaust_translation_fragment_limit(self):
        # Real Hermes requests can contain more than 64 natural-language fields.
        # The collector must translate the complete bounded payload instead of
        # silently returning the original Hindi request unchanged.
        body = {"system": "English system context", "messages": [
            {"role": "user" if i % 2 == 0 else "assistant",
             "content": f"English context fragment {i}"}
            for i in range(70)
        ]}
        body["messages"].append({"role": "user", "content": "\u0928\u092e\u0938\u094d\u0924\u0947 Avery, result \u092c\u0924\u093e\u0913"})
        calls = []

        async def fake_details(parts, proxy_urls=None, source_languages=None):
            if source_languages:
                return [(part, language) for part, language in
                        zip(parts, source_languages)]
            calls.append(list(parts))
            return [("Hello Avery, tell me the result", "hi")
                    if "\u0928\u092e\u0938\u094d\u0924\u0947" in part else
                    (part, "en")
                    for part in parts]

        with patch.object(L, "_google_translate_details_batch", side_effect=fake_details):
            raw, changed = asyncio.run(L.translate_request(
                json.dumps(body, ensure_ascii=False).encode(), "anthropic"))
        self.assertTrue(changed)
        self.assertGreater(len(calls), 1)
        flattened = [part for wave in calls for part in wave]
        self.assertGreater(len(flattened), 64)
        self.assertIn("\u0928\u092e\u0938\u094d\u0924\u0947 Avery, result \u092c\u0924\u093e\u0913", flattened)
        self.assertEqual(json.loads(raw)["messages"][-1]["content"],
                         "Hello Avery, tell me the result")

    def test_payload_over_64k_is_chunked_without_hard_failure(self):
        hindi = ("\u092f\u0939 \u090f\u0915 \u0932\u0902\u092c\u093e \u0905\u0928\u0941\u0935\u093e\u0926 \u092a\u0930\u0940\u0915\u094d\u0937\u0923 \u0935\u093e\u0915\u094d\u092f \u0939\u0948\u0964 " * 2200).strip()
        self.assertGreater(len(hindi), 64_000)
        body = {"messages": [{"role": "user", "content": hindi}]}
        seen = []

        async def fake_details(parts, proxy_urls=None, source_languages=None):
            if source_languages:
                return [(part, language) for part, language in
                        zip(parts, source_languages)]
            seen.extend(parts)
            return [("translated:" + str(i), "hi") for i, _ in enumerate(parts)]

        with patch.object(L, "_google_translate_details_batch", side_effect=fake_details):
            report = asyncio.run(L.translate_request_report(
                json.dumps(body, ensure_ascii=False).encode(), "anthropic"))
        self.assertEqual(report.error, "")
        self.assertTrue(report.changed)
        self.assertGreater(len(seen), 16)
        self.assertNotIn("\u092f\u0939 \u090f\u0915 \u0932\u0902\u092c\u093e", report.body.decode())

    def test_default_batch_path_restores_protected_code_and_url(self):
        body = {"messages": [{"role": "user", "content":
            "\u092f\u0939 `API_KEY` \u0914\u0930 https://x.test/\u0939\u093f\u0902\u0926\u0940 \u092c\u093f\u0932\u094d\u0915\u0941\u0932 \u092e\u0924 \u092c\u0926\u0932\u0928\u093e"}]}
        async def fake_details(parts, proxy_urls=None, source_languages=None):
            if source_languages:
                return [(part, language) for part, language in
                        zip(parts, source_languages)]
            return [("Keep this exactly unchanged", "hi") for _ in parts]
        with patch.object(L, "_google_translate_details_batch", side_effect=fake_details):
            raw, changed = asyncio.run(L.translate_request(
                json.dumps(body, ensure_ascii=False).encode(), "anthropic"))
        self.assertTrue(changed)
        text = json.loads(raw)["messages"][0]["content"]
        self.assertIn("`API_KEY`", text)
        self.assertIn("https://x.test/\u0939\u093f\u0902\u0926\u0940", text)

    def test_translation_failure_returns_original_bytes(self):
        body = {"messages": [{"role": "user", "content": "\u092e\u0941\u091d\u0947 result \u092c\u0924\u093e\u0928\u093e"}]}
        raw = json.dumps(body, ensure_ascii=False).encode()
        async def failed_details(parts, proxy_urls=None, source_languages=None):
            raise RuntimeError("translator unavailable")
        with patch.object(L, "_google_translate_details_batch", side_effect=failed_details):
            out, changed = asyncio.run(L.translate_request(raw, "anthropic"))
        self.assertFalse(changed)
        self.assertEqual(out, raw)

    def test_incomplete_translation_batch_returns_original_bytes(self):
        body = {"messages": [
            {"role": "user", "content": "\u092e\u0941\u091d\u0947 result \u092c\u0924\u093e\u0928\u093e"},
            {"role": "assistant", "content": "\u0920\u0940\u0915 \u0939\u0948"},
        ]}
        raw = json.dumps(body, ensure_ascii=False).encode()

        async def incomplete_details(parts, proxy_urls=None, source_languages=None):
            self.assertEqual(len(parts), 2)
            return [("Tell me the result", "hi")]

        with patch.object(L, "_google_translate_details_batch", side_effect=incomplete_details):
            out, changed = asyncio.run(L.translate_request(raw, "anthropic"))
        self.assertFalse(changed)
        self.assertEqual(out, raw)

    def test_cross_wave_result_count_mismatch_fails_atomically(self):
        body = {"messages": [{
            "role": "user", "content": f"\u0935\u093f\u0938\u094d\u0924\u0943\u0924 \u0905\u0928\u0941\u0930\u094b\u0927 {index}"
        } for index in range(49)]}
        raw = json.dumps(body, ensure_ascii=False).encode()
        calls = []

        async def mismatched_details(parts, proxy_urls=None, source_languages=None):
            calls.append(list(parts))
            results = [("English result", "hi") for _ in parts]
            return results[:-1] if len(calls) == 2 else results

        with patch.object(L, "_WAVE_CHUNK_LIMIT", 25), \
             patch.object(L, "_google_translate_details_batch",
                          side_effect=mismatched_details):
            report = asyncio.run(L.translate_request_report(raw, "anthropic"))
        self.assertEqual(len(calls), 2)
        self.assertFalse(report.changed)
        self.assertEqual(report.body, raw)
        self.assertIn("length mismatch", report.error)

    def test_unchanged_translation_result_fails_atomically(self):
        body = {"messages": [{"role": "user", "content": "\u0928\u092e\u0938\u094d\u0924\u0947"}]}
        raw = json.dumps(body, ensure_ascii=False).encode()

        async def unchanged_details(parts, proxy_urls=None, source_languages=None):
            return [(part, "hi") for part in parts]

        with patch.object(L, "_google_translate_details_batch",
                          side_effect=unchanged_details):
            report = asyncio.run(L.translate_request_report(raw, "anthropic"))
        self.assertFalse(report.changed)
        self.assertEqual(report.body, raw)
        self.assertIn("not English", report.error)

    def test_partially_non_english_translation_result_fails_atomically(self):
        body = {"messages": [{
            "role": "user", "content": "\u0915\u0943\u092a\u092f\u093e \u092f\u0939 \u0905\u0928\u0941\u0930\u094b\u0927 \u091c\u093e\u0901\u091a\u0947\u0902"
        }]}
        raw = json.dumps(body, ensure_ascii=False).encode()

        async def partial_details(parts, proxy_urls=None, source_languages=None):
            return [("Please check \u092f\u0939 \u0905\u0928\u0941\u0930\u094b\u0927", "hi") for _ in parts]

        with patch.object(L, "_google_translate_details_batch",
                          side_effect=partial_details):
            report = asyncio.run(L.translate_request_report(raw, "anthropic"))
        self.assertFalse(report.changed)
        self.assertEqual(report.body, raw)
        self.assertIn("not English", report.error)

    def test_large_translation_validation_scans_full_result_atomically(self):
        source = "\u0915\u0943\u092a\u092f\u093e \u092a\u0930\u093f\u0923\u093e\u092e \u092c\u0924\u093e\u090f\u0902"
        body = {"messages": [{"role": "user", "content": source}]}
        raw = json.dumps(body, ensure_ascii=False).encode()
        residual = "\u0939\u093f\u0902\u0926\u0940"
        translated = "E" * 3000 + residual + "E" * 5013
        self.assertGreater(len(translated), L._DETECTION_SAMPLE_SIZE)
        self.assertNotIn(residual, L._detection_sample(translated))

        async def hidden_residual_details(parts, proxy_urls=None, source_languages=None):
            return [(translated, "hi") for _ in parts]

        with patch.object(L, "_google_translate_details_batch",
                          side_effect=hidden_residual_details):
            report = asyncio.run(L.translate_request_report(raw, "anthropic"))
        self.assertFalse(report.changed)
        self.assertEqual(report.body, raw)
        self.assertIn("not English", report.error)

    def test_source_residuals_after_char_7000_fail_atomically(self):
        cases = (
            ("de", "Bitte pr\u00fcfe diese Route und sage Danke", "\uff24\uff21\uff2e\uff2b\uff25"),
            ("fr", "Veuillez v\u00e9rifier cette route et dire merci", "merci"),
            ("sw", "Tafadhali angalia njia hii", "tafadhali"),
            ("hi", "kal mujhe result bata dena", "mujhe"),
            ("es", "Por favor revisa esta ruta y di gracias", "gracias"),
        )
        base = ("This is valid English output. " * 400)[:7740].rstrip()
        prefix = base + (" " * (7741 - len(base)))
        for language, source, residual in cases:
            with self.subTest(language=language, residual=residual):
                raw = json.dumps(
                    {"messages": [{"role": "user", "content": source}]},
                    ensure_ascii=False,
                ).encode()
                translated = prefix + residual + " Final English sentence."
                self.assertEqual(translated.index(residual), 7741)
                self.assertGreater(len(translated), L._DETECTION_SAMPLE_SIZE)

                async def hidden_residual_details(parts, proxy_urls=None,
                                                  source_languages=None):
                    if source_languages:
                        normalized_residual = unicodedata.normalize(
                            "NFKC", residual).casefold()
                        replacements = {
                            "de": "thank you", "fr": "thank you",
                            "sw": "please", "hi": "me", "es": "thank you",
                        }
                        converted = []
                        for part in parts:
                            normalized_part = unicodedata.normalize("NFKC", part)
                            converted.append((re.sub(
                                re.escape(normalized_residual),
                                replacements[language], normalized_part,
                                flags=re.IGNORECASE), language))
                        return converted
                    return [(translated, language) for _ in parts]

                with patch.object(L, "_google_translate_details_batch",
                                  side_effect=hidden_residual_details):
                    report = asyncio.run(
                        L.translate_request_report(raw, "anthropic"))
                self.assertFalse(report.changed)
                self.assertEqual(report.body, raw)
                self.assertIn("not English", report.error)

    def test_paraphrased_latin_residuals_after_char_7000_fail_atomically(self):
        cases = (
            ("de", "Bitte pr\u00fcfe diese Route", "danke", "thank you"),
            ("fr", "Veuillez v\u00e9rifier cette route", "merci", "THANK YOU"),
            ("es", "Por favor revisa esta ruta", "gracias", "thank you"),
            ("hi", "kal result bata dena", "mujhe", "me"),
        )
        base = ("This is valid English output. " * 400)[:7740].rstrip()
        prefix = base + (" " * (7741 - len(base)))
        for language, source, residual, forced_word in cases:
            with self.subTest(language=language, residual=residual):
                raw = json.dumps(
                    {"messages": [{"role": "user", "content": source}]},
                    ensure_ascii=False,
                ).encode()
                translated = "Please inspect this route. " + prefix + residual
                self.assertGreater(translated.index(residual), 7000)
                self.assertNotIn(
                    residual, {token.casefold() for token in L._alphabetic_runs(source)})
                calls = []

                async def hidden_residual_details(parts, proxy_urls=None,
                                                  source_languages=None):
                    calls.append((list(parts), source_languages))
                    if source_languages:
                        return [(part.replace(residual, forced_word), language)
                                for part in parts]
                    return [(translated, language) for _ in parts]

                with patch.object(L, "_google_translate_details_batch",
                                  side_effect=hidden_residual_details):
                    report = asyncio.run(
                        L.translate_request_report(raw, "anthropic"))
                self.assertFalse(report.changed)
                self.assertEqual(report.body, raw)
                self.assertIn("not English", report.error)
                forced_calls = [call for call in calls if call[1]]
                if not forced_calls:
                    self.assertIn(
                        residual,
                        {token.casefold() for token in
                         L._alphabetic_runs(translated)},
                    )
                else:
                    self.assertTrue(all(item == language
                                        for item in forced_calls[0][1]))
                    self.assertTrue(any(residual in part
                                        for part in forced_calls[0][0]))

    def test_forced_source_validation_accepts_technical_english_and_places(self):
        cases = (
            ("de", "Bitte pr\u00fcfe diese Route", "Berlin and Munich"),
            ("fr", "Veuillez v\u00e9rifier cette route", "Paris and Lyon"),
            ("es", "Por favor revisa esta ruta", "Madrid and Toledo"),
            ("hi", "kal result bata dena", "Delhi and Mumbai"),
        )
        for language, source, places in cases:
            with self.subTest(language=language):
                raw = json.dumps(
                    {"messages": [{"role": "user", "content": source}]},
                    ensure_ascii=False,
                ).encode()
                translated = (
                    "Use Linux, Python, Docker, Redis, and GraphQL in " + places + "."
                )
                calls = []

                async def technical_details(parts, proxy_urls=None,
                                            source_languages=None):
                    calls.append((list(parts), source_languages))
                    if source_languages:
                        return [(part, language) for part in parts]
                    return [(translated, language) for _ in parts]

                with patch.object(L, "_google_translate_details_batch",
                                  side_effect=technical_details):
                    report = asyncio.run(
                        L.translate_request_report(raw, "anthropic"))
                self.assertTrue(report.changed)
                self.assertEqual(report.error, "")
                self.assertEqual(
                    json.loads(report.body)["messages"][0]["content"], translated)
                self.assertTrue(any(source_languages == [language]
                                    for _parts, source_languages in calls))

    def test_missing_or_english_source_metadata_fails_atomically(self):
        source = "Bitte pr\u00fcfe diese Route"
        translated = "Please inspect this route; danke"
        raw = json.dumps({"messages": [{"role": "user", "content": source}]}, ensure_ascii=False).encode()
        for metadata in ("", "en"):
            with self.subTest(metadata=metadata):
                async def bad_metadata(parts, proxy_urls=None, source_languages=None):
                    return [(translated, metadata) for _ in parts]
                with patch.object(L, "_google_translate_details_batch", side_effect=bad_metadata):
                    report = asyncio.run(L.translate_request_report(raw, "anthropic"))
                self.assertFalse(report.changed)
                self.assertEqual(report.body, raw)
                self.assertIn("invalid source-language metadata", report.error)

    def test_forced_source_typeerror_fails_atomically(self):
        source = "Bitte pr\u00fcfe diese Route"
        translated = "Please inspect this route; danke"
        raw = json.dumps({"messages": [{"role": "user", "content": source}]}, ensure_ascii=False).encode()
        async def typeerror_details(parts, proxy_urls=None, source_languages=None):
            if source_languages:
                raise TypeError("source_languages validator exploded")
            return [(translated, "de") for _ in parts]
        with patch.object(L, "_google_translate_details_batch", side_effect=typeerror_details):
            report = asyncio.run(L.translate_request_report(raw, "anthropic"))
        self.assertFalse(report.changed)
        self.assertEqual(report.body, raw)
        self.assertIn("TypeError", report.error)

    def test_contextual_validation_accepts_names_cognates_and_embedded_english(self):
        cases = (
            ("de", "Bitte pr\u00fcfe Berlin Docker und Redis", "Please check Berlin Docker and Redis."),
            ("fr", "Ce point important concerne Paris", "This important point concerns Paris."),
            ("sw", "Tafadhali angalia Nairobi routing", "Please check Nairobi routing."),
            ("hi", "GitHub check karke batao", "Check GitHub and tell me."),
            ("es", "Revisa Madrid y GraphQL", "Check Madrid and GraphQL."),
        )
        for language, source, translated in cases:
            with self.subTest(language=language):
                raw = json.dumps({"messages": [{"role": "user", "content": source}]}, ensure_ascii=False).encode()
                async def contextual_details(parts, proxy_urls=None, source_languages=None):
                    if source_languages:
                        return [(part, language) for part in parts]
                    return [(translated, language) for _ in parts]
                with patch.object(L, "_google_translate_details_batch", side_effect=contextual_details):
                    report = asyncio.run(L.translate_request_report(raw, "anthropic"))
                self.assertTrue(report.changed)
                self.assertEqual(report.error, "")
                self.assertEqual(json.loads(report.body)["messages"][0]["content"], translated)

    def test_source_aware_validation_accepts_mixed_source_technical_terms(self):
        cases = (
            (
                "de",
                "Bitte pr\u00fcfe API JSON und model Claude-Opus-5",
                "Please check API JSON and model Claude-Opus-5.",
            ),
            (
                "fr",
                "Veuillez v\u00e9rifier PostgreSQL endpoint et HTTP protocol",
                "Please verify the PostgreSQL endpoint and HTTP protocol.",
            ),
            (
                "sw",
                "Tafadhali angalia Kubernetes proxy routing",
                "Please check Kubernetes proxy routing.",
            ),
        )
        for language, source, output in cases:
            with self.subTest(language=language):
                raw = json.dumps(
                    {"messages": [{"role": "user", "content": source}]},
                    ensure_ascii=False,
                ).encode()

                async def technical_details(parts, proxy_urls=None,
                                            source_languages=None):
                    if source_languages:
                        return [(part, language) for part in parts]
                    return [(output, language) for _ in parts]

                with patch.object(L, "_google_translate_details_batch",
                                  side_effect=technical_details):
                    report = asyncio.run(
                        L.translate_request_report(raw, "anthropic"))
                self.assertTrue(report.changed)
                self.assertEqual(report.error, "")
                self.assertEqual(
                    json.loads(report.body)["messages"][0]["content"], output)

    def test_residual_in_protected_spans_remains_byte_exact(self):
        source = "Bitte pr\u00fcfe https://example.test/danke und `danke`"
        raw = json.dumps(
            {"messages": [{"role": "user", "content": source}]},
            ensure_ascii=False,
        ).encode()

        async def technical_details(parts, proxy_urls=None,
                                    source_languages=None):
            if source_languages:
                return [(part, "de") for part in parts]
            self.assertEqual(parts, ["Bitte pr\u00fcfe", "und"])
            return [("Please check", "de"), ("and", "de")]

        with patch.object(L, "_google_translate_details_batch",
                          side_effect=technical_details):
            report = asyncio.run(L.translate_request_report(raw, "anthropic"))
        self.assertTrue(report.changed)
        self.assertEqual(report.error, "")
        output = json.loads(report.body)["messages"][0]["content"]
        self.assertIn("https://example.test/danke", output)
        self.assertIn("`danke`", output)

    def test_marker_shaped_text_in_protected_fields_is_byte_exact(self):
        marker = "<<<CIEL_XLATE_00000000>>>"
        body = {"messages": [{"role": "user", "content": "\u0907\u0938\u0947 \u092a\u0922\u093c\u094b `" + marker + "`"},
                             {"role": "assistant", "content": "\u0920\u0940\u0915 \u0939\u0948", "tool_calls": [{
                                 "id": marker, "type": "function",
                                 "function": {"name": "x", "arguments": json.dumps({"v": marker})},
                             }]}]}
        async def fake_details(parts, proxy_urls=None, source_languages=None):
            if source_languages:
                return [(part, language) for part, language in
                        zip(parts, source_languages)]
            return [("English", "hi") for _ in parts]
        with patch.object(L, "_google_translate_details_batch", side_effect=fake_details):
            raw, changed = asyncio.run(L.translate_request(
                json.dumps(body, ensure_ascii=False).encode(), "openai"))
        self.assertTrue(changed)
        out = json.loads(raw)
        user = next(m for m in out["messages"] if m.get("role") == "user")
        assistant = next(m for m in out["messages"] if m.get("role") == "assistant")
        self.assertIn("`" + marker + "`", user["content"])
        call = assistant["tool_calls"][0]
        self.assertEqual(call["id"], marker)
        self.assertEqual(json.loads(call["function"]["arguments"])["v"], marker)

    def test_absent_tools_field_stays_absent(self):
        body = {"messages": [{"role": "user", "content": "\u8bf7\u68c0\u67e5\u8fd9\u4e2a\u8def\u7531"}]}
        out, changed, _ = self.run_translate(body)
        self.assertTrue(changed)
        self.assertNotIn("tools", out)

    def test_unmatched_braces_do_not_cause_quadratic_scan(self):
        import time
        text = "{" * 10_000 + " \u092e\u0941\u091d\u0947 \u092c\u0924\u093e\u0913"
        started = time.monotonic()
        L._protected_ranges(text)
        self.assertLess(time.monotonic() - started, 0.5)

    def test_developer_input_text_and_nested_schema_descriptions_translate(self):
        body = {
            "messages": [
                {"role": "developer", "content": "\u0906\u092a \u0928\u093f\u092f\u092e \u0927\u094d\u092f\u093e\u0928 \u0938\u0947 \u092e\u093e\u0928\u0947\u0902"},
                {"role": "user", "content": [{"type": "input_text", "text": "\u8bf7\u68c0\u67e5\u8fd9\u4e2a\u8def\u7531"}]},
            ],
            "tools": [{"type": "function", "function": {
                "name": "check", "description": "\u092e\u093e\u0930\u094d\u0917 \u091c\u093e\u0902\u091a\u0947\u0902",
                "parameters": {"type": "object", "properties": {
                    "path": {"type": "string", "description": "\u091c\u093e\u0902\u091a\u0928\u0947 \u0935\u093e\u0932\u093e \u092e\u093e\u0930\u094d\u0917"}
                }},
            }}],
        }
        out, changed, _ = self.run_translate(body, "openai")
        self.assertTrue(changed)
        developer = next(m for m in out["messages"] if m.get("role") == "developer")
        user = next(m for m in out["messages"] if m.get("role") == "user")
        self.assertTrue(developer["content"].startswith("EN<"))
        self.assertTrue(user["content"][0]["text"].startswith("EN<"))
        schema = out["tools"][0]["function"]["parameters"]
        self.assertTrue(schema["properties"]["path"]["description"].startswith("EN<"))
        self.assertEqual(schema["properties"]["path"]["type"], "string")

    def test_nested_schema_default_payload_is_never_translated(self):
        default_payload = {
            "description": "\u0907\u0938\u0947 \u091c\u0938 \u0915\u093e \u0924\u0938 \u0930\u0916\u0947\u0902",
            "nested": {"title": "\u8bf7\u52ff\u7ffb\u8bd1", "value": "\u0928\u092e\u0938\u094d\u0924\u0947"},
        }
        body = {
            "messages": [{"role": "user", "content": "\u092e\u093e\u0930\u094d\u0917 \u091c\u093e\u0902\u091a\u0947\u0902"}],
            "tools": [{"type": "function", "function": {
                "name": "check",
                "parameters": {"type": "object", "properties": {
                    "options": {
                        "type": "object",
                        "description": "\u0935\u093f\u0915\u0932\u094d\u092a \u092c\u0924\u093e\u090f\u0902",
                        "default": default_payload,
                        "examples": [{"description": "\u8bf7\u52ff\u7ffb\u8bd1"}],
                        "const": {"title": "\u0928 \u092c\u0926\u0932\u0947\u0902"},
                        "enum": [{"description": "\u092e\u0924 \u092c\u0926\u0932\u094b"}],
                    }
                }},
            }}],
        }
        out, changed, seen = self.run_translate(body, "openai")
        self.assertTrue(changed)
        options = out["tools"][0]["function"]["parameters"]["properties"]["options"]
        self.assertTrue(options["description"].startswith("EN<"))
        self.assertEqual(options["default"], default_payload)
        self.assertEqual(options["examples"], [{"description": "\u8bf7\u52ff\u7ffb\u8bd1"}])
        self.assertEqual(options["const"], {"title": "\u0928 \u092c\u0926\u0932\u0947\u0902"})
        self.assertEqual(options["enum"], [{"description": "\u092e\u0924 \u092c\u0926\u0932\u094b"}])
        sent = "\n".join(seen)
        for protected in ("\u0907\u0938\u0947 \u091c\u0938 \u0915\u093e \u0924\u0938 \u0930\u0916\u0947\u0902", "\u8bf7\u52ff\u7ffb\u8bd1", "\u0928 \u092c\u0926\u0932\u0947\u0902", "\u092e\u0924 \u092c\u0926\u0932\u094b"):
            self.assertNotIn(protected, sent)

    def test_code_fences_inline_code_urls_and_json_are_never_sent_to_translator(self):
        body = {"messages": [{"role": "user", "content":
            "\u092f\u0939 \u0926\u0947\u0916\u094b ```python\nprint('\u0928\u092e\u0938\u094d\u0924\u0947')\n``` \u0914\u0930 `API_KEY` https://x.test/p?q=\u0939\u093f\u0902\u0926\u0940 \u0914\u0930 {\"name\":\"\u0939\u093f\u0902\u0926\u0940\"}"}]}
        out, changed, seen = self.run_translate(body)
        self.assertTrue(changed)
        sent = "\n".join(seen)
        self.assertNotIn("print('\u0928\u092e\u0938\u094d\u0924\u0947')", sent)
        self.assertNotIn("API_KEY", sent)
        self.assertNotIn("https://x.test", sent)
        self.assertNotIn('{"name":"\u0939\u093f\u0902\u0926\u0940"}', sent)
        text = out["messages"][0]["content"]
        self.assertIn("```python\nprint('\u0928\u092e\u0938\u094d\u0924\u0947')\n```", text)
        self.assertIn("`API_KEY`", text)
        self.assertIn("https://x.test/p?q=\u0939\u093f\u0902\u0926\u0940", text)
        self.assertIn('{"name":"\u0939\u093f\u0902\u0926\u0940"}', text)

    def test_parenthesized_url_is_byte_exact_and_never_translated(self):
        url = "https://x.test/\u092e\u093e\u0930\u094d\u0917(\u0939\u093f\u0902\u0926\u0940)"
        body = {"messages": [{"role": "user", "content": f"\u092f\u0939 URL {url} \u092e\u0924 \u092c\u0926\u0932\u0928\u093e"}]}
        out, changed, seen = self.run_translate(body)
        self.assertTrue(changed)
        self.assertIn(url, out["messages"][0]["content"])
        self.assertNotIn("(\u0939\u093f\u0902\u0926\u0940)", "\n".join(seen))

    def test_balanced_parenthesized_url_stops_before_trailing_prose(self):
        url = "https://x.test/\u092e\u093e\u0930\u094d\u0917(\u0939\u093f\u0902\u0926\u0940)"
        body = {"messages": [{"role": "user", "content": f"\u092f\u0939 URL {url},\u092b\u093f\u0930 \u0907\u0938\u0947 \u092c\u0926\u0932\u094b"}]}
        out, changed, seen = self.run_translate(body)
        self.assertTrue(changed)
        self.assertIn(url, out["messages"][0]["content"])
        sent = "\n".join(seen)
        self.assertNotIn("(\u0939\u093f\u0902\u0926\u0940)", sent)
        self.assertIn("\u0907\u0938\u0947 \u092c\u0926\u0932\u094b", sent)

    def test_payload_strictly_over_four_million_realistic_hindi_hinglish(self):
        paragraphs = [
            "\u0906\u091c gateway \u0915\u0940 request pipeline \u0915\u093e \u0935\u093f\u0938\u094d\u0924\u0943\u0924 \u092a\u0930\u0940\u0915\u094d\u0937\u0923 \u0915\u0930\u0928\u093e \u0939\u0948 \u0924\u093e\u0915\u093f \u0939\u0930 \u0938\u0902\u0926\u0947\u0936 \u0938\u0941\u0930\u0915\u094d\u0937\u093f\u0924 \u0924\u0930\u0940\u0915\u0947 \u0938\u0947 English \u092e\u0947\u0902 \u092c\u0926\u0932\u0947 \u0914\u0930 \u0915\u094b\u0908 \u0909\u092a\u092f\u094b\u0917\u0940 \u0938\u0902\u0926\u0930\u094d\u092d \u0928 \u091b\u0942\u091f\u0947\u0964 ",
            "\u0915\u0943\u092a\u092f\u093e routing \u0915\u0940 \u092a\u0942\u0930\u0940 \u0938\u094d\u0925\u093f\u0924\u093f \u0938\u092e\u091d\u093e\u0915\u0930 \u092c\u0924\u093e\u0913, lekin model name, tool id, arguments aur configuration values bilkul mat badalna\u0964 ",
            "\u091c\u092c upstream \u0909\u092a\u0932\u092c\u094d\u0927 \u0928 \u0939\u094b \u0924\u092c \u0938\u0939\u0940 \u0915\u093e\u0930\u0923 log \u0915\u0930\u0928\u093e \u0914\u0930 \u0938\u093e\u092b \u092c\u0924\u093e\u0928\u093e \u0915\u093f request \u0906\u0917\u0947 \u092d\u0947\u091c\u0940 \u0917\u0908 \u0925\u0940 \u092f\u093e \u092a\u0939\u0932\u0947 \u0939\u0940 \u0930\u094b\u0915 \u0926\u0940 \u0917\u0908 \u0925\u0940\u0964 ",
            "\u0932\u0902\u092c\u0940 \u092c\u093e\u0924\u091a\u0940\u0924 \u092e\u0947\u0902 bounded waves \u0915\u093e \u0909\u092a\u092f\u094b\u0917 \u0915\u0930\u094b \u0924\u093e\u0915\u093f memory \u0928\u093f\u092f\u0902\u0924\u094d\u0930\u093f\u0924 \u0930\u0939\u0947 \u0914\u0930 \u0939\u0930 paragraph \u0915\u093e \u0915\u094d\u0930\u092e \u0909\u0938\u0940 \u0924\u0930\u0939 \u092c\u0928\u093e \u0930\u0939\u0947\u0964 ",
            "Code fence, inline command, URL \u0914\u0930 JSON \u0909\u0926\u093e\u0939\u0930\u0923 \u091c\u0938 \u0915\u0947 \u0924\u0938 \u0930\u0939\u0928\u0947 \u091a\u093e\u0939\u093f\u090f \u0915\u094d\u092f\u094b\u0902\u0915\u093f \u0907\u0928\u0915\u093e \u090f\u0915 byte \u092c\u0926\u0932\u0928\u093e \u092d\u0940 integration \u0915\u094b \u0924\u094b\u0921\u093c \u0938\u0915\u0924\u093e \u0939\u0948\u0964 ",
        ]
        prose = ""
        index = 0
        while len(prose) <= 4_000_000:
            prose += f"\u0905\u0928\u0941\u091a\u094d\u091b\u0947\u0926 {index}: {paragraphs[index % len(paragraphs)]}"
            index += 1
        protected = (
            "\n```python\nMODEL = 'claude-opus-4-8'\nprint(MODEL)\n```\n"
            "`max_tokens` https://example.test/\u092e\u093e\u0930\u094d\u0917?q=\u0939\u093f\u0902\u0926\u0940 "
            '{"model":"claude-opus-4-8","tool_id":"toolu_exact","text":"\u0928\u092e\u0938\u094d\u0924\u0947"}'
        )
        content = prose + protected
        body = {"model": "claude-opus-4-8", "messages": [{
            "role": "user", "content": content,
        }]}
        calls = []

        async def deterministic_details(parts, proxy_urls=None, source_languages=None):
            if source_languages:
                return [(part, language) for part, language in
                        zip(parts, source_languages)]
            calls.append(list(parts))
            return [("English translated paragraph. ", "hi") for _ in parts]

        with patch.object(L, "_google_translate_details_batch",
                          side_effect=deterministic_details):
            report = asyncio.run(L.translate_request_report(
                json.dumps(body, ensure_ascii=False).encode(), "anthropic"))
        self.assertGreater(len(content), 4_000_000)
        self.assertEqual(report.error, "")
        self.assertTrue(report.changed)
        self.assertGreater(sum(len(wave) for wave in calls), 1000)
        self.assertTrue(all(len(wave) <= L._WAVE_CHUNK_LIMIT for wave in calls))
        out = json.loads(report.body)
        translated = out["messages"][0]["content"]
        self.assertIn(protected, translated)
        self.assertEqual(out["model"], "claude-opus-4-8")
        self.assertNotIn("\u0906\u091c gateway", translated)

    def test_translation_route_fallback_uses_next_backend_and_logs_causes(self):
        class FakeResponse:
            def __init__(self, ok):
                self.ok = ok

            def raise_for_status(self):
                if not self.ok:
                    raise RuntimeError("primary backend unavailable")

            def json(self):
                return [[["Hello", None, None, None]], None, "hi"]

        called = []

        class FakeClient:
            async def __aenter__(self): return self
            async def __aexit__(self, *args): return False
            async def post(self, url, **_kwargs):
                called.append(url)
                return FakeResponse(url == L._TRANSLATION_BACKENDS[1])

        with patch.object(L.httpx, "AsyncClient", return_value=FakeClient()):
            result = asyncio.run(L._google_translate_details_batch(["\u0928\u092e\u0938\u094d\u0924\u0947"]))
        self.assertEqual(result, [("Hello", "hi")])
        self.assertEqual(called, list(L._TRANSLATION_BACKENDS))

    def test_slow_proxy_times_out_per_route_then_direct_succeeds(self):
        class FakeResponse:
            def raise_for_status(self):
                return None

            def json(self):
                return [[["Hello", None, None, None]], None, "hi"]

        called = []

        class FakeClient:
            def __init__(self, proxy=None, **_kwargs):
                self.proxy = proxy

            async def __aenter__(self): return self
            async def __aexit__(self, *args): return False

            async def post(self, url, **_kwargs):
                called.append((self.proxy, url))
                if self.proxy:
                    await asyncio.Event().wait()
                return FakeResponse()

        with patch.object(L, "_ROUTE_TIMEOUT_SECONDS", 0.02), \
             patch.object(L.httpx, "AsyncClient", side_effect=FakeClient):
            result = asyncio.run(L._google_translate_details_batch(
                ["\u0928\u092e\u0938\u094d\u0924\u0947"], proxy_urls=["http://dead-proxy"]))
        self.assertEqual(result, [("Hello", "hi")])
        self.assertEqual(called, [
            ("http://dead-proxy", L._TRANSLATION_BACKENDS[0]),
            ("http://dead-proxy", L._TRANSLATION_BACKENDS[1]),
            (None, L._TRANSLATION_BACKENDS[0]),
        ])

    def test_all_translation_route_failures_include_every_exact_cause(self):
        class FakeClient:
            def __init__(self, proxy=None, **_kwargs):
                self.proxy = proxy

            async def __aenter__(self): return self
            async def __aexit__(self, *args): return False
            async def post(self, url, **_kwargs):
                raise RuntimeError(
                    f"blocked proxy={self.proxy or 'direct'} backend={url}")

        with patch.object(L.httpx, "AsyncClient", side_effect=FakeClient):
            with self.assertRaises(RuntimeError) as raised:
                asyncio.run(L._google_translate_details_batch(
                    ["\u0928\u092e\u0938\u094d\u0924\u0947"], proxy_urls=["http://proxy-one"]))
        detail = str(raised.exception)
        for backend in L._TRANSLATION_BACKENDS:
            self.assertIn(backend, detail)
        self.assertIn("proxy=http://proxy-one", detail)
        self.assertIn("proxy=direct", detail)
        self.assertIn("RuntimeError", detail)
        expected_routes = (
            ("http://proxy-one", L._TRANSLATION_BACKENDS[0]),
            ("http://proxy-one", L._TRANSLATION_BACKENDS[1]),
            ("direct", L._TRANSLATION_BACKENDS[0]),
            ("direct", L._TRANSLATION_BACKENDS[1]),
        )
        for proxy, backend in expected_routes:
            self.assertIn(
                f"backend={backend} proxy={proxy}: RuntimeError: "
                f"blocked proxy={proxy} backend={backend}",
                detail,
            )

    def test_preserves_spacing_around_protected_spans(self):
        body = {"messages": [{"role": "user", "content":
            "API key \u092e\u0924 \u092c\u0926\u0932\u0928\u093e\u0964 `max_tokens` same \u0930\u0916\u094b\u0964"}]}
        out, changed, _ = self.run_translate(body)
        self.assertTrue(changed)
        text = out["messages"][0]["content"]
        self.assertRegex(text, r">\s+`max_tokens`\s+EN<")


if __name__ == "__main__":
    unittest.main(verbosity=2)
