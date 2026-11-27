"""Proxy safety, transactional SSE failover and opt-in Webshare regressions."""

import asyncio
import gzip
import importlib.util
import json
import os
import re
import shutil
import sqlite3
import subprocess
import tempfile
import time
import unittest
from contextlib import nullcontext
from pathlib import Path
from unittest.mock import AsyncMock, Mock, patch

import httpx
from starlette.requests import Request

from app import db, forwarder as F, main as M, webshare
from app.log_safety import sanitize_log_text
from app.proxy_urls import ProxyConfigurationError, normalize_candidates, validate_proxy_url
from app.stream_guard import SSEMonitor, UpstreamStreamError, buffer_sse


REPO = Path(__file__).resolve().parent
TEST_KEY = "sk-" + "unit-key-that-must-be-redacted"
TEST_BEARER = "unit-bearer-" + "private-value"
TEST_USER = "unit-proxy-" + "user"
TEST_PASSWORD = "unit-proxy-" + "password"
TEST_PROXY = "http://" + TEST_USER + ":" + TEST_PASSWORD + "@203.0.113.10:8080"


def frame(event, obj):
    prefix = ("event: " + event + "\n") if event else ""
    return (prefix + "data: " + json.dumps(obj, ensure_ascii=True) + "\n\n").encode()


def responses_ok(response_id="resp_good", text="Hello"):
    return b"".join([
        frame("response.created", {"type": "response.created", "sequence_number": 0,
              "response": {"id": response_id, "status": "in_progress", "output": []}}),
        frame("response.output_text.delta", {"type": "response.output_text.delta",
              "sequence_number": 1, "item_id": "msg_good", "output_index": 0,
              "content_index": 0, "delta": text}),
        frame("response.completed", {"type": "response.completed", "sequence_number": 2,
              "response": {"id": response_id, "object": "response", "status": "completed",
                           "output": [], "usage": {"input_tokens": 3, "output_tokens": 2}}}),
    ])


def chat_ok():
    return b"".join([
        frame("", {"id": "chat_good", "choices": [{"index": 0, "delta": {"content": "Hello"},
                                                       "finish_reason": None}]}),
        frame("", {"id": "chat_good", "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}],
                   "usage": {"prompt_tokens": 3, "completion_tokens": 2}}),
        b"data: [DONE]\n\n",
    ])


def exit_candidate(number, status="ok"):
    return {"id": number, "url": "http://203.0.113." + str(number) + ":8080",
            "provider": "webshare", "label": "Webshare", "enabled": 1, "status": status,
            "exit_ip": "203.0.113." + str(number)}


def seed_webshare_inventory(test, tgt, *numbers):
    connection = sqlite3.connect(":memory:")
    connection.row_factory = sqlite3.Row
    db._init(connection)
    test.addCleanup(connection.close)
    test.enterContext(patch.object(db, "_conn", connection))
    test.enterContext(patch.object(webshare, "_transport_health", {}))
    test.enterContext(patch.object(webshare, "_inventory_verified_at", {}))
    test.enterContext(patch.object(webshare, "_inventory_retry_after_failure", {}))
    account = webshare.key_fingerprint(tgt["webshare_api_key"])
    db.upsert_webshare_inventory([exit_candidate(number) for number in numbers], account)
    return account


class ProxyValidationTests(unittest.TestCase):
    def test_invalid_values_never_reach_transport(self):
        invalid = [TEST_KEY, "proxy.example:80", "ftp://proxy.example:80", "socks4://proxy.example:80",
                   "http://", "http://proxy.example:0", "http://proxy.example:70000",
                   "http://proxy.example:abc", "http://proxy.example:80/path", "http://bad host:80",
                   "http://proxy.example:80?secret=value", None, {"api_key": TEST_KEY}]
        for value in invalid:
            with self.subTest(value_type=type(value).__name__), patch.object(F.httpx, "AsyncHTTPTransport") as transport:
                with self.assertRaises(ProxyConfigurationError) as raised:
                    F._build_client([{"id": 1, "url": value}], httpx.Timeout(1))
                transport.assert_not_called()
                self.assertNotIn(TEST_KEY, str(raised.exception))

    def test_allowed_schemes_and_ipv6(self):
        for scheme in ("http", "https", "socks5", "socks5h"):
            self.assertEqual(validate_proxy_url(scheme + "://proxy.example:8080"),
                             scheme + "://proxy.example:8080")
        self.assertEqual(validate_proxy_url("HTTP://[2001:db8::1]:8080"), "http://[2001:db8::1]:8080")

    def test_candidate_pair_unpacking_uses_url_slot(self):
        with patch.object(F.httpx, "AsyncHTTPTransport") as transport, patch.object(F.httpx, "AsyncClient"):
            F._build_client([(7, "http://proxy.example:80")], httpx.Timeout(1))
            self.assertEqual(transport.call_args.kwargs["proxy"], "http://proxy.example:80")
        with patch.object(F.httpx, "AsyncHTTPTransport") as transport:
            with self.assertRaises(ProxyConfigurationError):
                F._build_client([("http://proxy.example:80", TEST_KEY)], httpx.Timeout(1))
            transport.assert_not_called()

    def test_key_metadata_is_not_a_proxy(self):
        with patch.object(F.httpx, "AsyncHTTPTransport") as transport, patch.object(F.httpx, "AsyncClient"):
            F._build_client([{"id": 1, "url": "http://proxy.example:80", "api_key": TEST_KEY}], 1)
            self.assertEqual(transport.call_args.kwargs["proxy"], "http://proxy.example:80")

    def test_direct_client_has_no_proxy_or_environment_routing(self):
        with patch.object(F.httpx, "AsyncHTTPTransport") as transport, patch.object(F.httpx, "AsyncClient") as client:
            F._build_client([{"id": "__direct__", "url": ""}], 1)
            self.assertNotIn("proxy", transport.call_args.kwargs)
            self.assertFalse(client.call_args.kwargs["trust_env"])

    def test_invalid_hedged_candidate_is_rejected_before_transport(self):
        with patch.object(F.httpx, "AsyncHTTPTransport") as transport:
            with self.assertRaises(ProxyConfigurationError):
                F._build_client([{"id": 1, "url": "http://proxy.example:80"},
                                 {"id": 2, "url": TEST_KEY}], 1)
            transport.assert_not_called()

    def test_empty_and_malformed_candidate_sets(self):
        for candidates in ([], [{"id": 1}], [{"id": [], "url": "http://proxy.example:80"}],
                           [{"id": "__direct__", "url": TEST_KEY}],
                           [{"id": "__direct__", "url": ""}, {"id": 2, "url": "http://proxy.example:80"}]):
            with self.subTest(), patch.object(F.httpx, "AsyncHTTPTransport") as transport:
                with self.assertRaises(ProxyConfigurationError):
                    F._build_client(candidates, 1)
                transport.assert_not_called()

    def test_contaminated_pool_candidates_are_filtered(self):
        pool = [{"id": 1, "url": TEST_KEY}, {"id": 2, "url": "http://proxy.example:80"}]
        with patch.object(F.proxy_pool, "ordered_for_request", return_value=pool):
            self.assertEqual(F._resolve_candidates({"proxy_fallback": 1}, set(), 3), [pool[1]])

    def test_invalid_dedicated_proxy_does_not_silently_route_direct(self):
        tgt = {"custom_proxies": json.dumps([TEST_KEY]), "proxy_fallback": 0}
        self.assertEqual(F._resolve_candidates(tgt, set(), 1), [])


class SSEDetectionTests(unittest.TestCase):
    def test_created_only_and_partial_output_are_incomplete(self):
        for partial in (b": ping\n\n", frame("response.created", {"type": "response.created",
                        "response": {"status": "in_progress"}}),
                        frame("response.output_text.delta", {"type": "response.output_text.delta", "delta": "Partial"})):
            monitor = SSEMonitor("responses")
            monitor.feed(partial)
            with self.assertRaisesRegex(UpstreamStreamError, "no terminal"):
                monitor.finish()

    def test_zero_usage_rejects_even_a_completed_stream(self):
        monitor = SSEMonitor("responses")
        monitor.feed(frame("response.output_text.delta", {"type": "response.output_text.delta", "delta": "Partial"}))
        monitor.feed(frame("response.completed", {"type": "response.completed", "response": {
            "status": "completed", "output": [], "usage": {"output_tokens": 0}}}))
        with self.assertRaisesRegex(UpstreamStreamError, "zero output tokens") as raised:
            monitor.finish()
        self.assertIn("output_tokens=0", raised.exception.snippet)

    def test_native_responses_accepts_fragmented_crlf_and_unknown_events(self):
        raw = frame("response.extra_metadata", {"type": "response.extra_metadata", "value": "ignored"}) + responses_ok()
        raw = raw.replace(b"\n", b"\r\n")
        monitor = SSEMonitor("responses")
        for byte in raw:
            monitor.feed(bytes([byte]))
        monitor.finish()
        self.assertTrue(monitor.terminal)
        self.assertEqual(monitor.output_tokens, 2)

    def test_tool_only_responses_are_valid_without_reported_usage(self):
        monitor = SSEMonitor("responses")
        monitor.feed(frame("response.output_item.added", {"type": "response.output_item.added", "item": {
            "type": "function_call", "id": "fc_1", "call_id": "call_1", "name": "run", "arguments": ""}}))
        monitor.feed(frame("response.completed", {"type": "response.completed", "response": {
            "status": "completed", "output": [{"type": "function_call", "name": "run", "arguments": ""}]}}))
        monitor.finish()

    def test_error_events_capture_redacted_complete_payloads(self):
        message = "quota exhausted " + TEST_KEY + " Bearer " + TEST_BEARER + " via " + TEST_PROXY
        for event, obj in (
            ("error", {"error": {"message": message}}),
            ("", {"type": "error", "message": message}),
            ("response.failed", {"type": "response.failed", "response": {"status": "failed", "error": {"message": message}}}),
            ("response.incomplete", {"type": "response.incomplete", "response": {"status": "incomplete"}}),
        ):
            monitor = SSEMonitor("responses")
            raw = frame(event, obj)
            with self.subTest(event=event), self.assertRaises(UpstreamStreamError) as raised:
                for offset in range(0, len(raw), 3):
                    monitor.feed(raw[offset:offset + 3])
            for secret in (TEST_KEY, TEST_BEARER, TEST_USER, TEST_PASSWORD):
                self.assertNotIn(secret, raised.exception.snippet)
            self.assertTrue(raised.exception.snippet.isascii())
            if event != "response.incomplete":
                self.assertIn("quota exhausted", raised.exception.snippet)

    def test_chat_needs_done_and_nonempty_output(self):
        monitor = SSEMonitor("openai")
        monitor.feed(chat_ok())
        monitor.finish()
        incomplete = SSEMonitor("openai")
        incomplete.feed(chat_ok().replace(b"data: [DONE]\n\n", b""))
        with self.assertRaises(UpstreamStreamError):
            incomplete.finish()
        empty = SSEMonitor("openai")
        empty.feed(b"data: [DONE]\n\n")
        with self.assertRaisesRegex(UpstreamStreamError, "no model output"):
            empty.finish()

    def test_unterminated_completion_frame_is_rejected(self):
        monitor = SSEMonitor("responses")
        monitor.feed(responses_ok().removesuffix(b"\n\n"))
        with self.assertRaisesRegex(UpstreamStreamError, "unfinished SSE frame"):
            monitor.finish()

    def test_nonstream_error_and_zero_output_objects_are_rejected(self):
        for obj in ({"error": {"message": "quota exhausted"}},
                    {"status": "completed", "output": [], "usage": {"output_tokens": 0}}):
            monitor = SSEMonitor("responses")
            monitor.observe_json(obj)
            with self.assertRaises(UpstreamStreamError):
                monitor.finish()

    def test_json_escaped_credentials_and_full_cookie_headers_are_redacted(self):
        text = "Bearer\\u0020" + TEST_BEARER + " Cookie: unit-cookie=private; second-cookie=private"
        clean = sanitize_log_text(text)
        self.assertNotIn(TEST_BEARER, clean)
        self.assertNotIn("second-cookie", clean)
        self.assertNotIn("unit-cookie", clean)


class BufferTests(unittest.IsolatedAsyncioTestCase):
    async def test_failed_attempt_never_commits_partial_text(self):
        class Response:
            async def aiter_bytes(self):
                yield frame("response.output_text.delta", {"type": "response.output_text.delta", "delta": "Partial"})
                await asyncio.sleep(0.03)
        chunks = []
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaises(UpstreamStreamError):
                async for committed, chunk in buffer_sse(Response(), SSEMonitor("responses"), 0.01, directory):
                    chunks.append((committed, chunk))
        self.assertTrue(chunks)
        self.assertTrue(all(not committed for committed, _ in chunks))
        self.assertNotIn(b"Partial", b"".join(chunk for _, chunk in chunks))

    async def test_valid_large_stream_replays_exact_bytes_and_cleans_spool(self):
        raw = responses_ok(text="x" * (2 * 1024 * 1024 + 10))
        class Response:
            async def aiter_bytes(self):
                for offset in range(0, len(raw), 32768):
                    yield raw[offset:offset + 32768]
        with tempfile.TemporaryDirectory() as directory:
            output = [chunk async for committed, chunk in buffer_sse(
                Response(), SSEMonitor("responses"), 1, directory) if committed]
            self.assertEqual(b"".join(output), raw)
            self.assertEqual(list(Path(directory).iterdir()), [])

    async def test_read_error_preserves_snippet(self):
        class Response:
            async def aiter_bytes(self):
                yield frame("response.created", {"type": "response.created", "response": {"id": "cut"}})
                raise httpx.RemoteProtocolError("upstream disconnected")
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaises(UpstreamStreamError) as raised:
                async for _ in buffer_sse(Response(), SSEMonitor("responses"), 1, directory):
                    pass
        self.assertIn("RemoteProtocolError", raised.exception.reason)
        self.assertIn("cut", raised.exception.snippet)


class WebshareRoutingTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        webshare._assignments.clear()
        webshare._replace_until.clear()
        webshare._active_keys.clear()
        lock = patch.object(webshare, "_inventory_lock", asyncio.Lock())
        lock.start()
        self.addCleanup(lock.stop)

    async def test_off_skips_inventory_and_api_even_with_saved_credentials(self):
        tgt = {"use_webshare_proxy": 0, "webshare_auto_switch_on_key_change": 1,
               "webshare_api_key": "unit-api-value", "proxy_fallback": 0}
        with patch.object(webshare.db, "get_webshare_proxies", side_effect=AssertionError("inventory called")), \
             patch.object(webshare.httpx, "AsyncClient", side_effect=AssertionError("API called")):
            self.assertEqual(await webshare.candidates_for_key(tgt, "first-key"), [])
            self.assertEqual(await F._route_candidates(tgt, set(), 1, api_key="first-key"),
                             [{"id": "__direct__", "url": ""}])

    async def test_off_does_not_access_legacy_credentials_or_cache(self):
        with patch.object(webshare, "_legacy_material", side_effect=AssertionError("legacy cache accessed")):
            result = await webshare.candidates_for_key({"use_webshare_proxy": 0}, "unit-key")
        self.assertEqual(result, [])

    async def test_off_filters_webshare_exits_from_regular_pool(self):
        regular = {"id": 9, "url": "http://ordinary.example:80"}
        with patch.object(F.proxy_pool, "ordered_for_request", return_value=[exit_candidate(1), regular]):
            result = await F._route_candidates({"proxy_fallback": 1}, set(), 3)
        self.assertEqual(result, [regular])

    async def test_webshare_never_enters_cached_ordinary_pool(self):
        regular = {"id": 9, "url": "http://ordinary.example:80"}
        with patch.object(F.proxy_pool, "_hot_pool", {"proxies": [exit_candidate(1), regular]}), \
             patch.object(F.proxy_pool.db, "get_setting", return_value="1"), \
             patch.object(F.proxy_pool.db, "enabled_proxy_ids", return_value={9}):
            self.assertEqual(F.proxy_pool.ordered_for_request(1), [regular])

    async def test_automatic_health_loop_skips_webshare(self):
        sleep = AsyncMock(side_effect=[None, asyncio.CancelledError])
        with patch.object(M.asyncio, "sleep", sleep), \
             patch.object(M.db, "list_proxies", return_value=[exit_candidate(1)]), \
             patch.object(M.proxy_pool, "health_check", AsyncMock()) as health, \
             patch.object(M.proxy_pool, "cleanup_dead_proxies"):
            with self.assertRaises(asyncio.CancelledError):
                await M._auto_health_loop()
            health.assert_not_awaited()

    async def test_auto_switch_assigns_distinct_stable_ip_per_key(self):
        tgt = {"id": 1, "use_webshare_proxy": 1, "webshare_auto_switch_on_key_change": 1,
               "proxy_fallback": 0}
        state = {}
        with patch.object(webshare.db, "get_webshare_proxies", return_value=[exit_candidate(1), exit_candidate(2)]), \
             patch.object(webshare.httpx, "AsyncClient", side_effect=AssertionError("unneeded API call")):
            first = await F._route_candidates(tgt, set(), 1, api_key="first-key", route_state=state)
            second = await F._route_candidates(tgt, set(), 1, api_key="second-key", route_state=state)
            first_again = await F._route_candidates(tgt, set(), 1, api_key="first-key", route_state={})
        self.assertNotEqual(first[0]["exit_ip"], second[0]["exit_ip"])
        self.assertEqual(first[0]["exit_ip"], first_again[0]["exit_ip"])

    async def test_auto_switch_off_keeps_ip_when_key_changes(self):
        tgt = {"id": 1, "use_webshare_proxy": 1, "webshare_auto_switch_on_key_change": 0,
               "proxy_fallback": 0}
        state = {}
        with patch.object(webshare.db, "get_webshare_proxies", return_value=[exit_candidate(1), exit_candidate(2)]):
            first = await F._route_candidates(tgt, set(), 1, api_key="first-key", route_state=state)
            second = await F._route_candidates(tgt, set(), 1, api_key="second-key", route_state=state)
        self.assertEqual(first, second)

    async def test_no_distinct_healthy_ip_never_reuses_previous_or_goes_direct(self):
        tgt = {"id": 1, "use_webshare_proxy": 1, "webshare_auto_switch_on_key_change": 1,
               "proxy_fallback": 0}
        state = {}
        with patch.object(webshare.db, "get_webshare_proxies", return_value=[exit_candidate(1), exit_candidate(2, "unhealthy")]):
            first = await F._route_candidates(tgt, set(), 1, api_key="first-key", route_state=state)
            second = await F._route_candidates(tgt, set(), 1, api_key="second-key", route_state=state)
        self.assertTrue(first)
        self.assertEqual(second, [])
        self.assertIn("distinct healthy", tgt["_webshare_error"])

    async def test_recovers_cached_inventory_flags_for_same_key(self):
        tgt = {"id": 1, "use_webshare_proxy": 1, "webshare_auto_switch_on_key_change": 1,
               "webshare_api_key": "unit-inventory", "proxy_fallback": 0}
        account = seed_webshare_inventory(self, tgt, 1)
        proxy = db.get_webshare_proxies(account)[0]
        with patch.object(webshare, "_fetch_inventory", AsyncMock()) as fetch:
            for status, note in [("unhealthy", "403 proxy switch"), ("banned", "waf")]:
                with self.subTest(status=status):
                    db.update_proxy(proxy["id"], status=status, fail_count=3, note=note)
                    selected = await F._route_candidates(tgt, set(), 1, api_key="first-key")
                    self.assertEqual(selected[0]["exit_ip"], proxy["exit_ip"])
                    row = db.get_proxy(proxy["id"])
                    self.assertEqual((row["status"], row["fail_count"], row["note"]), ("ok", 0, ""))
            fetch.assert_not_awaited()

    async def test_refresh_recovers_current_exit_and_preserves_inventory_boundaries(self):
        tgt = {"use_webshare_proxy": 1, "webshare_api_key": "unit-refresh"}
        account = seed_webshare_inventory(self, tgt, 1, 2, 3, 4)
        live, removed, disabled, banned = db.get_webshare_proxies(account)
        db.update_proxy(live["id"], status="unhealthy", fail_count=3, note="403 proxy switch")
        db.update_proxy(removed["id"], status="unhealthy")
        db.update_proxy(disabled["id"], enabled=0, status="unhealthy")
        db.update_proxy(banned["id"], status="banned", note="operator ban")
        db.upsert_webshare_inventory([exit_candidate(5)], "other-account")
        other = db.get_webshare_proxies("other-account")[0]
        db.update_proxy(other["id"], status="unhealthy")
        with patch.object(webshare, "_fetch_inventory", AsyncMock(return_value=[live, disabled, banned])):
            await webshare._refresh_inventory(tgt["webshare_api_key"], account, revalidate=True)
        self.assertEqual([row["exit_ip"] for row in db.get_webshare_proxies(account)], [live["exit_ip"]])
        self.assertEqual(db.get_proxy(live["id"])["fail_count"], 0)
        self.assertEqual(db.get_proxy(removed["id"])["status"], "webshare_stale")
        self.assertEqual(db.get_proxy(disabled["id"])["enabled"], 0)
        self.assertEqual(db.get_proxy(banned["id"])["status"], "banned")
        self.assertEqual(db.get_proxy(other["id"])["status"], "unhealthy")

    async def test_five_consecutive_transport_errors_cool_down_then_retry_same_exit(self):
        tgt = {"use_webshare_proxy": 1, "webshare_auto_switch_on_key_change": 1,
               "webshare_api_key": "unit-transport", "proxy_fallback": 0}
        account = seed_webshare_inventory(self, tgt, 1, 2)
        proxy = db.get_webshare_proxies(account)[0]
        attempted = set()
        route_state = {}

        async def route():
            return await F._route_candidates(tgt, attempted, 1, api_key="first-key", route_state=route_state)

        def exchange(request):
            if upstream_status is not None:
                return httpx.Response(upstream_status, json={"content": [{"type": "text", "text": "OK"}]})
            raise httpx.ConnectTimeout("unit transport failure")

        async def attempt():
            candidates = await route()
            self.assertEqual([row["id"] for row in candidates], [proxy["id"]])
            return await F._consume_assemble(candidates, "https://upstream.invalid/v1/messages",
                                             {}, b"{}", httpx.Timeout(1), "anthropic", attempted)

        clock = Mock(return_value=100)
        upstream_status = None
        inventory = db.get_webshare_proxies(account)
        with patch.object(webshare, "time", Mock(monotonic=clock)), \
             patch.object(webshare, "_fetch_inventory", AsyncMock(return_value=inventory)) as fetch, \
             patch.object(webshare, "_request_replacement", AsyncMock()) as replace, \
             patch.object(F, "_build_client", side_effect=lambda *args:
                          httpx.AsyncClient(transport=httpx.MockTransport(exchange))):
            for _ in range(4):
                self.assertEqual((await attempt())[1], "ConnectTimeout")
            upstream_status = 503
            self.assertEqual((await attempt())[1], "503")
            upstream_status = None
            for _ in range(5):
                self.assertEqual((await attempt())[1], "ConnectTimeout")
            self.assertEqual(await route(), [])
            self.assertIn("cooling down", tgt["_webshare_error"])
            self.assertEqual((db.get_proxy(proxy["id"])["status"], db.get_proxy(proxy["id"])["fail_count"]), ("ok", 0))
            clock.return_value = 129
            self.assertEqual(await route(), [])
            fetch.assert_not_awaited()
            clock.return_value = 130
            upstream_status = 200
            self.assertEqual((await attempt())[:2], ("respond", 200))
            self.assertEqual(db.get_proxy(proxy["id"])["success_count"], 1)
            fetch.assert_awaited_once()
            replace.assert_not_awaited()

    async def test_cooldown_uses_configured_fallback_and_preserves_key_isolation(self):
        tgt = {"use_webshare_proxy": 1, "webshare_auto_switch_on_key_change": 1,
               "webshare_api_key": "unit-fallback", "proxy_fallback": 0}
        seed_webshare_inventory(self, tgt, 1, 2)
        state = {}
        first = await F._route_candidates(tgt, set(), 1, api_key="first-key", route_state=state)
        second = await F._route_candidates(tgt, set(), 1, api_key="second-key", route_state=state)
        for _ in range(5):
            webshare.note_transport_failure(second[0]["id"])
        self.assertEqual(await F._route_candidates(tgt, set(), 1, api_key="second-key", route_state=state), [])
        custom = dict(tgt, proxy_priority='["webshare","custom_0"]',
                      custom_proxies='["http://custom.invalid:8080"]')
        result = await F._route_candidates(custom, set(), 1, api_key="second-key", route_state=state)
        self.assertEqual([row["id"] for row in result], ["custom_0"])
        pool = {"id": 99, "url": "http://pool.invalid:8080"}
        with patch.object(F.proxy_pool, "ordered_for_request", return_value=[pool]):
            result = await F._route_candidates(dict(tgt, proxy_fallback=1), set(), 1,
                                               api_key="second-key", route_state=state)
        self.assertEqual(result, [pool])
        switch_state = dict(state, key=webshare.key_fingerprint("first-key"), exit_ip=first[0]["exit_ip"])
        self.assertEqual(await F._route_candidates(custom, set(), 1, api_key="second-key",
                                                  route_state=switch_state), [])

    async def test_expired_cooldown_revalidates_and_removes_an_empty_provider_inventory(self):
        tgt = {"use_webshare_proxy": 1, "webshare_auto_switch_on_key_change": 1,
               "webshare_api_key": "unit-removed", "proxy_fallback": 0}
        account = seed_webshare_inventory(self, tgt, 1)
        proxy = (await webshare.candidates_for_key(tgt, "first-key"))[0]
        clock = Mock(return_value=100)
        custom = dict(tgt, proxy_priority='["webshare","custom_0"]',
                      custom_proxies='["http://custom.invalid:8080"]')
        with patch.object(webshare, "time", Mock(monotonic=clock)), \
             patch.object(webshare, "_fetch_inventory", AsyncMock(side_effect=[[proxy], []])) as fetch, \
             patch.object(webshare, "_request_replacement", AsyncMock()) as replace:
            await webshare._refresh_inventory(tgt["webshare_api_key"], account, revalidate=True)
            clock.return_value = 105
            for _ in range(5):
                webshare.note_transport_failure(proxy["id"])
            clock.return_value = 135
            webshare.note_transport_failure(proxy["id"])
            for _ in range(2):
                with self.assertRaises(webshare.WebshareUnavailableError):
                    await webshare.candidates_for_key(tgt, "first-key")
            routed = await F._route_candidates(custom, set(), 1, api_key="first-key")
            self.assertEqual([row["id"] for row in routed], ["custom_0"])
            self.assertEqual(await F._route_candidates(tgt, set(), 1, api_key="first-key"), [])
            self.assertEqual(fetch.await_count, 2)
            replace.assert_not_awaited()
        self.assertTrue(db.has_webshare_inventory(account))
        self.assertEqual(db.get_webshare_proxies(account), [])
        self.assertEqual(db.get_proxy(proxy["id"])["status"], "webshare_stale")

    async def test_failed_cooldown_verification_backs_off_and_allows_a_cached_probe(self):
        tgt = {"use_webshare_proxy": 1, "webshare_api_key": "unit-refresh-retry"}
        account = seed_webshare_inventory(self, tgt, 1)
        proxy = db.get_webshare_proxies(account)[0]
        clock = Mock(return_value=100)
        with patch.object(webshare, "time", Mock(monotonic=clock)), \
             patch.object(webshare, "_fetch_inventory", AsyncMock(
                 side_effect=[httpx.ConnectError("unit control-plane failure"), [proxy]])) as fetch:
            for _ in range(5):
                webshare.note_transport_failure(proxy["id"])
            clock.return_value = 130
            for _ in range(2):
                self.assertEqual(await webshare.candidates_for_key(tgt, "first-key"), [proxy])
            clock.return_value = 189
            self.assertEqual(await webshare.candidates_for_key(tgt, "first-key"), [proxy])
            fetch.assert_awaited_once()
            clock.return_value = 190
            self.assertEqual(await webshare.candidates_for_key(tgt, "first-key"), [proxy])
            self.assertEqual(fetch.await_count, 2)

    async def test_api_inventory_unpacks_named_proxy_fields_and_skips_invalid_exits(self):
        inventory = []
        original_client = httpx.AsyncClient
        def handler(request):
            self.assertEqual(request.headers["authorization"], "Token unit-webshare-api")
            return httpx.Response(200, json={"next": None, "results": [
                {"valid": True, "proxy_address": "203.0.113.1", "port": 8080,
                 "username": TEST_USER, "password": TEST_PASSWORD, "api_key": TEST_KEY},
                {"valid": False, "proxy_address": "203.0.113.2", "port": 8080,
                 "username": TEST_USER, "password": TEST_PASSWORD},
            ]})
        def save(proxies, account):
            self.assertEqual(account, webshare.key_fingerprint("unit-webshare-api"))
            inventory.extend(dict(proxy, id=index + 1, provider="webshare", status="ok", enabled=1)
                             for index, proxy in enumerate(proxies))
        def client(**kwargs):
            self.assertFalse(kwargs["trust_env"])
            return original_client(transport=httpx.MockTransport(handler), **kwargs)
        tgt = {"id": 1, "use_webshare_proxy": 1, "webshare_api_key": "unit-webshare-api"}
        with patch.object(webshare.db, "get_webshare_proxies", side_effect=lambda _: inventory), \
             patch.object(webshare.db, "upsert_webshare_inventory", side_effect=save), \
             patch.object(webshare.httpx, "AsyncClient", side_effect=client):
            selected = await webshare.candidates_for_key(tgt, "unit-key")
        self.assertEqual(len(inventory), 1)
        self.assertEqual(selected[0]["exit_ip"], "203.0.113.1")
        self.assertEqual(validate_proxy_url(selected[0]["url"]), selected[0]["url"])
        self.assertNotIn(TEST_KEY, selected[0]["url"])

    async def test_one_proxy_replacement_is_shared_by_concurrent_key_switches(self):
        tgt = {"id": 1, "use_webshare_proxy": 1, "webshare_auto_switch_on_key_change": 1,
               "webshare_api_key": "unit-provider", "proxy_fallback": 0}
        account = seed_webshare_inventory(self, tgt, 1)
        real_client = httpx.AsyncClient
        post_entered = asyncio.Event()
        allow_replacement = asyncio.Event()
        requests = []
        inventory = [1, 1, 2]

        async def handler(request):
            requests.append((request.method, request.url.path))
            if request.method == "POST":
                self.assertEqual(request.url.path, "/api/v2/proxy/replace/")
                self.assertEqual(json.loads(request.content), {
                    "to_replace": {"type": "ip_address", "ip_addresses": ["203.0.113.1"]},
                    "replace_with": [{"type": "any", "count": 1}], "dry_run": False,
                })
                post_entered.set()
                await allow_replacement.wait()
                return httpx.Response(201, json={"id": 7, "state": "validating"})
            if request.url.path.endswith("/replace/7/"):
                return httpx.Response(200, json={"id": 7, "state": "completed"})
            self.assertEqual(request.url.params["mode"], "direct")
            number = inventory.pop(0)
            return httpx.Response(200, json={"results": [{"valid": True,
                "proxy_address": f"203.0.113.{number}", "port": 8080,
                "username": "", "password": ""}]})

        def client(**kwargs):
            return real_client(transport=httpx.MockTransport(handler), **kwargs)

        async def route(key, state):
            return await F._route_candidates(tgt, set(), 1, api_key=key, route_state=state)

        with patch.object(webshare.httpx, "AsyncClient", side_effect=client), \
             patch.object(webshare.asyncio, "sleep", AsyncMock()):
            first_state = {}
            old = await route("first-key", first_state)
            self.assertEqual(await route("first-key", {}), old)
            for _ in range(5):
                webshare.note_transport_failure(old[0]["id"])
            self.assertEqual(await route("first-key", first_state), [])
            self.assertEqual(requests, [])
            other_state = dict(first_state)
            first = asyncio.create_task(route("second-key", first_state))
            await asyncio.wait_for(post_entered.wait(), 2)
            second = asyncio.create_task(route("second-key", other_state))
            asyncio.get_running_loop().call_soon(allow_replacement.set)
            switched, same_switch = await asyncio.gather(first, second)
            self.assertEqual(switched[0]["exit_ip"], "203.0.113.2")
            self.assertEqual(switched, same_switch)
            self.assertEqual(await route("second-key", {}), switched)
            self.assertEqual(webshare.prefer_active_key(tgt, ["first-key", "second-key"])[0], "second-key")
            self.assertEqual(await route("third-key", first_state), [])
            self.assertIn("cooling down", tgt["_webshare_error"])
        self.assertEqual(requests.count(("POST", "/api/v2/proxy/replace/")), 1)
        self.assertEqual(requests.count(("GET", "/api/v2/proxy/list/")), 3)
        self.assertEqual([p["exit_ip"] for p in db.get_webshare_proxies(account)], ["203.0.113.2"])

    async def test_replacement_quota_error_is_sanitized_and_cached(self):
        tgt = {"id": 1, "use_webshare_proxy": 1, "webshare_auto_switch_on_key_change": 1,
               "webshare_api_key": "unit-quota-provider"}
        seed_webshare_inventory(self, tgt, 1)
        real_client = httpx.AsyncClient
        posts = []

        def handler(request):
            if request.method == "POST":
                posts.append(1)
                return httpx.Response(400, json={"code": "not_enough_replacements_in_subscription",
                    "error": TEST_PROXY + " " + TEST_KEY + " " + tgt["webshare_api_key"]})
            return httpx.Response(200, json={"results": [{"valid": True,
                "proxy_address": "203.0.113.1", "port": 8080}]})

        with patch.object(webshare.httpx, "AsyncClient", side_effect=lambda **kwargs:
                          real_client(transport=httpx.MockTransport(handler), **kwargs)):
            await webshare.candidates_for_key(tgt, "first-key")
            for _ in range(2):
                with self.assertRaises(webshare.WebshareRoutingError) as raised:
                    await webshare.candidates_for_key(tgt, "second-key", avoid_ip="203.0.113.1")
                self.assertEqual(str(raised.exception), "Webshare proxy replacement quota exhausted")
        self.assertEqual(posts, [1])


class Chunks(httpx.AsyncByteStream):
    def __init__(self, data):
        self.data = data
        self.closed = False

    async def __aiter__(self):
        for offset in range(0, len(self.data), 13):
            yield self.data[offset:offset + 13]

    async def aclose(self):
        self.closed = True


class InterruptedBody(Chunks):
    async def __aiter__(self):
        yield self.data
        raise httpx.ReadError("unit interrupted body")


class RelayRegressionTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        F._EP_COOLDOWN.clear()
        webshare._assignments.clear()
        self.logs = []
        self.calls = []
        self.clients = []
        self.streams = []

    def target(self, number=1, mode="responses", **fields):
        return dict({"id": number, "name": "endpoint-" + str(number), "base": "https://upstream.invalid",
                     "mode": mode, "key": "first-key", "keys": ["first-key"], "model_override": "",
                     "proxy_fallback": 0, "custom_proxies": "[]", "proxy_priority": "[]",
                     "endpoint_failover_keywords": "", "key_failover_keywords": "quota"}, **fields)

    async def run_request(self, targets, replies, kind="responses", translated=False, corrupt_first=False,
                          headers=None, input_text="Hello", request_fields=None, *, mock_health=True,
                          max_retries=1):
        path = "v1/responses" if kind == "responses" else "v1/chat/completions"
        payload = {"model": "unit-model", "stream": True}
        payload.update({"input": input_text} if kind == "responses" else {"messages": [{"role": "user", "content": input_text}]})
        if kind == "anthropic":
            path = "v1/messages"
            payload["max_tokens"] = 10
        payload.update(request_fields or {})
        raw = json.dumps(payload).encode()
        async def receive():
            return {"type": "http.request", "body": raw, "more_body": False}
        request = Request({"type": "http", "method": "POST", "path": "/" + path,
                           "headers": [(key.encode(), value.encode()) for key, value in (headers or {}).items()],
                           "client": ("127.0.0.1", 1000)}, receive)
        settings = {"require_client_key": "0", "max_retries": str(max_retries),
                    "fx_translate_format": "1" if translated else "0",
                    "fx_translate_language": "0", "keepalive_ping_interval": "1"}
        async def handler(up_request):
            self.calls.append({"url": str(up_request.url), "authorization": up_request.headers.get("authorization"),
                               "body": json.loads(up_request.content)})
            status, body, headers = replies[len(self.calls) - 1]
            stream = Chunks(body)
            self.streams.append(stream)
            return httpx.Response(status, headers=headers, stream=stream)
        def build(candidates, timeout, hedge_id=None):
            normalize_candidates(candidates)
            client = httpx.AsyncClient(transport=httpx.MockTransport(handler), trust_env=False)
            self.clients.append((candidates, client))
            return client
        async def prepare(body, client_kind, tgt, log=None):
            return body, translated, False
        def resolve(tgt, attempted, count, attempt_idx=None):
            return [{"id": 1, "url": TEST_KEY}] if tgt["id"] == 1 else [{"id": "__direct__", "url": ""}]
        preprocessing = patch.object(F, "_prepare_request", side_effect=prepare) if translated else nullcontext()
        mark_good = patch.object(F, "_mark_used_good") if mock_health else nullcontext()
        mark_bad = patch.object(F, "_mark_used_bad") if mock_health else nullcontext()
        with patch.object(F, "_targets", return_value=targets), preprocessing, mark_good, mark_bad, \
             patch.object(F, "_build_client", side_effect=build), \
             patch.object(F, "_retry_backoff", AsyncMock()), \
             patch.object(F.db, "get_all_settings", return_value=settings), \
             patch.object(F.db, "get_setting", side_effect=lambda key, default=None: settings.get(key, default)), \
             patch.object(F.db, "add_log", side_effect=lambda **fields: self.logs.append(fields)):
            if corrupt_first:
                with patch.object(F, "_resolve_candidates", side_effect=resolve):
                    response = await F.forward(request, path)
                    output = b"".join([chunk async for chunk in response.body_iterator])
            else:
                response = await F.forward(request, path)
                output = b"".join([chunk async for chunk in response.body_iterator])
        self.assertTrue(all(client.is_closed for _, client in self.clients))
        self.assertTrue(all(stream.closed for stream in self.streams))
        return output

    async def test_repeated_http_errors_keep_sole_webshare_exit_for_the_same_key(self):
        tgt = self.target(mode="anthropic_messages", use_webshare_proxy=1,
                          webshare_auto_switch_on_key_change=1, webshare_api_key="unit-http-errors")
        account = seed_webshare_inventory(self, tgt, 1)
        proxy = db.get_webshare_proxies(account)[0]
        statuses = [403, 403, 403, 401, 500, 502, 503, 504, 524]
        rejected = [(status, b'{"error":{"message":"upstream rejection"}}',
                     {"content-type": "application/json"}) for status in statuses]
        rejected.append((200, b"<html>WAF challenge</html>", {"content-type": "text/html"}))
        with patch.object(webshare, "_fetch_inventory", AsyncMock()) as fetch, \
             patch.object(webshare, "_request_replacement", AsyncMock()) as replace:
            await self.run_request([tgt], rejected, kind="anthropic", mock_health=False,
                                   max_retries=len(rejected))
            self.assertTrue(any("403 proxy switch" in row["note"] for row in self.logs))
            accepted = (200, b'{"type":"message","role":"assistant","stop_reason":"end_turn",'
                        b'"content":[{"type":"text","text":"Recovered"}]}',
                        {"content-type": "application/json"})
            output = await self.run_request([tgt], rejected + [accepted], kind="anthropic", mock_health=False)
            fetch.assert_not_awaited()
            replace.assert_not_awaited()
        self.assertIn(b"Recovered", output)
        self.assertEqual(len(self.calls), len(rejected) + 1)
        self.assertEqual({client[0][0]["exit_ip"] for client in self.clients}, {proxy["exit_ip"]})
        row = db.get_proxy(proxy["id"])
        self.assertEqual((row["status"], row["fail_count"]), ("ok", 0))

    async def test_http_rejection_with_unreadable_body_keeps_webshare_eligible(self):
        tgt = self.target(mode="anthropic_messages", use_webshare_proxy=1,
                          webshare_auto_switch_on_key_change=1, webshare_api_key="unit-broken-body")
        account = seed_webshare_inventory(self, tgt, 1)
        proxy = db.get_webshare_proxies(account)[0]
        db.set_setting("require_client_key", "0")
        streams = []
        real_client = httpx.AsyncClient

        def upstream(request):
            stream = InterruptedBody(b"partial rejection")
            streams.append(stream)
            return httpx.Response(403, headers={"content-type": "application/json"}, stream=stream)

        def build(candidates, timeout, **kwargs):
            self.assertEqual([candidate["id"] for candidate in candidates], [proxy["id"]])
            return real_client(transport=httpx.MockTransport(upstream))

        async def receive():
            return {"type": "http.request", "body": b"", "more_body": False}

        with patch.object(F, "_targets", return_value=[tgt]), \
             patch.object(F, "_build_client", side_effect=build), \
             patch.object(F.httpx, "AsyncClient", side_effect=AssertionError("unexpected direct client")):
            for _ in range(2):
                get = Request({"type": "http", "method": "GET", "path": "/v1/models", "headers": []}, receive)
                self.assertEqual((await F.forward(get, "v1/models")).status_code, 403)
                post = Request({"type": "http", "method": "POST", "headers": []})
                self.assertEqual((await F._count_tokens(b'{"messages":[]}', {}, post)).status_code, 501)
                result = await F.test_endpoint(tgt["base"], tgt["mode"], "first-key", "unit-model",
                                               "Hello", endpoint=tgt)
                self.assertEqual((result["status"], result["attempts"]), (403, 1))

        self.assertEqual(len(streams), 6)
        self.assertTrue(all(stream.closed for stream in streams))
        self.assertEqual((await webshare.candidates_for_key(tgt, "first-key"))[0]["id"], proxy["id"])

    async def test_interrupted_waf_body_still_triggers_diagnostic_fallback(self):
        tgt = self.target(mode="anthropic_messages", use_webshare_proxy=1, webshare_api_key="unit-waf-body",
                          proxy_priority='["webshare","custom_0"]',
                          custom_proxies='["http://custom.invalid:8080"]')
        account = seed_webshare_inventory(self, tgt, 1)
        proxy = db.get_webshare_proxies(account)[0]
        stream = InterruptedBody(b"<html><script>cf_chl</script>")
        attempted = []

        def build(candidates, timeout):
            pid = candidates[0]["id"]
            attempted.append(pid)

            def upstream(request):
                if pid == proxy["id"]:
                    return httpx.Response(403, headers={"content-type": "text/html"}, stream=stream)
                return httpx.Response(200, json={"content": [{"type": "text", "text": "OK"}]})

            return httpx.AsyncClient(transport=httpx.MockTransport(upstream))

        with patch.object(F, "_build_client", side_effect=build):
            result = await F.test_endpoint(tgt["base"], tgt["mode"], "first-key", "unit-model",
                                           "Hello", endpoint=tgt)
        self.assertTrue(result["ok"])
        self.assertEqual(attempted, [proxy["id"], "custom_0"])
        self.assertTrue(stream.closed)

    async def test_responses_id_toggle_preserves_calls_and_respects_store(self):
        call = {"type": "function_call", "name": "lookup", "arguments": "{}", "call_id": "call_1"}
        output = {"type": "function_call_output", "output": "found", "call_id": "call_1"}
        fields = {"previous_response_id": "resp_prior", "store": True, "input": [
            {"type": "item_reference", "id": "msg_prior"}, {"type": "reasoning", "id": "rs_prior"},
            dict(call, id="fc_prior"), dict(output, id="out_prior"),
        ]}
        reply = (200, responses_ok(), {"content-type": "text/event-stream"})
        await self.run_request([self.target()], [reply], request_fields=fields)
        body = self.calls[0]["body"]
        self.assertNotIn("previous_response_id", body)
        self.assertIs(body["store"], False)
        self.assertEqual(body["input"], [call, output])

        await self.run_request([self.target(strip_cross_resource_responses_ids=0)], [reply, reply],
                               request_fields=fields)
        body = self.calls[1]["body"]
        for field, value in fields.items():
            self.assertEqual(body[field], value)

    async def test_cut_stream_fails_over_without_leaking_partial_responses(self):
        cut = frame("response.output_text.delta", {"type": "response.output_text.delta", "delta": "BROKEN_PARTIAL"})
        valid = responses_ok()
        output = await self.run_request([self.target(1), self.target(2)], [
            (200, cut, {"content-type": "text/event-stream"}), (200, valid, {"content-type": "text/event-stream"})])
        self.assertNotIn(b"BROKEN_PARTIAL", output)
        self.assertTrue(output.endswith(valid))
        final = next(row for row in self.logs if row.get("final"))
        self.assertEqual((final["status"], final["attempts"], final["note"]), (200, 2, "ok(relay)"))
        self.assertIn("no terminal", self.logs[0]["note"])
        self.assertIn("BROKEN_PARTIAL", final["response_snippet"])

    async def test_in_stream_quota_error_rotates_key_and_webshare_ip(self):
        error = frame("error", {"type": "error", "error": {"message":
                      "quota exhausted " + TEST_KEY + " Bearer " + TEST_BEARER + " " + TEST_PROXY}})
        tgt = self.target(keys=["first-key", "second-key"], use_webshare_proxy=1,
                          webshare_auto_switch_on_key_change=1)
        with patch.object(webshare.db, "get_webshare_proxies", return_value=[exit_candidate(1), exit_candidate(2)]):
            output = await self.run_request([tgt], [(200, error, {"content-type": "text/event-stream"}),
                                                    (200, responses_ok(), {"content-type": "text/event-stream"})])
        self.assertNotIn(b"quota exhausted", output)
        self.assertNotEqual(self.clients[0][0][0]["exit_ip"], self.clients[1][0][0]["exit_ip"])
        self.assertEqual([call["authorization"] for call in self.calls], ["Bearer first-key", "Bearer second-key"])
        final = next(row for row in self.logs if row.get("final"))
        self.assertEqual(final["attempts"], 2)
        self.assertIn("quota exhausted", final["response_snippet"])
        for secret in (TEST_KEY, TEST_BEARER, TEST_USER, TEST_PASSWORD):
            self.assertNotIn(secret, json.dumps(self.logs))

    async def test_http_500_quota_rotates_key_and_webshare_ip(self):
        tgt = self.target(keys=["first-key", "second-key"], use_webshare_proxy=1,
                          webshare_auto_switch_on_key_change=1)
        with patch.object(webshare.db, "get_webshare_proxies", return_value=[exit_candidate(1), exit_candidate(2)]):
            await self.run_request([tgt], [(500, b'{"error":{"message":"quota exhausted"}}', {"content-type": "application/json"}),
                                          (200, responses_ok(), {"content-type": "text/event-stream"})])
        self.assertNotEqual(self.clients[0][0][0]["exit_ip"], self.clients[1][0][0]["exit_ip"])

    async def test_zero_output_final_event_is_not_logged_as_success(self):
        empty = frame("response.completed", {"type": "response.completed", "response": {
                      "status": "completed", "output": [], "usage": {"output_tokens": 0}}})
        output = await self.run_request([self.target()], [(200, empty, {"content-type": "text/event-stream"})])
        self.assertIn(b"event: response.failed", output)
        self.assertNotIn(b"event: response.completed", output)
        self.assertFalse(any(row["note"] == "ok(relay)" for row in self.logs))
        final = next(row for row in self.logs if row.get("final"))
        self.assertEqual(final["status"], 503)
        self.assertIn("output_tokens=0", final["response_snippet"])

    async def test_proxy_configuration_error_is_caught_during_streaming(self):
        output = await self.run_request([self.target(1), self.target(2)],
                                       [(200, responses_ok(), {"content-type": "text/event-stream"})], corrupt_first=True)
        self.assertTrue(output.endswith(responses_ok()))
        self.assertEqual(next(row for row in self.logs if row.get("final"))["attempts"], 2)
        self.assertNotIn(TEST_KEY, json.dumps(self.logs))

    async def test_chat_cut_stream_fails_over_to_complete_done_stream(self):
        cut = frame("", {"choices": [{"delta": {"content": "BROKEN_CHAT"}}]})
        valid = chat_ok()
        output = await self.run_request([self.target(1, "openai"), self.target(2, "openai")],
                                       [(200, cut, {"content-type": "text/event-stream"}),
                                        (200, valid, {"content-type": "text/event-stream"})], kind="openai")
        self.assertNotIn(b"BROKEN_CHAT", output)
        self.assertTrue(output.endswith(valid))

    async def test_native_gzip_responses_are_decoded_and_preserved(self):
        valid = responses_ok()
        output = await self.run_request([self.target()], [(200, gzip.compress(valid), {
            "content-type": "text/event-stream", "content-encoding": "gzip"})])
        self.assertTrue(output.endswith(valid))

    async def test_native_tool_call_ids_arguments_and_sequence_numbers_are_preserved(self):
        item = {"type": "function_call", "id": "fc_native", "call_id": "call_native",
                "name": "run_command", "arguments": '{"cmd":"printf hello"}'}
        raw = b"".join([
            frame("response.output_item.added", {"type": "response.output_item.added", "sequence_number": 4,
                  "output_index": 0, "item": dict(item, arguments="")}),
            frame("response.function_call_arguments.delta", {"type": "response.function_call_arguments.delta",
                  "sequence_number": 5, "item_id": item["id"], "output_index": 0, "delta": item["arguments"]}),
            frame("response.output_item.done", {"type": "response.output_item.done", "sequence_number": 6,
                  "output_index": 0, "item": item}),
            frame("response.completed", {"type": "response.completed", "sequence_number": 7, "response": {
                  "id": "resp_native", "object": "response", "status": "completed", "output": [item],
                  "usage": {"input_tokens": 3, "output_tokens": 8}}}),
        ])
        output = await self.run_request([self.target()], [(200, raw, {"content-type": "text/event-stream"})])
        self.assertTrue(output.endswith(raw))

    async def test_diagnostics_redact_opaque_client_credentials_and_cookie_values(self):
        credentials = ["unit-opaque-client-credential", "unit-opaque-header-key", "unit-private-cookie"]
        await self.run_request([self.target()], [(200, responses_ok(), {"content-type": "text/event-stream"})],
                               headers={"authorization": "Bearer " + credentials[0], "x-api-key": " " + credentials[1] + " ",
                                        "cookie": "session=" + credentials[2]}, input_text=" ".join(credentials))
        for credential in credentials:
            self.assertNotIn(credential, json.dumps(self.logs))

    async def test_translated_chat_routes_to_chat_path_and_completes_responses(self):
        output = await self.run_request([self.target(mode="openai")],
                                       [(200, chat_ok(), {"content-type": "text/event-stream"})], translated=True)
        self.assertTrue(self.calls[0]["url"].endswith("/v1/chat/completions"))
        self.assertIn(b"event: response.completed", output)
        self.assertIn(b"Hello", output)


class PersistenceAndApiTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.path = Path(self.directory.name) / "data.db"
        self.connection = sqlite3.connect(self.path, check_same_thread=False)
        self.connection.row_factory = sqlite3.Row
        db._init(self.connection)
        self.patches = [patch.object(db, "_conn", self.connection), patch.object(db, "DB_PATH", str(self.path)),
                        patch.object(db, "DATA_DIR", self.directory.name), patch.object(M, "_require_admin")]
        for active in self.patches:
            active.start()
        from fastapi.testclient import TestClient
        self.client = TestClient(M.app)

    def tearDown(self):
        self.client.close()
        for active in reversed(self.patches):
            active.stop()
        self.connection.close()
        self.directory.cleanup()

    def test_add_and_update_persist_both_toggles_and_masked_key(self):
        created = self.client.post("/admin/endpoint/add", json={"url": "https://unit.invalid"}).json()
        row = db.get_endpoint(created["id"])
        self.assertEqual((row["use_webshare_proxy"], row["webshare_auto_switch_on_key_change"]), (0, 0))
        with patch.object(webshare, "import_inventory", AsyncMock()):
            response = self.client.post("/admin/endpoint/update", json={"id": row["id"], "use_webshare_proxy": True,
                "webshare_auto_switch_on_key_change": "1", "webshare_api_key": "unit-webshare-private"})
        self.assertEqual(response.status_code, 200)
        masked = M._sanitize_endpoint(db.get_endpoint(row["id"]))
        self.assertNotEqual(masked["webshare_api_key"], "unit-webshare-private")
        self.client.post("/admin/endpoint/update", json={"id": row["id"], "use_webshare_proxy": 0,
                                                        "webshare_api_key": masked["webshare_api_key"]})
        stored = db.get_endpoint(row["id"])
        self.assertEqual((stored["use_webshare_proxy"], stored["webshare_auto_switch_on_key_change"]), (0, 1))
        self.assertEqual(stored["webshare_api_key"], "unit-webshare-private")
        with sqlite3.connect(self.path) as reopened:
            self.assertEqual(reopened.execute("SELECT use_webshare_proxy, webshare_auto_switch_on_key_change FROM endpoints").fetchone(), (0, 1))

    def test_invalid_toggle_does_not_create_half_configured_endpoint(self):
        response = self.client.post("/admin/endpoint/add", json={"url": "https://unit.invalid", "use_webshare_proxy": "invalid"})
        self.assertEqual(response.status_code, 400)
        self.assertEqual(db.list_endpoints(), [])

    def test_api_key_pasted_as_proxy_is_rejected_before_persistence(self):
        _, eid = db.add_endpoint("https://unit.invalid")
        response = self.client.post("/admin/endpoint/update", json={"id": eid, "custom_proxies": json.dumps([TEST_KEY])})
        self.assertEqual(response.status_code, 400)
        self.assertNotIn(TEST_KEY, response.text)
        self.assertEqual(db.get_endpoint(eid)["custom_proxies"], "[]")

    def test_additive_migrations_preserve_existing_keys_and_settings(self):
        _, eid = db.add_endpoint("https://unit.invalid", api_key="unit-endpoint-private")
        db.set_setting("unit-preserve", "unchanged")
        for field in ("use_webshare_proxy", "webshare_auto_switch_on_key_change", "webshare_api_key",
                      "strip_cross_resource_responses_ids"):
            self.connection.execute("ALTER TABLE endpoints DROP COLUMN " + field)
        self.connection.execute("ALTER TABLE logs DROP COLUMN response_snippet")
        self.connection.execute("ALTER TABLE proxies DROP COLUMN provider")
        self.connection.commit()
        db._init(self.connection)
        row = db.get_endpoint(eid)
        self.assertEqual(row["api_key"], "unit-endpoint-private")
        self.assertEqual((row["use_webshare_proxy"], row["webshare_auto_switch_on_key_change"]), (0, 0))
        self.assertEqual(row["strip_cross_resource_responses_ids"], 1)
        self.assertEqual(db.get_setting("unit-preserve"), "unchanged")

    def test_webshare_settings_import_commits_scoped_inventory(self):
        key = "unit-inventory-provider"
        account = webshare.key_fingerprint(key)
        old = exit_candidate(1)
        new = exit_candidate(2)
        db.upsert_webshare_inventory([old])
        real_client = httpx.AsyncClient

        def handler(request):
            self.assertEqual(request.method, "GET")
            self.assertEqual(request.url.path, "/api/v2/proxy/list/")
            return httpx.Response(200, json={"results": [{"valid": True,
                "proxy_address": new["exit_ip"], "port": 8080}]})

        with patch.object(webshare.httpx, "AsyncClient", side_effect=lambda **kwargs:
                          real_client(transport=httpx.MockTransport(handler), **kwargs)):
            response = self.client.post("/admin/endpoint/add", json={"url": "https://unit.invalid",
                "use_webshare_proxy": True, "webshare_api_key": key})
        self.assertEqual(response.status_code, 200)
        self.assertEqual([p["exit_ip"] for p in db.get_webshare_proxies(account)], [new["exit_ip"]])
        self.assertEqual(db.get_webshare_proxies("different-account"), [])
        with sqlite3.connect(self.path) as reopened:
            rows = reopened.execute("SELECT exit_ip FROM proxies JOIN webshare_inventory USING(url) "
                                    "WHERE account=?", (account,)).fetchall()
        self.assertEqual(rows, [(new["exit_ip"],)])

    def test_responses_toggle_persists_via_api(self):
        field = "strip_cross_resource_responses_ids"
        _, eid = db.add_endpoint("https://unit.invalid")
        self.assertEqual(db.get_endpoint(eid)[field], 1)
        response = self.client.post("/admin/endpoint/update", json={"id": eid, field: False})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(M._sanitize_endpoint(db.get_endpoint(eid))[field], 0)
        self.assertEqual(F._targets({})[0][field], 0)
        with sqlite3.connect(self.path) as reopened:
            self.assertEqual(reopened.execute(f"SELECT {field} FROM endpoints WHERE id=?", (eid,)).fetchone(), (0,))

    def test_snippet_and_request_payload_are_stored_and_returned_redacted(self):
        detail = "quota exhausted " + TEST_KEY + " Bearer " + TEST_BEARER + " via " + TEST_PROXY
        db.add_log(status=502, note=detail, detail=detail, proxy=TEST_PROXY,
                   response_snippet=detail, req_body=json.dumps({"api_key": TEST_KEY}), final=1)
        log_id = db.recent_logs()[0]["id"]
        result = self.client.get("/admin/log/" + str(log_id))
        self.assertEqual(result.status_code, 200)
        row = db.log_detail(log_id)
        self.assertIn("quota exhausted", row["response_snippet"])
        self.assertNotIn("response_snippet", db.recent_logs()[0])
        for secret in (TEST_KEY, TEST_BEARER, TEST_USER, TEST_PASSWORD):
            self.assertNotIn(secret, json.dumps(row))

    def test_webshare_inventory_does_not_reenable_disabled_or_banned_proxy(self):
        db.upsert_webshare_inventory([{"url": TEST_PROXY, "exit_ip": "203.0.113.10"}])
        pid = db.list_proxies()[0]["id"]
        db.update_proxy(pid, enabled=0, status="banned")
        db.upsert_webshare_inventory([{"url": TEST_PROXY, "exit_ip": "203.0.113.10"}])
        self.assertEqual((db.get_proxy(pid)["enabled"], db.get_proxy(pid)["status"]), (0, "banned"))
        self.assertEqual(db.get_webshare_proxies(), [])

    def test_webshare_inventory_is_excluded_from_all_ordinary_scan_queries(self):
        db.upsert_webshare_inventory([{"url": TEST_PROXY, "exit_ip": "203.0.113.10"}])
        ws_pid = db.list_proxies()[0]["id"]
        db.update_proxy(ws_pid, status="unknown")
        db.add_proxy("http://ordinary.example:8080")
        for select in (db.get_best_proxies, db.get_untested_proxies,
                       db.get_batch_test_candidates, db.get_hot_pool_candidates):
            with self.subTest(query=select.__name__):
                selected = select()
                self.assertEqual(len(selected), 1)
                self.assertNotEqual(selected[0]["id"], ws_pid)

    def test_webshare_ordinary_guard_matches_the_proxy_host_not_credentials(self):
        db.add_proxy("http://webshare.io:unit@203.0.113.10:8080")
        db.add_proxy("http://webshare.io:8080")
        ordinary, webshare_exit = db.list_proxies()
        self.assertEqual([row["id"] for row in db.get_best_proxies()], [ordinary["id"]])
        db.update_proxy(ordinary["id"], ordinary_only=True, status="ok", success_count=1)
        db.update_proxy(webshare_exit["id"], ordinary_only=True, status="unhealthy")
        self.assertEqual(db.get_proxy(ordinary["id"])["success_count"], 1)
        self.assertEqual(db.get_proxy(webshare_exit["id"])["status"], "unknown")

    def test_data_directory_environment_override_is_preserved(self):
        spec = importlib.util.spec_from_file_location("app.gw21_db_probe", REPO / "app" / "db.py")
        probe = importlib.util.module_from_spec(spec)
        with patch.dict(os.environ, {"GATEWAY_DATA_DIR": self.directory.name}):
            spec.loader.exec_module(probe)
        self.assertEqual(probe.DATA_DIR, self.directory.name)
        self.assertEqual(probe.DB_PATH, str(self.path))
        self.assertIsNone(probe._conn)

    def test_existing_encrypted_cache_is_used_without_changing_key_or_cache(self):
        from cryptography.fernet import Fernet
        secret = Fernet.generate_key()
        cipher = Fernet(secret)
        key_path = Path(self.directory.name) / "webshare.key"
        key_path.write_bytes(secret)
        key_path.chmod(0o640)
        before = key_path.stat()
        cached = {"fetched_at": time.time(), "entries": [
            {"url": exit_candidate(1)["url"], "healthy": True, "cooldown_until": 0},
            {"url": exit_candidate(2)["url"], "healthy": True, "cooldown_until": 0},
        ]}
        encrypted_cache = cipher.encrypt(json.dumps(cached).encode("ascii")).decode("ascii")
        encrypted_token = cipher.encrypt(b"unit-legacy-api-value").decode("ascii")
        db.set_setting("webshare_api_key", encrypted_token)
        db.set_setting("webshare_pool_cache", encrypted_cache)
        tgt = {"id": 99, "use_webshare_proxy": 1, "webshare_auto_switch_on_key_change": 1}
        first = asyncio.run(webshare.candidates_for_key(tgt, "legacy-first-key"))
        second = asyncio.run(webshare.candidates_for_key(tgt, "legacy-second-key"))
        self.assertNotEqual(first[0]["exit_ip"], second[0]["exit_ip"])
        after = key_path.stat()
        self.assertEqual((before.st_ino, before.st_mtime_ns, before.st_mode),
                         (after.st_ino, after.st_mtime_ns, after.st_mode))
        self.assertTrue(key_path.read_bytes() == secret, "Encryption key content changed")
        self.assertTrue(db.get_setting("webshare_pool_cache") == encrypted_cache, "Encrypted cache changed")
        self.assertTrue(db.get_setting("webshare_api_key") == encrypted_token, "Encrypted API key changed")
        self.assertEqual(db.list_proxies(), [])

    def test_legacy_webshare_secrets_are_excluded_from_public_state(self):
        state = M._sanitize_state_settings({"webshare_api_key": "unit-encrypted-value",
                    "webshare_pool_cache": "unit-encrypted-cache", "webshare_enabled": "1"})
        self.assertNotIn("webshare_api_key", state)
        self.assertNotIn("webshare_pool_cache", state)
        self.assertEqual(state["webshare_enabled"], "1")


class DashboardSyntaxTests(unittest.TestCase):
    def test_inline_dashboard_javascript_parses(self):
        if not shutil.which("node"):
            self.skipTest("Node is unavailable")
        html = (REPO / "static" / "dashboard.html").read_text(encoding="utf-8")
        for attributes, script in re.findall(r"<script\b([^>]*)>(.*?)</script>", html, re.S | re.I):
            if script.strip() and "application/json" not in attributes:
                result = subprocess.run(["node", "--check", "-"], input=script, capture_output=True,
                                        text=True, check=False)
                self.assertEqual(result.returncode, 0, sanitize_log_text(result.stderr))


if __name__ == "__main__":
    unittest.main()
