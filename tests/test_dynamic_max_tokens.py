"""3-layer dynamic max_tokens architecture tests."""
import asyncio
import json
from pathlib import Path
from unittest.mock import patch

import httpx
import pytest
from fastapi.testclient import TestClient
from starlette.requests import Request

from app import db, forwarder, main, proxy_pool, translate, webshare

ADMIN = "fixture-admin-password"


@pytest.fixture
def gateway(tmp_path, monkeypatch):
    monkeypatch.setattr(db, "DB_PATH", str(tmp_path / "gateway.db"))
    monkeypatch.setattr(db, "DATA_DIR", str(tmp_path))
    monkeypatch.setattr(db, "_conn", None)
    monkeypatch.setattr(forwarder, "_EP_COOLDOWN", {})
    monkeypatch.setattr(forwarder, "_DED_COOLDOWN", {})
    monkeypatch.setattr(forwarder, "_EP_MAX_OUTPUT_CAP", {})
    for state in (
        "_assignments",
        "_last_selected",
        "_inventory_verified_at",
        "_inventory_retry_after_failure",
        "_transport_health",
        "_transport_failed_at",
    ):
        monkeypatch.setattr(webshare, state, {})
    monkeypatch.setattr(proxy_pool, "ordered_for_request", lambda count: [])
    db.set_setting("admin_password", ADMIN)
    db.set_setting("require_client_key", "0")
    db.set_setting("fx_translate_language", "0")
    db.set_setting("fx_early_ping", "0")
    client = TestClient(main.app, headers={"x-admin-token": ADMIN})
    yield client
    client.close()
    db.conn().close()


def _make_asgi_request(path: str, payload: dict) -> Request:
    raw = json.dumps(payload).encode("utf-8")
    sent = False

    async def receive():
        nonlocal sent
        if sent:
            return {"type": "http.request", "body": b"", "more_body": False}
        sent = True
        return {"type": "http.request", "body": raw, "more_body": False}

    scope = {
        "type": "http",
        "method": "POST",
        "path": "/" + path.lstrip("/"),
        "headers": [(b"content-type", b"application/json")],
        "client": ("127.0.0.1", 12345),
    }
    return Request(scope, receive)


# --------------------------------------------------------------------------- #
# Layer 1: Pass-through, Smart Omit & 16384 Anthropic Fallback
# --------------------------------------------------------------------------- #


def test_oai_to_anthropic_uses_16384_fallback_when_omitted():
    out = translate.oai_request_to_anthropic({
        "model": "deepseek-v4.1-flash",
        "messages": [{"role": "user", "content": "hi"}],
    })
    assert out["max_tokens"] == 16384


def test_oai_to_anthropic_passes_through_large_and_variant_limits():
    for key in ("max_tokens", "max_completion_tokens", "max_output_tokens"):
        out = translate.oai_request_to_anthropic({
            "model": "deepseek-v4.1-flash",
            key: 131072,
            "messages": [{"role": "user", "content": "hi"}],
        })
        assert out["max_tokens"] == 131072


def test_responses_to_anthropic_uses_16384_fallback_and_passes_through():
    omitted = translate.request_to("responses", "anthropic", {
        "model": "m",
        "input": "hello",
    })
    assert omitted["max_tokens"] == 16384

    explicit = translate.request_to("responses", "anthropic", {
        "model": "m",
        "input": "hello",
        "max_output_tokens": 65536,
    })
    assert explicit["max_tokens"] == 65536


def test_openai_compatible_upstreams_omit_when_client_omits():
    oai_out = translate.request_to("anthropic", "openai", {
        "model": "m",
        "messages": [{"role": "user", "content": "hi"}],
    })
    assert "max_tokens" not in oai_out

    resp_out = translate.request_to("openai", "responses", {
        "model": "m",
        "messages": [{"role": "user", "content": "hi"}],
    })
    assert "max_output_tokens" not in resp_out
    assert "max_tokens" not in resp_out

    gem_out = translate.request_to("openai", "gemini", {
        "model": "m",
        "messages": [{"role": "user", "content": "hi"}],
    })
    assert "maxOutputTokens" not in gem_out.get("generationConfig", {})


def test_prepare_request_endpoint_override_and_clamping(gateway):
    # OpenAI-compatible target omits when client omits, even if endpoint cap is set
    oai_tgt = {"id": 10, "mode": "chat_completions", "max_output_tokens": 32768}
    raw_omit = json.dumps({"model": "m", "messages": [{"role": "user", "content": "hi"}]}).encode()
    prepared, _, _ = asyncio.run(forwarder._prepare_request(raw_omit, "openai", oai_tgt))
    assert "max_tokens" not in json.loads(prepared)

    # Explicit client limit > endpoint cap gets clamped; lower client limit stays untouched
    raw_high = json.dumps({"model": "m", "max_completion_tokens": 65536, "messages": [{"role": "user", "content": "hi"}]}).encode()
    prepared_high, _, _ = asyncio.run(forwarder._prepare_request(raw_high, "openai", oai_tgt))
    assert json.loads(prepared_high)["max_completion_tokens"] == 32768

    raw_low = json.dumps({"model": "m", "max_tokens": 4096, "messages": [{"role": "user", "content": "hi"}]}).encode()
    prepared_low, _, _ = asyncio.run(forwarder._prepare_request(raw_low, "openai", oai_tgt))
    assert json.loads(prepared_low)["max_tokens"] == 4096

    # Anthropic target uses endpoint max_output_tokens when client omits, else 16384
    anth_auto = {"id": 11, "mode": "anthropic_messages", "max_output_tokens": None}
    anth_64k = {"id": 12, "mode": "anthropic_messages", "max_output_tokens": 65536}
    anth_8k = {"id": 13, "mode": "anthropic_messages", "max_output_tokens": 8192}

    p_auto, _, _ = asyncio.run(forwarder._prepare_request(raw_omit, "openai", anth_auto))
    p_64k, _, _ = asyncio.run(forwarder._prepare_request(raw_omit, "openai", anth_64k))
    assert json.loads(p_auto)["max_tokens"] == 16384
    assert json.loads(p_64k)["max_tokens"] == 65536

    # Explicit client value clamped only if endpoint cap is lower
    raw_32k = json.dumps({"model": "m", "max_tokens": 32768, "messages": [{"role": "user", "content": "hi"}]}).encode()
    p_keep, _, _ = asyncio.run(forwarder._prepare_request(raw_32k, "openai", anth_64k))
    p_clamp, _, _ = asyncio.run(forwarder._prepare_request(raw_32k, "openai", anth_8k))
    assert json.loads(p_keep)["max_tokens"] == 32768
    assert json.loads(p_clamp)["max_tokens"] == 8192


# --------------------------------------------------------------------------- #
# Layer 2: Per-Endpoint Store, Admin Routes & Dashboard UI
# --------------------------------------------------------------------------- #


def test_endpoint_max_output_tokens_persistence_and_validation(gateway):
    # Backwards-compatible add without max_output_tokens -> None (Auto)
    r1 = gateway.post("/admin/endpoint/add", json={
        "url": "https://a.example",
        "api_mode": "anthropic_messages",
        "model_override": "deepseek-v4.1-flash",
    })
    assert r1.status_code == 200
    eid1 = r1.json()["id"]
    assert db.get_endpoint(eid1)["max_output_tokens"] is None

    # Add with explicit max_output_tokens
    r2 = gateway.post("/admin/endpoint/add", json={
        "url": "https://b.example",
        "api_mode": "anthropic_messages",
        "max_output_tokens": 65536,
    })
    assert r2.status_code == 200
    eid2 = r2.json()["id"]
    assert db.get_endpoint(eid2)["max_output_tokens"] == 65536

    # Update to 32768, clear learned cap, then reset to blank (Auto -> None)
    forwarder._EP_MAX_OUTPUT_CAP[eid2] = 8192
    ep2 = db.get_endpoint(eid2)
    u1 = gateway.post("/admin/endpoint/update", json={
        "id": eid2,
        "key_revision": ep2["key_revision"],
        "max_output_tokens": 32768,
    })
    assert u1.status_code == 200
    assert u1.json()["endpoint"]["max_output_tokens"] == 32768
    assert eid2 not in forwarder._EP_MAX_OUTPUT_CAP

    u2 = gateway.post("/admin/endpoint/update", json={
        "id": eid2,
        "key_revision": u1.json()["endpoint"]["key_revision"],
        "max_output_tokens": "",
    })
    assert u2.status_code == 200
    assert u2.json()["endpoint"]["max_output_tokens"] is None

    # Invalid values rejected with 400
    for bad in (0, -10, "abc", True, 12.5):
        rb = gateway.post("/admin/endpoint/update", json={
            "id": eid2,
            "key_revision": u2.json()["endpoint"]["key_revision"],
            "max_output_tokens": bad,
        })
        assert rb.status_code == 400, f"expected 400 for {bad!r}"


def test_dashboard_exposes_max_output_tokens_controls():
    html = Path("/root/gw-preview/repo/static/dashboard.html").read_text(encoding="utf-8")
    assert 'id="epMaxOutputTokens"' in html
    assert 'id="esMaxOutputTokens"' in html
    assert "Max Output Tokens" in html


# --------------------------------------------------------------------------- #
# Layer 3: Targeted 1x Auto-Clamp Retry on 400 Overflow
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize("err_text,cur,expected_limit,expected_cache", [
    ("max_tokens: 65536 > 8192, which is the maximum allowed number of output tokens", 65536, 8192, True),
    ("Invalid 'max_tokens': must be <= 16384", 32768, 16384, True),
    ("Range of max_tokens should be [1, 8192]", 16384, 8192, True),
    ("max_tokens is too large for this model", 16384, 8192, True),
    ("input length and `max_tokens` exceed context limit: 195000 + 16384 > 200000", 16384, 5000, False),
    ("This model's maximum context length is 128000 tokens. However, you requested 136384 tokens (120000 in the messages, 16384 in the completion).", 16384, 8000, False),
    ("This model's maximum context length is 128000 tokens. However, you requested 140000 tokens (130000 in the messages, 10000 in the completion).", 10000, None, False),
    ("prompt is too long: 210000 tokens > 200000 maximum", 4096, None, False),
])
def test_resolve_400_max_tokens_limit(err_text, cur, expected_limit, expected_cache):
    limit, cache = forwarder._resolve_400_max_tokens_limit(err_text, cur)
    assert limit == expected_limit
    assert cache is expected_cache


def _install_mock_transport(monkeypatch, handler):
    real_async_client = httpx.AsyncClient
    transport = httpx.MockTransport(handler)

    def fake_build_client(candidates, timeout, hedge_id=None, **kwargs):
        return real_async_client(transport=transport, timeout=timeout)

    monkeypatch.setattr(forwarder, "_build_client", fake_build_client)


def test_400_auto_clamp_retries_once_and_caches_cap_non_stream(gateway, monkeypatch):
    _, eid = db.add_endpoint("https://mock-anth.invalid", api_mode="anthropic_messages", api_key="k1")
    db.update_endpoint(eid, proxy_fallback=0, proxy_priority='["direct"]', max_retries=1)
    db.set_setting("max_retries", "1")
    db.set_setting("fx_upstream_streaming", "0")

    sent_payloads = []

    def handler(request: httpx.Request):
        body = json.loads(request.content.decode("utf-8"))
        sent_payloads.append(body)
        if body.get("max_tokens", 0) > 8192:
            return httpx.Response(400, json={
                "type": "error",
                "error": {"type": "invalid_request_error", "message": "max_tokens: 32768 > 8192, which is the maximum allowed number of output tokens"},
            })
        return httpx.Response(200, json={
            "id": "msg_1",
            "type": "message",
            "role": "assistant",
            "model": "claude-test",
            "content": [{"type": "text", "text": "ok"}],
            "stop_reason": "end_turn",
            "usage": {"input_tokens": 10, "output_tokens": 2},
        })

    _install_mock_transport(monkeypatch, handler)

    # First request sends 32768 -> 400 -> 1x same-endpoint retry with 8192 -> 200
    req1 = _make_asgi_request("v1/chat/completions", {
        "model": "claude-test",
        "max_tokens": 32768,
        "messages": [{"role": "user", "content": "hi"}],
        "stream": False,
    })
    resp1 = asyncio.run(forwarder.forward(req1, "v1/chat/completions"))
    assert resp1.status_code == 200
    assert [p["max_tokens"] for p in sent_payloads] == [32768, 8192]
    assert forwarder._EP_MAX_OUTPUT_CAP[eid] == 8192

    # Second request uses cached learned cap immediately (single upstream call)
    sent_payloads.clear()
    req2 = _make_asgi_request("v1/chat/completions", {
        "model": "claude-test",
        "max_tokens": 65536,
        "messages": [{"role": "user", "content": "hi again"}],
        "stream": False,
    })
    resp2 = asyncio.run(forwarder.forward(req2, "v1/chat/completions"))
    assert resp2.status_code == 200
    assert [p["max_tokens"] for p in sent_payloads] == [8192]


def test_400_auto_clamp_retries_once_openai_stream(gateway, monkeypatch):
    _, eid = db.add_endpoint("https://mock-oai.invalid/v1", api_mode="chat_completions", api_key="k1")
    db.update_endpoint(eid, proxy_fallback=0, proxy_priority='["direct"]')
    db.set_setting("max_retries", "1")

    sent_payloads = []

    def handler(request: httpx.Request):
        body = json.loads(request.content.decode("utf-8"))
        sent_payloads.append(body)
        if body.get("max_tokens", 0) > 4096:
            return httpx.Response(400, json={
                "error": {"message": "Invalid 'max_tokens': must be <= 4096", "type": "invalid_request_error"},
            })
        sse = (
            'data: {"id":"c1","object":"chat.completion.chunk","choices":[{"index":0,"delta":{"content":"hi"},"finish_reason":null}]}\n\n'
            'data: {"id":"c1","object":"chat.completion.chunk","choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}\n\n'
            "data: [DONE]\n\n"
        )
        return httpx.Response(200, headers={"content-type": "text/event-stream"}, content=sse.encode("utf-8"))

    _install_mock_transport(monkeypatch, handler)

    async def call_stream():
        req = _make_asgi_request("v1/chat/completions", {
            "model": "m",
            "max_tokens": 16384,
            "messages": [{"role": "user", "content": "hi"}],
            "stream": True,
        })
        resp = await forwarder.forward(req, "v1/chat/completions")
        chunks = []
        async for ch in resp.body_iterator:
            chunks.append(ch if isinstance(ch, bytes) else ch.encode())
        return resp.status_code, b"".join(chunks).decode("utf-8")

    status, body_text = asyncio.run(call_stream())
    assert status == 200
    assert "[DONE]" in body_text
    assert [p["max_tokens"] for p in sent_payloads] == [16384, 4096]
    assert forwarder._EP_MAX_OUTPUT_CAP[eid] == 4096


def test_400_auto_clamp_retries_once_anthropic_stream(gateway, monkeypatch):
    _, eid = db.add_endpoint("https://mock-anth-stream.invalid", api_mode="anthropic_messages", api_key="k1")
    db.update_endpoint(eid, proxy_fallback=0, proxy_priority='["direct"]')
    db.set_setting("max_retries", "1")

    sent_payloads = []

    def handler(request: httpx.Request):
        body = json.loads(request.content.decode("utf-8"))
        sent_payloads.append(body)
        if body.get("max_tokens", 0) > 8192:
            return httpx.Response(400, json={
                "type": "error",
                "error": {"type": "invalid_request_error", "message": "max_tokens: 65536 > 8192, which is the maximum allowed number of output tokens"},
            })
        sse = (
            'event: message_start\ndata: {"type":"message_start","message":{"id":"m1","type":"message","role":"assistant","content":[],"model":"claude-test","stop_reason":null,"usage":{"input_tokens":5,"output_tokens":0}}}\n\n'
            'event: content_block_start\ndata: {"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}\n\n'
            'event: content_block_delta\ndata: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"hello"}}\n\n'
            'event: content_block_stop\ndata: {"type":"content_block_stop","index":0}\n\n'
            'event: message_delta\ndata: {"type":"message_delta","delta":{"stop_reason":"end_turn","stop_sequence":null},"usage":{"output_tokens":2}}\n\n'
            'event: message_stop\ndata: {"type":"message_stop"}\n\n'
        )
        return httpx.Response(200, headers={"content-type": "text/event-stream"}, content=sse.encode("utf-8"))

    _install_mock_transport(monkeypatch, handler)

    async def call_stream():
        req = _make_asgi_request("v1/messages", {
            "model": "claude-test",
            "max_tokens": 65536,
            "messages": [{"role": "user", "content": "hi"}],
            "stream": True,
        })
        resp = await forwarder.forward(req, "v1/messages")
        chunks = []
        async for ch in resp.body_iterator:
            chunks.append(ch if isinstance(ch, bytes) else ch.encode())
        return resp.status_code, b"".join(chunks).decode("utf-8")

    status, body_text = asyncio.run(call_stream())
    assert status == 200
    assert "message_stop" in body_text
    assert [p["max_tokens"] for p in sent_payloads] == [65536, 8192]
    assert forwarder._EP_MAX_OUTPUT_CAP[eid] == 8192


def test_400_auto_clamp_retries_at_most_once_on_repeated_400(gateway, monkeypatch):
    _, eid = db.add_endpoint("https://always-400.invalid", api_mode="anthropic_messages", api_key="k1")
    db.update_endpoint(eid, proxy_fallback=0, proxy_priority='["direct"]')
    db.set_setting("fx_upstream_streaming", "0")

    sent_payloads = []

    def handler(request: httpx.Request):
        body = json.loads(request.content.decode("utf-8"))
        sent_payloads.append(body)
        return httpx.Response(400, json={
            "type": "error",
            "error": {"message": "max_tokens is too large"},
        })

    _install_mock_transport(monkeypatch, handler)
    req = _make_asgi_request("v1/chat/completions", {
        "model": "claude-test",
        "max_tokens": 32768,
        "messages": [{"role": "user", "content": "hi"}],
        "stream": False,
    })
    resp = asyncio.run(forwarder.forward(req, "v1/chat/completions"))
    assert resp.status_code == 400
    assert [p["max_tokens"] for p in sent_payloads] == [32768, 16384]


def test_context_sum_overflow_retries_without_poisoning_endpoint_cap(gateway, monkeypatch):
    _, eid = db.add_endpoint("https://ctx-sum.invalid", api_mode="anthropic_messages", api_key="k1")
    db.update_endpoint(eid, proxy_fallback=0, proxy_priority='["direct"]')
    db.set_setting("fx_upstream_streaming", "0")

    sent_payloads = []

    def handler(request: httpx.Request):
        body = json.loads(request.content.decode("utf-8"))
        sent_payloads.append(body)
        if body.get("max_tokens", 0) > 5000 and len(sent_payloads) == 1:
            return httpx.Response(400, json={
                "type": "error",
                "error": {"message": "input length and `max_tokens` exceed context limit: 195000 + 16384 > 200000"},
            })
        return httpx.Response(200, json={
            "id": "msg_3",
            "type": "message",
            "role": "assistant",
            "model": "claude-test",
            "content": [{"type": "text", "text": "ok"}],
            "stop_reason": "end_turn",
            "usage": {"input_tokens": 10, "output_tokens": 2},
        })

    _install_mock_transport(monkeypatch, handler)
    req = _make_asgi_request("v1/chat/completions", {
        "model": "claude-test",
        "messages": [{"role": "user", "content": "hi"}],
        "stream": False,
    })
    resp = asyncio.run(forwarder.forward(req, "v1/chat/completions"))
    assert resp.status_code == 200
    assert [p["max_tokens"] for p in sent_payloads] == [16384, 5000]
    assert eid not in forwarder._EP_MAX_OUTPUT_CAP


def test_unrelated_400_still_fails_over_untouched(gateway, monkeypatch):
    _, eid1 = db.add_endpoint("https://ep1.invalid", api_mode="anthropic_messages", api_key="k1")
    _, eid2 = db.add_endpoint("https://ep2.invalid", api_mode="anthropic_messages", api_key="k2")
    db.update_endpoint(eid1, proxy_fallback=0, proxy_priority='["direct"]')
    db.update_endpoint(eid2, proxy_fallback=0, proxy_priority='["direct"]')
    db.set_setting("fx_upstream_streaming", "0")

    hosts = []

    def handler(request: httpx.Request):
        hosts.append(request.url.host)
        if request.url.host == "ep1.invalid":
            return httpx.Response(400, json={"error": {"message": "prompt is too long: 210000 tokens > 200000 maximum"}})
        return httpx.Response(200, json={
            "id": "msg_2",
            "type": "message",
            "role": "assistant",
            "model": "claude-test",
            "content": [{"type": "text", "text": "ok from ep2"}],
            "stop_reason": "end_turn",
            "usage": {"input_tokens": 10, "output_tokens": 3},
        })

    _install_mock_transport(monkeypatch, handler)
    req = _make_asgi_request("v1/chat/completions", {
        "model": "claude-test",
        "max_tokens": 16384,
        "messages": [{"role": "user", "content": "hi"}],
        "stream": False,
    })
    resp = asyncio.run(forwarder.forward(req, "v1/chat/completions"))
    assert resp.status_code == 200
    assert hosts == ["ep1.invalid", "ep2.invalid"]
    assert eid1 not in forwarder._EP_MAX_OUTPUT_CAP
