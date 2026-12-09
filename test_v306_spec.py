"""v3.0.6 spec gates (a-e), one test class per gate.

Gate a: a single-key endpoint is never marked exhausted, cooled down or locked out.
Gate b: rotation/reset controls exist only when there is a second saved key.
Gate c: removing a key asks for confirmation (source-level guard; UI proven in a browser).
Gate d: prompt-cache usage survives every dialect translation, and stays absent when
        the upstream never reported it.
Gate e: "+ Add Direct" persists on the create path too, and an exhausted proxy pool
        fails loudly instead of silently calling the origin from this server's IP.
"""

import asyncio
import json
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from starlette.requests import Request

from app import db, forwarder, main, proxy_pool, translate, webshare

ADMIN = "v306-admin-password"
URL = "https://v306.example"
PRIMARY = "v306-primary"
SPARE = "v306-spare"

# Verdicts a provider returns that say nothing about the key being unusable.
KEY_VERDICTS = (
    "402 Payment required",
    "429 rate limit exceeded",
    "quota has been exhausted",
    "insufficient quota",
    "401 invalid_api_key",
    "\u9884\u6263\u8d39\u989d\u5ea6\u5931\u8d25",
)


@pytest.fixture
def gw(tmp_path, monkeypatch):
    monkeypatch.setattr(db, "DB_PATH", str(tmp_path / "gateway.db"))
    monkeypatch.setattr(db, "DATA_DIR", str(tmp_path))
    monkeypatch.setattr(db, "_conn", None)
    monkeypatch.setattr(forwarder, "_EP_COOLDOWN", {})
    monkeypatch.setattr(forwarder, "_EP_KEY_COOLDOWN", set())
    monkeypatch.setattr(forwarder, "_DED_COOLDOWN", {})
    monkeypatch.setattr(proxy_pool, "ordered_for_request", lambda count: [])
    db.set_setting("admin_password", ADMIN)
    db.set_setting("require_client_key", "0")
    db.set_setting("fx_translate_language", "0")
    client = TestClient(main.app, headers={"x-admin-token": ADMIN})
    yield client
    client.close()
    db.conn().close()


def make_endpoint(*spares, priority='["direct"]'):
    _, eid = db.add_endpoint(URL, api_key=PRIMARY)
    db.update_endpoint(eid, extra_keys=json.dumps(list(spares)), proxy_priority=priority,
                       proxy_fallback=0)
    return eid


def target(eid):
    row = db.get_endpoint(eid)
    keys = [row["api_key"]] + [key for key in json.loads(row["extra_keys"] or "[]") if key]
    return dict(row, keys=keys, key=keys[0], mode="anthropic")


# ---------------------------------------------------------------- gate a


def test_gate_a_single_key_is_never_parked(gw):
    eid = make_endpoint()
    tgt = target(eid)
    for verdict in KEY_VERDICTS:
        key, detail = forwarder._select_key(tgt, tgt["keys"], failed=PRIMARY,
                                           refusal=verdict, tried=set())
        assert key is None, verdict
        assert detail, verdict
    assert db.endpoint_key_state(eid, time.time() + 1)[1] == {}
    assert forwarder._select_key(tgt, tgt["keys"])[0] == PRIMARY


def test_gate_a_single_key_verdict_does_not_arm_endpoint_cooldown(gw):
    eid = make_endpoint()
    forwarder._EP_COOLDOWN.clear()
    forwarder._note_endpoint_reject(target(eid), "402 Payment required, insufficient quota")
    assert eid not in forwarder._EP_COOLDOWN


def test_gate_a_db_choke_point_ignores_single_key(gw):
    single = make_endpoint()
    multi = make_endpoint(SPARE)
    now = time.time()
    single_hash = webshare.key_fingerprint(PRIMARY)
    db.select_endpoint_key(single, [single_hash], now, single_hash, now + 600)
    assert db.endpoint_key_state(single, now + 1)[1] == {}
    db.select_endpoint_key(multi, [single_hash], now, single_hash, now + 600)
    assert len(db.endpoint_key_state(multi, now + 1)[1]) == 1


def test_gate_a_stale_row_does_not_lock_the_only_key(gw):
    eid = make_endpoint()
    with db.conn() as conn:
        conn.execute("INSERT INTO endpoint_key_exhaustion VALUES (?,?,?)",
                     (eid, webshare.key_fingerprint(PRIMARY), time.time() + 600))
    assert forwarder._select_key(target(eid), [PRIMARY])[0] == PRIMARY


# ---------------------------------------------------------------- gate b


def test_gate_b_rotation_controls_flag_tracks_saved_key_count(gw):
    single = make_endpoint()
    multi = make_endpoint(SPARE)
    one = gw.get(f"/admin/endpoint/{single}/key-status").json()
    two = gw.get(f"/admin/endpoint/{multi}/key-status").json()
    assert (one["key_count"], one["rotation_controls"]) == (1, False)
    assert (two["key_count"], two["rotation_controls"]) == (2, True)


def test_gate_b_multi_key_still_rotates_and_parks(gw):
    eid = make_endpoint(SPARE)
    tgt = target(eid)
    key, _ = forwarder._select_key(tgt, tgt["keys"], failed=PRIMARY, refusal="402 quota",
                                   tried=set())
    assert key == SPARE
    assert len(db.endpoint_key_state(eid, time.time() + 1)[1]) == 1


def test_gate_b_dashboard_hides_all_rotation_controls_in_one_wrapper():
    html = Path("static/dashboard.html").read_text()
    start = html.index('<div class="krules" id="krulesWrap">')
    block = html[start:html.index("</div>", html.index('id="esResetKeys"'))]
    for marker in ("esKeyKw", "esKeyKwFill", "esDailyKeyReset", "esResetKeys"):
        assert marker in block, marker


# ---------------------------------------------------------------- gate c


def test_gate_c_key_removal_goes_through_confirm_dialog():
    html = Path("static/dashboard.html").read_text()
    block = html[html.index("#extraKeyList .kydel"):]
    block = block[:1400]
    assert "confirmDialog" in block
    assert "Remove API key" in block


# ---------------------------------------------------------------- gate d


def _frame_usage(frames, key):
    for frame in frames:
        text = frame.decode() if isinstance(frame, bytes) else frame
        for line in text.splitlines():
            if not line.startswith("data: "):
                continue
            payload = line[6:].strip()
            if payload == "[DONE]":
                continue
            obj = json.loads(payload)
            # Anthropic nests usage under message/response, OpenAI at the top level.
            candidates = [obj.get("usage"), (obj.get("message") or {}).get("usage")
                          if isinstance(obj.get("message"), dict) else None,
                          (obj.get("response") or {}).get("usage")
                          if isinstance(obj.get("response"), dict) else None]
            for usage in candidates:
                if not isinstance(usage, dict):
                    continue
                if key in usage \
                        or key in (usage.get("prompt_tokens_details") or {}) \
                        or key in (usage.get("input_tokens_details") or {}):
                    return usage
    return None


def test_gate_d_oai_to_anthropic_roundtrip_keeps_cached_tokens():
    resp = {"id": "chatcmpl-1", "model": "m",
            "choices": [{"index": 0, "finish_reason": "stop",
                         "message": {"role": "assistant", "content": "hi"}}],
            "usage": {"prompt_tokens": 100, "completion_tokens": 5, "total_tokens": 105,
                      "prompt_tokens_details": {"cached_tokens": 64}}}
    msg = translate.oai_response_to_anthropic(resp)
    assert msg["usage"]["input_tokens"] == 100
    assert msg["usage"]["cache_read_input_tokens"] == 64
    back = translate.anthropic_response_to_oai(msg)
    assert back["usage"]["prompt_tokens"] == 100
    assert back["usage"]["prompt_tokens_details"] == {"cached_tokens": 64}


def test_gate_d_absent_cache_fields_keep_the_old_shape():
    resp = {"id": "chatcmpl-2", "model": "m",
            "choices": [{"index": 0, "finish_reason": "stop",
                         "message": {"role": "assistant", "content": "hi"}}],
            "usage": {"prompt_tokens": 10, "completion_tokens": 2, "total_tokens": 12}}
    msg = translate.oai_response_to_anthropic(resp)
    assert msg["usage"] == {"input_tokens": 10, "output_tokens": 2}
    assert "prompt_tokens_details" not in translate.anthropic_response_to_oai(msg)["usage"]


def test_gate_d_anthropic_stream_to_oai_carries_cached_tokens():
    stream = translate.AnthropicToOaiStream("m")
    frames = []
    frames += stream.feed("message_start", json.dumps({
        "type": "message_start",
        "message": {"id": "m1", "usage": {"input_tokens": 100, "output_tokens": 1,
                                         "cache_read_input_tokens": 64}}}))
    frames += stream.feed("content_block_start", json.dumps({
        "type": "content_block_start", "index": 0,
        "content_block": {"type": "text", "text": ""}}))
    frames += stream.feed("content_block_delta", json.dumps({
        "type": "content_block_delta", "index": 0,
        "delta": {"type": "text_delta", "text": "hi"}}))
    frames += stream.feed("message_delta", json.dumps({
        "type": "message_delta", "delta": {"stop_reason": "end_turn"},
        "usage": {"output_tokens": 5}}))
    frames += stream.feed("message_stop", json.dumps({"type": "message_stop"}))
    frames += stream.finalize()
    usage = _frame_usage(frames, "cached_tokens")
    assert usage and usage["prompt_tokens_details"] == {"cached_tokens": 64}


def test_gate_d_oai_stream_to_anthropic_carries_cached_tokens():
    stream = translate.OaiToAnthropicStream("m")
    frames = stream.feed(None, json.dumps({
        "id": "c1", "choices": [{"index": 0, "delta": {"role": "assistant", "content": "hi"},
                                 "finish_reason": None}],
        "usage": {"prompt_tokens": 100, "completion_tokens": 1,
                  "prompt_tokens_details": {"cached_tokens": 64}}}))
    frames += stream.feed(None, json.dumps({
        "id": "c1", "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}],
        "usage": {"prompt_tokens": 100, "completion_tokens": 5,
                  "prompt_tokens_details": {"cached_tokens": 64}}}))
    frames += stream.feed(None, "[DONE]")
    frames += stream.finalize()
    usage = _frame_usage(frames, "cache_read_input_tokens")
    assert usage and usage["cache_read_input_tokens"] == 64


def test_gate_d_responses_roundtrip_keeps_cached_tokens():
    resp = {"id": "resp-1", "model": "m",
            "choices": [{"index": 0, "finish_reason": "stop",
                         "message": {"role": "assistant", "content": "hi"}}],
            "usage": {"prompt_tokens": 100, "completion_tokens": 5, "total_tokens": 105,
                      "prompt_tokens_details": {"cached_tokens": 64}}}
    converted = translate.oai_response_to_responses(resp)
    assert converted["usage"]["input_tokens_details"] == {"cached_tokens": 64}
    back = translate.responses_response_to_anthropic(converted)
    assert back["usage"]["cache_read_input_tokens"] == 64
    assert translate.responses_response_to_oai(converted)["usage"][
        "prompt_tokens_details"] == {"cached_tokens": 64}


def test_gate_d_responses_stream_completed_envelope_carries_cached_tokens():
    stream = translate.OaiToResponsesStream("m")
    frames = stream.feed(None, json.dumps({
        "id": "c1", "choices": [{"index": 0, "delta": {"role": "assistant", "content": "hi"},
                                 "finish_reason": "stop"}],
        "usage": {"prompt_tokens": 100, "completion_tokens": 5, "total_tokens": 105,
                  "prompt_tokens_details": {"cached_tokens": 64}}}))
    frames += stream.feed(None, "[DONE]")
    frames += stream.finalize()
    usage = _frame_usage(frames, "cached_tokens")
    assert usage and usage["input_tokens_details"] == {"cached_tokens": 64}


# ---------------------------------------------------------------- gate e


def test_gate_e_add_endpoint_persists_direct_and_custom_proxies(gw):
    created = gw.post("/admin/endpoint/add", json={
        "url": URL + "/created", "api_mode": "anthropic_messages", "api_key": "v306-create",
        "name": "add-direct", "proxy_priority": '["direct"]',
        "custom_proxies": '["http://192.0.2.9:8080"]', "proxy_fallback": 0})
    assert created.status_code == 200, created.text
    row = db.get_endpoint(created.json()["id"])
    assert json.loads(row["proxy_priority"]) == ["direct"]
    assert json.loads(row["custom_proxies"]) == ["http://192.0.2.9:8080"]
    assert row["proxy_fallback"] == 0


def test_gate_e_add_endpoint_rejects_unknown_priority_entries(gw):
    bad = gw.post("/admin/endpoint/add", json={
        "url": URL + "/bad", "api_key": "v306-bad", "proxy_priority": '["nonsense"]'})
    assert bad.status_code == 400


def test_gate_e_exhausted_pool_is_named_and_never_direct(gw):
    eid = make_endpoint(priority="[]")
    tgt = target(eid)
    assert forwarder._resolve_candidates(tgt, set(), 1, attempt_idx=0) == []
    assert tgt["_proxy_unavailable"] == forwarder.PROXY_EXHAUSTED_MESSAGE
    assert "no usable exit IP" in forwarder.PROXY_EXHAUSTED_MESSAGE


def test_gate_e_direct_client_needs_an_explicit_direct_route(gw):
    with pytest.raises(forwarder.ProxyConfigurationError):
        forwarder._build_client([{"id": "direct", "url": ""}], 5.0)


def test_gate_e_forward_returns_the_explicit_503(gw):
    make_endpoint(priority="[]")

    async def run():
        async def receive():
            return {"type": "http.request",
                    "body": b'{"model":"m","messages":[{"role":"user","content":"hi"}]}',
                    "more_body": False}
        request = Request({"type": "http", "method": "POST", "path": "/v1/messages",
                           "headers": []}, receive)
        return await forwarder.forward(request, "v1/messages")

    result = asyncio.run(run())
    assert result.status_code == 503
    assert forwarder.PROXY_EXHAUSTED_MESSAGE.encode() in result.body
