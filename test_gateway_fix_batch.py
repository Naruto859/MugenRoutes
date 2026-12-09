import asyncio
import io
import json
import re
import sqlite3
import time
from unittest.mock import AsyncMock, patch

import pytest
import httpx
from starlette.requests import Request

from app import agent, db, filters, forwarder, hinglish, translate, webshare


@pytest.fixture
def database():
    connection = sqlite3.connect(":memory:")
    connection.row_factory = sqlite3.Row
    db._init(connection)
    with patch.object(db, "_conn", connection):
        yield connection
    connection.close()


def test_settings_and_foreign_keys(database):
    assert database.execute("PRAGMA foreign_keys").fetchone()[0] == 1
    # The password is no longer stored in plaintext: a fresh DB seeds a 64-char digest.
    assert len(db.admin_password_digest()) == 64
    assert db.get_setting("admin_password") == ""
    with pytest.raises(ValueError):
        db.update_settings({"auto_rotation": True, "read_timeout": "nan"})
    assert db.get_setting("auto_rotation") == "0"
    db.import_proxies([("http://unit.invalid:80", "unit", "http")])
    assert db.import_proxies([("http://unit.invalid:80", "unit", "http")]) == 0


def test_key_exhaustion_reset_and_promotion(database):
    _, eid = db.add_endpoint("https://unit.invalid", api_key="primary")
    db.update_endpoint(eid, extra_keys='["spare"]', daily_key_reset_ist="06:15")
    target = {"id": eid, "daily_key_reset_ist": "06:15"}
    keys = ["primary", "spare"]
    assert forwarder._select_key(target, keys)[0] == "primary"
    assert forwarder._select_key(target, keys, failed="primary")[0] == "spare"
    assert forwarder._select_key(target, keys)[0] == "spare"
    assert db.promote_endpoint_key(eid, 0)
    assert forwarder._select_key(target, keys)[0] == "spare"
    assert forwarder._select_key(target, keys, failed="spare") == (None, "All keys exhausted until 06:15 IST")
    assert forwarder._select_key(target, keys)[0] is None
    db.reset_endpoint_keys(eid)
    assert forwarder._select_key(target, keys)[0] == "spare"


def test_replacement_claim_is_plan_scoped_and_durable(database):
    assert db.claim_webshare_replacement("11", "192.0.2.1", 100, 160)
    assert not db.claim_webshare_replacement("11", "192.0.2.1", 170, 230)
    assert not db.claim_webshare_replacement("11", "192.0.2.2", 130, 190)
    assert db.claim_webshare_replacement("11", "192.0.2.2", 170, 230)


def test_agent_must_confirm_once(database):
    async def run():
        approvals = []
        await agent._agent_tool("set_setting", {"key": "auto_rotation", "value": "1"}, approvals)
        assert db.get_setting("auto_rotation") == "0"
        action = approvals[0]["id"]
        assert (await agent.confirm_action(action, True))["ok"]
        assert await agent.confirm_action(action, True) is None
        assert db.get_setting("auto_rotation") == "1"
    asyncio.run(run())


def test_client_auth_without_global_key_and_method_scoped_props(database):
    db.add_api_key("unit", "unit-client-key")

    async def request(method, path, key=None):
        async def receive():
            return {"type": "http.request", "body": b"", "more_body": False}
        headers = [(b"x-api-key", key.encode())] if key else []
        req = Request({"type": "http", "method": method, "path": "/" + path, "headers": headers}, receive)
        return await forwarder.forward(req, path)

    assert asyncio.run(request("POST", "v1/messages")).status_code == 401
    assert asyncio.run(request("POST", "v1/props")).status_code == 401
    assert asyncio.run(request("GET", "v1/props")).status_code == 200
    assert asyncio.run(request("POST", "v1/messages", "unit-client-key")).status_code == 400


def test_responses_filters_and_invalid_shapes(database):
    db.add_keyword("needle", "redact", "hidden")
    raw = b'{"instructions":"needle","input":[null,{"type":"message","content":[{"type":"input_text","text":"needle"}]}]}'
    _, _, count = filters.apply_filters(raw)
    assert count == 2
    assert filters.apply_filters(b"[]") == (b"[]", None, 0)
    assert forwarder._mutate_body(b"[]", True) == b"[]"


def test_parallel_choices_and_native_sse():
    assembler = forwarder.OpenAIAssembler()
    assembler.feed(None, json.dumps({"id": "chat", "choices": [
        {"index": 1, "delta": {"content": "second"}},
        {"index": 0, "delta": {"tool_calls": [{"index": 0, "id": "call", "function": {"name": "x", "arguments": "{"}}]}},
    ]}))
    assembler.feed(None, json.dumps({"choices": [
        {"index": 0, "delta": {"tool_calls": [{"index": 0, "function": {"arguments": "}"}}]}, "finish_reason": "tool_calls"},
        {"index": 1, "delta": {"content": " choice"}, "finish_reason": "stop"},
    ]}))
    result = assembler.result()
    assert result["choices"][0]["message"]["tool_calls"][0]["function"]["arguments"] == "{}"
    assert result["choices"][1]["message"]["content"] == "second choice"
    frames = forwarder._emit_assembled_as_sse(result, "openai", "openai")
    assert [choice["index"] for choice in json.loads(frames[0].split(b"data: ", 1)[1])["choices"]] == [0, 1]


def test_count_tokens_preserves_the_anthropic_side_route(database):
    _, eid = db.add_endpoint("https://unit.invalid/v1/messages", api_key="upstream-unit")
    db.update_endpoint(eid, proxy_fallback=0, proxy_priority='["direct"]')
    observed = []

    def handler(request):
        observed.append((request.url.path, json.loads(request.content)))
        return httpx.Response(200, json={"input_tokens": 7})

    async def run():
        request = Request({"type": "http", "method": "POST", "path": "/v1/messages/count_tokens", "headers": []})
        with patch.object(forwarder, "_build_client", side_effect=lambda *args:
                          httpx.AsyncClient(transport=httpx.MockTransport(handler))):
            return await forwarder._count_tokens(b'{"model":"unit","messages":[]}', {}, request)

    assert asyncio.run(run()).status_code == 200
    assert observed == [("/v1/messages/count_tokens", {"model": "unit", "messages": []})]


def test_exhausted_endpoint_skips_all_webshare_calls(database):
    _, eid = db.add_endpoint("https://unit.invalid", api_key="upstream-unit")
    # v3.0.6: a single-key endpoint is never parked, so "all keys exhausted" is now
    # only reachable when there IS a spare. Give this fixture a spare and park both,
    # which keeps the original intent (key exhaustion short-circuits before any
    # proxy work) while matching the new contract.
    db.update_endpoint(eid, use_webshare_proxy=1, daily_key_reset_ist="09:00",
                       extra_keys=json.dumps(["upstream-spare"]))
    now = time.time()
    for key in ("upstream-unit", "upstream-spare"):
        db.select_endpoint_key(eid, [webshare.key_fingerprint(key)], now,
                               webshare.key_fingerprint(key), now + 600)
    target = {"id": eid, "daily_key_reset_ist": "09:00"}
    assert forwarder._select_key(target, ["upstream-unit"], failed="upstream-unit")[0] is None
    db.set_setting("require_client_key", "0")

    async def run():
        async def receive():
            return {"type": "http.request", "body": b'{"messages":[],"stream":true}', "more_body": False}
        request = Request({"type": "http", "method": "POST", "path": "/v1/messages", "headers": []}, receive)
        with patch.object(webshare, "candidates_for_key", AsyncMock(side_effect=AssertionError)):
            return await forwarder.forward(request, "v1/messages")

    result = asyncio.run(run())
    assert result.status_code == 429
    # With parked keys on record the reported reset time is the earliest key expiry,
    # not the configured daily reset clock, so assert the message shape rather than
    # a hard-coded hour.
    assert b"All keys exhausted until " in result.body


HINDI = "\u092e\u0948\u0902\u0928\u0947 \u0915\u094d\u092f\u093e \u0915\u093f\u092f\u093e"
DEVANAGARI = re.compile(r"[\u0900-\u097f]")


def test_hinglish_protected_text_and_one_million_characters():
    assert hinglish.text(HINDI) == "maine kya kiya"
    protected = f"`{HINDI}` **{HINDI}** https://example.invalid/{HINDI.split()[0]} {{\"x\":\"{HINDI}\"}}"
    assert hinglish.text(protected) == protected
    unit = HINDI + " English "
    payload = (unit * (1_000_000 // len(unit) + 1))[:1_000_000]
    start = time.perf_counter()
    result = hinglish.text(payload)
    elapsed = time.perf_counter() - start
    assert elapsed < 2
    assert result.startswith("maine kya kiya English maine kya kiya")


@pytest.mark.parametrize("kind,field", [("anthropic", "system"), ("openai", "messages"), ("responses", "input")])
def test_local_toggle_never_calls_external_translation(kind, field):
    value = [{"role": "user", "content": HINDI}] if field == "messages" else HINDI
    raw = json.dumps({field: value}).encode()
    target = {"mode": translate.mode_of_dialect(kind), "fx_flags": '{"fx_translate_language":"1"}',
              "translation_config": '["google"]'}
    with patch.object(forwarder.language_translate, "translate_request_report", AsyncMock(side_effect=AssertionError)):
        output, _, changed = asyncio.run(forwarder._prepare_request(raw, kind, target))
    assert changed and b"maine kya kiya" in output


@pytest.mark.parametrize("kind", ["anthropic", "openai", "responses"])
@pytest.mark.parametrize("ensure_ascii", [True, False])
def test_outgoing_transliterates_every_json_value(kind, ensure_ascii):
    roman = "maine kya kiya"
    prompt = f'Before\n```python\nprint("{HINDI}")\n```\n`{HINDI}` **{HINDI}** <em>{HINDI}</em>'
    url = f"https://example.invalid/{HINDI.split()[0]}?q={HINDI.split()[1]}#anchor"
    inner = json.dumps({"label": HINDI, "ascii": 'quote " slash \\'}, ensure_ascii=ensure_ascii, indent=1)
    arguments = json.dumps({"child": inner, "list": [HINDI, 7, None], "url": url}, ensure_ascii=ensure_ascii)
    payloads = {
        "anthropic": {"system": prompt, "messages": [{"role": "user", "content": [
            {"type": "tool_result", "tool_use_id": "call_1", "content": [{"type": "text", "text": prompt}]},
            {"type": "tool_use", "id": "call_2", "name": "demo", "input": {"args": arguments}},
        ]}]},
        "openai": {"messages": [{"role": "developer", "content": prompt},
            {"role": "assistant", "tool_calls": [{"id": "call_1", "type": "function",
                "function": {"name": "demo", "arguments": arguments}}]},
            {"role": "tool", "tool_call_id": "call_1", "content": prompt}]},
        "responses": {"instructions": prompt, "input": [
            {"type": "function_call", "call_id": "call_1", "name": "demo", "arguments": arguments},
            {"type": "function_call_output", "call_id": "call_1", "output": {"result": prompt}},
        ]},
    }
    payload = dict(payloads[kind], metadata={"link": url, "data": [HINDI, {"nested": arguments}]})
    target = {"mode": translate.mode_of_dialect(kind), "strip_cross_resource_responses_ids": 0,
              "fx_flags": '{"fx_translate_language":"1"}'}
    wire = json.dumps(payload, ensure_ascii=ensure_ascii, indent=2).encode()
    output, format_changed, changed = asyncio.run(forwarder._prepare_request(wire, kind, target))
    result = json.loads(output)
    assert changed and not format_changed
    assert not DEVANAGARI.search(output.decode())
    assert not DEVANAGARI.search(json.dumps(result, ensure_ascii=False))
    assert result["metadata"]["link"] == "https://example.invalid/maine?q=kya#anchor"
    args = json.loads(result["metadata"]["data"][1]["nested"])
    assert args["list"] == [roman, 7, None]
    assert json.loads(args["child"]) == {"label": roman, "ascii": 'quote " slash \\'}
    assert not DEVANAGARI.search(json.dumps(args, ensure_ascii=False))
    rendered = json.dumps(result)
    for fragment in (f'print(\\"{roman}\\")', f'`{roman}`', f'**{roman}**', f'<em>{roman}</em>'):
        assert fragment in rendered


def test_outgoing_preserves_unrelated_json_escapes_and_spacing():
    wire = rb'{ "x" : "\u0061\ud83d\ude00\u092e\u0948\u0902\u0928\u0947\n\t\"\\", "ascii": "\\u092e" }'
    expected = rb'{ "x" : "\u0061\ud83d\ude00maine\n\t\"\\", "ascii": "\\u092e" }'
    assert hinglish.transform_request(wire) == (expected, True)
    assert json.loads(expected)["ascii"] == r"\u092e"


def test_outgoing_transliterates_escaped_json_in_markdown():
    snippet = json.dumps({"label": HINDI, "literal": r"\u092e"})
    value = f"Example\n```json\n{snippet}\n```"
    output, changed = hinglish.transform_request(json.dumps({"content": value}).encode())
    content = json.loads(output)["content"]
    assert changed
    assert content.startswith("Example\n```json\n") and content.endswith("\n```")
    assert json.loads(content.splitlines()[2]) == {"label": "maine kya kiya", "literal": r"\u092e"}


@pytest.mark.parametrize("wire", [rb'{"\u092e":"value"}', rb'{"x":"{\"\u092e\": 1}"}',
                                   rb'{"x":"\u092e"'])
def test_outgoing_rejects_hindi_keys_or_malformed_json(wire):
    with pytest.raises(ValueError):
        hinglish.transform_request(wire)


def test_outgoing_covers_the_entire_devanagari_range():
    for codepoint in range(0x0900, 0x0980):
        source = json.dumps([chr(codepoint)]).encode()
        output, changed = hinglish.transform_request(source)
        assert changed
        assert json.loads(output)[0].isascii() or json.loads(output)[0] == ""


def test_inbound_json_keeps_protected_content_and_tool_arguments():
    protected = f"`{HINDI}`"
    wire = json.dumps({"choices": [{"message": {"content": HINDI + " " + protected,
        "tool_calls": [{"function": {"arguments": HINDI}}]}}]}).encode()
    output, changed = hinglish.transform_body(wire, "openai")
    message = json.loads(output)["choices"][0]["message"]
    assert changed and message["content"] == "maine kya kiya " + protected
    assert message["tool_calls"][0]["function"]["arguments"] == HINDI


def test_stream_keeps_tool_arguments_and_joins_split_words():
    def frame(delta):
        return ("data: " + json.dumps({"choices": [{"index": 0, "delta": delta}]}) + "\n\n").encode()
    tool = {"tool_calls": [{"index": 0, "function": {"arguments": HINDI}}]}
    wire = frame({"content": HINDI[:2]}) + frame(tool) + frame({"content": HINDI[2:]}) + b"data: [DONE]\n\n"
    out = b"".join(hinglish.transform_sse(io.BytesIO(wire), "openai"))
    frames, _ = translate.iter_sse_frames(out)
    deltas = [json.loads(data)["choices"][0]["delta"] for _, data in frames if data != "[DONE]"]
    assert "".join(d.get("content", "") for d in deltas) == "maine kya kiya"
    assert deltas[1] == tool
