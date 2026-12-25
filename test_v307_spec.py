"""v3.0.7 specification tests.

Two features, both narrow enough to test without a live upstream:

1. Anthropic prompt caching
   - breakpoints are injected for Anthropic-dialect targets only
   - a body that already carries ``cache_control`` is returned untouched, so a
     caller can never be pushed past Anthropic's four-breakpoint limit
   - cache read AND cache write counts survive every dialect round trip
2. Native Gemini dialect
   - OpenAI <-> Gemini request/response translation, tools and images included
   - URL shape (model lives in the path) and auth (x-goog-api-key) are correct
   - streaming translators terminate on ``finishReason`` instead of a sentinel
"""
import json

import pytest

from app import translate
from app import forwarder
from app import main


# --------------------------------------------------------------------------- #
# Dialect registry
# --------------------------------------------------------------------------- #

def test_gemini_is_a_registered_dialect():
    assert "gemini" in translate.DIALECTS
    assert translate.mode_of_dialect("gemini") == "gemini"
    assert translate.dialect_of_mode("gemini") == "gemini"
    assert translate.dialect_of_mode("gemini_generate_content") == "gemini"


def test_detect_client_shape_recognises_native_gemini():
    assert translate.detect_client_shape(
        "v1beta/models/gemini-2.5-flash:generateContent",
        {"contents": [{"role": "user", "parts": [{"text": "hi"}]}]}) == "gemini"
    assert translate.detect_client_shape(
        "v1beta/models/gemini-2.5-pro:streamGenerateContent",
        {"contents": [{"parts": [{"text": "hi"}]}]}) == "gemini"
    # An OpenAI body must never be mistaken for Gemini just because of its path.
    assert translate.detect_client_shape(
        "v1/chat/completions", {"messages": [{"role": "user", "content": "hi"}]}) == "openai"


# --------------------------------------------------------------------------- #
# OpenAI -> Gemini request translation
# --------------------------------------------------------------------------- #

def test_oai_to_gemini_maps_system_messages_and_sampling():
    body = {
        "model": "gpt-x",
        "messages": [
            {"role": "system", "content": "you are terse"},
            {"role": "user", "content": "hello"},
        ],
        "max_tokens": 128,
        "temperature": 0.4,
        "top_p": 0.9,
    }
    out = translate.request_to("openai", "gemini", body)
    assert out["contents"][0]["parts"][0]["text"] == "hello"
    assert out["systemInstruction"]["parts"][0]["text"] == "you are terse"
    assert out["generationConfig"]["maxOutputTokens"] == 128
    assert out["generationConfig"]["temperature"] == 0.4
    assert out["generationConfig"]["topP"] == 0.9
    assert "messages" not in out


def test_oai_to_gemini_converts_tools_and_tool_messages():
    body = {
        "model": "gpt-x",
        "messages": [
            {"role": "user", "content": "weather?"},
            {"role": "assistant", "content": None,
             "tool_calls": [{"id": "call_1", "type": "function",
                             "function": {"name": "get_weather", "arguments": '{"city":"Asansol"}'}}]},
            {"role": "tool", "tool_call_id": "call_1", "content": "31C"},
        ],
        "tools": [{"type": "function",
                   "function": {"name": "get_weather", "description": "w",
                                "parameters": {"type": "object", "properties": {"city": {"type": "string"}}}}}],
        "tool_choice": "auto",
    }
    out = translate.request_to("openai", "gemini", body)
    decl = out["tools"][0]["functionDeclarations"][0]
    assert decl["name"] == "get_weather"
    assert decl["description"] == "w"
    assert "parameters" in decl
    # Gemini has only two content roles; a tool result rides in a "user" turn
    # carrying a functionResponse part, not in an OpenAI-style "tool" role.
    roles = [c["role"] for c in out["contents"]]
    assert set(roles) <= {"user", "model"}
    # The functionResponse must line up with the model's functionCall, or Gemini
    # rejects the turn with a malformed-history error.
    call_part = next(p for c in out["contents"] for p in c["parts"] if "functionCall" in p)
    resp_part = next(p for c in out["contents"] for p in c["parts"] if "functionResponse" in p)
    assert call_part["functionCall"]["name"] == resp_part["functionResponse"]["name"]
    assert resp_part["functionResponse"]["response"] == {"content": "31C"}


def test_oai_to_gemini_keeps_image_parts():
    body = {
        "model": "gpt-x",
        "messages": [{"role": "user", "content": [
            {"type": "text", "text": "what is this"},
            {"type": "image_url", "image_url": {"url": "data:image/png;base64,AAAABBBB"}},
        ]}],
    }
    out = translate.request_to("openai", "gemini", body)
    parts = out["contents"][0]["parts"]
    assert parts[0]["text"] == "what is this"
    assert parts[1]["inlineData"]["mimeType"] == "image/png"
    assert parts[1]["inlineData"]["data"] == "AAAABBBB"


def test_gemini_request_is_accepted_as_its_own_source():
    native = {"contents": [{"role": "user", "parts": [{"text": "hi"}]}],
              "generationConfig": {"maxOutputTokens": 32}}
    out = translate.request_to("gemini", "openai", native)
    assert out["messages"][-1]["content"] == "hi"
    assert out["max_tokens"] == 32


def test_anthropic_to_gemini_moves_system_out_of_messages():
    body = {"model": "claude", "max_tokens": 64, "system": "sys",
            "messages": [{"role": "user", "content": "hi"}]}
    out = translate.request_to("anthropic", "gemini", body)
    assert out["systemInstruction"]["parts"][0]["text"] == "sys"
    assert out["generationConfig"]["maxOutputTokens"] == 64
    assert out["contents"][0]["parts"][0]["text"] == "hi"


# --------------------------------------------------------------------------- #
# Gemini -> OpenAI response translation
# --------------------------------------------------------------------------- #

def test_gemini_response_to_oai_includes_cache_reads():
    resp = {
        "candidates": [{"content": {"parts": [{"text": "hello there"}]},
                        "finishReason": "STOP"}],
        "usageMetadata": {"promptTokenCount": 40, "candidatesTokenCount": 5,
                          "totalTokenCount": 45, "cachedContentTokenCount": 12},
    }
    out = translate.response_to("gemini", "openai", resp)
    choice = out["choices"][0]
    assert choice["message"]["content"] == "hello there"
    assert choice["finish_reason"] == "stop"
    assert out["usage"]["prompt_tokens"] == 40
    assert out["usage"]["completion_tokens"] == 5
    assert out["usage"]["prompt_tokens_details"]["cached_tokens"] == 12


def test_gemini_response_without_cache_fields_stays_clean():
    resp = {"candidates": [{"content": {"parts": [{"text": "x"}]}, "finishReason": "STOP"}],
            "usageMetadata": {"promptTokenCount": 3, "candidatesTokenCount": 1}}
    out = translate.response_to("gemini", "openai", resp)
    assert "prompt_tokens_details" not in out["usage"]


def test_gemini_response_to_anthropic_maps_usage_and_stop():
    resp = {"candidates": [{"content": {"parts": [{"text": "done"}]},
                            "finishReason": "MAX_TOKENS"}],
            "usageMetadata": {"promptTokenCount": 9, "candidatesTokenCount": 2,
                              "cachedContentTokenCount": 4}}
    out = translate.response_to("gemini", "anthropic", resp)
    assert out["content"][0]["text"] == "done"
    assert out["stop_reason"] == "max_tokens"
    assert out["usage"]["input_tokens"] == 9
    assert out["usage"]["output_tokens"] == 2
    assert out["usage"]["cache_read_input_tokens"] == 4


# --------------------------------------------------------------------------- #
# URL + auth shape
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("base,model,stream,expected", [
    ("https://gen.example.com", "gemini-2.5-flash", False,
     "https://gen.example.com/v1beta/models/gemini-2.5-flash:generateContent"),
    ("https://gen.example.com/v1beta", "gemini-2.5-pro", True,
     "https://gen.example.com/v1beta/models/gemini-2.5-pro:streamGenerateContent?alt=sse"),
    ("https://gen.example.com/v1beta/models", "models/gemini-2.5-flash", False,
     "https://gen.example.com/v1beta/models/gemini-2.5-flash:generateContent"),
    ("https://gen.example.com/v1beta/models/gemini-2.5-flash:generateContent",
     "gemini-2.5-flash", False,
     "https://gen.example.com/v1beta/models/gemini-2.5-flash:generateContent"),
])
def test_gemini_url_shape(base, model, stream, expected):
    assert forwarder._target_url(base, "v1beta/models", "gemini",
                                 model=model, stream=stream) == expected


def test_non_gemini_url_shape_is_unchanged():
    assert forwarder._target_url("https://api.anthropic.com", "v1/messages",
                                 "anthropic_messages") == "https://api.anthropic.com/v1/messages"
    assert forwarder._target_url("https://api.openai.com/v1", "v1/chat/completions",
                                 "chat_completions") == "https://api.openai.com/v1/chat/completions"


class _Req:
    def __init__(self, headers):
        self.headers = headers


def test_gemini_headers_use_goog_api_key_only():
    headers = forwarder._build_upstream_headers(
        _Req({"content-type": "application/json", "authorization": "Bearer client-key",
              "x-api-key": "client-key", "anthropic-version": "2023-06-01"}),
        "upstream-key", "gemini")
    lowered = {k.lower(): v for k, v in headers.items()}
    assert lowered["x-goog-api-key"] == "upstream-key"
    assert "authorization" not in lowered
    assert "x-api-key" not in lowered
    assert "anthropic-version" not in lowered


def test_cli_mimicry_is_per_endpoint_and_codex_ua_override_is_verbatim():
    request = _Req({"user-agent": "client-agent", "x-stainless-lang": "python"})
    untouched = forwarder._build_upstream_headers(request, "key", "openai", {})
    assert untouched["user-agent"] == "client-agent"
    assert untouched["x-stainless-lang"] == "python"

    codex = forwarder._build_upstream_headers(
        request, "key", "openai", {"codex_mimicry": 1,
                                    "user_agent_override": "  custom agent  "})
    assert codex["user-agent"] == "  custom agent  "
    assert codex["x-stainless-lang"] == "python"

    claude = forwarder._build_upstream_headers(
        request, "key", "anthropic", {"claude_mimicry": 1,
                                       "user_agent_override": "claude custom"})
    assert claude["user-agent"] == "claude custom"
    assert claude["x-stainless-lang"] == "node"
    assert claude["x-stainless-runtime"] == "node"


def test_cli_version_detection_is_cached_and_uses_fallback(monkeypatch):
    calls = []
    monkeypatch.setattr(forwarder.shutil, "which", lambda cli: "/usr/bin/" + cli)

    class Result:
        stdout = "codex-cli 0.181.2\n"
        stderr = ""
        returncode = 0

    def run(args, **kwargs):
        calls.append(args)
        return Result()

    monkeypatch.setattr(forwarder.subprocess, "run", run)
    forwarder._cli_user_agent.cache_clear()
    assert forwarder._cli_user_agent("codex").startswith("codex_cli_rs/0.181.2 (")
    assert forwarder._cli_user_agent("codex").startswith("codex_cli_rs/0.181.2 (")
    assert len(calls) == 1

    monkeypatch.setattr(forwarder.shutil, "which", lambda cli: None)
    forwarder._cli_user_agent.cache_clear()
    assert forwarder._cli_user_agent("codex") == "codex_cli_rs/0.180.0 (Ubuntu 26.04; x86_64)"
    forwarder._cli_user_agent.cache_clear()


def test_cli_version_failure_uses_fallback_even_if_stderr_has_version(monkeypatch):
    monkeypatch.setattr(forwarder.shutil, "which", lambda cli: "/usr/bin/" + cli)

    class Result:
        stdout = ""
        stderr = "error while checking version 9.9.9"
        returncode = 1

    monkeypatch.setattr(forwarder.subprocess, "run", lambda *args, **kwargs: Result())
    forwarder._cli_user_agent.cache_clear()
    assert forwarder._cli_user_agent("codex") == "codex_cli_rs/0.180.0 (Ubuntu 26.04; x86_64)"
    forwarder._cli_user_agent.cache_clear()


def test_user_agent_override_rejects_header_line_breaks():
    with pytest.raises(main.HTTPException):
        main._validated_endpoint_fields({"user_agent_override": "safe\r\nX-Injected: yes"})
    request = _Req({"user-agent": "client-agent"})
    with pytest.raises(ValueError):
        forwarder._build_upstream_headers(
            request, "key", "openai", {"codex_mimicry": 1,
                                        "user_agent_override": "safe\nInjected: yes"})


def test_gemini_url_never_doubles_the_version_segment():
    url = forwarder._target_url("https://gen.example.com/v1beta/", "v1beta/models",
                                "gemini", model="m", stream=False)
    assert url.count("/v1beta/") == 1


# --------------------------------------------------------------------------- #
# Anthropic prompt caching
# --------------------------------------------------------------------------- #

def _oai_body(system="sys", user="hi", tools=True):
    body = {"model": "gpt-x",
            "messages": [{"role": "system", "content": system},
                         {"role": "user", "content": user * 40}]}
    if tools:
        body["tools"] = [{"type": "function",
                          "function": {"name": "f", "parameters": {"type": "object"}}}]
    return body


def test_cache_control_is_injected_at_most_four_breakpoints():
    out, added = translate.apply_anthropic_cache_control(_oai_body())
    assert added >= 1
    assert added <= 3
    blocks = []

    def walk(node):
        if isinstance(node, dict):
            if "cache_control" in node:
                blocks.append(node)
            for value in node.values():
                walk(value)
        elif isinstance(node, list):
            for value in node:
                walk(value)

    walk(out)
    assert len(blocks) == added
    assert len(blocks) <= 4
    for block in blocks:
        assert block["cache_control"] == {"type": "ephemeral"}


def test_cache_control_is_not_double_marked():
    already = _oai_body()
    already["messages"][1]["content"] = [
        {"type": "text", "text": "hi", "cache_control": {"type": "ephemeral"}}]
    out, added = translate.apply_anthropic_cache_control(already)
    assert added == 0
    assert out is already or out == already


def test_cache_control_respects_existing_budget():
    # Three breakpoints already present: only one slot may be filled.
    body = _oai_body(tools=False)
    body["messages"] = [
        {"role": "system", "content": [{"type": "text", "text": "s",
                                        "cache_control": {"type": "ephemeral"}}]},
        {"role": "user", "content": [{"type": "text", "text": "a" * 10,
                                      "cache_control": {"type": "ephemeral"}}]},
        {"role": "assistant", "content": [{"type": "text", "text": "b",
                                           "cache_control": {"type": "ephemeral"}}]},
        {"role": "user", "content": "c" * 10},
    ]
    out, added = translate.apply_anthropic_cache_control(body)
    assert added <= 1


def test_cache_control_falls_back_to_newest_message():
    # No system prompt and no tools: the newest message must still be marked,
    # otherwise a plain chat caches nothing at all.
    out, added = translate.apply_anthropic_cache_control(
        {"model": "m", "max_tokens": 16,
         "messages": [{"role": "user", "content": "x" * 400}]})
    assert added == 1
    assert out["messages"][-1]["content"][0]["cache_control"] == {"type": "ephemeral"}


def test_forwarder_injection_is_idempotent():
    body = {"model": "m", "messages": [{"role": "user", "content": "hi"}]}
    once = forwarder._inject_anthropic_cache(json.dumps(body).encode())
    twice = forwarder._inject_anthropic_cache(once)
    assert twice == once
    assert json.dumps(json.loads(once)).count("cache_control") == 1


def test_forwarder_injection_marks_a_translated_anthropic_body():
    raw = json.dumps(_oai_body()).encode()
    injected = json.loads(forwarder._inject_anthropic_cache(raw))
    assert "cache_control" in json.dumps(injected)


def test_forwarder_injection_preserves_invalid_json():
    raw = b"{not json"
    assert forwarder._inject_anthropic_cache(raw) == raw


# --------------------------------------------------------------------------- #
# Cache read / write accounting round trips
# --------------------------------------------------------------------------- #

def test_anthropic_usage_carries_cache_write_to_oai_details():
    resp = {"id": "msg_1", "model": "claude", "content": [{"type": "text", "text": "ok"}],
            "stop_reason": "end_turn",
            "usage": {"input_tokens": 100, "output_tokens": 10,
                      "cache_read_input_tokens": 60, "cache_creation_input_tokens": 30}}
    out = translate.response_to("anthropic", "openai", resp)
    details = out["usage"]["prompt_tokens_details"]
    assert details["cached_tokens"] == 60
    assert details["cache_creation_tokens"] == 30


def test_cache_write_survives_the_return_trip_to_anthropic():
    oai = {"id": "c1", "model": "m", "choices": [{"index": 0, "finish_reason": "stop",
                                                 "message": {"role": "assistant", "content": "ok"}}],
           "usage": {"prompt_tokens": 100, "completion_tokens": 10, "total_tokens": 110,
                     "prompt_tokens_details": {"cached_tokens": 60,
                                               "cache_creation_tokens": 30}}}
    back = translate.response_to("openai", "anthropic", oai)
    assert back["usage"]["cache_read_input_tokens"] == 60
    assert back["usage"]["cache_creation_input_tokens"] == 30


def test_missing_cache_fields_produce_no_extra_keys():
    resp = {"id": "msg_2", "model": "claude", "content": [{"type": "text", "text": "ok"}],
            "stop_reason": "end_turn", "usage": {"input_tokens": 5, "output_tokens": 1}}
    out = translate.response_to("anthropic", "openai", resp)
    assert "prompt_tokens_details" not in out["usage"]


# --------------------------------------------------------------------------- #
# Streaming
# --------------------------------------------------------------------------- #

def _payload(chunk):
    """Strip the SSE envelope: translators are fed the raw JSON payload."""
    text = chunk.decode() if isinstance(chunk, bytes) else chunk
    return text[6:] if text.startswith("data: ") else text


def test_gemini_stream_terminates_on_finish_reason():
    assert translate.stream_terminated(
        "gemini", "", '{"candidates":[{"finishReason":"STOP"}]}') is True
    assert translate.stream_terminated(
        "gemini", "", '{"candidates":[{"content":{}}]}') is False


def test_gemini_to_oai_stream_emits_openai_chunks_and_usage():
    tr = translate.stream_translator("gemini", "openai")
    chunks = [
        b'data: {"candidates":[{"content":{"parts":[{"text":"he"}]}}]}',
        b'data: {"candidates":[{"content":{"parts":[{"text":"llo"}]},"finishReason":"STOP"}],'
        b'"usageMetadata":{"promptTokenCount":7,"candidatesTokenCount":2,'
        b'"cachedContentTokenCount":3}}',
    ]
    text = b"".join(b"".join(tr.feed("", _payload(chunk))) for chunk in chunks).decode()
    text += b"".join(tr.finalize()).decode()
    assert "he" in text and "llo" in text
    assert '"content": "he"' in text or '"content":"he"' in text
    payloads = [json.loads(line[6:]) for line in text.splitlines()
                if line.startswith("data: {")]
    assert any(p.get("choices") and p["choices"][0].get("finish_reason") == "stop"
               for p in payloads)
    usage = next(p["usage"] for p in payloads if p.get("usage"))
    assert usage["prompt_tokens"] == 7
    assert usage["prompt_tokens_details"]["cached_tokens"] == 3


def test_oai_to_gemini_stream_produces_gemini_frames():
    tr = translate.stream_translator("openai", "gemini")
    chunks = [
        b'data: {"choices":[{"index":0,"delta":{"content":"hi"},"finish_reason":null}]}',
        b'data: {"choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}',
    ]
    text = b"".join(b"".join(tr.feed("", _payload(chunk))) for chunk in chunks).decode()
    frames = [json.loads(line[6:]) for line in text.splitlines()
              if line.startswith("data: {")]
    assert any(f.get("candidates") for f in frames)
    assert any(f["candidates"][0].get("finishReason") == "STOP"
               for f in frames if f.get("candidates"))


def test_gemini_dialect_is_reachable_from_every_dialect():
    chain = translate.stream_translator
    for src, dst in (("gemini", "anthropic"), ("anthropic", "gemini"),
                     ("gemini", "responses"), ("responses", "gemini"),
                     ("gemini", "openai"), ("openai", "gemini")):
        assert chain(src, dst) is not None, f"{src}->{dst}"
