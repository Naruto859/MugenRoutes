import asyncio
import json
import sqlite3

import httpx
import pytest

from app import db, forwarder, main, translate


@pytest.fixture
def database(monkeypatch):
    connection = sqlite3.connect(":memory:")
    connection.row_factory = sqlite3.Row
    db._init(connection)
    monkeypatch.setattr(db, "_conn", connection)
    db.update_settings({"gateway_key": "unit-client", "fx_translate_format": "1"})
    yield
    connection.close()


def post(path, body, headers):
    async def send():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=main.app),
                                     base_url="http://gateway.invalid") as client:
            return await client.post(path, json=body, headers=headers)
    return asyncio.run(send())


def mock_upstream(monkeypatch, handler):
    upstream = httpx.MockTransport(handler)
    monkeypatch.setattr(forwarder, "_build_client",
                        lambda *args: httpx.AsyncClient(transport=upstream))


def add_endpoint(base, mode):
    _, endpoint_id = db.add_endpoint(base, api_mode=mode, api_key="unit-upstream",
                                     model_override="upstream-model")
    db.update_endpoint(endpoint_id, custom_proxies='["http://proxy.invalid:8000"]', proxy_fallback=0)
    return endpoint_id


MESSAGES = [{"role": "user", "content": "First"},
            {"role": "assistant", "content": "Previous reply"},
            {"role": "user", "content": "Reply with OK"}]
CLIENT_HEADERS = {"x-api-key": "unit-client", "anthropic-version": "2023-06-01",
                  "anthropic-beta": "unit-beta"}
RESPONSE_OBJECT = {
    "id": "resp_unit", "object": "response", "model": "upstream-model", "status": "completed",
    "output": [{"type": "message", "role": "assistant", "content": [
        {"type": "output_text", "text": "OK"}]}],
    "usage": {"input_tokens": 8, "output_tokens": 1},
}


def responses_stream():
    events = [
        ("response.created", {"response": {"id": "resp_unit"}}),
        ("response.output_text.delta", {"delta": "OK"}),
        ("response.completed", {"response": RESPONSE_OBJECT}),
    ]
    data = b"".join(forwarder._sse(name, dict(event, type=name)) for name, event in events)
    return httpx.Response(200, headers={"content-type": "text/event-stream"},
                          content=data.replace(b"\n", b"\r\n"))


@pytest.mark.parametrize("mode,base_path,route", [
    ("anthropic_messages", "/provider/v1/", "/provider/v1/messages"),
    ("chat_completions", "", "/v1/chat/completions"),
    ("openai_responses", "", "/v1/responses"),
    ("openai_responses", "/provider/v1/responses/", "/provider/v1/responses"),
])
def test_dashboard_chat_uses_saved_endpoint_and_native_route(database, monkeypatch, mode, base_path, route):
    base = "https://upstream.invalid" + base_path
    db.add_endpoint(base, api_key="other-endpoint")
    target = add_endpoint(base, mode)
    requests = []

    def handler(request):
        requests.append(request)
        if mode == "openai_responses":
            return responses_stream()
        if mode == "chat_completions":
            return httpx.Response(200, json={"choices": [{"message": {"content": "OK"}}]})
        return httpx.Response(200, json={"content": [{"type": "text", "text": "OK"}]})

    mock_upstream(monkeypatch, handler)
    resp = post("/admin/endpoint/test", {"id": target, "history": MESSAGES},
                {"x-admin-token": db.get_setting("admin_password")})
    assert resp.status_code == 200
    assert resp.json()["reply"] == "OK"
    request, = requests
    assert (request.method, request.url.path) == ("POST", route)
    assert request.headers["content-type"] == "application/json"
    wire = json.loads(request.content)
    assert wire["model"] == "upstream-model"
    if mode == "anthropic_messages":
        assert request.headers["x-api-key"] == "unit-upstream"
        assert request.headers["anthropic-version"] == "2023-06-01"
    else:
        assert request.headers["authorization"] == "Bearer unit-upstream"
        assert "x-api-key" not in request.headers
    if mode == "openai_responses":
        assert wire["stream"] is True and wire["store"] is False
        assert wire["max_output_tokens"] == 1024
        assert [entry["content"][0]["type"] for entry in wire["input"]] == [
            "input_text", "output_text", "input_text"]
    else:
        assert wire["messages"] == MESSAGES
        assert wire["max_tokens"] == 1024


@pytest.mark.parametrize("stream", [False, True])
def test_hermes_messages_to_responses(database, monkeypatch, stream):
    add_endpoint("https://upstream.invalid/relay/v1/", "openai_responses")
    requests = []

    def handler(request):
        requests.append(request)
        return responses_stream()

    mock_upstream(monkeypatch, handler)
    resp = post("/v1/messages", {"model": "hermes-model", "max_tokens": 400,
                                "messages": MESSAGES, "system": "Be brief.", "stream": stream},
                CLIENT_HEADERS)
    assert resp.status_code == 200
    request, = requests
    assert (request.method, request.url.path) == ("POST", "/relay/v1/responses")
    assert request.headers["authorization"] == "Bearer unit-upstream"
    assert all(header not in request.headers for header in CLIENT_HEADERS)
    wire = json.loads(request.content)
    assert wire["model"] == "upstream-model"
    assert wire["instructions"] == "Be brief."
    assert wire["max_output_tokens"] == 400 and wire["stream"] is True
    if stream:
        frames = [(name, json.loads(data)) for name, data in translate.iter_sse_frames(resp.content)[0]]
        assert sum(name == "message_stop" for name, _ in frames) == 1
        assert any(data.get("delta", {}).get("text") == "OK" for _, data in frames)
        assert all(name != "error" for name, _ in frames)
    else:
        assert resp.json()["content"] == [{"type": "text", "text": "OK"}]
        assert resp.json()["usage"] == {"input_tokens": 8, "output_tokens": 1}


@pytest.mark.parametrize("mode,status,estimate", [
    ("openai_responses", 200, False),
    ("openai_responses", 405, True),
    ("chat_completions", None, True),
    ("anthropic_messages", 200, False),
])
def test_hermes_count_route(database, monkeypatch, mode, status, estimate):
    add_endpoint("https://upstream.invalid/v1/" + {
        "openai_responses": "responses", "chat_completions": "chat/completions",
        "anthropic_messages": "messages",
    }[mode], mode)
    requests = []

    def handler(request):
        requests.append(request)
        return httpx.Response(status, json={"input_tokens": 12} if status == 200 else {})

    mock_upstream(monkeypatch, handler)
    resp = post("/v1/messages/count_tokens", {"model": "hermes-model", "system": "Be brief.",
                                             "messages": MESSAGES}, CLIENT_HEADERS)
    assert resp.status_code == 200
    if estimate:
        assert resp.headers["x-gateway-token-count"] == "estimated"
        assert resp.json()["input_tokens"] > 0
    else:
        assert resp.json() == {"input_tokens": 12}
    if status is None:
        assert requests == []
        return
    request, = requests
    wire = json.loads(request.content)
    assert wire["model"] == "upstream-model"
    if mode == "anthropic_messages":
        assert request.url.path == "/v1/messages/count_tokens"
        assert request.headers["x-api-key"] == "unit-upstream"
        assert wire["messages"] == MESSAGES
    else:
        assert request.url.path == "/v1/responses/input_tokens"
        assert request.headers["authorization"] == "Bearer unit-upstream"
        assert not ({"stream", "messages", "max_output_tokens"} & wire.keys())
        assert wire["instructions"] == "Be brief."


def test_token_count_respects_disabled_translation(database, monkeypatch):
    add_endpoint("https://upstream.invalid", "openai_responses")
    db.update_settings({"fx_translate_format": "0"})
    mock_upstream(monkeypatch, lambda _: pytest.fail("Unexpected upstream request"))
    resp = post("/v1/messages/count_tokens", {"model": "hermes-model", "messages": MESSAGES},
                CLIENT_HEADERS)
    assert resp.status_code == 501


def test_hermes_gets_anthropic_error_for_openai_context_rejection(database, monkeypatch):
    add_endpoint("https://upstream.invalid/v1", "chat_completions")
    error = {"message": "Maximum context length is 32768 tokens.", "code": "context_length_exceeded"}
    mock_upstream(monkeypatch, lambda _: httpx.Response(400, json={"error": error}))
    resp = post("/v1/messages", {"model": "hermes-model", "max_tokens": 400,
                                "messages": MESSAGES, "stream": True}, CLIENT_HEADERS)
    frames = [(name, json.loads(data)) for name, data in translate.iter_sse_frames(resp.content)[0]]
    assert frames[-1] == ("error", {"type": "error", "error": {
        "type": "invalid_request_error", "message": error["message"],
    }})
