import asyncio
import json
import sqlite3

import httpx
import pytest

from app import db, forwarder, main
from app.log_safety import StreamingSecretRedactor, mask_api_key_prefix, redact_response_bytes, sanitize_log_text
from app.stream_guard import SSEMonitor, UpstreamStreamError


@pytest.mark.parametrize("key,expected", [
    ("sk-AbCdEf987654321", "AbCdEf..."),
    ("SK-XyZ123remaining", "XyZ123..."),
    ("mykey123456789", "mykey1..."),
    ("sk-123456", "123456..."),
    ("sk-12345", ""),
    ("12345", ""),
    ("", ""),
    (None, ""),
])
def test_api_key_prefix(key, expected):
    assert mask_api_key_prefix(key) == expected


@pytest.fixture
def database(monkeypatch):
    with sqlite3.connect(":memory:") as connection:
        connection.row_factory = sqlite3.Row
        db._init(connection)
        monkeypatch.setattr(db, "_conn", connection)
        db.update_settings({"require_client_key": "0", "max_retries": "1"})
        yield connection
    connection.close()


def test_additive_migration_and_admin_serialization(database):
    database.execute("ALTER TABLE logs DROP COLUMN api_key_preview")
    database.execute("INSERT INTO logs (note) VALUES ('legacy row')")
    db._init(database)
    db._init(database)
    db.add_log(note="masked", api_key_preview="ABC123...")
    db.add_log(note="invalid preview", api_key_preview="opaque-unit-placeholder")
    # The plaintext password is no longer persisted; set one and authenticate with it.
    db.set_admin_password("unit-test-password-12345")
    admin = {"x-admin-token": "unit-test-password-12345"}

    entries = []

    async def read():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=main.app),
                                     base_url="http://gateway.invalid") as client:
            result = await client.get("/admin/logs", headers=admin)
            assert result.status_code == 200
            for row in result.json()["logs"]:
                detail = await client.get(f"/admin/log/{row['id']}", headers=admin)
                assert detail.status_code == 200
                assert detail.json()["api_key_preview"] == row["api_key_preview"]
                entries.append((row["note"], row["api_key_preview"]))

    asyncio.run(read())
    assert entries == [("invalid preview", ""), ("masked", "ABC123..."), ("legacy row", "")]
    assert database.execute("SELECT api_key_preview FROM logs ORDER BY id").fetchall()[2][0] == ""


def test_legacy_migration_adds_source_before_backfill(database):
    database.execute("DROP INDEX idx_logs_final")
    for field in ("final", "source", "api_key_preview"):
        database.execute(f"ALTER TABLE logs DROP COLUMN {field}")
    database.execute("INSERT INTO logs (attempts) VALUES (1), (2)")
    db._init(database)
    assert [tuple(row) for row in database.execute("SELECT source, final, api_key_preview FROM logs ORDER BY id")] == [
        ("", 0, ""), ("", 1, "")]


def test_json_redaction_respects_literals_and_decodes_escaped_nested_strings():
    body = b'{"empty": null, "nested": [{"value": "opaque\\/unit\\/fixture"}]}'
    assert redact_response_bytes(body, {"none"}) == body
    result = json.loads(redact_response_bytes(body, {"null", "opaque/unit/fixture"}))
    assert result == {"empty": None, "nested": [{"value": "[REDACTED]"}]}


def test_stream_redacts_fragmented_json_without_changing_terminal_frame():
    first = b'event: test\r\ndata: {"nested":{"value":"opaque\\/unit\\/fixture"},"empty":null}\r\n\r\n'
    terminal = b'data: [DONE]\n\n'
    redactor = StreamingSecretRedactor({"opaque/unit/fixture", "null"})
    output = b"".join(redactor.feed(bytes([byte])) for byte in first + terminal)
    output += redactor.feed(b"", final=True)
    assert output.endswith(terminal)
    assert json.loads(output.splitlines()[1][6:]) == {"nested": {"value": "[REDACTED]"}, "empty": None}


def test_redaction_handles_unterminated_quotes_and_backslashes():
    result = sanitize_log_text('password: "' + "\\" * 5000)
    assert result == 'password: "[REDACTED]"'


def test_monitor_rejects_long_unterminated_frame():
    monitor = SSEMonitor("responses")
    monitor.feed(b"data: " + b"x" * (2 * 1024 * 1024))
    with pytest.raises(UpstreamStreamError, match="exceeds"):
        monitor.feed(b"x" * (2 * 1024 * 1024))


def test_proxy_fallback_requires_a_pool(monkeypatch):
    monkeypatch.setattr(forwarder.proxy_pool, "ordered_for_request", lambda _: [])
    assert forwarder._resolve_candidates({"proxy_fallback": 1}, set(), 1) == []
    assert forwarder._resolve_candidates({"proxy_fallback": 0}, set(), 1) == []


def test_transient_key_rotation_does_not_persist_exhaustion(database):
    first, second = "fixture-first", "fixture-second"
    _, eid = db.add_endpoint("https://upstream.invalid", api_key=first)
    target = next(t for t in forwarder._targets(db.get_all_settings()) if t["id"] == eid)
    assert forwarder._select_key(target, [first, second])[0] == first
    assert forwarder._select_key(target, [first, second], failed=first, refusal="service unavailable")[0] == second
    assert forwarder._select_key(target, [first, second])[0] == first


def test_proxy_timeout_validation_and_streaming_inheritance(database):
    for bad in ("fast", "-1", "nan", "inf"):
        with pytest.raises(ValueError):
            db.update_settings({"proxy_connect_timeout": bad})
    db.update_settings({"proxy_connect_timeout": 0, "fx_upstream_streaming": 0,
                        "key_rotate_hint": "quota,\u989d\u5ea6\u4e0d\u8db3"})
    _, eid = db.add_endpoint("https://upstream.invalid")
    assert not forwarder._fx("fx_upstream_streaming", forwarder._targets(db.get_all_settings())[0])
    db.update_endpoint(eid, fx_flags='{"fx_upstream_streaming":"1"}')
    assert forwarder._fx("fx_upstream_streaming", forwarder._targets(db.get_all_settings())[0])


def test_endpoint_chat_preserves_unicode(database, monkeypatch):
    key = "unit-dashboard-credential"
    _, eid = db.add_endpoint("https://upstream.invalid", api_key=key)
    db.update_endpoint(eid, custom_proxies='["http://proxy.invalid:80"]', proxy_fallback=0)
    response = {"content": [{"text": "\u4f60\u597d " + key}]}
    monkeypatch.setattr(forwarder, "_build_client", lambda *args: httpx.AsyncClient(
        transport=httpx.MockTransport(lambda _: httpx.Response(200, json=response))))
    result = asyncio.run(forwarder.test_endpoint("https://upstream.invalid", "anthropic", key, "unit", "hi"))
    assert result["reply"] == "\u4f60\u597d [REDACTED]"


def test_nonstream_preserves_delayed_error_status(database, monkeypatch):
    _, eid = db.add_endpoint("https://upstream.invalid", api_mode="openai_responses")
    db.update_endpoint(eid, proxy_fallback=0, proxy_priority='["direct"]')
    db.update_settings({"keepalive_ping_interval": 0.001})

    async def upstream(request):
        await asyncio.sleep(0.01)
        return httpx.Response(429, json={"error": {"message": "busy"}})

    monkeypatch.setattr(forwarder, "_build_client", lambda *args: httpx.AsyncClient(
        transport=httpx.MockTransport(upstream)))

    async def send():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=main.app),
                                     base_url="http://gateway.invalid") as client:
            return await client.post("/v1/responses", json={"model": "unit", "input": "hello"})

    assert asyncio.run(send()).status_code == 429


@pytest.mark.parametrize("mode,route,stream,refusal_status", [
    ("anthropic_messages", "/v1/messages", True, 429),
    ("openai_responses", "/v1/responses", True, 429),
    ("openai_responses", "/v1/responses", False, 429),
    ("openai_responses", "/v1/responses", False, 500),
])
def test_rotation_attributes_each_attempt(database, monkeypatch, mode, route, stream, refusal_status):
    first = "sk-FirSt1-opaque-fixture"
    second = "SecOnd-unit-fixture"
    _, eid = db.add_endpoint("https://upstream.invalid/v1", api_mode=mode, api_key=first)
    db.update_endpoint(eid, extra_keys=json.dumps([second]), fx_upstream_streaming=0,
                       proxy_fallback=0, proxy_priority='["direct"]')
    seen = []

    def handler(request):
        auth = request.headers.get("x-api-key") or request.headers["authorization"].removeprefix("Bearer ")
        seen.append(mask_api_key_prefix(auth))
        if len(seen) == 1:
            return httpx.Response(refusal_status, json={"error": {"message": f"quota exhausted for {first}"}},
                                  headers={"content-type": "text/event-stream"})
        if mode == "anthropic_messages":
            return httpx.Response(200, json={"id": "msg_unit", "type": "message", "role": "assistant",
                     "model": "unit", "content": [{"type": "text", "text": "OK"}],
                     "stop_reason": "end_turn", "usage": {"input_tokens": 2, "output_tokens": 1}})
        return httpx.Response(200, json={"id": "resp_unit", "object": "response", "status": "completed",
                 "model": "unit", "output": [{"type": "message", "role": "assistant", "content": [
                     {"type": "output_text", "text": "OK"}]}],
                 "usage": {"input_tokens": 2, "output_tokens": 1}})

    monkeypatch.setattr(forwarder, "_build_client",
                        lambda *args: httpx.AsyncClient(transport=httpx.MockTransport(handler)))
    body = {"model": "unit", "stream": stream}
    if mode == "anthropic_messages":
        body.update(max_tokens=20, messages=[{"role": "user", "content": second}])
    else:
        body["input"] = second

    async def send():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=main.app),
                                     base_url="http://gateway.invalid") as client:
            return await client.post(route, json=body)

    response = asyncio.run(send())
    assert response.status_code == 200
    assert seen == ["FirSt1...", "SecOnd..."]
    rows = db.recent_logs()
    assert [(row["status"], row["api_key_preview"], row["final"]) for row in rows] == [
        (200, "SecOnd...", 1), (refusal_status, "FirSt1...", 0)]
    saved = json.dumps([dict(row) for row in database.execute("SELECT * FROM logs")])
    assert not any(key in saved for key in (first, second))


@pytest.mark.parametrize("upstream_status,expected", [(200, "Count1..."), (405, "")])
def test_count_uses_preview_only_for_upstream_result(database, monkeypatch, upstream_status, expected):
    _, eid = db.add_endpoint("https://upstream.invalid", api_mode="openai_responses",
                             api_key="sk-Count1-opaque-fixture")
    db.update_endpoint(eid, proxy_fallback=0, proxy_priority='["direct"]')
    monkeypatch.setattr(forwarder, "_build_client", lambda *args: httpx.AsyncClient(
        transport=httpx.MockTransport(lambda _: httpx.Response(upstream_status, json={"input_tokens": 5}))))

    async def send():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=main.app),
                                     base_url="http://gateway.invalid") as client:
            return await client.post("/v1/messages/count_tokens", json={"model": "unit", "messages": []})

    assert asyncio.run(send()).status_code == 200
    assert db.recent_logs()[0]["api_key_preview"] == expected
