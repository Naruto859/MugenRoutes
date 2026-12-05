import json
import shutil
import time
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

from app import db, forwarder, main, proxy_pool, webshare


URL = "https://upstream.example"
PRIMARY = "fixture-primary"
SPARE = "fixture-spare"
PROXY = "http://192.0.2.1:8080"
ADMIN = "fixture-admin-password"


@pytest.fixture
def gateway(tmp_path, monkeypatch):
    monkeypatch.setattr(db, "DB_PATH", str(tmp_path / "gateway.db"))
    monkeypatch.setattr(db, "DATA_DIR", str(tmp_path))
    monkeypatch.setattr(db, "_conn", None)
    monkeypatch.setattr(forwarder, "_EP_COOLDOWN", {})
    monkeypatch.setattr(forwarder, "_DED_COOLDOWN", {})
    for state in ("_assignments", "_last_selected", "_inventory_verified_at",
                  "_inventory_retry_after_failure", "_transport_health", "_transport_failed_at"):
        monkeypatch.setattr(webshare, state, {})
    monkeypatch.setattr(proxy_pool, "ordered_for_request", lambda count: [])
    db.set_setting("admin_password", ADMIN)
    db.set_setting("require_client_key", "0")
    db.set_setting("fx_translate_language", "0")
    with_client = TestClient(main.app, headers={"x-admin-token": ADMIN})
    yield with_client
    with_client.close()
    db.conn().close()


def endpoint(*spares, **fields):
    _, eid = db.add_endpoint(URL, api_key=PRIMARY)
    db.update_endpoint(eid, extra_keys=json.dumps(spares), proxy_fallback=0, **fields)
    return eid


def save(gateway, eid, **fields):
    result = gateway.post("/admin/endpoint/update", json={"id": eid, **fields})
    assert result.status_code == 200
    return result.json()["endpoint"]


def key_status(gateway, eid):
    return gateway.get(f"/admin/endpoint/{eid}/key-status").json()["keys"]


def exhaust(eid, *keys):
    now = time.time()
    for key in keys:
        key_hash = webshare.key_fingerprint(key)
        db.select_endpoint_key(eid, [key_hash], now, key_hash, now + 600)
    db.update_endpoint(eid, status="exhausted")
    forwarder._EP_COOLDOWN[eid] = now + 600


def upstream(monkeypatch, handler):
    def build(candidates, *args, **kwargs):
        return httpx.AsyncClient(transport=httpx.MockTransport(
            lambda request: handler(candidates[0], request)))

    monkeypatch.setattr(forwarder, "_build_client", build)


def completion():
    return httpx.Response(200, json={
        "id": "msg_fixture", "type": "message", "role": "assistant", "model": "fixture-model",
        "content": [{"type": "text", "text": "OK"}], "stop_reason": "end_turn",
        "usage": {"input_tokens": 1, "output_tokens": 1},
    })


def chat(gateway, eid):
    return gateway.post("/admin/endpoint/test", json={"id": eid, "message": "Hi"}).json()


def test_reset_one_key_clears_endpoint_lock_and_preserves_other_cooldowns(gateway):
    eid = endpoint(SPARE)
    exhaust(eid, PRIMARY, SPARE)
    assert gateway.post("/admin/endpoint/key-reset", json={"id": eid, "index": True}).status_code == 400
    old_row = db.get_endpoint(eid)
    revision = old_row["key_revision"]
    assert gateway.post("/admin/endpoint/key-reset",
                        json={"id": eid, "index": 1, "key_revision": revision}).status_code == 200
    primary, spare = key_status(gateway, eid)
    assert primary["exhausted_until"] and not primary["active"]
    assert spare == {"active": True, "exhausted_until": None}
    assert db.get_endpoint(eid)["status"] == "unknown"
    assert eid not in forwarder._EP_COOLDOWN
    forwarder._select_key(old_row, [PRIMARY, SPARE], failed=SPARE, refusal="402 Payment required")
    assert key_status(gateway, eid)[1]["exhausted_until"] is None


def test_save_and_promote_reconcile_keys(gateway):
    eid = endpoint(SPARE)
    exhaust(eid, PRIMARY)
    db.select_endpoint_key(eid, [webshare.key_fingerprint(SPARE)], time.time())
    assert save(gateway, eid, name="Edited")["status"] == "unknown"
    assert eid not in forwarder._EP_COOLDOWN
    fresh = "fixture-new"
    exhaust(eid, SPARE)
    save(gateway, eid, extra_keys=json.dumps([SPARE, fresh]))
    # A spare-only edit deliberately leaves key selection untouched: the spare that
    # is still healthy (the freshly added one) becomes the active key, and other
    # keys keep their own cooldowns.
    assert [state["active"] for state in key_status(gateway, eid)] == [False, False, True]
    assert eid not in forwarder._EP_COOLDOWN
    db.reset_endpoint_keys(eid, webshare.key_fingerprint(SPARE))
    db.update_endpoint(eid, status="exhausted")
    assert gateway.post("/admin/endpoint/key-primary", json={"id": eid, "index": 0}).status_code == 200
    assert db.get_endpoint(eid)["api_key"] == SPARE
    assert key_status(gateway, eid)[0]["active"]
    assert key_status(gateway, eid)[1]["exhausted_until"]
    assert db.get_endpoint(eid)["status"] == "unknown"


@pytest.mark.parametrize("mode", ["live", "stream", "chat"])
@pytest.mark.parametrize("status,message,rule", [
    (401, "Authentication failed", ""),
    (402, "Payment required", ""),
    (403, "fixture key disabled", "fixture key disabled"),
    (500, "\u989d\u5ea6\u4e0d\u8db3", ""),
    (200, "quota exceeded", ""),
])
def test_rotates_key_in_same_request(gateway, monkeypatch, mode, status, message, rule):
    blocked = "fixture-blocked"
    eid = endpoint(blocked, SPARE, proxy_priority='["direct"]', key_failover_keywords=rule)
    db.select_endpoint_key(eid, [webshare.key_fingerprint(blocked)], time.time(),
                           webshare.key_fingerprint(blocked), time.time() + 600)
    used = []

    def handle(candidate, request):
        used.append(request.headers["x-api-key"])
        assert candidate["id"] == "__direct__"
        if used[-1] == PRIMARY:
            return httpx.Response(status, json={"error": {"message": message}})
        return completion()

    upstream(monkeypatch, handle)
    if mode == "chat":
        assert chat(gateway, eid)["reply"] == "OK"
    else:
        result = gateway.post("/v1/messages", json={
            "model": "fixture-model", "max_tokens": 20, "stream": mode == "stream",
            "messages": [{"role": "user", "content": "Hi"}],
        })
        assert result.status_code == 200 and "OK" in result.text
    assert used == [PRIMARY, SPARE]
    states = key_status(gateway, eid)
    assert states[1]["exhausted_until"]
    if status == 401:
        assert states[0]["exhausted_until"] is None and states[2]["active"]
    else:
        assert states[0]["exhausted_until"] and states[2]["active"]


@pytest.mark.parametrize("configured_proxy", [False, True])
def test_chat_never_uses_implicit_direct(gateway, monkeypatch, configured_proxy):
    eid = endpoint(custom_proxies=json.dumps([PROXY] if configured_proxy else []))
    seen = []

    def fail(candidate, request):
        seen.append(candidate["id"])
        raise httpx.ConnectError("fixture outage")

    upstream(monkeypatch, fail)
    assert not chat(gateway, eid)["ok"]
    assert seen == (["custom_0"] * 4 if configured_proxy else [])


def test_chat_uses_explicit_test_key_for_saved_url(gateway, monkeypatch):
    endpoint(proxy_priority='["direct"]')
    used = []

    def handle(candidate, request):
        used.append(request.headers["x-api-key"])
        return completion()

    upstream(monkeypatch, handle)
    response = gateway.post("/admin/endpoint/test", json={"url": URL, "api_key": "fixture-draft"})
    assert response.json()["ok"]
    assert used == ["fixture-draft"]


def test_info_rejects_unconfigured_direct_and_blocks_redirects(gateway, monkeypatch):
    eid = endpoint()
    calls = []

    def handle(candidate, request):
        calls.append(str(request.url))
        return httpx.Response(302, headers={"location": "https://unconfigured.example"})

    upstream(monkeypatch, handle)
    assert gateway.get("/v1/models").status_code == 503
    assert calls == []
    save(gateway, eid, proxy_priority='["direct"]')
    response = gateway.get("/v1/models", follow_redirects=False)
    assert response.status_code == 502
    assert "final HTTPS" in response.text
    assert calls == [URL + "/v1/models"]


def test_info_retries_through_explicit_direct(gateway, monkeypatch):
    endpoint(custom_proxies=json.dumps([PROXY]), proxy_priority='["custom_0","direct"]')
    tried = []

    def handle(candidate, request):
        tried.append(candidate["id"])
        if candidate["id"] == "custom_0":
            raise httpx.ConnectError("fixture outage")
        return httpx.Response(200, json={"data": []})

    upstream(monkeypatch, handle)
    response = gateway.get("/v1/models")
    assert response.status_code == 200
    assert response.headers["Cache-Control"] == "no-store"
    assert tried == ["custom_0", "__direct__"]


def test_info_rejects_proxy_auth_over_plain_http(gateway, monkeypatch):
    endpoint(custom_proxies='["http://fixture-user:fixture-pass@192.0.2.1:8080"]')
    calls = []
    upstream(monkeypatch, lambda candidate, request: calls.append(request))
    assert gateway.get("/v1/models").status_code == 503
    assert calls == []


def inventory(*ips):
    return [{"url": f"http://{ip}:8080", "exit_ip": ip} for ip in ips]


def test_webshare_refreshes_after_cached_exit_fails(gateway, monkeypatch):
    token = "fixture-webshare"
    old_ip, new_ip = "192.0.2.10", "192.0.2.11"
    account = webshare.key_fingerprint(token)
    db.upsert_webshare_inventory(inventory(old_ip), account)
    eid = endpoint(use_webshare_proxy=1, webshare_api_key=token, proxy_priority='["webshare"]')
    seen = []
    synced = []

    async def fetch(client, headers):
        synced.append(True)
        return inventory(new_ip)

    def handle(candidate, request):
        seen.append(candidate["exit_ip"])
        if candidate["exit_ip"] == old_ip:
            raise httpx.ConnectError("fixture replaced exit")
        return completion()

    monkeypatch.setattr(webshare, "_fetch_inventory", fetch)
    upstream(monkeypatch, handle)
    assert chat(gateway, eid)["ok"]
    assert seen == [old_ip, new_ip]
    assert synced == [True]
    assert [proxy["exit_ip"] for proxy in db.get_webshare_proxies(account)] == [new_ip]


@pytest.mark.parametrize("fresh_exit", [False, True])
def test_webshare_syncs_before_reusing_least_recent_exit(gateway, monkeypatch, fresh_exit):
    token = "fixture-webshare"
    first, second, third = "192.0.2.20", "192.0.2.21", "192.0.2.22"
    third_key = "fixture-third"
    db.upsert_webshare_inventory(inventory(first, second), webshare.key_fingerprint(token))
    eid = endpoint(SPARE, third_key, use_webshare_proxy=1, webshare_api_key=token,
                   webshare_auto_switch_on_key_change=1, proxy_priority='["webshare"]')
    synced = []
    seen = []

    async def fetch(client, headers):
        synced.append(True)
        return inventory(first, second, third) if fresh_exit else inventory(first, second)

    def handle(candidate, request):
        seen.append((request.headers["x-api-key"], candidate["exit_ip"]))
        if seen[-1][0] != third_key:
            return httpx.Response(429, json={"error": {"message": "quota exceeded"}})
        return completion()

    monkeypatch.setattr(webshare, "_fetch_inventory", fetch)
    upstream(monkeypatch, handle)
    assert chat(gateway, eid)["ok"]
    assert synced == [True]
    assert seen == [(PRIMARY, first), (SPARE, second), (third_key, third if fresh_exit else first)]


def test_unlimited_keys_save_promote_and_edit_with_matching_masks(gateway):
    keys = [f"fixture-{i:03d}-same" for i in range(125)]
    added = gateway.post("/admin/endpoint/add", json={
        "url": URL, "api_key": PRIMARY, "extra_keys": json.dumps(keys),
    })
    assert added.status_code == 200
    eid = added.json()["id"]
    masked = json.loads(save(gateway, eid, extra_keys=json.dumps(keys))["extra_keys"])
    assert len(masked) == len(keys)
    indices = list(reversed(range(1, len(keys))))
    save(gateway, eid, extra_keys=json.dumps([masked[i] for i in indices]), extra_key_indices=indices,
         key_revision=db.get_endpoint(eid)["key_revision"])
    assert json.loads(db.get_endpoint(eid)["extra_keys"]) == keys[:0:-1]
    result = gateway.post("/admin/endpoint/key-primary", json={"id": eid, "index": 100})
    assert result.status_code == 200
    assert db.get_endpoint(eid)["api_key"] == keys[-101]


def test_stale_key_actions_and_in_flight_rotation_keep_new_configuration(gateway):
    first, second = "fixture-first-same", "fixture-other-same"
    eid = endpoint(first, second)
    old_row = db.get_endpoint(eid)
    revision = old_row["key_revision"]
    keys = [PRIMARY, first, second]
    replacement = "fixture-replacement"
    save(gateway, eid, api_key=replacement, extra_keys=json.dumps([second, first]))
    masked = main._mask_secret(first)
    rejected = gateway.post("/admin/endpoint/update", json={
        "id": eid, "extra_keys": json.dumps([masked]), "extra_key_indices": [0], "key_revision": revision,
    })
    assert rejected.status_code == 409
    reset = gateway.post("/admin/endpoint/key-reset", json={"id": eid, "index": 1, "key_revision": revision})
    assert reset.status_code == 409
    retry, _ = forwarder._select_key(old_row, keys, failed=PRIMARY, refusal="402 Payment required")
    assert retry == first
    assert forwarder._select_key(db.get_endpoint(eid), [replacement, second, first])[0] == replacement
    assert key_status(gateway, eid)[0]["active"]


def test_save_does_not_clear_a_provider_failure_cooldown(gateway):
    eid = endpoint()
    forwarder._note_endpoint_reject({"id": eid}, "database error")
    assert eid in forwarder._EP_COOLDOWN
    save(gateway, eid, name="Edited")
    assert eid in forwarder._EP_COOLDOWN


def test_stream_quota_classification_uses_error_fields_before_log_clipping():
    def monitor():
        tgt = {"keys": [PRIMARY, SPARE]}
        return forwarder.SSEMonitor("responses", key_refusal=lambda obj, event:
                                    forwarder._key_error_object(tgt, obj, event))

    incomplete = monitor()
    incomplete.observe("response.incomplete", {"response": {"status": "incomplete", "output": ["quota"]}})
    assert incomplete.error and not incomplete.key_refused
    outage = monitor()
    outage.observe_json({"error": {"message": "Quota service temporarily unavailable"}})
    assert outage.error and not outage.key_refused

    failed = monitor()
    failed.observe("response.failed", {"response": {"status": "failed", "error": {
        "message": "x" * 7000, "code": "insufficient_quota",
    }}})
    assert failed.error and failed.key_refused
    buffered = monitor()
    buffered.observe_json({"response": {"error": {"code": "insufficient_quota"}}})
    assert buffered.error and buffered.key_refused
    expired = monitor()
    expired.observe_json({"error": {"message": "API key expired"}})
    assert expired.key_refused.startswith("401 ")
    assert not forwarder._key_error_object({"key_failover_keywords": "context window"},
                                           {"error": {"message": "context window is full"}})
    assert forwarder._key_error_object({"key_failover_keywords": "custom refusal"},
                                       {"error": {"message": "custom refusal"}})
    mislabeled = monitor()
    mislabeled.feed(b'{\n\n"error":{"code":"insufficient_quota"}}\n\n')
    with pytest.raises(forwarder.UpstreamStreamError, match="JSON refusal"):
        mislabeled.finish()
    assert mislabeled.key_refused


@pytest.mark.parametrize("stream", [True, False])
@pytest.mark.parametrize("status,limit", [(503, 3), (400, 2)])
def test_generic_provider_error_does_not_walk_all_keys(gateway, monkeypatch, stream, status, limit):
    eid = endpoint(*(f"fixture-spare-{i}" for i in range(60)), proxy_priority='["direct"]',
                   key_failover_keywords=", ,")
    used = []

    def handle(candidate, request):
        used.append(request.headers["x-api-key"])
        return httpx.Response(status, json={"error": {"message": "Generic provider failure"}})

    async def no_backoff(*args):
        pass

    monkeypatch.setattr(forwarder, "_retry_backoff", no_backoff)
    upstream(monkeypatch, handle)
    gateway.post("/v1/messages", json={
        "model": "fixture-model", "max_tokens": 20, "stream": stream,
        "messages": [{"role": "user", "content": "Hi"}],
    })
    assert 1 <= len(used) <= limit
    assert not any(state["exhausted_until"] for state in key_status(gateway, eid))
    if status == 503:
        assert set(used) == {PRIMARY}


@pytest.mark.parametrize("message", ["API key expired", "API key is invalid"])
def test_key_specific_400_can_reach_third_key(gateway, monkeypatch, message):
    third = "fixture-third"
    endpoint(SPARE, third, proxy_priority='["direct"]')
    used = []

    def handle(candidate, request):
        used.append(request.headers["x-api-key"])
        if used[-1] != third:
            return httpx.Response(400, json={"error": {"message": message}})
        return completion()

    upstream(monkeypatch, handle)
    result = gateway.post("/v1/messages", json={
        "model": "fixture-model", "max_tokens": 20,
        "messages": [{"role": "user", "content": "Hi"}],
    })
    assert result.status_code == 200
    assert used == [PRIMARY, SPARE, third]


@pytest.mark.parametrize("stream", [True, False])
@pytest.mark.parametrize("terminator", [b"", b"\n\n"])
def test_oversized_sse_frame_retries_another_proxy(gateway, monkeypatch, stream, terminator):
    endpoint(custom_proxies=json.dumps([PROXY, "http://192.0.2.2:8080"]))
    monkeypatch.setattr(forwarder, "_MAX_SSE_FRAME_BYTES", 64)
    seen = []

    def handle(candidate, request):
        seen.append(candidate["id"])
        if candidate["id"] == "custom_0":
            return httpx.Response(200, headers={"content-type": "text/event-stream"},
                                  content=b"data: " + b"x" * 65 + terminator)
        return completion()

    upstream(monkeypatch, handle)
    result = gateway.post("/v1/messages", json={
        "model": "fixture-model", "max_tokens": 20, "stream": stream,
        "messages": [{"role": "user", "content": "Hi"}],
    })
    assert result.status_code == 200 and "OK" in result.text
    assert seen == ["custom_0", "custom_1"]


def test_sse_frame_limit_accepts_split_crlf_delimiter():
    frames, remaining = forwarder.translate.iter_sse_frames(b"data: x\r\n\r", max_frame_bytes=7)
    assert frames == []
    frames, remaining = forwarder.translate.iter_sse_frames(remaining + b"\n", max_frame_bytes=7)
    assert frames == [(None, "x")]
    assert remaining == b""


def test_dashboard_direct_draft_and_key_layout(gateway):
    playwright = pytest.importorskip("playwright.sync_api")
    chrome = shutil.which("google-chrome") or shutil.which("chromium")
    if not chrome:
        pytest.skip("Chrome is required for the dashboard browser test")
    eid = endpoint(SPARE)
    dashboard = Path(__file__).with_name("static").joinpath("dashboard.html").read_text(encoding="ascii")

    def serve(route):
        request = route.request
        if not request.url.startswith("http://dashboard.test/"):
            route.abort()
            return
        path = request.url.removeprefix("http://dashboard.test")
        if path == "/":
            route.fulfill(content_type="text/html", body=dashboard)
            return
        response = gateway.request(request.method, path, content=request.post_data,
                                   headers={"Content-Type": "application/json"})
        route.fulfill(status=response.status_code, content_type="application/json", body=response.content)

    with playwright.sync_playwright() as session:
        browser = session.chromium.launch(executable_path=chrome, args=["--no-sandbox"])
        page = browser.new_page(viewport={"width": 360, "height": 780})
        page.add_init_script(f"localStorage.setItem('mr_tok', {json.dumps(ADMIN)});")
        page.route("**/*", serve)
        page.goto("http://dashboard.test/")
        page.locator('[data-t="endpoints"]').click()
        settings = page.locator(f'[data-epset="{eid}"]')
        settings.click()
        add = page.locator("#btnAddDirect")
        direct = page.locator('#priorityList [data-id="direct"]')
        close = page.locator("#epSetX")
        playwright.expect(direct).to_have_count(0)
        add.click()
        playwright.expect(direct).to_have_count(1)
        close.click()
        settings.click()
        playwright.expect(direct).to_have_count(0)
        add.click()
        page.locator("#esSave").click()
        playwright.expect(page.locator("#esSave")).to_be_enabled(timeout=20000)
        assert db.get_endpoint(eid)["proxy_priority"] == '["direct"]'
        close.click()
        settings.click()
        playwright.expect(direct).to_have_count(1)
        row = page.locator("#extraKeyList .kyrow").first
        for width in (360, 1100):
            page.set_viewport_size({"width": width, "height": 780})
            outer = row.bounding_box()
            field = row.locator(".kyInput").bounding_box()
            actions = row.locator(".kyActions").bounding_box()
            assert field["width"] == pytest.approx(outer["width"], abs=1)
            assert field["y"] + field["height"] < actions["y"]
        page.locator(".kyReset").click()
        playwright.expect(page.locator("#toast")).to_have_text("Key cooldown cleared")
        page.evaluate("""() => {
          for (let i = 0; i < 55; i++) {
            document.querySelector('#btnAddKey').click();
            const field = [...document.querySelectorAll('.kyInput')].at(-1);
            field.value = 'fixture-spare-' + i;
            field.dispatchEvent(new Event('input'));
          }
        }""")
        playwright.expect(page.locator(".kyInput")).to_have_count(56)
        add.click()
        page.locator("#esSave").click()
        playwright.expect(page.locator("#esSave")).to_be_enabled(timeout=20000)
        assert len(json.loads(db.get_endpoint(eid)["extra_keys"])) == 56
        close.click()
        settings.click()
        playwright.expect(direct).to_have_count(0)
        playwright.expect(page.locator(".kyReset")).to_have_count(56)
        browser.close()
