"""Per-endpoint temperature/top_p switch (Boss, 2026-11-30).

Two behaviours must hold and must not drift apart:

* no explicit choice  -> model-based default (gpt-6.x-astra / gpt-6.x-sol / OpenAI
  o-series strip, open-source reasoners keep their knobs)
* explicit ON         -> the knobs are forwarded whatever the model is called
* explicit OFF        -> the knobs are stripped whatever the model is called
"""
import json

import pytest
from fastapi.testclient import TestClient

from app import db, forwarder, main, proxy_pool, webshare

ADMIN = "fixture-admin-password"


@pytest.fixture
def gateway(tmp_path, monkeypatch):
    monkeypatch.setattr(db, "DB_PATH", str(tmp_path / "gateway.db"))
    monkeypatch.setattr(db, "DATA_DIR", str(tmp_path))
    monkeypatch.setattr(db, "_conn", None)
    monkeypatch.setattr(forwarder, "_EP_COOLDOWN", {})
    monkeypatch.setattr(forwarder, "_DED_COOLDOWN", {})
    for state in ("_assignments", "_last_selected", "_inventory_verified_at",
                  "_inventory_retry_after_failure", "_transport_health",
                  "_transport_failed_at"):
        monkeypatch.setattr(webshare, state, {})
    monkeypatch.setattr(proxy_pool, "ordered_for_request", lambda count: [])
    db.set_setting("admin_password", ADMIN)
    db.set_setting("require_client_key", "0")
    db.set_setting("fx_translate_language", "0")
    client = TestClient(main.app, headers={"x-admin-token": ADMIN})
    yield client
    client.close()
    db.conn().close()


# --------------------------------------------------------------------------- #
# model classification
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("model", [
    "gpt-6.2-astra", "gpt-6-astra", "openai/gpt-6.2-astra",
    "gpt-6.2-sol", "gpt-6-sol", "openai/gpt-6.2-sol", "gpt-6.2-sol:latest",
    "o1", "o1-preview", "o3-mini", "o4-mini", "o5",
])
def test_sampling_hostile_models(model):
    assert forwarder._model_rejects_sampling(model) is True


@pytest.mark.parametrize("model", [
    "deepseek-r1", "deepseek-reasoner", "deepseek-v3.2", "qwen3-max",
    "qwq-32b", "qwen3-thinking", "claude-opus-5", "gemini-3-pro",
    "gpt-6.1-solano", "solar-pro", "gpt-6.2-luna", "",
])
def test_sampling_friendly_models(model):
    assert forwarder._model_rejects_sampling(model) is False


# --------------------------------------------------------------------------- #
# policy resolution
# --------------------------------------------------------------------------- #

def test_default_policy_follows_model():
    assert forwarder._forward_sampling({}, "claude-opus-5") is True
    assert forwarder._forward_sampling({}, "gpt-6.2-sol") is False
    assert forwarder._forward_sampling({"forward_sampling": None}, "deepseek-r1") is True


def test_explicit_on_wins_over_model():
    tgt = {"forward_sampling": 1}
    assert forwarder._forward_sampling(tgt, "gpt-6.2-sol") is True
    assert forwarder._forward_sampling(tgt, "gpt-6.2-astra") is True
    assert forwarder._forward_sampling(tgt, "o3-mini") is True
    # string form comes back from SQLite/JSON payloads
    assert forwarder._forward_sampling({"forward_sampling": "1"}, "o1") is True


def test_explicit_off_wins_over_model():
    tgt = {"forward_sampling": 0}
    assert forwarder._forward_sampling(tgt, "deepseek-r1") is False
    assert forwarder._forward_sampling(tgt, "claude-opus-5") is False
    assert forwarder._forward_sampling({"forward_sampling": "0"}, "qwen3-max") is False


def test_drop_keeps_body_when_forwarding():
    body = {"model": "claude-opus-5", "temperature": 0.7, "top_p": 0.9}
    out = forwarder._drop_unsupported_sampling(dict(body), "claude-opus-5", {})
    assert out == body


def test_drop_strips_for_default_sol():
    body = {"model": "gpt-6.2-sol", "temperature": 0.2, "top_p": 0.5, "max_tokens": 32}
    out = forwarder._drop_unsupported_sampling(dict(body), "gpt-6.2-sol", {})
    assert "temperature" not in out and "top_p" not in out
    assert out["max_tokens"] == 32


def test_drop_strips_every_model_when_endpoint_is_off():
    body = {"model": "deepseek-r1", "temperature": 0.2, "top_p": 0.5}
    out = forwarder._drop_unsupported_sampling(dict(body), "deepseek-r1",
                                               {"forward_sampling": 0})
    assert "temperature" not in out and "top_p" not in out


def test_drop_keeps_every_model_when_endpoint_is_on():
    body = {"model": "gpt-6.2-sol", "temperature": 0.2, "top_p": 0.5}
    out = forwarder._drop_unsupported_sampling(dict(body), "gpt-6.2-sol",
                                               {"forward_sampling": 1})
    assert out["temperature"] == 0.2 and out["top_p"] == 0.5


def test_mutate_body_honours_endpoint_switch():
    payload = json.dumps({"model": "gpt-6.2-sol", "temperature": 0.2}).encode()
    stripped = json.loads(forwarder._mutate_body(payload, want_stream=False, tgt={}))
    kept = json.loads(forwarder._mutate_body(payload, want_stream=False,
                                             tgt={"forward_sampling": 1}))
    assert "temperature" not in stripped
    assert kept["temperature"] == 0.2


def test_strip_gate_honours_endpoint_switch():
    payload = json.dumps({"model": "gpt-6.2-sol", "temperature": 0.2,
                          "top_p": 0.3}).encode()
    # default -> stripped for sol
    assert b"temperature" not in forwarder._strip_sampling_for_target(payload, {})
    # explicit ON -> untouched
    out = forwarder._strip_sampling_for_target(payload, {"forward_sampling": 1})
    assert json.loads(out)["temperature"] == 0.2


# --------------------------------------------------------------------------- #
# persistence
# --------------------------------------------------------------------------- #

def test_new_endpoint_defaults_by_model(gateway):
    _, hostile = db.add_endpoint("https://a.example", model_override="gpt-6.2-sol")
    _, friendly = db.add_endpoint("https://b.example", model_override="deepseek-r1")
    _, plain = db.add_endpoint("https://c.example")
    assert db.get_endpoint(hostile)["forward_sampling"] == 0
    assert db.get_endpoint(friendly)["forward_sampling"] == 1
    assert db.get_endpoint(plain)["forward_sampling"] == 1


def test_toggle_persists_through_save_reset_and_reopen(gateway):
    _, eid = db.add_endpoint("https://d.example", model_override="gpt-6.2-sol")
    ep = db.get_endpoint(eid)
    assert ep["forward_sampling"] == 0

    # ON via the admin route (what the dashboard Save posts)
    r = gateway.post("/admin/endpoint/update", json={
        "id": eid, "key_revision": ep["key_revision"], "forward_sampling": 1,
    })
    assert r.status_code == 200, r.text
    assert r.json()["endpoint"]["forward_sampling"] == 1
    assert db.get_endpoint(eid)["forward_sampling"] == 1

    # survives a key reset (Reset button must not wipe endpoint config)
    r = gateway.post("/admin/endpoint/key-reset",
                     json={"id": eid, "index": 0, "key_revision": ep["key_revision"]})
    assert r.status_code == 200, r.text
    assert db.get_endpoint(eid)["forward_sampling"] == 1

    # and back OFF
    cur = db.get_endpoint(eid)
    r = gateway.post("/admin/endpoint/update", json={
        "id": eid, "key_revision": cur["key_revision"], "forward_sampling": 0,
    })
    assert r.status_code == 200, r.text
    assert db.get_endpoint(eid)["forward_sampling"] == 0


def test_client_sees_effective_value(gateway):
    _, eid = db.add_endpoint("https://e.example", model_override="gpt-6.2-sol")
    state = gateway.get("/admin/state").json()
    row = next(e for e in state["endpoints"] if e["id"] == eid)
    assert row["forward_sampling"] == 0
    assert row["forward_sampling_effective"] == 0
    assert row["forward_sampling_default"] is False

    gateway.post("/admin/endpoint/update", json={
        "id": eid, "key_revision": row["key_revision"], "forward_sampling": 1})
    row = next(e for e in gateway.get("/admin/state").json()["endpoints"]
               if e["id"] == eid)
    assert row["forward_sampling_effective"] == 1


def test_invalid_toggle_value_rejected(gateway):
    _, eid = db.add_endpoint("https://f.example")
    ep = db.get_endpoint(eid)
    r = gateway.post("/admin/endpoint/update", json={
        "id": eid, "key_revision": ep["key_revision"], "forward_sampling": "yes",
    })
    assert r.status_code == 400
