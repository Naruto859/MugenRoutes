"""Regression tests for Webshare dead-exit recovery.

The bug: after Webshare replaced a dead exit, the router kept the retired IP in
`webshare_inventory`, never re-fetched the provider list, and re-armed a 30 s
cooldown on that dead IP forever. These tests pin the recovery contract: a cache
full of unusable exits must trigger a rate-limited live pull, and exits the
provider stopped serving must be retired instead of staying `status=ok`.
"""

import asyncio
import time

import httpx

from app import webshare as w


OLD_IP = "194.113.80.112"
NEW_IP = "94.118.197.185"
OLD_URL = f"http://user:pass@{OLD_IP}:6395"
NEW_URL = f"http://user:pass@{NEW_IP}:8650"


def candidate(ip, proxy_id, status="ok"):
    return {
        "id": proxy_id,
        "url": f"http://user:pass@{ip}:8080",
        "exit_ip": ip,
        "provider": "webshare",
        "enabled": 1,
        "status": status,
    }


def make_tgt():
    return {
        "id": 25,
        "use_webshare_proxy": 1,
        "webshare_api_key": "token",
        "webshare_auto_switch_on_key_change": 1,
        "keys": ["key-1"],
    }


def reset_state():
    for mapping in (
        w._assignments, w._last_selected, w._transport_health, w._transport_failed_at,
        w._first_failure_at, w._last_recovery_attempt,
        w._inventory_verified_at,
        w._inventory_retry_after_failure,
    ):
        mapping.clear()


def patch_inventory(monkeypatch, state, *, fail=None):
    """Serve inventory from `state['inv']`; a successful pull returns NEW_URL."""

    def fake_inventory(account, legacy=()):
        return [dict(item) for item in state["inv"]]

    async def fake_fetch(client, headers):
        state["fetches"] += 1
        if fail is not None:
            raise fail
        return [{"url": NEW_URL, "exit_ip": NEW_IP}]

    def fake_upsert(proxies, account=""):
        state["inv"] = [candidate(proxy["exit_ip"], 2) for proxy in proxies]

    monkeypatch.setattr(w, "_inventory", fake_inventory)
    monkeypatch.setattr(w, "_fetch_inventory", fake_fetch)
    monkeypatch.setattr(w.db, "upsert_webshare_inventory", fake_upsert)
    monkeypatch.setattr(w.db, "mark_webshare_exit_unhealthy",
                        lambda url, note="": state["retired"].append(url))


def run(coro):
    return asyncio.run(coro)


def test_recovery_swaps_exit_that_stopped_answering(monkeypatch):
    """A cache whose only exit burned two cooldown cycles must pull live and heal."""
    reset_state()
    state = {"inv": [candidate(OLD_IP, 1)], "fetches": 0, "retired": []}
    patch_inventory(monkeypatch, state)
    w._transport_health[1] = (0, time.monotonic() + 30)
    w._first_failure_at[1] = time.monotonic() - w._RECOVERY_OUTAGE_SECONDS

    selected = run(w.candidates_for_key(make_tgt(), "key-1"))

    assert state["fetches"] == 1, "dead inventory must trigger a live Webshare pull"
    assert selected and selected[0]["exit_ip"] == NEW_IP


def test_recovery_retires_the_exit_the_provider_dropped(monkeypatch):
    """The retired IP must leave the trusted pool, not stay status=ok."""
    reset_state()
    state = {"inv": [candidate(OLD_IP, 1)], "fetches": 0, "retired": []}
    patch_inventory(monkeypatch, state)
    w._transport_health[1] = (0, time.monotonic() + 30)
    w._first_failure_at[1] = time.monotonic() - w._RECOVERY_OUTAGE_SECONDS

    run(w.candidates_for_key(make_tgt(), "key-1"))

    assert state["retired"] == [f"http://user:pass@{OLD_IP}:8080"]


def test_recovery_rate_limited(monkeypatch):
    """A second request inside the window reuses the fresh list, no second pull."""
    reset_state()
    state = {"inv": [candidate(OLD_IP, 1)], "fetches": 0, "retired": []}
    patch_inventory(monkeypatch, state)
    w._transport_health[1] = (0, time.monotonic() + 30)

    run(w.candidates_for_key(make_tgt(), "key-1"))
    run(w.candidates_for_key(make_tgt(), "key-1"))

    assert state["fetches"] == 1, "recovery must be rate limited per account"


def test_recovery_failure_keeps_cache_and_sets_backoff(monkeypatch):
    """A control-plane failure must surface as the documented unavailable error."""
    reset_state()
    state = {"inv": [candidate(OLD_IP, 1)], "fetches": 0, "retired": []}
    patch_inventory(monkeypatch, state, fail=httpx.ConnectError("boom"))
    w._transport_health[1] = (0, time.monotonic() + 30)

    try:
        run(w.candidates_for_key(make_tgt(), "key-1"))
        raise AssertionError("expected WebshareUnavailableError")
    except w.WebshareUnavailableError as exc:
        assert "cooling down" in str(exc)

    assert state["fetches"] == 1, "one pull per request, never a retry storm"
    assert w._inventory_retry_after_failure, "failed pull must set a backoff"


def test_healthy_cache_never_pulls(monkeypatch):
    """Steady state must not talk to the control plane on every request."""
    reset_state()
    state = {"inv": [candidate(NEW_IP, 2)], "fetches": 0, "retired": []}
    patch_inventory(monkeypatch, state)

    selected = run(w.candidates_for_key(make_tgt(), "key-1"))

    assert state["fetches"] == 0
    assert selected and selected[0]["exit_ip"] == NEW_IP


def test_success_clears_failure_clock(monkeypatch):
    reset_state()
    w.note_transport_failure(1)
    assert w._first_failure_at.get(1) is not None
    w.note_transport_response(1)

    assert w._first_failure_at.get(1) is None
