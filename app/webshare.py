"""Opt-in Webshare inventory and exit assignments for endpoint keys."""

import asyncio
import hashlib
import ipaddress
import json
import re
import sqlite3
import threading
import time
from pathlib import Path
from urllib.parse import quote, urlsplit

import httpx

from . import db
from .proxy_urls import ProxyConfigurationError, is_webshare_proxy, normalize_candidates, validate_proxy_url


class WebshareRoutingError(Exception):
    """No healthy exit satisfies this endpoint's routing requirements."""


class WebshareUnavailableError(WebshareRoutingError):
    """Webshare inventory or an eligible exit is temporarily unavailable."""


_assignments = {}
_last_selected = {}
_assignment_lock = threading.Lock()
_inventory_locks = {}
_inventory_verified_at = {}
_inventory_retry_after_failure = {}
_transport_health = {}
_transport_failed_at = {}
_transport_lock = threading.Lock()
_TRANSPORT_FAILURE_LIMIT = 5
_TRANSPORT_COOLDOWN_SECONDS = 30

# Silence the exit tolerates before it kills the request with its own 502.
# Measured 2026-12-10 against 94.118.197.185:8650: 55s -> 200, 65s -> 502 at
# 61.0s. Kept a few seconds under the wall so a failure near it is read as
# "the exit timed us out", never as "this exit IP is dead".
_EXIT_FIRST_BYTE_WALL_S = 55

# Webshare serves the same static exit over HTTP CONNECT and SOCKS5. The HTTP
# path enforces a ~60s first-byte ceiling (measured 2026-12-10: 55s -> 200,
# 65/80/100s -> 502 at exactly 61.0s), while SOCKS5 carried 70s, 120s, 180s and
# 300s of upstream silence to a clean 200. So SOCKS5 is the default; the scheme
# stays selectable for providers or plans that only expose HTTP.
WEBSHARE_SCHEMES = ("socks5h", "socks5", "http", "https")
DEFAULT_WEBSHARE_SCHEME = "socks5h"


def webshare_scheme():
    """Configured exit scheme, always one of WEBSHARE_SCHEMES."""
    try:
        raw = str(db.get_setting("webshare_scheme", DEFAULT_WEBSHARE_SCHEME) or "").strip().lower()
    except Exception:
        raw = DEFAULT_WEBSHARE_SCHEME
    return raw if raw in WEBSHARE_SCHEMES else DEFAULT_WEBSHARE_SCHEME


def apply_scheme(url, scheme=None):
    """Rewrite a proxy URL's scheme, leaving credentials/host/port untouched."""
    target = (scheme or webshare_scheme()).strip().lower()
    if target not in WEBSHARE_SCHEMES:
        target = DEFAULT_WEBSHARE_SCHEME
    validated = validate_proxy_url(url)
    return validate_proxy_url(target + "://" + validated.split("://", 1)[1])
_INVENTORY_REFRESH_INTERVAL = 60
_TRANSPORT_REFRESH_INTERVAL = 5
# Recovery: a replacing provider (Webshare rotates a dead exit under the same
# plan) hands out a NEW exit IP minutes after the old one dies. Waiting for the
# 60 s inventory TTL is not enough when every cached exit is dead: the cooldown
# loop re-arms forever on an IP the provider no longer serves. These knobs make
# a dead-inventory state self-heal on the request path.
_RECOVERY_MIN_INTERVAL = 60
# An exit is "persistently dead" only after it has failed continuously for a
# whole cooldown cycle *twice over*. A single blip must not spend a control-plane
# call; two minutes of uninterrupted failure on the same exit means the provider
# has very likely replaced it. Time-based, not counter-based, so a stale counter
# from an earlier outage can never trigger a spurious pull.
_RECOVERY_OUTAGE_SECONDS = 2 * _TRANSPORT_COOLDOWN_SECONDS
_last_recovery_attempt = {}
_first_failure_at = {}
_API_BASE = "https://proxy.webshare.io/api/v2"


def enabled(value):
    return value is True or value == 1 or value == "1"


def key_fingerprint(value):
    return hashlib.sha256(str(value or "").encode("utf-8")).hexdigest()


def _exit_ip(candidate):
    value = candidate.get("exit_ip")
    if not value:
        try:
            value = urlsplit(candidate["url"]).hostname
        except (TypeError, ValueError, KeyError):
            return None
    try:
        return str(ipaddress.ip_address(value))
    except (TypeError, ValueError):
        return None


def _legacy_material(tgt):
    """Read Ciel's existing encrypted inventory without changing its key/cache."""
    if not enabled(tgt.get("use_webshare_proxy")) or tgt.get("webshare_api_key"):
        return "", []
    token = ""
    try:
        key_path = Path(db.DATA_DIR) / "webshare.key"
        if not key_path.is_file():
            return "", []
        from cryptography.fernet import Fernet
        cipher = Fernet(key_path.read_bytes())
        encrypted_token = db.get_setting("webshare_api_key", "")
        if not encrypted_token:
            return "", []
        token = cipher.decrypt(str(encrypted_token).encode("ascii")).decode("ascii")
        raw = db.get_setting("webshare_pool_cache", "")
        if not raw:
            return token, []
        cached = json.loads(cipher.decrypt(str(raw).encode("ascii")).decode("ascii"))
        if time.time() - float(cached.get("fetched_at", 0)) > 86400:
            return token, []
        candidates = []
        for entry in cached.get("entries") or []:
            if not isinstance(entry, dict) or entry.get("healthy") is not True:
                continue
            try:
                if float(entry.get("cooldown_until", 0)) > time.time():
                    continue
                url = validate_proxy_url(entry.get("url"))
                identity = "legacy_webshare:" + key_fingerprint(url)[:20]
                candidates.append({"id": identity, "url": url, "provider": "webshare",
                                   "enabled": 1, "status": "ok", "label": "Webshare"})
            except (TypeError, ValueError):
                continue
        return token, candidates
    except Exception:
        # Invalid/absent legacy credentials must never leak into diagnostics.
        return token, []


def note_transport_failure(identity, elapsed_s=None):
    # The Webshare exit answers its OWN 502 ("Bad gateway error: ") when a
    # request produces no first byte for ~60s; measured 2026-12-10 on
    # 94.118.197.185:8650 -- 55s of silence passed, 65/80/100s all died at
    # exactly 61.0s. That is a documented latency ceiling of the exit, not
    # evidence that the exit IP is broken, so it must not count toward the
    # cooldown. With a single exit in inventory, five such counts take the only
    # exit out of service for 30s -- turning a slow upstream into a hard outage.
    if elapsed_s is not None and elapsed_s >= _EXIT_FIRST_BYTE_WALL_S:
        return
    with _transport_lock:
        now = time.monotonic()
        failures, until = _transport_health.get(identity, (0, 0))
        if until > now:
            return
        _transport_failed_at[identity] = now
        failures += 1
        _first_failure_at.setdefault(identity, now)
        if failures >= _TRANSPORT_FAILURE_LIMIT:
            _transport_health[identity] = (0, now + _TRANSPORT_COOLDOWN_SECONDS)
        else:
            _transport_health[identity] = (failures, until)


def note_transport_response(identity):
    with _transport_lock:
        _first_failure_at.pop(identity, None)
        _, until = _transport_health.get(identity, (0, 0))
        if until and until <= time.monotonic():
            # Keep an expired cooldown available for inventory verification.
            _transport_health[identity] = (0, until)
        else:
            _transport_health.pop(identity, None)
        _transport_failed_at.pop(identity, None)


def _healthy_inventory(inventory):
    with _transport_lock:
        now = time.monotonic()
        return [proxy for proxy in inventory if _transport_health.get(proxy["id"], (0, 0))[1] <= now]


def _inventory_needs_revalidation(account, inventory):
    verified_at = _inventory_verified_at.get(account, 0)
    if _inventory_retry_after_failure.get(account, 0) > time.monotonic():
        return False
    with _transport_lock:
        now = time.monotonic()
        return any(_transport_failed_at.get(proxy["id"], 0) > verified_at
                   or verified_at < _transport_health.get(proxy["id"], (0, 0))[1] <= now
                   for proxy in inventory)


_INVENTORY_SCHEME_RECONCILED = False


def _reconcile_inventory_scheme():
    """Rewrite stored exit URLs to the configured scheme, once per process.

    Legacy rows were written as http://, which carries Webshare's 60s first-byte
    ceiling. Rows are rewritten at the source so the inventory the router reads
    is correct immediately, instead of waiting for the next provider fetch to
    happen to replace them.
    """
    global _INVENTORY_SCHEME_RECONCILED
    if _INVENTORY_SCHEME_RECONCILED:
        return
    _INVENTORY_SCHEME_RECONCILED = True
    try:
        db.rewrite_webshare_inventory_scheme(webshare_scheme(), WEBSHARE_SCHEMES)
    except Exception:
        _INVENTORY_SCHEME_RECONCILED = False


def _inventory(account, legacy=()):
    _reconcile_inventory_scheme()
    rows = db.get_webshare_proxies(account) if account else db.get_webshare_proxies()
    if not rows and legacy and (not account or not db.has_webshare_inventory(account)):
        rows = legacy
    candidates = []
    for candidate in normalize_candidates(rows, strict=False):
        if not (candidate.get("enabled", 1) and candidate.get("status") == "ok"
                and is_webshare_proxy(candidate)):
            continue
        ip = _exit_ip(candidate)
        if not ip:
            continue
        try:
            url = apply_scheme(candidate["url"])
        except (TypeError, ValueError):
            continue
        candidates.append(dict(candidate, url=url, exit_ip=ip))
    return candidates


async def _fetch_inventory(client, headers):
    proxies = []
    page = 1
    while page <= 10:
        response = await client.get(f"{_API_BASE}/proxy/list/",
                                    params={"mode": "direct", "page": page, "page_size": 100},
                                    headers=headers)
        response.raise_for_status()
        payload = response.json()
        if not isinstance(payload, dict) or not isinstance(payload.get("results"), list):
            raise WebshareRoutingError("Webshare returned invalid inventory")
        for item in payload["results"]:
            if not isinstance(item, dict) or item.get("valid") is not True:
                continue
            try:
                host = str(ipaddress.ip_address(item.get("proxy_address")))
                port = int(item.get("port"))
                username = re.sub(r"[^\x00-\x7F]+", " ", str(item.get("username") or ""))
                password = re.sub(r"[^\x00-\x7F]+", " ", str(item.get("password") or ""))
                authority = f"[{host}]" if ":" in host else host
                auth = quote(username, safe="") + ":" + quote(password, safe="") + "@"
                url = validate_proxy_url(f"{webshare_scheme()}://{auth}{authority}:{port}")
                proxies.append({"url": url, "exit_ip": host})
            except (TypeError, ValueError, ProxyConfigurationError):
                continue
        if not payload.get("next"):
            return proxies
        page += 1
    raise WebshareRoutingError("Webshare inventory exceeded the pagination limit")


async def _refresh_inventory(token, account, revalidate=False, *, verify_transport=False, legacy=()):
    async with _inventory_locks.setdefault(account, asyncio.Lock()):
        if verify_transport and not _inventory_needs_revalidation(account, _inventory(account, legacy)):
            return
        if not (revalidate or verify_transport) and db.has_webshare_inventory(account):
            return
        now = time.monotonic()
        if _inventory_retry_after_failure.get(account, 0) > now:
            raise WebshareUnavailableError("Webshare inventory is unavailable")
        refresh_interval = _TRANSPORT_REFRESH_INTERVAL if verify_transport else _INVENTORY_REFRESH_INTERVAL
        if (revalidate or verify_transport) and now - _inventory_verified_at.get(account, float("-inf")) < refresh_interval:
            return
        try:
            async with httpx.AsyncClient(timeout=10, trust_env=False) as client:
                proxies = await _fetch_inventory(client, {"Authorization": "Token " + token})
            db.upsert_webshare_inventory(proxies, account)
        except (httpx.HTTPError, ValueError, TypeError, sqlite3.Error, WebshareRoutingError):
            _inventory_retry_after_failure[account] = time.monotonic() + _INVENTORY_REFRESH_INTERVAL
            raise WebshareUnavailableError("Webshare inventory is unavailable") from None
        _inventory_verified_at[account] = now
        _inventory_retry_after_failure.pop(account, None)


async def import_inventory(tgt):
    """Populate inventory when an opted-in endpoint saves a provider key."""
    if not enabled(tgt.get("use_webshare_proxy")) or not (token := tgt.get("webshare_api_key")):
        return
    account = key_fingerprint(token)
    if not _inventory(account):
        await _refresh_inventory(token, account, revalidate=db.has_webshare_inventory(account))
        if not _inventory(account):
            raise WebshareUnavailableError("Webshare returned no healthy direct proxies")


def _endpoint_identity(tgt):
    return str(tgt.get("id") or tgt.get("base") or tgt.get("url") or "endpoint")


def _provider_scope(tgt):
    token, legacy = (tgt["webshare_api_key"], []) if tgt.get("webshare_api_key") else _legacy_material(tgt)
    return token, key_fingerprint(token) if token else "", legacy


def provider_scope_id(tgt):
    return _provider_scope(tgt)[1]


def _select(tgt, api_key, candidates, excluded_ids, avoid_ip, account, *, reuse=False):
    auto = enabled(tgt.get("webshare_auto_switch_on_key_change"))
    slot = key_fingerprint(api_key) if auto else "shared"
    with _assignment_lock:
        scope = (_endpoint_identity(tgt), account)
        revision = tgt.get("key_revision")
        current = db.get_endpoint(tgt["id"]) if revision is not None else None
        stale = revision is not None and (not current or current["key_revision"] != revision)
        bindings = dict(_assignments.get(scope, {})) if stale else _assignments.setdefault(scope, {})
        last_selected = {} if stale else _last_selected.setdefault(scope, {})
        if auto and not stale and "keys" in tgt:
            configured = {key_fingerprint(key) for key in tgt["keys"]}
            for removed in bindings.keys() - configured:
                del bindings[removed]
        if tgt.get("id") and "daily_key_reset_ist" in tgt:
            state, _ = db.endpoint_key_state(tgt["id"], time.time())
            if state.get("provider_scope") == account and state.get("routed_hash") == slot:
                bindings.setdefault(slot, state["exit_ip"])
        occupied = {ip for key, ip in bindings.items() if auto and key not in (slot, "shared")}
        healthy = _healthy_inventory(candidates)
        distinct = [proxy for proxy in healthy if proxy["exit_ip"] not in occupied
                    and (not auto or proxy["exit_ip"] != avoid_ip)]
        choices = [proxy for proxy in distinct if proxy["id"] not in excluded_ids]
        prefer_distinct = bool(choices)
        bound = None
        if not choices and reuse:
            untried = [proxy for proxy in healthy if proxy["id"] not in excluded_ids]
            bound = next((proxy for proxy in untried if proxy["exit_ip"] == bindings.get(slot)), None)
            choices = untried or distinct or healthy
        if not choices:
            return []
        if prefer_distinct or not auto:
            selected = next((proxy for proxy in choices if proxy["exit_ip"] == bindings.get(slot)), choices[0])
        else:
            selected = bound or min(
                choices, key=lambda proxy: max(last_selected.get(proxy["exit_ip"], 0), proxy.get("last_used") or 0))
        bindings[slot] = selected["exit_ip"]
        last_selected[selected["exit_ip"]] = time.time()
        return [selected]


async def _recover_inventory(token, account, legacy=()):
    """Pull a live inventory when the cached exits look dead.

    Deliberately ignores `_inventory_retry_after_failure`: that backoff protects
    the provider from hammering, but a fully dead inventory is exactly the state
    where waiting is wrong (Webshare replaces a dead exit under the same plan, so
    the fix is a fresh list, not patience). `_RECOVERY_MIN_INTERVAL` is the real
    rate limit.
    """
    if not token:
        return []
    now = time.monotonic()
    if now - _inventory_verified_at.get(account, float("-inf")) < _TRANSPORT_REFRESH_INTERVAL:
        # A successful verification in this very request already told us the
        # truth; do not ask the provider the same question twice.
        return _inventory(account, legacy)
    if now - _last_recovery_attempt.get(account, float("-inf")) < _RECOVERY_MIN_INTERVAL:
        return _inventory(account, legacy)
    _last_recovery_attempt[account] = now
    before = _inventory(account, legacy)
    try:
        async with httpx.AsyncClient(timeout=10, trust_env=False) as client:
            proxies = await _fetch_inventory(client, {"Authorization": "Token " + token})
        db.upsert_webshare_inventory(proxies, account)
    except (httpx.HTTPError, ValueError, TypeError, sqlite3.Error, WebshareRoutingError):
        _inventory_retry_after_failure[account] = time.monotonic() + _INVENTORY_REFRESH_INTERVAL
        return _inventory(account, legacy)
    _inventory_verified_at[account] = time.monotonic()
    _inventory_retry_after_failure.pop(account, None)
    fresh = _inventory(account, legacy)
    live_ids = {proxy["id"] for proxy in fresh}
    gone = {proxy["id"]: proxy.get("url") for proxy in before if proxy["id"] not in live_ids}
    with _transport_lock:
        for identity in list(_transport_failed_at):
            if identity not in live_ids:
                _transport_failed_at.pop(identity, None)
                _transport_health.pop(identity, None)
    # Retire what the provider stopped serving (the old exit stayed `status=ok`
    # for hours because nobody ever marked it, so the pool kept trusting it).
    for url in (u for u in gone.values() if u):
        try:
            db.mark_webshare_exit_unhealthy(url)
        except Exception:
            pass
    return fresh


async def candidates_for_key(tgt, api_key, excluded_ids=(), avoid_ip=None):
    if not enabled(tgt.get("use_webshare_proxy")):
        return []
    token, account, legacy = _provider_scope(tgt)
    inventory = _inventory(account, legacy)
    pulled = False
    if token and _inventory_needs_revalidation(account, inventory):
        try:
            await _refresh_inventory(token, account, verify_transport=True, legacy=legacy)
        except WebshareUnavailableError:
            # A failed control-plane request should still allow a cached data-plane probe.
            pass
        pulled = True  # at most one control-plane call per request
        inventory = _inventory(account, legacy)
    # Dead-inventory recovery: the cache holds exits but none of them is usable
    # (all cooling down, or all already failed at least once). Pull a live list
    # *before* selection so a replaced exit cannot hold the router in a 30 s
    # cooldown loop against an IP the provider has already retired.
    now_mono = time.monotonic()
    burned_out = any(now_mono - _first_failure_at.get(proxy["id"], now_mono) >= _RECOVERY_OUTAGE_SECONDS
                     for proxy in inventory)
    if token and not pulled and (not inventory or (not _healthy_inventory(inventory) and burned_out)):
        inventory = await _recover_inventory(token, account, legacy) or inventory
    selected = _select(tgt, api_key, inventory, excluded_ids, avoid_ip, account)
    if selected:
        return selected
    # Nothing usable from the cache: re-sync before reusing an exit so a key
    # rotation never lands on a stale address. TTL-gated inside the helper.
    if token and not pulled and (not excluded_ids or not inventory):
        try:
            await _refresh_inventory(token, account,
                                     revalidate=bool(inventory) or db.has_webshare_inventory(account))
            pulled = True
        except WebshareUnavailableError:
            if not inventory:
                raise
        inventory = _inventory(account, legacy)
    selected = _select(tgt, api_key, inventory, excluded_ids, avoid_ip, account, reuse=True)
    if selected:
        return selected
    if inventory:
        raise WebshareUnavailableError("Webshare exit is cooling down after transport failures")
    raise WebshareUnavailableError("No healthy Webshare inventory is available")
