"""Opt-in Webshare inventory and stable, distinct exit IPs for endpoint keys."""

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
_assignment_lock = threading.Lock()
_inventory_lock = asyncio.Lock()
_replace_until = {}
_inventory_verified_at = {}
_inventory_retry_after_failure = {}
_active_keys = {}
_transport_health = {}
_transport_lock = threading.Lock()
_TRANSPORT_FAILURE_LIMIT = 5
_TRANSPORT_COOLDOWN_SECONDS = 30
_INVENTORY_REFRESH_INTERVAL = 60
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
    """Read the legacy encrypted inventory and provider credentials."""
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


def note_transport_failure(identity):
    with _transport_lock:
        now = time.monotonic()
        failures, until = _transport_health.get(identity, (0, 0))
        if until > now:
            return
        failures += 1
        if failures >= _TRANSPORT_FAILURE_LIMIT:
            _transport_health[identity] = (0, now + _TRANSPORT_COOLDOWN_SECONDS)
        else:
            _transport_health[identity] = (failures, until)


def note_transport_response(identity):
    with _transport_lock:
        _, until = _transport_health.get(identity, (0, 0))
        if until and until <= time.monotonic():
            # Keep an expired cooldown available for inventory verification.
            _transport_health[identity] = (0, until)
        else:
            _transport_health.pop(identity, None)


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
        return any(verified_at < _transport_health.get(proxy["id"], (0, 0))[1] <= now
                   for proxy in inventory)


def _inventory(account, legacy=()):
    rows = db.get_webshare_proxies(account) if account else db.get_webshare_proxies()
    if not rows and legacy and (not account or not db.has_webshare_inventory(account)):
        rows = legacy
    return [dict(candidate, exit_ip=ip) for candidate in normalize_candidates(
        rows, strict=False
    ) if candidate.get("enabled", 1) and candidate.get("status") == "ok"
        and is_webshare_proxy(candidate) and (ip := _exit_ip(candidate))]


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
                url = validate_proxy_url(f"http://{auth}{authority}:{port}")
                proxies.append({"url": url, "exit_ip": host})
            except (TypeError, ValueError, ProxyConfigurationError):
                continue
        if not payload.get("next"):
            return proxies
        page += 1
    raise WebshareRoutingError("Webshare inventory exceeded the pagination limit")


async def _refresh_inventory(token, account, revalidate=False, *, verify_cooldown=False):
    async with _inventory_lock:
        if verify_cooldown and not _inventory_needs_revalidation(account, _inventory(account)):
            return
        if not (revalidate or verify_cooldown) and db.has_webshare_inventory(account):
            return
        now = time.monotonic()
        if _inventory_retry_after_failure.get(account, 0) > now:
            raise WebshareUnavailableError("Webshare inventory is unavailable")
        if (revalidate and not verify_cooldown
                and now - _inventory_verified_at.get(account, float("-inf")) < _INVENTORY_REFRESH_INTERVAL):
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


async def _default_plan(client, headers):
    response = await client.get(f"{_API_BASE}/subscription/", headers=headers)
    response.raise_for_status()
    payload = response.json()
    plan = payload.get("plan") if isinstance(payload, dict) else None
    plan_id = plan.get("id") if isinstance(plan, dict) else plan
    if type(plan_id) is not int and not (isinstance(plan_id, str) and plan_id.isascii() and plan_id.isdecimal()):
        raise WebshareRoutingError("Webshare default plan could not be verified")
    return str(plan_id)


def prefer_active_key(tgt, keys):
    if enabled(tgt.get("use_webshare_proxy")) and enabled(tgt.get("webshare_auto_switch_on_key_change")):
        _, account, _ = _provider_scope(tgt)
        active = _active_keys.get((_endpoint_identity(tgt), account))
        for index, key in enumerate(keys):
            if key_fingerprint(key) == active:
                return keys[index:] + keys[:index]
    return keys


def _select(tgt, api_key, candidates, excluded_ids, avoid_ip, account):
    auto = enabled(tgt.get("webshare_auto_switch_on_key_change"))
    slot = key_fingerprint(api_key) if auto else "shared"
    with _assignment_lock:
        bindings = _assignments.setdefault((_endpoint_identity(tgt), account), {})
        if tgt.get("id") and "daily_key_reset_ist" in tgt:
            state, _ = db.endpoint_key_state(tgt["id"], time.time())
            if state.get("provider_scope") == account and state.get("routed_hash") == slot:
                bindings[slot] = state["exit_ip"]
        occupied = {ip for key, ip in bindings.items() if auto and key not in (slot, "shared")}
        eligible = [candidate for candidate in candidates if candidate["exit_ip"] not in occupied
                    and (not auto or candidate["exit_ip"] != avoid_ip)]
        bound_ip = bindings.get(slot)
        if auto and bound_ip:
            bound = [candidate for candidate in eligible if candidate["exit_ip"] == bound_ip]
            eligible = bound or eligible
        healthy = _healthy_inventory(eligible)
        if eligible and not healthy:
            raise WebshareUnavailableError("Webshare exit is cooling down after transport failures")
        # Let ordinary routing exhaust its configured alternatives before retrying
        # this exit. An attempted ID alone must not make a key lose its binding.
        choices = [candidate for candidate in healthy if candidate["id"] not in excluded_ids] or healthy
        selected = next((candidate for candidate in choices if candidate["exit_ip"] == bound_ip),
                        choices[0] if choices else None)
        if selected is not None:
            bindings[slot] = selected["exit_ip"]
            return [selected]
    return []


def _replacement_error(response):
    try:
        # Inspect the provider's error shape without propagating any of its text.
        error = response.json()
        message = json.dumps(error, ensure_ascii=True).lower()
    except ValueError:
        return "Webshare proxy replacement failed"
    if ("not_enough_replacements_in_subscription" in message
            or re.search(r"\b0 (?:proxy )?replacements? remain", message)
            or re.search(r"replacement.{0,40}(quota|limit|exhausted)|(?:quota|limit).{0,40}replacement", message)):
        return "Webshare proxy replacement quota exhausted"
    if "active_replacement" in message:
        return "Webshare already has a replacement in progress"
    return "Webshare proxy replacement failed"


async def _replace_exit(tgt, api_key, token, account, excluded_ids, old_ip):
    async with _inventory_lock:
        inventory = _inventory(account)
        selected = _select(tgt, api_key, inventory, excluded_ids, old_ip, account)
        if selected:
            return selected
        if any(proxy["exit_ip"] != old_ip for proxy in inventory):
            raise WebshareRoutingError("No distinct healthy Webshare exit IP is available for this key")
        until, error = _replace_until.get(account, (0, None))
        if time.monotonic() < until:
            raise WebshareRoutingError(error or "Webshare proxy replacement is cooling down")

        headers = {"Authorization": "Token " + token}
        replace_url = f"{_API_BASE}/proxy/replace/"
        plan_id = None
        claimed = False
        try:
            async with httpx.AsyncClient(timeout=10, trust_env=False) as client:
                verified_at = time.monotonic()
                proxies = await _fetch_inventory(client, headers)
                db.upsert_webshare_inventory(proxies, account)
                _inventory_verified_at[account] = verified_at
                _inventory_retry_after_failure.pop(account, None)
                inventory = _inventory(account)
                selected = _select(tgt, api_key, inventory, excluded_ids, old_ip, account)
                previous_ips = {proxy["exit_ip"] for proxy in proxies}
                has_distinct_exit = any(proxy["exit_ip"] != old_ip for proxy in inventory)
                if not selected and not has_distinct_exit and old_ip in previous_ips:
                    if "daily_key_reset_ist" in tgt:
                        plan_id = await _default_plan(client, headers)
                        now = time.time()
                        claimed = db.claim_webshare_replacement(plan_id, old_ip, now, now + 60)
                        if not claimed:
                            raise WebshareRoutingError(db.webshare_replacement_error(plan_id)
                                                       or "Webshare proxy replacement is cooling down")
                    _replace_until[account] = (time.monotonic() + 60, None)
                    proxies = await _request_replacement(client, replace_url, headers, old_ip, previous_ips)
                    db.upsert_webshare_inventory(proxies, account)
                    fresh = [p for p in _inventory(account) if p["exit_ip"] not in previous_ips]
                    selected = _select(tgt, api_key, fresh, excluded_ids, old_ip, account)
        except WebshareUnavailableError:
            raise
        except (httpx.HTTPError, ValueError, TypeError, sqlite3.Error, WebshareRoutingError) as exc:
            error = str(exc) if isinstance(exc, WebshareRoutingError) else "Webshare proxy replacement failed"
            _replace_until[account] = (time.monotonic() + 60, error)
            if claimed:
                db.webshare_replacement_error(plan_id, error)
            raise WebshareRoutingError(error) from None
        if not selected:
            raise WebshareRoutingError("No distinct healthy Webshare exit IP is available for this key")
        _active_keys[(_endpoint_identity(tgt), account)] = key_fingerprint(api_key)
        return selected


async def _request_replacement(client, url, headers, old_ip, previous_ips):
    response = await client.post(url, headers=headers, json={
        "to_replace": {"type": "ip_address", "ip_addresses": [old_ip]},
        "replace_with": [{"type": "any", "count": 1}],
        "dry_run": False,
    })
    if not response.is_success:
        raise WebshareRoutingError(_replacement_error(response))
    job = response.json()
    if not isinstance(job, dict) or type(job.get("id")) is not int:
        raise WebshareRoutingError("Webshare returned an invalid replacement job")
    job_url = f"{url}{job['id']}/"
    for _ in range(12):
        if job.get("state") in ("error", "failed", "invalid", "cancelled", "canceled"):
            raise WebshareRoutingError(_replacement_error(response))
        proxies = await _fetch_inventory(client, headers)
        ips = {proxy["exit_ip"] for proxy in proxies}
        if ips - previous_ips and old_ip not in ips:
            return proxies
        await asyncio.sleep(1)
        if job.get("state") != "completed":
            response = await client.get(job_url, headers=headers)
            response.raise_for_status()
            job = response.json()
            if not isinstance(job, dict):
                raise WebshareRoutingError("Webshare returned an invalid replacement job")
    raise WebshareRoutingError("Webshare replacement did not produce a fresh exit IP in time")


async def candidates_for_key(tgt, api_key, excluded_ids=(), avoid_ip=None):
    if not enabled(tgt.get("use_webshare_proxy")):
        return []
    token, account, legacy = _provider_scope(tgt)
    inventory = _inventory(account, legacy)
    if token and not avoid_ip and _inventory_needs_revalidation(account, inventory):
        try:
            await _refresh_inventory(token, account, verify_cooldown=True)
        except WebshareUnavailableError:
            # A failed control-plane request should still allow a cached data-plane probe.
            pass
        inventory = _inventory(account, legacy)
    selected = _select(tgt, api_key, inventory, excluded_ids, avoid_ip, account)
    if selected:
        return selected
    if token and avoid_ip and enabled(tgt.get("webshare_auto_switch_on_key_change")):
        return await _replace_exit(tgt, api_key, token, account, excluded_ids, avoid_ip)
    if token and not inventory:
        await _refresh_inventory(token, account, revalidate=db.has_webshare_inventory(account))
        inventory = _inventory(account, legacy)
        selected = _select(tgt, api_key, inventory, excluded_ids, avoid_ip, account)
        if selected:
            return selected
    if not inventory:
        raise WebshareUnavailableError("No healthy Webshare inventory is available")
    raise WebshareRoutingError("No distinct healthy Webshare exit IP is available")
