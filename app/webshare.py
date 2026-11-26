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


_assignments = {}
_assignment_lock = threading.Lock()
_inventory_lock = asyncio.Lock()
_replace_until = {}
_revalidate_until = {}
_active_keys = {}
_legacy_bad_until = {}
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
                if _legacy_bad_until.get(identity, 0) > time.monotonic():
                    continue
                candidates.append({"id": identity, "url": url, "provider": "webshare",
                                   "enabled": 1, "status": "ok", "label": "Webshare"})
            except (TypeError, ValueError):
                continue
        return token, candidates
    except Exception:
        # Invalid/absent legacy credentials must never leak into diagnostics.
        return token, []


def mark_legacy_bad(identity):
    _legacy_bad_until[identity] = time.monotonic() + 120


def mark_legacy_good(identity):
    _legacy_bad_until.pop(identity, None)


def _healthy_inventory(account, legacy=()):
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


async def _refresh_inventory(token, account, revalidate=False):
    async with _inventory_lock:
        if db.has_webshare_inventory(account) and not revalidate:
            return
        if revalidate:
            if _revalidate_until.get(account, 0) > time.monotonic():
                return
            _revalidate_until[account] = time.monotonic() + 60
        try:
            async with httpx.AsyncClient(timeout=10, trust_env=False) as client:
                proxies = await _fetch_inventory(client, {"Authorization": "Token " + token})
            if not proxies:
                raise WebshareRoutingError("Webshare returned no healthy direct proxies")
            db.upsert_webshare_inventory(proxies, account)
        except (httpx.HTTPError, ValueError, TypeError, sqlite3.Error, WebshareRoutingError):
            raise WebshareRoutingError("Webshare inventory is unavailable") from None


async def import_inventory(tgt):
    """Populate inventory when an opted-in endpoint saves a provider key."""
    if not enabled(tgt.get("use_webshare_proxy")) or not (token := tgt.get("webshare_api_key")):
        return
    account = key_fingerprint(token)
    if not _healthy_inventory(account):
        await _refresh_inventory(token, account, revalidate=db.has_webshare_inventory(account))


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
        eligible = [candidate for candidate in candidates if candidate["id"] not in excluded_ids
                    and candidate["exit_ip"] not in occupied
                    and (not auto or candidate["exit_ip"] != avoid_ip)]
        current = next((candidate for candidate in eligible
                        if candidate["exit_ip"] == bindings.get(slot)), None)
        selected = current or (eligible[0] if eligible else None)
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
        inventory = _healthy_inventory(account)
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
                proxies = await _fetch_inventory(client, headers)
                db.upsert_webshare_inventory(proxies, account)
                inventory = _healthy_inventory(account)
                selected = _select(tgt, api_key, inventory, excluded_ids, old_ip, account)
                previous_ips = {proxy["exit_ip"] for proxy in proxies}
                has_distinct_healthy = any(proxy["exit_ip"] != old_ip for proxy in inventory)
                if not selected and not has_distinct_healthy and old_ip in previous_ips:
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
                    fresh = [p for p in _healthy_inventory(account) if p["exit_ip"] not in previous_ips]
                    selected = _select(tgt, api_key, fresh, excluded_ids, old_ip, account)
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
    inventory = _healthy_inventory(account, legacy)
    selected = _select(tgt, api_key, inventory, excluded_ids, avoid_ip, account)
    if selected:
        return selected
    if token and avoid_ip and enabled(tgt.get("webshare_auto_switch_on_key_change")):
        return await _replace_exit(tgt, api_key, token, account, excluded_ids, avoid_ip)
    if token and not inventory:
        await _refresh_inventory(token, account, revalidate=db.has_webshare_inventory(account))
        selected = _select(tgt, api_key, _healthy_inventory(account, legacy), excluded_ids, avoid_ip, account)
        if selected:
            return selected
    raise WebshareRoutingError("No distinct healthy Webshare exit IP is available")
