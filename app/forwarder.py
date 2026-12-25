"""Core reverse proxy \u2014 IMPROVED BRIDGE (sandbox).

Key idea (the "Claude Code logic"): the upstream leg is ALWAYS streamed, even when
the client asked for a non-streaming response. Streaming keeps `ping` events / token
deltas flowing, so the connection never sits idle and the WAF / load balancer never
cuts it mid-generation. Then:

  - client wants streaming  -> relay the SSE bytes through verbatim (pings included)
  - client wants non-stream -> consume the full SSE upstream, ASSEMBLE the final
    JSON message, and return it as one application/json response. The client (e.g.
    Hermes) just waits \u2014 exactly as it would for a normal non-streaming call \u2014 but
    the upstream leg was crash-proof.

Also: per-request proxy failover, WAF detection, content-filtering, and
content-type normalisation (agentrouter returns non-stream bodies as text/plain).
"""
import time
import json
import re
import uuid
from datetime import datetime, timedelta, timezone
import random
import socket
import asyncio
import platform
import shutil
import subprocess
from functools import lru_cache
from urllib.parse import urlsplit
from contextlib import suppress
import httpx
from starlette.requests import Request
from starlette.responses import StreamingResponse, Response, JSONResponse
from . import db, proxy_pool, filters, hedger, translate, language_translate, llm_translate
from .proxy_urls import ProxyConfigurationError, normalize_candidates
from .log_safety import (
    mask_api_key_prefix, redact_json, redact_known_secrets, redact_response_bytes,
    sanitize_log_fields, sanitize_log_text,
)
from .stream_guard import SSEMonitor, UpstreamStreamError, _MAX_SSE_FRAME_BYTES, buffer_sse, error_sse
from . import hinglish, webshare, serial_queue

# v3.0.6 spec 4: the exact 503 wording returned when every configured proxy route
# is out of usable exit IPs and the endpoint has NOT opted into 'direct'.
PROXY_EXHAUSTED_MESSAGE = "proxy pool exhausted: no usable exit IP; direct fallback disabled"

# ---------------------------------------------------------------------------
# Dedicated-proxy cooldown.
#
# Dedicated proxies (scrape.do, the phone) are tried before the free pool and are
# NOT tracked in the proxies table, so proxy_pool's health logic cannot skip a dead
# one. When the phone is switched off, every single request spent its first attempt
# discovering that again  -  10 of 10 requests in a row in the sandbox logs. The
# cooldown remembers a connect-level failure for a short window and skips that proxy
# meanwhile, then lets it back in automatically so nothing needs manual re-enabling.
#
# Only connect-level failures arm it. An upstream 4xx/5xx is the endpoint's problem,
# not the proxy's, and must not take a good proxy out of rotation.
# ---------------------------------------------------------------------------
_DED_COOLDOWN = {}
# Exact exception/marker names only. A loose fragment like "conn" would also match
# endpoint names and proxy hostnames that merely contain those letters, turning an
# upstream's own verdict into a fake transport fault  -  the exact bug class this file
# was cleaned of on 2026-09-02. Keep these specific.
_DED_COOLDOWN_MARKERS = ("connecterror", "connecttimeout", "connectionerror",
                         "proxyerror", "connect-failed")

_WEBSHARE_TRANSPORT_ERRORS = (
    httpx.NetworkError, httpx.ConnectTimeout, httpx.ReadTimeout, httpx.WriteTimeout,
    httpx.ProxyError, httpx.RemoteProtocolError,
)
_WAF_SNIFF_BYTES = 600


def _ded_cooldown_sec():
    try:
        return float(db.get_setting("dedicated_cooldown", "60") or 60)
    except (TypeError, ValueError):
        return 60.0


# ---------------------------------------------------------------------------
# Endpoint cooldown.
#
# Measured on the live gateway 2026-09-02: the priority-0 provider's OWN database
# was down, answering every request with
#   500 {"error":{"type":"new_api_error","message":"failed to connect to
#        `user=newapi database=new-api` ... (postgres): tls error"}}
# Failover worked  -  the next provider served the request  -  but nothing REMEMBERED
# the outage, so all 4 requests in that window paid the same toll: hit the dead
# provider first, wait ~5s, log a scary 500, then start over. Boss saw a dashboard
# full of red rows for requests that actually succeeded, and every one of those
# rows was avoidable.
#
# So remember it. An endpoint that just condemned ITSELF  -  its database is down,
# it has no channel for the model, its key is invalid  -  will condemn itself again
# a second later. Push it to the BACK of the target order for a short window.
#
# Deliberately a reorder and not a skip: if every endpoint is in cooldown the
# original priority order is still walked in full, so this can never turn a
# recoverable request into a hard failure. Worst case it costs the same as today.
# ---------------------------------------------------------------------------
_EP_COOLDOWN = {}
_EP_KEY_COOLDOWN = set()
_EP_MAX_OUTPUT_CAP = {}


def clear_endpoint_max_output_cap(eid):
    """Clear any learned in-memory max_tokens cap for an endpoint."""
    _EP_MAX_OUTPUT_CAP.pop(eid, None)


def _positive_int(value):
    if value is None or isinstance(value, bool):
        return None
    try:
        iv = int(value)
    except (TypeError, ValueError):
        return None
    return iv if iv > 0 else None


def _endpoint_max_output_tokens(tgt):
    return _positive_int((tgt or {}).get("max_output_tokens"))


def _learned_max_output_cap(tgt):
    eid = (tgt or {}).get("id")
    if not eid:
        return None
    return _positive_int(_EP_MAX_OUTPUT_CAP.get(eid))


def _effective_max_output_cap(tgt):
    caps = [c for c in (_endpoint_max_output_tokens(tgt), _learned_max_output_cap(tgt)) if c is not None]
    return min(caps) if caps else None

# Failures that are properties of the ENDPOINT and will repeat immediately.
# Deliberately excludes size/context refusals (a property of the payload, so the
# next request may be fine) and anything transport-level (that is the proxy's
# fault  -  see _proxy_local).
_EP_COOLDOWN_MARKERS = (
    "new_api_error", "model_not_found", "invalid_api_key", "no available channel",
    "database error", "\u9884\u6263", "\u8ba2\u9605\u989d\u5ea6\u4e0d\u8db3", "quota has been exhausted",
    "insufficient_quota", "billing", "\u65e0\u53ef\u7528\u6e20\u9053",
)


def _ep_cooldown_sec():
    try:
        return float(db.get_setting("endpoint_cooldown", "120") or 120)
    except (TypeError, ValueError):
        return 120.0


def _note_endpoint_reject(tgt, text):
    """Arm the cooldown when an endpoint's own failure will obviously repeat."""
    if not tgt or not tgt.get("id"):
        return
    if not _fx("fx_endpoint_cooldown", tgt):
        return
    d = (text or "").lower()
    if any(m in d for m in _EP_COOLDOWN_MARKERS):
        key_failure = _confirms_key_exhaustion(d) or _confirms_key_auth_refusal(d)
        # v3.0.6: a single-key endpoint is never parked because of a KEY verdict.
        # There is no spare key to rotate to, so a 402/429/quota phrase says nothing
        # about the endpoint being unrouteable - parking it here is exactly the
        # self-inflicted lockout spec 1 removes. Provider-level verdicts (DB down,
        # no channel for the model) still arm the cooldown as before.
        if key_failure and _single_key_target(tgt):
            return
        if key_failure and tgt.get("key_revision") is not None:
            current = db.get_endpoint(tgt["id"])
            if not current or current["key_revision"] != tgt["key_revision"]:
                return
        _EP_COOLDOWN[tgt["id"]] = time.time() + _ep_cooldown_sec()
        if key_failure:
            _EP_KEY_COOLDOWN.add(tgt["id"])
        else:
            _EP_KEY_COOLDOWN.discard(tgt["id"])


def _ep_in_cooldown(eid):
    until = _EP_COOLDOWN.get(eid)
    if until is None:
        return False
    if until <= time.time():
        _EP_COOLDOWN.pop(eid, None)
        _EP_KEY_COOLDOWN.discard(eid)
        return False
    return True


def _order_targets(targets):
    """Healthy endpoints first, recently self-condemned ones last.

    Relative order is preserved inside each group, so an operator's priority
    column still decides everything among healthy endpoints.
    """
    if not targets:
        return targets
    hot = [t for t in targets if not _ep_in_cooldown(t.get("id"))]
    cold = [t for t in targets if _ep_in_cooldown(t.get("id"))]
    return hot + cold if hot else targets


def endpoint_cooldown_state():
    """Seconds remaining per endpoint id \u2014 for the dashboard."""
    now = time.time()
    return {k: max(0, round(v - now)) for k, v in _EP_COOLDOWN.items() if v > now}


def note_dedicated_failure(pid, detail):
    """Arm the cooldown for a dedicated proxy that could not be reached at all."""
    if isinstance(pid, int) or not pid:
        return
    d = (detail or "").lower()
    if any(m in d for m in _DED_COOLDOWN_MARKERS):
        _DED_COOLDOWN[pid] = time.time() + _ded_cooldown_sec()


def note_dedicated_success(pid):
    if not isinstance(pid, int) and pid:
        _DED_COOLDOWN.pop(pid, None)


def _ded_in_cooldown(pid):
    until = _DED_COOLDOWN.get(pid)
    if until is None:
        return False
    if time.time() >= until:
        _DED_COOLDOWN.pop(pid, None)
        return False
    return True


def dedicated_cooldown_state():
    """For the dashboard: {proxy_id: seconds_remaining}."""
    now = time.time()
    return {k: max(0, round(v - now)) for k, v in _DED_COOLDOWN.items() if v > now}


def _get_dedicated_candidates(tgt, max_needed):
    candidates = []

    scrape_token = tgt.get("scrape_do_token") or ""
    try:
        custom_proxies = json.loads(tgt.get("custom_proxies") or "[]")
    except (TypeError, ValueError):
        custom_proxies = []
    if not isinstance(custom_proxies, list):
        custom_proxies = []
    try:
        proxy_priority = json.loads(tgt.get("proxy_priority") or "[]")
    except (TypeError, ValueError):
        proxy_priority = []
    if not isinstance(proxy_priority, list):
        proxy_priority = []
    webshare_on = webshare.enabled(tgt.get("use_webshare_proxy"))
    webshare_candidates = (tgt.get("_webshare_candidates") or []) if webshare_on else []
    if webshare_on and "webshare" not in proxy_priority:
        candidates.extend(webshare_candidates)

    # If priority list is empty but custom_proxies exist, use them in order
    if not proxy_priority and custom_proxies:
        for idx, cp in enumerate(custom_proxies):
            if cp:
                candidates.append({"id": f"custom_{idx}", "url": cp})

    for p_id in proxy_priority:
        if not isinstance(p_id, str):
            continue
        if p_id == "direct":
            # Explicit no-proxy exit for endpoints that answer direct from this
            # VPS (camel-hub does; some hosts CF-block it  -  those just don't
            # list 'direct'). Tried in priority order like any dedicated proxy.
            candidates.append({"id": "__direct__", "url": ""})
        elif p_id == "scrape.do" and scrape_token:
            candidates.append({"id": "scrape", "url": f"http://{scrape_token}&customHeaders=true:@proxy.scrape.do:8080"})
        elif p_id == "webshare" and webshare_on:
            candidates.extend(webshare_candidates)
        elif p_id.startswith("custom_"):
            suffix = p_id.removeprefix("custom_")
            if not suffix.isdigit():
                continue
            idx = int(suffix)
            if idx < len(custom_proxies) and custom_proxies[idx]:
                candidates.append({"id": p_id, "url": custom_proxies[idx]})

    return candidates

def _explicit_direct(tgt):
    """True only when the operator listed 'direct' in this endpoint's priority list.

    v3.0.6 spec 4: direct egress from this server's IP is an explicit choice, never
    a fallback. Anything else means the operator asked for a proxy exit, so the
    gateway must fail loudly instead of quietly reaching the origin from here.
    """
    try:
        priority = json.loads(tgt.get("proxy_priority") or "[]")
    except (TypeError, ValueError):
        return False
    return isinstance(priority, list) and "direct" in priority


def _route_unavailable_detail(tgt, detail=""):
    """Explicit reason no route was available - proxy exhaustion beats generic text."""
    return (tgt.get("_proxy_unavailable") or tgt.get("_webshare_error")
            or detail or "No configured proxy route is available")


def _resolve_candidates(tgt, attempted_pids, max_needed, attempt_idx=None):
    raw_dedicated = _get_dedicated_candidates(tgt, 99)
    selected_webshare_ids = {p["id"] for p in tgt.get("_webshare_candidates") or []}
    def allowed(candidate):
        if tgt.get("_secure_proxy_auth") and candidate["id"] != "__direct__":
            proxy_url = urlsplit(candidate["url"])
            if proxy_url.username is not None and proxy_url.scheme != "https":
                tgt["_blocked_proxy_auth"] = True
                return False
        return not webshare.is_webshare_proxy(candidate) or (
            webshare.enabled(tgt.get("use_webshare_proxy")) and candidate["id"] in selected_webshare_ids)
    dedicated = [p for p in normalize_candidates(raw_dedicated, strict=False) if allowed(p)]

    # 1. Try dedicated proxies first, ONE AT A TIME (no hedging for premium proxies).
    # A proxy in cooldown is skipped  -  see note_dedicated_failure.
    for p in dedicated:
        if p["id"] not in attempted_pids and not _ded_in_cooldown(p["id"]):
            return [p]

    # Resolve fallback setting: 0 = disabled (no free pool), 1 = enabled (use free pool)
    # Honor the operator's explicit choice even when dedicated list is empty.
    raw_fb = tgt.get("proxy_fallback")
    fallback = int(raw_fb) if raw_fb is not None else 1

    # 2. If dedicated proxies are exhausted (or none configured), and free pool fallback is enabled:
    if fallback == 1:
        pool = [p for p in normalize_candidates(
            proxy_pool.ordered_for_request(max_needed * 3), strict=False
        ) if p["id"] != "__direct__" and p["id"] not in attempted_pids and allowed(p)]
        if pool:
            return pool[:max_needed]

    # Dedicated proxies exist, but all have been tried in this request (or are in cooldown)
    # and free pool fallback is disabled.
    # Honour the operator's "dedicated only" choice by cycling through the dedicated proxies
    # in round-robin order up to max_retries (skipping proxies in cooldown if at least one is alive).
    alive = [p for p in dedicated if not _ded_in_cooldown(p["id"])]
    retry_pool = alive if alive else dedicated
    if retry_pool:
        idx = (attempt_idx if attempt_idx is not None else len(attempted_pids)) % len(retry_pool)
        return [retry_pool[idx]]

    # v3.0.6 spec 4: nothing usable is left. Only an explicit 'direct' entry may
    # reach the origin from this server's IP; for every other endpoint this is a
    # hard, named failure. Never silently return a bare candidate here.
    if not _explicit_direct(tgt):
        tgt["_proxy_unavailable"] = PROXY_EXHAUSTED_MESSAGE
    return []


async def _route_candidates(tgt, attempted_pids, max_needed, attempt_idx=None,
                            api_key="", route_state=None, *, persist_exit=True):
    """Keep Webshare entirely opt-in; select its exit before ordinary routing."""
    if not webshare.enabled(tgt.get("use_webshare_proxy")):
        return _resolve_candidates(tgt, attempted_pids, max_needed, attempt_idx=attempt_idx)
    route_state = route_state if route_state is not None else {}
    fingerprint = webshare.key_fingerprint(api_key)
    endpoint = tgt.get("id") or tgt.get("base") or tgt.get("url")
    switched = (route_state.get("endpoint") == endpoint and route_state.get("key")
                and route_state["key"] != fingerprint)
    auto = webshare.enabled(tgt.get("webshare_auto_switch_on_key_change"))
    avoid_ip = route_state.get("exit_ip") if switched else None
    if auto and tgt.get("id") and "daily_key_reset_ist" in tgt and not switched and route_state.get("key") != fingerprint:
        saved, _ = db.endpoint_key_state(tgt["id"], time.time())
        if saved.get("provider_scope") == webshare.provider_scope_id(tgt) and saved.get("routed_hash") != fingerprint:
            avoid_ip = saved.get("exit_ip")
            switched = bool(avoid_ip)
    tgt.pop("_webshare_error", None)
    try:
        selected = await webshare.candidates_for_key(
            tgt, api_key, excluded_ids=attempted_pids,
            avoid_ip=avoid_ip if auto else None)
    except webshare.WebshareUnavailableError as exc:
        tgt["_webshare_error"] = str(exc)
        selected = []
    except webshare.WebshareRoutingError as exc:
        tgt["_webshare_error"] = str(exc)
        return []
    routing_tgt = dict(tgt, _webshare_candidates=selected)
    candidates = (selected if selected and switched and auto and not tgt.get("_secure_proxy_auth")
                  else _resolve_candidates(routing_tgt, attempted_pids, max_needed, attempt_idx=attempt_idx))
    if routing_tgt.get("_blocked_proxy_auth"):
        tgt["_blocked_proxy_auth"] = True
    if candidates and webshare.is_webshare_proxy(candidates[0]):
        route_state.update(endpoint=endpoint, key=fingerprint, exit_ip=candidates[0].get("exit_ip"))
        if persist_exit and auto and tgt.get("id") and "daily_key_reset_ist" in tgt:
            db.record_endpoint_exit(tgt["id"], fingerprint, route_state["exit_ip"],
                                    webshare.provider_scope_id(tgt), key_revision=tgt.get("key_revision"))
    return candidates


# TCP keepalive so the residential-proxy CONNECT tunnel is NOT idle-dropped while
# the upstream model "thinks" before emitting its first SSE byte. Without this,
# slow generations (large Hermes bodies) close the proxy tunnel mid-flight and the
# assembled stream is "incomplete". All three values are dashboard-tunable.
def _keepalive_opts():
    try:
        idle = int(float(db.get_setting("keepalive_idle", "30") or 30))
        intvl = int(float(db.get_setting("keepalive_intvl", "5") or 5))
        cnt = int(float(db.get_setting("keepalive_cnt", "174") or 174))
    except (TypeError, ValueError):
        idle, intvl, cnt = 30, 5, 174
    # Linux rejects TCP_KEEPCNT above 127 with EINVAL, and setsockopt failing takes
    # the WHOLE connection down (httpcore raises ConnectError: [Errno 22] Invalid
    # argument), not just the option. The shipped default of 174  -  and the 200 in
    # every live DB  -  are both over that limit, so these options could only ever
    # have worked by never being applied. Clamp instead of erroring: a caller asking
    # for "probe basically forever" gets the longest the kernel allows.
    # TCP_KEEPIDLE/INTVL are 1..32767 seconds.
    idle = max(1, min(idle, 32767))
    intvl = max(1, min(intvl, 32767))
    cnt = max(1, min(cnt, 127))
    return [
        (socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1),
        (socket.IPPROTO_TCP, socket.TCP_KEEPIDLE, idle),
        (socket.IPPROTO_TCP, socket.TCP_KEEPINTVL, intvl),
        (socket.IPPROTO_TCP, socket.TCP_KEEPCNT, cnt),
    ]


class _KeepaliveBackend:
    """Applies socket options to proxied connections, which httpcore does not.

    `httpx.AsyncHTTPTransport(socket_options=...)` looks like it covers every
    connection, but httpcore's `AsyncHTTPProxy.create_connection()` builds
    AsyncForwardHTTPConnection / AsyncTunnelHTTPConnection WITHOUT passing
    `socket_options` down (verified in httpcore 1.0.9), even though both classes
    accept it. Only the direct, proxy-less pool honours it.

    Every upstream call in this gateway goes through a proxy, so in practice TCP
    keepalive was configured and never actually applied: the sockets carried the
    system default SO_KEEPALIVE=0 / idle 7200s. A silent tunnel could therefore be
    dropped by any middlebox while a model was still thinking, and the resulting
    clean EOF is indistinguishable from the provider truncating the stream.

    This wrapper sits at the network-backend layer, below that branch, and fills in
    the options when the caller passed none.
    """

    def __init__(self, inner, opts):
        self._inner = inner
        self._opts = opts

    async def connect_tcp(self, host, port, timeout=None, local_address=None, socket_options=None):
        return await self._inner.connect_tcp(
            host, port, timeout=timeout, local_address=local_address,
            socket_options=socket_options if socket_options else self._opts,
        )

    async def connect_unix_socket(self, path, timeout=None, socket_options=None):
        return await self._inner.connect_unix_socket(
            path, timeout=timeout,
            socket_options=socket_options if socket_options else self._opts,
        )

    async def sleep(self, seconds):
        return await self._inner.sleep(seconds)


def _build_client(candidates, timeout, hedge_id=None, *, verify=False):
    """httpx.AsyncClient with TCP keepalive and Hedging proxy support.

    When more than one candidate is raced, `hedge_id` correlates the attempt with
    the hedger's race outcome so health can be credited to the proxy that actually
    carried the request (see hedger.take_outcome).
    """
    candidates = normalize_candidates(candidates)
    if not candidates:
        raise ProxyConfigurationError("No valid proxy candidates")
    if len(candidates) > 1 and any(c["id"] == "__direct__" for c in candidates):
        raise ProxyConfigurationError("Direct routing cannot be mixed into a proxy race")
    # v3.0.6 spec 4: a no-proxy connection is only ever allowed for the explicit
    # 'direct' candidate. Anything with a blank/missing URL would make httpx dial the
    # origin from this server's IP - the silent direct fallback the spec forbids - so
    # refuse it here instead of trusting every caller to have filtered it out.
    if len(candidates) == 1 and candidates[0].get("id") != "__direct__" \
            and not str(candidates[0].get("url") or "").strip():
        raise ProxyConfigurationError(PROXY_EXHAUSTED_MESSAGE)
    if len(candidates) > 1:
        hedge_urls = ",".join(c["url"] for c in candidates)
        hdrs = {"x-hedge-proxies": hedge_urls}
        if hedge_id:
            hdrs["x-hedge-id"] = hedge_id
        proxy = httpx.Proxy(f"http://127.0.0.1:{hedger.hedger_port()}", headers=hdrs)
    elif candidates[0].get("id") == "__direct__":
        # Explicit no-proxy exit ("direct" in proxy_priority): an empty-string
        # proxy URL would be handed to httpx and fail, so build a bare client.
        opts = _keepalive_opts()
        transport = httpx.AsyncHTTPTransport(verify=verify, socket_options=opts)
        return httpx.AsyncClient(transport=transport, timeout=timeout, trust_env=False)
    else:
        proxy = candidates[0]["url"]
    opts = _keepalive_opts()
    transport = httpx.AsyncHTTPTransport(proxy=proxy, verify=verify, socket_options=opts)
    # httpcore drops socket_options on the proxied path (see _KeepaliveBackend), and
    # every request here is proxied  -  so wrap the pool's network backend to apply
    # them for real. Guarded by hasattr so a future httpcore that changes this
    # internal name degrades to the old behaviour instead of crashing.
    pool = getattr(transport, "_pool", None)
    if pool is not None and hasattr(pool, "_network_backend"):
        pool._network_backend = _KeepaliveBackend(pool._network_backend, opts)
    return httpx.AsyncClient(transport=transport, timeout=timeout, trust_env=False)


def _new_hedge_id(candidates):
    """Token for the hedger outcome side-channel; None when no race will happen."""
    return uuid.uuid4().hex if len(candidates) > 1 else None


def _ensure_progress(candidates, attempted_pids, before):
    """Guarantee the retry loop advances.

    `attempted_pids` is now filled by _race_used, which runs on every code path \u2014
    but if some future path returns without resolving the race, the same candidate
    list would be handed back and the loop would retry one dead proxy until
    max_retries ran out. Recording candidates[0] keeps that from ever happening.
    """
    if len(attempted_pids) == before:
        attempted_pids.add(candidates[0]["id"])


def _race_used(candidates, hedge_id, attempted_pids=None):
    """Resolve which proxy actually carried this attempt, and blame the ones whose
    CONNECT definitively failed.

    The old code credited and blamed `candidates[0]` unconditionally. With
    hedging_concurrency=10 that meant one proxy absorbed nine others' outcomes, so
    the pool's health numbers slowly became fiction \u2014 good exits got retired and
    dead ones stayed in rotation. Proxies that merely lost the race are left
    untouched: being slower than the winner is not a fault.

    `attempted_pids`, when given, is updated with only the proxies that were really
    used or really failed. The caller used to add every raced candidate, so one
    attempt consumed `hedging_concurrency` proxies and a target with max_retries=10
    got barely four real attempts before the pool "ran out".

    Call at most once per hedge_id (the outcome is popped). Returns the URL used.
    """
    outcome = hedger.take_outcome(hedge_id)
    if not outcome:
        # Single candidate, or the request never reached the hedger.
        if attempted_pids is not None:
            attempted_pids.add(candidates[0]["id"])
        return candidates[0]["url"]
    by_url = {c["url"]: c for c in candidates}
    for furl in outcome.get("failed", []):
        failed = by_url.get(furl)
        if failed is None:
            continue
        fid = failed["id"]
        if isinstance(fid, int) and not webshare.is_webshare_proxy(failed):
            proxy_pool.mark_bad(fid, "connect-failed")
        if attempted_pids is not None:
            attempted_pids.add(fid)
    used = outcome.get("winner") or candidates[0]["url"]
    if attempted_pids is not None:
        winner = by_url.get(used)
        if winner is not None:
            attempted_pids.add(winner["id"])
    return used


def _used_candidate(candidates, used_url):
    return next((c for c in candidates if c["url"] == used_url), {})


def _note_webshare_outcome(candidates, used_url, response=None, error=None, elapsed=None):
    candidate = _used_candidate(candidates, used_url)
    if webshare.is_webshare_proxy(candidate):
        if (isinstance(error, _WEBSHARE_TRANSPORT_ERRORS)
                and (response is None or response.is_success)):
            # `elapsed` lets the exit distinguish "this IP is dead" from "we were
            # silent past its 60s first-byte wall", which is a latency ceiling
            # and must not cool the exit down. Callers that cannot supply it
            # behave exactly as before.
            webshare.note_transport_failure(candidate["id"], elapsed)
        elif response is not None:
            webshare.note_transport_response(candidate["id"])


async def _buffered_proxy_request(client, candidates, method, url, **kwargs):
    """Retain Webshare rejection status and WAF evidence if reading the body fails."""
    if not candidates or not webshare.is_webshare_proxy(candidates[0]):
        if method == "POST":
            return await client.post(url, **kwargs)
        return await client.request(method, url, **kwargs)

    response = error = None
    body = bytearray()
    try:
        async with client.stream(method, url, **kwargs) as response:
            if not response.is_error:
                await response.aread()
                return response
            async for chunk in response.aiter_bytes():
                body.extend(chunk)
    except httpx.RequestError as exc:
        error = exc
        if response is None or not response.is_error:
            raise
    finally:
        _note_webshare_outcome(candidates, candidates[0]["url"], response, error)

    headers = httpx.Headers(response.headers)
    for name in ("content-encoding", "content-length", "transfer-encoding"):
        headers.pop(name, None)
    if error is not None:
        return httpx.Response(response.status_code, headers=headers, content=b"",
                              extensions={"waf_body_prefix": bytes(body[:_WAF_SNIFF_BYTES])})
    return httpx.Response(response.status_code, headers=headers, content=bytes(body))


def _mark_used_good(candidates, used_url, ms=None):
    candidate = _used_candidate(candidates, used_url)
    pid = candidate.get("id")
    if webshare.is_webshare_proxy(candidate):
        if isinstance(pid, int):
            db.record_webshare_success(pid, ms or 0)
    elif isinstance(pid, int):
        if ms is None:
            proxy_pool.mark_good(pid)
        else:
            proxy_pool.mark_good(pid, ms)
    else:
        note_dedicated_success(pid)


def _mark_used_bad(candidates, used_url, reason):
    candidate = _used_candidate(candidates, used_url)
    pid = candidate.get("id")
    if webshare.is_webshare_proxy(candidate):
        return
    if isinstance(pid, int):
        proxy_pool.mark_bad(pid, reason)
    else:
        # Dedicated proxies have no DB row, so their only health memory is the cooldown.
        note_dedicated_failure(pid, reason)


async def _retry_backoff(retry_num):
    """Claude-Code-style exponential backoff + jitter: min(initial\u00d72^n, max) + 0-25% jitter.
    Spacing out retries prevents the Aliyun WAF from mistaking rapid-fire requests as an attack.
    Both bounds are dashboard-tunable."""
    try:
        initial = float(db.get_setting("retry_initial_delay", "1.0") or 1.0)
        cap = float(db.get_setting("retry_max_delay", "8.0") or 8.0)
    except (TypeError, ValueError):
        initial, cap = 1.0, 8.0
    delay = min(initial * (2 ** retry_num), cap)
    delay *= 0.75 + random.random() * 0.25
    await asyncio.sleep(delay)


# Failure reasons that mean "this exit IP is unusable" rather than "the upstream is
# under pressure". The next attempt uses a different proxy, so its rate-limit and WAF
# history is unrelated and waiting only adds latency.
_PROXY_LOCAL_MARKERS = (
    "waf", "non-sse", "truncated", "incomplete", "empty-stream", "proxy switch",
    "connecterror", "connecttimeout", "connectionerror", "readtimeout", "writetimeout",
    "pooltimeout", "readerror", "writeerror", "remoteprotocolerror", "proxyerror",
    "sslerror", "timeoutexception",
)

# A SUBSET of the above that CANNOT be the exit IP's fault when it repeats across
# DIFFERENT exit IPs (Ciel, 2026-09-05  -  this is Boss's "credit to tha, phir sab
# fail kyun hua" root cause).
#
# Measured on 2026-09-04 18:16-18:39: api.justwoker.icu returned HTTP 200 SSE
# streams that ended with no `message_stop` on ALL FOUR of its proxies in turn
# (OPPO, the 164.68 relay, POCO, scrape.do), then gorouter.app did exactly the
# same on all four. Four unrelated exit IPs producing one identical verdict is
# the upstream's own behaviour  -  the provider was cutting streams mid-generation.
# But `_proxy_local()` classified each one as a transport fault, so the endpoint
# was never blamed and the router dutifully spent every proxy it had: 8 attempts
# and ~300 SECONDS before it even reached the third provider. The client then saw
# tabitoken's 403 (out of credit) and Boss reasonably concluded "the credit story
# does not add up"  -  it did not, because the 403 was the last domino, not the
# first.
#
# A CONNECT-level failure is deliberately NOT here: a switched-off phone really
# is proxy-local, and rotating away from it is correct.
_UPSTREAM_STREAM_MARKERS = ("incomplete", "truncated", "empty-stream", "non-sse")


def _fault_class(detail):
    """Name the transport verdict, or None when it is not one of ours."""
    d = (detail or "").lower()
    for m in _UPSTREAM_STREAM_MARKERS:
        if m in d:
            return m
    return None


# Deliberately NOT in _PROXY_LOCAL_MARKERS: a bare "conn". It was in the first
# version of this fix and it was a mistake of my own  -  `detail` is built from the
# endpoint NAME and the proxy URL (f"{tgt['name']} {status}", f"{type(e).__name__} via
# {used_url}"), so a provider or proxy host with "conn" in it would have had its
# real failures silently reclassified as transport faults and retried forever on
# fresh IPs. It also earned nothing: every genuine case arrives as an httpx
# exception class name, and all of those are listed explicitly above  -
# ProxyError already covers the phone-offline shape ("ProxyError: 500 Unable to
# connect", measured 0.8 s when the target is unreachable). A loose marker that
# can only misfire is worse than no marker.


def _skip_backoff(detail):
    """True when the retry rotates to a fresh exit IP and should start immediately.

    This replaced a substring test of the form `"Error" in detail`, which matched
    almost every Python exception name (ConnectError, ProxyError, ReadTimeout\u2026) and
    therefore skipped the backoff by accident rather than by decision \u2014 while a
    genuine upstream 5xx, the one case that benefits from spacing, fell through to
    the wait. The categories are now named explicitly.
    """
    d = (detail or "").lower()
    return any(m in d for m in _PROXY_LOCAL_MARKERS)


# Markers that identify a refusal caused by THE REQUEST'S SIZE. Retrying such a
# request on another PROXY or another KEY of the SAME provider cannot succeed  -
# identical bytes reach the identical tokenizer, so the verdict is identical.
# Failing over to a DIFFERENT provider is still worth doing: ceilings and
# tokenizers differ (measured: the same 1,025 KB body was 1.06M tokens and
# refused by api.justwoker.icu, but 288,753 tokens and accepted by
# api.camel-hub.com).
#
# Measured on 2026-09-02 why this matters: one oversized Claude Code turn burned
# 15 upstream attempts across 5 providers and 378 SECONDS of wall clock, most of
# it re-sending the same payload through fresh proxies for a provider that had
# already given its size verdict on attempt 1. Worst observed: 465 s / 23
# attempts. The client saw only keepalive pings throughout, which is why
# /compact appeared to "do nothing"  -  Claude Code never learned the context was
# full, it just waited.
_REQUEST_FATAL_MARKERS = (
    "context window is full",
    "\u8bf7\u7cbe\u7b80\u5bf9\u8bdd\u5386\u53f2",              # new-api: "please condense the conversation history"
    "\u7f29\u5c0f\u5de5\u5177/\u6587\u4ef6\u8f93\u51fa",           # new-api: "reduce tool/file output"
    "prompt is too long",
    "maximum context length",
    "context_length_exceeded",
    "request_too_large",
    "request entity too large",
    "input length and `max_tokens` exceed",
)


def _serial_pacing():
    """Seconds the single-exit slot is held quiet after a stream finishes.

    Measured on the Webshare static-residential exit (2026-12-10): the exit is a
    single IP and resets the connection when a second stream opens while the
    previous one is still tearing down. Sub-second is enough for the FIN/RST to
    clear; 0.75s was chosen from the observed reset window. Dashboard-editable
    so it can be retuned without a restart.
    """
    try:
        v = float(db.get_setting("serial_queue_pacing", "0.75") or 0.75)
    except (TypeError, ValueError):
        v = 0.75
    return max(0.0, min(v, 10.0))


def _fx(key, tgt=None, default="1"):
    """Is routing-fix `key` enabled \u2014 for THIS endpoint?

    Boss's correction (2026-09-02): "ye toggles endpoint settings ke andar hona
    chahiye, na ki proxy settings ke andar \u2014 kyunki wo endpoint ki settings hai
    na?" He is right: every one of these rules describes how a PARTICULAR
    provider's failures should be read, so a single global switch is the wrong
    shape. His example is the deciding one \u2014 an official/premium endpoint should
    get *fewer* restrictions than a free relay, and a long real conversation on
    it can legitimately repeat itself a lot.

    Resolution order:
      1. this endpoint's own `fx_flags` JSON (only non-default values are stored)
      2. the global `settings` row, which acts as the fleet-wide default
      3. `default` \u2014 ON, the measured-correct behaviour

    Read per call: `db.get_setting` is an indexed lookup and a toggle must take
    effect without restarting the gateway.
    """
    if isinstance(tgt, dict):
        if key in tgt and tgt.get(key) is not None and tgt.get(key) != "":
            return str(tgt.get(key)) != "0"
        flags = tgt.get("_fx_flags")
        if flags is None:
            raw = tgt.get("fx_flags") or ""
            try:
                flags = json.loads(raw) if raw.strip() else {}
            except Exception:
                flags = {}
            if not isinstance(flags, dict):
                flags = {}
            tgt["_fx_flags"] = flags       # parse once per request, not per check
        if key in flags:
            return str(flags[key]) != "0"
    try:
        return db.get_setting(key, default) != "0"
    except Exception:
        return default != "0"


def _request_fatal(status, text, tgt=None):
    """Reason string when this refusal is about the REQUEST's size, else None.

    Correction (measured 2026-09-02, my first version of this was wrong): a size
    refusal is NOT hopeless across providers. The identical 1,025 KB body was
    refused by api.justwoker.icu as "context window is full" and accepted by
    api.camel-hub.com, which counted it as only 288,753 input tokens \u2014 a 3.6x
    difference in tokenizer/ceiling for the same bytes. So this classifier must
    only stop the retries that are provably pointless \u2014 another PROXY or another
    KEY for the SAME provider, which re-sends identical bytes to the identical
    tokenizer \u2014 and must still allow failover to the NEXT provider, which may
    well accept it.
    """
    if status not in (400, 413, 422):
        return None
    if not _fx("fx_size_refusal_stop", tgt):
        return None
    low = (text or "").lower()
    for m in _REQUEST_FATAL_MARKERS:
        if m in low or m in (text or ""):
            return m
    return None


def _match_failover(keywords, status, body_text, tgt=None):
    """Does this refusal match an operator failover rule?

    Replaces a bare `any(x in err_str for x in kws)` substring test where
    `err_str` was the status code CONCATENATED WITH THE RESPONSE BODY. Because the
    default rule lists are numeric ("500,501,502,503,504,524,401,403"), any digit
    run inside the body matched them \u2014 and new-api upstreams embed a long numeric
    request id in every error, e.g.

        (request id: 202609011959144518501558268d9d65byLqCso)
                                  ^^^^  contains "501"

    Verified on the live log: 1 of 3 recorded context-full 400s contained such a
    token, so an identical error was classified as a PROXY fault on one request
    and an ENDPOINT fault on the next. That is exactly the "sometimes it retries,
    sometimes it switches, and the log never says why" behaviour Boss reported \u2014
    it was never random, it depended on the digits in the upstream's request id.

    Numeric keywords are therefore matched against the HTTP STATUS ONLY;
    non-numeric keywords are matched against the body, case-insensitively.

    Toggle `fx_status_only_keywords` restores the old body-wide substring match.
    """
    low = (body_text or "").lower()
    strict = _fx("fx_status_only_keywords", tgt)
    for k in keywords:
        k = (k or "").strip()
        if not k:
            continue
        if k.isdigit():
            if int(k) == status:
                return True
            if not strict and k in low:
                return True     # legacy behaviour: digits matched anywhere
        elif k.lower() in low:
            return True
    return False


def _proxy_local(detail, tgt=None):
    """True when this failure happened in OUR transport, not at the provider.

    WAF pages, ConnectError, ReadError, ProxyError, truncated/incomplete streams
    \u2014 these describe the exit IP we borrowed, and say nothing about whether the
    provider is healthy. The right response is a different proxy, not a different
    provider.

    Why this matters (measured 2026-09-02): the failover ladder ended in a bare
    `else: consecutive_5xx += 1`, so every one of these transport faults counted
    as a strike AGAINST the endpoint. On Boss's gateway `failover_5xx_threshold`
    is **2**, so two unlucky proxies retired a perfectly good provider \u2014 and
    `max_retries=15` was never reached. A real trace of one large request:

        att 1  justwoker  WAF via 100.97.11.41      -> strike 1
        att 2  justwoker  502 via scrape.do         -> (matched proxy rule, ok)
        att 3  justwoker  ConnectError via 8.211\u2026   -> strike 2 -> ABANDONED
        att 4  gorouter   WAF \u2026                     -> strike 1
        att 6  gorouter   ReadError \u2026               -> strike 2 -> ABANDONED
        att 7  agentrouter                          -> 200 OK

    Three providers were walked and two written off, none of which had done
    anything wrong. That is Boss's "kabhi max retry karta hai, kabhi switch kar
    deta hai, aur logs mein kyun nahi dikhta" \u2014 the reason was never logged
    because the code never knew it was making a decision.

    Toggle `fx_proxy_not_endpoint` turns this attribution off.
    """
    if not _fx("fx_proxy_not_endpoint", tgt):
        return False
    d = (detail or "").lower()
    return any(m in d for m in _PROXY_LOCAL_MARKERS)


def _match_failover_detail(keywords, detail, tgt=None):
    """Same rules as _match_failover, for an internally-built retry reason.

    `detail` looks like "502 via http://1.2.3.4:8888" or "ConnectError via ...".
    A numeric keyword must match the LEADING status token, never a digit run
    inside a proxy host/port (a proxy on port 8501 otherwise matched the rule
    "501"). Non-numeric keywords still match anywhere in the text.
    """
    d = (detail or "")
    lead = d.split(" ", 1)[0]
    status = int(lead) if lead.isdigit() else -1
    return _match_failover(keywords, status, d, tgt)


def _clip(text, n=100):
    """Truncate for a log `note` without splitting a UTF-8 character.

    The old `f"...{err_full[:100]}"` cut the Chinese context-full message
    mid-codepoint, producing a mojibake tail AND hiding the English half of the
    message \u2014 "(Context window is full \u2014 reduce conversation history, tool/file
    output, or system prompt.)" never appeared in any log row, which is why the
    real cause went undiagnosed. The full text now always goes to `detail`.
    """
    s = text if isinstance(text, str) else str(text)
    if len(s) <= n:
        return s
    out = s[:n]
    # Trim a trailing lone surrogate/partial sequence introduced by slicing.
    while out and not out[-1].isprintable() and out[-1] not in " \t":
        out = out[:-1]
    return out


def _json_or_none(raw):
    """Parse a JSON body for accounting only; never raises, never re-encodes."""
    if isinstance(raw, dict):
        return raw
    if isinstance(raw, (bytes, bytearray)):
        try:
            return json.loads(raw)
        except (ValueError, TypeError, UnicodeError):
            return None
    if isinstance(raw, str):
        try:
            return json.loads(raw)
        except (ValueError, TypeError):
            return None
    return None


def _usage_log_fields(obj=None, monitor=None):
    """Token/cache counts for the logs table, from a JSON body or an SSEMonitor.

    Additive only: when an upstream reports nothing, no key is returned and the row
    keeps the schema defaults. Three dialects name the same numbers differently, so
    all three shapes are read here instead of at each call site.
    """
    if monitor is not None:
        fields = {}
        for key, value in (("input_tokens", monitor.input_tokens),
                           ("cached_tokens", monitor.cached_tokens),
                           ("cache_creation_tokens", monitor.cache_creation_tokens),
                           ("output_tokens", monitor.output_tokens)):
            if isinstance(value, int) and value > 0:
                fields[key] = value
        return fields
    if not isinstance(obj, dict):
        return {}

    def _as_int(value):
        if isinstance(value, bool) or not isinstance(value, int):
            return None
        return value

    usage = obj.get("usage")
    if not isinstance(usage, dict):
        usage = obj.get("usageMetadata") or obj.get("usage_metadata")
    if not isinstance(usage, dict):
        return {}
    inp = _as_int(usage.get("input_tokens")) or _as_int(usage.get("prompt_tokens"))
    if inp is None:
        inp = _as_int(usage.get("promptTokenCount", usage.get("prompt_token_count")))
    out = _as_int(usage.get("output_tokens")) or _as_int(usage.get("completion_tokens"))
    if out is None:
        out = _as_int(usage.get("candidatesTokenCount", usage.get("candidates_token_count")))
    cached = _as_int(usage.get("cache_read_input_tokens"))
    created = _as_int(usage.get("cache_creation_input_tokens"))
    for bag in ("prompt_tokens_details", "input_tokens_details"):
        details = usage.get(bag)
        if not isinstance(details, dict):
            continue
        if cached is None:
            cached = _as_int(details.get("cached_tokens"))
        if created is None:
            created = _as_int(details.get("cache_creation_tokens"))
    if cached is None:
        cached = _as_int(usage.get("cachedContentTokenCount",
                                   usage.get("cached_content_token_count")))
    fields = {}
    for key, value in (("input_tokens", inp), ("cached_tokens", cached),
                       ("cache_creation_tokens", created), ("output_tokens", out)):
        if value and value > 0:
            fields[key] = value
    return fields


HOP_BY_HOP = {
    "host", "content-length", "connection", "keep-alive", "proxy-authenticate",
    "proxy-authorization", "te", "trailers", "transfer-encoding", "upgrade",
    "accept-encoding", "x-admin-token", "cookie", "cookie2",
}


@lru_cache(maxsize=2)
def _cli_user_agent(cli):
    """Return a versioned local CLI user agent, cached for this process."""
    fallback = {
        "codex": "codex_cli_rs/0.180.0 (Ubuntu 26.04; x86_64)",
        "claude": "claude-cli/2.1.177 (external, cli)",
    }[cli]
    binary = shutil.which(cli)
    if not binary:
        return fallback
    try:
        result = subprocess.run([binary, "--version"], capture_output=True, text=True,
                                timeout=2, check=False)
        external = re.sub(r"[^\x00-\x7F]+", " ", result.stdout + " " + result.stderr)
    except Exception:
        return fallback
    match = re.search(r"\b(\d+\.\d+(?:\.\d+)?(?:[-+][A-Za-z0-9.-]+)?)\b", external)
    if result.returncode == 0:
        if match:
            version = match.group(1)
            if cli == "codex":
                try:
                    os_release = platform.freedesktop_os_release()
                    distro_id = os_release.get("ID", "").strip().capitalize()
                    distro_version = os_release.get("VERSION_ID", "").strip()
                    os_name = " ".join(part for part in (distro_id, distro_version) if part)
                except Exception:
                    os_name = ""
                os_name = os_name or platform.system() or "Linux"
                arch = platform.machine() or "x86_64"
                return f"codex_cli_rs/{version} ({os_name}; {arch})"
            return f"claude-cli/{version} (external, cli)"
    return fallback


def _build_upstream_headers(request, upstream_key, kind, target=None):
    target = target or {}
    headers = {}
    for k, v in request.headers.items():
        if k.lower() in HOP_BY_HOP:
            continue
        headers[k] = v
    if kind == "gemini":
        # Native Gemini auth is a single key header; anything else confuses it.
        headers = {k: v for k, v in headers.items()
                   if k.lower() not in ("authorization", "x-api-key")
                   and not k.lower().startswith("anthropic-")
                   and not k.lower().startswith("x-stainless-")}
        headers["x-goog-api-key"] = upstream_key
    elif kind == "openai":
        # Both OpenAI APIs use Bearer authentication and no Anthropic headers.
        headers = {k: v for k, v in headers.items()
                   if k != "x-api-key" and not k.startswith("anthropic-")}
        headers["authorization"] = f"Bearer {upstream_key}"
    else:
        # Anthropic /v1/messages expects x-api-key
        headers.pop("authorization", None)
        headers["x-api-key"] = upstream_key
        headers.setdefault("anthropic-version", "2023-06-01")
    claude_on = str(target.get("claude_mimicry", "0")) == "1"
    codex_on = str(target.get("codex_mimicry", "0")) == "1"
    override = target.get("user_agent_override") or ""
    if "\r" in override or "\n" in override:
        raise ValueError("User-Agent override cannot contain line breaks")
    if claude_on or codex_on:
        cli = "codex" if codex_on else "claude"
        headers["user-agent"] = override if override else _cli_user_agent(cli)
    if claude_on and not codex_on:
        # Replace client SDK fingerprints only when this endpoint opted in.
        for k in list(headers.keys()):
            if k.lower().startswith("x-stainless-"):
                headers.pop(k)
        headers["x-stainless-lang"] = "node"
        headers["x-stainless-package-version"] = "0.33.1"
        headers["x-stainless-os"] = "linux"
        headers["x-stainless-arch"] = "x64"
        headers["x-stainless-runtime"] = "node"
        headers["x-stainless-runtime-version"] = "v22.13.0"
        headers.setdefault("anthropic-beta",
                           "claude-code-20250219,"
                           "fine-grained-tool-streaming-2025-05-14,"
                           "prompt-caching-2025-07-21,"
                           "context-1m-2025-08-07")
    headers["accept-encoding"] = "identity"
    return headers


def _is_waf(resp_headers, sniff=b"", status=None, tgt=None):
    """Does this response look like a WAF/bot-challenge page?

    Boss pushed back on this (2026-09-02): "mera mobile IP residential hai, usme
    Cloudflare nahi aata" \u2014 yet the log was full of `WAF via
    http://100.97.11.41:8888`. He was right. Direct tests through that exact
    proxy returned `application/json` 200 three times (500 B, 293 KB, 1,025 KB),
    each with `server: cloudflare` \u2014 Cloudflare fronting the provider is normal
    and is NOT a challenge.

    The old rule was `"text/html" in content-type -> WAF`, which also catches an
    nginx 502/413 error PAGE, a captive-portal page from a flaky phone network,
    and any provider that returns HTML for an ordinary error. Those are transport
    or endpoint faults, not bot challenges, so the "WAF" label buried the real
    cause in every log row it touched.

    Strict rules now:
      * a known challenge fingerprint in the body -> WAF, whatever the status;
      * HTML with a 2xx status -> WAF (a JSON API answering 200 with a web page
        means something intercepted the request);
      * HTML with a 4xx/5xx status -> NOT WAF, because the status path already
        classifies it correctly and reports the real reason.
    `fx_strict_waf=0` restores the old any-HTML behaviour.
    """
    ct = resp_headers.get("content-type", "")
    low = sniff[:1200].lower()
    if b"aliyun_waf" in low:
        return True
    if "text/html" not in ct:
        return False
    if not _fx("fx_strict_waf", tgt):
        return True     # legacy: any HTML counts
    for m in (b"cf-browser-verification", b"cf_chl", b"just a moment",
              b"checking your browser", b"attention required", b"captcha",
              b"ddos-guard", b"__cf_bm", b"security check", b"incapsula"):
        if m in low:
            return True
    if status is None:
        return True     # no status to reason with: keep the old, safer verdict
    return 200 <= int(status) < 300


def _err(message, status=503, etype="api_error"):
    return JSONResponse({"type": "error", "error": {"type": etype, "message": message}},
                        status_code=status)


def _endpoint_keys(e, s):
    """Every API key this endpoint may use, primary first, duplicates removed.

    Providers meter quota per key, so an endpoint can hold spares in `extra_keys`.
    Exhausting one key should move to the next key for the SAME provider before the
    provider is abandoned.
    """
    primary = e.get("api_key") or s.get("gateway_key", "")
    try:
        extra = json.loads(e.get("extra_keys") or "[]")
    except (TypeError, ValueError):
        extra = []
    keys = [primary]
    if isinstance(extra, list):
        keys.extend(str(key or "").strip() for key in extra)
    return list(dict.fromkeys(key for key in keys if key)) or [""]


async def reconcile_endpoint_keys(row, *, prefer_primary=False, resolve_proxy=False):
    keys = _endpoint_keys(row, {"gateway_key": db.get_setting("gateway_key", "")})
    keys_by_hash = {webshare.key_fingerprint(key): key for key in keys}
    chosen, _ = db.select_endpoint_key(
        row["id"], keys_by_hash, time.time(), prefer_first=prefer_primary, key_revision=row["key_revision"])
    if chosen is not None:
        was_exhausted = db.clear_endpoint_exhausted(row["id"], row["key_revision"])
        # A key-exhaustion parking (memory + DB flag) is stale the moment the
        # operator saves/promotes/resets a key; a PROVIDER failure cooldown is not,
        # and must survive a settings save.
        if was_exhausted or row["id"] in _EP_KEY_COOLDOWN:
            _EP_COOLDOWN.pop(row["id"], None)
            _EP_KEY_COOLDOWN.discard(row["id"])
        if resolve_proxy and webshare.enabled(row.get("use_webshare_proxy")):
            await _route_candidates(dict(row, keys=keys), set(), 1, api_key=keys_by_hash[chosen], persist_exit=False)


def _label(e):
    """Display name for logs and the routing panel.

    A bare host is ambiguous once the same provider appears more than once (one row per
    key), so an unnamed duplicate is suffixed with its row id. Anything the operator
    named keeps that name.
    """
    if (e.get("name") or "").strip():
        return e["name"].strip()
    return _public_endpoint_host(e["url"])


def _public_endpoint_host(url):
    try:
        parsed = urlsplit(url)
        return parsed.netloc.rsplit("@", 1)[-1] or "Endpoint"
    except ValueError:
        return "Endpoint"


def _targets(s):
    customs = [e for e in db.list_endpoints() if e.get("enabled")]

    # Disambiguate unnamed rows that share a URL, so their stats and log lines do not
    # merge into one indistinguishable entry.
    host_counts = {}
    for e in customs:
        host = _public_endpoint_host(e["url"])
        host_counts[host] = host_counts.get(host, 0) + 1

    def mk(e):
        host = _public_endpoint_host(e["url"])
        name = _label(e)
        if not (e.get("name") or "").strip() and host_counts.get(host, 0) > 1:
            name = f"{host} #{e.get('id')}"
        model_ov = e.get("model_override") or s.get("global_model_override", "")
        mode = translate.dialect_of_mode(e.get("api_mode") or "anthropic_messages")
        if "agentrouter.org" in e.get("url", "") and (model_ov in ("gpt-6-astra", "gpt-6.1-sol", "gpt-5.6-sol") or "sol" in model_ov or "astra" in model_ov):
            if mode != "responses":
                mode = "responses"
        return {
            "name": name,
            "base": e["url"].rstrip("/"),
            "key": e.get("api_key") or s.get("gateway_key", ""),
            "keys": _endpoint_keys(e, s),
            "key_revision": e.get("key_revision"),
            "mode": mode,
            "agentrouter": False,
            "id": e.get("id"),
            "claude_mimicry": e.get("claude_mimicry", 0),
            "codex_mimicry": e.get("codex_mimicry", 0),
            "user_agent_override": e.get("user_agent_override", ""),
            "model_override": model_ov,
            "failover_trigger_keywords": e.get("failover_trigger_keywords", ""),
            "endpoint_failover_keywords": e.get("endpoint_failover_keywords", ""),
            "key_failover_keywords": e.get("key_failover_keywords", ""),
            "scrape_do_token": e.get("scrape_do_token", ""),
            "custom_proxies": e.get("custom_proxies", "[]"),
            "proxy_priority": e.get("proxy_priority", "[]"),
            "proxy_fallback": e.get("proxy_fallback", 1),
            "use_webshare_proxy": e.get("use_webshare_proxy", 0),
            "webshare_auto_switch_on_key_change": e.get("webshare_auto_switch_on_key_change", 0),
            "webshare_api_key": e.get("webshare_api_key", ""),
            # Per-endpoint failure-diagnosis overrides. Only keys the operator
            # actually changed are stored; anything absent falls back to the
            # global setting. See _fx().
            "fx_flags": e.get("fx_flags", ""),
            # Per-endpoint sampling switch: 1 forward temperature/top_p, 0 always
            # strip, None = model-based default (see _forward_sampling).
            "forward_sampling": e.get("forward_sampling"),
            "max_output_tokens": e.get("max_output_tokens"),
            # Single-Exit Safe Mode (2026-12-10): 1 = every upstream request for
            # this endpoint goes through one FIFO gate, so a single-IP exit never
            # sees two overlapping streams. 0/absent = fully parallel (unchanged
            # behaviour for every pre-existing endpoint).
            "serial_queue_enabled": int(e.get("serial_queue_enabled") or 0),
            "fx_upstream_streaming": 0 if e.get("fx_upstream_streaming") in (0, "0") else None,
            "strip_cross_resource_responses_ids": e.get("strip_cross_resource_responses_ids", 1),
            "daily_key_reset_ist": e.get("daily_key_reset_ist", "00:00"),
            # Ordered translation backend chain (2026-09-14): JSON list of
            # "google" / translation_endpoints ids. Absent = legacy Google.
            "translation_config": e.get("translation_config", ""),
        }

    primary_custom = next((e for e in customs if e.get("is_primary")), None)
    out = []
    if primary_custom:
        out.append(mk(primary_custom))
    for e in customs:
        if primary_custom and e.get("id") == primary_custom.get("id"):
            continue
        out.append(mk(e))
    return out


def _should_rotate_key(tgt, detail, *, tried=()):
    """True when this failure should be retried on the endpoint's NEXT key.

    Empty key rules allow quota, authentication and eligible client refusals.
    Explicit rules select which upstream refusals can exhaust a key.

    Endpoint-switch triggers always win: a refusal that a different key would repeat
    (blocked content, unknown model) must not burn every key first.

    A SIZE refusal never rotates: the payload is identical, so every key of this
    provider hits the same tokenizer and the same ceiling. Rotating there just
    multiplies the wait by the number of spare keys.
    """
    d = (detail or "")
    lead = d.split(" ", 1)[0]
    status = int(lead) if lead.isdigit() else -1
    if _request_fatal(status if status > 0 else 400, d, tgt):
        return False
    ep_kws = [k.strip() for k in (tgt.get("endpoint_failover_keywords") or "").split(",") if k.strip()]
    if _match_failover(ep_kws, status, d, tgt):
        return False
    rules = _key_rotation_rules(tgt)
    if not rules:
        return _confirms_key_exhaustion(d) or (
            len(tgt.get("keys") or []) > 1
            and (_confirms_key_auth_refusal(d) or (400 <= status < 500 and len(tried) < 1)))
    return _match_failover(rules, status, d, tgt)


_IST = timezone(timedelta(hours=5, minutes=30))


def _key_time(timestamp):
    return datetime.fromtimestamp(timestamp, _IST).strftime("%H:%M IST")


def _target_reset_time(tgt, *, current=False):
    if not tgt.get("id") or "daily_key_reset_ist" not in tgt:
        return None
    keys = tgt.get("keys") or [tgt.get("key", "")]
    if current:
        row = db.get_endpoint(tgt["id"])
        if not row:
            return None
        keys = _endpoint_keys(row, {"gateway_key": db.get_setting("gateway_key", "")})
    _, blocked = db.endpoint_key_state(tgt["id"], time.time())
    hashes = [webshare.key_fingerprint(key) for key in keys]
    if all(key_hash in blocked for key_hash in hashes):
        return min(blocked[key_hash] for key_hash in hashes)
    return None


def _fleet_key_exhaustion(targets):
    resets = [_target_reset_time(target, current=True) for target in targets]
    if resets and all(reset is not None for reset in resets):
        return f"All keys exhausted until {_key_time(min(resets))}"
    return ""


def _select_key(tgt, keys, failed=None, *, refusal=None, tried=None):
    eid = tgt.get("id")
    tried = tried if tried is not None else set()
    if failed is not None:
        tried.add(webshare.key_fingerprint(failed))
    # v3.0.6 spec 1: a single-key endpoint never rotates and is never parked. The
    # upstream refusal reaches the client unchanged and the key stays usable, so a
    # 402/429/quota phrase cannot lock the only key out until the daily reset.
    # Selection (failed is None) still returns the key even if an older revision
    # left an exhaustion row behind, which is what makes "stays usable" true.
    if _single_key_target(dict(tgt, keys=keys)):
        if failed is not None:
            return None, "No additional key for this attempt"
        return (keys[0] if keys else None), ""
    auth_refusal = refusal is not None and _confirms_key_auth_refusal(refusal)
    keys_by_hash = {webshare.key_fingerprint(key): key for key in keys}
    if not eid or "daily_key_reset_ist" not in tgt:
        next_key = next((key for key_hash, key in keys_by_hash.items() if key_hash not in tried), None)
        return next_key, "" if next_key is not None else "No additional key for this attempt"
    now = time.time()
    failed_hash, reset_at = None, None
    if failed is not None and refusal is not None and not _rotation_exhausts_key(tgt, refusal):
        if auth_refusal:
            chosen, _ = db.select_endpoint_key(eid, keys_by_hash, now, excluded=tried,
                                               key_revision=tgt.get("key_revision"))
            if chosen is not None:
                return keys_by_hash[chosen], ""
            return None, "No additional key for this attempt"
        _, exhausted = db.endpoint_key_state(eid, now)
        next_key = next((key for key_hash, key in keys_by_hash.items()
                         if key_hash not in tried and key_hash not in exhausted), None)
        return next_key, "" if next_key is not None else "No additional key for this attempt"
    if failed is not None:
        failed_hash = webshare.key_fingerprint(failed)
        hour, minute = map(int, tgt["daily_key_reset_ist"].split(":"))
        local = datetime.fromtimestamp(now, _IST)
        reset = local.replace(hour=hour, minute=minute, second=0, microsecond=0)
        reset_at = (reset if reset > local else reset + timedelta(days=1)).timestamp()
    else:
        state, exhausted = db.endpoint_key_state(eid, now)
        active = state.get("active_hash")
        if active in keys_by_hash and active not in exhausted:
            return keys_by_hash[active], ""
        if keys_by_hash.keys() <= exhausted.keys():
            return None, f"All keys exhausted until {_key_time(min(exhausted[key] for key in keys_by_hash))}"
    chosen, until = db.select_endpoint_key(eid, keys_by_hash, now, failed_hash, reset_at,
                                           excluded=tried, key_revision=tgt.get("key_revision"))
    if chosen is not None:
        return keys_by_hash[chosen], ""
    if until is not None:
        return None, f"All keys exhausted until {_key_time(until)}"
    return None, "No additional key for this attempt"


def _key_attempt_target(tgt):
    revision = tgt.get("key_revision")
    if revision is None:
        return tgt
    return dict(tgt, key_revision=db.endpoint_key_attempt_revision(tgt["id"], revision))


def _single_key_target(tgt):
    """True when this endpoint has at most one usable API key.

    v3.0.6 keys off the key COUNT, not on a toggle: with a single key there is
    nothing to rotate to, so exhaustion/cooldown/lockout marks only create a
    self-inflicted outage. Callers use this to skip every parking path.
    """
    keys = tgt.get("keys")
    if keys is None:
        keys = [tgt.get("key", "")]
    return len([key for key in keys if key is not None]) <= 1


def _exhausted_result(detail):
    return detail.startswith("All keys exhausted")


def _confirms_key_exhaustion(detail):
    return bool(re.search(r"^402\b|insufficient[_ -]?(?:quota|funds|balance|credits?)|"
                          r"quota(?:[_ -]limit)?[_ -](?:(?:has been|is)[_ -])?(?:exceeded|exhausted|depleted)|"
                          r"pre[_ -]consume quota failed|"
                          r"(?:balance|credits?)[_ -]?(?:exhausted|depleted)|\u989d\u5ea6\u4e0d\u8db3",
                          detail, re.I))


def _rotation_exhausts_key(tgt, refusal):
    return bool(_key_rotation_rules(tgt)) or _confirms_key_exhaustion(refusal)


def _key_rotation_rules(tgt):
    return [rule.strip() for rule in (tgt.get("key_failover_keywords") or "").split(",") if rule.strip()]


def _confirms_key_auth_refusal(refusal):
    return bool(re.search(r"^401\b|\b(?:invalid_api_key|authentication_error|invalid_token)\b|"
                          r"api[ _-]?key[ _-](?:is[ _-])?(?:expired|revoked|disabled|invalid)|"
                          r"(?:expired|revoked|disabled|invalid)[ _-]api[ _-]?key", refusal, re.I))


def _rotate_past_proxy_rule(tgt, refusal):
    return (_confirms_key_auth_refusal(refusal) or _rotation_exhausts_key(tgt, refusal)) and _should_rotate_key(tgt, refusal)


_GENERATION_ROUTES = {"anthropic": "/messages", "openai": "/chat/completions",
                      "responses": "/responses"}

# Gemini's native route carries the model INSIDE the path — there is no
# /v1beta/models/<model>:generateContent equivalent of "one URL for every model".
_GEMINI_SUFFIXES = (":generateContent", ":streamGenerateContent",
                    ":streamgeneratecontent", ":generatecontent")


def _gemini_url(base, model, stream):
    """Build the native Gemini URL for ``model`` from any base the operator saved."""
    url = urlsplit(base)
    prefix = url.path.rstrip("/")
    # An operator may paste any of these as the base URL; all must land on
    # /v1beta/models/<model>:<method>, never on a doubled path. Strip the model
    # path first, because ".../v1beta/models/<model>:generateContent" only ends
    # with "/v1beta" once the model segment is gone.
    if "/models/" in prefix:
        prefix = prefix.split("/models/", 1)[0]
    for suffix in ("/v1beta/models", "/v1/models", "/v1beta", "/v1", "/openai"):
        if prefix.endswith(suffix):
            prefix = prefix.removesuffix(suffix)
            break
    name = (model or "").strip()
    if name.startswith("models/"):
        name = name[len("models/"):]
    for marker in (":", "?"):
        name = name.split(marker, 1)[0]
    route = (":streamGenerateContent?alt=sse" if stream else ":generateContent")
    return url._replace(path=f"{prefix}/v1beta/models/{name}{route}", query="").geturl()


def _target_url(base, path, mode, model=None, stream=False):
    """Join a bare host, API base or full endpoint URL to the upstream route."""
    if translate.dialect_of_mode(mode) == "gemini":
        return _gemini_url(base, model, stream)
    url = urlsplit(base)
    prefix = url.path.rstrip("/")
    route = "/" + path.strip("/").removeprefix("v1/")
    configured = next((suffix for suffix in _GENERATION_ROUTES.values()
                       if prefix.endswith(suffix)), "")
    if route in _GENERATION_ROUTES.values():
        route = _GENERATION_ROUTES[translate.dialect_of_mode(mode)]
    if configured:
        prefix = prefix.removesuffix(configured)
    elif not prefix.endswith("/v1"):
        prefix += "/v1"
    return url._replace(path=prefix + route).geturl()


def _anthropic_error_event(error, status):
    if (isinstance(error, dict) and error.get("type") == "error"
            and isinstance(error.get("error"), dict)):
        return error
    payload = error.get("error") if isinstance(error, dict) else None
    payload = payload if isinstance(payload, dict) else {}
    default_type = {400: "invalid_request_error", 401: "authentication_error",
                    403: "permission_error", 404: "not_found_error",
                    413: "request_too_large", 429: "rate_limit_error"}.get(status, "api_error")
    return {"type": "error", "error": {"type": default_type,
            "message": payload.get("message") or f"Upstream returned HTTP {status}."}}


def _target_headers(request, target, key=None):
    """Headers for a specific target, optionally with a specific API key.

    `key` overrides target["key"] so the retry loop can re-send the same request on the
    endpoint's next key without rebuilding the target.
    """
    # Responses is an OpenAI-family route: Bearer auth, same header shape.
    # Gemini authenticates with x-goog-api-key and must not receive the OpenAI or
    # Anthropic credential headers, or it rejects the request as a key conflict.
    dialect = translate.dialect_of_mode(target["mode"])
    if dialect == "gemini":
        key_value = target["key"] if key is None else key
        return _build_upstream_headers(request, key_value, "gemini", target)
    kind = "anthropic" if dialect == "anthropic" else "openai"
    return _build_upstream_headers(request, target["key"] if key is None else key, kind, target)



# Only these models reject sampling knobs: OpenAI's reasoning families answer
# HTTP 400 `Unsupported parameter: 'temperature' is not supported with this model`
# (measured on gpt-6.2-astra and gpt-6.2-sol). Deliberately NOT every "reasoning"
# name - DeepSeek and Qwen reasoners accept temperature/top_p, so stripping there
# would silently change their sampling. Scope: gpt-6.x-astra, gpt-6.x-sol and the
# OpenAI o-series only.
_OPENAI_O_SERIES_RE = re.compile(r"o[1-9](\d+)?(?![a-z0-9])", re.I)
_GPT6_SOL_RE = re.compile(r"gpt-6(?:\.\d+)?-sol(?![a-z0-9])", re.I)

_SAMPLING_KEYS = ("temperature", "top_p")


def _model_rejects_sampling(model):
    name = str(model or "").strip().lower()
    if not name:
        return False
    if "astra" in name:
        return True
    if _GPT6_SOL_RE.search(name):
        return True
    # Compare the bare model id, ignoring any "provider/" or ":tag" decoration.
    tail = name.rsplit("/", 1)[-1].rsplit(":", 1)[-1]
    return bool(_OPENAI_O_SERIES_RE.match(tail))


def _forward_sampling(tgt, model):
    """Should this request keep temperature/top_p?

    Per-endpoint switch (Boss, 2026-11-30): `forward_sampling` on the endpoint row
    is the operator's explicit decision and always wins.

      1  -> forward the knobs untouched, whatever the model is called
      0  -> always strip them, whatever the model is called
      empty/NULL -> model-based default (gpt-6.x-astra / gpt-6.x-sol / o-series
                    strip, everything else forwards)

    The explicit switch is what makes a premium endpoint usable for a model the
    substring rules would otherwise misjudge - and what keeps a free relay safe
    when its model name says nothing about sampling support.
    """
    raw = (tgt or {}).get("forward_sampling")
    if raw is not None:
        text = str(raw).strip()
        if text in ("0", "1"):
            return text == "1"
    return not _model_rejects_sampling(model)


def _drop_unsupported_sampling(body, model, tgt=None):
    """Strip temperature/top_p in place when the endpoint says so.

    Returns the (possibly unchanged) dict; non-dict input is returned untouched.
    """
    if not isinstance(body, dict):
        return body
    if _forward_sampling(tgt, model):
        return body
    for key in _SAMPLING_KEYS:
        body.pop(key, None)
    return body


def _mutate_body(body_bytes, want_stream=None, model_override=None, tgt=None):
    try:
        d = json.loads(body_bytes)
    except Exception:
        return body_bytes
    if not isinstance(d, dict):
        return body_bytes
    if want_stream is not None:
        d["stream"] = want_stream
    if model_override:
        d["model"] = model_override
    # The wire model is whatever this endpoint will actually send: the override when
    # one is pinned, otherwise the model the client asked for.
    _drop_unsupported_sampling(d, model_override or d.get("model"), tgt)
    return json.dumps(d, ensure_ascii=False).encode("utf-8")


# ---------------------------------------------------------------------------
# FORMAT TRANSLATION (Ciel, 2026-09-06)
#
# Until now an endpoint could only serve clients that already spoke its dialect:
# `_target_url` rewrote the PATH (/v1/messages -> /v1/chat/completions) and
# `_target_headers` swapped the AUTH shape, but the body went upstream verbatim.
# So an Anthropic-shaped body arriving at an OpenAI-mode endpoint was rejected by
# the upstream's own validator, and the failure looked like a routing fault.
#
# Why this matters here specifically (measured 2026-09-05): on api.justwoker.icu
# the two routes are NOT equally reachable from this box  -  `/v1/chat/completions`
# is Cloudflare-blocked (403 direct, 0/3 via free proxies, scrape.do
# ROTATION_FAILED) while `/v1/messages` answers 200 in 1.4s with the same key.
# Translation turns that from "this endpoint is dead for this client" into "send
# it down the route that actually works".
#
# Shape rules:
#   * The CLIENT shape is decided by the inbound path (`kind`).
#   * The ENDPOINT shape is `tgt["mode"]`.
#   * Translation happens only when they differ, and only when the toggle is on.
# Toggle: fx_translate_format (GLOBAL, defaults ON)  -  the fleet can carry all
# three client wire formats (Anthropic Messages, OpenAI Chat, OpenAI Responses)
# through whichever native endpoint is healthy. Boss explicitly removed the
# duplicate per-endpoint switch on 2026-09-12: format is a router capability,
# unlike endpoint-specific language policy.
# ---------------------------------------------------------------------------

def _tgt_kind(tgt):
    """The dialect THIS endpoint speaks: anthropic | openai | responses."""
    return translate.dialect_of_mode((tgt or {}).get("mode") or "")


def _dialect_eligible_targets(targets, client_kind, format_translation_on=True):
    """Order targets for a client dialect with PRIMARY ALWAYS FIRST (Boss, 2026-09-15).

    Boss's rule, in his words: "jo primary set hai wo primary rehna chahiye \u2014
    wo open hai ya nahi usse fark nahi padta... native nahi jayega, hamesha jo
    primary hai wo primary hai". And for the fallthrough: "primary agar fail ho
    jaye to wo pehle anthropic wale ko try karega... lekin agar saara OpenAI
    fail ho gaya" (then the other dialects).

    Hierarchy, in order:
      1. the operator's PRIMARY endpoint \u2014 first regardless of its dialect
         (format translation carries a cross-dialect primary);
      2. the remaining NATIVE-dialect endpoints, in priority order;
      3. the translated endpoints, in priority order, only when format
         translation is enabled.

    ``targets`` arrives from ``_targets()`` in priority order with the primary
    first, so the primary is simply frozen at position 0 and the REST is
    grouped native-before-translated. A primary anywhere else in the list
    (stale flag, manual priority edits) is still promoted to the front.
    With format translation OFF, translated endpoints are dropped EXCEPT the
    primary itself: a cross-dialect primary can only be served through
    translation, so keeping it would forward an untranslatable body. It is
    therefore excluded in that case \u2014 the operator's "always primary" wish
    cannot override the global toggle, and the 503 fail-fast message explains
    exactly that.
    """
    primary = next((t for t in targets if t.get("is_primary")), None)
    rest = [t for t in targets if t is not primary]
    if primary is not None and not format_translation_on \
            and _tgt_kind(primary) != client_kind:
        # Cross-dialect primary cannot be served with translation OFF.
        primary = None
        rest = [t for t in targets if t.get("is_primary")] + \
               [t for t in targets if not t.get("is_primary")]
    native = [t for t in rest if _tgt_kind(t) == client_kind]
    translated = ([t for t in rest if _tgt_kind(t) != client_kind]
                  if format_translation_on else [])
    return ([primary] if primary is not None else []) + native + translated


def _xlate_on(client_kind, tgt):
    """Should this request be translated for THIS target?

    Format translation is a FLEET-WIDE switch (Boss, 2026-09-12): "vo poore
    endpoints pe apply hona chahiye, isliye vo bahar mein rehna chahiye". A
    client dialect is a property of the client, not of one provider, so a
    per-endpoint override here only created two places to look when a Codex
    request got rejected. Read from the global `settings` row only.
    """
    return (_tgt_kind(tgt) != client_kind) and db.get_setting("fx_translate_format", "1") != "0"


def _xlate_request(body_bytes, client_kind, tgt):
    """Translate the request body into the target's dialect.

    Returns (body_bytes, translated: bool). A body that cannot be parsed is
    passed through untouched \u2014 never guess at bytes we do not understand.
    """
    if not _xlate_on(client_kind, tgt):
        return body_bytes, False
    try:
        d = json.loads(body_bytes)
    except Exception as exc:
        raise ValueError(
            f"{client_kind}->{_tgt_kind(tgt)} request translation received invalid JSON"
        ) from exc
    if not isinstance(d, dict):
        raise ValueError(
            f"{client_kind}->{_tgt_kind(tgt)} request translation requires a JSON object"
        )
    try:
        cap = _effective_max_output_cap(tgt)
        default_mt = cap if cap is not None else translate.DEFAULT_ANTHROPIC_MAX_TOKENS
        out = translate.request_to(client_kind, _tgt_kind(tgt), d, default_max_tokens=default_mt)
    except Exception as exc:
        # FAIL CLOSED.  A body in dialect A sent verbatim to dialect B is not a
        # useful fallback: it can silently reinterpret tool/result ownership or
        # produce a provider-specific 400 after wasting proxy retries.  The
        # caller records this as a preprocessing failure and MUST NOT contact the
        # upstream with the untranslated bytes.
        raise ValueError(
            f"{client_kind}->{_tgt_kind(tgt)} request translation failed: {exc}"
        ) from exc
    return json.dumps(out, ensure_ascii=False).encode("utf-8"), True


def _translation_error_response(exc):
    """Return one explicit client-visible verdict; never leak source text upstream."""
    return _err(
        "Required language translation failed, so the original request was not "
        f"forwarded upstream. {exc}",
        503,
    )


def _translation_backends(tgt) -> list:
    """Resolve explicitly configured legacy translation backends."""
    raw = (tgt or {}).get("translation_config") or ""
    try:
        entries = json.loads(raw) if raw else []
    except (TypeError, ValueError):
        return []
    if not isinstance(entries, list) or not entries:
        return []
    chain: list = []
    for entry in entries:
        if entry == "google":
            chain.append("google")
            continue
        try:
            eid = int(entry)
        except (TypeError, ValueError):
            continue
        row = db.get_translation_endpoint(eid)
        if not row or not row.get("enabled"):
            continue
        chain.append(llm_translate.LLMTranslator(row))
    return chain



def _sanitize_responses_cross_resource(body_bytes):
    try:
        d = json.loads(body_bytes)
    except Exception:
        return body_bytes
    if not isinstance(d, dict):
        return body_bytes
    changed = False
    if "previous_response_id" in d:
        d.pop("previous_response_id", None)
        changed = True
    if d.get("store") is not False:
        d["store"] = False
        changed = True
    inp = d.get("input")
    if isinstance(inp, list):
        new_inp = []
        for item in inp:
            if isinstance(item, dict):
                t = item.get("type")
                if t in ("item_reference", "reasoning"):
                    changed = True
                    continue
                if "id" in item:
                    item = dict(item)
                    item.pop("id", None)
                    changed = True
            new_inp.append(item)
        d["input"] = new_inp
    if not changed:
        return body_bytes
    return json.dumps(d, ensure_ascii=False).encode("utf-8")


def _strip_sampling_for_target(body_bytes, tgt):
    """Final gate: no temperature/top_p for a model that refuses them.

    Placed AFTER dialect translation because translate.request_to() copies
    temperature/top_p between shapes - stripping earlier would be undone.
    """
    try:
        d = json.loads(body_bytes)
    except Exception:
        return body_bytes
    if not isinstance(d, dict):
        return body_bytes
    before = len(d)
    _drop_unsupported_sampling(d, (tgt or {}).get("model_override") or d.get("model"), tgt)
    if len(d) == before:
        return body_bytes
    return json.dumps(d, ensure_ascii=False).encode("utf-8")


def _inject_anthropic_cache(body_bytes):
    """Add prompt-cache breakpoints to an outbound Anthropic body.

    Only ever called for an Anthropic-dialect target. A body that already carries
    ``cache_control`` (i.e. Claude Code sent its own) is returned byte-identical:
    re-marking would push it past Anthropic's four-breakpoint limit.
    """
    try:
        obj = json.loads(body_bytes)
    except Exception:
        return body_bytes
    if not isinstance(obj, dict):
        return body_bytes
    marked, added = translate.apply_anthropic_cache_control(obj)
    if not added:
        return body_bytes
    return json.dumps(marked, ensure_ascii=False, separators=(",", ":")).encode()


def _apply_max_tokens_policy(body_bytes, tgt, up_kind):
    """Enforce per-endpoint / learned max_output_tokens caps and Anthropic fallback.

    - OpenAI-compatible upstreams omit token limits when the client omitted them
      so the model uses its native maximum; explicit limits are clamped only when
      a lower endpoint or learned cap applies.
    - Anthropic upstreams require ``max_tokens``: fill missing values with the
      effective cap (or 16384), and clamp explicit values only if above cap.
    """
    try:
        d = json.loads(body_bytes)
    except Exception:
        return body_bytes
    if not isinstance(d, dict):
        return body_bytes

    cap = _effective_max_output_cap(tgt)
    changed = False
    if up_kind == "anthropic":
        cur = _positive_int(d.get("max_tokens"))
        if cur is None:
            d["max_tokens"] = cap if cap is not None else translate.DEFAULT_ANTHROPIC_MAX_TOKENS
            changed = True
        elif cap is not None and cur > cap:
            d["max_tokens"] = cap
            changed = True
    elif up_kind in ("openai", "responses"):
        keys = ("max_tokens", "max_completion_tokens") if up_kind == "openai" else ("max_output_tokens", "max_tokens")
        if cap is not None:
            for key in keys:
                cur = _positive_int(d.get(key))
                if cur is not None and cur > cap:
                    d[key] = cap
                    changed = True
    elif up_kind == "gemini":
        gen = d.get("generationConfig")
        if cap is not None and isinstance(gen, dict):
            for key in ("maxOutputTokens", "max_output_tokens"):
                cur = _positive_int(gen.get(key))
                if cur is not None and cur > cap:
                    gen[key] = cap
                    changed = True
    if not changed:
        return body_bytes
    return json.dumps(d, ensure_ascii=False).encode("utf-8")


_CTX_SUM_ANTHROPIC_RE = re.compile(
    r"input\s+length\s+and\s+[`'\"]?max_tokens[`'\"]?\s+exceed[^:]*:\s*(\d+)\s*\+\s*(\d+)\s*>\s*(\d+)",
    re.I,
)
_CTX_SUM_OAI_RE = re.compile(
    r"maximum\s+context\s+length\s+is\s+(\d+)\s+tokens.*?\(\s*(\d+)\s+(?:in\s+the\s+messages|for\s+input)[^)]*?(\d+)\s+(?:in\s+the\s+completion|for\s+output)",
    re.I | re.S,
)
_OUT_CAP_GT_RE = re.compile(
    r"(?:max_tokens|max_completion_tokens|max_output_tokens|maxOutputTokens)\s*[:=]?\s*\d+\s*>\s*(\d+)",
    re.I,
)
_OUT_CAP_LIMIT_RE = re.compile(
    r"(?:max_tokens|max_completion_tokens|max_output_tokens|maxOutputTokens|output\s+tokens)"
    r"[^.\n;]{0,80}?"
    r"(?:must\s+be\s*<=|less\s+than\s+or\s+equal\s+to|cannot\s+exceed|"
    r"exceeds(?:\s+the)?(?:\s+maximum)?(?:\s+allowed)?(?:\s+limit)?(?:\s+of)?|"
    r"maximum(?:\s+allowed)?(?:\s+is|\s+of|:)?|max(?:\s+is|\s+of|:)?|at\s+most|<=)\s*(\d+)",
    re.I,
)
_OUT_CAP_RANGE_RE = re.compile(
    r"range\s+of\s+(?:max_tokens|max_completion_tokens|max_output_tokens)\s+should\s+be\s*\[?\s*\d+\s*,\s*(\d+)\s*\]?",
    re.I,
)
_OUT_CAP_WORDING_RE = re.compile(
    r"(?:(\d+)\s*,\s*which\s+is\s+the\s+maximum\s+allowed\s+(?:number\s+of\s+)?output\s+tokens"
    r"|(?:maximum|max)\s+(?:allowed\s+)?(?:number\s+of\s+)?(?:output|completion)\s+tokens(?:\s+is|\s+of|:)?\s*(\d+))",
    re.I,
)
_MAX_TOKENS_KEY_RE = re.compile(
    r"(?:max_tokens|max_completion_tokens|max_output_tokens|maxOutputTokens|output\s+tokens)",
    re.I,
)
_MAX_TOKENS_OVERFLOW_HINT_RE = re.compile(
    r"(?:exceed|too\s+large|too\s+high|greater\s+than|less\s+than|maximum|max\b|limit|range|allowed|must\s+be|<=|>)",
    re.I,
)


def _resolve_400_max_tokens_limit(err_text, current_mt):
    """Return (new_max_tokens, should_cache_endpoint_cap) for a 400 overflow, else (None, False)."""
    text = err_text or ""

    m = _CTX_SUM_ANTHROPIC_RE.search(text)
    if m:
        inp, _req_out, ctx = int(m.group(1)), int(m.group(2)), int(m.group(3))
        avail = ctx - inp
        if avail < 1:
            return None, False
        target = min(avail, current_mt - 1) if current_mt > 1 else avail
        return (target if target >= 1 else None), False

    m = _CTX_SUM_OAI_RE.search(text)
    if m:
        ctx, inp, _req_out = int(m.group(1)), int(m.group(2)), int(m.group(3))
        avail = ctx - inp
        if avail < 1:
            return None, False
        target = min(avail, current_mt - 1) if current_mt > 1 else avail
        return (target if target >= 1 else None), False

    for pattern in (_OUT_CAP_GT_RE, _OUT_CAP_RANGE_RE, _OUT_CAP_LIMIT_RE, _OUT_CAP_WORDING_RE):
        m = pattern.search(text)
        if m:
            raw_num = next((g for g in m.groups() if g), None)
            if raw_num:
                cap = int(raw_num)
                if cap >= 1 and (current_mt <= 0 or cap < current_mt):
                    return cap, True

    m_ctx = re.search(r"maximum\s+context\s+length\s+(?:is|of)\s+(\d+)\s+tokens", text, re.I)
    if m_ctx and current_mt > 1:
        ctx = int(m_ctx.group(1))
        if current_mt > ctx >= 2:
            return max(1, min(current_mt // 2, ctx - 1)), False

    if current_mt > 1 and _MAX_TOKENS_KEY_RE.search(text) and _MAX_TOKENS_OVERFLOW_HINT_RE.search(text):
        return max(1, current_mt // 2), True

    return None, False


def _outbound_max_tokens(d, up_dialect):
    if up_dialect == "anthropic":
        return _positive_int(d.get("max_tokens")) or 0
    if up_dialect == "openai":
        return _positive_int(d.get("max_completion_tokens")) or _positive_int(d.get("max_tokens")) or 0
    if up_dialect == "responses":
        return _positive_int(d.get("max_output_tokens")) or _positive_int(d.get("max_tokens")) or 0
    if up_dialect == "gemini":
        gen = d.get("generationConfig")
        if isinstance(gen, dict):
            return _positive_int(gen.get("maxOutputTokens")) or _positive_int(gen.get("max_output_tokens")) or 0
    return 0


def _set_outbound_max_tokens(d, up_dialect, new_mt):
    if up_dialect == "anthropic":
        d["max_tokens"] = new_mt
    elif up_dialect == "openai":
        if "max_completion_tokens" in d:
            d["max_completion_tokens"] = new_mt
        if "max_tokens" in d or "max_completion_tokens" not in d:
            d["max_tokens"] = new_mt
    elif up_dialect == "responses":
        d["max_output_tokens"] = new_mt
        if "max_tokens" in d:
            d["max_tokens"] = new_mt
    elif up_dialect == "gemini":
        d.setdefault("generationConfig", {})["maxOutputTokens"] = new_mt


def _maybe_clamp_max_tokens_on_400(up_body_bytes, up_dialect, status, err_text, tgt):
    """If status is 400 due to max_tokens/context overflow, clamp and return
    (new_up_body_bytes, old_mt, new_mt); otherwise return None.
    """
    if status != 400:
        return None
    try:
        d = json.loads(up_body_bytes)
    except Exception:
        return None
    if not isinstance(d, dict):
        return None
    old_mt = _outbound_max_tokens(d, up_dialect)
    new_mt, cache_cap = _resolve_400_max_tokens_limit(err_text, old_mt)
    if new_mt is None or new_mt < 1:
        return None
    if old_mt > 0 and new_mt >= old_mt:
        return None
    _set_outbound_max_tokens(d, up_dialect, new_mt)
    eid = (tgt or {}).get("id")
    if cache_cap and eid:
        prev = _positive_int(_EP_MAX_OUTPUT_CAP.get(eid))
        _EP_MAX_OUTPUT_CAP[eid] = min(prev, new_mt) if prev is not None else new_mt
    return json.dumps(d, ensure_ascii=False).encode("utf-8"), old_mt, new_mt


async def _prepare_request(body_bytes, client_kind, tgt, log=None, *, apply_max_tokens=True):
    """Normalize the upstream dialect, then transliterate its outgoing JSON."""
    body_bytes, format_changed = _xlate_request(body_bytes, client_kind, tgt)
    if apply_max_tokens:
        body_bytes = _apply_max_tokens_policy(body_bytes, tgt, _tgt_kind(tgt))
    # Per-endpoint switch, default ON. Deliberately limited to TRANSLATED bodies:
    # a client that already speaks Anthropic (Claude Code) manages its own
    # breakpoints, and rewriting its bytes would silently change a request the
    # caller shaped on purpose. A translated OpenAI/Responses/Gemini body carries
    # no markers at all, so without this every token is re-read at full price.
    if (format_changed and _tgt_kind(tgt) == "anthropic"
            and _fx("fx_anthropic_cache", tgt, default="1")):
        body_bytes = _inject_anthropic_cache(body_bytes)
    language_kind = _tgt_kind(tgt) if format_changed else client_kind
    if language_kind == "responses" and tgt.get("strip_cross_resource_responses_ids", 1) in (1, "1"):
        body_bytes = _sanitize_responses_cross_resource(body_bytes)
    lang_changed = False
    if _fx("fx_translate_language", tgt, default="0"):
        body_bytes, lang_changed = hinglish.transform_request(body_bytes)
        if log and lang_changed:
            log(status=200, proxy="", attempts=0, stream=0, redactions=0, ms=0,
                note="translator transliterated Hindi locally",
                detail="source_language=hi",
                endpoint=tgt.get("name") or tgt.get("base") or "")
    body_bytes = _strip_sampling_for_target(body_bytes, tgt)
    return body_bytes, format_changed, lang_changed


def _xlate_object(obj, client_kind, tgt):
    """Translate an ASSEMBLED response object into the client's dialect."""
    if obj is None or not _xlate_on(client_kind, tgt):
        return obj
    try:
        return translate.response_to(_tgt_kind(tgt), client_kind, obj)
    except Exception as exc:
        # Fail closed: returning the upstream dialect to a different client is
        # malformed, and returning a failed Responses object unchanged can look
        # like a successful empty completion.  Let the request path classify and
        # log the preprocessing failure explicitly.
        raise ValueError(
            f"{_tgt_kind(tgt)}->{client_kind} response translation failed: {exc}"
        ) from exc


def _stream_ended(up_kind, ev, data):
    """Did this frame end the upstream stream, in the UPSTREAM's dialect?

    The completeness guard used to test `ev == "message_stop"` only, which is the
    Anthropic terminator. When translation sends an Anthropic client to an
    OpenAI-mode endpoint, the upstream ends with `data: [DONE]` and no event
    name \u2014 so a perfectly complete answer would be scored "truncated", the proxy
    blamed, and the whole provider retried. Recognise both terminators.
    """
    return translate.stream_terminated(up_kind, ev, data)



def _strip_thinking(body_bytes):
    """Remove `thinking` / `redacted_thinking` content blocks from the message history.

    Why: real Claude Code replays its previous turns *including* the assistant's
    {"type":"thinking","thinking":"...","signature":"..."} blocks. agentrouter's
    older /v1/messages schema does not accept inbound thinking blocks and rejects
    the whole request with 400 "thinking: Field required" (its validator mismatches
    on the block shape). We are NOT the model \u2014 we never need to send these back
    upstream \u2014 so we drop them before forwarding. The current turn's generation is
    untouched; only the echoed history is cleaned.

    A turn whose content was ONLY thinking is dropped entirely rather than left as
    an empty text block: agentrouter rejects `{"type":"text","text":""}` with its
    own 400 (verified against the live endpoint), so the old "keep it valid with
    empty text" fallback traded one 400 for another. Dropping can leave two
    same-role turns adjacent, which some providers also reject, so neighbours of
    the same role are merged.

    Returns (body_bytes, n_removed). Non-JSON / unexpected shapes pass through.
    """
    try:
        d = json.loads(body_bytes)
    except Exception:
        return body_bytes, 0
    msgs = d.get("messages")
    if not isinstance(msgs, list):
        return body_bytes, 0
    removed = 0
    changed = False
    kept_msgs = []
    for m in msgs:
        c = m.get("content")
        if not isinstance(c, list):
            kept_msgs.append(m)
            continue
        kept = []
        for b in c:
            if isinstance(b, dict) and b.get("type") in ("thinking", "redacted_thinking"):
                removed += 1
                changed = True
                continue
            kept.append(b)
        if not kept:
            # nothing but thinking in this turn -> drop the turn
            changed = True
            continue
        m["content"] = kept
        kept_msgs.append(m)
    if not changed:
        return body_bytes, 0
    # merge any same-role neighbours created by dropping a turn
    merged = []
    for m in kept_msgs:
        prev = merged[-1] if merged else None
        if (prev and prev.get("role") == m.get("role")
                and isinstance(prev.get("content"), list) and isinstance(m.get("content"), list)):
            prev["content"] = prev["content"] + m["content"]
            continue
        merged.append(m)
    d["messages"] = merged
    return json.dumps(d, ensure_ascii=False).encode("utf-8"), removed


def _parse_block(block):
    """Parse one raw SSE block (bytes) -> (event:str|None, data:str|None)."""
    event = None
    data = None
    for line in block.split(b"\n"):
        line = line.strip()
        if line.startswith(b"event:"):
            event = line[6:].strip().decode("utf-8", "replace")
        elif line.startswith(b"data:"):
            data = line[5:].strip().decode("utf-8", "replace")
    return event, data


def _key_stream_refusal(tgt, event, data):
    if not data or data == "[DONE]":
        return ""
    try:
        obj = json.loads(data)
    except ValueError:
        return ""
    if not isinstance(obj, dict):
        return ""
    return _key_error_object(tgt, obj, event)


def _key_error_object(tgt, obj, event=None):
    response = obj.get("response")
    error = obj.get("error") or (response.get("error") if isinstance(response, dict) else None)
    if not error and (event == "error" or obj.get("type") == "error"):
        error = {field: obj[field] for field in ("message", "code") if field in obj}
    if not error:
        return ""
    error_text = json.dumps(error, ensure_ascii=False)
    if _request_fatal(400, error_text, tgt):
        return ""
    # Error frames arrive on HTTP 200. Numeric rules apply to HTTP refusals.
    rules = _key_rotation_rules(tgt)
    if rules and not _match_failover(rules, 200, error_text, tgt):
        return ""
    endpoint_rules = (tgt.get("endpoint_failover_keywords") or "").split(",")
    if _match_failover([rule.strip() for rule in endpoint_rules if rule.strip()], 200, error_text, tgt):
        return ""
    auth_refusal = _confirms_key_auth_refusal(error_text)
    if rules or _confirms_key_exhaustion(error_text) or (auth_refusal and len(tgt.get("keys") or []) > 1):
        return f"{401 if auth_refusal else 502} {error_text}"
    return ""


# ---------- assemblers: SSE stream -> single final object ----------
class AnthropicAssembler:
    """Rebuild a /v1/messages Message object from its SSE event stream."""
    def __init__(self):
        self.msg = None
        self._pj = {}   # index -> accumulated tool_use input_json string

    def _ensure(self, i):
        c = self.msg.setdefault("content", [])
        while len(c) <= i:
            c.append({})

    def feed(self, event, data):
        if not data:
            return
        try:
            obj = json.loads(data)
        except Exception:
            return
        t = obj.get("type")
        if t == "message_start":
            self.msg = obj.get("message", {"type": "message", "content": []})
            self.msg.setdefault("content", [])
        elif self.msg is None:
            return
        elif t == "content_block_start":
            i = obj["index"]; self._ensure(i)
            self.msg["content"][i] = obj.get("content_block", {})
            if self.msg["content"][i].get("type") == "tool_use":
                self._pj[i] = ""
        elif t == "content_block_delta":
            i = obj["index"]; self._ensure(i)
            b = self.msg["content"][i]; d = obj.get("delta", {})
            dt = d.get("type")
            if dt == "text_delta":
                b["text"] = b.get("text", "") + d.get("text", "")
            elif dt == "thinking_delta":
                b["thinking"] = b.get("thinking", "") + d.get("thinking", "")
            elif dt == "signature_delta":
                b["signature"] = b.get("signature", "") + d.get("signature", "")
            elif dt == "input_json_delta":
                self._pj[i] = self._pj.get(i, "") + d.get("partial_json", "")
        elif t == "content_block_stop":
            i = obj["index"]
            if i in self._pj:
                try:
                    self.msg["content"][i]["input"] = json.loads(self._pj[i] or "{}")
                except Exception:
                    self.msg["content"][i]["input"] = {}
        elif t == "message_delta":
            self.msg.update(obj.get("delta", {}))
            u = obj.get("usage")
            if u:
                self.msg.setdefault("usage", {}).update(u)
        # message_stop / ping -> nothing

    def result(self):
        return self.msg


def _sse(event, data):
    prefix = f"event: {event}\n" if event else ""
    return (f"{prefix}data: {json.dumps(data, ensure_ascii=False)}\n\n").encode("utf-8")


# a keepalive ping frame (the Anthropic SDK explicitly ignores `ping` events)
PING = _sse("ping", {"type": "ping"})


def _message_to_sse(msg):
    """Reconstruct a complete, spec-valid Anthropic SSE stream from a fully
    assembled Message object. Used by the streaming path after it has buffered
    and validated the whole upstream response, so the client receives one clean
    stream (with a guaranteed message_stop) regardless of upstream flakiness."""
    import copy
    content = msg.get("content", []) or []
    start_msg = copy.deepcopy(msg)
    start_msg["content"] = []
    frames = [_sse("message_start", {"type": "message_start", "message": start_msg})]
    for i, block in enumerate(content):
        bt = block.get("type")
        if bt == "text":
            frames.append(_sse("content_block_start", {"type": "content_block_start", "index": i,
                          "content_block": {"type": "text", "text": ""}}))
            if block.get("text"):
                frames.append(_sse("content_block_delta", {"type": "content_block_delta", "index": i,
                              "delta": {"type": "text_delta", "text": block["text"]}}))
        elif bt == "tool_use":
            frames.append(_sse("content_block_start", {"type": "content_block_start", "index": i,
                          "content_block": {"type": "tool_use", "id": block.get("id"),
                                            "name": block.get("name"), "input": {}}}))
            frames.append(_sse("content_block_delta", {"type": "content_block_delta", "index": i,
                          "delta": {"type": "input_json_delta",
                                    "partial_json": json.dumps(block.get("input", {}), ensure_ascii=False)}}))
        elif bt == "thinking":
            frames.append(_sse("content_block_start", {"type": "content_block_start", "index": i,
                          "content_block": {"type": "thinking", "thinking": ""}}))
            if block.get("thinking"):
                frames.append(_sse("content_block_delta", {"type": "content_block_delta", "index": i,
                              "delta": {"type": "thinking_delta", "thinking": block["thinking"]}}))
            if block.get("signature"):
                frames.append(_sse("content_block_delta", {"type": "content_block_delta", "index": i,
                              "delta": {"type": "signature_delta", "signature": block["signature"]}}))
        else:
            frames.append(_sse("content_block_start", {"type": "content_block_start", "index": i,
                          "content_block": block}))
        frames.append(_sse("content_block_stop", {"type": "content_block_stop", "index": i}))
    frames.append(_sse("message_delta", {"type": "message_delta",
                  "delta": {"stop_reason": msg.get("stop_reason"),
                            "stop_sequence": msg.get("stop_sequence")},
                  "usage": msg.get("usage", {})}))
    frames.append(_sse("message_stop", {"type": "message_stop"}))
    return frames


def _emit_assembled_as_sse(assembled_payload, tgt_mode="anthropic", client_dialect="anthropic", model=""):
    """Convert an assembled non-streaming JSON payload into SSE frames for client_dialect."""
    if isinstance(assembled_payload, (bytes, bytearray)):
        try:
            obj = json.loads(assembled_payload)
        except Exception:
            return []
    elif isinstance(assembled_payload, dict):
        obj = assembled_payload
    else:
        return []
    if tgt_mode == client_dialect == "openai":
        envelope = {key: obj[key] for key in ("id", "created", "model", "system_fingerprint", "service_tier") if key in obj}
        envelope["object"] = "chat.completion.chunk"
        choices = []
        for choice in obj.get("choices") or []:
            delta = dict(choice.get("message") or {})
            if delta.get("tool_calls"):
                delta["tool_calls"] = [dict(tool, index=index) for index, tool in enumerate(delta["tool_calls"])]
            choices.append({"index": choice.get("index", 0), "delta": delta,
                            "finish_reason": choice.get("finish_reason"), "logprobs": choice.get("logprobs")})
        frames = [_sse(None, dict(envelope, choices=choices))]
        if obj.get("usage") is not None:
            frames.append(_sse(None, dict(envelope, choices=[], usage=obj["usage"])))
        return frames + [b"data: [DONE]\n\n"]

    if tgt_mode == "anthropic" or (isinstance(obj, dict) and "content" in obj and "role" in obj and "type" in obj):
        ant_msg = obj
    else:
        ant_msg = _xlate_object(obj, "anthropic", {"mode": tgt_mode})

    if not isinstance(ant_msg, dict):
        return []

    raw_frames = _message_to_sse(ant_msg)
    if client_dialect == "anthropic":
        return raw_frames

    tr = translate.stream_translator("anthropic", client_dialect, model=model)
    if tr is None:
        return raw_frames
    out = []
    for f in raw_frames:
        ev, data = _parse_block(f)
        for chunk in tr.feed(ev, data):
            out.append(chunk)
    for chunk in tr.finalize():
        out.append(chunk)
    return out


class ResponsesAssembler:
    """Rebuild a Responses response object from a Responses SSE stream."""
    def __init__(self):
        self.response = None
        self.finished = False
        self.items = {}
        self.text = {}
        self.args = {}

    def feed(self, event, data):
        if not data or data == "[DONE]":
            return
        try:
            obj = json.loads(data)
        except Exception:
            return
        if not isinstance(obj, dict):
            return
        typ = obj.get("type") or event or ""
        if typ == "response.created":
            self.response = dict(obj.get("response") or {})
        elif typ == "response.output_item.added":
            index = obj.get("output_index", len(self.items))
            self.items[index] = dict(obj.get("item") or {})
        elif typ == "response.output_text.delta":
            index = obj.get("output_index", 0)
            self.text[index] = self.text.get(index, "") + str(obj.get("delta") or "")
        elif typ == "response.function_call_arguments.delta":
            index = obj.get("output_index", 0)
            self.args[index] = self.args.get(index, "") + str(obj.get("delta") or "")
        elif typ in ("response.completed", "response.incomplete", "response.failed"):
            self.response = dict(obj.get("response") or self.response or {})
            self.finished = True
            if typ == "response.failed":
                self.response.setdefault("status", "failed")
                self.response["error"] = self.response.get("error") or obj.get("error")

    def result(self):
        if not self.finished:
            return None
        response = dict(self.response)
        if response.get("output"):
            return response
        output = []
        for index in sorted(set(self.items) | set(self.text) | set(self.args)):
            item = dict(self.items.get(index) or {})
            if item.get("type") == "message" and index in self.text:
                item["content"] = [{"type": "output_text", "text": self.text[index]}]
            if item.get("type") == "function_call" and index in self.args:
                item["arguments"] = self.args[index]
            if item:
                output.append(item)
        if output:
            response["output"] = output
        return response


class OpenAIAssembler:
    """Assemble independent Chat Completions choices and tool-call deltas."""
    def __init__(self):
        self.obj = None
        self.choices = {}

    def feed(self, event, data):
        if not data or data == "[DONE]":
            return
        try:
            o = json.loads(data)
        except Exception:
            return
        if not isinstance(o, dict):
            return
        if self.obj is None:
            self.obj = {"object": "chat.completion"}
        for field in ("id", "created", "model", "system_fingerprint", "service_tier", "usage"):
            if o.get(field) is not None:
                self.obj[field] = o[field]
        for ch in o.get("choices") or []:
            if not isinstance(ch, dict) or not isinstance(ch.get("index", 0), int):
                continue
            index = ch.get("index", 0)
            choice = self.choices.setdefault(index, {"index": index, "role": "assistant",
                "text": {}, "tools": {}, "finish_reason": None, "logprobs": {}})
            d = ch.get("delta") or {}
            if d.get("role"):
                choice["role"] = d["role"]
            for field in ("content", "refusal", "reasoning_content"):
                if isinstance(d.get(field), str):
                    choice["text"].setdefault(field, []).append(d[field])
            for tc in d.get("tool_calls") or []:
                if not isinstance(tc, dict):
                    continue
                idx = tc.get("index", 0)
                if not isinstance(idx, int):
                    continue
                slot = choice["tools"].setdefault(idx, {"id": "", "type": "function", "function": {}})
                if tc.get("id"):
                    slot["id"] = tc["id"]
                fn = tc.get("function") or {}
                for field in ("name", "arguments"):
                    if isinstance(fn.get(field), str):
                        slot["function"].setdefault(field, []).append(fn[field])
            for field, values in (ch.get("logprobs") or {}).items():
                if isinstance(values, list):
                    choice["logprobs"].setdefault(field, []).extend(values)
            if ch.get("finish_reason"):
                choice["finish_reason"] = ch["finish_reason"]

    def result(self):
        if self.obj is None:
            return None
        choices = []
        for index, choice in sorted(self.choices.items()):
            tools = choice["tools"]
            message = {"role": choice["role"], "content": None if tools else ""}
            message.update({key: "".join(parts) for key, parts in choice["text"].items()})
            if tools:
                message["tool_calls"] = [dict(tool, function={
                    field: "".join(tool["function"].get(field, [])) for field in ("name", "arguments")
                }) for _, tool in sorted(tools.items())]
            choices.append({"index": index, "message": message, "logprobs": choice["logprobs"] or None,
                            "finish_reason": choice["finish_reason"] or ("tool_calls" if tools else "stop")})
        return dict(self.obj, choices=choices)


async def _consume_assemble(candidates, url, headers, body, timeout, kind,
                            attempted_pids=None, tgt=None, on_attempt=None):
    """Open an upstream STREAM through `proxy`, assemble the final object.

    Returns ("respond", status, content_type, body_bytes, used_url) or
    ("retry", reason, used_url). `used_url` is the proxy that actually carried the
    request, which with hedging is not necessarily candidates[0].
    """
    # Resolve the proxy that carried the attempt before recording its health.
    hedge_id = _new_hedge_id(candidates)
    response = transport_error = None
    used = candidates[0]["url"]
    try:
        async with _build_client(candidates, timeout, hedge_id) as client:
            if on_attempt is not None:
                on_attempt()
            async with client.stream("POST", url, headers=headers, content=body) as r:
                response = r
                ct = r.headers.get("content-type", "")
                used = _race_used(candidates, hedge_id, attempted_pids)
                if _is_waf(r.headers, status=r.status_code):
                    _mark_used_bad(candidates, used, "waf")
                    return ("retry", "waf", used)
                if r.status_code >= 500:
                    raw = await r.aread()
                    if _should_rotate_key(tgt or {}, f"{r.status_code} {raw.decode('utf-8', 'replace')}"):
                        _mark_used_good(candidates, used)
                        return ("respond", r.status_code, ct or "application/json", raw, used)
                    _mark_used_bad(candidates, used, "5xx")
                    return ("retry", str(r.status_code), used)
                _mark_used_good(candidates, used)
                # If upstream didn't actually stream (4xx error body, or plain JSON),
                # pass it straight through.
                if r.status_code >= 400 or "text/event-stream" not in ct:
                    raw = await r.aread()
                    if r.status_code < 300 and (refusal := _key_stream_refusal(tgt or {}, None, raw.decode("utf-8", "replace"))):
                        return ("respond", int(refusal[:3]), "application/json", raw, refusal, used)
                    # A 2xx whose body is not a usable message is NOT a success.
                    #
                    # Measured 2026-09-02: proxy 3.122.224.70:15182 is an open
                    # "echo" server  -  it answers CONNECT with 200 OK (Server: Oracle
                    # Containers for J2EE) and returns its own diagnostic text
                    # (`REMOTE_ADDR = ... REQUEST_METHOD = POST`) instead of relaying
                    # to the provider at all. The gateway logged five of those as
                    # `ok(assembled)` HTTP 200 in 0.1s and handed the client an
                    # unusable body. An empty or non-JSON 2xx on an API route is a
                    # broken exit, not an answer: retry on another proxy.
                    # Toggle: fx_reject_empty_2xx.
                    if (200 <= r.status_code < 300 and _fx("fx_reject_empty_2xx", tgt)
                            and raw[:1] not in (b"{", b"[")):
                        _mark_used_bad(candidates, used, "non-json-2xx")
                        return ("retry", "upstream returned non-JSON success", used)
                    out_ct = "application/json" if raw[:1] in (b"{", b"[") else (ct or "application/json")
                    return ("respond", r.status_code, out_ct, raw, used)
                asm = (OpenAIAssembler() if kind == "openai"
                       else (ResponsesAssembler() if kind == "responses"
                             else AnthropicAssembler()))
                buf = b""
                raw_prefix = bytearray()
                got_frames = False
                async for chunk in r.aiter_bytes():
                    if not got_frames:
                        raw_prefix.extend(chunk[:_MAX_SSE_FRAME_BYTES - len(raw_prefix)])
                    buf += chunk
                    try:
                        frames, buf = translate.iter_sse_frames(buf, max_frame_bytes=_MAX_SSE_FRAME_BYTES)
                    except ValueError:
                        _mark_used_bad(candidates, used, "oversized SSE frame")
                        return ("retry", "oversized SSE frame", used)
                    got_frames = got_frames or bool(frames)
                    for ev, data in frames:
                        if refusal := _key_stream_refusal(tgt or {}, ev, data):
                            return ("respond", int(refusal[:3]), "application/json", data.encode(), refusal, used)
                        asm.feed(ev, data)
                if not got_frames:
                    refusal = _key_stream_refusal(tgt or {}, None, raw_prefix.decode("utf-8", "replace"))
                    if refusal:
                        return ("respond", int(refusal[:3]), "application/json", bytes(raw_prefix), refusal, used)
                if buf.strip():
                    ev, data = _parse_block(buf)
                    if refusal := _key_stream_refusal(tgt or {}, ev, data):
                        return ("respond", int(refusal[:3]), "application/json", data.encode(), refusal, used)
                    asm.feed(ev, data)
                obj = asm.result()
                if obj is None:
                    _mark_used_bad(candidates, used, "empty-stream")
                    return ("retry", "empty-stream", used)
                if kind == "responses" and (obj.get("status") == "failed" or obj.get("error")):
                    return ("respond", 502, "application/json",
                            json.dumps(obj, ensure_ascii=True).encode(), "", used)
                # Completeness guard: AnthropicAssembler only fills stop_reason/usage on the
                # final message_delta event. If the upstream stream was cut mid-generation we'd
                # otherwise return a structurally-incomplete 200 (no stop_reason, empty content,
                # or a tool_use block with no input) that a strict client rejects. Fail over to
                # the next proxy instead of returning a malformed success.
                if kind == "anthropic":
                    incomplete = obj.get("stop_reason") is None or not obj.get("content")
                    if not incomplete:
                        for b in obj.get("content", []):
                            if b.get("type") == "tool_use" and "input" not in b:
                                incomplete = True
                                break
                    if incomplete:
                        # The stream started fine (so the proxy was credited good
                        # above) but was cut mid-generation  -  that IS a proxy fault,
                        # so revoke the credit.
                        _mark_used_bad(candidates, used, "truncated")
                        return ("retry", "truncated", used)
                return ("respond", 200, "application/json",
                        json.dumps(obj, ensure_ascii=False).encode("utf-8"), used)
    except Exception as e:
        transport_error = e
        # We may have died before reading the race outcome  -  resolve it now so the
        # failed CONNECTs still get recorded.
        if response is None:
            used = _race_used(candidates, hedge_id, attempted_pids)
        _mark_used_bad(candidates, used, type(e).__name__)
        return ("retry", f"{type(e).__name__}", used)
    finally:
        _note_webshare_outcome(candidates, used, response, transport_error)


async def test_endpoint(url, api_mode, api_key, model, message, history=None, max_tokens=None,
                        endpoint=None):
    """Send ONE small chat to a specific endpoint, using the SAME proxy chain a real
    request would use. Returns {ok, status, ms, reply, detail}. Token-cheap.

    This used to call `_resolve_candidates(tgt, set(), 2)` exactly once, which returns
    only the FIRST dedicated proxy. When that proxy was down (phone switched off) the
    test reported "ConnectError: All connection attempts failed" for every endpoint \u2014
    and the dashboard chat, which posts here too, failed identically. The endpoint
    itself was fine. Now it walks the chain the router walks: dedicated proxies in
    order, then the free pool, honouring the cooldown.
    """
    tgt = endpoint
    if tgt is None:
        with db._lock:
            row = db.conn().execute("SELECT * FROM endpoints WHERE url=?", (url,)).fetchone()
            tgt = dict(row) if row else {}
    keys = _endpoint_keys(tgt, {"gateway_key": api_key}) if endpoint is not None else [api_key]
    tgt = dict(tgt, keys=keys)
    if endpoint is None:
        tgt.pop("key_revision", None)
        tgt.pop("daily_key_reset_ist", None)
    api_key, detail = _select_key(tgt, keys)
    ep_kind = translate.dialect_of_mode(api_mode)
    openai = (ep_kind == "openai")
    responses = (ep_kind == "responses")
    # A one-shot Test sends just `message`; the dashboard Chat passes the running
    # `history` so the model can actually hold a conversation instead of answering
    # every turn cold.
    msgs = list(history) if history else [{"role": "user", "content": message}]
    mt = int(max_tokens or 20)
    full = _target_url(url, "v1/messages", api_mode)
    body = {"model": model, "max_tokens": mt, "messages": msgs}
    if responses:
        body = translate.request_to("openai", "responses", body)
        body.update(stream=_fx("fx_upstream_streaming", tgt), store=False)
    req = Request({"type": "http", "headers": [(b"content-type", b"application/json")]})
    payload = json.dumps(body, ensure_ascii=False).encode()
    # Admin Test/Chat must exercise the endpoint's language policy too. Otherwise
    # the panel can report AgentRouter broken for Hindi while real routed traffic
    # would have translated it successfully.
    local_hindi = _fx("fx_translate_language", tgt, default="0")
    if local_hindi:
        try:
            payload, _ = hinglish.transform_request(payload)
        except ValueError as exc:
            return {"ok": False, "status": 400, "ms": 0, "reply": "", "detail": str(exc), "attempts": 0}
    t0 = time.time()
    last_status = 429 if api_key is None else 0
    last_proxy = ""
    attempt = 0
    key_preview = ""
    ep_name = url.replace("https://", "").replace("http://", "")
    # httpx.Timeout(45) sets EVERY phase to 45s, including connect  -  so four dead
    # proxies took 3 minutes to report. Connect gets the pool's own (short) budget;
    # only the read waits long, because the model genuinely takes a while.
    read_to = float(db.get_setting("admin_test_timeout", "45.0") or 45.0)
    conn_to = float(db.get_setting("connect_timeout", "8") or 8)
    admin_to = httpx.Timeout(connect=conn_to, read=read_to, write=read_to, pool=conn_to)
    proxy_attempts = 0
    route_state = {}
    tried_proxies, tried_keys = set(), set()
    while api_key is not None and proxy_attempts < 4:
        if not api_key.isascii():
            detail = ("This endpoint has no usable saved key for the test. Open Endpoint "
                      "Settings and re-enter its API key, then try again.")
            break
        candidates = await _route_candidates(tgt, tried_proxies, 1, attempt_idx=proxy_attempts,
                                             api_key=api_key, route_state=route_state)
        if not candidates:
            if not detail or tgt.get("_webshare_error") or tgt.get("_proxy_unavailable"):
                detail = _route_unavailable_detail(tgt)
            last_status = last_status or 503
            break
        p = candidates[0]
        tried_proxies.add(p["id"])
        proxy_attempts += 1
        attempt += 1
        direct = p["id"] == "__direct__"
        last_proxy = "direct (no proxy)" if direct else p["url"]
        headers = _target_headers(req, {
            "mode": api_mode, "key": api_key,
            "claude_mimicry": (endpoint or {}).get("claude_mimicry", 0),
            "codex_mimicry": (endpoint or {}).get("codex_mimicry", 0),
            "user_agent_override": (endpoint or {}).get("user_agent_override", ""),
        })
        if body.get("stream"):
            headers["accept"] = "text/event-stream"
        try:
            async with _build_client([p], admin_to) as client:
                attempt_target = _key_attempt_target(tgt)
                key_preview = mask_api_key_prefix(api_key)
                r = await _buffered_proxy_request(client, [p], "POST", full, headers=headers, content=payload)
                ms = int((time.time() - t0) * 1000)
                refusal = ""
                if r.is_success:
                    if "text/event-stream" in r.headers.get("content-type", ""):
                        frames, _ = translate.iter_sse_frames(r.content + b"\n\n")
                        refusal = next((reason for ev, data in frames if (reason := _key_stream_refusal(tgt, ev, data))), "")
                        if not refusal:
                            refusal = _key_stream_refusal(tgt, None, r.content.decode("utf-8", "replace"))
                    else:
                        refusal = _key_stream_refusal(tgt, None, r.content.decode("utf-8", "replace"))
                    if refusal:
                        r = httpx.Response(int(refusal[:3]), content=refusal[4:].encode())
                if 200 <= r.status_code < 300:
                    try:
                        if responses and "text/event-stream" in r.headers.get("content-type", ""):
                            asm = ResponsesAssembler()
                            frames, _ = translate.iter_sse_frames(r.content + b"\n\n")
                            for event, data in frames:
                                asm.feed(event, data)
                            d = asm.result()
                        else:
                            d = r.json()
                        if responses:
                            message_obj = translate.response_to("responses", "anthropic", d)
                            reply = "".join(b["text"] for b in message_obj["content"] if b["type"] == "text")
                        elif openai:
                            reply = d["choices"][0]["message"]["content"]
                        else:
                            reply = "".join(b.get("text", "") for b in d.get("content", []))
                    except (ValueError, TypeError, KeyError, IndexError, AttributeError):
                        detail = "Upstream returned an invalid or failed completion."
                        last_status = 502
                        break
                    if not direct:
                        _mark_used_good([p], p["url"], ms)
                    db.add_log(final=1, method="POST", path="endpoint/test", status=r.status_code,
                               proxy=last_proxy, attempts=attempt, stream=0, redactions=0, ms=ms,
                               note="test ok" + (" (direct)" if direct else ""),
                               model=model, endpoint=ep_name, source="test", api_key_preview=key_preview)
                    if local_hindi:
                        reply = hinglish.text(reply)
                    return {"ok": True, "status": r.status_code, "ms": ms,
                            "reply": redact_known_secrets(reply or "", keys).strip() or "(empty)", "detail": "",
                            "proxy": "direct (no proxy)" if direct else p["url"].split("@")[-1],
                            "direct": direct, "attempts": attempt}
                # An HTTP answer means the tunnel worked. Whether to blame the proxy
                # depends on WHO answered: an Aliyun WAF block page means this exit IP
                # is refused, so rotate; a JSON API error means the endpoint refused
                # the request itself and a different IP will not help.
                sniff = r.content[:_WAF_SNIFF_BYTES]
                if webshare.is_webshare_proxy(p):
                    sniff = r.extensions.get("waf_body_prefix", sniff)
                waf = _is_waf(r.headers, sniff, status=r.status_code)
                if waf:
                    detail = f"WAF block ({r.status_code}) \u2014 this exit IP is refused by the endpoint's firewall"
                    last_status = r.status_code
                    if not direct:
                        _mark_used_bad([p], p["url"], "waf")
                    continue
                refused = refusal or f"{r.status_code} {r.content.decode('utf-8', 'replace')}"
                clean = redact_response_bytes(r.content, keys).decode("utf-8", "replace")
                detail = f"HTTP {r.status_code}: {clean[:1500]}"
                last_status = r.status_code
                if refusal or _should_rotate_key(tgt, refused, tried=tried_keys):
                    api_key, key_error = _select_key(attempt_target, keys, failed=api_key, refusal=refused, tried=tried_keys)
                    if api_key is None:
                        if _exhausted_result(key_error):
                            detail, last_status = key_error, 429
                        break
                    tried_proxies.clear()
                    proxy_attempts = 0
                    last_status = 0
                    detail = ""
                    continue
                if r.status_code < 500:
                    break
        except Exception as e:
            detail = type(e).__name__
            if not direct:
                _mark_used_bad([p], p["url"], type(e).__name__)
    ms = int((time.time() - t0) * 1000)
    db.add_log(final=1, method="POST", path="endpoint/test", status=last_status or 0, proxy=last_proxy,
               attempts=attempt, stream=0, redactions=0, ms=ms, note="test failed", model=model,
               endpoint=ep_name, source="test", detail=detail[:1500], api_key_preview=key_preview)
    return {"ok": False, "status": last_status or 0, "ms": ms, "reply": "",
            "detail": detail, "attempts": attempt}


async def _count_tokens(body, settings, request, record_attempt=None):
    try:
        payload = json.loads(body)
    except (ValueError, TypeError):
        return _err("Expected an Anthropic token-count request", 400, "invalid_request_error")
    if not isinstance(payload, dict) or not isinstance(payload.get("messages"), list):
        return _err("Expected an Anthropic token-count request", 400, "invalid_request_error")
    targets = _targets(settings)
    format_on = db.get_setting("fx_translate_format", "1") != "0"
    native = [t for t in targets if _tgt_kind(t) == "anthropic"][:3]
    compatible = [t for t in targets if _tgt_kind(t) != "anthropic"][:3] if format_on else []
    estimate = None
    for target in native + compatible:
        dialect = _tgt_kind(target)
        wire = dict(payload, model=target["model_override"]) if target.get("model_override") else payload
        raw = json.dumps(wire, ensure_ascii=False).encode()
        try:
            raw, _, _ = await _prepare_request(raw, "anthropic", target, apply_max_tokens=False)
        except (language_translate.LanguageTranslationError, ValueError) as exc:
            return _err(str(exc), 400, "invalid_request_error")
        route = "v1/messages/count_tokens"
        if dialect != "anthropic":
            translated = json.loads(raw)
            fields = ("input", "instructions", "tools", "tool_choice") if dialect == "responses" else (
                "messages", "tools", "tool_choice")
            inputs = {field: translated[field] for field in fields if field in translated}
            if estimate is None:
                # Rough count for relays and Chat Completions without a count API.
                # Count UTF-8 bytes so multilingual prompts and tool schemas contribute.
                size = len(json.dumps(inputs, ensure_ascii=False, separators=(",", ":")).encode())
                estimate = max(1, (size + 2) // 3)
            if dialect == "openai":
                continue
            route = "v1/responses/input_tokens"
            raw = json.dumps(dict(inputs, model=translated.get("model")), ensure_ascii=False).encode()
        key, _ = _select_key(target, target.get("keys") or [target.get("key", "")])
        if key is None:
            continue
        candidates = await _route_candidates(target, set(), 1, api_key=key)
        if not candidates:
            continue
        headers = _target_headers(request, target, key)
        headers.update({"content-type": "application/json", "accept": "application/json"})
        url = _target_url(target["base"], route, target["mode"])
        try:
            async with _build_client(candidates, httpx.Timeout(15)) as client:
                if record_attempt is not None:
                    record_attempt(key)
                response = await _buffered_proxy_request(client, candidates, "POST", url,
                                                         headers=headers, content=raw)
            result = response.json()
            if (response.is_success and isinstance(result, dict)
                    and type(result.get("input_tokens")) is int and result["input_tokens"] >= 0):
                return JSONResponse({"input_tokens": result["input_tokens"]})
        except (httpx.HTTPError, ValueError, ProxyConfigurationError):
            continue
    if estimate is not None:
        return JSONResponse({"input_tokens": estimate}, headers={"x-gateway-token-count": "estimated"})
    return _err("No configured upstream route supports token counting", 501)


async def forward(request, path):
    s = db.get_all_settings()
    endpoint = s.get("endpoint", "https://agentrouter.org").rstrip("/")
    gateway_key = s.get("gateway_key", "")
    upstream_key = s.get("upstream_key") or gateway_key
    require_key = s.get("require_client_key", "1") == "1"
    max_retries = int(s.get("max_retries", "4") or 4)
    # Proxy Engine card can override the live-request connect timeout; blank/0 falls
    # back to the shared connect_timeout (Advanced Timings).
    try:
        proxy_timeout = float(s.get("proxy_connect_timeout") or 0)
    except ValueError:
        proxy_timeout = 0
    conn_to = proxy_timeout if 0 < proxy_timeout <= 86400 else float(s.get("connect_timeout") or 10)
    timeout = httpx.Timeout(connect=conn_to,
                            read=float(s.get("read_timeout", "900") or 900),
                            write=float(s.get("write_timeout", "120.0") or 120.0),
                            pool=float(s.get("pool_timeout", "20.0") or 20.0))

    # client IP (behind Caddy/Railway -> X-Forwarded-For) for the log detail view
    client_ip = (request.headers.get("x-forwarded-for", "").split(",")[0].strip()
                 or (request.client.host if request.client else ""))

    body = await request.body()
    _auth_header = request.headers.get("authorization", "")
    _client_bearer = _auth_header[7:].strip() if _auth_header.lower().startswith("bearer ") else ""
    _log_secrets = {gateway_key, upstream_key, _client_bearer, request.headers.get("x-api-key", "").strip()}
    _log_secrets.update(request.cookies.values())
    req_text = body.decode("utf-8", "replace")
    req_id = uuid.uuid4().hex[:16]
    _logged_final = {"done": False}
    _response_snippets = []
    _webshare_route_state = {}
    attempt_key_preview = ""
    last_used_key_preview = ""

    def record_attempt(key):
        nonlocal attempt_key_preview, last_used_key_preview
        attempt_key_preview = last_used_key_preview = mask_api_key_prefix(key)
        _log_secrets.add(key)

    def _record_response(tgt, attempt, status, snippet):
        clean = sanitize_log_text(snippet, _log_secrets)
        label = f"Attempt {attempt}: {tgt['name']} HTTP {status}"
        _response_snippets.append(sanitize_log_text(label, _log_secrets) + "\n" + clean[:2500])

    def _log(**kw):
        """Write one attempt row.

        `final=True` marks the row that decided the request, which is what stats()
        counts. Interleaved concurrent requests can no longer be mis-grouped, and a
        failed request's total wall-clock time is finally recorded somewhere.
        """
        kw.setdefault("req_body", req_text)
        kw.setdefault("req_id", req_id)
        kw.setdefault("response_snippet", "\n\n".join(_response_snippets)[-6000:])
        if kw.pop("final", False) and not _logged_final["done"]:
            _logged_final["done"] = True
            kw["final"] = 1
        preview = kw.pop("api_key_preview", attempt_key_preview)
        req_body = sanitize_log_text(kw.pop("req_body"), _log_secrets)[:3000]
        db.add_log(**sanitize_log_fields(kw, _log_secrets), req_body=req_body, api_key_preview=preview)

    def _translator_log(**kw):
        """Language-translator outcome row: never final, never a client verdict.

        Before this, a translator failure (e.g. Google 429 on the VPS exit IP)
        was swallowed and the ORIGINAL Hindi body went upstream; the log then
        showed only the upstream's content-blocked, hiding the real first cause.
        """
        kw.setdefault("method", request.method)
        kw.setdefault("path", path)
        kw.setdefault("ip", client_ip)
        kw.setdefault("model", current_model_log)
        kw["final"] = False
        kw["api_key_preview"] = ""
        _log(**kw)

    # Claude CLI issues an unauthenticated handshake/info call to v1/props on
    # startup (no key header). Exempt such no-key info paths so they don't spam
    # the log with harmless 401s  -  they carry no chat payload.
    if require_key and request.method == "GET" and path == "v1/props" and not body:
        return JSONResponse({"ok": True})
    if require_key:
        # Gemini SDKs authenticate with x-goog-api-key, not x-api-key/Bearer, so a
        # native Gemini client pointed at this gateway carries only that header.
        ck = (request.headers.get("x-goog-api-key", "").strip()
              or request.headers.get("x-api-key", "").strip())
        auth = request.headers.get("authorization", "").strip()
        if not ck and auth.lower().startswith("bearer "):
            ck = auth[7:].strip()
        # accept the global gateway key OR any enabled custom key (mugen_*)
        ok_key = bool(gateway_key and ck == gateway_key)
        if not ok_key and ck:
            krow = db.get_api_key_by_value(ck)
            if krow:
                ok_key = True
                try:
                    db.touch_api_key(krow["id"])
                except Exception:
                    pass
        if not ok_key:
            _log(method=request.method, path=path, status=401, proxy="", attempts=0,
                       stream=0, redactions=0, ms=0, note="invalid gateway key",
                       ip=client_ip, model="", req_body="")
            return _err("Invalid gateway key.", 401, "authentication_error")

    if path.rstrip("/") in {"v1/messages", "v1/chat/completions", "v1/responses"}:
        try:
            valid_body = isinstance(json.loads(body), dict)
        except (ValueError, TypeError):
            valid_body = False
        if not valid_body:
            return _err("Expected a JSON object", 400, "invalid_request_error")

    # model name (for logs)  -  parsed before filters mutate the body
    try:
        req_model = (json.loads(body) or {}).get("model", "")
    except Exception:
        req_model = ""
    _native_model = ""
    if not req_model:
        # Native Gemini carries the model in the URL, not the body:
        # /v1beta/models/<model>:generateContent
        _m = re.search(r"models/([^:/?]+)", path)
        if _m:
            req_model = _m.group(1)
    if path.startswith("v1beta"):
        _m = re.search(r"models/([^:/?]+)", path)
        _native_model = _m.group(1) if _m else ""
    current_model_log = req_model
    body, blocked_kw, redactions = filters.apply_filters(body)
    if blocked_kw is not None:
        db.add_log(final=1, method=request.method, path=path, status=400, proxy="", attempts=0,
                   stream=0, redactions=0, ms=0, note="blocked by content filter",
                   ip=client_ip, model=current_model_log)
        return _err("Request blocked by content filter.", 400, "invalid_request_error")
    if request.method == "POST" and path.rstrip("/") == "v1/messages/count_tokens":
        response = await _count_tokens(body, s, request, record_attempt)
        source = response.headers.get("x-gateway-token-count", "upstream")
        _log(method=request.method, path=path, status=response.status_code, stream=0,
             redactions=redactions, note=f"token count ({source})" if response.status_code == 200
             else "token count failed", ip=client_ip, model=req_model, final=True, req_body="",
             api_key_preview="" if source == "estimated" else attempt_key_preview)
        return response

    # Strip echoed thinking blocks from history  -  agentrouter's schema rejects them
    # with 400 "thinking: Field required". Only relevant for /v1/messages bodies.
    if "chat/completions" not in path:
        body, _thk = _strip_thinking(body)

    # ---------- METHOD-PRESERVING PASSTHROUGH (Ciel, 2026-09-02) ----------
    # Every upstream call site below is hardcoded to POST, because the whole
    # retry/hedge/assemble machinery was written for /v1/messages. That silently
    # broke every non-POST route: a client's `GET /v1/models` was forwarded as
    # `POST /v1/models`, so all five providers answered
    #   404 {"message":"Invalid URL (POST /v1/models)"}
    # and the gateway then walked the ENTIRE endpoint list collecting the same
    # 404  -  5 attempts, ~11 s, 78 such rows in one 8h window. The dashboard
    # showed "Method: GET" next to an upstream complaining about POST, which is
    # what made it look inexplicable.
    #
    # Body-less informational routes use the first enabled endpoint and its
    # configured proxy chain, without streaming or hedging.
    # Toggle: fx_method_passthrough, read from the endpoint we are about to use.
    if request.method in ("GET", "HEAD") and not body:
        tgts = _targets(s)
        if tgts and _fx("fx_method_passthrough", tgts[0]):
            tgt = tgts[0]
            url = _target_url(tgt["base"], path, tgt["mode"])
            info_keys = tgt.get("keys") or [tgt.get("key", "")]
            info_key, key_error = _select_key(tgt, info_keys)
            if info_key is None:
                return _err(key_error, 429)
            info_url = urlsplit(url)
            if info_url.scheme == "http" and (info_key or info_url.username is not None or info_url.query):
                return _err("Credentialed informational requests require an HTTPS upstream", 502)
            _log_secrets.update([info_key, tgt.get("webshare_api_key", "")])
            hdrs = _target_headers(request, tgt, info_key)
            t_info = time.time()
            info_proxy = ""
            info_timeout = httpx.Timeout(connect=conn_to, read=30.0, write=30.0, pool=10.0)
            info_target = dict(tgt, _secure_proxy_auth=True)
            tried = set()
            tried_keys = set()
            route_state = {}
            last_error = ""
            last_response = None
            attempts_for_key = 0
            info_attempts = 0

            def respond_info(response, proxy):
                content_type = response.headers.get("content-type", "application/json")
                if content_type.split(";", 1)[0].strip().lower() not in ("application/json", "text/plain"):
                    content_type = "text/plain"
                _log(method=request.method, path=path, status=response.status_code, proxy=proxy,
                     attempts=info_attempts, stream=0, redactions=0,
                     ms=int((time.time() - t_info) * 1000),
                     note=f"info passthrough ({request.method}) -> {tgt['name']}",
                     ip=client_ip, model="", endpoint=tgt["name"], final=True)
                return Response(content=redact_response_bytes(response.content, _log_secrets),
                                status_code=response.status_code, media_type=content_type,
                                headers={"X-Content-Type-Options": "nosniff", "Cache-Control": "no-store"})

            while attempts_for_key < max(1, max_retries):
                attempts_for_key += 1
                candidates = await _route_candidates(info_target, tried, 1, attempt_idx=attempts_for_key - 1,
                                                     api_key=info_key, route_state=route_state)
                if not candidates:
                    if last_error:
                        break
                    if info_target.get("_blocked_proxy_auth"):
                        return _err("Model discovery requires an HTTPS proxy for proxy authentication or another configured route", 503)
                    return _err(_route_unavailable_detail(info_target), 503,
                                "proxy_unavailable" if info_target.get("_proxy_unavailable") else "api_error")
                tried.add(candidates[0]["id"])
                info_proxy = candidates[0]["url"] or "direct (no proxy)"
                try:
                    async with _build_client(candidates, info_timeout, verify=True) as c:
                        attempt_target = _key_attempt_target(tgt)
                        record_attempt(info_key)
                        info_attempts += 1
                        r = await _buffered_proxy_request(c, candidates, request.method, url,
                                                         headers=hdrs, follow_redirects=False)
                except (httpx.RequestError, ProxyConfigurationError) as exc:
                    last_error = type(exc).__name__
                    _mark_used_bad(candidates, candidates[0]["url"], last_error)
                    continue
                sniff = r.extensions.get("waf_body_prefix", r.content[:_WAF_SNIFF_BYTES])
                if candidates[0]["id"] != "__direct__" and _is_waf(r.headers, sniff, status=r.status_code, tgt=tgt):
                    last_error = "WAF challenge"
                    _mark_used_bad(candidates, candidates[0]["url"], "waf")
                    continue
                if r.is_error:
                    refusal = f"{r.status_code} {r.content.decode('utf-8', 'replace')}"
                    proxy_rules = [rule.strip() for rule in (tgt.get("failover_trigger_keywords") or "").split(",")
                                   if rule.strip()]
                    endpoint_rules = [rule.strip() for rule in (tgt.get("endpoint_failover_keywords") or "").split(",")
                                      if rule.strip()]
                    proxy_retry = (candidates[0]["id"] != "__direct__"
                                   and not _request_fatal(r.status_code, refusal, tgt)
                                   and not _match_failover(endpoint_rules, r.status_code, refusal, tgt)
                                   and _match_failover(proxy_rules, r.status_code, refusal, tgt))
                    if (_rotate_past_proxy_rule(tgt, refusal) if proxy_retry
                            else _should_rotate_key(tgt, refusal, tried=tried_keys)):
                        next_key, key_error = _select_key(attempt_target, info_keys, failed=info_key,
                                                          refusal=refusal, tried=tried_keys)
                        if next_key is not None:
                            if info_url.scheme == "http" and next_key:
                                return _err("Credentialed informational requests require an HTTPS upstream", 502)
                            info_key = next_key
                            _log_secrets.add(info_key)
                            hdrs = _target_headers(request, tgt, info_key)
                            tried.clear()
                            last_error = ""
                            last_response = None
                            attempts_for_key = 0
                            continue
                        if _exhausted_result(key_error):
                            _log(method=request.method, path=path, status=429, proxy=info_proxy,
                                 attempts=info_attempts, stream=0, redactions=0,
                                 ms=int((time.time() - t_info) * 1000), note=key_error,
                                 ip=client_ip, model="", endpoint=tgt["name"], final=True)
                            return _err(key_error, 429)
                    if proxy_retry:
                        last_error = f"HTTP {r.status_code}"
                        last_response = (r, info_proxy)
                        continue
                if r.has_redirect_location:
                    return _err("Configure the final HTTPS upstream URL for model discovery", 502)
                return respond_info(r, info_proxy)
            if last_response:
                return respond_info(*last_response)
            _log(method=request.method, path=path, status=502, proxy=info_proxy,
                 attempts=info_attempts, stream=0, redactions=0,
                 ms=int((time.time() - t_info) * 1000),
                 note=f"info passthrough failed: {last_error}",
                 ip=client_ip, model="", endpoint=tgt["name"], final=True)
            return _err(f"Upstream unreachable for {request.method} {path}.", 502)

    try:
        client_wants_stream = bool(json.loads(body).get("stream"))
    except Exception:
        client_wants_stream = "text/event-stream" in request.headers.get("accept", "")

    # Client dialect: three are in the wild now (Boss, 2026-09-12)  -  Codex
    # speaks ONLY /v1/responses, so a two-way guess sent its body to the wrong
    # route and every upstream answered "not implemented".
    try:
        _pb = json.loads(body)
    except Exception:
        _pb = None
    kind = translate.detect_client_shape(path, _pb if isinstance(_pb, dict) else None)
    targets = _order_targets(_targets(s))
    for _target in targets:
        _log_secrets.update(_target.get("keys") or [_target.get("key", "")])
        _log_secrets.add(_target.get("webshare_api_key", ""))

    # ---------- DIALECT ELIGIBILITY / FAIL FAST (Ciel, 2026-09-06) ----------
    # Boss's rule, in his words: "      OpenAI endpoint add       error
    #       router, direct"  -  and with the translation toggle ON the
    # router must instead "Anthropic endpoint       format translate  "
    # send it.
    #
    # An endpoint can serve THIS request when either
    #   * it already speaks the client's dialect, or
    #   * the global `fx_translate_format` switch is on, so its body can be translated.
    # Anything else is a GUARANTEED upstream 400. Sending it anyway is what made
    # a misconfiguration look like a routing fault: measured on phoenix before
    # this gate, one OpenAI-shaped request against 9 anthropic-mode endpoints
    # burned 13 attempts / 39.6s and reported the LAST provider's `401 Invalid
    # token`, which names neither the real cause nor the fix.
    #
    # So: filter first, and if nothing is left, refuse immediately with a message
    # that says exactly which knob is wrong. Nothing has been sent upstream yet
    # and no 200 has been committed, so the client gets a clean, instant error in
    # milliseconds instead of a timeout  -  for a stream request too, because this
    # runs before the StreamingResponse is built.
    #
    # Ordering (Boss, 2026-09-15)  -  PRIMARY ALWAYS FIRST: "jo primary set hai
    # wo primary rehna chahiye  -  wo open hai ya nahi usse fark nahi padta...
    # native nahi jayega, hamesha jo primary hai wo primary hai". After the
    # primary, the remaining NATIVE-dialect endpoints are tried (his words:
    # "primary agar fail ho jaye to wo pehle anthropic wale ko try karega"),
    # and only when that whole dialect is exhausted do the translated
    # endpoints serve ("lekin agar saara OpenAI fail ho gaya" -> then the rest).
    # See _dialect_eligible_targets for the full hierarchy.
    #
    # Scoped to the two CHAT routes on purpose. Informational paths (v1/models,
    # v1/props ...) are identical in both dialects, so a dialect verdict about them
    # would be meaningless  -  and refusing them here would break the model picker.
    _p = (path or "").lower().rstrip("/")
    if targets and (_p.endswith("chat/completions") or _p.endswith("messages")
                    or _p.endswith("responses")):
        _fmt_on = db.get_setting("fx_translate_format", "1") != "0"
        targets = _dialect_eligible_targets(targets, kind, _fmt_on)
        _native = [t for t in targets if _tgt_kind(t) == kind]
        _xlated = [t for t in targets if _tgt_kind(t) != kind] if _fmt_on else []
        _elig = _native + _xlated
        if not _elig:
            _route = {"openai": "OpenAI /v1/chat/completions",
                      "anthropic": "Anthropic /v1/messages",
                      "responses": "OpenAI /v1/responses"}
            _want = _route.get(kind, kind)
            _other = ", ".join(sorted({_route.get(_tgt_kind(t), _tgt_kind(t))
                                       for t in targets}))
            _msg = (
                f"No endpoint can serve a {_want} request. "
                f"{len(targets)} endpoint(s) are enabled and every one of them speaks "
                f"{_other} with 'Format Translation' switched OFF. "
                f"Fix: switch Format Translation ON (Endpoints page \u2014 it applies to the "
                f"whole fleet), or add an endpoint whose API mode is {_want}."
            )
            _log(method=request.method, path=path, status=503, proxy="", attempts=0,
                 stream=1 if client_wants_stream else 0, redactions=redactions, ms=0,
                 note=f"no endpoint speaks {kind} (format translation off)",
                 ip=client_ip, model=current_model_log, endpoint="",
                 detail=_msg + " | endpoints: " + ", ".join(
                     f"{t['name']}={_tgt_kind(t)}" for t in targets)[:900],
                 final=True)
            return _err(_msg, 503)
        targets = _elig

    eligible_targets = targets
    available_targets = []
    exhausted_messages = []
    for target in targets:
        reset = _target_reset_time(target)
        if reset is not None:
            exhausted_messages.append(reset)
            continue
        available_targets.append(target)
    if exhausted_messages and not available_targets:
        return _err(f"All keys exhausted until {_key_time(min(exhausted_messages))}", 429, "rate_limit_error")
    targets = available_targets

    # Dedicated/Webshare/direct endpoints do not require an ordinary free pool.
    t0 = time.time()

    # ---------- client wants STREAM ----------
    # Reliability strategy (Anthropic): BUFFER + assemble the upstream stream
    # server-side while sending only keepalive `ping` frames to the client, then
    # emit ONE clean reconstructed SSE with a guaranteed message_stop. If the
    # upstream stalls or cuts the stream incomplete (agentrouter does this on slow
    # generations  -  it closes without message_stop), retry on the next proxy
    # transparently: the client has only seen pings, so a retry is invisible.
    #
    # ENDPOINT FAILOVER: every request starts fresh from the PRIMARY target. If a
    # target returns an upstream rejection (content-blocked / 4xx) OR all its
    # proxies fail, we fall through to the NEXT target (agentrouter -> custom2 ->
    # custom3 ...). The client keeps seeing pings, so the switch is invisible.
    if client_wants_stream:

        if kind == "anthropic":
            async def gen():
                nonlocal attempt_key_preview
                current_model_log = req_model
                attempts = 0
                detail = ""
                last_err = None  # (status, error, target name, exit, key preview)
                logged = False   # ensure we ALWAYS write a log, even if client disconnects
                last_proxy = ""
                last_tgt_name = ""
                # Emit one keepalive ping BEFORE contacting any upstream.
                #
                # Measured 2026-09-02: a Cloudflare-proxied host held the response
                # headers until the first body byte arrived (headers_at=70.0s on a
                # 1.2M-char request), because CF buffers until the origin produces
                # something. Cloudflare's free plan then aborts with 524 if that
                # takes ~100s  -  so a slow first upstream killed even a STREAM, and
                # the 417s stream that survived only survived because its headers
                # happened to land at 70s. Sending a ping immediately starts the
                # byte flow in milliseconds, after which the periodic pings keep
                # the timer reset for as long as the generation needs.
                #
                # Safe by protocol: the Anthropic SDK explicitly ignores `ping`
                # events, and StreamingResponse has already committed HTTP 200, so
                # this changes nothing about how errors are delivered (they still
                # arrive as an SSE `error` event, as before).
                if _fx("fx_early_ping", targets[0] if targets else None):
                    yield PING
                try:
                    _chain = []   # one line per target: what this provider actually did
                    last_quota_refusal = None
                    for tgt in targets:
                        ep_streaming = _fx("fx_upstream_streaming", tgt, default="1")
                        current_model_log = tgt.get("model_override") or req_model
                        up_body = _mutate_body(body, want_stream=ep_streaming, model_override=tgt.get("model_override"), tgt=tgt)
                        # Speak the endpoint's dialect (see FORMAT TRANSLATION above).
                        # An OpenAI-mode endpoint gets an OpenAI-shaped body and its
                        # SSE is translated back to Anthropic before the client sees
                        # it, so `kind` stays the CLIENT's contract throughout.
                        try:
                            up_body, _xl, _lang_xl = await _prepare_request(
                                up_body, "anthropic", tgt, log=_translator_log)
                        except (language_translate.LanguageTranslationError, ValueError) as exc:
                            _log(method=request.method, path=path, status=503, proxy="",
                                 attempts=attempts, stream=1, redactions=redactions,
                                 ms=int((time.time() - t0) * 1000),
                                 note="required preprocessing translation failed; original request blocked; upstream_contacted=false",
                                 ip=client_ip, model=current_model_log,
                                 endpoint=tgt["name"], detail=str(exc), final=True)
                            # Translation is endpoint-specific: skip this endpoint and
                            # let the next eligible target try the original request.
                            _chain.append(f"{tgt['name']}: translator failed")
                            detail = str(exc)
                            continue
                        _up_kind = _tgt_kind(tgt) if _xl else "anthropic"
                        url = _target_url(tgt["base"], path, tgt["mode"],
                                          model=_native_model or tgt.get("model_override") or current_model_log,
                                          stream=True)
                        attempted_pids = set()
                        upstream_rejected = False
                        consecutive_5xx = 0
                        # Distinct exit IPs that produced the same stream verdict for
                        # THIS endpoint. See _UPSTREAM_STREAM_MARKERS.
                        _stream_faults = {}
                        # This target's own last word, for the chain summary. MUST be
                        # initialised here: `detail` is only bound inside the retry
                        # branch, so a target that fails via the upstream-error path
                        # (size refusal, 403, content-blocked) would otherwise read a
                        # previous target's detail  -  or raise NameError on target #1.
                        _tgt_verdict = ""
                        # `detail` must exist before the first inner iteration too: the
                        # per-target summary below reads it even when the very first
                        # attempt raised before assignment.
                        detail = ""
                        ep_keys = tgt.get("keys") or [tgt.get("key", "")]
                        tried_keys = set()
                        active_key, key_error = _select_key(tgt, ep_keys)
                        if active_key is None:
                            detail = key_error
                            continue
                        theaders = _target_headers(request, tgt, active_key)
                        max_tokens_retried = False
                        key_attempts = 0
                        while key_attempts < max_retries:
                            key_attempts += 1
                            prev_attempted = set(attempted_pids)
                            concurrency = int(db.get_setting("hedging_concurrency", "3"))
                            candidates = await _route_candidates(
                                tgt, attempted_pids, concurrency, attempt_idx=attempts,
                                api_key=active_key, route_state=_webshare_route_state)
                            if not candidates:
                                detail = _route_unavailable_detail(tgt, detail)
                                break
                            # Only the proxies actually used or actually failed are
                            # recorded as attempted (done inside _race_used)  -  burning
                            # all `hedging_concurrency` candidates per attempt used to
                            # exhaust the pool after ~4 of 10 retries.
                            p = candidates[0]
                            pids_before = len(attempted_pids)
                            attempt_target = _key_attempt_target(tgt)
                            attempts += 1
                            attempt_key_preview = ""
                            last_proxy = p["url"]
                            last_tgt_name = tgt["name"]
                            hedge_id = _new_hedge_id(candidates)
                            # Side channel for stream evidence (see the "incomplete"
                            # branch inside consume()). Fresh per attempt, so one
                            # attempt's numbers can never be logged against another.
                            _ev_box = {}

                            async def consume(p=p, url=url, theaders=theaders,
                                              candidates=candidates, hedge_id=hedge_id,
                                              _ev_box=_ev_box):
                                # `used` is the proxy that actually won the race; every
                                # health update and log line below must name it, not
                                # candidates[0].
                                used = p["url"]
                                response = transport_error = None
                                try:
                                    async with _build_client(candidates, timeout, hedge_id) as client:
                                        record_attempt(active_key)
                                        async with client.stream("POST", url, headers=theaders, content=up_body) as r:
                                            response = r
                                            used = _race_used(candidates, hedge_id, attempted_pids)
                                            if _is_waf(r.headers, status=r.status_code, tgt=tgt):
                                                _mark_used_bad(candidates, used, "waf")
                                                return ("retry", f"WAF via {used}", used)
                                            ct = r.headers.get("content-type", "")
                                            # ROOT CAUSE FIX (Ciel, 2026-09-02).
                                            # This condition used to be
                                            #   `if r.status_code >= 400 and "text/event-stream" not in ct:`
                                            # which is wrong: new-api upstreams answer a
                                            # REJECTED stream request with HTTP 400 but keep
                                            # `content-type: text/event-stream`, while the body
                                            # is plain JSON (verified against
                                            # api.justwoker.icu  -  400, ct=text/event-stream,
                                            # body {"error":{...context window is full...}}).
                                            # So the guard was false, the JSON error fell
                                            # through to the SSE assembler, produced no
                                            # frames, and was reported as
                                            #   ("retry", "incomplete via <proxy>")
                                            # i.e. a PROXY fault. Three consequences, all of
                                            # which Boss saw and could not explain:
                                            #   1. the real reason never reached the log  -  the
                                            #      note said "incomplete via ...", so no row
                                            #      ever explained why the endpoint switched;
                                            #   2. a healthy proxy was marked bad for someone
                                            #      else's 400, poisoning proxy health;
                                            #   3. the request kept retrying instead of
                                            #      surfacing a verdict the client could act on.
                                            # The status code is authoritative; content-type is
                                            # only used to decide how to READ the body.
                                            # Toggle: fx_status_over_contenttype.
                                            if r.status_code >= 400 and (
                                                    _fx("fx_status_over_contenttype", tgt)
                                                    or "text/event-stream" not in ct):
                                                raw = await r.aread()
                                                body_str = raw.decode("utf-8", "replace")
                                                refusal = f"{r.status_code} {body_str}"
                                                err_str = refusal[:400]
                                                proxy_kws = [k.strip() for k in tgt.get("failover_trigger_keywords", "500,501,502,503,504,524,401,403,unauthorized").split(",") if k.strip()]
                                                ep_kws = [k.strip() for k in tgt.get("endpoint_failover_keywords", "Thinking,model_not_found,invalid_api_key,new_api_error,\u9884\u6263").split(",") if k.strip()]

                                                # Size/context refusal: this provider's verdict
                                                # on these bytes is final, so stop spending its
                                                # proxy and key budget. Another provider may
                                                # still accept it (different tokenizer), so this
                                                # is an ("error", ...)  -  which fails over to the
                                                # NEXT target  -  not a hard return.
                                                if _request_fatal(r.status_code, body_str, tgt):
                                                    _mark_used_good(candidates, used, int((time.time() - t0) * 1000))
                                                    try: err = json.loads(raw)
                                                    except Exception: err = {"type": "error", "error": {"message": body_str[:400]}}
                                                    return ("error", r.status_code, err, used)

                                                rotate = _rotate_past_proxy_rule(tgt, refusal)
                                                if _match_failover(ep_kws, r.status_code, body_str, tgt) or rotate:
                                                    # Endpoint's own content rejection  -  the proxy
                                                    # did its job, so it stays credited.
                                                    _mark_used_good(candidates, used, int((time.time() - t0) * 1000))
                                                    try: err = json.loads(raw)
                                                    except: err = {"type": "error", "error": {"message": err_str}}
                                                    return ("error", r.status_code, err, refusal if rotate else "", used)
                                                elif _match_failover(proxy_kws, r.status_code, body_str, tgt):
                                                    _mark_used_bad(candidates, used, f"{r.status_code} proxy switch")
                                                    return ("retry", f"{r.status_code} proxy switch: {_clip(body_str)}", used)
                                                else:
                                                    if r.status_code >= 500:
                                                        _mark_used_bad(candidates, used, "5xx")
                                                        return ("retry", f"{r.status_code} via {used}", used)
                                                    else:
                                                        _mark_used_good(candidates, used, int((time.time() - t0) * 1000))
                                                        try: err = json.loads(raw)
                                                        except: err = {"type": "error", "error": {"message": err_str}}
                                                        return ("error", r.status_code, err, used)
                                            if "text/event-stream" not in ct:
                                                raw = await r.aread()
                                                if (200 <= r.status_code < 300 and _fx("fx_reject_empty_2xx", tgt)
                                                        and raw[:1] not in (b"{", b"[")):
                                                    _mark_used_bad(candidates, used, "non-json-2xx")
                                                    _peek = raw[:60].decode("utf-8", "replace").replace("\n", " ")
                                                    return ("retry", f"non-json 2xx via {used}: {_peek!r}", used)
                                                try:
                                                    obj = json.loads(raw)
                                                except Exception as exc:
                                                    return ("retry", f"json parse error: {str(exc)[:100]}", used)
                                                if isinstance(obj, dict) and (refusal := _key_error_object(tgt, obj)):
                                                    return ("error", int(refusal[:3]), obj, refusal, used)
                                                saw_stop = True
                                                seen = raw[:_MAX_SSE_FRAME_BYTES]
                                                buf = b""
                                                _n_bytes = len(raw)
                                                _n_frames = 1
                                                _last_ev = None
                                                _tail = raw[-400:]
                                            else:
                                                asm = (OpenAIAssembler() if _up_kind == "openai"
                                                       else (ResponsesAssembler() if _up_kind == "responses"
                                                             else AnthropicAssembler()))
                                                saw_stop = False
                                                buf = b""
                                                seen = bytearray()
                                                # EVIDENCE FOR AN INCOMPLETE STREAM (Ciel, 2026-09-05).
                                                # Every "incomplete via <proxy>" row Boss ever saw had an
                                                # EMPTY detail column (measured: 36/36 on 2026-09-04), so
                                                # the one question that matters  -  did the upstream stop
                                                # talking, or did it say something we threw away?  -  was
                                                # unanswerable after the fact. These four counters cost
                                                # nothing and make the row self-explaining.
                                                _n_bytes = 0
                                                _n_frames = 0
                                                _last_ev = None
                                                _tail = b""
                                                async for chunk in r.aiter_bytes():
                                                    if _n_frames == 0:
                                                        seen.extend(chunk[:_MAX_SSE_FRAME_BYTES - len(seen)])
                                                    _n_bytes += len(chunk)
                                                    _tail = (_tail + chunk)[-400:]
                                                    buf += chunk
                                                    try:
                                                        frames, buf = translate.iter_sse_frames(
                                                            buf, max_frame_bytes=_MAX_SSE_FRAME_BYTES)
                                                    except ValueError:
                                                        _mark_used_bad(candidates, used, "oversized SSE frame")
                                                        return ("retry", "oversized SSE frame", used)
                                                    for ev, data in frames:
                                                        _n_frames += 1
                                                        if ev:
                                                            _last_ev = ev
                                                        if refusal := _key_stream_refusal(tgt, ev, data):
                                                            return ("error", int(refusal[:3]), json.loads(data), refusal, used)
                                                        asm.feed(ev, data)
                                                        if _stream_ended(_up_kind, ev, data):
                                                            saw_stop = True
                                                if buf.strip():
                                                    ev, data = _parse_block(buf)
                                                    if refusal := _key_stream_refusal(tgt, ev, data):
                                                        return ("error", int(refusal[:3]), json.loads(data), refusal, used)
                                                    asm.feed(ev, data)
                                                    if _stream_ended(_up_kind, ev, data):
                                                        saw_stop = True
                                                obj = asm.result()
                                            # Back into the CLIENT's dialect before any
                                            # completeness check: every guard below is
                                            # written against the Anthropic Message shape
                                            # (stop_reason / content blocks), so judging a
                                            # raw OpenAI object with them would call every
                                            # good answer "incomplete".
                                            try:
                                                obj = _xlate_object(obj, "anthropic", tgt)
                                            except Exception as exc:
                                                _ev_box.update({"translation_error": str(exc)[:400]})
                                                return ("error", 502, {"type":"error", "error":{
                                                    "type":"api_error",
                                                    "message":"Upstream response could not be translated safely."}}, used)
                                            # A REFUSAL IS A COMPLETE ANSWER (Ciel,
                                            # 2026-09-02). The test below used to require
                                            # `obj.get("content")` to be non-empty, but a
                                            # model declining to answer returns a valid
                                            # message with content=[] and
                                            # stop_reason="refusal" (measured on
                                            # agentrouter: HTTP 200, 0 blocks,
                                            # stop=refusal). Calling that "incomplete"
                                            # blamed the proxy, marked it bad, and
                                            # retried a DETERMINISTIC answer across every
                                            # proxy and every provider  -  measured cost:
                                            # 11 attempts, 5 providers, 75.8 s, while the
                                            # client saw nothing but pings. A refusal is
                                            # final: deliver it.
                                            # Toggle: fx_refusal_is_answer.
                                            _stop = (obj or {}).get("stop_reason")
                                            if obj and obj.get("content") and not _stop:
                                                _stop = "end_turn"
                                                obj["stop_reason"] = _stop
                                            _stop_ok = (_fx("fx_refusal_is_answer", tgt)
                                                        and _stop in ("refusal", "stop_sequence",
                                                                      "max_tokens", "end_turn"))
                                            complete = bool(saw_stop and obj and _stop
                                                            and (obj.get("content") or _stop_ok))
                                            if complete:
                                                for b in obj.get("content", []):
                                                    if b.get("type") == "tool_use" and "input" not in b:
                                                        complete = False; break
                                            if not complete:
                                                # An HTTP-200 stream that yielded no usable
                                                # frames is usually a JSON error body served
                                                # with an event-stream content-type. Name that
                                                # in the retry reason instead of the misleading
                                                # "incomplete via <proxy>", which blamed the
                                                # exit IP for the upstream's own answer and is
                                                # why no log row ever explained the switch.
                                                if not obj or not obj.get("content"):
                                                    _peek = seen.decode("utf-8", "replace").strip()
                                                    if _peek.startswith("{"):
                                                        return ("error_body", r.status_code, _peek, used)
                                                _mark_used_bad(candidates, used, "truncated")
                                                # Carry the stream's own vital signs back to the
                                                # caller so the log row can say WHY it was
                                                # incomplete. Without this the note is
                                                # unfalsifiable  -  see the 2026-09-05 audit where
                                                # all 36 such rows had detail=''.
                                                #
                                                # It goes in a side box, NOT in the tuple and NOT
                                                # in the reason string. Two hard reasons:
                                                #   * every caller reads `res[-1]` as the proxy
                                                #     URL, and the ("error", status, err, used)
                                                #     shape is already 4 long  -  appending a 4th
                                                #     element to the retry shape would silently
                                                #     make the evidence dict be treated as a
                                                #     proxy URL;
                                                #   * `detail` (= res[1]) is keyword-matched by
                                                #     _match_failover_detail / _proxy_local, so
                                                #     splicing upstream text into it could make a
                                                #     stray "403" or "unauthorized" in the tail
                                                #     trigger a failover rule. That is exactly the
                                                #     numeric-substring defect fixed on 2026-09-02.
                                                _ev_box.update({
                                                    "bytes": _n_bytes,
                                                    "frames": _n_frames,
                                                    "last_event": _last_ev,
                                                    "stop_reason": _stop,
                                                    "blocks": len((obj or {}).get("content") or []),
                                                    "saw_stop": saw_stop,
                                                    "tail": _tail.decode("utf-8", "replace")[-220:],
                                                })
                                                return ("retry", f"incomplete via {used}", used)
                                            _mark_used_good(candidates, used, int((time.time() - t0) * 1000))
                                            return ("ok", obj, used)
                                except Exception as e:
                                    transport_error = e
                                    # If we failed before the race resolved, resolve it now so
                                    # the failed CONNECTs are still recorded.
                                    if response is None:
                                        used = _race_used(candidates, hedge_id, attempted_pids)
                                    _mark_used_bad(candidates, used, type(e).__name__)
                                    return ("retry", f"{type(e).__name__} via {used}", used)
                                finally:
                                    _note_webshare_outcome(candidates, used, response, transport_error)

                            # Everything that can raise is done BEFORE the slot is
                            # taken, so there is no window where we hold the slot
                            # but never reach the `finally` that frees it.
                            ping_int = float(db.get_setting("keepalive_ping_interval", "10.0") or 10.0)
                            # Single-Exit Safe Mode: hold this endpoint's only slot
                            # for the whole upstream exchange. Acquired before the
                            # request is sent, so queue wait never counts against
                            # the upstream TTFB/read timeout.
                            serial_token = await serial_queue.acquire_slot(tgt, _serial_pacing())
                            task = asyncio.ensure_future(consume())
                            # keepalive: ping the client ~every 10s while buffering upstream
                            try:
                                while not task.done():
                                    done, _pending = await asyncio.wait({task}, timeout=ping_int)
                                    if not done:
                                        yield PING
                                res = task.result()
                            finally:
                                if not task.done():
                                    task.cancel()
                                    with suppress(asyncio.CancelledError):
                                        await task
                                # Released after the upstream exchange is fully
                                # over (this finally also runs on client
                                # disconnect and cancellation), so the queue can
                                # never deadlock.
                                await serial_queue.release_slot(serial_token, _serial_pacing())
                            _ensure_progress(candidates, attempted_pids, pids_before)
                            used_url = res[-1] or p["url"]
                            last_proxy = used_url
                            if res[0] == "ok":
                                if _fx("fx_translate_language", tgt, default="0"):
                                    hinglish.transform_object(res[1], "anthropic")
                                for frame in _message_to_sse(redact_json(res[1], _log_secrets)):
                                    yield frame
                                _log(method=request.method, path=path, status=200, proxy=used_url,
                                           attempts=attempts, stream=1, redactions=redactions,
                                           ms=int((time.time() - t0) * 1000), note="ok(buffered)",
                                           ip=client_ip, model=current_model_log, endpoint=tgt["name"],
                                           **_usage_log_fields(obj=res[1]), final=True)
                                logged = True
                                return
                            if res[0] == "error_body":
                                # HTTP 200 but the "stream" was a JSON error object.
                                # Treat it exactly like a 4xx from this provider:
                                # classify it, log the real text, then fail over to the
                                # next target instead of retrying proxies for it.
                                _, _, _txt, _u = res
                                try:
                                    err = json.loads(_txt)
                                except ValueError:
                                    err = {"type": "error", "error": {"message": _txt[:400]}}
                                    refusal = ""
                                else:
                                    refusal = _key_error_object(tgt, err) if isinstance(err, dict) else ""
                                if not max_tokens_retried and (clamped := _maybe_clamp_max_tokens_on_400(up_body, _up_kind, 400, _txt, tgt)):
                                    up_body, _old_mt, _new_mt = clamped
                                    max_tokens_retried = True
                                    _log(method=request.method, path=path, status=400, proxy=used_url,
                                         attempts=attempts, stream=1, redactions=redactions,
                                         ms=int((time.time() - t0) * 1000),
                                         note=f"400 max_tokens overflow ({_old_mt or 'auto'} -> {_new_mt}), retrying once on {tgt['name']}",
                                         ip=client_ip, model=current_model_log, endpoint=tgt["name"])
                                    attempted_pids = prev_attempted
                                    key_attempts = max(0, key_attempts - 1)
                                    consecutive_5xx = 0
                                    continue
                                _fatal = _request_fatal(400, _txt, tgt)
                                if refusal:
                                    active_key, detail = _select_key(
                                        attempt_target, ep_keys, failed=active_key, refusal=refusal, tried=tried_keys)
                                    if active_key is None:
                                        rejected = (int(refusal[:3]), err, tgt["name"], used_url, attempt_key_preview)
                                        if _exhausted_result(detail):
                                            last_quota_refusal = rejected
                                        else:
                                            last_err = rejected
                                        upstream_rejected = True
                                        break
                                    theaders = _target_headers(request, tgt, active_key)
                                    attempted_pids.clear()
                                    _stream_faults.clear()
                                    key_attempts = 0
                                    consecutive_5xx = 0
                                    continue
                                _log(method=request.method, path=path, status=400,
                                     proxy=used_url, attempts=attempts, stream=1,
                                     redactions=redactions,
                                     ms=int((time.time() - t0) * 1000),
                                     note=(f"size refusal in 200-stream ({_fatal})" if _fatal
                                           else "error JSON served as event-stream") + f": {_clip(_txt)}",
                                     ip=client_ip, model=current_model_log,
                                     endpoint=tgt["name"], detail=_txt[:1500])
                                last_err = (400, err, tgt["name"], used_url, attempt_key_preview)
                                _tgt_verdict = (f"size refusal ({_fatal})" if _fatal
                                                else "error JSON as event-stream") + f": {_clip(_txt, 70)}"
                                upstream_rejected = True
                                break
                            if res[0] == "error":
                                _, status, err, *verdict, _u = res
                                err_full = json.dumps(err, ensure_ascii=False)
                                classified = verdict[0] if verdict else None
                                refusal = classified or f"{status} {err_full}"
                                if not max_tokens_retried and status == 400 and (clamped := _maybe_clamp_max_tokens_on_400(up_body, _up_kind, status, err_full, tgt)):
                                    up_body, _old_mt, _new_mt = clamped
                                    max_tokens_retried = True
                                    _log(method=request.method, path=path, status=status, proxy=used_url,
                                         attempts=attempts, stream=1, redactions=redactions,
                                         ms=int((time.time() - t0) * 1000),
                                         note=f"400 max_tokens overflow ({_old_mt or 'auto'} -> {_new_mt}), retrying once on {tgt['name']}",
                                         ip=client_ip, model=current_model_log, endpoint=tgt["name"])
                                    attempted_pids = prev_attempted
                                    key_attempts = max(0, key_attempts - 1)
                                    consecutive_5xx = 0
                                    continue
                                # SIZE REFUSAL: this provider's verdict on these bytes is
                                # final, so stop spending its proxies/keys. A different
                                # provider may still accept the same payload (tokenizers
                                # differ  -  see _request_fatal), so we fail over to the
                                # NEXT target rather than returning here.
                                _fatal = _request_fatal(status, err_full, tgt)
                                if _fatal:
                                    _log(method=request.method, path=path, status=status,
                                         proxy=used_url, attempts=attempts, stream=1,
                                         redactions=redactions,
                                         ms=int((time.time() - t0) * 1000),
                                         note=f"size refusal \u2014 skipping this endpoint's retries ({_fatal}): {_clip(err_full)}",
                                         ip=client_ip, model=current_model_log,
                                         endpoint=tgt["name"], detail=err_full[:1500])
                                    last_err = (status, err, tgt["name"], used_url, attempt_key_preview)
                                    _tgt_verdict = f"size refusal ({_fatal}): {_clip(err_full, 70)}"
                                    upstream_rejected = True
                                    break
                                # Per-key refusal (quota/credit): retry the identical
                                # request on this provider's next key. Nothing has been
                                # sent to the client yet, so the retry is invisible.
                                if classified or (classified is None and _should_rotate_key(tgt, refusal, tried=tried_keys)):
                                    active_key, key_error = _select_key(
                                        attempt_target, ep_keys, failed=active_key, refusal=refusal, tried=tried_keys)
                                    if active_key is None:
                                        detail = key_error
                                        rejected = (status, err, tgt["name"], used_url, attempt_key_preview)
                                        if _exhausted_result(detail):
                                            last_quota_refusal = rejected
                                        else:
                                            last_err = rejected
                                        upstream_rejected = True
                                        break
                                    theaders = _target_headers(request, tgt, active_key)
                                    _log(method=request.method, path=path, status=status, proxy=used_url,
                                         attempts=attempts, stream=1, redactions=redactions,
                                         ms=int((time.time() - t0) * 1000),
                                         note="Upstream key refused, trying next available key",
                                         ip=client_ip, model=current_model_log, endpoint=tgt["name"])
                                    attempted_pids = set()
                                    _stream_faults.clear()
                                    key_attempts = 0
                                    consecutive_5xx = 0
                                    continue
                                _log(method=request.method, path=path, status=status, proxy=used_url,
                                     attempts=attempts, stream=1, redactions=redactions,
                                     ms=int((time.time() - t0) * 1000),
                                     note=f"upstream rejected: {_clip(err_full)}",
                                     ip=client_ip, model=current_model_log,
                                     endpoint=tgt["name"], detail=err_full[:1500])
                                # This provider just condemned itself; remember it so
                                # the next request does not pay the same toll first.
                                _note_endpoint_reject(tgt, err_full)
                                last_err = (status, err, tgt["name"], used_url, attempt_key_preview)
                                _tgt_verdict = f"upstream rejected {status}: {_clip(err_full, 70)}"
                                upstream_rejected = True
                                break  # this target rejected the content  -  try NEXT target
                            detail = res[1]  # ("retry", reason, used) -> next proxy, same target
                            
                            proxy_kws = [k.strip() for k in tgt.get("failover_trigger_keywords", "500,501,502,503,504,524,401,403,unauthorized").split(",") if k.strip()]
                            ep_kws = [k.strip() for k in tgt.get("endpoint_failover_keywords", "Thinking,model_not_found,invalid_api_key,new_api_error,\u9884\u6263").split(",") if k.strip()]
                            
                            # WRITE THE EVIDENCE (Ciel, 2026-09-05). `detail` stays
                            # untouched  -  it is keyword-matched below  -  so the stream's
                            # vital signs go into the `detail` COLUMN of the log row
                            # only, which nothing classifies on. Now the row answers
                            # "did the upstream go quiet, or did it say something?":
                            #   bytes/frames   -  how much actually arrived
                            #   last_event     -  where the stream stopped
                            #   stop_reason    -  None = cut mid-generation
                            #   tail           -  the upstream's own last words
                            _evidence = ""
                            if _ev_box:
                                try:
                                    _evidence = json.dumps(_ev_box, ensure_ascii=False)[:1500]
                                except Exception:
                                    _evidence = str(_ev_box)[:1500]
                            _log(method=request.method, path=path, status=502, proxy=used_url,
                                       attempts=attempts, stream=1, redactions=redactions,
                                       ms=int((time.time() - t0) * 1000), note=f"retry failed: {detail}",
                                       ip=client_ip, model=current_model_log, endpoint=tgt["name"],
                                       detail=_evidence)

                            if _match_failover_detail(ep_kws, detail, tgt):
                                last_err = (503, {"error": {"type": "api_error", "message": f"Endpoint {tgt['name']} triggered endpoint failover keyword."}}, tgt["name"], used_url, attempt_key_preview)
                                _tgt_verdict = f"failover keyword: {_clip(detail, 70)}"
                                upstream_rejected = True
                                break
                            elif _match_failover_detail(proxy_kws, detail, tgt) or _proxy_local(detail, tgt):
                                # Transport fault (WAF page, ConnectError, ReadError,
                                # truncated stream). Rotate the exit IP; do NOT hold it
                                # against the provider  -  see _proxy_local().
                                #
                                # ...UNLESS the same STREAM verdict has now repeated on
                                # several different exit IPs. One proxy cutting a stream
                                # is transport; four unrelated proxies cutting it the
                                # same way is the provider. Keep rotating until the
                                # threshold, then move on instead of burning the rest of
                                # the chain's time (measured cost of not doing this:
                                # 8 attempts / ~300s before provider #3 was tried).
                                # Toggle: fx_stream_fault_is_endpoint.
                                _fc = _fault_class(detail)
                                if _fc and _fx("fx_stream_fault_is_endpoint", tgt):
                                    _stream_faults.setdefault(_fc, set()).add(used_url)
                                    try:
                                        _thr = int(db.get_setting("stream_fault_threshold", "2") or 2)
                                    except (TypeError, ValueError):
                                        _thr = 2
                                    if len(_stream_faults[_fc]) >= max(2, _thr):
                                        _ips = len(_stream_faults[_fc])
                                        _msg = (f"Endpoint {tgt['name']} returned '{_fc}' streams "
                                                f"on {_ips} different exit IPs \u2014 treating as an "
                                                f"upstream fault, not a proxy fault.")
                                        _log(method=request.method, path=path, status=502,
                                             proxy=used_url, attempts=attempts, stream=1,
                                             redactions=redactions,
                                             ms=int((time.time() - t0) * 1000),
                                             note=f"endpoint fault: {_msg}",
                                             ip=client_ip, model=current_model_log,
                                             endpoint=tgt["name"],
                                             detail=json.dumps(sorted(_stream_faults[_fc]))[:1500])
                                        _EP_COOLDOWN[tgt["id"]] = time.time() + _ep_cooldown_sec()
                                        _EP_KEY_COOLDOWN.discard(tgt["id"])
                                        last_err = (503, {"error": {"type": "api_error", "message": _msg}}, tgt["name"], used_url, attempt_key_preview)
                                        _tgt_verdict = f"'{_fc}' on {_ips} exit IPs (upstream fault)"
                                        upstream_rejected = True
                                        break
                                pass
                            else:
                                # Default counting for consecutive unknown errors
                                consecutive_5xx += 1
                                if consecutive_5xx >= int(db.get_setting("failover_5xx_threshold", "3")):
                                    last_err = (503, {"error": {"type": "api_error", "message": f"Endpoint {tgt['name']} failed consecutively."}}, tgt["name"], used_url, attempt_key_preview)
                                    _tgt_verdict = f"{consecutive_5xx} consecutive unknown errors: {_clip(detail, 60)}"
                                    upstream_rejected = True
                                    break

                            if not _skip_backoff(detail):
                                await _retry_backoff(attempts)
                        # finished this target (upstream-rejected or all proxies failed) -> next target
                        # Record this provider's verdict for the FINAL row (Ciel,
                        # 2026-09-05). Boss's complaint  -  "sab fail kyun hua, credit
                        # to tha"  -  was unanswerable because the client-visible row
                        # named only the LAST provider in the chain (tabitoken 403),
                        # while the 300 seconds actually burned upstream of it left no
                        # trace anywhere except scattered intermediate rows. One
                        # compact chain summary makes the whole cascade readable from
                        # the single row the dashboard shows by default.
                        #
                        # `_tgt_verdict` is set on every break path above; when the
                        # target ran out of proxies instead, say so with the attempt
                        # count  -  "how many exits did we burn here" is the number that
                        # was missing.
                        if not _tgt_verdict:
                            _n_ips = len(attempted_pids) or 1
                            _tgt_verdict = (f"all {_n_ips} exit IP(s) failed: "
                                            f"{_clip(detail or 'no detail', 70)}")
                        _chain.append(f"{tgt['name']}={_tgt_verdict}")
                    # all targets exhausted
                    if exhaustion := _fleet_key_exhaustion(eligible_targets):
                        detail = exhaustion
                        _log(method=request.method, path=path, status=429, proxy=last_proxy,
                             attempts=attempts, stream=1, redactions=redactions,
                             ms=int((time.time() - t0) * 1000), note=detail,
                             ip=client_ip, model=req_model, endpoint="", final=True)
                        logged = True
                        yield _sse("error", {"type": "error", "error": {"type": "rate_limit_error", "message": detail}})
                        return
                    last_err = last_err or last_quota_refusal
                    if last_err:
                        status, err, tname, purl, rejected_key_preview = last_err
                        # The client-visible row now carries the WHOLE chain, not just
                        # the last provider's verdict. Kept in `detail` (never in the
                        # note) so no classifier can match on it.
                        _cd = json.dumps({"final": err, "chain": _chain}, ensure_ascii=False)[:1500]
                        _log(method=request.method, path=path, status=status, proxy=purl,
                                   attempts=attempts, stream=1, redactions=redactions,
                                   ms=int((time.time() - t0) * 1000), note=f"all targets rejected (last error: {tname} {status}) \u2014 chain: {_clip(' | '.join(_chain), 260)}",
                                   ip=client_ip, model=current_model_log, endpoint=tname,
                                   detail=_cd, final=True, api_key_preview=rejected_key_preview)
                        logged = True
                        event = _anthropic_error_event(err, status)
                        yield _sse("error", redact_json(event, _log_secrets))
                        return
                    # No target ever produced an upstream verdict  -  every one of them
                    # ran out of exit IPs. Same reasoning as the `last_err` row above:
                    # show the whole chain, not just whichever target happened to be
                    # last, so "kaun kitna time kha gaya" is answerable from one row.
                    _cd2 = json.dumps({"final": str(detail), "chain": _chain}, ensure_ascii=False)[:1500]
                    _log(method=request.method, path=path, status=503, proxy="", attempts=attempts,
                               stream=1, redactions=redactions, ms=int((time.time() - t0) * 1000),
                               note=(f"all targets failed (no upstream answered) \u2014 chain: "
                                     f"{_clip(' | '.join(_chain), 260)}" if _chain
                                     else f"all targets failed: {detail}"),
                               ip=client_ip, model=current_model_log, endpoint="", detail=_cd2, final=True,
                               api_key_preview=last_used_key_preview)
                    logged = True
                    detail = sanitize_log_text(detail, _log_secrets)
                    yield _sse("error", {"type": "error", "error": {"type": "api_error",
                              "message": ("Required language translation failed; original request was not forwarded upstream. "
                                         f"{detail}" if "translator" in detail.lower()
                                         else f"All proxies failed. {detail}")}})
                finally:
                    # Always log, even if client disconnected mid-retry
                    if not logged:
                        _log(method=request.method, path=path, status=499, proxy=last_proxy,
                                   attempts=attempts, stream=1, redactions=redactions,
                                   ms=int((time.time() - t0) * 1000),
                                   note=f"client disconnected: {detail or 'mid-retry'}",
                                   ip=client_ip, model=current_model_log, endpoint=last_tgt_name, final=True,
                                   api_key_preview=last_used_key_preview)

            return StreamingResponse(gen(), media_type="text/event-stream")

        # ---- OpenAI streaming: raw relay across targets/proxies ----
        async def gen_openai():
            nonlocal attempt_key_preview
            current_model_log = req_model
            attempts = 0
            forwarded = False
            detail = ""
            # Same reasoning as the anthropic path: start the byte flow before the
            # first upstream call so a CDN in front of us cannot time out waiting
            # for headers. OpenAI-style clients tolerate a leading comment frame,
            # which is the SSE-standard no-op (":" line), so use that rather than
            # an `event: ping` they might not expect.
            if client_wants_stream and _fx("fx_early_ping", targets[0] if targets else None):
                yield b": keepalive\n\n"
            _client_kind = kind  # OpenAI Chat or OpenAI Responses
            for tgt in targets:
                ep_streaming = _fx("fx_upstream_streaming", tgt, default="1")
                current_model_log = tgt.get("model_override") or req_model
                if client_wants_stream:
                    up_body = _mutate_body(body, want_stream=ep_streaming, model_override=tgt.get("model_override"), tgt=tgt)
                else:
                    up_body = _mutate_body(body, want_stream=False, model_override=tgt.get("model_override"), tgt=tgt)
                # Speak the endpoint's dialect (see FORMAT TRANSLATION above). This is
                # the leg that matters most in practice: measured 2026-09-05,
                # api.justwoker.icu serves /v1/messages 200 in 1.4s while its
                # /v1/chat/completions is Cloudflare-blocked (403 direct, 0/3 via free
                # proxies), so an OpenAI-shaped client could not reach a provider that
                # was perfectly healthy on its other route.
                try:
                    up_body, _xl, _lang_xl = await _prepare_request(
                        up_body, _client_kind, tgt, log=_translator_log)
                except (language_translate.LanguageTranslationError, ValueError) as exc:
                    _log(method=request.method, path=path, status=503, proxy="",
                         attempts=attempts, stream=1, redactions=redactions,
                         ms=int((time.time() - t0) * 1000),
                         note="required preprocessing translation failed; original request blocked; upstream_contacted=false",
                         ip=client_ip, model=current_model_log,
                         endpoint=tgt["name"], detail=str(exc), final=True)
                    if _client_kind == "responses":
                        yield ("event: response.failed\ndata: " + json.dumps({
                            "type": "response.failed",
                            "response": {"id": "resp_error", "object": "response",
                                         "status": "failed", "error": {
                                             "code": "translation_failed",
                                             "message": "Required language translation failed; original request was not forwarded upstream.",
                                         }},
                        }, ensure_ascii=False) + "\n\n").encode()
                    else:
                        yield ("data: " + json.dumps({"error": {
                            "message": "Required language translation failed; original request was not forwarded upstream.",
                            "type": "api_error"}}) + "\n\n").encode()
                    return
                _up_kind = _tgt_kind(tgt) if _xl else _client_kind
                local_hindi = _fx("fx_translate_language", tgt, default="0")
                _dialect_path = {"anthropic": "v1/messages", "openai": "v1/chat/completions",
                                 "responses": "v1/responses", "gemini": "v1beta/models"}[_up_kind]
                url = _target_url(tgt["base"], _dialect_path, translate.mode_of_dialect(_up_kind),
                                  model=_native_model or tgt.get("model_override") or current_model_log,
                                  stream=True)
                attempted_pids = set()
                failed_stream_exits = set()
                consecutive_5xx = 0
                ep_keys = tgt.get("keys") or [tgt.get("key", "")]
                tried_keys = set()
                active_key, key_error = _select_key(tgt, ep_keys)
                if active_key is None:
                    detail = key_error
                    continue
                theaders = _target_headers(request, tgt, active_key)
                max_tokens_retried = False
                key_attempts = 0
                while key_attempts < max_retries:
                    key_attempts += 1
                    prev_attempted = set(attempted_pids)
                    concurrency = int(db.get_setting("hedging_concurrency", "3"))
                    candidates = await _route_candidates(
                        tgt, attempted_pids, concurrency, attempt_idx=attempts,
                        api_key=active_key, route_state=_webshare_route_state)
                    if not candidates:
                        detail = _route_unavailable_detail(tgt, detail)
                        break
                    p = candidates[0]
                    pids_before = len(attempted_pids)
                    attempts += 1
                    attempt_key_preview = ""
                    hedge_id = _new_hedge_id(candidates)
                    used_url = p["url"]
                    client = None
                    r = None
                    transport_error = None
                    attempt_target = _key_attempt_target(tgt)
                    monitor = None
                    serial_token = None
                    try:
                        # Single-Exit Safe Mode: take this endpoint's one slot
                        # BEFORE the client is built, so queue wait can never be
                        # charged against the upstream TTFB/read timeout (that
                        # clock starts when the request is actually sent).
                        serial_token = await serial_queue.acquire_slot(tgt, _serial_pacing())
                        client = _build_client(candidates, timeout, hedge_id)
                        req = client.build_request("POST", url, headers=theaders, content=up_body)
                        record_attempt(active_key)
                        r = await client.send(req, stream=True)
                        used_url = _race_used(candidates, hedge_id, attempted_pids)
                        _ensure_progress(candidates, attempted_pids, pids_before)
                        if _is_waf(r.headers, status=r.status_code, tgt=tgt) or r.status_code >= 500:
                            try:
                                refusal_body = (await r.aread()).decode("utf-8", "replace")
                            except Exception:
                                refusal_body = "Upstream error body could not be read"
                            body_peek = sanitize_log_text(refusal_body, _log_secrets)[:2500]
                            refusal = f"{r.status_code} {refusal_body}"
                            _record_response(tgt, attempts, r.status_code, body_peek)
                            await r.aclose(); await client.aclose()
                            if (r.status_code >= 500 and not _is_waf(r.headers, status=r.status_code, tgt=tgt)
                                    and _should_rotate_key(tgt, refusal)):
                                _mark_used_good(candidates, used_url)
                                active_key, key_error = _select_key(
                                    attempt_target, ep_keys, failed=active_key, refusal=refusal, tried=tried_keys)
                                if active_key is None:
                                    detail = key_error
                                    break
                                theaders = _target_headers(request, tgt, active_key)
                                _log(method=request.method, path=path, status=r.status_code,
                                     proxy=used_url, attempts=attempts, stream=1, redactions=redactions,
                                     ms=int((time.time() - t0) * 1000),
                                     note="Upstream key refused, trying next available key",
                                     ip=client_ip, model=current_model_log, endpoint=tgt["name"])
                                attempted_pids = set()
                                failed_stream_exits.clear()
                                key_attempts = 0
                                consecutive_5xx = 0
                                continue
                            _mark_used_bad(candidates, used_url, "waf/5xx")
                            # `detail` used to be assigned inside the `if type(...) == int:`
                            # one-liner via a semicolon, so with a dedicated proxy it kept
                            # the previous attempt's text  -  or was empty on attempt 1.
                            detail = f"{r.status_code} via {used_url}"
                            _log(method=request.method, path=path, status=502, proxy=used_url, attempts=attempts, stream=1, redactions=redactions, ms=int((time.time() - t0) * 1000), note=f"retry failed: {detail}", ip=client_ip, model=current_model_log, endpoint=tgt["name"])
                            if _is_waf(r.headers, status=r.status_code, tgt=tgt): pass
                            else:
                                consecutive_5xx += 1
                                if consecutive_5xx >= int(db.get_setting("failover_5xx_threshold", "3")):
                                    _log(method=request.method, path=path, status=503, proxy=used_url, attempts=attempts, stream=1, redactions=redactions, ms=int((time.time() - t0) * 1000), note=f"smart failover: {tgt['name']} returned 5xx {consecutive_5xx} times in a row", ip=client_ip, model=current_model_log, endpoint=tgt["name"])
                                    detail = f"{tgt['name']} returned 5xx consecutively"
                                    break
                                if not _skip_backoff(detail):
                                    await _retry_backoff(attempts)
                            continue
                        consecutive_5xx = 0
                        if r.status_code >= 400:
                            # Upstream refused. Read a little of the body so the rotation
                            # classifier has something to match  -  the relay path used to
                            # discard it entirely and only kept the status code.
                            try:
                                refusal_body = (await r.aread()).decode("utf-8", "replace")
                            except Exception:
                                refusal_body = ""
                            body_peek = sanitize_log_text(refusal_body, _log_secrets)[:2500]
                            refusal = f"{r.status_code} {refusal_body}"
                            _record_response(tgt, attempts, r.status_code, body_peek)
                            await r.aclose(); await client.aclose()
                            _mark_used_good(candidates, used_url, int((time.time() - t0) * 1000))
                            if not max_tokens_retried and r.status_code == 400 and (clamped := _maybe_clamp_max_tokens_on_400(up_body, _up_kind, r.status_code, refusal_body, tgt)):
                                up_body, _old_mt, _new_mt = clamped
                                max_tokens_retried = True
                                _log(method=request.method, path=path, status=r.status_code, proxy=used_url,
                                     attempts=attempts, stream=1, redactions=redactions,
                                     ms=int((time.time() - t0) * 1000),
                                     note=f"400 max_tokens overflow ({_old_mt or 'auto'} -> {_new_mt}), retrying once on {tgt['name']}",
                                     ip=client_ip, model=current_model_log, endpoint=tgt["name"])
                                attempted_pids = prev_attempted
                                key_attempts = max(0, key_attempts - 1)
                                consecutive_5xx = 0
                                continue
                            # STOP-ON-FATAL (raw relay path): a size refusal is this
                            # provider's final verdict on these bytes  -  no other proxy
                            # or key of the same provider can change it. Break to the
                            # NEXT target instead of burning this one's budget.
                            _fatal = _request_fatal(r.status_code, body_peek, tgt)
                            if _fatal:
                                _log(method=request.method, path=path, status=r.status_code,
                                     proxy=used_url, attempts=attempts, stream=1,
                                     redactions=redactions,
                                     ms=int((time.time() - t0) * 1000),
                                     note=f"size refusal \u2014 skipping this endpoint's retries ({_fatal}): {_clip(body_peek)}",
                                     ip=client_ip, model=current_model_log,
                                     endpoint=tgt["name"], detail=body_peek[:1500])
                                detail = f"{tgt['name']} {r.status_code} size refusal"
                                break
                            if _should_rotate_key(tgt, refusal, tried=tried_keys):
                                active_key, key_error = _select_key(
                                    attempt_target, ep_keys, failed=active_key, refusal=refusal, tried=tried_keys)
                                if active_key is None:
                                    detail = key_error
                                    break
                                theaders = _target_headers(request, tgt, active_key)
                                _log(method=request.method, path=path, status=r.status_code, proxy=used_url,
                                     attempts=attempts, stream=1, redactions=redactions,
                                     ms=int((time.time() - t0) * 1000),
                                     note="Upstream key refused, trying next available key",
                                     ip=client_ip, model=current_model_log, endpoint=tgt["name"])
                                attempted_pids = set()
                                failed_stream_exits.clear()
                                key_attempts = 0
                                consecutive_5xx = 0
                                continue
                            detail = f"{tgt['name']} {r.status_code}"
                            break
                        monitor = SSEMonitor(_up_kind, _log_secrets,
                                             key_refusal=lambda obj, event: _key_error_object(tgt, obj, event))
                        if "text/event-stream" not in r.headers.get("content-type", "").lower():
                            raw = await r.aread()
                            try:
                                obj = json.loads(raw)
                            except (ValueError, TypeError):
                                raise UpstreamStreamError("non-json-2xx: no model response",
                                    sanitize_log_text(raw.decode("utf-8", "replace"), _log_secrets)) from None
                            monitor.observe_json(obj)
                            if local_hindi:
                                hinglish.transform_object(obj, _up_kind)
                            monitor.finish()
                            obj = redact_json(obj, _log_secrets)
                            for frame in _emit_assembled_as_sse(obj, tgt_mode=_up_kind, client_dialect=kind, model=current_model_log):
                                forwarded = True
                                yield frame
                        else:
                            # Commit a complete attempt, preserving native Responses
                            # IDs, sequence numbers, tool calls and raw SSE frames.
                            _tr = (translate.stream_translator(_up_kind, kind, model=current_model_log)
                                   if _up_kind != kind else None)
                            if _up_kind != kind and _tr is None:
                                raise RuntimeError(f"missing stream translator {_up_kind}->{kind}")
                            _buf = b""
                            ping_interval = float(s.get("keepalive_ping_interval", "10") or 10)
                            transform = (lambda spool: hinglish.transform_sse(spool, _up_kind)) if local_hindi else None
                            async for committed, chunk in buffer_sse(r, monitor, ping_interval, db.DATA_DIR, transform):
                                if not committed:
                                    yield chunk
                                    continue
                                if _tr is None:
                                    forwarded = True
                                    yield chunk
                                    continue
                                _buf += chunk
                                _frames, _buf = translate.iter_sse_frames(_buf)
                                for _ev, _data in _frames:
                                    for _out in _tr.feed(_ev, _data):
                                        forwarded = True
                                        yield _out
                            if _buf.strip():
                                _frames, _ = translate.iter_sse_frames(_buf + b"\n\n")
                                for _ev, _data in _frames:
                                    for _out in _tr.feed(_ev, _data):
                                        forwarded = True
                                        yield _out
                            if _tr is not None:
                                for _out in _tr.finalize():
                                    forwarded = True
                                    yield _out
                        await r.aclose(); await client.aclose()
                        _record_response(tgt, attempts, r.status_code, monitor.snippet)
                        _mark_used_good(candidates, used_url, int((time.time() - t0) * 1000))
                        _log(method=request.method, path=path, status=200, proxy=used_url,
                                   attempts=attempts, stream=1, redactions=redactions,
                                   ms=int((time.time() - t0) * 1000),
                                   note=("ok(relay)" if _up_kind == kind
                                         else f"ok(translated {_up_kind}->{kind})"),
                                   ip=client_ip, model=current_model_log, endpoint=tgt["name"],
                                   **_usage_log_fields(monitor=monitor), final=True)
                        return
                    except UpstreamStreamError as exc:
                        # The SSE buffer masks read exceptions in its public error.
                        transport_error = exc.__context__
                        _ensure_progress(candidates, attempted_pids, pids_before)
                        detail = exc.reason
                        _record_response(tgt, attempts, 200, exc.snippet)
                        _log(method=request.method, path=path, status=502, proxy=used_url,
                             attempts=attempts, stream=1, redactions=redactions,
                             ms=int((time.time() - t0) * 1000),
                             note="upstream stream rejected: " + detail,
                             ip=client_ip, model=current_model_log, endpoint=tgt["name"],
                             detail=exc.snippet)
                        failure_text = "502 " + detail + " " + exc.snippet
                        if monitor is not None and monitor.key_refused:
                            active_key, key_error = _select_key(
                                attempt_target, ep_keys, failed=active_key, refusal=monitor.key_refused, tried=tried_keys)
                            if active_key is None:
                                detail = key_error
                                break
                            theaders = _target_headers(request, tgt, active_key)
                            _log(method=request.method, path=path, status=502, proxy=used_url,
                                 attempts=attempts, stream=1, redactions=redactions,
                                 ms=int((time.time() - t0) * 1000),
                                 note="Upstream key refused, trying next available key",
                                 ip=client_ip, model=current_model_log, endpoint=tgt["name"])
                            attempted_pids = set()
                            failed_stream_exits.clear()
                            key_attempts = 0
                            consecutive_5xx = 0
                            continue
                        _note_endpoint_reject(tgt, failure_text)
                        if detail.startswith(("in-stream error", "empty-stream")):
                            break
                        _mark_used_bad(candidates, used_url, detail)
                        failed_stream_exits.add(used_url)
                        if len(failed_stream_exits) >= 2 and _fx("fx_stream_fault_is_endpoint", tgt):
                            break
                        continue
                    except Exception as e:
                        transport_error = e
                        try:
                            if client is not None:
                                await client.aclose()
                        except Exception: pass
                        _ensure_progress(candidates, attempted_pids, pids_before)
                        if r is None:
                            used_url = _race_used(candidates, hedge_id, attempted_pids)
                        detail = f"{type(e).__name__} via {used_url}"
                        if forwarded:
                            _log(method=request.method, path=path, status=502, proxy=used_url,
                                 attempts=attempts, stream=1, redactions=redactions,
                                 ms=int((time.time() - t0) * 1000),
                                 note="stream delivery failed after validation", detail=type(e).__name__,
                                 ip=client_ip, model=current_model_log, endpoint=tgt["name"], final=True)
                            return
                        _mark_used_bad(candidates, used_url, type(e).__name__)
                        # Carries the actual exception text into the `detail` column. It is
                        # passed as a keyword only, never folded into `detail` above, because
                        # that string is keyword-matched for failover and a stray "501" in a
                        # repr once triggered a false provider switch (2026-09-02).
                        _log(method=request.method, path=path, status=502, proxy=used_url, attempts=attempts, stream=1, redactions=redactions, ms=int((time.time() - t0) * 1000), note=f"retry failed: {detail}", detail=repr(e)[:400], ip=client_ip, model=current_model_log, endpoint=tgt["name"])
                        fail_kws = [k.strip() for k in tgt.get("failover_trigger_keywords", "500,501,502,503,504,524,RemoteProtocolError").split(",") if k.strip()]
                        # This arm is reached only from `except Exception`  -  i.e. the
                        # request never got an HTTP answer, so it is transport by
                        # definition. Counting it toward `failover_5xx_threshold`
                        # retired healthy providers after 2 unlucky proxies.
                        if _match_failover_detail(fail_kws, detail, tgt) and not _proxy_local(detail, tgt):
                            consecutive_5xx += 1
                            if consecutive_5xx >= int(db.get_setting("failover_5xx_threshold", "3")):
                                _log(method=request.method, path=path, status=503, proxy=used_url, attempts=attempts, stream=1, redactions=redactions, ms=int((time.time() - t0) * 1000), note=f"smart failover: {tgt['name']} returned 5xx {consecutive_5xx} times in a row", ip=client_ip, model=current_model_log, endpoint=tgt["name"])
                                detail = f"{tgt['name']} returned 5xx consecutively"
                                break
                        else:
                            consecutive_5xx = 0
                        if not _skip_backoff(detail):
                            await _retry_backoff(attempts)
                        continue
                    finally:
                        _note_webshare_outcome(candidates, used_url, r, transport_error,
                                               elapsed=time.time() - t0)
                        if r is not None:
                            try:
                                await r.aclose()
                            except Exception:
                                pass
                        if client is not None:
                            try:
                                await client.aclose()
                            except Exception:
                                pass
                        # Released last, and after the upstream connection is
                        # closed: the pacing gap then gives the single exit time
                        # to settle before the next queued stream opens on it.
                        # Never raises, so a client disconnect or cancellation
                        # cannot strand the queue.
                        await serial_queue.release_slot(serial_token, _serial_pacing())
            exhaustion = _fleet_key_exhaustion(eligible_targets)
            _log(method=request.method, path=path, status=429 if exhaustion else 503, proxy="", attempts=attempts,
                 stream=1, redactions=redactions, ms=int((time.time() - t0) * 1000),
                 note=f"all targets failed: {detail}", ip=client_ip,
                 model=current_model_log, endpoint="", detail=str(detail)[:1500], final=True,
                 api_key_preview=last_used_key_preview)
            # v3.0.6 spec 4: a named proxy-exhaustion failure is passed through
            # verbatim, not wrapped in "All upstream attempts failed.".
            stream_error = exhaustion or (
                PROXY_EXHAUSTED_MESSAGE if detail == PROXY_EXHAUSTED_MESSAGE
                else "All upstream attempts failed. " + sanitize_log_text(detail, _log_secrets))
            yield error_sse(kind, stream_error,
                            error_code="rate_limit_error" if exhaustion else None)

        async def _relay_with_logging():
            try:
                async for chunk in gen_openai():
                    yield chunk
            finally:
                if not _logged_final["done"]:
                    _log(method=request.method, path=path, status=499, proxy="",
                         stream=1, redactions=redactions, ms=int((time.time() - t0) * 1000),
                         note="client disconnected during streaming relay", ip=client_ip,
                         model=req_model, endpoint="", final=True,
                         api_key_preview=last_used_key_preview)

        return StreamingResponse(_relay_with_logging(), media_type="text/event-stream")

    # ---------- client wants NON-STREAM: stream upstream, assemble, return JSON ----------
    async def _execute_non_stream():
        nonlocal attempt_key_preview
        attempts = 0
        detail = ""
        last = None  # (status, content type, payload, target name, exit, key preview)
        last_quota_refusal = None
        current_model_log = req_model
        for tgt in targets:
            current_model_log = tgt.get("model_override") or req_model
            ep_streaming = _fx("fx_upstream_streaming", tgt, default="1")
            up_body = _mutate_body(body, want_stream=ep_streaming, model_override=tgt.get("model_override"), tgt=tgt)
            # Speak the endpoint's dialect (see FORMAT TRANSLATION above). `tgt_kind`
            # below is what the UPSTREAM speaks, which is exactly what the assembler
            # and the completeness guard need; the answer is translated back to the
            # client's dialect at the return site.
            try:
                up_body, _xl, _lang_xl = await _prepare_request(
                    up_body, kind, tgt, log=_translator_log)
            except (language_translate.LanguageTranslationError, ValueError) as exc:
                _log(method=request.method, path=path, status=503, proxy="",
                     attempts=attempts, stream=0, redactions=redactions,
                     ms=int((time.time() - t0) * 1000),
                     note="required preprocessing translation failed; original request blocked; upstream_contacted=false",
                     ip=client_ip, model=current_model_log,
                     endpoint=tgt["name"], detail=str(exc), final=True)
                return _translation_error_response(exc)
            tgt_kind = _tgt_kind(tgt)
            # Once the body is in the endpoint's dialect, route it to that
            # dialect's endpoint as well. Passing the original client path here was
            # the old Responses failure: translated chat body still POSTed to
            # /v1/responses (or vice versa).
            _dialect_path = {"anthropic": "v1/messages",
                             "openai": "v1/chat/completions",
                             "responses": "v1/responses",
                             "gemini": "v1beta/models"}[tgt_kind]
            url = _target_url(tgt["base"], _dialect_path,
                              translate.mode_of_dialect(tgt_kind),
                              model=_native_model or tgt.get("model_override") or current_model_log,
                              stream=False)
            upstream_rejected = False
            attempted_pids = set()
            consecutive_5xx = 0
            # Keys for this provider, primary first. A quota refusal rotates to the next one
            # (same URL, same proxy chain) instead of giving up on the provider.
            ep_keys = tgt.get("keys") or [tgt.get("key", "")]
            tried_keys = set()
            active_key, key_error = _select_key(tgt, ep_keys)
            if active_key is None:
                detail = key_error
                continue
            theaders = _target_headers(request, tgt, active_key)
            max_tokens_retried = False
            key_attempts = 0
            while key_attempts < max_retries:
                key_attempts += 1
                prev_attempted = set(attempted_pids)
                concurrency = int(db.get_setting("hedging_concurrency", "3"))
                candidates = await _route_candidates(
                    tgt, attempted_pids, concurrency, attempt_idx=attempts,
                    api_key=active_key, route_state=_webshare_route_state)
                if not candidates:
                    detail = _route_unavailable_detail(tgt, detail)
                    break
                p = candidates[0]
                pids_before = len(attempted_pids)
                attempts += 1
                attempt_key_preview = ""
                attempt_target = _key_attempt_target(tgt)
                # Single-Exit Safe Mode: serialise every upstream exchange on an
                # endpoint that opted in. Queue wait happens before the request
                # is sent, so it never counts against the upstream timeout.
                serial_token = await serial_queue.acquire_slot(tgt, _serial_pacing())
                try:
                    res = await _consume_assemble(candidates, url, theaders, up_body, timeout,
                                                  tgt_kind, attempted_pids, tgt,
                                                  on_attempt=lambda: record_attempt(active_key))
                finally:
                    await serial_queue.release_slot(serial_token, _serial_pacing())
                _ensure_progress(candidates, attempted_pids, pids_before)
                # The proxy that actually carried the request  -  with hedging this is the
                # race winner, not necessarily candidates[0]. Logs used to name the wrong
                # exit IP for every hedged attempt.
                used_url = res[-1] or p["url"]
                if res[0] == "respond":
                    _, status, ct, payload, *verdict, _u = res
                    if 200 <= status < 300:
                        # Back into the client's dialect. Only a successful, assembled
                        # JSON body is translated  -  an upstream ERROR body is the
                        # upstream's own words and must reach the log/client unaltered.
                        _note = "ok(assembled)"
                        if _xl and ct.split(";", 1)[0].strip() == "application/json":
                            try:
                                _obj = json.loads(payload)
                                _obj = _xlate_object(_obj, kind, tgt)
                                payload = json.dumps(_obj, ensure_ascii=False).encode("utf-8")
                                _note = f"ok(assembled, translated {tgt_kind}->{kind})"
                            except Exception as exc:
                                _log(method=request.method, path=path, status=502, proxy=used_url,
                                     attempts=attempts, stream=0, redactions=redactions,
                                     ms=int((time.time() - t0) * 1000),
                                     note="response format translation failed; malformed success blocked",
                                     ip=client_ip, model=current_model_log, endpoint=tgt["name"],
                                     detail=str(exc)[:1500], final=True)
                                return _err("Upstream response could not be translated safely.", 502)
                        if _fx("fx_translate_language", tgt, default="0") and ct.split(";", 1)[0].strip() == "application/json":
                            payload, _ = hinglish.transform_body(payload, kind)
                        _log(method=request.method, path=path, status=status, proxy=used_url,
                                   attempts=attempts, stream=0, redactions=redactions,
                                   ms=int((time.time() - t0) * 1000), note=_note,
                                   ip=client_ip, model=current_model_log, endpoint=tgt["name"],
                                   **_usage_log_fields(obj=_json_or_none(payload)), final=True)
                        clean = redact_response_bytes(payload, _log_secrets)
                        return Response(content=clean, status_code=status, media_type=ct)
                    # Upstream refused (4xx). Before abandoning the provider, see whether
                    # this refusal is one a DIFFERENT KEY could satisfy  -  a quota/credit
                    # error is per-key, so rotating is the whole point of extra_keys.
                    err_full = payload.decode('utf-8', 'replace') if isinstance(payload, bytes) else str(payload)
                    err_text = _clip(sanitize_log_text(err_full, _log_secrets))
                    if not max_tokens_retried and status == 400 and (clamped := _maybe_clamp_max_tokens_on_400(up_body, tgt_kind, status, err_full, tgt)):
                        up_body, _old_mt, _new_mt = clamped
                        max_tokens_retried = True
                        _log(method=request.method, path=path, status=status, proxy=used_url,
                             attempts=attempts, stream=0, redactions=redactions,
                             ms=int((time.time() - t0) * 1000),
                             note=f"400 max_tokens overflow ({_old_mt or 'auto'} -> {_new_mt}), retrying once on {tgt['name']}",
                             ip=client_ip, model=current_model_log, endpoint=tgt["name"])
                        attempted_pids = prev_attempted
                        key_attempts = max(0, key_attempts - 1)
                        consecutive_5xx = 0
                        continue
                    # STOP-ON-FATAL (non-stream path): a size refusal is this provider's
                    # final verdict on these bytes, so stop burning its keys and proxies.
                    # Failover to the NEXT provider still happens (see _request_fatal  -
                    # tokenizers differ), it just no longer costs 4 wasted proxy rounds.
                    _fatal = _request_fatal(status, err_full, tgt)
                    if _fatal:
                        _log(method=request.method, path=path, status=status, proxy=used_url,
                             attempts=attempts, stream=0, redactions=redactions,
                             ms=int((time.time() - t0) * 1000),
                             note=f"size refusal \u2014 skipping this endpoint's retries ({_fatal}): {err_text}",
                             ip=client_ip, model=current_model_log, endpoint=tgt["name"],
                             detail=sanitize_log_text(err_full, _log_secrets)[:1500])
                        last = (status, ct, payload, tgt["name"], used_url, attempt_key_preview)
                        upstream_rejected = True
                        break
                    refusal = verdict[0] if verdict else f"{status} {err_full}"
                    if (refusal if verdict else _should_rotate_key(tgt, refusal, tried=tried_keys)):
                        active_key, key_error = _select_key(
                            attempt_target, ep_keys, failed=active_key, refusal=refusal, tried=tried_keys)
                        if active_key is None:
                            detail = key_error
                            if ct.split(";", 1)[0].strip().lower() not in ("application/json", "text/plain"):
                                ct = "application/json"
                                payload = b'{"error":{"type":"api_error","message":"Upstream rejected the request."}}'
                            rejected = (status, ct, payload, tgt["name"], used_url, attempt_key_preview)
                            if _exhausted_result(detail):
                                last_quota_refusal = rejected
                            else:
                                last = rejected
                            upstream_rejected = True
                            break
                        theaders = _target_headers(request, tgt, active_key)
                        _log(method=request.method, path=path, status=status, proxy=used_url,
                             attempts=attempts, stream=0, redactions=redactions,
                             ms=int((time.time() - t0) * 1000),
                             note="Upstream key refused, trying next available key",
                             ip=client_ip, model=current_model_log, endpoint=tgt["name"])
                        # A fresh key deserves a fresh proxy budget; the exit IP was fine.
                        attempted_pids = set()
                        key_attempts = 0
                        consecutive_5xx = 0
                        continue
                    _log(method=request.method, path=path, status=status, proxy=used_url,
                         attempts=attempts, stream=0, redactions=redactions,
                         ms=int((time.time() - t0) * 1000), note=f"upstream rejected: {err_text}",
                         ip=client_ip, model=current_model_log, endpoint=tgt["name"])
                    _note_endpoint_reject(tgt, err_full)
                    last = (status, ct, payload, tgt["name"], used_url, attempt_key_preview)
                    upstream_rejected = True
                    break
                detail = res[1]

                proxy_kws = [k.strip() for k in tgt.get("failover_trigger_keywords", "500,501,502,503,504,524,401,403,unauthorized").split(",") if k.strip()]
                ep_kws = [k.strip() for k in tgt.get("endpoint_failover_keywords", "Thinking,model_not_found,invalid_api_key,new_api_error,\u9884\u6263").split(",") if k.strip()]

                _log(method=request.method, path=path, status=502, proxy=used_url,
                           attempts=attempts, stream=0, redactions=redactions,
                           ms=int((time.time() - t0) * 1000), note=f"retry failed: {detail}",
                           ip=client_ip, model=current_model_log, endpoint=tgt["name"])

                if _match_failover_detail(ep_kws, detail, tgt):
                    payload = json.dumps({"error": {"type": "api_error", "message": f"Endpoint {tgt['name']} triggered endpoint failover."}}).encode()
                    last = (503, "application/json", payload, tgt["name"], used_url, attempt_key_preview)
                    upstream_rejected = True
                    break
                elif _match_failover_detail(proxy_kws, detail, tgt) or _proxy_local(detail, tgt):
                    # Transport fault  -  rotate the exit IP, don't blame the provider.
                    pass
                else:
                    consecutive_5xx += 1
                    if consecutive_5xx >= int(db.get_setting("failover_5xx_threshold", "3")):
                        payload = json.dumps({"error": {"type": "api_error", "message": f"Endpoint {tgt['name']} failed consecutively."}}).encode()
                        last = (503, "application/json", payload, tgt["name"], used_url, attempt_key_preview)
                        upstream_rejected = True
                        break

                if not _skip_backoff(detail):
                    await _retry_backoff(attempts)
            if not upstream_rejected:
                detail = detail or f"all proxies failed for {tgt['name']}"
        # all targets exhausted
        exhaustion = _fleet_key_exhaustion(eligible_targets)
        last = last or last_quota_refusal
        if last and not exhaustion:
            status, ct, payload, tname, purl, rejected_key_preview = last
            _log(method=request.method, path=path, status=status, proxy=purl,
                       attempts=attempts, stream=0, redactions=redactions,
                       ms=int((time.time() - t0) * 1000), note=f"all targets rejected (last: {tname} {status})",
                       ip=client_ip, model=current_model_log, endpoint=tname,
                       detail=sanitize_log_text(payload.decode("utf-8", "replace"), _log_secrets)[:1500], final=True,
                       api_key_preview=rejected_key_preview)
            clean = redact_response_bytes(payload, _log_secrets)
            return Response(content=clean, status_code=status, media_type=ct)
        _log(method=request.method, path=path, status=429 if exhaustion else 503, proxy="", attempts=attempts,
                   stream=0, redactions=redactions, ms=int((time.time() - t0) * 1000),
                   note=f"all targets failed: {detail}",
                   ip=client_ip, model=current_model_log, endpoint="", detail=str(detail)[:1500], final=True,
                   api_key_preview=last_used_key_preview)
        if exhaustion:
            return _err(exhaustion, 429, "rate_limit_error")
        if detail == PROXY_EXHAUSTED_MESSAGE:
            # v3.0.6 spec 4: explicit, unmissable proxy-unavailable response.
            return _err(PROXY_EXHAUSTED_MESSAGE, 503, "proxy_unavailable")
        return _err(f"All proxies failed. {sanitize_log_text(detail, _log_secrets)}", 503)

    return await _execute_non_stream()
