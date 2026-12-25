"""FastAPI app: dashboard + admin API + the Anthropic passthrough proxy."""
import os
import time
import re
import json
import urllib.parse
import asyncio
import logging
import hmac
from fastapi import FastAPI, Request, Header, HTTPException
from fastapi.responses import HTMLResponse, FileResponse, JSONResponse
from . import db, proxy_pool, forwarder, agent, github_fetcher, hedger, webshare, admin_cache
from .proxy_urls import ProxyConfigurationError, is_webshare_proxy, validate_custom_proxies, validate_proxy_url

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
STATIC = os.path.join(BASE, "static")
log = logging.getLogger("gateway")

app = FastAPI(title="AI Gateway", docs_url=None, redoc_url=None)


@app.middleware("http")
async def _admin_write_invalidates_cache(request: Request, call_next):
    """Any mutating admin call drops the cached reads, so saves appear immediately."""
    response = await call_next(request)
    if request.method not in ("GET", "HEAD", "OPTIONS") and \
            request.url.path.startswith("/admin"):
        admin_cache.invalidate()
    return response


async def _auto_health_loop():
    """Check all enabled proxies every hour, update status/latency automatically."""
    while True:
        await asyncio.sleep(3600)
        try:
            proxies = db.list_proxies()
            endpoint = db.get_setting("endpoint", "https://agentrouter.org")
            for p in proxies:
                if not p.get("enabled") or is_webshare_proxy(p):
                    continue
                try:
                    res = await proxy_pool.health_check(p["url"], endpoint)
                    db.update_proxy(p["id"], ordinary_only=True, status=res["status"],
                                    exit_ip=res.get("exit_ip", ""),
                                    latency_ms=res.get("latency_ms", 0),
                                    last_checked=time.time(),
                                    note=res.get("detail", ""))
                except Exception:
                    pass
            log.info("auto health check done: %d proxies scanned", len(proxies))
            # Hard-delete proxies that have been soft-disabled for 24+ hours
            proxy_pool.cleanup_dead_proxies()
        except Exception as exc:
            log.warning("auto health check error: %s", type(exc).__name__)


_background_tasks = set()

@app.on_event("startup")
async def _startup():
    t1 = asyncio.create_task(_auto_health_loop())
    t2 = asyncio.create_task(proxy_pool.hot_pool_loop())
    t4 = asyncio.create_task(proxy_pool.background_proxy_checker_loop())
    t5 = asyncio.create_task(proxy_pool.background_cleanup_loop())
    asyncio.create_task(hedger.start_server())
    t3 = asyncio.create_task(github_fetcher.auto_fetch_loop())
    _background_tasks.update([t1, t2, t3])

# warm the DB / defaults at import
db.conn()

_PROXY_RE = re.compile(r"^(?:(?:https?|socks[45]h?)://)?(?:[^:@/\s]+:[^@/\s]+@)?[^:@/\s]+:\d+$")

_SCHEME = {"http": "http", "https": "https", "socks5": "socks5", "socks4": "socks4"}


def _admin_env_password():
    """ADMIN_PASSWORD from the environment, or '' when the DB digest is authoritative."""
    return (os.environ.get("ADMIN_PASSWORD") or "").strip()


def _admin_password_ok(supplied):
    """Timing-safe check against the env var (preferred), the digest, or a legacy row.

    The env var wins because that is how a host configures this now. The digest is
    what the settings table holds. A plaintext ``admin_password`` row is only ever
    present on an install that predates the digest (or a test that sets it), so it
    is still honoured for compatibility -- the new code never writes one.
    """
    supplied = str(supplied or "")
    if not supplied:
        return False
    env_pw = _admin_env_password()
    if env_pw:
        return hmac.compare_digest(supplied.encode(), env_pw.encode())
    digest = db.admin_password_digest()
    if digest and hmac.compare_digest(db._hash_password(supplied).encode(), digest.encode()):
        return True
    legacy = str(db.get_setting("admin_password", "") or "")
    return bool(legacy) and hmac.compare_digest(supplied.encode(), legacy.encode())


def _require_admin(token):
    if not _admin_password_ok(token):
        raise HTTPException(status_code=401, detail="bad admin token")


def _mask_secret(val):
    """Redact a secret to '\u2022\u2022\u2022\u2022'+last4 so the dashboard can still identify it
    without ever receiving the full value. Empty stays empty."""
    val = "" if val is None else str(val)
    if not val:
        return ""
    return "\u2022" * max(4, len(val) - 4) + (val[-4:] if len(val) > 4 else "")


# Settings keys that hold raw secrets and must never leave the process.
_SECRET_SETTING_KEYS = {"gateway_key", "upstream_key", "admin_password",
                        # digest only, but still never shipped to a browser
                        "admin_password_sha256",
                        "webshare_api_key", "webshare_pool_cache",
                        # holds the embedded-agent custom-brain api_key in cleartext;
                        # a masked view is shipped separately under `agent_brain`.
                        "agent_brain_json"}


def _sanitize_state_settings(s):
    """Copy of the settings dict with every secret stripped/redacted."""
    return {k: v for k, v in s.items() if k not in _SECRET_SETTING_KEYS}


def _sanitize_endpoint(ep):
    """Redact per-endpoint API/proxy-provider keys and the extra_keys list."""
    ep = dict(ep)
    # The dashboard echoes this back on every key-mutating call so the backend can
    # reject a save built from a stale view. Ship it explicitly: a response without
    # it made the client post `key_revision: undefined` (dropped by JSON), which the
    # admin routes answer with 400 "A saved key revision is required".
    try:
        ep["key_revision"] = int(ep.get("key_revision") or 0)
    except (TypeError, ValueError):
        ep["key_revision"] = 0
    if "api_key" in ep:
        ep["api_key"] = _mask_secret(ep.get("api_key"))
    if "scrape_do_token" in ep:
        ep["scrape_do_token"] = _mask_secret(ep.get("scrape_do_token"))
    if "webshare_api_key" in ep:
        ep["webshare_api_key"] = _mask_secret(ep.get("webshare_api_key"))
    # Per-endpoint temperature/top_p switch. Ship three fields so the dashboard never
    # has to guess: `forward_sampling` (0/1/None = follow the model default),
    # `_effective` (what the request path will actually do now) and `_default`
    # (true when no explicit choice has been saved yet).
    try:
        raw_fs = ep.get("forward_sampling")
        ep["forward_sampling"] = (None if raw_fs is None or str(raw_fs).strip() == ""
                                  else int(raw_fs))
    except (TypeError, ValueError):
        ep["forward_sampling"] = None
    ep["forward_sampling_default"] = ep["forward_sampling"] is None
    try:
        ep["forward_sampling_effective"] = (
            1 if forwarder._forward_sampling(ep, ep.get("model_override") or "") else 0)
    except Exception:
        ep["forward_sampling_effective"] = 1
    try:
        ep["max_output_tokens"] = db._normalize_max_output_tokens(ep.get("max_output_tokens"))
    except ValueError:
        ep["max_output_tokens"] = None
    if "extra_keys" in ep:
        raw = ep.get("extra_keys") or "[]"
        try:
            keys = json.loads(raw)
            if isinstance(keys, list):
                ep["extra_keys"] = json.dumps(
                    [_mask_secret(k) for k in keys])
        except (ValueError, TypeError):
            ep["extra_keys"] = "[]"
    return ep


def _sanitize_api_key(k):
    """Client api_keys (the ``mugen_`` keys THIS gateway issues to the operator's
    own apps): both ``key`` and ``name`` carry the full secret here.

    These are the operator's OWN client keys, surfaced only on the admin-gated
    dashboard Keys tab \u2014 the exact same private audience that created them. Per the
    operator's explicit request they are shown in FULL (not ``\u2022\u2022\u2022\u2022last4``) so the
    whole ``mugen_`` value can be read and copied straight from the Keys tab.
    This deliberately does NOT touch the upstream provider/endpoint key path \u2014 those
    stay masked via _sanitize_endpoint() and are only unmasked through the
    admin-gated, per-endpoint /admin/endpoint/key reveal route."""
    return dict(k)


# Prefix that _mask_secret() puts in front of a redacted value. A real secret
# can never start with four U+2022 bullets, so a submitted value beginning with
# this is the UI echoing the masked view back  -  it must NOT overwrite the stored
# secret. (The dashboard loads `` last4`` into the key field and posts it back
# unchanged on save; without this guard an unrelated edit destroys the API key.)
_MASK_PREFIX = "\u2022\u2022\u2022\u2022"


def _is_masked(val) -> bool:
    return isinstance(val, str) and val.startswith(_MASK_PREFIX)


def _keep_secret_if_masked(payload: dict, stored: str, field: str = "api_key") -> None:
    """Drop ``field`` from ``payload`` when it is the mask echo (preserve stored).

    A genuinely new key or an explicit clear ("") is passed through untouched.
    """
    if field in payload and _is_masked(payload.get(field)):
        payload.pop(field, None)


def _unmask_extra_keys(payload: dict, stored_extra: str) -> None:
    """Restore saved keys by row index, or by matching masks for legacy clients."""
    indices = payload.pop("extra_key_indices", None)
    if "extra_keys" not in payload:
        return
    try:
        submitted = json.loads(payload.get("extra_keys") or "[]")
        stored = json.loads(stored_extra or "[]")
    except (ValueError, TypeError):
        payload.pop("extra_keys", None)
        return
    if not isinstance(submitted, list):
        payload.pop("extra_keys", None)
        return
    stored = stored if isinstance(stored, list) else []
    by_mask = {}
    by_suffix = {}
    for real in stored:
        if isinstance(real, str) and real:
            by_mask.setdefault(_mask_secret(real), []).append(real)
            by_suffix.setdefault(real[-4:] if len(real) > 4 else "", []).append(real)
    out = []
    for i, entry in enumerate(submitted):
        if _is_masked(entry):
            if indices is not None:
                index = indices[i] if isinstance(indices, list) and i < len(indices) else None
                if type(index) is not int or not 0 <= index < len(stored) or _mask_secret(stored[index]) != entry:
                    raise HTTPException(409, "Saved API keys changed. Reopen Endpoint Settings and try again.")
                out.append(stored[index])
            else:
                suffix = entry.lstrip("\u2022")
                matches = (by_suffix.get(suffix) if len(entry) - len(suffix) == len(_MASK_PREFIX)
                           else by_mask.get(entry))
                if matches:
                    if any(key != matches[0] for key in matches):
                        raise HTTPException(409, "Several saved keys share this mask. Reopen Endpoint Settings and try again.")
                    out.append(matches[0])
        elif isinstance(entry, str) and entry:
            out.append(entry)
    payload["extra_keys"] = json.dumps(out)


# ---- in-memory per-IP login rate limiter (in-process, best-effort) ----
_LOGIN_MAX_FAILS = 5          # lock out after this many consecutive failures
_LOGIN_LOCKOUT_SECONDS = 300  # ...for this long
_login_fails = {}             # ip -> [fail_count, first_fail_ts]


def _login_locked(ip):
    """True if this IP is currently locked out. Expired windows self-reset."""
    rec = _login_fails.get(ip)
    if not rec:
        return False
    count, first_ts = rec
    if count >= _LOGIN_MAX_FAILS:
        if (time.time() - first_ts) < _LOGIN_LOCKOUT_SECONDS:
            return True
        _login_fails.pop(ip, None)  # window elapsed, forgive
    return False


def _login_note_fail(ip):
    rec = _login_fails.get(ip)
    now = time.time()
    if not rec or (now - rec[1]) >= _LOGIN_LOCKOUT_SECONDS:
        _login_fails[ip] = [1, now]
    else:
        rec[0] += 1


def _login_note_success(ip):
    _login_fails.pop(ip, None)


def _need(payload, key):
    """Return payload[key] or raise a clean 400 instead of a raw KeyError 500."""
    if not isinstance(payload, dict) or key not in payload:
        raise HTTPException(status_code=400, detail=f"missing required field: {key}")
    return payload[key]


def _need_int(payload, key):
    """Return int(payload[key]) or a clean 400 (missing key or non-int value)."""
    val = _need(payload, key)
    try:
        return int(val)
    except (TypeError, ValueError):
        raise HTTPException(status_code=400, detail=f"field '{key}' must be an integer")


# Addresses no exit proxy can ever have: loopback, link-local, RFC1918 private
# ranges, the unspecified address, and port 0. The live pool had 0.0.0.0:80 sitting
# at status "ok", so it got raced on real requests and burned an attempt every time.
_UNROUTABLE_HOSTS = re.compile(
    r"^(?:0\.0\.0\.0|127\.\d+\.\d+\.\d+|localhost|169\.254\.\d+\.\d+"
    r"|10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+"
    r"|172\.(?:1[6-9]|2\d|3[01])\.\d+\.\d+"
    r"|\[?::1?\]?)$", re.I)


def is_routable_proxy(url):
    """False for proxies that can never reach the internet from this host."""
    try:
        pr = urllib.parse.urlparse(url if "://" in url else "http://" + url)
        host, port = pr.hostname or "", pr.port
    except Exception:
        return False
    if not host or _UNROUTABLE_HOSTS.match(host):
        return False
    if port is not None and not (0 < port < 65536):
        return False
    return True


def _normalize_proxy(line):
    """Accept the common proxy text formats and return a canonical proxy URL:
      1. IP:PORT                         -> http://IP:PORT
      2. scheme://[user:pass@]IP:PORT    -> unchanged
      3. user:pass@IP:PORT               -> http://user:pass@IP:PORT
      4. IP:PORT:user:pass               -> http://user:pass@IP:PORT
    Returns None for blanks/comments."""
    line = line.strip()
    if not line or line.startswith("#"):
        return None
    # already has a scheme -> leave as-is (covers format 2)
    if "://" in line:
        return line
    # already has credentials inline (format 3) -> just add scheme
    if "@" in line:
        return "http://" + line
    parts = line.split(":")
    # format 4: host:port:user:pass  -> reorder into user:pass@host:port
    if len(parts) == 4 and parts[1].isdigit():
        host, port, user, pw = parts
        return f"http://{user}:{pw}@{host}:{port}"
    # format 1: host:port
    return "http://" + line


def _build_proxy_url(ptype, host, port, user, pw):
    """Compose a proxy URL from structured fields. socks5 -> socks5h (remote DNS)."""
    scheme = _SCHEME.get((ptype or "http").lower(), "http")
    if scheme == "socks5":
        scheme = "socks5h"   # resolve DNS through the proxy
    auth = ""
    if user:
        auth = f"{user}:{pw}@" if pw else f"{user}@"
    return f"{scheme}://{auth}{host}:{port}"


# ---------------- dashboard ----------------
_NOCACHE = {"Cache-Control": "no-store, no-cache, must-revalidate",
            "Pragma": "no-cache", "Expires": "0"}


@app.get("/", response_class=HTMLResponse)
async def dashboard():
    # never let the browser cache the dashboard  -  stale HTML/JS was breaking login
    return FileResponse(os.path.join(STATIC, "dashboard.html"), headers=_NOCACHE)


@app.get("/health")
async def health():
    return {"ok": True}


# ---------------- admin API ----------------
@app.post("/admin/login")
async def login(payload: dict, request: Request):
    ip = request.client.host if request.client else "unknown"
    if _login_locked(ip):
        raise HTTPException(
            status_code=429,
            detail="too many failed attempts, try again later")
    supplied = payload.get("password", "") if isinstance(payload, dict) else ""
    # timing-safe compare against the env var (preferred) or the stored digest;
    # the plaintext password is no longer persisted in the settings table
    ok = bool(isinstance(supplied, str) and supplied.strip() and _admin_password_ok(supplied))
    if ok:
        _login_note_success(ip)
    else:
        _login_note_fail(ip)
    return {"ok": ok}


def _state_payload():
    """Build the dashboard snapshot. Runs off the event loop (see admin_cache)."""
    s = db.get_all_settings()
    # never ship any secret to the browser: strip gateway_key/upstream_key/
    # admin_password from settings, and redact every per-endpoint and client key.
    safe = _sanitize_state_settings(s)
    return {
        "settings": safe,
        # masked view of the persisted embedded-agent brain (api_key -> last-4 only)
        "agent_brain": agent.saved_brain_public(),
        "proxies": db.list_proxies(limit=200),
        "counts": db.proxy_counts(),
        "keywords": db.list_keywords(),
        "endpoints": [_sanitize_endpoint(e) for e in db.list_endpoints()],
        "api_keys": [_sanitize_api_key(k) for k in db.list_api_keys()],
        "stats": db.stats(),
        "usage": db.usage_stats(),
        "logs": db.recent_logs(80),
    }


@app.get("/admin/state")
async def state(x_admin_token: str = Header(default="")):
    _require_admin(x_admin_token)
    # Cached for a few seconds: the dashboard polls this on load and the payload is
    # ~69 KB. Any admin write clears it immediately (middleware above).
    return await admin_cache.get_or_build("state", 5.0, _state_payload)


@app.get("/admin/logs")
async def logs_feed(x_admin_token: str = Header(default=""),
                    after_id: int = 0, limit: int = 80):
    """Cheap live-log feed, polled every couple of seconds.

    /admin/state carries settings + endpoints + 200 proxies + stats, so the dashboard
    could only afford to call it every 12s \u2014 which meant a request finishing now
    showed up in the log view up to 12 seconds later. This returns just the new rows
    (plus fresh stats, which are cheap) so the live view can poll fast.
    """
    _require_admin(x_admin_token)
    limit = max(1, min(int(limit), 200))
    rows = db.recent_logs(limit=limit, after_id=int(after_id) or None)
    return {"logs": rows, "stats": db.stats(),
            "latest_id": rows[0]["id"] if rows else int(after_id)}


@app.get("/admin/log/{log_id}")
async def log_detail(log_id: int, x_admin_token: str = Header(default="")):
    """Return the stored log row, including its request body and masked key preview."""
    _require_admin(x_admin_token)
    row = db.log_detail(log_id)
    if not row:
        raise HTTPException(404, "no such log row")
    return row


@app.get("/admin/hotpool")
async def hotpool_status(x_admin_token: str = Header(default="")):
    _require_admin(x_admin_token)
    return await admin_cache.get_or_build("hotpool", 5.0,
                                          proxy_pool.get_hot_pool_status)


@app.get("/admin/proxies")
async def proxies_page(x_admin_token: str = Header(default=""),
                       q: str = "", status: str = "", limit: int = 25, offset: int = 0):
    """Paged/filtered proxy list. /admin/state only ships the first 200 rows, so the
    Proxies tab uses this to search and page across the full table."""
    _require_admin(x_admin_token)
    limit = max(1, min(int(limit), 500))
    offset = max(0, int(offset))
    q = str(q or "").strip()
    status = str(status or "").strip()

    def _build():
        res = db.search_proxies(q=q, limit=limit, offset=offset, status=status)
        res["counts"] = db.proxy_counts()
        res["limit"] = limit
        res["offset"] = offset
        return res

    return await admin_cache.get_or_build(
        f"proxies:{q}:{status}:{limit}:{offset}", 5.0, _build)


@app.post("/admin/settings")
async def upd_settings(payload: dict, x_admin_token: str = Header(default="")):
    _require_admin(x_admin_token)
    try:
        db.update_settings(payload)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from None
    return {"ok": True}


@app.post("/admin/proxy/add")
async def proxy_add(payload: dict, x_admin_token: str = Header(default="")):
    _require_admin(x_admin_token)
    # structured single add (type/host/port/user/pass) takes priority if host given
    host = (payload.get("host") or "").strip()
    if host:
        url = _build_proxy_url(payload.get("ptype", "http"), host,
                               str(payload.get("port", "")).strip(),
                               (payload.get("user") or "").strip(),
                               (payload.get("password") or "").strip())
        try:
            validate_proxy_url(url)
        except ProxyConfigurationError as exc:
            raise HTTPException(400, str(exc)) from None
        if not is_routable_proxy(url):
            raise HTTPException(400, "that address can never reach the internet "
                                     "(loopback/private/0.0.0.0)")
        added = db.add_proxy(url, ptype=(payload.get("ptype", "http") or "http").lower())
        return {"added": added, "url": url.split("@")[-1]}
    # bulk paste (one per line / comma)  -  type inferred from scheme
    raw = payload.get("text", "")
    urls = []
    skipped = 0
    for line in raw.replace(",", "\n").splitlines():
        u = _normalize_proxy(line)
        if not u:
            continue
        try:
            validate_proxy_url(u)
        except ProxyConfigurationError:
            continue
        # A pasted list routinely carries 0.0.0.0 / LAN addresses. Letting them in
        # means they get raced on real requests and burn an attempt each time.
        if not is_routable_proxy(u):
            skipped += 1
            continue
        urls.append(u)
    added = db.bulk_add(urls)
    return {"added": added, "parsed": len(urls), "skipped_unroutable": skipped}


# ---------------- endpoints (multi-provider failover) ----------------
def _validated_endpoint_fields(payload):
    fields = {}
    for field in ("use_webshare_proxy", "webshare_auto_switch_on_key_change",
                  "strip_cross_resource_responses_ids", "serial_queue_enabled",
                  "claude_mimicry", "codex_mimicry"):
        if field in payload:
            if payload[field] not in (True, False, 0, 1, "0", "1"):
                raise HTTPException(400, f"{field} must be boolean or 0/1")
            fields[field] = int(payload[field])
    if "user_agent_override" in payload:
        value = payload["user_agent_override"]
        if (not isinstance(value, str) or not value.isascii()
                or "\r" in value or "\n" in value):
            raise HTTPException(400, "User-Agent override must be an ASCII string")
        fields["user_agent_override"] = value
    if "forward_sampling" in payload:
        value = payload["forward_sampling"]
        if value is None or value == "":
            fields["forward_sampling"] = None
        elif value in (True, False, 0, 1, "0", "1"):
            fields["forward_sampling"] = int(value)
        else:
            raise HTTPException(400, "forward_sampling must be 0, 1 or null")
    if "max_output_tokens" in payload:
        try:
            fields["max_output_tokens"] = db._normalize_max_output_tokens(payload["max_output_tokens"])
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from None
    if "webshare_api_key" in payload:
        value = payload["webshare_api_key"] or ""
        if not isinstance(value, str) or not value.isascii():
            raise HTTPException(400, "Webshare API key must be an ASCII string")
        fields["webshare_api_key"] = value.strip()
    if "daily_key_reset_ist" in payload:
        value = payload["daily_key_reset_ist"]
        if not isinstance(value, str) or not re.fullmatch(r"(?:[01][0-9]|2[0-3]):[0-5][0-9]", value):
            raise HTTPException(400, "Daily key reset time must be HH:MM IST")
        fields["daily_key_reset_ist"] = value
    return fields


def _validated_proxy_fields(payload):
    """Proxy routing fields, shared by the add and edit endpoint dialogs.

    v3.0.6 spec 5: the New Endpoint dialog posts the same custom_proxies /
    proxy_priority / proxy_fallback values as the edit dialog, but endpoint_add
    only persisted the scalar switches, so a Direct choice (or any custom proxy
    ordering) made while creating an endpoint was silently dropped and the new
    endpoint came up with an empty route list. Validate the same way the edit
    path does and let the caller persist them.
    """
    fields = {}
    if "custom_proxies" in payload:
        try:
            fields["custom_proxies"] = validate_custom_proxies(payload["custom_proxies"])
        except ProxyConfigurationError as exc:
            raise HTTPException(400, str(exc)) from None
    if "proxy_priority" in payload:
        raw = payload["proxy_priority"]
        try:
            priority = json.loads(raw) if isinstance(raw, str) else raw
        except (TypeError, ValueError):
            raise HTTPException(400, "proxy_priority must be a JSON list") from None
        if not isinstance(priority, list):
            raise HTTPException(400, "proxy_priority must be a JSON list")
        for key in priority:
            if not isinstance(key, str):
                raise HTTPException(400, "proxy_priority entries must be strings")
            if key not in ("scrape.do", "webshare", "direct") and not re.fullmatch(r"custom_[0-9]+", key):
                raise HTTPException(400, f"Unknown proxy priority entry: {key}")
        fields["proxy_priority"] = json.dumps(priority)
    if "proxy_fallback" in payload:
        value = payload["proxy_fallback"]
        if value not in (True, False, 0, 1, "0", "1"):
            raise HTTPException(400, "proxy_fallback must be boolean or 0/1")
        fields["proxy_fallback"] = int(value)
    return fields


async def _import_endpoint_webshare(fields):
    try:
        await webshare.import_inventory(fields)
    except webshare.WebshareRoutingError as exc:
        raise HTTPException(502, str(exc)) from None


@app.post("/admin/endpoint/add")
async def endpoint_add(payload: dict, x_admin_token: str = Header(default="")):
    _require_admin(x_admin_token)
    url = (payload.get("url") or "").strip().rstrip("/")
    if not url.startswith("http"):
        raise HTTPException(400, "endpoint must be an http(s) URL")
    mode = payload.get("api_mode", "anthropic_messages")
    fields = _validated_endpoint_fields(payload)
    fields.update(_validated_proxy_fields(payload))
    _unmask_extra_keys(payload, "[]")
    if "extra_keys" in payload:
        fields["extra_keys"] = payload["extra_keys"]
    await _import_endpoint_webshare(fields)
    added, eid = db.add_endpoint(url, mode, payload.get("api_key", ""),
                                 payload.get("model_override", ""),
                                 name=(payload.get("name") or "").strip())
    if fields:
        db.update_endpoint(eid, **fields)
    return {"added": added, "id": eid}


@app.post("/admin/endpoint/update")
async def endpoint_update(payload: dict, x_admin_token: str = Header(default="")):
    _require_admin(x_admin_token)
    eid = _need(payload, "id")
    payload.pop("id", None)
    if "custom_proxies" in payload:
        try:
            payload["custom_proxies"] = validate_custom_proxies(payload["custom_proxies"])
        except ProxyConfigurationError as exc:
            raise HTTPException(400, str(exc)) from None
    # The dashboard loads api_key/extra_keys as their masked view (" last4")
    # and posts them back on every save. Never let a masked echo overwrite the
    # real stored secret  -  a save that only changed the model would otherwise
    # destroy the endpoint's API key.
    current = db.get_endpoint(eid)
    if not current:
        raise HTTPException(404, "Endpoint not found")
    if "extra_key_indices" in payload and "key_revision" not in payload:
        raise HTTPException(400, "A saved key revision is required")
    revision = payload.pop("key_revision", current["key_revision"])
    if type(revision) is not int or revision != current["key_revision"]:
        raise HTTPException(409, "Saved API keys changed. Reopen Endpoint Settings and try again.")
    _keep_secret_if_masked(payload, current.get("api_key", ""))
    _keep_secret_if_masked(payload, current.get("scrape_do_token", ""),
                           field="scrape_do_token")
    _keep_secret_if_masked(payload, current.get("webshare_api_key", ""),
                           field="webshare_api_key")
    _unmask_extra_keys(payload, current.get("extra_keys", ""))
    fields = _validated_endpoint_fields(payload)
    if "use_webshare_proxy" in fields or "webshare_api_key" in fields:
        await _import_endpoint_webshare(dict(current, **fields))
    payload.update(fields)
    try:
        db.update_endpoint(eid, key_revision=revision, **payload)
    except db.EndpointKeysChanged as exc:
        raise HTTPException(409, str(exc)) from None
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from None
    if any(k in payload for k in ("max_output_tokens", "model_override", "url", "api_mode")):
        forwarder.clear_endpoint_max_output_cap(eid)
    row = db.get_endpoint(eid)
    if not row:
        raise HTTPException(404, "Endpoint not found")
    await forwarder.reconcile_endpoint_keys(row, prefer_primary=row["api_key"] != current.get("api_key"),
                                           resolve_proxy=True)
    row = db.get_endpoint(eid)
    if not row:
        raise HTTPException(404, "Endpoint not found")
    return {"ok": True, "endpoint": _sanitize_endpoint(row)}


def _saved_endpoint_keys(row):
    primary = row.get("api_key") or db.get_setting("gateway_key", "")
    try:
        spares = json.loads(row.get("extra_keys") or "[]")
    except (ValueError, TypeError):
        spares = []
    return [primary] + ([str(key or "").strip() for key in spares] if isinstance(spares, list) else [])


def _endpoint_key_view(row):
    state, exhausted = db.endpoint_key_state(row["id"], time.time())
    saved_keys = _saved_endpoint_keys(row)
    hashes = [webshare.key_fingerprint(key) for key in saved_keys]
    eligible = [key_hash for key, key_hash in zip(saved_keys, hashes) if key] or hashes
    active = state.get("active_hash")
    if active not in eligible or active in exhausted:
        active = next((key_hash for key_hash in eligible if key_hash not in exhausted), None)
    return [{"active": key_hash == active and key_hash not in exhausted,
             "exhausted_until": exhausted.get(key_hash)}
            for key_hash in hashes]


@app.get("/admin/endpoint/{eid}/key-status")
async def endpoint_key_status(eid: int, x_admin_token: str = Header(default="")):
    _require_admin(x_admin_token)
    row = db.get_endpoint(eid)
    if not row:
        raise HTTPException(404, "Endpoint not found")
    keys = _saved_endpoint_keys(row)
    # v3.0.6 spec 1: the dashboard hides the rotation controls (rotation triggers,
    # daily key reset time, reset-all-keys, quota-only phrase fill) unless there is
    # somewhere to rotate TO. The flag rides here so the UI never has to guess from
    # a masked key list, and so the hiding rule is verifiable from the admin API.
    return {"keys": _endpoint_key_view(row), "key_revision": row["key_revision"],
            "key_count": len([key for key in keys if key]),
            "rotation_controls": len([key for key in keys if key]) > 1}


@app.post("/admin/endpoint/key-reset")
async def endpoint_key_reset(payload: dict, x_admin_token: str = Header(default="")):
    _require_admin(x_admin_token)
    eid = _need_int(payload, "id")
    row = db.get_endpoint(eid)
    if not row:
        raise HTTPException(404, "Endpoint not found")
    key_hash = None
    revision = payload.get("key_revision")
    if "key_revision" in payload and type(revision) is not int:
        raise HTTPException(400, "Invalid saved key revision")
    if "index" in payload:
        keys = _saved_endpoint_keys(row)
        index = payload["index"]
        if type(index) is not int or not 0 <= index < len(keys):
            raise HTTPException(400, "Invalid saved key index")
        if revision is None:
            raise HTTPException(400, "A saved key revision is required")
        key_hash = webshare.key_fingerprint(keys[index])
    try:
        db.reset_endpoint_keys(eid, key_hash, key_revision=revision)
    except db.EndpointKeysChanged as exc:
        raise HTTPException(409, str(exc)) from None
    row = db.get_endpoint(eid)
    await forwarder.reconcile_endpoint_keys(row)
    row = db.get_endpoint(eid) or row
    # Always echo the refreshed endpoint: the dashboard replaces its local row from
    # this object, and a response without it left the modal holding a stale
    # key_revision (next Save then answered 409 while the UI blamed "undefined id").
    return {"ok": True, "key_revision": row["key_revision"],
            "endpoint": _sanitize_endpoint(row)}


@app.post("/admin/endpoint/key-primary")
async def endpoint_key_primary(payload: dict, x_admin_token: str = Header(default="")):
    _require_admin(x_admin_token)
    eid = _need_int(payload, "id")
    index = payload.get("index")
    try:
        promoted = type(index) is int and db.promote_endpoint_key(eid, index, key_revision=payload.get("key_revision"))
    except db.EndpointKeysChanged as exc:
        raise HTTPException(409, str(exc)) from None
    if not promoted:
        raise HTTPException(400, "Invalid saved spare key")
    row = db.get_endpoint(eid)
    await forwarder.reconcile_endpoint_keys(row, prefer_primary=True, resolve_proxy=True)
    current = db.get_endpoint(eid)
    if not current:
        raise HTTPException(404, "Endpoint not found")
    return {"ok": True,
            "endpoint": _sanitize_endpoint(current),
            "keys_changed_again": current["key_revision"] != row["key_revision"]}


@app.post("/admin/endpoint/key")
async def endpoint_reveal_key(payload: dict, x_admin_token: str = Header(default="")):
    """On-demand reveal of ONE endpoint's real secrets, behind the admin gate.

    /admin/state masks every api_key to ``\u2022\u2022\u2022\u2022last4`` so the bulk dashboard load
    never carries secret material. The edit-dialog eye button ("click-to-show")
    therefore cannot read the real key from that blob \u2014 it calls THIS route, which
    returns the full key for the single endpoint the operator opened, and nothing
    else (never admin_password / gateway_key / agent_brain, never the whole set).

    Requires a valid admin token like every other /admin route; an unauthenticated
    call raises 401 and leaks nothing.
    """
    _require_admin(x_admin_token)
    eid = _need_int(payload, "id")
    row = db.get_endpoint(eid)
    if not row:
        raise HTTPException(404, "no such endpoint")
    if "key_revision" in payload and payload["key_revision"] != row["key_revision"]:
        raise HTTPException(409, "Saved API keys changed. Reopen Endpoint Settings and try again.")
    try:
        extra = json.loads(row.get("extra_keys") or "[]")
        if not isinstance(extra, list):
            extra = []
    except (ValueError, TypeError):
        extra = []
    return {
        "id": eid,
        "api_key": row.get("api_key") or "",
        "scrape_do_token": row.get("scrape_do_token") or "",
        "webshare_api_key": row.get("webshare_api_key") or "",
        "extra_keys": [str(k) for k in extra],
    }


@app.post("/admin/endpoint/delete")
async def endpoint_delete(payload: dict, x_admin_token: str = Header(default="")):
    _require_admin(x_admin_token)
    db.delete_endpoint(_need(payload, "id"))
    return {"ok": True}


# --- translation backends (2026-09-14): custom LLM translators ---
@app.get("/admin/translation/list")
async def translation_list(x_admin_token: str = Header(default="")):
    _require_admin(x_admin_token)
    rows = db.list_translation_endpoints()
    # never hand keys to the dashboard list view
    for r in rows:
        r["api_key"] = "\u2022\u2022\u2022\u2022" + (r.get("api_key") or "")[-4:] if r.get("api_key") else ""
    return {"ok": True, "backends": rows}


@app.post("/admin/translation/add")
async def translation_add(payload: dict, x_admin_token: str = Header(default="")):
    _require_admin(x_admin_token)
    added, tid = db.add_translation_endpoint(
        name=(payload.get("name") or "backend").strip(),
        kind="llm",
        url=(payload.get("url") or "").strip(),
        api_key=(payload.get("api_key") or "").strip(),
        model=(payload.get("model") or "").strip(),
        api_mode=payload.get("api_mode") or "chat_completions",
        system_prompt=(payload.get("system_prompt") or "").strip(),
        rpm=int(payload.get("rpm") or 0),
        chunk_chars=int(payload.get("chunk_chars") or 4000),
        max_output_tokens=int(payload.get("max_output_tokens") or 0),
        timeout_seconds=float(payload.get("timeout_seconds") or 120),
        custom_proxies=payload.get("custom_proxies") or "[]",
        proxy_priority=payload.get("proxy_priority") or "[]",
        proxy_fallback=int(payload.get("proxy_fallback") if payload.get("proxy_fallback") is not None else 1),
    )
    return {"ok": bool(added), "id": tid}


@app.post("/admin/translation/update")
async def translation_update(payload: dict, x_admin_token: str = Header(default="")):
    _require_admin(x_admin_token)
    tid = _need(payload, "id")
    payload.pop("id", None)
    # translation/list ships api_key masked (" last4"); don't let that echo
    # overwrite the stored key on an unrelated field edit.
    current = db.get_translation_endpoint(tid) or {}
    _keep_secret_if_masked(payload, current.get("api_key", ""))
    db.update_translation_endpoint(tid, **payload)
    return {"ok": True}


@app.post("/admin/translation/delete")
async def translation_delete(payload: dict, x_admin_token: str = Header(default="")):
    _require_admin(x_admin_token)
    db.delete_translation_endpoint(_need(payload, "id"))
    return {"ok": True}


@app.post("/admin/translation/test")
async def translation_test(payload: dict, x_admin_token: str = Header(default="")):
    """One REAL tiny translation through the backend \u2014 a green light here means
    the URL+key+model+format combo genuinely translates, not merely answers."""
    _require_admin(x_admin_token)
    from app import llm_translate
    row = db.get_translation_endpoint(_need_int(payload, "id"))
    if not row:
        return JSONResponse({"ok": False, "error": "backend not found"}, 404)
    tr = llm_translate.LLMTranslator(row)
    sample = payload.get("text") or "\u0928\u092e\u0938\u094d\u0924\u0947 \u0926\u0941\u0928\u093f\u092f\u093e, \u092f\u0939 \u0905\u0928\u0941\u0935\u093e\u0926 \u092a\u0930\u0940\u0915\u094d\u0937\u0923 \u0939\u0948"
    try:
        out = await tr(sample)
        return {"ok": True, "input": sample, "output": out}
    except Exception as exc:
        return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}




@app.post("/admin/endpoint/primary")
async def endpoint_primary(payload: dict, x_admin_token: str = Header(default="")):
    """Set one endpoint as primary (id=0 -> agentrouter/global endpoint setting)."""
    _require_admin(x_admin_token)
    db.set_primary_endpoint(int(payload.get("id", 0)))
    return {"ok": True}


@app.post("/admin/endpoint/reorder")
async def endpoint_reorder(payload: dict, x_admin_token: str = Header(default="")):
    """Persist the full endpoint try-order. Body: {"ids": [12, 11, 7, ...]}.

    ids[0] is tried first. The first enabled id also becomes primary so the
    dashboard's star can never disagree with the real routing order.
    """
    _require_admin(x_admin_token)
    ids = payload.get("ids")
    if not isinstance(ids, list) or not ids:
        raise HTTPException(400, "ids must be a non-empty list of endpoint ids")
    order = db.reorder_endpoints(ids)
    return {"ok": True, "order": order}


def _key_count(e):
    """Number of usable API keys on an endpoint (primary + extras), never their values."""
    n = 1 if (e.get("api_key") or "").strip() else 0
    try:
        extra = json.loads(e.get("extra_keys") or "[]")
    except (TypeError, ValueError):
        extra = []
    if isinstance(extra, list):
        n += len([k for k in extra if str(k or "").strip()])
    return max(1, n)


def _routing_payload(window):
    """Try-order + per-endpoint outcomes. Runs off the event loop (see admin_cache)."""
    stats = db.endpoint_stats(window)
    eps = db.list_endpoints()
    order = []
    # Stats are keyed by whatever forwarder._targets() wrote into the log's `endpoint`
    # column. That is now the display name, with unnamed duplicates of one URL suffixed
    # `host #id`  -  so ask the forwarder for the same label instead of re-deriving it and
    # silently merging two keys' numbers into one row.
    try:
        label_by_id = {t["id"]: t["name"] for t in forwarder._targets(db.get_all_settings())}
    except Exception:
        label_by_id = {}

    pos = 0
    for e in sorted(eps, key=lambda x: (x.get("priority", 0), x.get("id", 0))):
        host = e["url"].replace("https://", "").replace("http://", "")
        label = label_by_id.get(e.get("id")) or e.get("name") or host
        # Disabled endpoints are absent from _targets(), so fall back to the host key.
        s = stats.get(label) or stats.get(host, {})
        enabled = bool(e.get("enabled"))
        if enabled:
            pos += 1
        try:
            prio = json.loads(e.get("proxy_priority") or "[]")
        except (TypeError, ValueError):
            prio = []
        order.append({
            "id": e.get("id"),
            "name": label,
            "host": host,
            "url": e["url"],
            "enabled": enabled,
            "is_primary": bool(e.get("is_primary")),
            "priority": e.get("priority", 0),
            "position": pos if enabled else None,
            "api_mode": e.get("api_mode"),
            "model_override": e.get("model_override") or "",
            "proxy_chain": prio,
            # How many API keys this endpoint can rotate through, so the panel can show
            # "2 keys" without exposing any key material.
            "key_count": _key_count(e),
            "key_rules": (e.get("key_failover_keywords") or "").strip(),
            "proxy_fallback": e.get("proxy_fallback", 1),
            "served": s.get("served", 0),
            "failed": s.get("failed", 0),
            "success_pct": s.get("success_pct", 0.0),
            "avg_ms": s.get("avg_ms", 0),
            "median_ms": s.get("median_ms", 0),
            "last_ts": s.get("last_ts", 0),
        })
    return {"order": order, "window_sec": window,
            "active_count": sum(1 for o in order if o["enabled"]),
            # Dedicated proxies have no row in the proxies table, so a dead phone is
            # otherwise invisible in the UI  -  the operator only saw slow requests.
            "dedicated_cooldown": forwarder.dedicated_cooldown_state()}


@app.get("/admin/routing")
async def routing_view(x_admin_token: str = Header(default=""), window: int = 86400):
    """The routing-transparency payload: exact try-order + per-endpoint outcomes.

    `order` is the same list `forwarder._targets()` walks, so what the operator
    sees here is literally what the router does \u2014 position 1 gets the request
    first, position 2 only if position 1 gives up.

    The heavy aggregation runs in a worker thread and is cached for a few seconds
    (this endpoint measured 38.5 s and was aborting the mobile dashboard).
    """
    _require_admin(x_admin_token)
    window = max(300, min(int(window or 86400), 604800))
    return await admin_cache.get_or_build(
        f"routing:{window}", 10.0, lambda: _routing_payload(window))


@app.get("/admin/usage")
async def usage_view(x_admin_token: str = Header(default=""), window: int = 86400):
    """Server-side token accounting per path, incl. prompt-cache hit rate."""
    _require_admin(x_admin_token)
    window = max(300, min(int(window or 86400), 604800))
    return await admin_cache.get_or_build(
        f"usage:{window}", 10.0, lambda: db.usage_stats(window))


@app.post("/admin/endpoint/test")
async def endpoint_test(payload: dict, x_admin_token: str = Header(default="")):
    """Send ONE tiny chat message through a specific endpoint to verify it works.
    Goes through the proxy pool just like a real request. Token-cheap (max_tokens small)."""
    _require_admin(x_admin_token)
    endpoint_id = payload.get("id")
    if endpoint_id is not None:
        if type(endpoint_id) is not int:
            raise HTTPException(400, "endpoint id must be an integer")
        endpoint = db.get_endpoint(endpoint_id)
        if endpoint is None:
            raise HTTPException(404, "endpoint not found")
        payload = dict(payload, url=endpoint["url"], api_mode=endpoint["api_mode"],
                       api_key=endpoint["api_key"],
                       model=endpoint.get("model_override") or db.get_setting("global_model_override")
                       or payload.get("model"))
    else:
        endpoint = None
    url = (payload.get("url") or "").strip().rstrip("/")
    mode = payload.get("api_mode", "anthropic_messages")
    # The dashboard renders every endpoint key MASKED (" "+last4, and " " is
    # U+2022  -  non-ASCII). The Chat widget / Test button echoes that masked value
    # straight back here as `api_key`. Treated as a real secret it lands in the
    # x-api-key header and httpx blows up with
    # `UnicodeEncodeError: 'ascii' codec can't encode characters in position 0-3`
    # (the four bullets)  -  surfacing as a hard error on the widget for a plain
    # "Hi". A masked echo means "use the stored key", so resolve it from the
    # endpoint row (matched by URL, then last-4) instead of sending the mask.
    raw_key = payload.get("api_key", "")
    if _is_masked(raw_key):
        want4 = raw_key.lstrip("\u2022")
        stored = ""
        for e in db.list_endpoints():
            if (e.get("url") or "").strip().rstrip("/") == url:
                k = e.get("api_key") or ""
                if k and (not want4 or k[-4:] == want4):
                    stored = k
                    break
        raw_key = stored
    key = raw_key or (db.get_setting("upstream_key") if endpoint is None else "") or db.get_setting("gateway_key", "")
    model = payload.get("model") or db.get_setting("model_note", "claude-sonnet-4-6")
    msg = payload.get("message", "Reply with exactly: OK")
    history = payload.get("history")
    if history is not None and not isinstance(history, list):
        history = None
    # Chat asks for a real answer; a health probe only needs a token or two.
    max_tokens = 1024 if history else 20
    if not url.startswith("http"):
        raise HTTPException(400, "endpoint must be an http(s) URL")
    res = await forwarder.test_endpoint(url, mode, key, model, msg,
                                        history=history, max_tokens=max_tokens, endpoint=endpoint)
    return res


# ---------------- api keys (client-facing) ----------------
def _gen_key():
    import secrets
    return "mugen_" + secrets.token_urlsafe(12).replace("-", "").replace("_", "")[:14]


@app.post("/admin/key/create")
async def key_create(payload: dict, x_admin_token: str = Header(default="")):
    _require_admin(x_admin_token)
    name = _gen_key()
    db.add_api_key(name, name, (payload.get("label") or "").strip())
    return {"ok": True, "key": name}


@app.post("/admin/key/delete")
async def key_delete(payload: dict, x_admin_token: str = Header(default="")):
    _require_admin(x_admin_token)
    db.delete_api_key(_need(payload, "id"))
    return {"ok": True}


# ---------------- embedded dashboard agent ----------------
@app.post("/admin/agent/chat")
async def agent_chat(payload: dict, x_admin_token: str = Header(default="")):
    _require_admin(x_admin_token)
    messages = payload.get("messages", [])
    cfg = payload.get("config") or {}
    if not messages:
        raise HTTPException(400, "no messages")
    # Resolve which brain will actually be used, for accurate logging. The client now
    # usually sends an empty cfg and the server-persisted brain is applied inside agent;
    # derive the label from an explicit custom cfg OR the saved server-side brain.
    _saved = agent.load_saved_brain()
    _is_custom = ((cfg.get("mode") == "custom" and cfg.get("endpoint"))
                  or (not (cfg.get("mode") == "custom" and cfg.get("endpoint"))
                      and _saved.get("mode") == "custom" and _saved.get("endpoint")))
    _brain_model = (cfg.get("model") if (cfg.get("mode") == "custom" and cfg.get("endpoint"))
                    else (_saved.get("model", "") if _is_custom else "")) or ""
    t0 = time.time()
    try:
        res = await agent.chat(messages, cfg)
    except Exception as e:
        ms = int((time.time() - t0) * 1000)
        brain = "custom" if _is_custom else "default(gateway)"
        err_msg = type(e).__name__
        db.add_log(method="POST", path="agent/chat", status=500, proxy="", attempts=1,
                   stream=0, redactions=0, ms=ms, note=f"agent error: {err_msg[:60]}",
                   model=_brain_model, endpoint=brain, source="agent",
                   detail=err_msg[:1500])
        return {"reply": f"Error: {err_msg[:100]}", "actions": []}
    ms = int((time.time() - t0) * 1000)
    brain = "custom" if _is_custom else "default(gateway)"
    acts = ",".join(a.get("tool", "") for a in (res.get("actions") or [])) or "chat"
    status = 200 if not (res.get("reply", "").startswith("Brain error")) else 502
    db.add_log(method="POST", path="agent/chat", status=status, proxy="", attempts=1,
               stream=0, redactions=0, ms=ms, note=f"agent: {acts}",
               model=_brain_model, endpoint=brain, source="agent",
               detail=(res.get("reply", "") if status >= 400 else "")[:1500])
    return res


@app.post("/admin/agent/confirm")
async def agent_confirm(payload: dict, x_admin_token: str = Header(default="")):
    _require_admin(x_admin_token)
    action_id, approved = payload.get("id"), payload.get("approved")
    if not isinstance(action_id, str) or not isinstance(approved, bool):
        raise HTTPException(400, "Action ID and approval are required")
    result = await agent.confirm_action(action_id, approved)
    if result is None:
        raise HTTPException(404, "Action expired or already decided")
    return result


@app.post("/admin/agent/brain")
async def agent_brain_save(payload: dict, x_admin_token: str = Header(default="")):
    """Persist the embedded-agent brain config server-side (settings table).

    Body: {mode:"default"} clears it, or
          {mode:"custom", sdk, endpoint, model, api_key?}.
    The api_key is optional on update: if omitted/blank, the previously stored key
    is kept (so the browser \u2014 which only ever sees a masked key \u2014 can save other
    fields without wiping the secret). Read-back is masked via /admin/state.
    """
    _require_admin(x_admin_token)
    mode = (payload.get("mode") or "default").strip()
    if mode != "custom":
        db.set_setting("agent_brain_json", "")
        return {"ok": True, "brain": {}}
    endpoint = (payload.get("endpoint") or "").strip()
    model = (payload.get("model") or "").strip()
    sdk = (payload.get("sdk") or "openai").strip()
    if not endpoint or not endpoint.lower().startswith(("http://", "https://")):
        raise HTTPException(400, "custom brain needs an http(s) endpoint")
    if not model:
        raise HTTPException(400, "custom brain needs a model id")
    if sdk not in ("openai", "anthropic"):
        sdk = "openai"
    # api_key: blank/absent means "keep the existing stored key".
    new_key = payload.get("api_key")
    if new_key is None or str(new_key).strip() == "":
        prev = agent.load_saved_brain()
        api_key = prev.get("api_key", "") if prev.get("mode") == "custom" else ""
    else:
        api_key = str(new_key).strip()
    cfg = {"mode": "custom", "sdk": sdk, "endpoint": endpoint,
           "model": model, "api_key": api_key}
    db.set_setting("agent_brain_json", json.dumps(cfg))
    return {"ok": True, "brain": agent.saved_brain_public()}


@app.post("/admin/proxy/toggle")
async def proxy_toggle(payload: dict, x_admin_token: str = Header(default="")):
    _require_admin(x_admin_token)
    p = db.get_proxy(_need(payload, "id"))
    if not p:
        raise HTTPException(404)
    db.update_proxy(p["id"], enabled=0 if p["enabled"] else 1)
    return {"ok": True}


@app.post("/admin/proxy/delete")
async def proxy_delete(payload: dict, x_admin_token: str = Header(default="")):
    _require_admin(x_admin_token)
    db.delete_proxy(_need(payload, "id"))
    return {"ok": True}


@app.post("/admin/proxy/reset")
async def proxy_reset(payload: dict, x_admin_token: str = Header(default="")):
    """Clear a 'banned'/'unhealthy' flag so it can be retried."""
    _require_admin(x_admin_token)
    db.update_proxy(_need(payload, "id"), status="unknown", fail_count=0, note="")
    return {"ok": True}


@app.post("/admin/proxy/test")
async def proxy_test(payload: dict, x_admin_token: str = Header(default="")):
    _require_admin(x_admin_token)
    endpoint = db.get_setting("endpoint", "https://agentrouter.org")
    url = payload.get("url")
    if not url and payload.get("id"):
        p = db.get_proxy(payload["id"])
        url = p["url"] if p else None
    if not url:
        raise HTTPException(400, "no proxy url")
    res = await proxy_pool.health_check(url, endpoint)
    if payload.get("id"):
        db.update_proxy(payload["id"], ordinary_only=True, status=res["status"], exit_ip=res["exit_ip"],
                        latency_ms=res["latency_ms"], last_checked=time.time(),
                        note=res["detail"])
    return res


@app.post("/admin/keyword/add")
async def kw_add(payload: dict, x_admin_token: str = Header(default="")):
    _require_admin(x_admin_token)
    kid = db.add_keyword(_need(payload, "value"), payload.get("mode", "redact"),
                         payload.get("replacement", "[REDACTED]"))
    return {"id": kid}


@app.post("/admin/keyword/delete")
async def kw_del(payload: dict, x_admin_token: str = Header(default="")):
    _require_admin(x_admin_token)
    db.delete_keyword(_need(payload, "id"))
    return {"ok": True}


@app.post("/admin/keyword/toggle")
async def kw_toggle(payload: dict, x_admin_token: str = Header(default="")):
    _require_admin(x_admin_token)
    ks = {k["id"]: k for k in db.list_keywords()}
    k = ks.get(_need(payload, "id"))
    if not k:
        raise HTTPException(404)
    db.update_keyword(k["id"], enabled=0 if k["enabled"] else 1)
    return {"ok": True}


@app.post("/admin/logs/clear")
async def logs_clear(x_admin_token: str = Header(default="")):
    _require_admin(x_admin_token)
    db.clear_logs()
    return {"ok": True}


@app.get("/admin/logs/tags")
async def get_log_tags(x_admin_token: str = Header(default="")):
    _require_admin(x_admin_token)
    return {"tags": ["", "test", "agent"]}


# ---------------- the proxy passthrough ----------------
@app.api_route("/v1/{path:path}",
               methods=["GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS"])
async def proxy_v1(path: str, request: Request):
    return await forwarder.forward(request, f"v1/{path}")


@app.api_route("/v1beta/{path:path}",
               methods=["GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS"])
async def proxy_v1beta(path: str, request: Request):
    """Native Google Gemini routes (``/v1beta/models/<model>:generateContent``).

    A client that speaks Gemini natively can point its SDK straight at the
    gateway. The path is forwarded verbatim, so ``translate.detect_client_shape``
    sees "gemini" and either passes the body to a Gemini endpoint unchanged or
    translates it for an OpenAI/Anthropic one.
    """
    return await forwarder.forward(request, f"v1beta/{path}")
