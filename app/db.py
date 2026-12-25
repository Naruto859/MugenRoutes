"""SQLite store for settings, proxies, keywords, and request logs.

All secrets (API key, proxy list) live here in a local file (data.db) that is
gitignored \u2014 never in source or memory.
"""
import os
import math
import hashlib
import secrets
import json
import re
import time
import sqlite3
import threading
from .log_safety import sanitize_log_fields, validate_api_key_preview
from .proxy_urls import is_webshare_proxy

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATA_DIR = os.getenv("GATEWAY_DATA_DIR") or os.path.join(BASE, "data")
os.makedirs(DATA_DIR, exist_ok=True)
DB_PATH = os.path.join(DATA_DIR, "data.db")

_lock = threading.Lock()
_conn = None

# columns that update_proxy is allowed to set
_PROXY_COLS = {
    "url", "label", "ptype", "enabled", "status", "exit_ip", "latency_ms",
    "fail_count", "success_count", "last_used", "last_checked", "note", "provider",
}

_ORDINARY_PROXY_SQL = "is_webshare_proxy(url, provider, label)=0"
_RECOVERABLE_WEBSHARE_SQL = ("status IN ('unknown','unhealthy') OR "
                            "(status='banned' AND (note='waf' OR note LIKE 'WAF challenge (HTTP %'))")

DEFAULT_SETTINGS = {
    # Exit scheme for Webshare inventory. HTTP CONNECT on a static exit enforces
    # a ~60s first-byte ceiling (502 at exactly 61.0s); SOCKS5 carried 300s of
    # upstream silence cleanly, so it is the default. See app/webshare.py.
    "webshare_scheme": "socks5h",
    "github_fetcher_enabled": "1",
    "fx_nonstream_keepalive": "1",
    "endpoint": "https://agentrouter.org",       # upstream base; request path is appended
    "gateway_key": "",                            # key clients must present to THIS gateway
    "upstream_key": "",                           # key the gateway sends upstream (defaults to gateway_key)
    "require_client_key": "1",                    # 1 = clients must send the gateway_key
    "admin_password": "",                         # legacy row, always kept blank
    "admin_password_sha256": "",                  # dashboard auth digest (no plaintext)
    "model_note": "claude-opus-4-8",              # informational
    "agent_brain_json": "",                       # embedded-agent brain config (JSON). Persisted
                                                  # server-side so it survives across browsers/devices.
                                                  # api_key lives here; /admin/state only reads it back masked.
    # --- latency-tuned defaults -------------------------------------------------
    # Measured over 24h of live traffic: 1-attempt requests averaged 33s while
    # 4-6 attempt requests averaged 247-471s. Almost all latency is burned in
    # failed retries, not in generation  -  so the defaults below are chosen to fail
    # fast and move on, rather than to keep grinding one bad path.
    "max_retries": "3",                           # attempts per endpoint before moving to the next.
                                                  # Kept low on purpose: measured, a 6th
                                                  # attempt averaged 471s and rarely saved
                                                  # the request. Every endpoint is still
                                                  # tried before the client sees an error
    "connect_timeout": "8",                       # seconds to establish the proxy tunnel; a live proxy
                                                  # answers in 1-3s, so a longer wait only pays for
                                                  # dead ones (45 dead-proxy hits in the sample day)
    "proxy_connect_timeout": "",                  # Proxy Engine card override for the live-request connect
                                                  # timeout. Blank/0 = fall back to connect_timeout above.
    "read_timeout": "1200",                       # seconds to wait for upstream bytes (long generations)
    "write_timeout": "120",                       # seconds to wait for downstream data upload (e.g., large POST payloads)
    "pool_timeout": "20",                         # seconds to wait for an available connection from the internal pool
    "keepalive_ping_interval": "10",              # seconds between SSE keep-alive pings to prevent client disconnect
    "admin_test_timeout": "45",                   # seconds to wait when manually testing an endpoint via Dashboard
    "scanner_tcp_timeout": "3.0",                 # seconds the background proxy scanner waits for a TCP connection
    "cleanup_loop_interval": "3600",              # seconds between database cleanup sweeps (deleting stale/dead proxies)
    "preflight_get_timeout": "2.0",               # seconds for rapid preflight GET tests
    "direct_test_timeout": "25.0",                # seconds for deep proxy validation tests
    "user_agent": "claude-cli/2.1.177 (external, cli)",  # Claude Code fingerprint (agentrouter requires this)
    "dedicated_proxy_id": "",                     # pin ALL requests to one proxy ("" = first enabled)
    "dedicated_strict": "0",                      # legacy; unused when auto_rotation drives selection
    "auto_rotation": "0",                         # 1 = rotate across enabled proxies on fail; 0 = single dedicated
    "hot_pool_enabled": "1",                      # 1 = hot pool engine active; 0 = off (for premium proxies)
    "hot_pool_api_test": "1",                     # 1 = HTTP API GET test; 0 = simple TCP connection test
    "hedging_concurrency": "5",                   # proxies raced in parallel; first tunnel wins. Higher
                                                  # = lower connect latency. Safe to raise now that an
                                                  # attempt only consumes the winner + genuine failures
    "hot_pool_size": "100",                       # number of verified proxies to keep in hot pool
    "hot_pool_refresh": "5",                      # seconds between hot pool refresh cycles
    "hot_pool_test_timeout": "3.0",               # timeout in seconds for hot pool tests
    "hot_pool_concurrency": "20",                 # max concurrent proxy tests during hot pool refresh
    "dedicated_cooldown": "60",                   # seconds a dedicated proxy (phone/scrape.do)
                                                  # is skipped after a connect-level failure.
                                                  # It has no DB row, so without this every
                                                  # request re-discovers that the phone is off
    "endpoint_cooldown": "120",                   # seconds a self-condemned endpoint (DB down,
                                                  # model_not_found, invalid key) is ordered LAST
    "proxy_scanner_enabled": "1",                 # 1 = background TCP scanner active (UI toggle read this before it existed)
    "proxy_scanner_interval": "5",
    "proxy_scanner_batch": "150",
    "global_model_override": "",                  # Override model id globally
    # --- retry backoff (Claude Code SDK formula: min(initial*2^n, max) + jitter) ---
    "retry_initial_delay": "0.5",                 # seconds before first retry. Only applies to upstream
    "retry_max_delay": "4.0",                     # pressure (5xx/429); proxy-local failures rotate to a
                                                  # fresh exit IP and skip the wait entirely
    "failover_5xx_threshold": "2",                # consecutive 5xx before abandoning this endpoint. 2 is
                                                  # enough of a signal and saves a whole slow attempt
    # Suggested phrases offered in the UI for per-key rotation. Providers word an
    # exhausted balance differently: agentrouter says "pre-consume quota failed" and
    # later "Budget pool quota has been exhausted"; Chinese relays say  . The
    # substring "quota" covers the first two on its own.
    "key_rotate_hint": "insufficient quota, quota, \u989d\u5ea6\u4e0d\u8db3, 402, insufficient balance",
    # --- TCP keepalive on the proxy tunnel (covers slow upstream "thinking") ---
    # Probes start sooner and repeat faster than the old 30s/5s: the residential
    # tunnel goes idle while the model "thinks", and an idle-dropped tunnel showed up
    # as RemoteProtocolError 48 times in the sample day  -  the single largest
    # non-upstream failure cause.
    "keepalive_idle": "15",                       # seconds idle before first probe
    "keepalive_intvl": "3",                       # seconds between probes
    "keepalive_cnt": "200",                       # probe count (idle + intvl*cnt = total coverage)
    # --- routing-fix toggles (Ciel, 2026-09-02) ---------------------------------
    # Boss's requirement: "mujhe har cheez ka toggle chahiye, dynamic hona
    # chahiye". Each fix below changed how a failure is CLASSIFIED, so each one
    # gets its own switch  -  default ON (the measured-correct behaviour), set to
    # "0" to fall back to the old behaviour without editing or redeploying code.
    # Read live per request, so a toggle takes effect with no restart.
    "fx_status_over_contenttype": "1",             # trust the HTTP status when an upstream
                                                   # returns 400 with content-type
                                                   # text/event-stream (new-api does this).
                                                   # OFF = the old guard, which fed that JSON
                                                   # error into the SSE assembler and blamed
                                                   # the proxy for "incomplete"
    "fx_status_only_keywords": "1",                # numeric failover keywords match the HTTP
                                                   # STATUS only. OFF = old substring match on
                                                   # the whole body, where an upstream request
                                                   # id like ...518501558... matched rule "501"
    "fx_size_refusal_stop": "1",                   # a "context window is full" refusal stops
                                                   # THIS endpoint's proxy/key retries (other
                                                   # providers are still tried). OFF = spend the
                                                   # full budget re-sending identical bytes
    "fx_proxy_not_endpoint": "1",                  # WAF/ConnectError/ReadError/truncated count
                                                   # against the PROXY, not the provider. OFF =
                                                   # old behaviour, where 2 bad proxies retired
                                                   # a healthy endpoint via failover_5xx_threshold
    "fx_refusal_is_answer": "1",                   # stop_reason=refusal with empty content is a
                                                   # complete answer. OFF = treat it as a
                                                   # truncated stream and retry everywhere
    "fx_method_passthrough": "1",                  # GET/HEAD (e.g. /v1/models) go upstream as
                                                   # GET. OFF = old behaviour, forwarded as POST
                                                   # and every provider answered 404
    "fx_strict_waf": "1",                          # only a real challenge page counts as WAF.
                                                   # OFF = any text/html response counts, which
                                                   # mislabelled ordinary nginx error pages
    # Send one SSE keepalive before contacting any upstream, so a CDN in front
    # of the gateway cannot 524 while waiting for the first byte. Measured: CF
    # held headers until 70s on a large request and aborts at ~100s.
    "fx_early_ping": "1",
    # Remember an endpoint that just condemned itself (its DB is down, no channel
    # for the model, invalid key) and order it LAST for endpoint_cooldown seconds,
    # instead of paying the same failed first hop on every single request.
    "fx_endpoint_cooldown": "1",
    # A 2xx whose body is not JSON is not an answer. Open "echo" proxies return
    # 200 with their own diagnostic text and never reach the provider; without
    # this the client got an unusable 200 and the log said ok.
    "fx_reject_empty_2xx": "1",
    # When the SAME stream verdict (incomplete/truncated/empty-stream) repeats on
    # N DIFFERENT exit IPs for one endpoint, stop calling it a proxy fault and move
    # to the next provider. Measured 2026-09-04: justwoker cut its 200-streams on
    # all 4 of its proxies, then gorouter did the same on all 4  -  8 attempts and
    # ~300s before the third provider was even tried, and the client only ever saw
    # the LAST provider's 403. 0 = off (old behaviour, burn every proxy).
    "fx_stream_fault_is_endpoint": "1",
    "stream_fault_threshold": "2",
    # Single-Exit Safe Mode pacing: seconds the one slot is held quiet after a
    # stream finishes before the next queued stream is allowed onto the exit.
    # Only consulted for endpoints with `serial_queue_enabled`. 0.75s was
    # chosen from the observed reset window on the Webshare static exit; clamp
    # is 0-10 in forwarder._serial_pacing(), so it can be retuned live.
    "serial_queue_pacing": "0.75",
    # Translate the request/response between OpenAI's chat-completions shape and
    # Anthropic's messages shape when the client and the endpoint speak different
    # dialects. Before this, `_target_url` rewrote the PATH and `_target_headers`
    # swapped the AUTH, but the BODY went upstream verbatim  -  so a mismatched
    # endpoint could only ever answer 400, and the request looked like a routing
    # failure. It also unlocks a route that is reachable when the other is not:
    # measured 2026-09-05, api.justwoker.icu answers /v1/messages 200 in 1.4s
    # while its /v1/chat/completions is Cloudflare-blocked (403 direct, 0 of 3
    # free proxies, scrape.do ROTATION_FAILED). 0 = old verbatim behaviour.
    "fx_translate_format": "1",
    # 1 = upstream streaming SSE; 0 = non-streaming assembly
    "fx_upstream_streaming": "1",
    # Translate non-English natural-language fields to English before calling THIS
    # endpoint. OFF globally by default: explicitly enable it only for providers
    # whose language gate rejects non-English input. Tool ids, arguments, URLs,
    # code and JSON remain byte-exact.
    "fx_translate_language": "0",
}


_ENDPOINTS_DDL = """
CREATE TABLE endpoints_new (
    id                        INTEGER PRIMARY KEY AUTOINCREMENT,
    url                       TEXT NOT NULL,
    api_mode                  TEXT    DEFAULT 'anthropic_messages',
    api_key                   TEXT    DEFAULT '',
    enabled                   INTEGER DEFAULT 1,
    priority                  INTEGER DEFAULT 0,
    status                    TEXT    DEFAULT 'unknown',
    note                      TEXT    DEFAULT '',
    model_override            TEXT    DEFAULT '',
    is_primary                INTEGER DEFAULT 0,
    name                      TEXT    DEFAULT '',
    failover_trigger_keywords TEXT    DEFAULT '500,501,502,503,504,524,401,403,unauthorized',
    endpoint_failover_keywords TEXT   DEFAULT 'Thinking,model_not_found,invalid_api_key,content-blocked,content_filter',
    scrape_do_token           TEXT    DEFAULT '',
    custom_proxies            TEXT    DEFAULT '[]',
    proxy_priority            TEXT    DEFAULT '[]',
    proxy_fallback            INTEGER DEFAULT 1,
    use_webshare_proxy        INTEGER NOT NULL DEFAULT 0,
    webshare_auto_switch_on_key_change INTEGER NOT NULL DEFAULT 0,
    webshare_api_key          TEXT DEFAULT '',
    key_failover_keywords TEXT DEFAULT '',
    extra_keys TEXT DEFAULT '[]',
    key_revision INTEGER NOT NULL DEFAULT 0,
    claude_mimicry INTEGER NOT NULL DEFAULT 0,
    codex_mimicry INTEGER NOT NULL DEFAULT 0,
    user_agent_override TEXT DEFAULT '',
    fx_flags TEXT DEFAULT '',
    fx_upstream_streaming INTEGER DEFAULT 1,
    forward_sampling INTEGER,
    max_output_tokens INTEGER,
    strip_cross_resource_responses_ids INTEGER NOT NULL DEFAULT 1,
    daily_key_reset_ist TEXT NOT NULL DEFAULT '00:00',
    translation_config TEXT DEFAULT '',
    serial_queue_enabled INTEGER NOT NULL DEFAULT 0
)
"""


def _drop_endpoint_url_unique(c):
    """Rebuild `endpoints` without UNIQUE(url).

    SQLite cannot drop a column constraint, so the table has to be recreated. One
    provider legitimately appears several times \u2014 one row per API key, because quota is
    metered per key upstream.
    """
    idx = [r[1] for r in c.execute("PRAGMA index_list(endpoints)").fetchall()]
    if not any(i.startswith("sqlite_autoindex_endpoints") for i in idx):
        return
    old_cols = [r[1] for r in c.execute("PRAGMA table_info(endpoints)").fetchall()]
    new_cols = [l.strip().split()[0] for l in _ENDPOINTS_DDL.splitlines()
                if l.startswith("    ") and not l.strip().startswith(")")]
    shared = [col for col in new_cols if col in old_cols]
    collist = ", ".join(shared)
    # Finish earlier additive migrations before starting the atomic rebuild.
    c.commit()
    try:
        with c:
            c.execute("BEGIN IMMEDIATE")
            c.execute("DROP TABLE IF EXISTS endpoints_new")
            c.execute(_ENDPOINTS_DDL)
            c.execute(f"INSERT INTO endpoints_new({collist}) SELECT {collist} FROM endpoints")
            c.execute("DROP TABLE endpoints")
            c.execute("ALTER TABLE endpoints_new RENAME TO endpoints")
    except sqlite3.Error:
        print("[db] endpoint migration rolled back")


def conn():
    global _conn
    if _conn is None:
        connection = sqlite3.connect(DB_PATH, check_same_thread=False)
        try:
            connection.execute('PRAGMA journal_mode=WAL')
            connection.row_factory = sqlite3.Row
            _init(connection)
        except BaseException:
            connection.close()
            raise
        _conn = connection
    return _conn


def _init(c):
    c.create_function(
        "is_webshare_proxy", 3,
        lambda url, provider, label: int(is_webshare_proxy({"url": url, "provider": provider, "label": label})),
        deterministic=True,
    )
    c.execute("PRAGMA foreign_keys=ON")
    c.executescript(
        """
        CREATE TABLE IF NOT EXISTS settings (
            key   TEXT PRIMARY KEY,
            value TEXT
        );
        CREATE TABLE IF NOT EXISTS proxies (
            id            INTEGER PRIMARY KEY AUTOINCREMENT,
            url           TEXT UNIQUE NOT NULL,
            label         TEXT    DEFAULT '',
            ptype         TEXT    DEFAULT 'http',        -- http|https|socks5|socks4
            provider      TEXT    DEFAULT '',
            enabled       INTEGER DEFAULT 1,
            status        TEXT    DEFAULT 'unknown',   -- unknown|ok|banned|unhealthy
            exit_ip       TEXT    DEFAULT '',
            latency_ms    INTEGER DEFAULT 0,
            fail_count    INTEGER DEFAULT 0,
            success_count INTEGER DEFAULT 0,
            last_used     REAL    DEFAULT 0,
            last_checked  REAL    DEFAULT 0,
            note          TEXT    DEFAULT ''
        );
        CREATE TABLE IF NOT EXISTS webshare_inventory (
            account  TEXT NOT NULL,
            url      TEXT NOT NULL REFERENCES proxies(url) ON DELETE CASCADE,
            PRIMARY KEY (account, url)
        );
        CREATE TABLE IF NOT EXISTS webshare_inventory_snapshots (
            account TEXT NOT NULL PRIMARY KEY
        );
        CREATE TABLE IF NOT EXISTS keywords (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            value       TEXT NOT NULL,
            mode        TEXT    DEFAULT 'redact',      -- redact|block
            replacement TEXT    DEFAULT '[REDACTED]',
            enabled     INTEGER DEFAULT 1
        );
        CREATE TABLE IF NOT EXISTS logs (
            id         INTEGER PRIMARY KEY AUTOINCREMENT,
            ts         REAL,
            method     TEXT,
            path       TEXT,
            status     INTEGER,
            proxy      TEXT,
            attempts   INTEGER,
            stream     INTEGER,
            redactions INTEGER,
            ms         INTEGER,
            note       TEXT,
            req_body   TEXT,
            req_id     TEXT DEFAULT '',   -- same value for every attempt of one request
            final      INTEGER DEFAULT 0, -- 1 on the row that decided the outcome
            response_snippet TEXT DEFAULT '',
            api_key_preview TEXT DEFAULT '',
            -- Server-side usage accounting (added 2026-12-09). Until now the gateway
            -- stored no token counts at all, so cache hit rate was only measurable
            -- from client counters. Defaults keep every existing row valid.
            input_tokens INTEGER DEFAULT 0,
            cached_tokens INTEGER DEFAULT 0,
            cache_creation_tokens INTEGER DEFAULT 0,
            output_tokens INTEGER DEFAULT 0
        );
        CREATE TABLE IF NOT EXISTS endpoints (
            id        INTEGER PRIMARY KEY AUTOINCREMENT,
            -- NOT unique: providers hand out several keys per account, each with its
            -- own quota, so the same base URL legitimately appears more than once.
            url       TEXT NOT NULL,
            api_mode  TEXT    DEFAULT 'anthropic_messages',  -- anthropic_messages|chat_completions|openai_responses
            api_key   TEXT    DEFAULT '',                    -- '' = use global upstream_key
            enabled   INTEGER DEFAULT 1,
            priority  INTEGER DEFAULT 0,                     -- lower = tried first
            status    TEXT    DEFAULT 'unknown',
            note      TEXT    DEFAULT '',
            model_override TEXT DEFAULT '',
            failover_trigger_keywords TEXT DEFAULT '500,501,502,503,504,524,401,403,unauthorized',
            endpoint_failover_keywords TEXT DEFAULT 'Thinking,model_not_found,invalid_api_key,content-blocked,content_filter',
            use_webshare_proxy INTEGER NOT NULL DEFAULT 0,
            webshare_auto_switch_on_key_change INTEGER NOT NULL DEFAULT 0,
            webshare_api_key TEXT DEFAULT '',
            strip_cross_resource_responses_ids INTEGER NOT NULL DEFAULT 1
        );
        CREATE TABLE IF NOT EXISTS api_keys (
            id         INTEGER PRIMARY KEY AUTOINCREMENT,
            name       TEXT UNIQUE NOT NULL,   -- e.g. "mugen_a3f9k2x8q1"
            key        TEXT NOT NULL,          -- the secret clients send (== name here)
            label      TEXT    DEFAULT '',     -- human note ("my phone", "n8n")
            created_at REAL    DEFAULT 0,
            last_used  REAL    DEFAULT 0,
            hit_count  INTEGER DEFAULT 0,
            enabled    INTEGER DEFAULT 1
        );
        CREATE TABLE IF NOT EXISTS translation_endpoints (
            id                INTEGER PRIMARY KEY AUTOINCREMENT,
            name              TEXT NOT NULL,
            kind              TEXT DEFAULT 'llm',         -- llm (google is builtin, not a row)
            url               TEXT DEFAULT '',
            api_key           TEXT DEFAULT '',
            model             TEXT DEFAULT '',
            api_mode          TEXT DEFAULT 'chat_completions', -- anthropic_messages|chat_completions
            system_prompt     TEXT DEFAULT '',
            rpm               INTEGER DEFAULT 0,          -- 0 = unlimited
            chunk_chars       INTEGER DEFAULT 4000,
            max_output_tokens INTEGER DEFAULT 0,          -- 0 = auto (input*1.5 + 256)
            timeout_seconds   REAL DEFAULT 120,            -- 0/NULL uses translator default
            custom_proxies    TEXT DEFAULT '[]',
            proxy_priority    TEXT DEFAULT '[]',
            proxy_fallback    INTEGER DEFAULT 1,
            priority          INTEGER DEFAULT 0,          -- display order among custom rows
            enabled           INTEGER DEFAULT 1
        );
        """
    )
    c.commit()
    # seed default settings (only missing keys)
    for k, v in DEFAULT_SETTINGS.items():
        if k != "admin_password":
            c.execute("INSERT OR IGNORE INTO settings(key, value) VALUES (?, ?)", (k, v))
    c.commit()
    # --- migrations: add columns introduced after first deploy ---
    cols = [r[1] for r in c.execute("PRAGMA table_info(proxies)").fetchall()]
    if "provider" not in cols:
        c.execute("ALTER TABLE proxies ADD COLUMN provider TEXT DEFAULT ''")
    if "ptype" not in cols:
        c.execute("ALTER TABLE proxies ADD COLUMN ptype TEXT DEFAULT 'http'")
        # infer type from existing url scheme
        for row in c.execute("SELECT id, url FROM proxies").fetchall():
            u = row[1] or ""
            t = "http"
            for scheme in ("socks5h", "socks5", "socks4", "https", "http"):
                if u.startswith(scheme + "://"):
                    t = "socks5" if scheme == "socks5h" else scheme
                    break
            c.execute("UPDATE proxies SET ptype=? WHERE id=?", (t, row[0]))
    # endpoints: add is_primary + name introduced for primary-select / labels
    ecols = [r[1] for r in c.execute("PRAGMA table_info(endpoints)").fetchall()]
    for field in ("use_webshare_proxy", "webshare_auto_switch_on_key_change"):
        if field not in ecols:
            c.execute(f"ALTER TABLE endpoints ADD COLUMN {field} INTEGER NOT NULL DEFAULT 0")
    if "webshare_api_key" not in ecols:
        c.execute("ALTER TABLE endpoints ADD COLUMN webshare_api_key TEXT DEFAULT ''")
    if "is_primary" not in ecols:
        c.execute("ALTER TABLE endpoints ADD COLUMN is_primary INTEGER DEFAULT 0")
    if "name" not in ecols:
        c.execute("ALTER TABLE endpoints ADD COLUMN name TEXT DEFAULT ''")
    if "model_override" not in ecols:
        c.execute("ALTER TABLE endpoints ADD COLUMN model_override TEXT DEFAULT ''")
    lcols = [r[1] for r in c.execute("PRAGMA table_info(logs)").fetchall()]
    if "req_id" not in lcols:
        c.execute("ALTER TABLE logs ADD COLUMN req_id TEXT DEFAULT ''")
    if "response_snippet" not in lcols:
        c.execute("ALTER TABLE logs ADD COLUMN response_snippet TEXT DEFAULT ''")
    if "api_key_preview" not in lcols:
        c.execute("ALTER TABLE logs ADD COLUMN api_key_preview TEXT DEFAULT ''")
    if "source" not in lcols:
        c.execute("ALTER TABLE logs ADD COLUMN source TEXT DEFAULT ''")
    if "final" not in lcols:
        c.execute("ALTER TABLE logs ADD COLUMN final INTEGER DEFAULT 0")
        # Backfill: attempts resets to 1 on each new request, and the last row before
        # the next reset is that request's outcome.
        c.execute("""
            UPDATE logs SET final=1 WHERE id IN (
              SELECT id FROM (
                SELECT id, attempts,
                       LEAD(attempts) OVER (ORDER BY id) nxt
                FROM logs WHERE COALESCE(source,'')=''
              ) WHERE nxt IS NULL OR nxt<=1
            )""")
    c.execute("CREATE INDEX IF NOT EXISTS idx_logs_final ON logs(final, ts)")
    c.execute("CREATE INDEX IF NOT EXISTS idx_logs_reqid ON logs(req_id)")
    if "failover_trigger_keywords" not in ecols:
        c.execute("ALTER TABLE endpoints ADD COLUMN failover_trigger_keywords TEXT DEFAULT '500,501,502,503,504,524,401,403,unauthorized'")
    if "endpoint_failover_keywords" not in ecols:
        c.execute("ALTER TABLE endpoints ADD COLUMN endpoint_failover_keywords TEXT DEFAULT 'Thinking,model_not_found,invalid_api_key,content-blocked,content_filter'")
    # 2026-09-14: per-endpoint ORDERED translation backend chain.
    # JSON list of backend ids: "google" (builtin) and/or translation_endpoints ids.
    # NULL/'' = legacy behaviour (Google only)  -  never auto-migrate existing rows.
    if "translation_config" not in ecols:
        c.execute("ALTER TABLE endpoints ADD COLUMN translation_config TEXT DEFAULT ''")
    if "scrape_do_token" not in ecols:
        c.execute("ALTER TABLE endpoints ADD COLUMN scrape_do_token TEXT DEFAULT ''")
    if "custom_proxies" not in ecols:
        c.execute("ALTER TABLE endpoints ADD COLUMN custom_proxies TEXT DEFAULT '[]'")
    if "proxy_priority" not in ecols:
        c.execute("ALTER TABLE endpoints ADD COLUMN proxy_priority TEXT DEFAULT '[]'")
    if "proxy_fallback" not in ecols:
        c.execute("ALTER TABLE endpoints ADD COLUMN proxy_fallback INTEGER DEFAULT 1")
    if "key_failover_keywords" not in ecols:
        # Third failover tier. Empty means "any error moves to the next key for this
        # provider"  -  which is what someone adding a second key almost always wants,
        # so it works with no configuration. Non-empty narrows it to these markers.
        c.execute("ALTER TABLE endpoints ADD COLUMN key_failover_keywords TEXT DEFAULT ''")
    if "extra_keys" not in ecols:
        # JSON array of additional API keys for this same provider/URL. Each key
        # carries its own quota upstream, so exhausting one should move to the next
        # rather than abandoning the provider.
        c.execute("ALTER TABLE endpoints ADD COLUMN extra_keys TEXT DEFAULT '[]'")
    if "key_revision" not in ecols:
        c.execute("ALTER TABLE endpoints ADD COLUMN key_revision INTEGER NOT NULL DEFAULT 0")
    if "fx_flags" not in ecols:
        # Per-endpoint failure-diagnosis overrides as a JSON object, e.g.
        # {"fx_size_refusal_stop": "0"}. Boss's point (2026-09-02): these describe
        # how a PARTICULAR provider's failures should be read, so they belong to
        # the endpoint, not to the global proxy settings. A premium/official
        # endpoint wants fewer restrictions than a free relay. Empty = inherit
        # Empty = inherit every rule from the global settings row.
        c.execute("ALTER TABLE endpoints ADD COLUMN fx_flags TEXT DEFAULT ''")
    if "fx_upstream_streaming" not in ecols:
        c.execute("ALTER TABLE endpoints ADD COLUMN fx_upstream_streaming INTEGER DEFAULT 1")
    if "serial_queue_enabled" not in ecols:
        # Single-exit safe mode (Boss, 2026-12-10). Measured on a Webshare
        # static-residential exit: six overlapping long streams lost one
        # (`502 ReadError` x4 -> `503 all targets failed`) and the SAME loss
        # reproduced with the gateway removed, while latency grew monotonically
        # 237->397s - i.e. the exit serialises behind one IP and then resets the
        # overflow. ON = exactly one upstream request/stream per endpoint, FIFO,
        # with a pacing gap between streams. Default 0 keeps every existing
        # endpoint's fully-parallel behaviour byte for byte.
        c.execute("ALTER TABLE endpoints ADD COLUMN serial_queue_enabled INTEGER NOT NULL DEFAULT 0")
    if "forward_sampling" not in ecols:
        # Per-endpoint switch for temperature/top_p (Boss, 2026-11-30):
        #   1 = forward the knobs untouched, 0 = always strip, NULL = model-based
        #   default (gpt-6.x-astra / gpt-6.x-sol / o-series strip, rest forward).
        # Endpoints already pinned to a sampling-hostile model are seeded to 0 so
        # the existing safe behaviour survives the migration; everything else stays
        # NULL and therefore keeps behaving exactly as it did before.
        c.execute("ALTER TABLE endpoints ADD COLUMN forward_sampling INTEGER")
        c.execute("UPDATE endpoints SET forward_sampling=0 "
                  "WHERE lower(COALESCE(model_override,'')) LIKE '%astra%' "
                  "OR lower(COALESCE(model_override,'')) LIKE '%-sol%'")
    if "max_output_tokens" not in ecols:
        c.execute("ALTER TABLE endpoints ADD COLUMN max_output_tokens INTEGER")
    for field in ("claude_mimicry", "codex_mimicry"):
        if field not in ecols:
            c.execute(f"ALTER TABLE endpoints ADD COLUMN {field} INTEGER NOT NULL DEFAULT 0")
    if "user_agent_override" not in ecols:
        c.execute("ALTER TABLE endpoints ADD COLUMN user_agent_override TEXT DEFAULT ''")

    _drop_endpoint_url_unique(c)

    # The rebuild above recreates `endpoints` from _ENDPOINTS_DDL and copies only the
    # columns both versions share, so a column added by ALTER *before* the rebuild is
    # dropped again on the way through. Measured 2026-09-02 on the staging gateway:
    # fx_flags was ALTERed in, then silently lost, and every per-endpoint toggle
    # override became impossible to save while the UI happily displayed them.
    # Re-assert after the rebuild; ALTER is a no-op when the column already exists.
    ecols = [r[1] for r in c.execute("PRAGMA table_info(endpoints)").fetchall()]
    if "fx_flags" not in ecols:
        c.execute("ALTER TABLE endpoints ADD COLUMN fx_flags TEXT DEFAULT ''")
    if "fx_upstream_streaming" not in ecols:
        c.execute("ALTER TABLE endpoints ADD COLUMN fx_upstream_streaming INTEGER DEFAULT 1")
    if "strip_cross_resource_responses_ids" not in ecols:
        c.execute("ALTER TABLE endpoints ADD COLUMN strip_cross_resource_responses_ids INTEGER NOT NULL DEFAULT 1")
    if "daily_key_reset_ist" not in ecols:
        c.execute("ALTER TABLE endpoints ADD COLUMN daily_key_reset_ist TEXT NOT NULL DEFAULT '00:00'")
    if "forward_sampling" not in ecols:
        c.execute("ALTER TABLE endpoints ADD COLUMN forward_sampling INTEGER")
    if "max_output_tokens" not in ecols:
        c.execute("ALTER TABLE endpoints ADD COLUMN max_output_tokens INTEGER")
    if "serial_queue_enabled" not in ecols:
        c.execute("ALTER TABLE endpoints ADD COLUMN serial_queue_enabled INTEGER NOT NULL DEFAULT 0")
    for field in ("claude_mimicry", "codex_mimicry"):
        if field not in ecols:
            c.execute(f"ALTER TABLE endpoints ADD COLUMN {field} INTEGER NOT NULL DEFAULT 0")
    if "user_agent_override" not in ecols:
        c.execute("ALTER TABLE endpoints ADD COLUMN user_agent_override TEXT DEFAULT ''")
    c.executescript("""
        CREATE TABLE IF NOT EXISTS endpoint_key_state (
            endpoint_id INTEGER PRIMARY KEY REFERENCES endpoints(id) ON DELETE CASCADE,
            active_hash TEXT NOT NULL DEFAULT '',
            routed_hash TEXT NOT NULL DEFAULT '',
            exit_ip TEXT NOT NULL DEFAULT '',
            provider_scope TEXT NOT NULL DEFAULT ''
        );
        CREATE TABLE IF NOT EXISTS endpoint_key_exhaustion (
            endpoint_id INTEGER NOT NULL REFERENCES endpoints(id) ON DELETE CASCADE,
            key_hash TEXT NOT NULL,
            exhausted_until REAL NOT NULL,
            PRIMARY KEY (endpoint_id, key_hash)
        );
        CREATE TABLE IF NOT EXISTS endpoint_key_reset_revision (
            endpoint_id INTEGER NOT NULL REFERENCES endpoints(id) ON DELETE CASCADE,
            key_hash TEXT NOT NULL,
            revision INTEGER NOT NULL,
            PRIMARY KEY (endpoint_id, key_hash)
        );
        CREATE TABLE IF NOT EXISTS webshare_replacement_state (
            plan_id TEXT PRIMARY KEY,
            old_ip TEXT NOT NULL,
            cooldown_until REAL NOT NULL,
            error TEXT NOT NULL DEFAULT ''
        );
    """)

    # logs: add ip / model / detail for the log-detail view
    lcols = [r[1] for r in c.execute("PRAGMA table_info(logs)").fetchall()]
    if "ip" not in lcols:
        c.execute("ALTER TABLE logs ADD COLUMN ip TEXT DEFAULT ''")
    if "model" not in lcols:
        c.execute("ALTER TABLE logs ADD COLUMN model TEXT DEFAULT ''")
    if "detail" not in lcols:
        c.execute("ALTER TABLE logs ADD COLUMN detail TEXT DEFAULT ''")
    if "endpoint" not in lcols:
        c.execute("ALTER TABLE logs ADD COLUMN endpoint TEXT DEFAULT ''")
    if "req_body" not in lcols:
        c.execute("ALTER TABLE logs ADD COLUMN req_body TEXT DEFAULT ''")
    # Usage columns: idempotent, additive, existing rows keep valid zeros.
    for _ucol in ("input_tokens", "cached_tokens", "cache_creation_tokens", "output_tokens"):
        if _ucol not in lcols:
            c.execute(f"ALTER TABLE logs ADD COLUMN {_ucol} INTEGER DEFAULT 0")

    # translation_endpoints: add timeout_seconds migration for existing tables
    tcols = [r[1] for r in c.execute("PRAGMA table_info(translation_endpoints)").fetchall()]
    if "timeout_seconds" not in tcols:
        c.execute("ALTER TABLE translation_endpoints ADD COLUMN timeout_seconds REAL DEFAULT 120")
    if c.execute("SELECT 1 FROM settings WHERE key='admin_password'").fetchone() is None:
        admin = os.getenv("ADMIN_PASSWORD") or secrets.token_urlsafe(32)
        if len(admin.strip()) < 16 or not admin.isascii():
            raise ValueError("ADMIN_PASSWORD must contain at least 16 ASCII characters")
        c.execute("INSERT OR IGNORE INTO settings VALUES ('admin_password', ?)", (admin,))
    # Admin password is no longer stored in plaintext. The env var ADMIN_PASSWORD is
    # the source of truth; the settings table keeps only a SHA-256 digest so an
    # existing install keeps working and a DB leak yields no usable password.
    _env_pw = (os.getenv("ADMIN_PASSWORD") or "").strip()
    _row = c.execute("SELECT value FROM settings WHERE key='admin_password'").fetchone()
    _plain = (_row["value"] if _row and _row["value"] else "")
    _hrow = c.execute(
        "SELECT value FROM settings WHERE key='admin_password_sha256'").fetchone()
    _have_hash = bool(_hrow and _hrow["value"])
    if _env_pw:
        if not _have_hash or _plain:
            c.execute(
                "INSERT INTO settings(key, value) VALUES ('admin_password_sha256', ?) "
                "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                (_hash_password(_env_pw),))
        if _plain:
            c.execute("UPDATE settings SET value='' WHERE key='admin_password'")
    elif _plain:
        c.execute(
            "INSERT INTO settings(key, value) VALUES ('admin_password_sha256', ?) "
            "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            (_hash_password(_plain),))
        c.execute("UPDATE settings SET value='' WHERE key='admin_password'")
    elif not _have_hash:
        _gen = secrets.token_urlsafe(32)
        c.execute(
            "INSERT INTO settings(key, value) VALUES ('admin_password_sha256', ?) "
            "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            (_hash_password(_gen),))
        print("gateway: no ADMIN_PASSWORD set; generated a random admin password digest. "
              "Set ADMIN_PASSWORD in the environment to choose your own.")
    c.execute("DELETE FROM webshare_inventory WHERE url NOT IN (SELECT url FROM proxies)")
    c.commit()


# ----- settings -----
def _hash_password(password: str) -> str:
    """Digest used for the admin password; the plaintext never touches the DB."""
    return hashlib.sha256(str(password).encode("utf-8")).hexdigest()


def admin_password_digest() -> str:
    """Stored digest for dashboard auth, or '' when none is configured."""
    return str(get_setting("admin_password_sha256", "") or "")


def set_admin_password(password: str) -> None:
    """Store only the digest. The plaintext value row is always blanked."""
    with _lock:
        c = conn()
        c.execute(
            "INSERT INTO settings(key, value) VALUES ('admin_password_sha256', ?) "
            "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            (_hash_password(password),))
        c.execute("UPDATE settings SET value='' WHERE key='admin_password'")
        c.commit()


def get_setting(key, default=""):
    """Read a setting, falling back to DEFAULT_SETTINGS before the caller's default.

    Call sites used to carry their own literal fallback (`get_setting("max_retries",
    "10")`), so a tuned default here could be silently overridden by a stale literal
    somewhere else. DEFAULT_SETTINGS is now the single source of truth.
    """
    with _lock:
        row = conn().execute("SELECT value FROM settings WHERE key=?", (key,)).fetchone()
    if row is not None:
        return row["value"]
    return DEFAULT_SETTINGS.get(key, default)


def set_setting(key, value):
    with _lock:
        c = conn()
        c.execute(
            "INSERT INTO settings(key, value) VALUES (?, ?) "
            "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            (key, str(value)),
        )
        c.commit()


def update_settings(fields):
    """Validate a complete operator settings update before writing any row."""
    values = {}
    new_password = None
    for key, value in fields.items():
        if key == "admin_password":
            if not isinstance(value, str) or len(value.strip()) < 16 or not value.isascii():
                raise ValueError("Admin password must contain at least 16 ASCII characters")
            if (os.getenv("ADMIN_PASSWORD") or "").strip():
                raise ValueError(
                    "The admin password is managed by the ADMIN_PASSWORD environment "
                    "variable on this host; change it there instead.")
            # Only the digest is persisted; the plaintext must never reach the DB.
            new_password = value
            key = "admin_password_sha256"
            value = _hash_password(value)
        elif key not in DEFAULT_SETTINGS or key == "agent_brain_json":
            raise ValueError("Unknown or protected setting")
        if type(value) not in (str, int, float, bool):
            raise ValueError("Invalid setting value type")
        value = str(int(value)) if isinstance(value, bool) else str(value)
        default = DEFAULT_SETTINGS[key]
        if default in ("0", "1") and (key.startswith("fx_") or key in {
            "require_client_key", "dedicated_strict", "auto_rotation", "hot_pool_enabled",
            "hot_pool_api_test", "proxy_scanner_enabled", "github_fetcher_enabled",
        }):
            if value not in ("0", "1"):
                raise ValueError("Toggle must be 0 or 1")
        elif key == "dedicated_proxy_id" and value:
            if not value.isascii() or not value.isdecimal() or len(value) > 18:
                raise ValueError("Invalid dedicated proxy ID")
        elif key == "proxy_connect_timeout" and not value.strip():
            value = ""
        elif key == "proxy_connect_timeout" or default.replace(".", "", 1).isdigit():
            try:
                if key in {"failover_5xx_threshold", "hedging_concurrency", "hot_pool_concurrency",
                           "hot_pool_size", "keepalive_cnt", "max_retries", "proxy_scanner_batch",
                           "stream_fault_threshold"}:
                    number = int(value)
                else:
                    number = float(value)
            except ValueError:
                raise ValueError("Invalid numeric setting") from None
            upper = {"max_retries": 32, "hedging_concurrency": 32, "hot_pool_concurrency": 256,
                     "proxy_scanner_batch": 10000, "hot_pool_size": 10000}.get(key, 86400)
            if not math.isfinite(number) or not 0 <= number <= upper:
                raise ValueError("Numeric setting out of bounds")
            if not number and key not in {"proxy_connect_timeout", "keepalive_ping_interval",
                                          "retry_initial_delay", "retry_max_delay"}:
                raise ValueError("Numeric setting must be positive")
        elif (len(value) > 4096 or (key != "key_rotate_hint" and not value.isascii())
              or any(ord(char) < 32 for char in value)):
            raise ValueError("Invalid text setting")
        values[key] = value
    with _lock, conn() as c:
        c.executemany("INSERT INTO settings VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                      values.items())
        if new_password is not None:
            # Never leave an old plaintext copy behind after a password change.
            c.execute("UPDATE settings SET value='' WHERE key='admin_password'")


def get_all_settings():
    """All settings, with DEFAULT_SETTINGS filling any key the DB has never stored.

    forward() reads its timeouts and retry budget from this dict with its own inline
    fallbacks (`s.get("max_retries", "4")`), which quietly diverged from
    DEFAULT_SETTINGS. Merging here keeps one source of truth.
    """
    with _lock:
        rows = conn().execute("SELECT key, value FROM settings").fetchall()
    merged = dict(DEFAULT_SETTINGS)
    merged.update({r["key"]: r["value"] for r in rows})
    return merged


# ----- proxies -----
def list_proxies(limit=None):
    with _lock:
        if limit:
            return [dict(r) for r in conn().execute("SELECT * FROM proxies ORDER BY id LIMIT ?", (limit,)).fetchall()]
        return [dict(r) for r in conn().execute(
            "SELECT * FROM proxies ORDER BY id").fetchall()]

def count_proxies(enabled_only=False):
    with _lock:
        if enabled_only:
            return conn().execute("SELECT COUNT(*) FROM proxies WHERE enabled=1").fetchone()[0]
        return conn().execute("SELECT COUNT(*) FROM proxies").fetchone()[0]

def prune_proxies(mode, min_fails=3):
    """Delete proxies that are known bad. Returns how many rows were removed.

    Deliberately narrow: each mode names a condition that can be checked from stored
    data, so the assistant cannot be talked into a broad DELETE. An unrecognised mode
    removes nothing.

      unhealthy   status is unhealthy or banned
      failing     fail_count >= min_fails AND never succeeded
      unroutable  addresses that can never reach the internet from this host
    """
    if mode == "unhealthy":
        sql = "DELETE FROM proxies WHERE status IN ('unhealthy','banned')"
        params = ()
    elif mode == "failing":
        sql = ("DELETE FROM proxies WHERE COALESCE(fail_count,0) >= ? "
               "AND COALESCE(success_count,0) = 0")
        params = (max(1, int(min_fails)),)
    elif mode == "unroutable":
        sql = ("DELETE FROM proxies WHERE url LIKE '%0.0.0.0%' OR url LIKE '%127.0.0.%' "
               "OR url LIKE '%localhost%' OR url LIKE '%://192.168.%' OR url LIKE '%://10.%' "
               "OR url LIKE '%://172.16.%' OR url LIKE '%://172.17.%' "
               "OR url LIKE '%://169.254.%' OR url LIKE '%:0'")
        params = ()
    else:
        return 0
    with _lock:
        c = conn()
        cur = c.execute(sql, params)
        c.commit()
        return cur.rowcount


def proxy_counts():
    with _lock:
        rows = conn().execute("SELECT status, COUNT(*) as cnt FROM proxies GROUP BY status").fetchall()
        total = conn().execute("SELECT COUNT(*) FROM proxies").fetchone()[0]
        enabled = conn().execute("SELECT COUNT(*) FROM proxies WHERE enabled=1").fetchone()[0]
        res = {"total": total, "enabled": enabled, "ok": 0, "banned": 0, "unhealthy": 0, "unknown": 0}
        for r in rows:
            if r["status"] in res:
                res[r["status"]] = r["cnt"]
        return res

def get_untested_proxies(limit=50):
    query = ("SELECT * FROM proxies WHERE status='unknown' AND enabled=1 AND "
             + _ORDINARY_PROXY_SQL + " ORDER BY RANDOM() LIMIT ?")
    with _lock:
        return [dict(r) for r in conn().execute(query, (limit,)).fetchall()]

def get_best_proxies(limit=10, exclude_ids=None):
    if not exclude_ids:
        exclude_ids = [-1]
    placeholders = ",".join("?" for _ in exclude_ids)
    query = f"""
        SELECT * FROM proxies 
        WHERE enabled=1 AND status != 'banned' AND id NOT IN ({placeholders})
            AND {_ORDINARY_PROXY_SQL}
        ORDER BY 
            CASE status
                WHEN 'ok' THEN 0
                WHEN 'unknown' THEN 1
                WHEN 'unhealthy' THEN 2
                ELSE 3
            END ASC,
            latency_ms ASC
        LIMIT ?
    """
    with _lock:
        params = tuple(exclude_ids) + (limit,)
        return [dict(r) for r in conn().execute(query, params).fetchall()]

def get_batch_test_candidates(limit=10):
    query = f"""
        SELECT * FROM proxies
        WHERE {_ORDINARY_PROXY_SQL}
        ORDER BY 
            CASE 
                WHEN enabled=1 AND status IN ('ok', 'unknown') THEN 0
                WHEN enabled=1 AND status IN ('unhealthy', 'banned') THEN 1
                ELSE 2
            END ASC,
            last_checked ASC
        LIMIT ?
    """
    with _lock:
        return [dict(r) for r in conn().execute(query, (limit,)).fetchall()]

def get_hot_pool_candidates(limit=50):
    """Get top proxy candidates for hot pool testing, sorted by latency.
    
    Includes ALL statuses so the hot pool can rediscover recovered proxies.
    """
    query = f"""
        SELECT * FROM proxies
        WHERE {_ORDINARY_PROXY_SQL}
        ORDER BY 
            CASE status
                WHEN 'ok' THEN 0
                WHEN 'unknown' THEN 1
                WHEN 'unhealthy' THEN 2
                WHEN 'banned' THEN 3
                ELSE 4
            END ASC,
            latency_ms ASC
        LIMIT ?
    """
    with _lock:
        return [dict(r) for r in conn().execute(query, (limit,)).fetchall()]

def delete_dead_proxies(cutoff_time):
    with _lock:
        c = conn()
        # Delete banned/unhealthy outright
        cur = c.execute("DELETE FROM proxies WHERE status IN ('banned', 'unhealthy') AND " + _ORDINARY_PROXY_SQL)
        # Delete stale 'ok' proxies (not checked in last 24h)
        c.execute("DELETE FROM proxies WHERE status = 'ok' AND last_checked > 0 AND last_checked < ? AND "
                  + _ORDINARY_PROXY_SQL, (cutoff_time,))
        c.commit()
        return cur.rowcount

def delete_old_disabled_proxies(cutoff_time):
    with _lock:
        c = conn()
        cur = c.execute("DELETE FROM proxies WHERE enabled=0 AND last_checked > 0 AND last_checked < ? AND "
                        + _ORDINARY_PROXY_SQL, (cutoff_time,))
        c.commit()
        return cur.rowcount


def search_proxies(q="", limit=100, offset=0, status=""):
    """Server-side proxy search/paging.

    The dashboard used to fetch a flat first-200 slice while displaying the true
    total, so filtering or "Show all" quietly missed the other 15k rows. Searching
    and paging now happen in SQL against the whole table.
    """
    where, params = [], []
    if q:
        where.append("(url LIKE ? OR COALESCE(status,'') LIKE ? OR COALESCE(exit_ip,'') LIKE ?)")
        like = f"%{q}%"
        params += [like, like, like]
    if status:
        where.append("status = ?")
        params.append(status)
    clause = ("WHERE " + " AND ".join(where)) if where else ""
    with _lock:
        c = conn()
        total = c.execute(f"SELECT COUNT(*) FROM proxies {clause}", params).fetchone()[0]
        rows = c.execute(
            f"SELECT * FROM proxies {clause} ORDER BY "
            "CASE status WHEN 'ok' THEN 0 WHEN 'unknown' THEN 1 WHEN 'unhealthy' THEN 2 ELSE 3 END, "
            "latency_ms, id LIMIT ? OFFSET ?",
            params + [max(1, min(int(limit), 500)), max(0, int(offset))]).fetchall()
    return {"proxies": [dict(r) for r in rows], "matched": total}


def get_proxy(pid):
    with _lock:
        row = conn().execute("SELECT * FROM proxies WHERE id=?", (pid,)).fetchone()
    return dict(row) if row else None


def get_webshare_proxies(account=None):
    """Return enabled exits, recovering old health verdicts on provider inventory."""
    scope = " AND url IN (SELECT url FROM webshare_inventory WHERE account=?)" if account else ""
    params = (account,) if account else ()
    base = "SELECT * FROM proxies WHERE enabled=1 AND NOT (" + _ORDINARY_PROXY_SQL + ")"
    order = " ORDER BY latency_ms, id"
    with _lock, conn() as c:
        rows = c.execute(
            base + " AND (status='ok' OR ((" + _RECOVERABLE_WEBSHARE_SQL
            + ") AND url IN (SELECT url FROM webshare_inventory)))" + scope + order, params,
        ).fetchall()
        if any(row["status"] != "ok" for row in rows):
            _recover_webshare_inventory(c, account)
            rows = c.execute(base + " AND status='ok'" + scope + order, params).fetchall()
    return [dict(row) for row in rows]


def has_webshare_inventory(account):
    """An imported provider snapshot may be empty."""
    with _lock:
        return conn().execute(
            "SELECT 1 FROM webshare_inventory_snapshots WHERE account=? UNION ALL "
            "SELECT 1 FROM webshare_inventory WHERE account=? LIMIT 1", (account, account),
        ).fetchone() is not None


def _recover_webshare_inventory(c, account):
    scope = " WHERE account=?" if account else ""
    c.execute(
        "UPDATE proxies SET status='ok', fail_count=0, note='' WHERE enabled=1 AND ("
        + _RECOVERABLE_WEBSHARE_SQL
        + ") AND url IN (SELECT url FROM webshare_inventory" + scope + ")",
        (account,) if account else (),
    )


def mark_webshare_exit_unhealthy(url, note=""):
    """Retire a Webshare exit that keeps failing transport checks.

    Nobody marked these before, so a dead exit stayed `status=ok` and the router
    kept trusting it long after the provider had replaced it.
    """
    with _lock, conn() as c:
        c.execute(
            "UPDATE proxies SET status='webshare_stale' WHERE url=? AND provider='webshare' "
            "AND status IN ('ok','unknown','checking')",
            (url,),
        )


def rewrite_webshare_inventory_scheme(scheme, allowed_schemes=("socks5h", "socks5", "http", "https")):
    """Point every stored Webshare exit at `scheme`, keeping creds/host/port.

    Rows written before the scheme became configurable are plain http://, which
    carries the exit's 60s first-byte ceiling. Rewriting them at the source lets
    the router use the new scheme immediately instead of waiting for the next
    provider fetch to replace every row. Idempotent; returns rows rewritten.
    """
    scheme = (scheme or "").strip().lower()
    if scheme not in allowed_schemes:
        return 0
    rewritten = 0
    with _lock, conn() as c:
        rows = c.execute("SELECT url FROM proxies WHERE provider='webshare'").fetchall()
        for (url,) in rows:
            if "://" not in url:
                continue
            current, rest = url.split("://", 1)
            if current == scheme:
                continue
            new = scheme + "://" + rest
            # webshare_inventory.url has a FOREIGN KEY onto proxies(url), so the
            # parent key cannot move while a child still points at the old value.
            # Retire the children first, move the parent, then re-point them.
            accounts = [r[0] for r in c.execute(
                "SELECT account FROM webshare_inventory WHERE url=?", (url,)).fetchall()]
            c.execute("DELETE FROM webshare_inventory WHERE url=?", (url,))
            if c.execute("SELECT 1 FROM proxies WHERE url=? LIMIT 1", (new,)).fetchone():
                # Target already exists, so the stale row is a duplicate.
                c.execute("DELETE FROM proxies WHERE url=?", (url,))
            else:
                c.execute("UPDATE proxies SET url=?, ptype=? WHERE url=?", (new, scheme, url))
                c.executemany("INSERT OR IGNORE INTO webshare_inventory(account, url) VALUES (?, ?)",
                              [(account, new) for account in accounts])
            rewritten += 1
    return rewritten


def upsert_webshare_inventory(proxies, account=""):
    """Commit current provider inventory and clear stale health verdicts on live exits."""
    with _lock, conn() as c:
        c.executemany(
            "INSERT INTO proxies(url, label, ptype, provider, status, exit_ip) "
            "VALUES (?, 'Webshare', ?, 'webshare', 'ok', ?) "
            "ON CONFLICT(url) DO UPDATE SET provider='webshare', exit_ip=excluded.exit_ip, "
            "ptype=excluded.ptype, "
            "status=CASE WHEN proxies.status IN ('unknown','webshare_stale') THEN 'ok' ELSE proxies.status END",
            [(proxy["url"],
              proxy["url"].split("://", 1)[0] if "://" in proxy["url"] else "http",
              proxy["exit_ip"]) for proxy in proxies],
        )
        if account:
            c.execute("INSERT OR IGNORE INTO webshare_inventory_snapshots(account) VALUES (?)", (account,))
            old = {row[0] for row in c.execute("SELECT url FROM webshare_inventory WHERE account=?", (account,))}
            current = {proxy["url"] for proxy in proxies}
            c.executemany("INSERT OR IGNORE INTO webshare_inventory(account, url) VALUES (?, ?)",
                          [(account, url) for url in current - old])
            c.executemany("DELETE FROM webshare_inventory WHERE account=? AND url=?",
                          [(account, url) for url in old - current])
            c.executemany("UPDATE proxies SET status='webshare_stale' WHERE url=? "
                          "AND (status='ok' OR " + _RECOVERABLE_WEBSHARE_SQL + ") "
                          "AND NOT EXISTS (SELECT 1 FROM webshare_inventory WHERE url=proxies.url)",
                          [(url,) for url in old - current])
            _recover_webshare_inventory(c, account)


def record_webshare_success(pid, latency_ms=0):
    with _lock, conn() as c:
        c.execute(
            "UPDATE proxies SET success_count=COALESCE(success_count,0)+1, last_used=?, "
            "latency_ms=COALESCE(NULLIF(?,0),latency_ms) "
            "WHERE id=? AND enabled=1 AND status='ok' AND NOT (" + _ORDINARY_PROXY_SQL + ")",
            (time.time(), latency_ms, pid),
        )


def add_proxy(url, label="", ptype="http"):
    with _lock:
        c = conn()
        c.execute("INSERT OR IGNORE INTO proxies(url, label, ptype) VALUES (?, ?, ?)", (url, label, ptype))
        c.commit()
        return c.total_changes


def bulk_add(urls):
    added = 0
    with _lock:
        c = conn()
        for u in urls:
            before = c.total_changes
            c.execute("INSERT OR IGNORE INTO proxies(url) VALUES (?)", (u,))
            added += (c.total_changes - before)
        c.commit()
    return added


def import_proxies(rows):
    with _lock, conn() as c:
        return c.executemany(
            "INSERT OR IGNORE INTO proxies (url,label,ptype,enabled,latency_ms) VALUES (?,?,?,1,9999)",
            rows,
        ).rowcount


def enabled_proxy_ids(ids):
    if not ids:
        return set()
    with _lock:
        return {row[0] for row in conn().execute(
            f"SELECT id FROM proxies WHERE enabled=1 AND id IN ({','.join('?' for _ in ids)})", ids,
        )}


def update_proxy(pid, *, ordinary_only=False, **fields):
    fields = {k: v for k, v in fields.items() if k in _PROXY_COLS}
    if not fields:
        return
    cols = ", ".join(f"{k}=?" for k in fields)
    vals = list(fields.values()) + [pid]
    scope = " AND " + _ORDINARY_PROXY_SQL if ordinary_only else ""
    with _lock:
        c = conn()
        c.execute(f"UPDATE proxies SET {cols} WHERE id=?" + scope, vals)
        c.commit()


def delete_proxy(pid):
    with _lock:
        c = conn()
        c.execute("DELETE FROM proxies WHERE id=?", (pid,))
        c.commit()


# ----- keywords -----
def list_keywords():
    with _lock:
        return [dict(r) for r in conn().execute(
            "SELECT * FROM keywords ORDER BY id").fetchall()]


def add_keyword(value, mode="redact", replacement="[REDACTED]"):
    with _lock:
        c = conn()
        cur = c.execute(
            "INSERT INTO keywords(value, mode, replacement) VALUES (?, ?, ?)",
            (value, mode, replacement or "[REDACTED]"),
        )
        c.commit()
        return cur.lastrowid


def update_keyword(kid, **fields):
    allowed = {"value", "mode", "replacement", "enabled"}
    fields = {k: v for k, v in fields.items() if k in allowed}
    if not fields:
        return
    cols = ", ".join(f"{k}=?" for k in fields)
    vals = list(fields.values()) + [kid]
    with _lock:
        c = conn()
        c.execute(f"UPDATE keywords SET {cols} WHERE id=?", vals)
        c.commit()


def delete_keyword(kid):
    with _lock:
        c = conn()
        c.execute("DELETE FROM keywords WHERE id=?", (kid,))
        c.commit()


# ----- logs -----
def add_log(**f):
    preview = validate_api_key_preview(f.pop("api_key_preview", None))
    f = sanitize_log_fields(f)
    with _lock:
        c = conn()
        c.execute(
            "INSERT INTO logs(ts, method, path, status, proxy, attempts, stream, redactions, ms, note, ip, model, detail, endpoint, source, req_body, req_id, final, response_snippet, api_key_preview, input_tokens, cached_tokens, cache_creation_tokens, output_tokens) "
            "VALUES (:ts, :method, :path, :status, :proxy, :attempts, :stream, :redactions, :ms, :note, :ip, :model, :detail, :endpoint, :source, :req_body, :req_id, :final, :response_snippet, :api_key_preview, :input_tokens, :cached_tokens, :cache_creation_tokens, :output_tokens)",
            {
                "ts": f.get("ts", time.time()),
                "method": f.get("method", ""),
                "path": f.get("path", ""),
                "status": f.get("status", 0),
                "proxy": f.get("proxy", ""),
                "attempts": f.get("attempts", 0),
                "stream": f.get("stream", 0),
                "redactions": f.get("redactions", 0),
                "ms": f.get("ms", 0),
                "note": f.get("note", ""),
                "ip": f.get("ip", ""),
                "model": f.get("model", ""),
                "detail": f.get("detail", ""),
                "endpoint": f.get("endpoint", ""),
                "source": f.get("source", ""),
                "req_body": f.get("req_body", ""),
                "req_id": f.get("req_id", ""),
                "final": 1 if f.get("final") else 0,
                "response_snippet": (f.get("response_snippet") or "")[:6000],
                "api_key_preview": preview,
                "input_tokens": int(f.get("input_tokens") or 0),
                "cached_tokens": int(f.get("cached_tokens") or 0),
                "cache_creation_tokens": int(f.get("cache_creation_tokens") or 0),
                "output_tokens": int(f.get("output_tokens") or 0),
            },
        )
        # keep last 500
        c.execute("DELETE FROM logs WHERE id NOT IN (SELECT id FROM logs ORDER BY id DESC LIMIT 500)")
        c.commit()


def _serialize_log(row):
    fields = dict(row)
    preview = validate_api_key_preview(fields.pop("api_key_preview", None))
    return dict(sanitize_log_fields(fields), api_key_preview=preview)


def recent_logs(limit=100, after_id=None):
    """Recent log rows, newest first.

    `after_id` returns only rows newer than that id, which lets the dashboard poll
    frequently without re-sending the whole list \u2014 the live view used to wait for the
    12s full-state refresh (which also re-serialised every setting, endpoint and 200
    proxies) just to show a new line.

    req_body is excluded: it can be 3 KB per row and the list view never shows it.
    The detail modal reads it via log_detail().
    """
    cols = ("id, ts, method, path, status, proxy, attempts, stream, redactions, ms, "
            "note, ip, model, endpoint, source, detail, req_id, final, api_key_preview")
    with _lock:
        c = conn()
        if after_id:
            rows = c.execute(f"SELECT {cols} FROM logs WHERE id>? ORDER BY id DESC LIMIT ?",
                             (int(after_id), limit)).fetchall()
        else:
            rows = c.execute(f"SELECT {cols} FROM logs ORDER BY id DESC LIMIT ?",
                             (limit,)).fetchall()
    return [_serialize_log(r) for r in rows]


def log_detail(log_id):
    """Full row including req_body, for the detail modal only."""
    with _lock:
        r = conn().execute("SELECT * FROM logs WHERE id=?", (int(log_id),)).fetchone()
    return _serialize_log(r) if r else None


def clear_logs():
    with _lock:
        c = conn()
        c.execute("DELETE FROM logs")
        c.commit()


# ----- endpoints (multi-provider failover) -----
def list_endpoints():
    with _lock:
        return [dict(r) for r in conn().execute(
            "SELECT * FROM endpoints ORDER BY priority, id").fetchall()]


def get_endpoint(eid):
    """One endpoint row as a dict, or None. Used to read stored secrets before an
    update so a masked-value echo from the dashboard doesn't overwrite them."""
    with _lock:
        row = conn().execute(
            "SELECT * FROM endpoints WHERE id=?", (eid,)).fetchone()
        return dict(row) if row else None


def endpoint_key_state(eid, now):
    with _lock:
        c = conn()
        state = c.execute("SELECT * FROM endpoint_key_state WHERE endpoint_id=?", (eid,)).fetchone()
        exhausted = c.execute("SELECT key_hash, exhausted_until FROM endpoint_key_exhaustion "
                              "WHERE endpoint_id=? AND exhausted_until>?", (eid, now))
        return dict(state) if state else {}, dict(exhausted.fetchall())


def endpoint_key_attempt_revision(eid, revision):
    """Use a newer targeted-reset revision without adopting a newer key list."""
    with _lock:
        row = conn().execute(
            "SELECT e.key_revision, r.revision FROM endpoints e LEFT JOIN endpoint_key_reset_revision r "
            "ON r.endpoint_id=e.id AND r.key_hash='' WHERE e.id=?", (eid,)
        ).fetchone()
    return row[0] if row and (row[1] or 0) <= revision else revision


def _spare_key_list(raw):
    """Non-empty spare keys stored as the endpoint's extra_keys JSON list."""
    try:
        spares = json.loads(raw or "[]")
    except (TypeError, ValueError):
        return []
    if not isinstance(spares, list):
        return []
    return [key for key in spares if key]


def select_endpoint_key(eid, hashes, now, failed_hash=None, until=None, *, prefer_first=False, excluded=(),
                        key_revision=None):
    """Choose the key this endpoint should spend, and park the one that just failed.

    v3.0.6: a single-key endpoint never parks its only key. Providers answer 402/429
    and quota phrases for many reasons that have nothing to do with the key being
    unusable (balance, per-minute limit, a bad model), and parking the only key
    turned one refusal into a self-inflicted lockout until the daily reset. With
    <= 1 saved key there is nothing to rotate TO, so the mark is pure loss: no row is
    written and any stale row from an earlier revision is ignored, so the key stays
    usable until the operator edits or disables it. Multi-key endpoints keep the
    existing rotation + daily-reset behaviour untouched.

    The predicate is the endpoint's SAVED key count, never the length of ``hashes``:
    callers legitimately pass a one-element candidate list (a targeted single-key
    probe) for endpoints that hold several keys, and reading the argument alone
    would silently stop recording real rotation failures.
    """
    single_key = False
    with _lock, conn() as c:
        c.execute("BEGIN IMMEDIATE")
        saved = c.execute("SELECT api_key, extra_keys FROM endpoints WHERE id=?", (eid,)).fetchone()
        if saved:
            spares = _spare_key_list(saved[1])
            single_key = (1 if (saved[0] or "") else 0) + len(spares) <= 1
        endpoint = c.execute("SELECT key_revision FROM endpoints WHERE id=?", (eid,)).fetchone()
        if not endpoint:
            return next((key for key in hashes if key not in excluded and key != failed_hash), None), None
        current = key_revision is None or endpoint[0] == key_revision
        can_record = current
        if not current and failed_hash is not None:
            revision = c.execute(
                "SELECT max(revision) FROM endpoint_key_reset_revision WHERE endpoint_id=? AND key_hash IN ('',?)",
                (eid, failed_hash),
            ).fetchone()[0]
            can_record = (revision or 0) <= key_revision
        if can_record and failed_hash is not None and not single_key:
            c.execute("INSERT INTO endpoint_key_exhaustion VALUES (?,?,?) ON CONFLICT(endpoint_id,key_hash) "
                      "DO UPDATE SET exhausted_until=max(exhausted_until,excluded.exhausted_until)",
                      (eid, failed_hash, until))
        blocked = {} if single_key else dict(c.execute(
            "SELECT key_hash,exhausted_until FROM endpoint_key_exhaustion "
            "WHERE endpoint_id=? AND exhausted_until>?", (eid, now)).fetchall())
        row = c.execute("SELECT active_hash FROM endpoint_key_state WHERE endpoint_id=?", (eid,)).fetchone()
        healthy = [key for key in hashes if key not in blocked and key not in excluded]
        if not healthy:
            until = min(blocked[key] for key in hashes) if hashes and all(key in blocked for key in hashes) else None
            return None, until
        chosen = row[0] if not prefer_first and row and row[0] in healthy else healthy[0]
        if not current:
            return chosen, None
        c.execute("INSERT INTO endpoint_key_state(endpoint_id,active_hash) VALUES (?,?) "
                  "ON CONFLICT(endpoint_id) DO UPDATE SET active_hash=excluded.active_hash "
                  "WHERE active_hash!=excluded.active_hash", (eid, chosen))
        return chosen, None


def record_endpoint_exit(eid, key_hash, exit_ip, provider_scope, *, key_revision=None):
    with _lock, conn() as c:
        c.execute("UPDATE endpoint_key_state SET routed_hash=?,exit_ip=?,provider_scope=? "
                  "WHERE endpoint_id=? AND active_hash=? AND "
                  "(routed_hash!=? OR exit_ip!=? OR provider_scope!=?) "
                  "AND (? IS NULL OR EXISTS (SELECT 1 FROM endpoints WHERE id=? AND key_revision=?))",
                  (key_hash, exit_ip, provider_scope, eid, key_hash, key_hash, exit_ip, provider_scope,
                   key_revision, eid, key_revision))


def _key_hash(value):
    """Same fingerprint webshare.key_fingerprint() uses (sha256 hex). Kept local
    because webshare imports db, so db cannot import webshare."""
    return hashlib.sha256(str(value or "").encode("utf-8")).hexdigest()


def _clear_key_cooldown(c, eid, key_hash):
    """Drop ONE key's exhaustion mark for this endpoint."""
    c.execute("DELETE FROM endpoint_key_exhaustion WHERE endpoint_id=? AND key_hash=?",
              (eid, key_hash))


def _point_active_at_primary(c, eid):
    """Make the endpoint's PRIMARY key the one the next request spends.

    The active key is sticky on purpose (a healthy key keeps serving), but that
    stickiness is poison once the operator replaces the key itself. Measured on
    the live DB before this fix: primary hash 0f1ada..., active hash cc94ec...
    which was extra key #9, and no exhaustion rows at all - so nothing ever moved
    the pointer. The gateway kept spending that spare whose balance was gone while
    the freshly funded $25 primary key was never tried, and the Chat modal kept
    answering "This endpoint is out of credit" no matter how often the key was
    saved, promoted or reset.

    Pointing the pointer (rather than deleting it) keeps selection stable across a
    stale key list, because selection resolves keys by hash.
    """
    row = c.execute("SELECT api_key FROM endpoints WHERE id=?", (eid,)).fetchone()
    primary = (row[0] if row else "") or ""
    if not primary:
        setting = c.execute("SELECT value FROM settings WHERE key='gateway_key'").fetchone()
        primary = (setting[0] if setting else "") or ""
    if primary:
        c.execute("INSERT INTO endpoint_key_state(endpoint_id,active_hash) VALUES (?,?) "
                  "ON CONFLICT(endpoint_id) DO UPDATE SET active_hash=excluded.active_hash, "
                  "routed_hash='',exit_ip='',provider_scope=''", (eid, _key_hash(primary)))
    else:
        c.execute("DELETE FROM endpoint_key_state WHERE endpoint_id=?", (eid,))


def reset_endpoint_keys(eid, key_hash=None, *, key_revision=None):
    with _lock, conn() as c:
        c.execute("BEGIN IMMEDIATE")
        _check_key_revision(c, eid, key_revision)
        if key_hash is None:
            c.execute("DELETE FROM endpoint_key_exhaustion WHERE endpoint_id=?", (eid,))
            _point_active_at_primary(c, eid)
        else:
            _clear_key_cooldown(c, eid, key_hash)
            active = c.execute("SELECT active_hash FROM endpoint_key_state WHERE endpoint_id=?",
                               (eid,)).fetchone()
            if active and active[0] == key_hash:
                _point_active_at_primary(c, eid)
        c.execute("UPDATE endpoints SET key_revision=key_revision+1 WHERE id=?", (eid,))
        _invalidate_key_outcomes(c, eid, key_hash)


def _invalidate_key_outcomes(c, eid, key_hash=None):
    if key_hash is None:
        c.execute("DELETE FROM endpoint_key_reset_revision WHERE endpoint_id=?", (eid,))
    c.execute("INSERT OR REPLACE INTO endpoint_key_reset_revision "
              "SELECT id,?,key_revision FROM endpoints WHERE id=?", (key_hash or "", eid))


def clear_endpoint_exhausted(eid, key_revision):
    with _lock, conn() as c:
        return c.execute("UPDATE endpoints SET status='unknown' "
                         "WHERE id=? AND key_revision=? AND status='exhausted'", (eid, key_revision)).rowcount


def promote_endpoint_key(eid, index, *, key_revision=None):
    with _lock, conn() as c:
        c.execute("BEGIN IMMEDIATE")
        _check_key_revision(c, eid, key_revision)
        row = c.execute("SELECT api_key,extra_keys FROM endpoints WHERE id=?", (eid,)).fetchone()
        if not row:
            return False
        try:
            extra = json.loads(row[1] or "[]")
            if not isinstance(extra, list) or not 0 <= index < len(extra) or not extra[index]:
                return False
            primary = extra.pop(index)
        except (ValueError, TypeError):
            return False
        if row[0] and row[0] != primary:
            extra.insert(0, row[0])
        c.execute("UPDATE endpoints SET api_key=?,extra_keys=?,key_revision=key_revision+1 WHERE id=?",
                  (primary, json.dumps(extra), eid))
        _invalidate_key_outcomes(c, eid)
        # The promoted key is the one to spend from now on: clear the cooldown it
        # may carry and move the active pointer onto it.
        _clear_key_cooldown(c, eid, _key_hash(primary))
        _point_active_at_primary(c, eid)
        return True


def claim_webshare_replacement(plan_id, old_ip, now, until):
    with _lock, conn() as c:
        record = c.execute("INSERT INTO webshare_replacement_state VALUES (?,?,?,'') "
                           "ON CONFLICT(plan_id) DO UPDATE SET old_ip=excluded.old_ip, "
                           "cooldown_until=excluded.cooldown_until,error='' "
                           "WHERE cooldown_until<=? AND old_ip!=excluded.old_ip RETURNING plan_id",
                           (plan_id, old_ip, until, now)).fetchone()
        return record is not None


def webshare_replacement_error(plan_id, error=None):
    with _lock, conn() as c:
        if error is not None:
            c.execute("UPDATE webshare_replacement_state SET error=? WHERE plan_id=?", (error, plan_id))
        row = c.execute("SELECT error FROM webshare_replacement_state WHERE plan_id=?", (plan_id,)).fetchone()
        return row[0] if row else ""


def _normalize_max_output_tokens(value):
    """Parse an optional endpoint max_output_tokens setting (None/blank = Auto)."""
    if value is None or (isinstance(value, str) and value.strip() == ""):
        return None
    if isinstance(value, bool):
        raise ValueError("max_output_tokens must be a positive integer or null")
    try:
        if isinstance(value, float) and not value.is_integer():
            raise ValueError
        iv = int(value.strip() if isinstance(value, str) else value)
    except (TypeError, ValueError):
        raise ValueError("max_output_tokens must be a positive integer or null") from None
    if iv < 1:
        raise ValueError("max_output_tokens must be a positive integer or null")
    return iv


def add_endpoint(url, api_mode="anthropic_messages", api_key="", model_override="", name="", max_output_tokens=None):
    """Insert an endpoint and return (added, endpoint_id).

    The same url may be added repeatedly \u2014 one row per API key, since providers meter
    quota per key. Previously a UNIQUE(url) index silently dropped the second one while
    the caller reported success.

    The old return value was `c.total_changes`, which counts every change since the
    connection was opened, so the API answered things like {"added": 11990}.
    """
    max_out = _normalize_max_output_tokens(max_output_tokens)
    with _lock:
        c = conn()
        count = c.execute("SELECT COUNT(*) FROM endpoints").fetchone()[0]
        is_primary = 1 if count == 0 else 0
        nxt = c.execute("SELECT COALESCE(MAX(priority),0)+1 FROM endpoints").fetchone()[0]
        # Model-aware default for the sampling switch: an endpoint added for a model
        # that rejects temperature/top_p starts OFF, everything else starts ON.
        low = (model_override or "").lower()
        forward_sampling = 0 if ("astra" in low or "-sol" in low) else 1
        cur = c.execute(
            "INSERT INTO endpoints(url, api_mode, api_key, model_override, priority, is_primary, name, forward_sampling, max_output_tokens) "
            "VALUES (?,?,?,?,?,?,?,?,?)",
            (url, api_mode, api_key, model_override, nxt, is_primary, name or "", forward_sampling, max_out))
        c.commit()
        return (1 if cur.rowcount else 0), cur.lastrowid


class EndpointKeysChanged(ValueError):
    pass


def _check_key_revision(c, eid, expected):
    if expected is not None:
        row = c.execute("SELECT key_revision FROM endpoints WHERE id=?", (eid,)).fetchone()
        if not row or row[0] != expected:
            raise EndpointKeysChanged("Saved API keys changed. Reopen Endpoint Settings and try again.")


def update_endpoint(eid, *, key_revision=None, **fields):
    allowed_ENDPOINT_COLS = {"url", "api_mode", "api_key", "enabled", "priority", "status", "note", "is_primary", "name", "model_override", "failover_trigger_keywords", "endpoint_failover_keywords", "scrape_do_token", "custom_proxies", "proxy_priority", "proxy_fallback", "extra_keys", "key_failover_keywords", "fx_flags", "fx_upstream_streaming", "translation_config"}
    allowed_ENDPOINT_COLS.update({"use_webshare_proxy", "webshare_auto_switch_on_key_change", "webshare_api_key",
                                  "strip_cross_resource_responses_ids", "daily_key_reset_ist",
                                  "forward_sampling", "max_output_tokens", "serial_queue_enabled",
                                  "claude_mimicry", "codex_mimicry", "user_agent_override"})
    fields = {k: v for k, v in fields.items() if k in allowed_ENDPOINT_COLS}
    for field in ("use_webshare_proxy", "webshare_auto_switch_on_key_change",
                  "strip_cross_resource_responses_ids", "serial_queue_enabled",
                  "claude_mimicry", "codex_mimicry"):
        if field in fields:
            if fields[field] not in (True, False, 0, 1, "0", "1"):
                raise ValueError(f"{field} must be boolean or 0/1")
            fields[field] = int(fields[field])
    if "user_agent_override" in fields:
        value = fields["user_agent_override"]
        if (not isinstance(value, str) or not value.isascii()
                or "\r" in value or "\n" in value):
            raise ValueError("User-Agent override must be an ASCII string")
    if "forward_sampling" in fields:
        value = fields["forward_sampling"]
        if value is None or value == "":
            fields["forward_sampling"] = None
        elif value in (True, False, 0, 1, "0", "1"):
            fields["forward_sampling"] = int(value)
        else:
            raise ValueError("forward_sampling must be 0, 1 or null")
    if "max_output_tokens" in fields:
        fields["max_output_tokens"] = _normalize_max_output_tokens(fields["max_output_tokens"])
    if "daily_key_reset_ist" in fields and (not isinstance(fields["daily_key_reset_ist"], str)
            or not re.fullmatch(r"(?:[01][0-9]|2[0-3]):[0-5][0-9]", fields["daily_key_reset_ist"])):
        raise ValueError("Daily key reset time must be HH:MM IST")
    if not fields:
        return
    with _lock, conn() as c:
        c.execute("BEGIN IMMEDIATE")
        _check_key_revision(c, eid, key_revision)
        if "api_key" in fields or "extra_keys" in fields:
            row = c.execute("SELECT api_key,extra_keys,key_revision FROM endpoints WHERE id=?", (eid,)).fetchone()
            if row and any(row[key] != fields[key] for key in ("api_key", "extra_keys") if key in fields):
                fields["key_revision"] = row["key_revision"] + 1
        cols = ", ".join(f"{k}=?" for k in fields)
        c.execute(f"UPDATE endpoints SET {cols} WHERE id=?", list(fields.values()) + [eid])
        if "key_revision" in fields:
            _invalidate_key_outcomes(c, eid)
        if "api_key" in fields:
            # The PRIMARY secret itself was replaced: clear whatever cooldown that
            # key carried and spend it next. Without this the sticky active key
            # kept serving, so a newly funded primary was never used and the
            # endpoint answered "out of credit" forever. A spare-only edit
            # deliberately leaves the running key selection untouched.
            _clear_key_cooldown(c, eid, _key_hash(fields["api_key"]))
            _point_active_at_primary(c, eid)


def delete_endpoint(eid):
    with _lock:
        c = conn()
        c.execute("DELETE FROM endpoints WHERE id=?", (eid,))
        c.commit()


# --- translation backends (custom LLM translators, 2026-09-14) ---
_TRANSLATION_ENDPOINT_COLS = {
    "name", "kind", "url", "api_key", "model", "api_mode", "system_prompt",
    "rpm", "chunk_chars", "max_output_tokens", "timeout_seconds",
    "custom_proxies", "proxy_priority", "proxy_fallback", "priority",
    "enabled",
}


def add_translation_endpoint(name, kind="llm", url="", api_key="", model="",
                             api_mode="chat_completions", system_prompt="",
                             rpm=0, chunk_chars=4000, max_output_tokens=0,
                             timeout_seconds=120, custom_proxies="[]", proxy_priority="[]",
                             proxy_fallback=1):
    """Insert a custom LLM translation backend. Returns (added, id)."""
    with _lock:
        c = conn()
        nxt = c.execute(
            "SELECT COALESCE(MAX(priority),-1)+1 FROM translation_endpoints").fetchone()[0]
        cur = c.execute(
            "INSERT INTO translation_endpoints"
            "(name, kind, url, api_key, model, api_mode, system_prompt,"
            " rpm, chunk_chars, max_output_tokens, timeout_seconds, custom_proxies,"
            " proxy_priority, proxy_fallback, priority, enabled)"
            " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,? ,1)",
            (name, kind, url, api_key, model, api_mode, system_prompt,
             int(rpm or 0), int(chunk_chars or 4000), int(max_output_tokens or 0),
             float(timeout_seconds or 120), custom_proxies or "[]", proxy_priority or "[]",
             int(proxy_fallback if proxy_fallback is not None else 1), nxt))
        c.commit()
        return (1 if cur.rowcount else 0), cur.lastrowid


def list_translation_endpoints():
    c = conn()
    rows = c.execute(
        "SELECT * FROM translation_endpoints ORDER BY priority, id").fetchall()
    return [dict(r) for r in rows]


def get_translation_endpoint(eid):
    c = conn()
    r = c.execute(
        "SELECT * FROM translation_endpoints WHERE id=?", (eid,)).fetchone()
    return dict(r) if r else None


def update_translation_endpoint(eid, **fields):
    fields = {k: v for k, v in fields.items()
              if k in _TRANSLATION_ENDPOINT_COLS}
    if not fields:
        return
    cols = ", ".join(f"{k}=?" for k in fields)
    with _lock:
        c = conn()
        c.execute(f"UPDATE translation_endpoints SET {cols} WHERE id=?",
                  list(fields.values()) + [eid])
        c.commit()


def delete_translation_endpoint(eid):
    with _lock:
        c = conn()
        c.execute("DELETE FROM translation_endpoints WHERE id=?", (eid,))
        c.commit()


def set_primary_endpoint(eid):
    """Make one endpoint the first routing target.

    `priority` is the single source of truth for try-order, so promoting an
    endpoint means moving it to priority 0 and pushing everything else down.
    is_primary stays in sync purely as a display flag, which keeps the dashboard
    order and the forwarder's real order from ever disagreeing. eid=0 -> none.
    """
    with _lock:
        c = conn()
        c.execute("UPDATE endpoints SET is_primary=0")
        if eid:
            rest = [r[0] for r in c.execute(
                "SELECT id FROM endpoints WHERE id!=? ORDER BY priority, id", (eid,)).fetchall()]
            c.execute("UPDATE endpoints SET is_primary=1, enabled=1, priority=0 WHERE id=?", (eid,))
            for i, other in enumerate(rest, start=1):
                c.execute("UPDATE endpoints SET priority=? WHERE id=?", (i, other))
        c.commit()


def reorder_endpoints(ids):
    """Persist an explicit try-order: ids[0] is tried first, ids[1] next, ...

    The first ENABLED id also becomes primary so the star in the dashboard always
    marks the endpoint that actually receives the first request. Any endpoint not
    named in `ids` keeps its relative order after the listed ones.
    """
    with _lock:
        c = conn()
        known = [r[0] for r in c.execute("SELECT id FROM endpoints ORDER BY priority, id").fetchall()]
        seen, order = set(), []
        for eid in ids:
            try:
                eid = int(eid)
            except (TypeError, ValueError):
                continue
            if eid in known and eid not in seen:
                seen.add(eid)
                order.append(eid)
        order += [e for e in known if e not in seen]
        for i, eid in enumerate(order):
            c.execute("UPDATE endpoints SET priority=? WHERE id=?", (i, eid))
        enabled = {r[0] for r in c.execute("SELECT id FROM endpoints WHERE enabled=1").fetchall()}
        first = next((e for e in order if e in enabled), None)
        c.execute("UPDATE endpoints SET is_primary=0")
        if first is not None:
            c.execute("UPDATE endpoints SET is_primary=1 WHERE id=?", (first,))
        c.commit()
        return order


# ----- api keys (client-facing keys the gateway accepts) -----
def list_api_keys():
    with _lock:
        return [dict(r) for r in conn().execute(
            "SELECT * FROM api_keys ORDER BY id DESC").fetchall()]


def add_api_key(name, key, label=""):
    with _lock:
        c = conn()
        c.execute(
            "INSERT OR IGNORE INTO api_keys(name, key, label, created_at) VALUES (?,?,?,?)",
            (name, key, label, time.time()))
        c.commit()
        return c.total_changes


def delete_api_key(kid):
    with _lock:
        c = conn()
        c.execute("DELETE FROM api_keys WHERE id=?", (kid,))
        c.commit()


def get_api_key_by_value(key):
    with _lock:
        row = conn().execute("SELECT * FROM api_keys WHERE key=? AND enabled=1", (key,)).fetchone()
    return dict(row) if row else None


def touch_api_key(kid):
    with _lock:
        c = conn()
        c.execute("UPDATE api_keys SET last_used=?, hit_count=hit_count+1 WHERE id=?",
                  (time.time(), kid))
        c.commit()


def endpoint_stats(window_sec=86400):
    """Per-endpoint routed-traffic outcome, keyed by the endpoint's display name.

    Powers the dashboard's routing-transparency panel: for each upstream the
    operator can see how many real requests it served, how many it rejected, its
    median-ish latency, and when it was last touched \u2014 so "which endpoint is
    actually being used" stops being a guess.

    Counted per ATTEMPT here on purpose: this panel answers "how does this endpoint
    behave when the router tries it", which is an attempt-level question. Whole-request
    latency lives in stats() instead.
    """
    cutoff = time.time() - window_sec
    with _lock:
        rows = conn().execute(
            "SELECT endpoint, status, ms, ts FROM logs "
            "WHERE ts>=? AND COALESCE(source,'')='' AND COALESCE(endpoint,'')!=''",
            (cutoff,)).fetchall()
    agg = {}
    for r in rows:
        st = r["status"] or 0
        # 404 = path the upstream doesn't implement (v1/props, count_tokens);
        # not a routing failure, so it must not pollute the success rate.
        if st == 404:
            continue
        a = agg.setdefault(r["endpoint"], {"served": 0, "failed": 0, "_ms": [], "last_ts": 0})
        if 200 <= st < 300:
            a["served"] += 1
            if r["ms"]:
                a["_ms"].append(r["ms"])
        else:
            a["failed"] += 1
        a["last_ts"] = max(a["last_ts"], r["ts"] or 0)
    out = {}
    for name, a in agg.items():
        total = a["served"] + a["failed"]
        ms = sorted(a["_ms"])
        out[name] = {
            "served": a["served"],
            "failed": a["failed"],
            "total": total,
            "success_pct": round(a["served"] / total * 100, 1) if total else 0.0,
            "avg_ms": round(sum(ms) / len(ms)) if ms else 0,
            "median_ms": ms[len(ms) // 2] if ms else 0,
            "last_ts": a["last_ts"],
        }
    return out


# ----- computed stats for the dashboard -----
def stats(window_sec=86400):
    """What the CLIENT experienced, one row per request \u2014 not per attempt.

    The old version aggregated every log row, so a request that retried 7 times was
    counted as 7 "requests" (measured: 266 rows for 52 real requests, a 5.1x
    inflation, and success rate read 12% when it was really 63%). Worse, only 2xx rows
    carry a latency, so the minutes burned by a FAILED request never entered the
    average at all \u2014 which is exactly why the dashboard said 146s while requests were
    really taking ~171s, and why a 10-minute failure appeared to cost nothing.

    Latency here is the full wall-clock time the client waited, including every retry
    and every endpoint switch, for successes AND failures.
    """
    import time as _t
    cutoff = _t.time() - window_sec
    with _lock:
        rows = conn().execute(
            "SELECT status, attempts, ms, stream FROM logs "
            "WHERE ts>=? AND COALESCE(source,'')='' AND final=1 AND COALESCE(status,0)!=404",
            (cutoff,)).fetchall()
    total = len(rows)
    ok = sum(1 for r in rows if 200 <= (r["status"] or 0) < 300)
    fails = total - ok
    all_ms = sorted(r["ms"] for r in rows if r["ms"])
    ok_ms = sorted(r["ms"] for r in rows if 200 <= (r["status"] or 0) < 300 and r["ms"])
    fail_ms = sorted(r["ms"] for r in rows if not (200 <= (r["status"] or 0) < 300) and r["ms"])
    attempts = [r["attempts"] for r in rows if r["attempts"]]

    def _avg(v):
        return round(sum(v) / len(v)) if v else 0

    def _pct(v, q):
        return v[min(len(v) - 1, int(len(v) * q))] if v else 0

    return {
        "total": total,
        "ok": ok,
        "fails": fails,
        "success_pct": round(ok / total * 100, 1) if total else 0.0,
        # avg_ms stays the headline number but now spans successes AND failures
        "avg_ms": _avg(all_ms),
        "median_ms": _pct(all_ms, 0.5),
        "p95_ms": _pct(all_ms, 0.95),
        "worst_ms": all_ms[-1] if all_ms else 0,
        "avg_ok_ms": _avg(ok_ms),
        "avg_fail_ms": _avg(fail_ms),
        "avg_attempts": round(sum(attempts) / len(attempts), 2) if attempts else 0,
        "first_try_pct": round(sum(1 for a in attempts if a == 1) / len(attempts) * 100, 1) if attempts else 0.0,
        "window_sec": window_sec,
    }


def usage_stats(window_sec=86400):
    """Server-side token accounting per request path.

    Only rows the CLIENT actually saw (final=1) are counted, otherwise every retried
    attempt would inflate the numbers. Cache hit rate is cached/input, which is the
    figure that was previously only obtainable from client-side counters.
    """
    import time as _t
    cutoff = _t.time() - window_sec
    with _lock:
        rows = conn().execute(
            "SELECT path, input_tokens, cached_tokens, cache_creation_tokens, output_tokens "
            "FROM logs WHERE ts>=? AND COALESCE(source,'')='' AND final=1 "
            "AND COALESCE(status,0) BETWEEN 200 AND 299",
            (cutoff,)).fetchall()

    def _blank():
        return {"requests": 0, "input_tokens": 0, "cached_tokens": 0,
                "cache_creation_tokens": 0, "output_tokens": 0, "cache_hit_pct": 0.0}

    totals = _blank()
    paths = {}
    for r in rows:
        slot = paths.setdefault(r["path"] or "", _blank())
        for target in (totals, slot):
            target["requests"] += 1
            target["input_tokens"] += int(r["input_tokens"] or 0)
            target["cached_tokens"] += int(r["cached_tokens"] or 0)
            target["cache_creation_tokens"] += int(r["cache_creation_tokens"] or 0)
            target["output_tokens"] += int(r["output_tokens"] or 0)
    for target in [totals] + list(paths.values()):
        inp = target["input_tokens"]
        target["cache_hit_pct"] = round(target["cached_tokens"] / inp * 100, 1) if inp else 0.0
    totals["paths"] = paths
    totals["window_sec"] = window_sec
    return totals
