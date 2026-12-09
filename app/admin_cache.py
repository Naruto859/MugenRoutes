"""Short-lived response cache for the heavy admin read endpoints.

Measured problem (2026-12-08): the dashboard fires /admin/routing, /admin/hotpool,
/admin/proxies and /admin/state on load. Each one runs synchronous SQLite work
inside the async handler, so on mobile the aggregate reached ~130 s of server time
and the browser aborted the first response (nginx 499). Two fixes live here:

* the builders run in a worker thread (``run_in_threadpool``), so a slow query no
  longer blocks the event loop for every other request, and
* identical reads within a few seconds share one result.

Correctness: any non-GET request under /admin invalidates the whole cache (see the
middleware in ``app.main``), so a save is reflected on the very next read. The TTL
is only a backstop for changes made outside this process.
"""
import asyncio
import threading
import time
from typing import Any, Callable, Dict, Tuple

from starlette.concurrency import run_in_threadpool

CACHE: Dict[str, Tuple[float, Any]] = {}
_LOCK = threading.Lock()
_KEY_LOCKS: Dict[str, asyncio.Lock] = {}

# Bumped on every invalidate() so a build that started before a write cannot
# store its pre-write result afterwards.
_EPOCH = 0


def invalidate() -> None:
    """Drop every cached payload; called after any mutating admin request."""
    global _EPOCH
    with _LOCK:
        _EPOCH += 1
        CACHE.clear()


def info() -> dict:
    now = time.monotonic()
    with _LOCK:
        live = sum(1 for exp, _ in CACHE.values() if exp > now)
    return {"entries": live, "epoch": _EPOCH}


async def get_or_build(key: str, ttl: float,
                       builder: Callable[[], Any]) -> Any:
    """Return a cached payload or build it in a worker thread."""
    global _EPOCH
    now = time.monotonic()
    with _LOCK:
        hit = CACHE.get(key)
        if hit and hit[0] > now:
            return hit[1]
        epoch = _EPOCH
    lock = _KEY_LOCKS.setdefault(key, asyncio.Lock())
    async with lock:
        now = time.monotonic()
        with _LOCK:
            hit = CACHE.get(key)
            if hit and hit[0] > now:
                return hit[1]
        value = await run_in_threadpool(builder)
        with _LOCK:
            # Discard if a write happened while this build was running.
            if epoch == _EPOCH:
                CACHE[key] = (time.monotonic() + ttl, value)
        return value
