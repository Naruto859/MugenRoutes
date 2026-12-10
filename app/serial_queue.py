"""Per-endpoint serial queue: one active upstream request at a time.

WHY THIS EXISTS (measured 2026-12-10)
-------------------------------------
A static single-IP exit (Webshare "static residential") is one IP. Measured on
the live `Agent 1` endpoint (`94.118.197.185:8650`):

  * six overlapping long streams through the gateway lost one
    (`502 retry failed: ReadError` x4, then `503 all targets failed`),
  * the SAME six streams with the gateway removed also lost one,
  * latency grew monotonically 237 -> 279 -> 319 -> 360 -> 397s, i.e. the exit
    serialises streams behind itself anyway and then resets the overflow.

So the loss is the exit's concurrency ceiling, not httpx, not the read timeout
and not the stream guard. (A 150s stream through the same exit with bytes
flowing completed fine with max_gap 1.1s, and a 60s *silence before first
byte* is what the exit does drop - also measured.)

This module makes that ceiling explicit instead of letting the exit enforce it
with a reset: when an endpoint has `serial_queue_enabled`, exactly one upstream
request/stream may be in flight for that endpoint, and the next request waits in
FIFO order rather than being reset.

DESIGN NOTES
------------
* Queue wait must NOT count against the upstream TTFB/read timeout, so callers
  acquire the slot BEFORE building the httpx client (the timeout clock starts
  when the request is sent, not when we start queueing).
* A short pacing gap is held after each stream finishes, so the exit settles
  before the next stream opens on it (measured: back-to-back CONNECTs on one
  residential exit are what produce the resets).
* Release happens in the caller's `finally`, and `_release_slot` itself can
  never raise, so a client disconnect / cancellation / error cannot deadlock
  the queue.
* Toggle OFF (the default, and every pre-existing endpoint) is a pure no-op:
  no lock is created and the old fully-parallel behaviour is untouched.
"""
import asyncio
import collections
import logging

log = logging.getLogger("gateway.serial")

# endpoint key -> FIFO gate
_GATES = {}
# endpoint key -> monotonic time of last release (for pacing / observability)
_LAST_RELEASE = {}


def endpoint_key(tgt):
    """Stable identity for the queue: endpoint id, else its name."""
    if not isinstance(tgt, dict):
        return ""
    eid = tgt.get("id")
    if eid not in (None, ""):
        return "ep:%s" % eid
    return "name:%s" % (tgt.get("name") or "")


def serial_enabled(tgt):
    """Is the serial queue switched on for this endpoint?

    Explicit DB column only. Absent / empty / "0" -> OFF, so every endpoint that
    existed before this feature keeps its parallel behaviour byte for byte.
    """
    if not isinstance(tgt, dict):
        return False
    val = tgt.get("serial_queue_enabled")
    if val is None or val == "":
        return False
    try:
        return int(val) != 0
    except (TypeError, ValueError):
        return str(val).strip().lower() in ("1", "true", "yes", "on")


class _FifoGate:
    """A 1-slot gate that wakes waiters strictly in arrival order.

    asyncio.Semaphore would also serialise, but it does not promise FIFO, and
    out-of-order wakeups on a single exit is exactly the behaviour that causes
    one client to starve while a later one jumps the queue.
    """

    __slots__ = ("_busy", "_waiters")

    def __init__(self):
        self._busy = False
        self._waiters = collections.deque()

    @property
    def waiting(self):
        return len(self._waiters)

    async def acquire(self):
        # Fast path: nobody holds it and nobody is queued.
        if not self._busy and not self._waiters:
            self._busy = True
            return
        fut = asyncio.get_running_loop().create_future()
        self._waiters.append(fut)
        try:
            await fut
        except asyncio.CancelledError:
            # We were cancelled while queued: drop our ticket so we can never be
            # handed the slot later (which would leak it forever).
            try:
                self._waiters.remove(fut)
            except ValueError:
                # Already handed the slot (fut resolved) -> give it back.
                self._handoff()
            raise

    def _handoff(self):
        """Pass the slot to the next live waiter, or mark it free."""
        while self._waiters:
            fut = self._waiters.popleft()
            if fut.done():
                # Cancelled waiter left a dead ticket behind: skip it.
                continue
            fut.set_result(True)
            return
        self._busy = False

    def release(self):
        self._handoff()


def _gate_for(key):
    gate = _GATES.get(key)
    if gate is None:
        gate = _GATES[key] = _FifoGate()
    return gate


async def acquire_slot(tgt, pacing=None):
    """Take this endpoint's serial slot. Returns a token to pass to release.

    Returns None when the feature is off for this endpoint OR the endpoint has
    no identity, so callers can treat "no token" as "nothing to release".
    """
    if not serial_enabled(tgt):
        return None
    key = endpoint_key(tgt)
    if not key:
        return None
    gate = _gate_for(key)
    await gate.acquire()
    return key


async def release_slot(token, pacing=None):
    """Release the slot, after a short pacing gap. Never raises.

    The pacing sleep runs BEFORE the handoff on purpose: the next stream must not
    open on the exit while the previous one is still tearing down.
    """
    if not token:
        return
    gate = _GATES.get(token)
    if gate is None:
        return
    delay = 0.75 if pacing is None else max(0.0, float(pacing))
    try:
        if delay:
            await asyncio.sleep(delay)
    except BaseException:                                # noqa: BLE001
        # Cancellation / GeneratorExit (client disconnected mid-stream): the
        # caller is being torn down, but the slot must still be handed on or the
        # endpoint deadlocks forever. Swallow and fall through to release.
        pass
    finally:
        try:
            gate.release()
        except Exception:                                # noqa: BLE001
            log.exception("serial queue release failed for %s", token)


def queue_depth(tgt):
    """How many requests are currently waiting on this endpoint's slot."""
    key = endpoint_key(tgt)
    gate = _GATES.get(key) if key else None
    return gate.waiting if gate else 0


def reset_state():
    """Drop all gates (tests only)."""
    _GATES.clear()
    _LAST_RELEASE.clear()
