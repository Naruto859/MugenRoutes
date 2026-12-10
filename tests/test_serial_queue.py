"""Regression tests for the Single-Exit Serial Queue (2026-12-10).

The feature exists because a single-IP exit resets the connection when two
streams overlap on it. Measured on the live `Agent 1` endpoint (Webshare
static-residential, one IP): six overlapping long streams lost one with
`502 retry failed: ReadError` x4 then `503 all targets failed`, and the SAME
loss reproduced with the gateway removed entirely. Latency also grew
monotonically 237 -> 279 -> 319 -> 360 -> 397s, i.e. the exit was serialising
the streams behind itself anyway and then resetting the overflow.

These tests pin the three things that matter:
  1. FIFO ordering - nobody jumps the queue.
  2. The slot is released on error, cancellation and client disconnect, so the
     endpoint can never deadlock.
  3. Toggle OFF is a genuine no-op (existing parallel behaviour preserved).
"""
import asyncio
import sys

import pytest

sys.path.insert(0, "/root/gw-preview/repo")

from app import serial_queue


def _ep(eid=25, on=1, name="Agent 1"):
    return {"id": eid, "name": name, "serial_queue_enabled": on}


@pytest.fixture(autouse=True)
def _clean():
    serial_queue.reset_state()
    yield
    serial_queue.reset_state()


def test_toggle_off_is_a_noop():
    """Every pre-existing endpoint must keep full parallel behaviour."""
    off = {"id": 1, "name": "a", "serial_queue_enabled": 0}

    async def main():
        t1 = await serial_queue.acquire_slot(off)
        t2 = await serial_queue.acquire_slot(off)
        return t1, t2

    a, b = asyncio.run(main())
    assert a is None and b is None
    # No gate was ever created, so nothing can ever block.
    assert serial_queue.queue_depth(off) == 0


def test_absent_column_is_off():
    assert serial_queue.serial_enabled({"id": 1, "name": "a"}) is False
    assert serial_queue.serial_enabled({"id": 1, "serial_queue_enabled": ""}) is False
    assert serial_queue.serial_enabled({"id": 1, "serial_queue_enabled": "0"}) is False
    assert serial_queue.serial_enabled({"id": 1, "serial_queue_enabled": 1}) is True
    assert serial_queue.serial_enabled({"id": 1, "serial_queue_enabled": "1"}) is True


def test_one_at_a_time_never_overlaps():
    """The whole point: two requests must not be upstream simultaneously."""
    ep = _ep()
    active = 0
    peak = 0

    async def worker():
        nonlocal active, peak
        tok = await serial_queue.acquire_slot(ep)
        try:
            active += 1
            peak = max(peak, active)
            await asyncio.sleep(0.02)
        finally:
            active -= 1
            await serial_queue.release_slot(tok, 0)

    async def main():
        await asyncio.gather(*[worker() for _ in range(8)])

    asyncio.run(main())
    assert peak == 1, f"expected strict 1-at-a-time, saw {peak} concurrent"


def test_fifo_order_is_preserved():
    """Waiters are served in arrival order - no starvation, no queue-jumping."""
    ep = _ep()
    order = []

    async def worker(n, delay_before_queue):
        await asyncio.sleep(delay_before_queue)
        tok = await serial_queue.acquire_slot(ep)
        try:
            order.append(n)
            await asyncio.sleep(0.01)
        finally:
            await serial_queue.release_slot(tok, 0)

    async def main():
        # Worker 0 takes the slot immediately; 1..5 queue up in a known order.
        tasks = [asyncio.create_task(worker(0, 0))]
        for n in range(1, 6):
            await asyncio.sleep(0.005)
            tasks.append(asyncio.create_task(worker(n, 0)))
        await asyncio.gather(*tasks)

    asyncio.run(main())
    assert order == [0, 1, 2, 3, 4, 5], f"FIFO violated: {order}"


def test_release_on_error_frees_the_endpoint():
    """An exception in the critical section must not deadlock the queue."""
    ep = _ep()

    async def boom():
        tok = await serial_queue.acquire_slot(ep)
        try:
            raise RuntimeError("upstream exploded")
        finally:
            await serial_queue.release_slot(tok, 0)

    async def main():
        with pytest.raises(RuntimeError):
            await boom()
        # The next request must get in immediately.
        tok = await asyncio.wait_for(serial_queue.acquire_slot(ep), timeout=1.0)
        assert tok is not None
        await serial_queue.release_slot(tok, 0)

    asyncio.run(main())


def test_release_on_cancellation_frees_the_endpoint():
    """Client disconnect mid-stream cancels the task; the slot must still free."""
    ep = _ep()

    async def holder():
        tok = await serial_queue.acquire_slot(ep)
        try:
            await asyncio.sleep(10)          # pretend to stream
        finally:
            await serial_queue.release_slot(tok, 0)

    async def main():
        t = asyncio.create_task(holder())
        await asyncio.sleep(0.05)            # let it take the slot
        t.cancel()
        with pytest.raises(asyncio.CancelledError):
            await t
        tok = await asyncio.wait_for(serial_queue.acquire_slot(ep), timeout=1.0)
        assert tok is not None
        await serial_queue.release_slot(tok, 0)

    asyncio.run(main())


def test_cancelled_waiter_does_not_leak_the_slot():
    """A waiter cancelled while queued must not be handed the slot later."""
    ep = _ep()

    async def main():
        tok = await serial_queue.acquire_slot(ep)     # holder
        waiter = asyncio.create_task(serial_queue.acquire_slot(ep))
        await asyncio.sleep(0.02)                      # let it enqueue
        waiter.cancel()
        with pytest.raises(asyncio.CancelledError):
            await waiter
        # Now release the holder; the dead waiter must not swallow the handoff.
        await serial_queue.release_slot(tok, 0)
        nxt = await asyncio.wait_for(serial_queue.acquire_slot(ep), timeout=1.0)
        assert nxt is not None
        await serial_queue.release_slot(nxt, 0)

    asyncio.run(main())


def test_pacing_delay_is_applied_after_release():
    """A gap is held so the single exit can settle before the next stream."""
    ep = _ep()

    async def main():
        tok = await serial_queue.acquire_slot(ep)
        loop = asyncio.get_running_loop()
        t0 = loop.time()
        await serial_queue.release_slot(tok, 0.12)
        return loop.time() - t0

    elapsed = asyncio.run(main())
    assert elapsed >= 0.10, f"pacing gap missing (took {elapsed:.3f}s)"


def test_endpoint_key_is_stable_and_distinct():
    assert serial_queue.endpoint_key({"id": 25}) == serial_queue.endpoint_key({"id": 25, "name": "x"})
    assert serial_queue.endpoint_key({"id": 25}) != serial_queue.endpoint_key({"id": 26})
    # Falls back to name when no id is present.
    assert serial_queue.endpoint_key({"name": "Agent 1"}).startswith("name:")


def test_two_endpoints_do_not_share_a_gate():
    """Serialising one endpoint must never slow a different endpoint down."""
    a, b = _ep(1, name="a"), _ep(2, name="b")

    async def main():
        ta = await serial_queue.acquire_slot(a)
        # B must be immediately available even while A holds its slot.
        tb = await asyncio.wait_for(serial_queue.acquire_slot(b), timeout=0.5)
        await serial_queue.release_slot(ta, 0)
        await serial_queue.release_slot(tb, 0)
        return ta, tb

    ta, tb = asyncio.run(main())
    assert ta and tb and ta != tb


def test_release_with_no_token_is_harmless():
    """Toggle-off callers pass None; that must be a no-op, not an error."""
    asyncio.run(serial_queue.release_slot(None, 0))
    asyncio.run(serial_queue.release_slot("", 0))
