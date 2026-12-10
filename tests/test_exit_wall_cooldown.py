"""A slow first byte must not be mistaken for a dead exit IP.

Measured 2026-12-10 on the single Webshare exit 94.118.197.185:8650:
55s of upstream silence passed, 65/80/100s all died at exactly 61.0s with the
exit's own "Bad gateway error: ". That is the exit's latency ceiling. Counting
it as a transport failure cools down the only exit after 5 hits and turns a slow
upstream into a hard 503 outage, which is what produced the alternating
502/200 pattern with Serial Queue ON.
"""

import time

import pytest

from app import webshare


@pytest.fixture(autouse=True)
def clean_state():
    webshare._transport_health.clear()
    webshare._transport_failed_at.clear()
    webshare._first_failure_at.clear()
    yield
    webshare._transport_health.clear()
    webshare._transport_failed_at.clear()
    webshare._first_failure_at.clear()


def _cooling(identity):
    failures, until = webshare._transport_health.get(identity, (0, 0))
    return until > time.monotonic()


def test_wall_sized_failures_never_cool_the_exit():
    for _ in range(5 * 3):  # well past the limit of 5
        webshare.note_transport_failure("exit-a", elapsed_s=61.0)
    assert not _cooling("exit-a"), "the exit's own 60s wall must not retire it"


def test_fast_failures_still_cool_the_exit():
    for _ in range(webshare._TRANSPORT_FAILURE_LIMIT):
        webshare.note_transport_failure("exit-b", elapsed_s=2.0)
    assert _cooling("exit-b"), "a genuinely dead exit must still cool down"


def test_legacy_call_without_elapsed_is_unchanged():
    for _ in range(webshare._TRANSPORT_FAILURE_LIMIT):
        webshare.note_transport_failure("exit-c")
    assert _cooling("exit-c")


def test_just_under_the_wall_still_counts():
    # 54s is below the measured 58s-pass point, so it is still suspicious.
    for _ in range(webshare._TRANSPORT_FAILURE_LIMIT):
        webshare.note_transport_failure("exit-d", elapsed_s=54.0)
    assert _cooling("exit-d")


def test_wall_failure_does_not_advance_an_existing_counter():
    webshare.note_transport_failure("exit-e", elapsed_s=1.0)
    webshare.note_transport_failure("exit-e", elapsed_s=61.0)
    failures, _ = webshare._transport_health["exit-e"]
    assert failures == 1, "a wall hit must leave the real failure count alone"
