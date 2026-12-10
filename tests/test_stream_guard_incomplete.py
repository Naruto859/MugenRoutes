"""`response.incomplete` is a terminal state, not a transport fault.

Regression tests for the ReadError/502 storm: the upstream ends long
generations with `response.incomplete` (incomplete_details.reason ==
"max_output_tokens"). The guard used to raise UpstreamStreamError for it, so the
router retried a deterministic answer until the budget ran out and the client
saw "retry failed: ReadError via <proxy>".
"""

import json

import pytest

from app.stream_guard import SSEMonitor, UpstreamStreamError


def frame(event, obj):
    return ("event: " + event + "\n" + "data: " + json.dumps(obj) + "\n\n").encode()


def incomplete_payload(reason="max_output_tokens", status="incomplete"):
    return {
        "type": "response.incomplete",
        "response": {
            "id": "resp_1", "object": "response", "status": status,
            "incomplete_details": {"reason": reason},
            "max_output_tokens": 8000,
            "output": [{"type": "message", "role": "assistant", "content": [
                {"type": "output_text", "text": "partial answer"}]}],
            "usage": {"input_tokens": 11, "output_tokens": 8000},
        },
    }


def test_incomplete_event_is_terminal_not_error():
    m = SSEMonitor("responses")
    m.feed(frame("response.created", {"type": "response.created", "response": {"status": "in_progress"}}))
    m.feed(frame("response.incomplete", incomplete_payload()))
    assert m.error == ""
    assert m.incomplete is True
    assert m.terminal is True
    m.finish()  # must not raise


def test_incomplete_with_reasoning_only_still_terminates():
    """Real upstream shape: budget spent on reasoning, no visible text."""
    payload = incomplete_payload()
    payload["response"]["output"] = [{
        "type": "reasoning", "summary": [], "content": [],
        "encrypted_content": "gAAAAA"}]
    m = SSEMonitor("responses")
    m.feed(frame("response.incomplete", payload))
    assert m.error == ""
    m.finish()


def test_incomplete_then_completed_keeps_completed_terminal():
    m = SSEMonitor("responses")
    m.feed(frame("response.incomplete", incomplete_payload()))
    m.feed(frame("response.completed", {
        "type": "response.completed",
        "response": {"status": "completed",
                     "output": [{"type": "message", "content": [
                         {"type": "output_text", "text": "done"}]}],
                     "usage": {"input_tokens": 5, "output_tokens": 9}}}))
    assert m.error == ""
    assert m.terminal is True
    m.finish()


def test_response_failed_is_still_a_fault():
    m = SSEMonitor("responses")
    with pytest.raises(UpstreamStreamError):
        m.feed(frame("response.failed", {
            "type": "response.failed",
            "response": {"status": "failed", "error": {"message": "boom"}}}))
    assert "response.failed" in m.error


def test_bare_error_event_is_still_a_fault():
    m = SSEMonitor("responses")
    with pytest.raises(UpstreamStreamError):
        m.feed(b"event: error\n\n")
    assert "error" in m.error


def test_bare_incomplete_event_terminates():
    m = SSEMonitor("responses")
    m.feed(b'event: response.incomplete\ndata: {"type": "response.incomplete"}\n\n')
    assert m.error == ""
    m.finish()


def test_nonstream_incomplete_json_is_terminal():
    m = SSEMonitor("responses")
    m.observe_json(incomplete_payload()["response"])
    assert m.error == ""
    assert m.incomplete is True
    assert m.terminal is True
    m.finish()


def test_truncated_stream_without_terminal_still_faults():
    """The fix must not weaken genuine truncation detection."""
    m = SSEMonitor("responses")
    m.feed(frame("response.output_text.delta", {
        "type": "response.output_text.delta", "delta": "hello"}))
    with pytest.raises(UpstreamStreamError) as exc:
        m.finish()
    assert "incomplete-stream" in str(exc.value)
