"""Validate an SSE attempt before committing its protocol frames to a client."""

import asyncio
import json
import re
import tempfile
from contextlib import suppress

from .log_safety import sanitize_log_text, StreamingSecretRedactor

_MAX_SSE_FRAME_BYTES = 4 * 1024 * 1024


class UpstreamStreamError(Exception):
    def __init__(self, reason, snippet=""):
        self.reason = sanitize_log_text(reason)
        self.snippet = sanitize_log_text(snippet)[:6000]
        super().__init__(self.reason)


def _has_output(value):
    if isinstance(value, str):
        return bool(value)
    if isinstance(value, list):
        return any(_has_output(item) for item in value)
    if not isinstance(value, dict):
        return False
    if value.get("type") in ("function_call", "tool_use") and value.get("name"):
        return True
    if value.get("name") and "arguments" in value:
        return True
    if value.get("type") in ("web_search_call", "file_search_call", "computer_call",
                             "code_interpreter_call", "image_generation_call"):
        return value.get("status") == "completed"
    return any(_has_output(value.get(key)) for key in (
        "text", "content", "refusal", "reasoning_content", "reasoning", "thinking",
        "summary", "output", "tool_calls", "function_call", "arguments", "partial_json",
    )) or bool(value.get("function", {}).get("name") if isinstance(value.get("function"), dict) else False)


class SSEMonitor:
    """Observe complete frames, usage and terminal events without rewriting them."""

    def __init__(self, kind, secrets=(), *, key_refusal=None):
        self.kind = kind
        self.secrets = secrets
        self.terminal = False
        self.incomplete = False
        self.has_output = False
        self.output_tokens = None
        self.input_tokens = None
        self.cached_tokens = None
        self.cache_creation_tokens = None
        self.error = ""
        self.key_refused = ""
        self._key_refusal = key_refusal
        self._bare_json = bytearray() if key_refusal else None
        self._pending = b""
        self._lines = []
        self._frame_size = 0
        self._snippet = ""
        self._error_snippet = ""

    @property
    def snippet(self):
        usage = "unknown" if self.output_tokens is None else str(self.output_tokens)
        summary = ("terminal=" + str(self.terminal).lower() +
                   ", output_tokens=" + usage +
                   ", has_output=" + str(self.has_output).lower())
        return sanitize_log_text(summary + "\n" + (self._error_snippet or self._snippet), self.secrets)[:6000]

    def _remember(self, text):
        # Redact complete values BEFORE truncation, including credentials split over chunks.
        clean = sanitize_log_text(text, self.secrets)
        self._snippet = (self._snippet + clean + "\n")[-5000:]

    def feed(self, chunk):
        if self._bare_json is not None:
            self._bare_json.extend(chunk[:_MAX_SSE_FRAME_BYTES + 1 - len(self._bare_json)])
        self._pending += chunk
        consumed = 0
        for newline in re.finditer(br"\r\n|\r(?!$)|\n", self._pending):
            line = self._pending[consumed:newline.start()]
            consumed = newline.end()
            if line:
                self._frame_size += len(line) + 1
                if self._frame_size > _MAX_SSE_FRAME_BYTES:
                    raise UpstreamStreamError("Upstream SSE frame exceeds 4 MiB")
                self._lines.append(line)
            else:
                self._frame()
                if self.error:
                    break
        self._pending = self._pending[consumed:]
        if self.error:
            raise UpstreamStreamError(self.error, self.snippet)
        if self._frame_size + len(self._pending) > _MAX_SSE_FRAME_BYTES:
            raise UpstreamStreamError("Upstream SSE frame exceeds 4 MiB")
        if len(self._lines) > 4096:
            raise UpstreamStreamError("Upstream SSE frame contains too many lines")

    def _frame(self):
        self._frame_size = 0
        event = ""
        data = []
        for line in self._lines:
            if line.startswith(b"event:"):
                event = line[6:].decode("utf-8", "replace").strip()
            elif line.startswith(b"data:"):
                data.append(line[5:].removeprefix(b" ").decode("utf-8", "replace"))
        self._lines = []
        if event or data:
            self._bare_json = None
        if not data:
            if event in ("error", "response.failed"):
                self.error = "in-stream error: " + event
                self._remember("event: " + event)
            elif event == "response.incomplete":
                # Legitimate terminal event (e.g. max_output_tokens reached).
                self.incomplete = True
                self._remember("event: " + event)
            return
        payload = "\n".join(data)
        self._remember("event: " + event + "\ndata: " + payload)
        if payload.strip() == "[DONE]":
            if self.kind == "openai":
                self.terminal = True
            return
        try:
            obj = json.loads(payload)
        except (TypeError, ValueError):
            if event not in ("ping", "keepalive"):
                self.error = "malformed-stream: invalid SSE JSON"
            return
        if not isinstance(obj, dict):
            self.error = "malformed-stream: expected an SSE object"
            return
        self.observe(event, obj)
        if self.error and not self._error_snippet:
            self._error_snippet = sanitize_log_text(
                "event: " + event + "\ndata: " + payload, self.secrets)[:5000]

    def _usage(self, obj):
        usage = obj.get("usage")
        if not isinstance(usage, dict):
            return
        value = usage.get("output_tokens", usage.get("completion_tokens"))
        if value is not None:
            try:
                self.output_tokens = int(value)
            except (TypeError, ValueError):
                self.error = "malformed-stream: invalid output token count"
        # Token + prompt-cache accounting for the logs table. Kind-agnostic: this
        # monitors whichever dialect the client is on, and every dialect names the
        # same three numbers differently.
        prompt = usage.get("input_tokens", usage.get("prompt_tokens"))
        if prompt is not None:
            try:
                self.input_tokens = int(prompt)
            except (TypeError, ValueError):
                pass
        cached = usage.get("cache_read_input_tokens")
        if cached is None:
            for bag in ("prompt_tokens_details", "input_tokens_details"):
                details = usage.get(bag)
                if isinstance(details, dict) and details.get("cached_tokens") is not None:
                    cached = details["cached_tokens"]
                    break
        if cached is not None:
            try:
                self.cached_tokens = int(cached)
            except (TypeError, ValueError):
                pass
        created = usage.get("cache_creation_input_tokens")
        if created is None:
            for bag in ("prompt_tokens_details", "input_tokens_details"):
                details = usage.get(bag)
                if isinstance(details, dict) and details.get("cache_creation_tokens") is not None:
                    created = details["cache_creation_tokens"]
                    break
        if created is not None:
            try:
                self.cache_creation_tokens = int(created)
            except (TypeError, ValueError):
                pass

    def observe(self, event, obj):
        event_type = obj.get("type") or event
        response = obj.get("response")
        # `response.incomplete` is a legitimate TERMINAL state per the OpenAI
        # Responses spec (e.g. incomplete_details.reason == "max_output_tokens").
        # Classifying it as a transport fault made the router burn its whole
        # retry budget on a deterministic answer the client can consume.
        incomplete = event_type == "response.incomplete" or event == "response.incomplete"
        if isinstance(response, dict) and response.get("status") == "incomplete":
            incomplete = True
        failed = event_type in ("error", "response.failed")
        failed = failed or event in ("error", "response.failed")
        failed = failed or bool(obj.get("error"))
        if isinstance(response, dict):
            failed = failed or bool(response.get("error")) or response.get(
                "status") in ("failed", "cancelled")
        if failed:
            self.error = "in-stream error: " + str(event_type or "error")
            if self._key_refusal:
                self.key_refused = self._key_refusal(obj, event)
            return
        if incomplete:
            self.incomplete = True
            self.terminal = True
            if isinstance(response, dict):
                self._usage(response)
                self.has_output = self.has_output or _has_output(response.get("output"))
            return
        if self.kind == "responses":
            if event_type == "response.completed":
                if not isinstance(response, dict) or response.get("status", "completed") != "completed":
                    self.error = "incomplete-stream: response was not completed"
                    return
                self.terminal = True
                self._usage(response)
                self.has_output = self.has_output or _has_output(response.get("output"))
            elif isinstance(event_type, str) and event_type.endswith(".delta"):
                self.has_output = self.has_output or _has_output(obj.get("delta"))
            elif event_type in ("response.output_item.added", "response.output_item.done"):
                self.has_output = self.has_output or _has_output(obj.get("item"))
        elif self.kind == "openai":
            self._usage(obj)
            for choice in obj.get("choices") or []:
                if isinstance(choice, dict):
                    self.has_output = self.has_output or _has_output(choice.get("delta"))
        else:
            if event_type == "message_stop":
                self.terminal = True
            elif event_type == "message_delta":
                self._usage(obj)
            elif event_type in ("content_block_start", "content_block_delta"):
                self.has_output = self.has_output or _has_output(
                    obj.get("content_block") or obj.get("delta"))

    def observe_json(self, obj):
        self._remember(json.dumps(obj, ensure_ascii=True))
        if isinstance(obj, dict) and self._key_refusal:
            self.key_refused = self._key_refusal(obj, None)
        if not isinstance(obj, dict) or obj.get("error") or self.key_refused:
            self.error = "in-stream error: upstream returned an error object"
            return
        self._usage(obj)
        if self.kind == "responses":
            self.terminal = obj.get("status") in ("completed", "incomplete")
            self.incomplete = self.incomplete or obj.get("status") == "incomplete"
            self.has_output = _has_output(obj.get("output"))
        elif self.kind == "openai":
            choices = obj.get("choices") or []
            self.terminal = bool(choices) and all(
                isinstance(choice, dict) and choice.get("finish_reason") is not None
                for choice in choices)
            self.has_output = any(_has_output(choice.get("message"))
                                  for choice in choices if isinstance(choice, dict))
        else:
            self.terminal = obj.get("stop_reason") is not None
            self.has_output = _has_output(obj.get("content"))

    def _observe_bare_json(self, raw):
        raw = raw.lstrip()
        if not self._key_refusal or not raw.startswith(b"{") or len(raw) > _MAX_SSE_FRAME_BYTES:
            return
        try:
            obj = json.loads(raw)
        except (ValueError, UnicodeError):
            return
        if isinstance(obj, dict):
            self.key_refused = self._key_refusal(obj, None)
            if self.key_refused:
                self.error = "in-stream error: upstream returned a JSON refusal"
                self._error_snippet = sanitize_log_text(raw.decode("utf-8", "replace"), self.secrets)[:5000]

    def finish(self):
        if not self.error and not self.terminal and self._bare_json is not None:
            self._observe_bare_json(self._bare_json)
        if self.error:
            reason = self.error
        elif self._pending.strip() or any(
                line.startswith((b"event:", b"data:")) for line in self._lines):
            reason = "truncated-stream: unfinished SSE frame"
        elif self.incomplete:
            # The upstream declared a terminal `response.incomplete`. It may carry
            # reasoning-only output (the budget went to encrypted reasoning), so
            # the visible-output gate must not fire and re-trigger a retry storm
            # on a deterministic answer. The client sees the real status.
            return
        elif not self.terminal:
            reason = "incomplete-stream: no terminal completion/done event"
        elif self.output_tokens is not None and self.output_tokens <= 0:
            reason = "empty-stream: zero output tokens"
        elif not self.has_output:
            reason = "empty-stream: no model output"
        else:
            return
        raise UpstreamStreamError(reason, self.snippet)


_MAX_SPOOL_BYTES = 64 * 1024 * 1024


async def buffer_sse(response, monitor, ping_interval, directory, transform=None):
    """Yield (committed, bytes); failed attempts emit only keepalive comments.

    Spooling bounds RAM for large tool/image replies. The spool stays in this
    application's data directory and is always closed on success, failure or cancel.
    """
    iterator = response.aiter_bytes().__aiter__()
    pending = None
    redactor = StreamingSecretRedactor(monitor.secrets)
    try:
        with tempfile.SpooledTemporaryFile(max_size=2 * 1024 * 1024, dir=directory) as spool:
            while True:
                pending = asyncio.ensure_future(iterator.__anext__())
                while True:
                    done, _ = await asyncio.wait({pending}, timeout=max(0.01, ping_interval))
                    if done:
                        break
                    yield False, b": keepalive\n\n"
                try:
                    chunk = pending.result()
                except StopAsyncIteration:
                    break
                except Exception as exc:
                    raise UpstreamStreamError(
                        type(exc).__name__ + ": interrupted SSE stream", monitor.snippet) from None
                if spool.tell() + len(chunk) > _MAX_SPOOL_BYTES:
                    raise UpstreamStreamError("Upstream SSE exceeds the 64 MiB buffer limit")
                monitor.feed(chunk)
                spool.write(redactor.feed(chunk))
            monitor.finish()
            spool.write(redactor.feed(b"", final=True))
            spool.seek(0)
            if transform is not None:
                for chunk in transform(spool):
                    yield True, chunk
            else:
                while chunk := spool.read(65536):
                    yield True, chunk
    finally:
        if pending is not None and not pending.done():
            pending.cancel()
            with suppress(asyncio.CancelledError, Exception):
                await pending
        if hasattr(iterator, "aclose"):
            with suppress(Exception):
                await iterator.aclose()


def error_sse(kind, message, *, error_code=None):
    message = sanitize_log_text(message)
    if kind == "responses":
        payload = {"type": "response.failed", "sequence_number": 0, "response": {
            "id": "resp_error", "object": "response", "status": "failed", "output": [],
            "error": {"code": error_code or "upstream_stream_error", "message": message},
        }}
        prefix = "event: response.failed\n"
    else:
        payload = {"error": {"type": error_code or "api_error", "message": message}}
        prefix = ""
    return (prefix + "data: " + json.dumps(payload, ensure_ascii=True) + "\n\n").encode()
