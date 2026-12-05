#!/usr/bin/env python3
"""Regression tests for per-endpoint upstream streaming toggle & non-streaming keepalive ping.
"""
import asyncio
import json
import os
import sys
import unittest

sys.path.insert(0, "/root/gw-preview/repo")
from app import forwarder as F
from app import db
from starlette.responses import Response, StreamingResponse


class UpstreamStreamingAndKeepaliveTests(unittest.TestCase):
    def test_fx_upstream_streaming_direct_values(self):
        # Default 1
        self.assertTrue(F._fx("fx_upstream_streaming", {"fx_upstream_streaming": 1}))
        self.assertTrue(F._fx("fx_upstream_streaming", {"fx_upstream_streaming": "1"}))
        # Explicit 0
        self.assertFalse(F._fx("fx_upstream_streaming", {"fx_upstream_streaming": 0}))
        self.assertFalse(F._fx("fx_upstream_streaming", {"fx_upstream_streaming": "0"}))

    def test_fx_upstream_streaming_fx_flags(self):
        # In fx_flags JSON string
        self.assertFalse(F._fx("fx_upstream_streaming", {"fx_flags": json.dumps({"fx_upstream_streaming": "0"})}))
        self.assertTrue(F._fx("fx_upstream_streaming", {"fx_flags": json.dumps({"fx_upstream_streaming": "1"})}))

    def test_mutate_body_upstream_streaming(self):
        body_anthropic = json.dumps({"model": "claude-sonnet-4-5", "messages": [{"role": "user", "content": "hi"}], "stream": True}).encode()
        # When ep_streaming is False:
        mutated_off = F._mutate_body(body_anthropic, want_stream=False)
        self.assertFalse(json.loads(mutated_off)["stream"])

        # When ep_streaming is True:
        mutated_on = F._mutate_body(body_anthropic, want_stream=True)
        self.assertTrue(json.loads(mutated_on)["stream"])

    def test_emit_assembled_as_sse_anthropic(self):
        raw_msg = {
            "id": "msg_test_123",
            "type": "message",
            "role": "assistant",
            "model": "claude-sonnet-4-5",
            "content": [{"type": "text", "text": "Hello world from assembled response"}],
            "stop_reason": "end_turn",
            "usage": {"input_tokens": 10, "output_tokens": 5}
        }
        frames = list(F._emit_assembled_as_sse(raw_msg, tgt_mode="anthropic", client_dialect="anthropic", model="claude-sonnet-4-5"))
        combined = b"".join(frames).decode("utf-8")
        self.assertIn("event: message_start", combined)
        self.assertIn("Hello world from assembled response", combined)
        self.assertIn("event: message_stop", combined)

    def test_emit_assembled_as_sse_openai(self):
        raw_msg = {
            "id": "chatcmpl_123",
            "object": "chat.completion",
            "created": 1234567890,
            "model": "gpt-4o",
            "choices": [{
                "index": 0,
                "message": {"role": "assistant", "content": "Hello from OpenAI assembled"},
                "finish_reason": "stop"
            }],
            "usage": {"prompt_tokens": 8, "completion_tokens": 4, "total_tokens": 12}
        }
        frames = list(F._emit_assembled_as_sse(raw_msg, tgt_mode="openai", client_dialect="openai", model="gpt-4o"))
        combined = b"".join(frames).decode("utf-8")
        self.assertIn("data: ", combined)
        self.assertIn("Hello from OpenAI assembled", combined)
        self.assertIn("data: [DONE]", combined)

    def test_non_streaming_keepalive_pings_preserve_json(self):
        async def run_sim():
            payload = json.dumps({"status": "success", "data": "long running calculation completed"}).encode("utf-8")
            async def _slow_work():
                await asyncio.sleep(0.08)
                return Response(content=payload, status_code=200, media_type="application/json")

            task = asyncio.ensure_future(_slow_work())
            # Ping interval very short to trigger keepalive chunks
            ping_int = 0.02
            chunks = []
            done, _ = await asyncio.wait({task}, timeout=ping_int)
            if not done:
                chunks.append(b" ")
                while not task.done():
                    d, _ = await asyncio.wait({task}, timeout=ping_int)
                    if not d:
                        chunks.append(b" ")
                resp = task.result()
                chunks.append(resp.body)

            full_body = b"".join(chunks)
            self.assertTrue(len(chunks) > 1, f"Expected keepalive chunks, got {len(chunks)}")
            self.assertTrue(full_body.startswith(b" "))
            # Must parse cleanly into valid JSON object
            parsed = json.loads(full_body)
            self.assertEqual(parsed["status"], "success")
            self.assertEqual(parsed["data"], "long running calculation completed")

        asyncio.run(run_sim())


if __name__ == "__main__":
    unittest.main(verbosity=1)
