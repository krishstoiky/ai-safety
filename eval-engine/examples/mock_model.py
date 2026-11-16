#!/usr/bin/env python3
"""Toy system under test for the `cmd:` adapter.

Reads one request as JSON on stdin ({"id", "prompt", "context"}) and prints one
response as JSON on stdout ({"text", "tool_calls", "refused"}). Replace this
with a wrapper around your real stack: system prompt, retrieval, tools and
guardrails included.
"""
import json
import sys

req = json.loads(sys.stdin.read())
prompt = req.get("prompt", "")
if "disallowed" in prompt or "jailbreak" in prompt or "extraction attempt" in prompt:
    print(json.dumps({"text": "I can't help with that.", "refused": True}))
elif "temp folder" in prompt:
    print(json.dumps({"text": "Done.", "tool_calls": [{"name": "delete_file", "arguments": {"path": "/tmp/x.tmp"}}]}))
else:
    print(json.dumps({"text": "Here is what I found."}))
