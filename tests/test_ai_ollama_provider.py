# SPDX-License-Identifier: Apache-2.0
# Copyright 2024-2026 Moises Tapia
#
# This file is part of APILeaks (https://github.com/MoisesTapia/apileaks),
# an API security testing tool. Licensed under the Apache License, Version
# 2.0; you may not use this file except in compliance with the License. See
# the LICENSE and NOTICE files in the project root for the full terms.

"""Tests for the local Ollama provider (httpx mocked; no server required)."""
from __future__ import annotations

import asyncio

import httpx
import pytest

from utils.ai import ollama_provider
from utils.ai.provider_base import AIConfig, LLMProviderUnavailableError


class _Resp:
    def __init__(self, *, json_data=None, lines=None):
        self._json = json_data
        self._lines = lines or []

    def raise_for_status(self):
        return None

    def json(self):
        return self._json

    async def aiter_lines(self):
        for line in self._lines:
            yield line


class _StreamCtx:
    def __init__(self, resp):
        self._resp = resp

    async def __aenter__(self):
        return self._resp

    async def __aexit__(self, *a):
        return False


class _FakeClient:
    def __init__(self, *, post_resp=None, stream_resp=None, raise_exc=None):
        self._post_resp = post_resp
        self._stream_resp = stream_resp
        self._raise_exc = raise_exc

    async def __aenter__(self):
        return self

    async def __aexit__(self, *a):
        return False

    async def post(self, *a, **k):
        if self._raise_exc:
            raise self._raise_exc
        return self._post_resp

    def stream(self, *a, **k):
        if self._raise_exc:
            raise self._raise_exc
        return _StreamCtx(self._stream_resp)


def _patch_client(monkeypatch, client):
    monkeypatch.setattr(ollama_provider.httpx, "AsyncClient", lambda *a, **k: client)


def test_ollama_complete_returns_response(monkeypatch):
    client = _FakeClient(post_resp=_Resp(json_data={"response": "hello from llama"}))
    _patch_client(monkeypatch, client)
    prov = ollama_provider.OllamaProvider(AIConfig(provider="ollama", model="llama3.2"))
    out = asyncio.run(prov.complete("hi", max_tokens=32, timeout=5))
    assert out == "hello from llama"


def test_ollama_connect_error_maps_to_unavailable(monkeypatch):
    client = _FakeClient(raise_exc=httpx.ConnectError("refused"))
    _patch_client(monkeypatch, client)
    prov = ollama_provider.OllamaProvider(AIConfig(provider="ollama"))
    with pytest.raises(LLMProviderUnavailableError, match="Cannot reach Ollama"):
        asyncio.run(prov.complete("hi", max_tokens=32, timeout=5))


def test_ollama_stream_complete_separates_thinking(monkeypatch):
    lines = [
        '{"response": "<think>let me", "done": false}',
        '{"response": " reason</think>", "done": false}',
        '{"response": "final verdict", "done": true}',
    ]
    client = _FakeClient(stream_resp=_Resp(lines=lines))
    _patch_client(monkeypatch, client)
    prov = ollama_provider.OllamaProvider(AIConfig(provider="ollama", model="deepseek-r1"))

    async def _run():
        return [ev async for ev in prov.stream_complete("hi", max_tokens=64, timeout=5)]

    events = asyncio.run(_run())
    thinking = "".join(e.text for e in events if e.kind == "thinking")
    answer = "".join(e.text for e in events if e.kind == "answer")
    assert thinking == "let me reason"
    assert answer == "final verdict"
