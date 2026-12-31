# SPDX-License-Identifier: Apache-2.0
# Copyright 2024-2026 Moises Tapia
#
# This file is part of APILeaks (https://github.com/MoisesTapia/apileaks),
# an API security testing tool. Licensed under the Apache License, Version
# 2.0; you may not use this file except in compliance with the License. See
# the LICENSE and NOTICE files in the project root for the full terms.

"""Tests for AI streaming primitives, think-splitter, and provider dispatch."""
from __future__ import annotations

import asyncio

import pytest

from utils.ai.provider_base import (
    AIConfig,
    LLMProvider,
    StreamEvent,
    ThinkStreamParser,
    build_llm_provider,
)


def _collect(gen):
    async def _run():
        return [ev async for ev in gen]

    return asyncio.run(_run())


# --------------------------------------------------------------------------- #
# ThinkStreamParser
# --------------------------------------------------------------------------- #


def test_think_parser_answer_only():
    p = ThinkStreamParser()
    events = p.feed("hello world") + p.flush()
    assert [(e.kind, e.text) for e in events] == [("answer", "hello world")]


def test_think_parser_separates_think_block():
    p = ThinkStreamParser()
    events = p.feed("<think>reasoning here</think>final answer") + p.flush()
    kinds = [(e.kind, e.text) for e in events]
    assert ("thinking", "reasoning here") in kinds
    assert ("answer", "final answer") in kinds


def test_think_parser_tag_split_across_chunks():
    p = ThinkStreamParser()
    events = []
    for chunk in ["ans <th", "ink>deep", " thought</thi", "nk>done"]:
        events += p.feed(chunk)
    events += p.flush()
    thinking = "".join(e.text for e in events if e.kind == "thinking")
    answer = "".join(e.text for e in events if e.kind == "answer")
    assert thinking == "deep thought"
    assert answer == "ans done"


def test_think_parser_unclosed_think_flushes_as_thinking():
    p = ThinkStreamParser()
    events = p.feed("<think>still thinking") + p.flush()
    assert events[-1].kind == "thinking"
    assert "still thinking" in events[-1].text


# --------------------------------------------------------------------------- #
# Base stream_complete (default, non-streaming providers)
# --------------------------------------------------------------------------- #


class _DummyProvider(LLMProvider):
    def __init__(self, text: str) -> None:
        self._text = text

    async def complete(self, prompt: str, *, max_tokens: int, timeout: float) -> str:
        return self._text


def test_base_stream_complete_yields_single_answer():
    prov = _DummyProvider("just an answer")
    events = _collect(prov.stream_complete("p", max_tokens=10, timeout=5))
    assert [(e.kind, e.text) for e in events] == [("answer", "just an answer")]


def test_base_stream_complete_splits_think_from_complete():
    prov = _DummyProvider("<think>why</think>the answer")
    events = _collect(prov.stream_complete("p", max_tokens=10, timeout=5))
    assert ("thinking", "why") in [(e.kind, e.text) for e in events]
    assert ("answer", "the answer") in [(e.kind, e.text) for e in events]


# --------------------------------------------------------------------------- #
# build_llm_provider dispatch
# --------------------------------------------------------------------------- #


def test_build_provider_none_returns_none():
    assert build_llm_provider(AIConfig(provider=None)) is None


def test_build_provider_unknown_raises():
    with pytest.raises(ValueError, match="Unknown LLM provider"):
        build_llm_provider(AIConfig(provider="does-not-exist"))


def test_build_provider_ollama_needs_no_sdk():
    prov = build_llm_provider(AIConfig(provider="ollama", model="llama3.2"))
    assert prov is not None
    assert prov.provider_name == "ollama"


def test_build_provider_gemini_dispatch():
    pytest.importorskip("google.genai")
    prov = build_llm_provider(AIConfig(provider="gemini", model="gemini-2.0-flash"))
    assert prov.provider_name == "gemini"


def test_stream_event_dataclass():
    ev = StreamEvent("answer", "x")
    assert ev.kind == "answer" and ev.text == "x"
