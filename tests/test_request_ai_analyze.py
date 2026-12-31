# SPDX-License-Identifier: Apache-2.0
# Copyright 2024-2026 Moises Tapia
#
# This file is part of APILeaks (https://github.com/MoisesTapia/apileaks),
# an API security testing tool. Licensed under the Apache License, Version
# 2.0; you may not use this file except in compliance with the License. See
# the LICENSE and NOTICE files in the project root for the full terms.

"""Tests for `req --ai-analyze` (streaming security analysis)."""
from __future__ import annotations

from typing import Any
from unittest.mock import patch

from click.testing import CliRunner

from apileaks import cli
from cli.commands import request_cmd
from utils.ai.provider_base import StreamEvent


def _combined(result) -> str:
    out = result.output or ""
    try:
        err = result.stderr or ""
    except (ValueError, AttributeError):
        err = ""
    return out + err


def _backend():
    async def _fake(method: str, url: str, **kwargs: Any) -> dict[str, Any]:
        return {
            "method": method.upper(),
            "url": url,
            "request_headers": dict(kwargs.get("headers") or {}),
            "request_body": None,
            "status_code": 200,
            "response_headers": {"Content-Type": "application/json"},
            "response_body": '{"id": "u-003", "email": "jane@x.com"}',
            "elapsed": 0.01,
        }

    return _fake


class _FakeProvider:
    provider_name = "ollama"

    async def stream_complete(self, prompt, *, max_tokens, timeout):
        yield StreamEvent("thinking", "checking object ownership")
        yield StreamEvent("answer", "Finding: BOLA on /users/{id} — add ownership check.")


def _invoke(args):
    runner = CliRunner()
    return runner.invoke(cli, ["--no-banner", "request", *args])


def test_ai_analyze_streams_analysis():
    with patch.object(request_cmd, "_execute_request", _backend()), patch(
        "utils.ai.build_llm_provider", return_value=_FakeProvider()
    ):
        result = _invoke(
            ["GET", "http://h/users/u-003", "--ai-analyze", "--ai-provider", "ollama"]
        )
    assert result.exit_code == 0, _combined(result)
    combined = _combined(result)
    assert "AI security analysis" in combined
    assert "Finding: BOLA" in combined
    assert "checking object ownership" in combined  # thinking surfaced


def test_ai_analyze_without_provider_warns(monkeypatch):
    monkeypatch.delenv("APILEAK_AI_PROVIDER", raising=False)
    with patch.object(request_cmd, "_execute_request", _backend()):
        result = _invoke(["GET", "http://h/x", "--ai-analyze"])
    assert result.exit_code == 0, _combined(result)
    assert "needs a provider" in _combined(result)


def test_ai_analyze_redacts_auth_header():
    prompts: list[str] = []

    class _Capture(_FakeProvider):
        async def stream_complete(self, prompt, *, max_tokens, timeout):
            prompts.append(prompt)
            yield StreamEvent("answer", "ok")

    with patch.object(request_cmd, "_execute_request", _backend()), patch(
        "utils.ai.build_llm_provider", return_value=_Capture()
    ):
        result = _invoke(
            [
                "GET",
                "http://h/x",
                "--jwt",
                "supersecrettoken",
                "--ai-analyze",
                "--ai-provider",
                "ollama",
            ]
        )
    assert result.exit_code == 0, _combined(result)
    assert prompts, "provider was not called"
    assert "supersecrettoken" not in prompts[0]
    assert "<redacted>" in prompts[0]
