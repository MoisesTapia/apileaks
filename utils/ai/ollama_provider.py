# SPDX-License-Identifier: Apache-2.0
# Copyright 2024-2026 Moises Tapia
#
# This file is part of APILeaks (https://github.com/MoisesTapia/apileaks),
# an API security testing tool. Licensed under the Apache License, Version
# 2.0; you may not use this file except in compliance with the License. See
# the LICENSE and NOTICE files in the project root for the full terms.

"""
utils.ai.ollama_provider — Local LLM provider via Ollama.

Talks to a local Ollama server over HTTP (no SDK required; uses ``httpx`` which
is a core dependency). No API key is needed — this is the private / offline
option. Reasoning models (e.g. ``deepseek-r1``) emit ``<think>...</think>``
blocks which the base ``stream_complete`` surfaces as dimmed thinking.

Configuration (environment):
  * ``OLLAMA_HOST``   base URL (default ``http://localhost:11434``)
  * ``OLLAMA_MODEL``  default model when ``AIConfig.model`` is unset
"""

from __future__ import annotations

import json
import logging
import os

import httpx

from utils.ai.provider_base import (
    AIConfig,
    LLMProvider,
    LLMProviderUnavailableError,
    LLMResponseParseError,
)

logger = logging.getLogger(__name__)

_DEFAULT_MODEL = "llama3.2"
_DEFAULT_HOST = "http://localhost:11434"


def _base_url() -> str:
    return (os.environ.get("OLLAMA_HOST") or _DEFAULT_HOST).rstrip("/")


class OllamaProvider(LLMProvider):
    """LLM provider backed by a local Ollama server."""

    def __init__(self, config: AIConfig) -> None:
        self._config = config
        self._model = config.model or os.environ.get("OLLAMA_MODEL") or _DEFAULT_MODEL
        self._base_url = _base_url()

    @property
    def provider_name(self) -> str:
        return "ollama"

    async def complete(self, prompt: str, *, max_tokens: int, timeout: float) -> str:
        payload = {
            "model": self._model,
            "prompt": prompt,
            "stream": False,
            "options": {"num_predict": max_tokens},
        }
        try:
            async with httpx.AsyncClient(timeout=timeout) as client:
                resp = await client.post(f"{self._base_url}/api/generate", json=payload)
                resp.raise_for_status()
                data = resp.json()
        except httpx.HTTPStatusError as exc:
            raise LLMProviderUnavailableError(
                f"Ollama returned HTTP {exc.response.status_code}: {exc}"
            ) from exc
        except (httpx.ConnectError, httpx.TimeoutException) as exc:
            raise LLMProviderUnavailableError(
                f"Cannot reach Ollama at {self._base_url} — is it running? ({exc})"
            ) from exc
        text = data.get("response")
        if not text:
            raise LLMResponseParseError("Ollama returned an empty response.")
        return text

    async def _raw_stream(self, prompt, *, max_tokens, timeout):
        payload = {
            "model": self._model,
            "prompt": prompt,
            "stream": True,
            "options": {"num_predict": max_tokens},
        }
        try:
            async with httpx.AsyncClient(timeout=timeout) as client:
                async with client.stream(
                    "POST", f"{self._base_url}/api/generate", json=payload
                ) as resp:
                    resp.raise_for_status()
                    async for line in resp.aiter_lines():
                        if not line.strip():
                            continue
                        try:
                            obj = json.loads(line)
                        except json.JSONDecodeError:
                            continue
                        chunk = obj.get("response")
                        if chunk:
                            yield chunk
                        if obj.get("done"):
                            break
        except httpx.HTTPStatusError as exc:
            raise LLMProviderUnavailableError(
                f"Ollama returned HTTP {exc.response.status_code}: {exc}"
            ) from exc
        except (httpx.ConnectError, httpx.TimeoutException) as exc:
            raise LLMProviderUnavailableError(
                f"Cannot reach Ollama at {self._base_url} — is it running? ({exc})"
            ) from exc

    def __repr__(self) -> str:
        return f"OllamaProvider(model={self._model!r}, host={self._base_url!r})"
