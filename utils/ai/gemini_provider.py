# SPDX-License-Identifier: Apache-2.0
# Copyright 2024-2026 Moises Tapia
#
# This file is part of APILeaks (https://github.com/MoisesTapia/apileaks),
# an API security testing tool. Licensed under the Apache License, Version
# 2.0; you may not use this file except in compliance with the License. See
# the LICENSE and NOTICE files in the project root for the full terms.

"""
utils.ai.gemini_provider — Google Gemini LLM provider.

Requires the optional extra::

    pip install apileaks[gemini]

Credentials are resolved exclusively from the environment: ``GEMINI_API_KEY``
(or ``GOOGLE_API_KEY``) — never from YAML (Requirement 7.3).
"""

from __future__ import annotations

import asyncio
import logging
import os

from utils.ai.provider_base import (
    AIConfig,
    LLMProvider,
    LLMProviderUnavailableError,
    LLMRateLimitError,
    LLMResponseParseError,
)
from utils.ai.retry import retry_with_backoff

try:
    from google import genai as _genai  # google-genai SDK

    _SDK_AVAILABLE = True
except ImportError:
    _SDK_AVAILABLE = False
    _genai = None  # type: ignore[assignment]

logger = logging.getLogger(__name__)

_DEFAULT_MODEL = "gemini-2.0-flash"
_API_KEY_ENV_VARS = ("GEMINI_API_KEY", "GOOGLE_API_KEY")


def _require_sdk() -> None:
    if not _SDK_AVAILABLE:
        raise ImportError(
            "The 'google-genai' package is required for GeminiProvider. "
            "Install it with:  pip install apileaks[gemini]"
        )


def _resolve_api_key() -> str:
    for var in _API_KEY_ENV_VARS:
        key = os.environ.get(var)
        if key:
            return key
    raise LLMProviderUnavailableError(
        "Gemini API key not found. Set GEMINI_API_KEY (or GOOGLE_API_KEY). "
        "Never put credentials in the APILeaks YAML config (Requirement 7.3)."
    )


def _translate(exc: Exception) -> Exception:
    """Map a google-genai error onto the common LLM error hierarchy."""
    text = str(exc).lower()
    if "429" in text or "resource_exhausted" in text or "rate limit" in text:
        return LLMRateLimitError(f"Gemini rate limit: {exc}")
    return LLMProviderUnavailableError(f"Gemini API error ({type(exc).__name__}): {exc}")


class GeminiProvider(LLMProvider):
    """LLM provider that calls the Google Gemini API via the google-genai SDK."""

    def __init__(self, config: AIConfig) -> None:
        _require_sdk()
        self._config = config
        self._model = config.model or _DEFAULT_MODEL
        self._client = None

    def _get_client(self):
        if self._client is None:
            self._client = _genai.Client(api_key=_resolve_api_key())
        return self._client

    @property
    def provider_name(self) -> str:
        return "gemini"

    async def complete(self, prompt: str, *, max_tokens: int, timeout: float) -> str:
        client = self._get_client()

        async def _attempt() -> str:
            async def _call() -> str:
                try:
                    response = await client.aio.models.generate_content(
                        model=self._model, contents=prompt
                    )
                except Exception as exc:  # noqa: BLE001 - mapped to common errors
                    raise _translate(exc) from exc
                text = getattr(response, "text", None)
                if not text:
                    raise LLMResponseParseError("Gemini returned an empty response.")
                return text

            try:
                return await asyncio.wait_for(_call(), timeout=timeout)
            except TimeoutError as exc:
                raise LLMProviderUnavailableError(
                    f"Gemini request exceeded timeout of {timeout}s."
                ) from exc

        return await retry_with_backoff(_attempt, max_retries=self._config.max_retries)

    async def _raw_stream(self, prompt, *, max_tokens, timeout):
        client = self._get_client()
        try:
            stream = await client.aio.models.generate_content_stream(
                model=self._model, contents=prompt
            )
            async for chunk in stream:
                text = getattr(chunk, "text", None)
                if text:
                    yield text
        except Exception as exc:  # noqa: BLE001 - mapped to common errors
            raise _translate(exc) from exc

    def __repr__(self) -> str:
        return f"GeminiProvider(model={self._model!r})"
