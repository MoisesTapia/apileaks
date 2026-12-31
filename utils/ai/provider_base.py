# SPDX-License-Identifier: Apache-2.0
# Copyright 2024-2026 Moises Tapia
#
# This file is part of APILeaks (https://github.com/MoisesTapia/apileaks),
# an API security testing tool. Licensed under the Apache License, Version
# 2.0; you may not use this file except in compliance with the License. See
# the LICENSE and NOTICE files in the project root for the full terms.

"""
utils.ai.provider_base — Abstract LLM provider interface and factory.

Defines:

- :class:`AIConfig` — configuration dataclass for the AI assistance layer.
- :class:`LLMProvider` — abstract base class all concrete providers implement.
- :func:`build_llm_provider` — factory that returns the configured provider, or
  ``None`` silently when no provider is configured (Requirement 7.2).
- :class:`LLMProviderUnavailableError` — raised when a configured provider
  cannot be reached (timeout, auth failure, etc.).
- :class:`LLMResponseParseError` — raised when a provider response cannot be
  parsed as expected.

Concrete provider implementations (``AnthropicProvider``, ``OpenAIProvider``,
``BedrockProvider``) live in sibling modules and depend on optional SDK extras
(``apileaks[ai]``).  Nothing in this module imports those SDKs, so the base
layer is always available even without the ``[ai]`` extra installed.
"""

from __future__ import annotations

import logging
from abc import ABC, abstractmethod
from collections.abc import AsyncIterator, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    pass

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------


class LLMProviderUnavailableError(Exception):
    """The configured LLM provider did not respond or is not reachable.

    Callers of AI-assisted functions (triage, dedup) MUST catch this and
    degrade gracefully — the underlying scan MUST NOT fail (Requirement 10.1).
    """


class LLMResponseParseError(Exception):
    """The LLM provider returned a response that could not be parsed.

    Callers MUST catch this and continue the scan without the AI section
    (Requirement 10.2).
    """


class LLMRateLimitError(LLMProviderUnavailableError):
    """Rate-limit (HTTP 429) response from the LLM provider.

    This is a specialisation of :class:`LLMProviderUnavailableError` that the
    retry layer recognises as eligible for exponential back-off retry
    (Requirement 10.3).  Non-rate-limit failures — timeouts, auth errors,
    parse errors — propagate immediately without retrying.

    Raised by concrete providers when the underlying SDK signals a rate-limit;
    handled transparently by :func:`utils.ai.retry.retry_with_backoff`.
    """


# ---------------------------------------------------------------------------
# Shared SDK error translation
# ---------------------------------------------------------------------------


@contextmanager
def translate_sdk_errors(
    *,
    provider: str,
    api_key_env: str,
    timeout: float,
    rate_limit_error: type[BaseException],
    timeout_error: type[BaseException],
    connection_error: type[BaseException],
    auth_error: type[BaseException],
    api_error: type[BaseException],
) -> Iterator[None]:
    """Translate a provider SDK's exceptions into the common LLM error types.

    Shared by the OpenAI and Anthropic providers (audit D06), whose SDKs expose
    the same distinct exception classes (rate-limit / timeout / connection /
    auth / generic API error). The ``except`` order keeps the specific classes
    before the generic ``api_error`` (in both SDKs the specific errors subclass
    the generic one). Bedrock maps botocore error *codes* instead and keeps its
    own translation.

    Wrap only the SDK call in the ``with`` block; response parsing (which raises
    :class:`LLMResponseParseError`) stays outside so it is not reinterpreted.
    """
    try:
        yield
    except rate_limit_error as exc:
        raise LLMRateLimitError(f"{provider} rate limit (HTTP 429): {exc}") from exc
    except timeout_error as exc:
        raise LLMProviderUnavailableError(
            f"{provider} request timed out after {timeout}s: {exc}"
        ) from exc
    except connection_error as exc:
        raise LLMProviderUnavailableError(f"{provider} connection error: {exc}") from exc
    except auth_error as exc:
        raise LLMProviderUnavailableError(
            f"{provider} authentication error — check {api_key_env}: {exc}"
        ) from exc
    except api_error as exc:
        raise LLMProviderUnavailableError(
            f"{provider} API error ({type(exc).__name__}): {exc}"
        ) from exc


# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------


@dataclass
class AIConfig:
    """Configuration for the AI assistance layer.

    Attributes:
        provider: LLM provider to use. One of ``"anthropic"``, ``"openai"``,
            ``"bedrock"``, or ``None`` to disable AI assistance.
        model: Model identifier to pass to the provider (e.g.
            ``"claude-3-5-sonnet-20241022"``). When ``None`` the provider uses
            its own default.
        timeout_seconds: Per-request timeout in seconds (Requirement 10.1).
        max_retries: Maximum retry attempts on rate-limit errors before
            giving up on an AI function (Requirement 10.3).
    """

    provider: str | None = None  # "anthropic" | "openai" | "bedrock" | "gemini" | "ollama" | None
    model: str | None = None
    timeout_seconds: float = 30.0
    max_retries: int = 3


# ---------------------------------------------------------------------------
# Streaming primitives
# ---------------------------------------------------------------------------


@dataclass
class StreamEvent:
    """A single event in a streamed model response.

    Attributes:
        kind: ``"thinking"`` for reasoning/chain-of-thought text (shown dimmed
            in the console) or ``"answer"`` for the model's actual response.
        text: The incremental text for this event.
    """

    kind: str  # "thinking" | "answer"
    text: str


class ThinkStreamParser:
    """Split a stream of raw text chunks into thinking vs answer events.

    Reasoning models (e.g. Ollama ``deepseek-r1``, some Anthropic/Gemini thinking
    variants) wrap their chain-of-thought in ``<think>...</think>`` tags. This
    stateful parser handles tags split across chunk boundaries and classifies
    text accordingly so the console renderer can dim the "thinking" portion.
    """

    _OPEN = "<think>"
    _CLOSE = "</think>"

    def __init__(self) -> None:
        self._in_think = False
        self._buf = ""

    @staticmethod
    def _emit_keeping_tag_tail(buf: str, tag: str) -> tuple[str, str]:
        """Return (emittable, leftover) keeping a trailing partial-``tag`` prefix.

        Prevents emitting text that might be the start of ``tag`` spanning the
        next chunk (e.g. a trailing ``"<thi"``).
        """
        for keep in range(len(tag) - 1, 0, -1):
            if buf.endswith(tag[:keep]):
                return buf[:-keep], buf[-keep:]
        return buf, ""

    def feed(self, text: str) -> list[StreamEvent]:
        """Feed a raw text chunk; return the classified events it produced."""
        events: list[StreamEvent] = []
        self._buf += text
        while True:
            if not self._in_think:
                idx = self._buf.find(self._OPEN)
                if idx == -1:
                    emit, self._buf = self._emit_keeping_tag_tail(self._buf, self._OPEN)
                    if emit:
                        events.append(StreamEvent("answer", emit))
                    break
                before = self._buf[:idx]
                if before:
                    events.append(StreamEvent("answer", before))
                self._buf = self._buf[idx + len(self._OPEN) :]
                self._in_think = True
            else:
                idx = self._buf.find(self._CLOSE)
                if idx == -1:
                    emit, self._buf = self._emit_keeping_tag_tail(self._buf, self._CLOSE)
                    if emit:
                        events.append(StreamEvent("thinking", emit))
                    break
                thought = self._buf[:idx]
                if thought:
                    events.append(StreamEvent("thinking", thought))
                self._buf = self._buf[idx + len(self._CLOSE) :]
                self._in_think = False
        return events

    def flush(self) -> list[StreamEvent]:
        """Emit any buffered remainder at end of stream."""
        if not self._buf:
            return []
        kind = "thinking" if self._in_think else "answer"
        event = StreamEvent(kind, self._buf)
        self._buf = ""
        return [event]


# ---------------------------------------------------------------------------
# Abstract base class
# ---------------------------------------------------------------------------


class LLMProvider(ABC):
    """Abstract base class for all LLM provider implementations.

    Concrete subclasses implement :meth:`complete` against a specific vendor
    API (Anthropic, OpenAI, Amazon Bedrock).  All provider-specific SDK
    imports live in the concrete subclass files so this module stays importable
    without any ``[ai]`` extras installed.
    """

    @abstractmethod
    async def complete(
        self,
        prompt: str,
        *,
        max_tokens: int,
        timeout: float,
    ) -> str:
        """Send *prompt* to the provider and return the completion text.

        Args:
            prompt: The full prompt string to send.  Callers are responsible
                for redacting secrets **before** calling this method
                (Requirement 5.5).
            max_tokens: Maximum number of tokens in the completion.
            timeout: Per-request timeout in seconds.  Implementations MUST
                honour this and raise :class:`LLMProviderUnavailableError` on
                expiry (Requirement 10.1).

        Returns:
            The completion string from the provider.

        Raises:
            LLMProviderUnavailableError: If the provider cannot be reached or
                the request times out.
            LLMResponseParseError: If the provider returns a response that
                cannot be interpreted as expected.
        """

    # ------------------------------------------------------------------
    # Optional extension points — concrete providers may override these
    # ------------------------------------------------------------------

    @property
    def provider_name(self) -> str:
        """Human-readable provider name, e.g. ``"anthropic"``."""
        return type(self).__name__

    async def _raw_stream(
        self,
        prompt: str,
        *,
        max_tokens: int,
        timeout: float,
    ) -> AsyncIterator[str]:
        """Yield raw text chunks as the provider generates them.

        Default (non-streaming) implementation: fall back to :meth:`complete`
        and yield the whole result as a single chunk. Providers that support
        token streaming override this to yield incremental chunks.
        """
        yield await self.complete(prompt, max_tokens=max_tokens, timeout=timeout)

    async def stream_complete(
        self,
        prompt: str,
        *,
        max_tokens: int,
        timeout: float,
    ) -> AsyncIterator[StreamEvent]:
        """Stream the completion as classified :class:`StreamEvent` objects.

        Wraps :meth:`_raw_stream` through :class:`ThinkStreamParser` so that any
        ``<think>...</think>`` reasoning is surfaced as ``"thinking"`` events and
        the rest as ``"answer"`` events — uniformly across every provider.

        Callers MUST redact secrets from *prompt* before calling (Requirement 5.5).
        """
        parser = ThinkStreamParser()
        async for chunk in self._raw_stream(prompt, max_tokens=max_tokens, timeout=timeout):
            if not chunk:
                continue
            for event in parser.feed(chunk):
                yield event
        for event in parser.flush():
            yield event

    def __repr__(self) -> str:  # pragma: no cover
        return f"{type(self).__name__}()"


# ---------------------------------------------------------------------------
# Factory
# ---------------------------------------------------------------------------


def build_llm_provider(config: AIConfig) -> LLMProvider | None:
    """Instantiate and return the :class:`LLMProvider` specified in *config*.

    Returns ``None`` **without raising** when no provider is configured
    (``config.provider is None``).  AI-assisted functions MUST handle a
    ``None`` return by degrading gracefully — they MUST NOT raise an
    unhandled exception or fail the parent scan (Requirement 7.2).

    Provider SDK modules (``anthropic``, ``openai``, ``boto3``) are imported
    lazily inside this function so the base package remains importable without
    the ``[ai]`` optional extras.

    Args:
        config: AI layer configuration.

    Returns:
        A configured :class:`LLMProvider` instance, or ``None`` if
        ``config.provider`` is ``None``.

    Raises:
        ValueError: If ``config.provider`` is a non-``None`` string that is
            not one of the supported values (``"anthropic"``, ``"openai"``,
            ``"bedrock"``).
        ImportError: If the required SDK for the configured provider is not
            installed (e.g. ``apileaks[ai]`` extra is missing).
    """
    if config.provider is None:
        logger.debug("No LLM provider configured — AI assistance disabled.")
        return None

    provider_key = config.provider.lower()

    if provider_key == "anthropic":
        from utils.ai.anthropic_provider import AnthropicProvider  # noqa: PLC0415

        return AnthropicProvider(config)

    if provider_key == "openai":
        from utils.ai.openai_provider import OpenAIProvider  # noqa: PLC0415

        return OpenAIProvider(config)

    if provider_key == "bedrock":
        from utils.ai.bedrock_provider import BedrockProvider  # noqa: PLC0415

        return BedrockProvider(config)

    if provider_key == "gemini":
        from utils.ai.gemini_provider import GeminiProvider  # noqa: PLC0415

        return GeminiProvider(config)

    if provider_key == "ollama":
        from utils.ai.ollama_provider import OllamaProvider  # noqa: PLC0415

        return OllamaProvider(config)

    supported = ("anthropic", "openai", "bedrock", "gemini", "ollama")
    raise ValueError(
        f"Unknown LLM provider {config.provider!r}. Supported values: {', '.join(supported)}"
    )
