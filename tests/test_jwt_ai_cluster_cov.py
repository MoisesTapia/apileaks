"""
tests/test_jwt_ai_cluster_cov.py — Coverage-focused unit tests for the JWT
attack engine and the optional AI assistance cluster.

This is a *tests-only* module (no source/config changes). It targets the
residual uncovered branches of:

- ``utils.jwt_attack_engine`` — attack orchestration (baseline / dispatch /
  error branches), per-vector generation error handling, and the jku/x5u
  key-source SSRF probe, all driven through a mocked async HTTP engine. NO
  real network traffic is issued.
- ``utils.ai.anthropic_provider`` / ``utils.ai.openai_provider`` /
  ``utils.ai.bedrock_provider`` — the response-parsing branches after a mocked
  SDK call, the ``_require_sdk`` / ``_resolve_api_key`` env paths, the SDK
  import fallback, and the per-attempt timeout path. The SDK clients are
  mocked and credentials are injected via ``monkeypatch`` — NO real API calls.
- ``utils.ai.semantic_dedup`` / ``utils.ai.triage_assistant`` — the redaction
  helper branches and the LLM response-parsing branches, driven through a
  mocked ``LLMProvider``.
- ``utils.ai`` package ``__getattr__`` lazy-import / ``build_llm_provider``
  factory branches.

All async tests use ``pytest.mark.asyncio``.
"""

from __future__ import annotations

import asyncio
import importlib
import sys
import time
from datetime import datetime
from unittest.mock import AsyncMock, MagicMock

import pytest

# Break the project-level circular import before importing from utils/ —
# mirrors the pattern used across the existing AI test modules.
import core.logging  # noqa: F401
from core.config import Severity
from utils.findings import Finding

# ===========================================================================
# Shared helpers
# ===========================================================================


def _make_finding(
    *,
    id: str = "f-001",
    category: str = "BOLA_OBJECT_ACCESS",
    owasp_category: str | None = "API1",
    severity: Severity | None = Severity.HIGH,
    endpoint: str = "/api/v1/users/123",
    method: str = "GET",
    evidence: str = "evidence body",
    recommendation: str = "fix it",
    payload: str | None = None,
    response_snippet: str | None = None,
) -> Finding:
    return Finding(
        id=id,
        scan_id="scan-001",
        category=category,
        owasp_category=owasp_category,
        severity=severity,
        endpoint=endpoint,
        method=method,
        status_code=200,
        response_size=1024,
        response_time=0.1,
        evidence=evidence,
        recommendation=recommendation,
        payload=payload,
        response_snippet=response_snippet,
        timestamp=datetime(2024, 1, 1, 12, 0, 0),
    )


def _mock_llm_provider(response_text: str = "") -> MagicMock:
    provider = MagicMock()
    provider.provider_name = "mock-provider"
    provider.complete = AsyncMock(return_value=response_text)
    return provider


# ===========================================================================
# JWT attack engine
# ===========================================================================

from utils.jwt_attack_engine import JWTAttackEngine  # noqa: E402
from utils.jwt_attack_models import AttackType  # noqa: E402
from utils.jwt_utils import encode_jwt  # noqa: E402

TARGET_URL = "https://target.example/api/account"
SIGNING_SECRET = "operator-recovered-signing-key-42"


def _make_base_token() -> str:
    header = {"alg": "HS256", "typ": "JWT"}
    now = int(time.time())
    payload = {
        "sub": "user-123",
        "user_id": 123,
        "username": "alice",
        "role": "user",
        "iat": now,
        "exp": now + 3600,
    }
    return encode_jwt(header, payload, SIGNING_SECRET)


BASE_TOKEN = _make_base_token()


class _StubResponse:
    def __init__(self, status_code=200, body="", headers=None, elapsed=0.01):
        self.status_code = status_code
        self.text = body
        self.content = body.encode("utf-8")
        self.headers = headers or {"Content-Type": "application/json"}
        self.elapsed = elapsed


class _StubHTTPEngine:
    """Async HTTP double distinguishing baseline from attack requests."""

    def __init__(self, original_token, baseline, attack):
        self._original_token = original_token
        self._baseline = baseline
        self._attack = attack
        self.calls = []

    async def request(self, method, url, **kwargs):
        headers = kwargs.get("headers", {}) or {}
        auth = headers.get("Authorization", "")
        self.calls.append((method, url, kwargs))
        if auth == f"Bearer {self._original_token}":
            return self._baseline
        return self._attack


class _RaisingAttackEngine:
    """Returns a baseline response but raises for every attack request."""

    def __init__(self, original_token, baseline):
        self._original_token = original_token
        self._baseline = baseline

    async def request(self, method, url, **kwargs):
        headers = kwargs.get("headers", {}) or {}
        if headers.get("Authorization", "") == f"Bearer {self._original_token}":
            return self._baseline
        raise ConnectionError("attack request boom")


def _make_engine(http_engine, **kwargs):
    params = {
        "target_url": TARGET_URL,
        "original_token": BASE_TOKEN,
        "http_engine": http_engine,
        "signing_secret": SIGNING_SECRET,
    }
    params.update(kwargs)
    return JWTAttackEngine(**params)


def test_engine_rejects_invalid_base_token():
    """A malformed base token fails fast with ValueError (constructor path)."""
    with pytest.raises(ValueError, match="Invalid JWT token"):
        JWTAttackEngine(
            target_url=TARGET_URL,
            original_token="not-a-jwt",
            http_engine=MagicMock(),
            signing_secret=SIGNING_SECRET,
        )


def test_generate_token_unknown_attack_type_returns_empty():
    """An attack type absent from the dispatch table yields no tokens."""
    engine = _make_engine(MagicMock())
    assert engine.generate_token("NOT-A-REAL-ATTACK") == []


def test_generate_token_generator_exception_is_swallowed(monkeypatch):
    """A generator raising is caught and reported as an empty token list."""
    engine = _make_engine(MagicMock())

    def _boom():
        raise RuntimeError("generator failure")

    monkeypatch.setattr(engine, "_generate_alg_none", _boom)
    assert engine.generate_token(AttackType.ALG_NONE) == []


def test_weak_secret_encode_failure_is_logged(monkeypatch):
    """When HMAC encoding raises, the weak-secret generator skips that candidate."""
    import utils.jwt_attack_engine as mod

    engine = _make_engine(MagicMock())
    monkeypatch.setattr(mod, "encode_jwt", lambda *a, **k: (_ for _ in ()).throw(ValueError("x")))
    assert engine._generate_weak_secret() == []


def test_kid_injection_encode_failure_is_logged(monkeypatch):
    """Both kid-injection groups swallow encode failures."""
    import utils.jwt_attack_engine as mod

    engine = _make_engine(MagicMock())
    monkeypatch.setattr(mod, "encode_jwt", lambda *a, **k: (_ for _ in ()).throw(ValueError("x")))
    assert engine._generate_kid_injection() == []


def test_jwks_spoof_and_inline_jwks_encode_failures(monkeypatch):
    import utils.jwt_attack_engine as mod

    engine = _make_engine(MagicMock())
    monkeypatch.setattr(mod, "encode_jwt", lambda *a, **k: (_ for _ in ()).throw(ValueError("x")))
    assert engine._generate_jwks_spoof() == []
    assert engine._generate_inline_jwks() == []


def test_timestamp_tamper_encode_failure(monkeypatch):
    import utils.jwt_attack_engine as mod

    engine = _make_engine(MagicMock())
    monkeypatch.setattr(mod, "encode_jwt", lambda *a, **k: (_ for _ in ()).throw(ValueError("x")))
    assert engine._generate_timestamp_tamper() == []


def test_claim_fuzzing_header_and_encode_failure(monkeypatch):
    import utils.jwt_attack_engine as mod

    # Target an existing header field so the header-substitution path runs.
    engine = _make_engine(MagicMock(), fuzz_target="alg", fuzz_values=["RS256", "none"])
    monkeypatch.setattr(mod, "encode_jwt", lambda *a, **k: (_ for _ in ()).throw(ValueError("x")))
    assert engine._generate_claim_fuzzing() == []


def test_claim_fuzzing_without_config_returns_empty():
    engine = _make_engine(MagicMock())
    assert engine._generate_claim_fuzzing() == []


def test_x5u_injection_encode_failure(monkeypatch):
    import utils.jwt_attack_engine as mod

    engine = _make_engine(MagicMock())
    monkeypatch.setattr(
        mod, "encode_jwt_rsa", lambda *a, **k: (_ for _ in ()).throw(ValueError("x"))
    )
    assert engine._generate_x5u_injection() == []


def test_x5c_cert_generation_failure(monkeypatch):
    import utils.jwt_attack_engine as mod

    engine = _make_engine(MagicMock())
    monkeypatch.setattr(
        mod,
        "generate_self_signed_cert_der",
        lambda *a, **k: (_ for _ in ()).throw(ValueError("cert boom")),
    )
    assert engine._generate_x5c_injection() == []


def test_x5c_injection_encode_failure(monkeypatch):
    import utils.jwt_attack_engine as mod

    engine = _make_engine(MagicMock())
    monkeypatch.setattr(
        mod, "encode_jwt_rsa", lambda *a, **k: (_ for _ in ()).throw(ValueError("x"))
    )
    assert engine._generate_x5c_injection() == []


@pytest.mark.asyncio
async def test_execute_all_reports_vulnerability():
    """Drive the full orchestration loop with an 'accepting' attack response."""
    baseline = _StubResponse(status_code=401, body='{"error":"unauthorized"}')
    attack = _StubResponse(status_code=200, body='{"account":"1","balance":9999}')
    engine = _make_engine(_StubHTTPEngine(BASE_TOKEN, baseline, attack))

    summary = await engine.execute_all()

    assert summary.session.total_attacks >= 1
    findings = engine.to_findings(summary, scan_id="scan-xyz")
    assert findings
    assert all(f.owasp_category == "API2" for f in findings)


@pytest.mark.asyncio
async def test_execute_all_no_findings_emits_info():
    """A server that rejects every attack yields the INFO 'no findings' result."""
    baseline = _StubResponse(status_code=200, body='{"ok":true}')
    attack = _StubResponse(status_code=401, body='{"error":"unauthorized"}')
    engine = _make_engine(_StubHTTPEngine(BASE_TOKEN, baseline, attack))

    summary = await engine.execute_all()
    findings = engine.to_findings(summary, scan_id="scan-none")
    assert len(findings) == 1
    assert findings[0].category == "JWT_SCAN_COMPLETED_NO_FINDINGS"
    assert findings[0].severity == Severity.INFO


@pytest.mark.asyncio
async def test_execute_attack_skips_failed_requests():
    """Attack requests that raise are skipped; the vector returns None."""
    baseline = _StubResponse(status_code=200, body="{}")
    engine = _make_engine(_RaisingAttackEngine(BASE_TOKEN, baseline))

    result = await engine.execute_attack(AttackType.ALG_NONE)
    assert result is None


@pytest.mark.asyncio
async def test_execute_attack_returns_none_when_no_tokens(monkeypatch):
    baseline = _StubResponse(status_code=200, body="{}")
    attack = _StubResponse(status_code=200, body="{}")
    engine = _make_engine(_StubHTTPEngine(BASE_TOKEN, baseline, attack))
    # ALGORITHM_CONFUSION has no public key material -> generates no tokens.
    result = await engine.execute_attack(AttackType.ALGORITHM_CONFUSION)
    assert result is None


@pytest.mark.asyncio
async def test_safe_mode_downgrades_method_and_posts_json():
    """Safe mode downgrades a POST to GET; JSON bodies are threaded as json."""
    baseline = _StubResponse(status_code=200, body="{}")
    attack = _StubResponse(status_code=200, body="{}")
    http = _StubHTTPEngine(BASE_TOKEN, baseline, attack)
    engine = _make_engine(http, safe_mode=True, post_data='{"amount": 5}')

    assert engine._resolve_method() == "GET"
    await engine._establish_baseline()
    # Baseline recorded a GET even though post_data is present (safe mode).
    assert http.calls[0][0] == "GET"


@pytest.mark.asyncio
async def test_post_data_non_json_falls_back_to_data():
    """A non-JSON body is sent via the ``data`` kwarg rather than ``json``."""
    baseline = _StubResponse(status_code=200, body="{}")
    attack = _StubResponse(status_code=200, body="{}")
    http = _StubHTTPEngine(BASE_TOKEN, baseline, attack)
    engine = _make_engine(http, method="POST", post_data="raw=notjson")

    await engine._issue(BASE_TOKEN, "POST")
    last_kwargs = http.calls[-1][2]
    assert last_kwargs.get("data") == "raw=notjson"
    assert "json" not in last_kwargs


@pytest.mark.asyncio
async def test_canary_corroborates_success():
    """A canary present in the body appends corroborating evidence on success."""
    baseline = _StubResponse(status_code=401, body="denied")
    attack = _StubResponse(status_code=200, body='{"flag":"CANARY-TOKEN-123","balance":1}')
    engine = _make_engine(
        _StubHTTPEngine(BASE_TOKEN, baseline, attack), canary_value="CANARY-TOKEN-123"
    )

    result = await engine.execute_attack(AttackType.ALG_NONE)
    assert result is not None
    if result.vulnerability_assessment.is_vulnerable:
        assert any("Canary value" in e for e in result.vulnerability_assessment.evidence)


def test_build_jku_x5u_token_rejects_bad_header_field():
    engine = _make_engine(MagicMock())
    with pytest.raises(ValueError, match="jku.*x5u|header_field"):
        engine._build_jku_x5u_token("badfield", "http://attacker.example/jwks.json")


@pytest.mark.asyncio
async def test_observe_key_source_absent_and_raising():
    engine = _make_engine(MagicMock())
    # No observer -> False.
    assert await engine._observe_key_source(None, "http://x/") is False

    # Observer that raises -> gracefully False.
    def _raise(url):
        raise RuntimeError("observer down")

    assert await engine._observe_key_source(_raise, "http://x/") is False

    # Awaitable observer returning True.
    async def _async_obs(url):
        return True

    assert await engine._observe_key_source(_async_obs, "http://x/") is True


@pytest.mark.asyncio
async def test_key_source_ssrf_confirmed_via_observer():
    """SSRF confirmed through an observed outbound request (no acceptance)."""
    baseline = _StubResponse(status_code=200, body="{}")
    attack = _StubResponse(status_code=401, body="denied")
    engine = _make_engine(_StubHTTPEngine(BASE_TOKEN, baseline, attack))

    async def observer(url):
        return True

    findings = await engine.test_key_source_ssrf(
        "http://attacker.example/jwks.json", key_source_observer=observer, scan_id="s1"
    )
    assert findings
    assert all(f.category == "JWT_JKU_SSRF" for f in findings)


@pytest.mark.asyncio
async def test_key_source_ssrf_not_confirmed():
    """No acceptance and no observed outbound request => no findings."""
    baseline = _StubResponse(status_code=200, body="{}")
    attack = _StubResponse(status_code=401, body="denied")
    engine = _make_engine(_StubHTTPEngine(BASE_TOKEN, baseline, attack))

    findings = await engine.test_key_source_ssrf(
        "http://attacker.example/jwks.json", key_source_observer=None, scan_id="s2"
    )
    assert findings == []


@pytest.mark.asyncio
async def test_key_source_ssrf_request_failure_then_observer():
    """A failing key-source request still allows observer-based confirmation."""
    baseline = _StubResponse(status_code=200, body="{}")
    engine = _make_engine(_RaisingAttackEngine(BASE_TOKEN, baseline))

    async def observer(url):
        return True

    findings = await engine.test_key_source_ssrf(
        "http://attacker.example/jwks.json", key_source_observer=observer, scan_id="s3"
    )
    assert findings


# ===========================================================================
# AI providers — Anthropic / OpenAI / Bedrock
# ===========================================================================


class TestAnthropicProviderBranches:
    def _provider(self, monkeypatch, *, model=None, max_retries=0):
        pytest.importorskip("anthropic")
        from utils.ai.anthropic_provider import AnthropicProvider
        from utils.ai.provider_base import AIConfig

        cfg = AIConfig(
            provider="anthropic", model=model, max_retries=max_retries, timeout_seconds=5
        )
        return AnthropicProvider(cfg)

    def test_resolve_api_key_missing_raises(self, monkeypatch):
        from utils.ai.provider_base import LLMProviderUnavailableError

        provider = self._provider(monkeypatch)
        monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
        with pytest.raises(LLMProviderUnavailableError, match="ANTHROPIC_API_KEY"):
            provider._get_client()

    def test_get_client_constructs_and_caches(self, monkeypatch):
        import utils.ai.anthropic_provider as mod

        provider = self._provider(monkeypatch)
        monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-test")
        sentinel = MagicMock(name="AsyncAnthropicInstance")
        monkeypatch.setattr(mod, "AsyncAnthropic", MagicMock(return_value=sentinel))

        client1 = provider._get_client()
        client2 = provider._get_client()
        assert client1 is sentinel
        assert client2 is sentinel  # cached

    @pytest.mark.asyncio
    async def test_empty_content_raises_parse_error(self, monkeypatch):
        from utils.ai.provider_base import LLMResponseParseError

        provider = self._provider(monkeypatch)
        resp = MagicMock()
        resp.content = []
        provider._client = MagicMock()
        provider._client.messages.create = AsyncMock(return_value=resp)
        with pytest.raises(LLMResponseParseError, match="empty content"):
            await provider.complete("p", max_tokens=10, timeout=5)

    @pytest.mark.asyncio
    async def test_unexpected_block_type_raises_parse_error(self, monkeypatch):
        from utils.ai.provider_base import LLMResponseParseError

        provider = self._provider(monkeypatch)

        class _NoText:
            __slots__ = ()  # no 'text' attribute

        resp = MagicMock()
        resp.content = [_NoText()]
        provider._client = MagicMock()
        provider._client.messages.create = AsyncMock(return_value=resp)
        with pytest.raises(LLMResponseParseError, match="Unexpected Anthropic response block"):
            await provider.complete("p", max_tokens=10, timeout=5)

    @pytest.mark.asyncio
    async def test_unexpected_parse_error_wrapped(self, monkeypatch):
        from utils.ai.provider_base import LLMResponseParseError

        provider = self._provider(monkeypatch)

        class _Weird:
            def __bool__(self):
                return True

            def __getitem__(self, idx):
                raise RuntimeError("indexing boom")

        resp = MagicMock()
        resp.content = _Weird()
        provider._client = MagicMock()
        provider._client.messages.create = AsyncMock(return_value=resp)
        with pytest.raises(LLMResponseParseError, match="Failed to parse Anthropic response"):
            await provider.complete("p", max_tokens=10, timeout=5)

    @pytest.mark.asyncio
    async def test_timeout_raises_unavailable(self, monkeypatch):
        from utils.ai.provider_base import LLMProviderUnavailableError

        provider = self._provider(monkeypatch)

        async def _slow(*a, **k):
            await asyncio.sleep(5)

        provider._client = MagicMock()
        provider._client.messages.create = _slow
        with pytest.raises(LLMProviderUnavailableError, match="timeout"):
            await provider.complete("p", max_tokens=10, timeout=0.001)


class TestOpenAIProviderBranches:
    def _provider(self, monkeypatch, *, model=None, max_retries=0):
        pytest.importorskip("openai")
        from utils.ai.openai_provider import OpenAIProvider
        from utils.ai.provider_base import AIConfig

        cfg = AIConfig(provider="openai", model=model, max_retries=max_retries, timeout_seconds=5)
        return OpenAIProvider(cfg)

    def test_resolve_api_key_missing_raises(self, monkeypatch):
        from utils.ai.provider_base import LLMProviderUnavailableError

        provider = self._provider(monkeypatch)
        monkeypatch.delenv("OPENAI_API_KEY", raising=False)
        with pytest.raises(LLMProviderUnavailableError, match="OPENAI_API_KEY"):
            provider._get_client()

    def test_get_client_constructs_and_caches(self, monkeypatch):
        import utils.ai.openai_provider as mod

        provider = self._provider(monkeypatch)
        monkeypatch.setenv("OPENAI_API_KEY", "sk-test")
        sentinel = MagicMock(name="AsyncOpenAIInstance")
        monkeypatch.setattr(mod, "AsyncOpenAI", MagicMock(return_value=sentinel))

        assert provider._get_client() is sentinel
        assert provider._get_client() is sentinel

    def _mk_response(self, *, choices):
        resp = MagicMock()
        resp.choices = choices
        return resp

    @pytest.mark.asyncio
    async def test_empty_choices_raises_parse_error(self, monkeypatch):
        from utils.ai.provider_base import LLMResponseParseError

        provider = self._provider(monkeypatch)
        provider._client = MagicMock()
        provider._client.chat.completions.create = AsyncMock(
            return_value=self._mk_response(choices=[])
        )
        with pytest.raises(LLMResponseParseError, match="no choices"):
            await provider.complete("p", max_tokens=10, timeout=5)

    @pytest.mark.asyncio
    async def test_null_content_raises_parse_error(self, monkeypatch):
        from utils.ai.provider_base import LLMResponseParseError

        provider = self._provider(monkeypatch)
        choice = MagicMock()
        choice.message.content = None
        provider._client = MagicMock()
        provider._client.chat.completions.create = AsyncMock(
            return_value=self._mk_response(choices=[choice])
        )
        with pytest.raises(LLMResponseParseError, match="null message content"):
            await provider.complete("p", max_tokens=10, timeout=5)

    @pytest.mark.asyncio
    async def test_unexpected_parse_error_wrapped(self, monkeypatch):
        from utils.ai.provider_base import LLMResponseParseError

        provider = self._provider(monkeypatch)
        resp = MagicMock()
        type(resp).choices = property(lambda self: (_ for _ in ()).throw(KeyError("choices")))
        provider._client = MagicMock()
        provider._client.chat.completions.create = AsyncMock(return_value=resp)
        with pytest.raises(LLMResponseParseError, match="Failed to parse OpenAI response"):
            await provider.complete("p", max_tokens=10, timeout=5)

    @pytest.mark.asyncio
    async def test_timeout_raises_unavailable(self, monkeypatch):
        from utils.ai.provider_base import LLMProviderUnavailableError

        provider = self._provider(monkeypatch)

        async def _slow(*a, **k):
            await asyncio.sleep(5)

        provider._client = MagicMock()
        provider._client.chat.completions.create = _slow
        with pytest.raises(LLMProviderUnavailableError, match="timeout"):
            await provider.complete("p", max_tokens=10, timeout=0.001)


class TestBedrockProviderBranches:
    def _provider(self, monkeypatch, *, model=None, max_retries=0):
        pytest.importorskip("boto3")
        from utils.ai.bedrock_provider import BedrockProvider
        from utils.ai.provider_base import AIConfig

        cfg = AIConfig(provider="bedrock", model=model, max_retries=max_retries, timeout_seconds=5)
        return BedrockProvider(cfg)

    def test_get_client_uses_region_env(self, monkeypatch):
        import utils.ai.bedrock_provider as mod

        provider = self._provider(monkeypatch)
        monkeypatch.setenv("AWS_DEFAULT_REGION", "us-west-2")
        fake_boto3 = MagicMock()
        monkeypatch.setattr(mod, "_boto3", fake_boto3)
        provider._get_client()
        fake_boto3.client.assert_called_once()
        assert fake_boto3.client.call_args.kwargs.get("region_name") == "us-west-2"

    def test_rate_limit_code_raises_rate_limit_error(self, monkeypatch):
        import utils.ai.bedrock_provider as mod
        from utils.ai.provider_base import LLMRateLimitError

        provider = self._provider(monkeypatch)
        client = MagicMock()
        err = mod._botocore_exc.ClientError(
            {"Error": {"Code": "ThrottlingException", "Message": "slow down"}}, "Converse"
        )
        client.converse.side_effect = err
        with pytest.raises(LLMRateLimitError):
            provider._invoke_sync(client, "model-x", "prompt", 10)

    def test_other_client_error_raises_unavailable(self, monkeypatch):
        import utils.ai.bedrock_provider as mod
        from utils.ai.provider_base import LLMProviderUnavailableError

        provider = self._provider(monkeypatch)
        client = MagicMock()
        err = mod._botocore_exc.ClientError(
            {"Error": {"Code": "AccessDeniedException", "Message": "nope"}}, "Converse"
        )
        client.converse.side_effect = err
        with pytest.raises(LLMProviderUnavailableError):
            provider._invoke_sync(client, "model-x", "prompt", 10)

    def test_no_content_blocks_raises_parse_error(self, monkeypatch):
        from utils.ai.provider_base import LLMResponseParseError

        provider = self._provider(monkeypatch)
        client = MagicMock()
        client.converse.return_value = {"output": {"message": {"content": []}}}
        with pytest.raises(LLMResponseParseError, match="no content blocks"):
            provider._invoke_sync(client, "model-x", "prompt", 10)

    def test_missing_text_key_raises_parse_error(self, monkeypatch):
        from utils.ai.provider_base import LLMResponseParseError

        provider = self._provider(monkeypatch)
        client = MagicMock()
        client.converse.return_value = {"output": {"message": {"content": [{"json": {}}]}}}
        with pytest.raises(LLMResponseParseError, match="no 'text' key"):
            provider._invoke_sync(client, "model-x", "prompt", 10)

    def test_unexpected_parse_error_wrapped(self, monkeypatch):
        from utils.ai.provider_base import LLMResponseParseError

        provider = self._provider(monkeypatch)
        client = MagicMock()
        # output is a non-dict -> output.get(...) raises AttributeError inside
        # the parse block -> wrapped as LLMResponseParseError.
        client.converse.return_value = {"output": "not-a-dict"}
        with pytest.raises(LLMResponseParseError, match="Failed to parse Bedrock"):
            provider._invoke_sync(client, "model-x", "prompt", 10)

    def test_invoke_sync_happy_path(self, monkeypatch):
        provider = self._provider(monkeypatch)
        client = MagicMock()
        client.converse.return_value = {
            "output": {"message": {"content": [{"text": "bedrock says hi"}]}}
        }
        assert provider._invoke_sync(client, "model-x", "prompt", 10) == "bedrock says hi"

    @pytest.mark.asyncio
    async def test_timeout_raises_unavailable(self, monkeypatch):
        from utils.ai.provider_base import LLMProviderUnavailableError

        provider = self._provider(monkeypatch)

        def _slow(*a, **k):
            time.sleep(5)
            return "never"

        provider._client = MagicMock()
        monkeypatch.setattr(provider, "_invoke_sync", _slow)
        with pytest.raises(LLMProviderUnavailableError, match="timeout"):
            await provider.complete("p", max_tokens=10, timeout=0.001)


# ---------------------------------------------------------------------------
# SDK import-fallback branches (reload with the SDK blocked)
# ---------------------------------------------------------------------------


def _reload_with_blocked_sdk(monkeypatch, module_name: str, blocked: list[str]):
    """Reimport *module_name* with each name in *blocked* forced to fail import."""
    orig = sys.modules.pop(module_name, None)
    for name in blocked:
        monkeypatch.setitem(sys.modules, name, None)
    try:
        mod = importlib.import_module(module_name)
        return mod
    finally:
        if orig is not None:
            sys.modules[module_name] = orig
        else:
            sys.modules.pop(module_name, None)


def test_anthropic_sdk_missing_fallback(monkeypatch):
    from utils.ai.provider_base import AIConfig

    mod = _reload_with_blocked_sdk(monkeypatch, "utils.ai.anthropic_provider", ["anthropic"])
    assert mod._SDK_AVAILABLE is False
    with pytest.raises(ImportError, match="anthropic"):
        mod.AnthropicProvider(AIConfig(provider="anthropic"))


def test_openai_sdk_missing_fallback(monkeypatch):
    from utils.ai.provider_base import AIConfig

    mod = _reload_with_blocked_sdk(monkeypatch, "utils.ai.openai_provider", ["openai"])
    assert mod._SDK_AVAILABLE is False
    with pytest.raises(ImportError, match="openai"):
        mod.OpenAIProvider(AIConfig(provider="openai"))


def test_bedrock_sdk_missing_fallback(monkeypatch):
    from utils.ai.provider_base import AIConfig

    mod = _reload_with_blocked_sdk(monkeypatch, "utils.ai.bedrock_provider", ["boto3"])
    assert mod._SDK_AVAILABLE is False
    with pytest.raises(ImportError, match="boto3"):
        mod.BedrockProvider(AIConfig(provider="bedrock"))


# ===========================================================================
# utils.ai package __getattr__ / build_llm_provider factory
# ===========================================================================


def test_package_getattr_lazy_imports():
    import utils.ai as ai_pkg

    assert ai_pkg.AnthropicProvider.__name__ == "AnthropicProvider"
    assert ai_pkg.OpenAIProvider.__name__ == "OpenAIProvider"
    assert ai_pkg.BedrockProvider.__name__ == "BedrockProvider"


def test_package_getattr_unknown_raises():
    import utils.ai as ai_pkg

    with pytest.raises(AttributeError):
        _ = ai_pkg.DoesNotExist


def test_build_llm_provider_none_returns_none():
    from utils.ai.provider_base import AIConfig, build_llm_provider

    assert build_llm_provider(AIConfig(provider=None)) is None


def test_build_llm_provider_unknown_raises():
    from utils.ai.provider_base import AIConfig, build_llm_provider

    with pytest.raises(ValueError, match="Unknown LLM provider"):
        build_llm_provider(AIConfig(provider="not-real"))


@pytest.mark.parametrize(
    "provider_key,expected",
    [
        ("anthropic", "AnthropicProvider"),
        ("openai", "OpenAIProvider"),
        ("bedrock", "BedrockProvider"),
    ],
)
def test_build_llm_provider_each_provider(provider_key, expected):
    pytest.importorskip(
        {"anthropic": "anthropic", "openai": "openai", "bedrock": "boto3"}[provider_key]
    )
    from utils.ai.provider_base import AIConfig, build_llm_provider

    provider = build_llm_provider(AIConfig(provider=provider_key))
    assert type(provider).__name__ == expected


# ===========================================================================
# semantic_dedup — redaction + LLM parse branches
# ===========================================================================

import utils.ai.semantic_dedup as dedup_mod  # noqa: E402
from utils.ai.semantic_dedup import SemanticDeduplicator  # noqa: E402


@pytest.fixture(autouse=False)
def _reset_dedup_redactor():
    saved = dedup_mod._redactor
    yield
    dedup_mod._redactor = saved


def test_dedup_redact_empty_text_returns_empty():
    assert dedup_mod._redact("") == ""


def test_dedup_redactor_import_failure_returns_none(monkeypatch, _reset_dedup_redactor):
    monkeypatch.setitem(sys.modules, "modules.owasp.bola_testing", None)
    dedup_mod._redactor = None
    assert dedup_mod._get_redactor() is None
    # With no redactor, _redact passes text through unchanged.
    assert dedup_mod._redact("keep me") == "keep me"


def test_dedup_redact_uses_redactor(_reset_dedup_redactor):
    fake = MagicMock()
    fake.redact_secrets = MagicMock(return_value="<redacted>")
    dedup_mod._redactor = fake
    assert dedup_mod._redact("secret=abc") == "<redacted>"


def test_dedup_redact_swallows_redactor_error(_reset_dedup_redactor):
    fake = MagicMock()
    fake.redact_secrets = MagicMock(side_effect=RuntimeError("boom"))
    dedup_mod._redactor = fake
    assert dedup_mod._redact("secret=abc") == "secret=abc"


@pytest.mark.asyncio
async def test_dedup_llm_groups_and_singletons(_reset_dedup_redactor):
    import json

    fake = MagicMock()
    fake.redact_secrets = MagicMock(side_effect=lambda t: t)
    dedup_mod._redactor = fake

    f1 = _make_finding(id="a", evidence="ev-a", payload="pw=1")
    f2 = _make_finding(id="b", evidence="ev-b")
    f3 = _make_finding(id="c", evidence="ev-c")
    response = json.dumps(
        {
            "groups": [
                {"root_cause_summary": "shared", "member_finding_ids": ["a", "b"]},
            ]
        }
    )
    dedup = SemanticDeduplicator(provider=_mock_llm_provider(response))
    groups = await dedup.deduplicate([f1, f2, f3])

    all_ids = sorted(mid for g in groups for mid in g.member_finding_ids)
    assert all_ids == ["a", "b", "c"]
    multi = [g for g in groups if len(g.member_finding_ids) == 2]
    assert multi and sorted(multi[0].member_finding_ids) == ["a", "b"]


@pytest.mark.asyncio
async def test_dedup_llm_parse_rejects_bad_groups(_reset_dedup_redactor):
    import json

    dedup_mod._redactor = None  # redaction disabled, passthrough
    f1 = _make_finding(id="a")
    f2 = _make_finding(id="b")
    response = json.dumps(
        {
            "groups": [
                "not-a-dict",  # skipped (not dict)
                {"root_cause_summary": 123, "member_finding_ids": "not-a-list"},  # skipped
                {"root_cause_summary": "ok", "member_finding_ids": ["a"]},  # <2 members -> rejected
                {"member_finding_ids": ["a", "ghost"]},  # ghost dropped -> 1 valid -> rejected
            ]
        }
    )
    dedup = SemanticDeduplicator(provider=_mock_llm_provider(response))
    groups = await dedup.deduplicate([f1, f2])
    # No valid multi-member group; both become singletons.
    assert sorted(mid for g in groups for mid in g.member_finding_ids) == ["a", "b"]
    assert all(len(g.member_finding_ids) == 1 for g in groups)


@pytest.mark.asyncio
async def test_dedup_llm_duplicate_member_ids_collapse_to_singleton(_reset_dedup_redactor):
    """A group that repeats the same id must not form a bogus 2-member group.

    Regression: member ids were not de-duplicated within a group, so
    ``["a", "a"]`` passed the 2+ member check and produced a fake group out of a
    single finding. After de-duplication ``["a", "a"]`` collapses to ``["a"]``,
    is rejected as a singleton, and ``a`` is emitted as a lone singleton group.
    """
    import json

    dedup_mod._redactor = None
    f1 = _make_finding(id="a")
    f2 = _make_finding(id="b")
    response = json.dumps(
        {
            "groups": [
                {"root_cause_summary": "dup", "member_finding_ids": ["a", "a"]},
            ]
        }
    )
    dedup = SemanticDeduplicator(provider=_mock_llm_provider(response))
    groups = await dedup.deduplicate([f1, f2])
    # No multi-member group survives; both findings are singletons.
    assert all(len(g.member_finding_ids) == 1 for g in groups)
    assert sorted(mid for g in groups for mid in g.member_finding_ids) == ["a", "b"]


@pytest.mark.asyncio
async def test_dedup_llm_markdown_fenced_summary_coercion(_reset_dedup_redactor):
    dedup_mod._redactor = None
    f1 = _make_finding(id="a")
    f2 = _make_finding(id="b")
    # Non-string summary is coerced to str; fenced JSON is unwrapped.
    response = (
        "```json\n"
        + '{"groups": [{"root_cause_summary": 42, '
        + '"member_finding_ids": ["a", "b"]}]}'
        + "\n```"
    )
    dedup = SemanticDeduplicator(provider=_mock_llm_provider(response))
    groups = await dedup.deduplicate([f1, f2])
    multi = [g for g in groups if len(g.member_finding_ids) == 2]
    assert multi
    assert multi[0].root_cause_summary == "42"


@pytest.mark.asyncio
async def test_dedup_llm_groups_not_a_list(_reset_dedup_redactor):
    import json

    dedup_mod._redactor = None
    f1 = _make_finding(id="a")
    # "groups" present but not a list -> coerced to [] -> all singletons.
    dedup = SemanticDeduplicator(provider=_mock_llm_provider(json.dumps({"groups": "nope"})))
    groups = await dedup.deduplicate([f1])
    assert len(groups) == 1
    assert groups[0].member_finding_ids == ["a"]


@pytest.mark.asyncio
async def test_dedup_llm_invalid_json_falls_back(_reset_dedup_redactor):
    dedup_mod._redactor = None
    f1 = _make_finding(id="a", owasp_category="API1", category="C")
    f2 = _make_finding(id="b", owasp_category="API1", category="C")
    dedup = SemanticDeduplicator(provider=_mock_llm_provider("not json at all"))
    groups = await dedup.deduplicate([f1, f2])
    # Deterministic fallback groups the two identical (owasp, category) findings.
    assert any(len(g.member_finding_ids) == 2 for g in groups)


@pytest.mark.asyncio
async def test_dedup_llm_non_object_root_falls_back(_reset_dedup_redactor):
    dedup_mod._redactor = None
    f1 = _make_finding(id="a", owasp_category=None, category="C")
    dedup = SemanticDeduplicator(provider=_mock_llm_provider("[1, 2, 3]"))
    groups = await dedup.deduplicate([f1])
    assert len(groups) == 1
    assert groups[0].member_finding_ids == ["a"]


@pytest.mark.asyncio
async def test_dedup_safe_deduplicate_handles_unexpected_error(monkeypatch):
    dedup = SemanticDeduplicator(provider=None)

    def _boom(_findings):
        raise RuntimeError("det failure")

    monkeypatch.setattr(dedup, "_deterministic_deduplicate", _boom)
    result = await dedup.safe_deduplicate([_make_finding(id="a")])
    assert result is None


@pytest.mark.asyncio
async def test_dedup_safe_deduplicate_unexpected_error_with_provider(monkeypatch):
    dedup = SemanticDeduplicator(provider=_mock_llm_provider("{}"))

    async def _boom(_findings):
        raise RuntimeError("llm failure")

    # Force deduplicate itself to raise so safe_deduplicate's except runs.
    monkeypatch.setattr(dedup, "deduplicate", _boom)
    result = await dedup.safe_deduplicate([_make_finding(id="a")])
    assert result is None


@pytest.mark.asyncio
async def test_dedup_provider_unavailable_falls_back(_reset_dedup_redactor):
    from utils.ai.provider_base import LLMProviderUnavailableError

    dedup_mod._redactor = None
    provider = MagicMock()
    provider.complete = AsyncMock(side_effect=LLMProviderUnavailableError("down"))
    f1 = _make_finding(id="a", owasp_category="API1", category="C")
    f2 = _make_finding(id="b", owasp_category="API1", category="C")
    dedup = SemanticDeduplicator(provider=provider)
    groups = await dedup.deduplicate([f1, f2])
    assert any(len(g.member_finding_ids) == 2 for g in groups)


@pytest.mark.asyncio
async def test_dedup_provider_unexpected_error_falls_back(_reset_dedup_redactor):
    dedup_mod._redactor = None
    provider = MagicMock()
    provider.complete = AsyncMock(side_effect=RuntimeError("weird"))
    f1 = _make_finding(id="a", owasp_category=None, category="C")
    dedup = SemanticDeduplicator(provider=provider)
    groups = await dedup.deduplicate([f1])
    assert len(groups) == 1


# ===========================================================================
# triage_assistant — redaction + parse + degradation branches
# ===========================================================================

import utils.ai.triage_assistant as triage_mod  # noqa: E402
from utils.ai.triage_assistant import FindingTriageAssistant  # noqa: E402


@pytest.fixture(autouse=False)
def _reset_triage_redactor():
    saved = triage_mod._redactor
    yield
    triage_mod._redactor = saved


def test_triage_redact_empty_text():
    assert triage_mod._redact("") == ""


def test_triage_redactor_import_failure_returns_none(monkeypatch, _reset_triage_redactor):
    monkeypatch.setitem(sys.modules, "modules.owasp.bola_testing", None)
    triage_mod._redactor = None
    assert triage_mod._get_redactor() is None
    assert triage_mod._redact("keep") == "keep"


def test_triage_redact_swallows_error(_reset_triage_redactor):
    fake = MagicMock()
    fake.redact_secrets = MagicMock(side_effect=RuntimeError("boom"))
    triage_mod._redactor = fake
    assert triage_mod._redact("secret=abc") == "secret=abc"


@pytest.mark.asyncio
async def test_triage_empty_findings_returns_empty_report():
    assistant = FindingTriageAssistant(provider=_mock_llm_provider("{}"))
    report = await assistant.triage([])
    assert report.prioritized_finding_ids == []
    assert report.per_finding_notes == {}


@pytest.mark.asyncio
async def test_triage_happy_path_parses_report(_reset_triage_redactor):
    import json

    triage_mod._redactor = None
    f1 = _make_finding(id="a", payload="pw", response_snippet="snip")
    f2 = _make_finding(id="b")
    response = json.dumps(
        {
            "prioritized_finding_ids": ["b", "a", "ghost"],
            "narrative_summary": "summary text",
            "per_finding_notes": {"a": "note a", "ghost": "ignored"},
        }
    )
    assistant = FindingTriageAssistant(provider=_mock_llm_provider(response))
    report = await assistant.triage([f1, f2])
    assert report.prioritized_finding_ids == ["b", "a"]
    assert report.narrative_summary == "summary text"
    assert report.per_finding_notes == {"a": "note a"}


@pytest.mark.asyncio
async def test_triage_markdown_fence_without_newline(_reset_triage_redactor):
    triage_mod._redactor = None
    f1 = _make_finding(id="a")
    # Opening fence with no newline exercises the text[3:] branch.
    body = '{"prioritized_finding_ids": ["a"], "narrative_summary": "s", "per_finding_notes": {}}'
    response = "```" + body + "```"
    assistant = FindingTriageAssistant(provider=_mock_llm_provider(response))
    report = await assistant.triage([f1])
    assert report.prioritized_finding_ids == ["a"]


@pytest.mark.asyncio
async def test_triage_parse_coerces_wrong_types(_reset_triage_redactor):
    import json

    triage_mod._redactor = None
    f1 = _make_finding(id="a")
    response = json.dumps(
        {
            "prioritized_finding_ids": "not-a-list",
            "narrative_summary": {"nested": "obj"},
            "per_finding_notes": ["not", "a", "dict"],
        }
    )
    assistant = FindingTriageAssistant(provider=_mock_llm_provider(response))
    report = await assistant.triage([f1])
    # A non-list prioritization yields no LLM ordering, but the completeness
    # guarantee still lists every finding (here just "a") in original order.
    assert report.prioritized_finding_ids == ["a"]
    assert isinstance(report.narrative_summary, str)
    assert report.per_finding_notes == {}


@pytest.mark.asyncio
async def test_triage_invalid_json_raises_parse_error(_reset_triage_redactor):
    from utils.ai.provider_base import LLMResponseParseError

    triage_mod._redactor = None
    assistant = FindingTriageAssistant(provider=_mock_llm_provider("not json"))
    with pytest.raises(LLMResponseParseError):
        await assistant.triage([_make_finding(id="a")])


@pytest.mark.asyncio
async def test_triage_non_object_root_raises(_reset_triage_redactor):
    from utils.ai.provider_base import LLMResponseParseError

    triage_mod._redactor = None
    assistant = FindingTriageAssistant(provider=_mock_llm_provider("[1,2]"))
    with pytest.raises(LLMResponseParseError):
        await assistant.triage([_make_finding(id="a")])


@pytest.mark.asyncio
async def test_explain_remediation_happy(_reset_triage_redactor):
    triage_mod._redactor = None
    f1 = _make_finding(id="a", payload="pw", response_snippet="snip")
    assistant = FindingTriageAssistant(provider=_mock_llm_provider("  do X then Y  "))
    advice = await assistant.explain_remediation(f1)
    assert advice == "do X then Y"


@pytest.mark.asyncio
async def test_triage_none_provider_raises():
    from utils.ai.provider_base import LLMProviderUnavailableError

    assistant = FindingTriageAssistant(provider=None)
    with pytest.raises(LLMProviderUnavailableError):
        await assistant.triage([_make_finding(id="a")])


@pytest.mark.asyncio
async def test_explain_none_provider_raises():
    from utils.ai.provider_base import LLMProviderUnavailableError

    assistant = FindingTriageAssistant(provider=None)
    with pytest.raises(LLMProviderUnavailableError):
        await assistant.explain_remediation(_make_finding(id="a"))


@pytest.mark.asyncio
async def test_safe_triage_no_provider_returns_none():
    assistant = FindingTriageAssistant(provider=None)
    assert await assistant.safe_triage([_make_finding(id="a")]) is None


@pytest.mark.asyncio
async def test_safe_triage_provider_unavailable_returns_none(_reset_triage_redactor):
    triage_mod._redactor = None
    provider = MagicMock()
    provider.provider_name = "mock"
    provider.complete = AsyncMock(
        side_effect=__import__(
            "utils.ai.provider_base", fromlist=["LLMProviderUnavailableError"]
        ).LLMProviderUnavailableError("down")
    )
    assistant = FindingTriageAssistant(provider=provider)
    assert await assistant.safe_triage([_make_finding(id="a")]) is None


@pytest.mark.asyncio
async def test_safe_triage_parse_error_returns_none(_reset_triage_redactor):
    triage_mod._redactor = None
    assistant = FindingTriageAssistant(provider=_mock_llm_provider("not json"))
    assert await assistant.safe_triage([_make_finding(id="a")]) is None


@pytest.mark.asyncio
async def test_safe_explain_no_provider_returns_none():
    assistant = FindingTriageAssistant(provider=None)
    assert await assistant.safe_explain_remediation(_make_finding(id="a")) is None


@pytest.mark.asyncio
async def test_safe_explain_provider_unavailable_returns_none(_reset_triage_redactor):
    triage_mod._redactor = None
    provider = MagicMock()
    provider.provider_name = "mock"
    from utils.ai.provider_base import LLMProviderUnavailableError

    provider.complete = AsyncMock(side_effect=LLMProviderUnavailableError("down"))
    assistant = FindingTriageAssistant(provider=provider)
    assert await assistant.safe_explain_remediation(_make_finding(id="a")) is None


@pytest.mark.asyncio
async def test_safe_explain_parse_error_returns_none(_reset_triage_redactor):
    triage_mod._redactor = None

    provider = MagicMock()
    provider.provider_name = "mock"
    from utils.ai.provider_base import LLMResponseParseError

    provider.complete = AsyncMock(side_effect=LLMResponseParseError("bad"))
    assistant = FindingTriageAssistant(provider=provider)
    assert await assistant.safe_explain_remediation(_make_finding(id="a")) is None
