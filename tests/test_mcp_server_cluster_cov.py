"""
Coverage top-up tests for the MCP_SERVER cluster.

This module targets the previously-uncovered branches across the
``mcp_server`` package: the tool-handler config-builder branches, result
serialisation, error handling, rate-limiter prune/eviction, the
confirmation-gate replay/expiry guards, small top-ups in the audit log and
tool registry, and the server transport/startup wiring that can be reached
without binding a real socket.

Every scan/attack engine is mocked (``APILeakCore`` / ``JWTAttackEngine`` /
``uvicorn`` / ``stdio_server``) so no real network call, socket bind, or
subprocess is ever made.

Tests only — no source, config, or existing test is modified.
"""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

pytest.importorskip("mcp")  # skip if optional MCP SDK is absent

from core.config import Severity  # noqa: E402
from core.findings import Finding  # noqa: E402
from mcp_server.audit_log import compute_param_hash  # noqa: E402
from mcp_server.confirmation_gate import DestructiveConfirmationGate  # noqa: E402
from mcp_server.discovery_tools import (  # noqa: E402
    _build_discovery_config,
    _dir_handler,
    _par_handler,
    _serialise_findings,
)
from mcp_server.jwt_tools import _jwt_attack_test_handler  # noqa: E402
from mcp_server.owasp_tools import build_owasp_tool_specs  # noqa: E402
from mcp_server.progress import ToolProgressStream  # noqa: E402
from mcp_server.rate_limiter import MCPRateLimiter  # noqa: E402
from mcp_server.scan_handler import _scan_handler  # noqa: E402
from mcp_server.schemas import (  # noqa: E402
    ConfirmationToken,
    MCPServerConfig,
    MCPToolError,
    MCPToolResult,
    MCPToolSpec,
)
from mcp_server.server import APILeakMCPServer  # noqa: E402
from mcp_server.tool_registry import MCPToolRegistry  # noqa: E402

# ---------------------------------------------------------------------------
# Shared helpers
# ---------------------------------------------------------------------------


def _run(coro):
    """Run an awaitable on a private event loop (keeps global loop state intact)."""
    loop = asyncio.new_event_loop()
    try:
        return loop.run_until_complete(coro)
    finally:
        loop.close()


def _make_finding() -> Finding:
    """A fully-populated real Finding (exercises dataclasses.asdict + enum/datetime)."""
    return Finding(
        id="f-cov-1",
        scan_id="scan-cov-1",
        category="BOLA",
        owasp_category="API1",
        severity=Severity.HIGH,
        endpoint="https://api.example.com/users/1",
        method="GET",
        status_code=200,
        response_size=128,
        response_time=0.02,
        evidence="accessed another user's object",
        recommendation="enforce object-level authz",
        timestamp=datetime(2024, 1, 1, 12, 0, 0),
    )


class _Unserialisable:
    """A non-dataclass object so ``dataclasses.asdict`` raises -> warning branch."""

    id = "bad-finding"
    severity = "n/a"


def _make_core_mock(*, findings=None, endpoints=None, run_scan_error=None):
    """Mock satisfying the APILeakCore interface the handlers use."""
    core = MagicMock()
    core.health_check = AsyncMock(return_value={"status": "healthy"})
    if run_scan_error is not None:
        core.run_scan = AsyncMock(side_effect=run_scan_error)
    else:
        core.run_scan = AsyncMock(return_value=None)

    collector = MagicMock()
    collector.get_findings = MagicMock(return_value=list(findings or []))
    collector.get_statistics = MagicMock(return_value={"total": len(findings or [])})
    core.get_findings_collector = MagicMock(return_value=collector)
    core.get_discovered_endpoints = MagicMock(return_value=list(endpoints or []))
    return core


# ===========================================================================
# scan_handler.py
# ===========================================================================


class TestScanHandlerConfigAndErrors:
    def test_all_config_branches_and_serialisation(self):
        """A rich param set exercises every optional config-builder branch
        plus the real-Finding and bad-Finding serialisation paths."""
        core = _make_core_mock(findings=[_make_finding(), _Unserialisable()])
        params = {
            "target": "https://api.example.com",
            "recursive": True,
            "max_requests": 500,
            "concurrency": 10,
            "timeout": 5.0,
            "retries": 1,
            "depth": 0,  # forces recursive=False branch
            "extensions": ["json", ".xml"],
            "rate_limit": 20,
            "proxy": "http://127.0.0.1:8080",
            "output": "report-stem",
            "ci_mode": True,
            "safe_mode": True,
            "modules": ["bola"],
        }
        with patch("mcp_server.scan_handler.APILeakCore", return_value=core):
            result = _run(_scan_handler(params))
        assert isinstance(result, MCPToolResult)
        # real Finding serialised, bad one dropped with a warning
        assert len(result.findings) == 1
        assert result.findings[0]["severity"] == "HIGH"
        assert result.metadata["ci_mode"] is True

    def test_invalid_config_raises(self):
        cm = MagicMock()
        cm.load_config_from_dict = MagicMock(return_value=MagicMock())
        cm.validate_configuration = MagicMock(return_value=["bad target"])
        with patch("mcp_server.scan_handler.ConfigurationManager", return_value=cm):
            with pytest.raises(MCPToolError) as exc:
                _run(_scan_handler({"target": "https://api.example.com"}))
        assert exc.value.error_code == "INVALID_CONFIG"

    def test_run_scan_failure_wrapped(self):
        core = _make_core_mock(run_scan_error=RuntimeError("boom"))
        with patch("mcp_server.scan_handler.APILeakCore", return_value=core):
            with pytest.raises(MCPToolError) as exc:
                _run(_scan_handler({"target": "https://api.example.com"}))
        assert exc.value.error_code == "SCAN_ERROR"


# ===========================================================================
# discovery_tools.py
# ===========================================================================


class TestDiscoveryConfigBuilder:
    def test_build_discovery_config_all_branches(self):
        """Direct call to the shared config builder covers every optional knob
        including the par-only methods/boundary_testing overrides."""
        params = {
            "target": "https://api.example.com/users/1",
            "recursive": True,
            "max_requests": 100,
            "concurrency": 8,
            "timeout": 3.0,
            "retries": 2,
            "depth": 0,
            "extensions": ["json"],
            "rate_limit": 15,
            "proxy": "http://127.0.0.1:8080",
            "jwt": "header.payload.sig",
            "methods": ["get", "post"],
            "boundary_testing": False,
        }
        cfg, cm = _build_discovery_config(params, enable_parameters=True)
        assert cfg.fuzzing.parameters.enabled is True
        assert cfg.owasp_testing.enabled_modules == []
        assert cfg.fuzzing.parameters.methods == ["GET", "POST"]
        assert cfg.fuzzing.parameters.boundary_testing is False


class TestSerialiseFindings:
    def test_mix_of_good_and_bad(self):
        out = _serialise_findings([_make_finding(), _Unserialisable()], "apileak.discovery.dir")
        assert len(out) == 1
        assert out[0]["severity"] == "HIGH"
        # timestamp was converted to ISO string
        assert isinstance(out[0]["timestamp"], str)


class TestDirHandler:
    def test_dir_handler_with_findings(self):
        core = _make_core_mock(findings=[_make_finding()])
        with patch("mcp_server.discovery_tools.APILeakCore", return_value=core):
            result = _run(
                _dir_handler(
                    {
                        "target": "https://api.example.com",
                        "detect_secrets": True,
                        "recursive": False,
                        "timeout": 4.0,
                    }
                )
            )
        assert result.tool_name == "apileak.discovery.dir"
        assert result.untrusted_content is True

    def test_dir_invalid_config(self):
        cm = MagicMock()
        cm.load_config_from_dict = MagicMock(return_value=MagicMock())
        cm.validate_configuration = MagicMock(return_value=["nope"])
        with patch("mcp_server.discovery_tools.ConfigurationManager", return_value=cm):
            with pytest.raises(MCPToolError) as exc:
                _run(_dir_handler({"target": "https://api.example.com"}))
        assert exc.value.error_code == "INVALID_CONFIG"

    def test_dir_run_scan_failure(self):
        core = _make_core_mock(run_scan_error=RuntimeError("net"))
        with patch("mcp_server.discovery_tools.APILeakCore", return_value=core):
            with pytest.raises(MCPToolError) as exc:
                _run(_dir_handler({"target": "https://api.example.com"}))
        assert exc.value.error_code == "DISCOVERY_ERROR"


class TestParHandler:
    def test_par_handler_default_depth(self):
        core = _make_core_mock(findings=[_make_finding()])
        with patch("mcp_server.discovery_tools.APILeakCore", return_value=core):
            result = _run(
                _par_handler(
                    {
                        "target": "https://api.example.com/users/1",
                        "methods": ["GET", "POST"],
                        "boundary_testing": True,
                    }
                )
            )
        assert result.tool_name == "apileak.discovery.par"
        assert result.metadata["methods"] == ["GET", "POST"]

    def test_par_invalid_config(self):
        cm = MagicMock()
        cm.load_config_from_dict = MagicMock(return_value=MagicMock())
        cm.validate_configuration = MagicMock(return_value=["nope"])
        with patch("mcp_server.discovery_tools.ConfigurationManager", return_value=cm):
            with pytest.raises(MCPToolError) as exc:
                _run(_par_handler({"target": "https://api.example.com/users/1"}))
        assert exc.value.error_code == "INVALID_CONFIG"

    def test_par_run_scan_failure(self):
        core = _make_core_mock(run_scan_error=RuntimeError("net"))
        with patch("mcp_server.discovery_tools.APILeakCore", return_value=core):
            with pytest.raises(MCPToolError) as exc:
                _run(_par_handler({"target": "https://api.example.com/users/1"}))
        assert exc.value.error_code == "PAR_ERROR"


# ===========================================================================
# owasp_tools.py
# ===========================================================================


def _owasp_handler(key: str):
    spec = next(s for s in build_owasp_tool_specs() if s.name == f"apileak.owasp.{key}")
    return spec.handler


class TestOwaspHandler:
    def test_config_branches_and_serialisation(self):
        core = _make_core_mock(findings=[_make_finding(), _Unserialisable()])
        params = {
            "target": "https://api.example.com",
            "recursive": True,
            "max_requests": 200,
            "concurrency": 6,
            "timeout": 4.0,
            "retries": 1,
            "depth": 0,
            "rate_limit": 10,
            "proxy": "http://127.0.0.1:8080",
            "safe_mode": True,
        }
        with patch("mcp_server.owasp_tools.APILeakCore", return_value=core):
            result = _run(_owasp_handler("bola")(params))
        assert result.tool_name == "apileak.owasp.bola"
        assert result.metadata["module"] == "bola"
        assert len(result.findings) == 1

    def test_auth_context_applied(self):
        core = _make_core_mock()
        params = {
            "target": "https://api.example.com",
            "auth_context": ["alice:tok-a:2", "bob:tok-b"],
        }
        with patch("mcp_server.owasp_tools.APILeakCore", return_value=core):
            result = _run(_owasp_handler("auth")(params))
        assert result.tool_name == "apileak.owasp.auth"

    def test_invalid_auth_context_raises(self):
        params = {
            "target": "https://api.example.com",
            "auth_context": ["missing-colon-token"],
        }
        with pytest.raises(MCPToolError) as exc:
            _run(_owasp_handler("auth")(params))
        assert exc.value.error_code == "INVALID_PARAMS"

    def test_invalid_config_raises(self):
        cm = MagicMock()
        cm.load_config_from_dict = MagicMock(return_value=MagicMock())
        cm.validate_configuration = MagicMock(return_value=["bad"])
        with patch("mcp_server.owasp_tools.ConfigurationManager", return_value=cm):
            with pytest.raises(MCPToolError) as exc:
                _run(_owasp_handler("bola")({"target": "https://api.example.com"}))
        assert exc.value.error_code == "INVALID_CONFIG"

    def test_run_scan_failure_wrapped(self):
        core = _make_core_mock(run_scan_error=RuntimeError("down"))
        with patch("mcp_server.owasp_tools.APILeakCore", return_value=core):
            with pytest.raises(MCPToolError) as exc:
                _run(_owasp_handler("bola")({"target": "https://api.example.com"}))
        assert exc.value.error_code == "SCAN_ERROR"


# ===========================================================================
# jwt_tools.py
# ===========================================================================


def _valid_jwt() -> str:
    import base64
    import json

    def b64(d):
        return base64.urlsafe_b64encode(json.dumps(d).encode()).rstrip(b"=").decode()

    return f"{b64({'alg': 'HS256', 'typ': 'JWT'})}.{b64({'sub': 'x'})}.sig"


class TestJwtHandler:
    @patch("mcp_server.jwt_tools.HTTPRequestEngine")
    @patch("mcp_server.jwt_tools.RateLimiter")
    @patch("mcp_server.jwt_tools.RetryConfig")
    @patch("mcp_server.jwt_tools.JWTAttackEngine")
    def test_headers_parsed_and_findings_serialised(
        self, MockEngine, MockRetry, MockRL, MockHTTP
    ):
        http = AsyncMock()
        MockHTTP.return_value = http
        engine = MagicMock()
        summary = MagicMock()
        summary.session = MagicMock(
            session_id="s1", total_attacks=3, successful_attacks=1,
            success_rate=33.3, duration=1.2,
        )
        engine.execute_all = AsyncMock(return_value=summary)
        engine.to_findings = MagicMock(return_value=[_make_finding(), _Unserialisable()])
        MockEngine.return_value = engine

        result = _run(
            _jwt_attack_test_handler(
                {
                    "token": _valid_jwt(),
                    "url": "https://api.example.com/protected",
                    "headers": ["X-API-Key: secret", "Content-Type: application/json"],
                    "data": '{"a": 1}',
                    "method": "POST",
                    "timeout": 15,
                    "no_ssl_verify": True,
                    "max_retries": 1,
                    "signing_secret": "s3cr3t",
                }
            )
        )
        assert result.tool_name == "apileak.jwt.attack_test"
        assert len(result.findings) == 1
        assert result.metadata["session_id"] == "s1"
        http.close.assert_awaited()

    @patch("mcp_server.jwt_tools.HTTPRequestEngine")
    @patch("mcp_server.jwt_tools.RateLimiter")
    @patch("mcp_server.jwt_tools.RetryConfig")
    @patch("mcp_server.jwt_tools.JWTAttackEngine")
    def test_value_error_mapped_to_invalid_jwt(self, MockEngine, MockRetry, MockRL, MockHTTP):
        MockHTTP.return_value = AsyncMock()
        engine = MagicMock()
        engine.execute_all = AsyncMock(side_effect=ValueError("not a jwt"))
        MockEngine.return_value = engine
        with pytest.raises(MCPToolError) as exc:
            _run(
                _jwt_attack_test_handler(
                    {"token": _valid_jwt(), "url": "https://api.example.com/p"}
                )
            )
        assert exc.value.error_code == "INVALID_JWT"

    def test_invalid_header_without_colon(self):
        with pytest.raises(MCPToolError) as exc:
            _run(
                _jwt_attack_test_handler(
                    {
                        "token": _valid_jwt(),
                        "url": "https://api.example.com/p",
                        "headers": ["NoColonHeader"],
                    }
                )
            )
        assert exc.value.error_code == "INVALID_PARAMS"


# ===========================================================================
# rate_limiter.py
# ===========================================================================


class TestRateLimiter:
    def test_eviction_and_current_count_and_reset(self):
        async def scenario():
            limiter = MCPRateLimiter(rate_limit_per_minute=100, window_seconds=0.05)
            await limiter.check_and_record("c1")
            assert limiter.current_count("c1") == 1
            await asyncio.sleep(0.08)  # let the first timestamp fall outside the window
            await limiter.check_and_record("c1")  # triggers the eviction while-loop
            assert limiter.current_count("c1") == 1
            limiter.reset("c1")
            assert limiter.current_count("c1") == 0
            limiter.reset()  # clear-all branch
            return True

        assert _run(scenario())

    def test_prune_idle_removes_stale_buckets(self):
        async def scenario():
            limiter = MCPRateLimiter(rate_limit_per_minute=100000, window_seconds=0.05)
            for i in range(1025):  # exceed the prune threshold (1024)
                await limiter.check_and_record(f"client-{i}")
            await asyncio.sleep(0.08)  # all buckets now outside the window
            await limiter.check_and_record("trigger")  # fires _prune_idle
            # stale, now-empty buckets should have been swept away
            assert len(limiter._buckets) < 1025
            return True

        assert _run(scenario())

    def test_limit_exceeded_raises(self):
        async def scenario():
            limiter = MCPRateLimiter(rate_limit_per_minute=2, window_seconds=60.0)
            await limiter.check_and_record("c")
            await limiter.check_and_record("c")
            with pytest.raises(MCPToolError) as exc:
                await limiter.check_and_record("c")
            assert exc.value.error_code == "RATE_LIMIT_EXCEEDED"
            return True

        assert _run(scenario())

    def test_rejects_non_positive_limit(self):
        with pytest.raises(ValueError):
            MCPRateLimiter(rate_limit_per_minute=0)


# ===========================================================================
# confirmation_gate.py
# ===========================================================================


def _destructive_spec() -> MCPToolSpec:
    async def _h(params):
        return MCPToolResult(tool_name="apileak.owasp.bola")

    return MCPToolSpec(
        name="apileak.owasp.bola",
        description="destructive",
        input_schema={"type": "object"},
        output_schema={"type": "object"},
        is_destructive=True,
        handler=_h,
    )


class TestConfirmationGate:
    def test_expired_token_rejected(self):
        gate = DestructiveConfirmationGate(allow_destructive=True, token_ttl_seconds=1.0)
        spec = _destructive_spec()
        stale = ConfirmationToken(
            tool_name=spec.name,
            confirmed_by="op",
            timestamp=datetime.utcnow() - timedelta(seconds=120),
        )
        with pytest.raises(MCPToolError) as exc:
            gate.check(spec, stale)
        assert exc.value.error_code == "CONFIRMATION_EXPIRED"

    def test_token_single_use(self):
        gate = DestructiveConfirmationGate(allow_destructive=True, token_ttl_seconds=300.0)
        spec = _destructive_spec()
        token = ConfirmationToken(tool_name=spec.name, confirmed_by="op")
        gate.check(spec, token)  # first use consumes it
        with pytest.raises(MCPToolError) as exc:
            gate.check(spec, token)  # replay rejected
        assert exc.value.error_code == "CONFIRMATION_ALREADY_USED"

    def test_distinct_nonces_not_cross_consumed(self):
        """Two tokens for the same tool/operator with identical timestamps are
        still single-use independently because each carries a unique nonce."""
        gate = DestructiveConfirmationGate(allow_destructive=True, token_ttl_seconds=300.0)
        spec = _destructive_spec()
        ts = datetime.utcnow()
        first = ConfirmationToken(tool_name=spec.name, confirmed_by="op", timestamp=ts)
        second = ConfirmationToken(tool_name=spec.name, confirmed_by="op", timestamp=ts)
        assert first.nonce != second.nonce
        gate.check(spec, first)
        gate.check(spec, second)  # distinct nonce -> accepted, not a replay

    def test_caller_identity_mismatch_rejected(self):
        """A token bound to one caller cannot be redeemed by a different one."""
        gate = DestructiveConfirmationGate(allow_destructive=True, token_ttl_seconds=300.0)
        spec = _destructive_spec()
        token = ConfirmationToken(
            tool_name=spec.name, confirmed_by="op", caller_identity="stdio:111"
        )
        with pytest.raises(MCPToolError) as exc:
            gate.check(spec, token, caller_identity="stdio:999")
        assert exc.value.error_code == "CONFIRMATION_IDENTITY_MISMATCH"

    def test_caller_identity_match_accepted(self):
        """A bound token redeemed by its intended caller passes."""
        gate = DestructiveConfirmationGate(allow_destructive=True, token_ttl_seconds=300.0)
        spec = _destructive_spec()
        token = ConfirmationToken(
            tool_name=spec.name, confirmed_by="op", caller_identity="stdio:111"
        )
        gate.check(spec, token, caller_identity="stdio:111")  # no raise

    def test_unbound_token_ignores_caller_identity(self):
        """A token without a caller_identity binding is accepted regardless of
        the presenting caller (backward compatible)."""
        gate = DestructiveConfirmationGate(allow_destructive=True, token_ttl_seconds=300.0)
        spec = _destructive_spec()
        token = ConfirmationToken(tool_name=spec.name, confirmed_by="op")
        gate.check(spec, token, caller_identity="stdio:anything")  # no raise


# ===========================================================================
# audit_log.py
# ===========================================================================


class TestAuditLogRedaction:
    def test_redact_failure_falls_through(self):
        """If the redactor import/call fails, compute_param_hash still produces
        a digest from the un-redacted serialisation (never blocks logging)."""
        with patch(
            "modules.owasp.bola_testing.BOLATestingModule.redact_secrets",
            side_effect=RuntimeError("redactor down"),
        ):
            digest = compute_param_hash({"token": "abc", "n": 1})
        assert isinstance(digest, str)
        assert len(digest) == 64


# ===========================================================================
# tool_registry.py
# ===========================================================================


def _noop_spec(name="t.ok", *, max_execution_seconds=300.0, handler=None) -> MCPToolSpec:
    async def _default(params):
        return MCPToolResult(tool_name=name, raw_output="done")

    return MCPToolSpec(
        name=name,
        description="noop",
        input_schema={"type": "object", "properties": {}},
        output_schema={"type": "object"},
        is_destructive=False,
        handler=handler or _default,
        max_execution_seconds=max_execution_seconds,
    )


class TestToolRegistry:
    def test_register_type_error(self):
        reg = MCPToolRegistry()
        with pytest.raises(TypeError):
            reg.register(object())  # type: ignore[arg-type]

    def test_execution_timeout(self):
        async def _slow(params):
            await asyncio.sleep(0.2)
            return MCPToolResult(tool_name="t.slow")

        reg = MCPToolRegistry()
        reg.register(_noop_spec("t.slow", max_execution_seconds=0.01, handler=_slow))
        with pytest.raises(MCPToolError) as exc:
            _run(reg.invoke("t.slow", {}))
        assert exc.value.error_code == "EXECUTION_TIMEOUT"

    def test_handler_exception_wrapped(self):
        async def _boom(params):
            raise ValueError("kaboom")

        reg = MCPToolRegistry()
        reg.register(_noop_spec("t.boom", handler=_boom))
        with pytest.raises(MCPToolError) as exc:
            _run(reg.invoke("t.boom", {}))
        assert exc.value.error_code == "INTERNAL_ERROR"

    def test_mcp_tool_error_passthrough(self):
        async def _err(params):
            raise MCPToolError("explicit", error_code="CUSTOM_CODE")

        reg = MCPToolRegistry()
        reg.register(_noop_spec("t.err", handler=_err))
        with pytest.raises(MCPToolError) as exc:
            _run(reg.invoke("t.err", {}))
        assert exc.value.error_code == "CUSTOM_CODE"

    def test_progress_degradation_summary_attached(self):
        reg = MCPToolRegistry()
        reg.register(_noop_spec("t.prog"))

        async def scenario():
            stream = ToolProgressStream(supports_streaming=False)
            await stream.emit("discovery", 0, 10.0)
            return await reg.invoke("t.prog", {}, progress_stream=stream)

        result = _run(scenario())
        assert "progress_summary" in result.metadata
        assert result.metadata["progress_summary"]["update_count"] == 1

    def test_unexpected_exception_after_handler_escapes(self):
        """A non-MCPToolError raised in the progress block escapes the inner
        wrapping and is captured by the outer handler for the audit entry."""
        reg = MCPToolRegistry()
        reg.register(_noop_spec("t.prog2"))

        bad_stream = MagicMock()
        bad_stream.supports_streaming = False
        bad_stream.updates = []
        bad_stream.as_final_result_summary = MagicMock(side_effect=RuntimeError("oops"))

        with pytest.raises(RuntimeError):
            _run(reg.invoke("t.prog2", {}, progress_stream=bad_stream))

    def test_audit_entry_with_confirmation_token(self):
        """An audit logger plus a confirmation token exercises the audit-write
        path and the _token_id derivation."""

        class _MemAudit:
            def __init__(self):
                self.entries = []

            def record(self, entry):
                self.entries.append(entry)

        audit = _MemAudit()
        reg = MCPToolRegistry(audit_logger=audit)
        reg.register(_noop_spec("t.audit"))
        token = ConfirmationToken(tool_name="t.audit", confirmed_by="op")
        result = _run(reg.invoke("t.audit", {}, confirmation=token))
        assert result.tool_name == "t.audit"
        assert len(audit.entries) == 1
        assert audit.entries[0].confirmation_token_id is not None

    def test_audit_write_failure_does_not_suppress_result(self):
        bad_audit = MagicMock()
        bad_audit.record = MagicMock(side_effect=RuntimeError("disk full"))
        reg = MCPToolRegistry(audit_logger=bad_audit)
        reg.register(_noop_spec("t.audit2"))
        result = _run(reg.invoke("t.audit2", {}))  # must NOT raise
        assert result.tool_name == "t.audit2"

    def test_malformed_input_schema_raises_invalid_schema(self):
        spec = MCPToolSpec(
            name="t.badschema",
            description="bad schema",
            input_schema={"type": "object", "properties": {"x": {"type": "bogus-type"}}},
            output_schema={"type": "object"},
            is_destructive=False,
            handler=_noop_spec("t.badschema").handler,
        )
        reg = MCPToolRegistry()
        reg.register(spec)
        with pytest.raises(MCPToolError) as exc:
            _run(reg.invoke("t.badschema", {"x": 1}))
        assert exc.value.error_code == "INVALID_SCHEMA"


# ===========================================================================
# server.py
# ===========================================================================


def _stdio_server():
    return APILeakMCPServer(transport="stdio", config=MCPServerConfig(transport="stdio"))


class TestServerWiring:
    def test_audit_logger_configured_and_startup_recorded(self, tmp_path):
        """Setting audit_log_path builds the audit logger and writes a startup
        sentinel (covers __init__ audit branch + _log_startup_info record)."""
        log_path = tmp_path / "audit.jsonl"
        config = MCPServerConfig(transport="stdio", audit_log_path=str(log_path))
        server = APILeakMCPServer(transport="stdio", config=config)
        assert server._audit_logger is not None
        assert log_path.exists()
        assert "server_start" in log_path.read_text()

    def test_serve_dispatches_to_stdio(self):
        server = _stdio_server()

        async def scenario():
            with patch.object(server, "_install_signal_handlers"):
                with patch.object(server, "_serve_stdio", new=AsyncMock()) as mock_stdio:
                    await server.serve()
            return mock_stdio

        mock_stdio = _run(scenario())
        mock_stdio.assert_awaited_once()

    def test_serve_dispatches_to_http(self):
        server = APILeakMCPServer(
            transport="http",
            config=MCPServerConfig(transport="http", auth_token="tok"),
        )

        async def scenario():
            with patch.object(server, "_install_signal_handlers"):
                with patch.object(server, "_serve_http", new=AsyncMock()) as mock_http:
                    await server.serve()
            return mock_http

        mock_http = _run(scenario())
        mock_http.assert_awaited_once()

    def test_serve_unsupported_transport_raises(self):
        server = APILeakMCPServer(
            transport="carrier-pigeon", config=MCPServerConfig(transport="stdio")
        )

        async def scenario():
            with patch.object(server, "_install_signal_handlers"):
                await server.serve()

        with pytest.raises(NotImplementedError):
            _run(scenario())

    def test_install_signal_handlers_posix_branch(self):
        server = _stdio_server()

        async def scenario():
            # Running inside a live loop -> exercises the POSIX registration path.
            server._install_signal_handlers()
            return True

        assert _run(scenario())

    def test_install_signal_handlers_no_loop(self):
        server = _stdio_server()
        with patch("mcp_server.server.asyncio.get_event_loop", side_effect=RuntimeError):
            # Must not raise — logs a warning and returns.
            server._install_signal_handlers()

    def test_serve_stdio_drives_sdk_loop(self):
        server = _stdio_server()

        class _StdioCM:
            async def __aenter__(self):
                return (MagicMock(), MagicMock())

            async def __aexit__(self, *a):
                return False

        fake_sdk = MagicMock()
        fake_sdk.create_initialization_options = MagicMock(return_value={})
        fake_sdk.run = AsyncMock(return_value=None)

        async def scenario():
            with patch.object(server, "_build_mcp_sdk_server", return_value=fake_sdk):
                with patch("mcp_server.server.stdio_server", return_value=_StdioCM()):
                    await server._serve_stdio()

        _run(scenario())
        fake_sdk.run.assert_awaited_once()

    def test_call_tool_success_output_includes_summary(self):
        """handle_call_tool success path builds the JSON output block including
        the optional raw_output summary (server.py line ~514)."""
        import json

        import mcp.types as mcp_types

        server = _stdio_server()
        # Register a tool that returns a result with raw_output set.
        server.registry.register(_noop_spec("apileak.cov.ok"))
        sdk = server._build_mcp_sdk_server()
        handler = sdk.request_handlers[mcp_types.CallToolRequest]
        request = mcp_types.CallToolRequest(
            method="tools/call",
            params=mcp_types.CallToolRequestParams(name="apileak.cov.ok", arguments={}),
        )
        result = _run(handler(request))
        payload = json.loads(result.root.content[0].text)
        assert payload["tool_name"] == "apileak.cov.ok"
        assert payload["summary"] == "done"

    def test_handle_sse_endpoint(self):
        """Drive GET /sse with the SSE transport mocked so the handler body runs
        (connect_sse + sdk_server.run) without a real streaming connection."""
        import httpx
        from mcp.server.sse import SseServerTransport

        config = MCPServerConfig(transport="http", auth_token=None)
        server = APILeakMCPServer(transport="http", config=config)

        fake_sdk = MagicMock()
        fake_sdk.create_initialization_options = MagicMock(return_value={})
        fake_sdk.run = AsyncMock(return_value=None)

        class _SseCM:
            async def __aenter__(self):
                return (MagicMock(), MagicMock())

            async def __aexit__(self, *a):
                return False

        def _fake_connect(self, scope, receive, send):
            return _SseCM()

        async def scenario():
            with patch.object(server, "_build_mcp_sdk_server", return_value=fake_sdk):
                with patch.object(SseServerTransport, "connect_sse", _fake_connect):
                    app = server._build_starlette_app()
                    async with httpx.AsyncClient(
                        transport=httpx.ASGITransport(app=app), base_url="http://test"
                    ) as client:
                        return await client.get("/sse", timeout=5.0)

        response = _run(scenario())
        assert response.status_code == 200
        fake_sdk.run.assert_awaited_once()
