"""Coverage top-up tests for the CORE cluster.

Targets the uncovered init/registration/error/aggregation branches of
``core.engine``/``core.orchestrator`` and the load/validate/override branches of
``core.config``, plus small helper/branch top-ups for ``core.findings``,
``core.config_builders`` and ``core.logging``.

Tests only: no source/config/existing-test modifications. The OWASP modules and
HTTP/network stack are mocked so no real scan runs.
"""

from __future__ import annotations

import json
import sys
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from core import config_builders
from core import logging as core_logging
from core.config import (
    AdvancedDiscoveryConfig,
    APILeakConfig,
    AuthConfig,
    AuthContext,
    AuthType,
    ConfigurationManager,
    EndpointFuzzingConfig,
    FuzzingConfig,
    HeaderFuzzingConfig,
    HTTPOutputConfig,
    OWASPConfig,
    ParameterFuzzingConfig,
    RateLimitConfig,
    ReportConfig,
    Severity,
    TargetConfig,
)
from core.engine import (
    APILeakCore,
    ParameterFuzzingError,
    ScanResults,
    ScanStatistics,
    _get_hide_status_codes,
    _get_proxy_settings,
    _get_retry_settings,
    _get_status_code_filter,
    _select_parameter_findings,
)
from core.findings import Finding, FindingClassificationError, FindingsCollector
from core.orchestrator import OrchestrationPhase, OrchestrationResults, ScanOrchestrator
from utils.discovery_checkpoint import DiscoveryCheckpointError
from utils.response_selector import parse_selectors

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _make_config(
    *,
    base_url: str = "https://api.example.com",
    enabled_modules=None,
    endpoints_enabled: bool = True,
    parameters_enabled: bool = False,
    headers_enabled: bool = False,
    advanced_enabled: bool = False,
    auth_contexts=None,
    proxy=None,
    proxy_verify_ssl: bool = False,
) -> APILeakConfig:
    """Build an APILeakConfig with network-touching features disabled."""
    if enabled_modules is None:
        enabled_modules = []
    adv = AdvancedDiscoveryConfig(enabled=advanced_enabled)
    # Disable the security-analysis sub-features so those phases are skipped.
    adv.cors_analysis = False
    adv.security_headers = False
    adv.subdomain_discovery = False
    return APILeakConfig(
        target=TargetConfig(base_url=base_url),
        fuzzing=FuzzingConfig(
            endpoints=EndpointFuzzingConfig(enabled=endpoints_enabled),
            parameters=ParameterFuzzingConfig(enabled=parameters_enabled),
            headers=HeaderFuzzingConfig(enabled=headers_enabled),
        ),
        owasp_testing=OWASPConfig(enabled_modules=enabled_modules),
        authentication=AuthConfig(contexts=auth_contexts or []),
        rate_limiting=RateLimitConfig(),
        reporting=ReportConfig(),
        advanced_discovery=adv,
        proxy=proxy,
        proxy_verify_ssl=proxy_verify_ssl,
    )


def _finding(**kw) -> Finding:
    defaults = {
        "id": "1",
        "scan_id": "s",
        "category": "X",
        "owasp_category": None,
        "severity": Severity.INFO,
        "endpoint": "https://t/a",
        "method": "GET",
        "status_code": 200,
        "response_size": 10,
        "response_time": 0.1,
        "evidence": "evidence",
        "recommendation": "rec",
        "response_snippet": "hello world",
    }
    defaults.update(kw)
    return Finding(**defaults)


def _stats(**kw):
    base = {
        "endpoints_tested": 1,
        "endpoints_discovered": 1,
        "parameters_tested": 3,
        "headers_tested": 0,
        "total_requests": 5,
        "successful_requests": 4,
        "failed_requests": 1,
        "success_rate": 100.0,
    }
    base.update(kw)
    return SimpleNamespace(**base)


# ===========================================================================
# core.engine — module-level helpers
# ===========================================================================


def test_get_status_code_and_hide_helpers():
    cfg = _make_config()
    cfg.http_output = HTTPOutputConfig(status_code_filter=[200, 301], hide_status_codes=[404])
    assert _get_status_code_filter(cfg) == [200, 301]
    assert _get_hide_status_codes(cfg) == [404]

    cfg.http_output = HTTPOutputConfig()
    assert _get_status_code_filter(cfg) is None
    assert _get_hide_status_codes(cfg) is None


def test_get_proxy_settings_branches():
    # Proxy set -> verify_ssl follows proxy_verify_ssl (default False).
    cfg = _make_config(proxy="http://127.0.0.1:8080", proxy_verify_ssl=True)
    proxy, verify = _get_proxy_settings(cfg)
    assert proxy == "http://127.0.0.1:8080"
    assert verify is True

    # No proxy -> verify follows target.verify_ssl.
    cfg2 = _make_config()
    cfg2.target.verify_ssl = False
    proxy2, verify2 = _get_proxy_settings(cfg2)
    assert proxy2 is None
    assert verify2 is False


def test_get_retry_settings():
    cfg = _make_config()
    cfg.fuzzing.retries = 4
    assert _get_retry_settings(cfg) == 5


def test_select_parameter_findings_noop_and_matchers_and_filters():
    findings = [_finding(endpoint="https://t/a"), _finding(endpoint="https://t/b")]

    # No selectors -> order-preserving no-op (returns same list object).
    assert _select_parameter_findings(findings, [], []) is findings

    # Matcher size:>0 retains all (response_size=10).
    matchers, _ = parse_selectors(["size:>0"], [])
    assert len(_select_parameter_findings(findings, matchers, [])) == 2

    # Filter size:>0 excludes all.
    _, filters = parse_selectors([], ["size:>0"])
    assert _select_parameter_findings(findings, [], filters) == []


# ===========================================================================
# core.engine — run_scan / progress
# ===========================================================================


@pytest.mark.asyncio
async def test_run_scan_rejects_when_running_and_missing_target():
    core = APILeakCore(_make_config())
    core.is_running = True
    with pytest.raises(RuntimeError):
        await core.run_scan("https://api.example.com")

    core.is_running = False
    with pytest.raises(ValueError):
        await core.run_scan("")


@pytest.mark.asyncio
async def test_run_scan_happy_path_with_mocked_orchestrator():
    core = APILeakCore(_make_config())

    results = OrchestrationResults(
        phases_executed=["discovery"], advanced_features_used=["waf_detection"]
    )

    async def fake_exec(target, core_engine):
        # Drive the requests_per_second branch.
        core_engine.scan_results.statistics.total_requests = 5
        return results

    orch = MagicMock()
    orch.execute_orchestration = AsyncMock(side_effect=fake_exec)
    orch.get_advanced_results = MagicMock(return_value={"waf_detected": object()})

    with patch("core.orchestrator.ScanOrchestrator", return_value=orch):
        out = await core.run_scan("https://api.example.com")

    assert out.target_url == "https://api.example.com"
    assert out.orchestration_results is results
    assert out.advanced_results is not None
    assert out.performance_metrics.requests_per_second > 0
    assert core.is_running is False


@pytest.mark.asyncio
async def test_run_scan_propagates_orchestrator_failure():
    core = APILeakCore(_make_config())
    orch = MagicMock()
    orch.execute_orchestration = AsyncMock(side_effect=RuntimeError("boom"))
    with patch("core.orchestrator.ScanOrchestrator", return_value=orch):
        with pytest.raises(RuntimeError):
            await core.run_scan("https://api.example.com")
    assert core.is_running is False


@pytest.mark.asyncio
async def test_emit_phase_progress_noop_and_emit():
    core = APILeakCore(_make_config())

    # No stream attached -> cheap no-op.
    await core._emit_phase_progress("discovery", 1, 2)

    stream = MagicMock()
    stream.emit = AsyncMock()
    core._progress_stream = stream
    await core._emit_phase_progress("discovery", 1, 2, extra={"k": "v"})
    stream.emit.assert_awaited_once()
    assert stream.emit.call_args.kwargs["percent_complete"] == 50.0

    # total_phases == 0 -> percent None branch.
    stream.emit.reset_mock()
    await core._emit_phase_progress("discovery", 0, 0)
    assert stream.emit.call_args.kwargs["percent_complete"] is None


# ===========================================================================
# core.engine — discovery phase
# ===========================================================================


@pytest.mark.asyncio
async def test_discovery_phase_seeds_from_scope_endpoints():
    core = APILeakCore(_make_config())
    records = [
        SimpleNamespace(url="https://t/admin", method="GET", status_code=401),
        SimpleNamespace(url="https://t/pub", method="GET", status_code=200),
    ]
    await core._execute_discovery_phase("https://t", scope_endpoints=records)
    assert len(core.discovered_endpoints) == 2
    auth_flagged = [e for e in core.discovered_endpoints if getattr(e, "auth_required", False)]
    assert len(auth_flagged) == 1


@pytest.mark.asyncio
async def test_discovery_phase_normal_delegates_to_orchestrator():
    core = APILeakCore(_make_config(endpoints_enabled=True))
    endpoints = [
        SimpleNamespace(status=SimpleNamespace(value="valid"), auth_required=False),
        SimpleNamespace(status=SimpleNamespace(value="invalid"), auth_required=True),
    ]
    core.fuzzing_orchestrator = MagicMock()
    core.fuzzing_orchestrator.discover_endpoints = AsyncMock(return_value=endpoints)
    await core._execute_discovery_phase("https://t")
    assert core.discovered_endpoints == endpoints


@pytest.mark.asyncio
async def test_discovery_phase_reraises_checkpoint_error():
    core = APILeakCore(_make_config(endpoints_enabled=True))
    core.fuzzing_orchestrator = MagicMock()
    core.fuzzing_orchestrator.discover_endpoints = AsyncMock(
        side_effect=DiscoveryCheckpointError("write failed")
    )
    with pytest.raises(DiscoveryCheckpointError):
        await core._execute_discovery_phase("https://t")


@pytest.mark.asyncio
async def test_discovery_phase_swallows_generic_error():
    core = APILeakCore(_make_config(endpoints_enabled=True))
    core.fuzzing_orchestrator = MagicMock()
    core.fuzzing_orchestrator.discover_endpoints = AsyncMock(side_effect=RuntimeError("net"))
    await core._execute_discovery_phase("https://t")
    assert core.discovered_endpoints == []


@pytest.mark.asyncio
async def test_discovery_phase_parameter_only_no_endpoints():
    # endpoints disabled, parameters disabled -> discovered_endpoints empty.
    core = APILeakCore(_make_config(endpoints_enabled=False, parameters_enabled=False))
    core.fuzzing_orchestrator = MagicMock()
    await core._execute_discovery_phase("https://t")
    assert core.discovered_endpoints == []


# ===========================================================================
# core.engine — _ensure_fuzzing_orchestrator / _prepare_parameter_target
# ===========================================================================


@pytest.mark.asyncio
async def test_ensure_fuzzing_orchestrator_user_agent_branches(tmp_path):
    for headers in (
        HeaderFuzzingConfig(enabled=False, random_user_agent=True),
        HeaderFuzzingConfig(
            enabled=False, user_agent_rotation=True, user_agent_list=["UA-1", "UA-2"]
        ),
        HeaderFuzzingConfig(enabled=False, custom_headers={"User-Agent": "Custom/1.0"}),
    ):
        cfg = _make_config(
            auth_contexts=[AuthContext(name="ctx", type=AuthType("bearer"), token="tok")]
        )
        cfg.fuzzing.headers = headers
        core = APILeakCore(cfg)
        with patch("modules.fuzzing.orchestrator.FuzzingOrchestrator"):
            core._ensure_fuzzing_orchestrator()
            # Idempotent: second call is a no-op.
            core._ensure_fuzzing_orchestrator()
        assert hasattr(core, "fuzzing_orchestrator")


@pytest.mark.asyncio
async def test_ensure_fuzzing_orchestrator_streaming_and_resume(tmp_path):
    cfg = _make_config()
    core = APILeakCore(cfg)
    streaming_path = str(tmp_path / "out" / "hits.jsonl")
    core.discovery_streaming_output_path = streaming_path
    core.discovery_resume_checkpoint = MagicMock()
    with patch("modules.fuzzing.orchestrator.FuzzingOrchestrator") as fake_cls:
        core._ensure_fuzzing_orchestrator()
        inst = fake_cls.return_value
        inst.endpoint_fuzzer.seed_from_checkpoint.assert_called_once()


@pytest.mark.asyncio
async def test_ensure_fuzzing_orchestrator_streaming_open_error(tmp_path):
    cfg = _make_config()
    core = APILeakCore(cfg)
    # Point the streaming path at a directory so open() raises OSError.
    core.discovery_streaming_output_path = str(tmp_path)
    with patch("modules.fuzzing.orchestrator.FuzzingOrchestrator"):
        core._ensure_fuzzing_orchestrator()  # must not raise; warning branch
    assert hasattr(core, "fuzzing_orchestrator")


def test_prepare_parameter_target_seeds_synthetic_endpoint():
    core = APILeakCore(_make_config(endpoints_enabled=False, parameters_enabled=True))
    core._prepare_parameter_target("https://t")
    assert len(core.discovered_endpoints) == 1
    assert core.discovered_endpoints[0].url == "https://t"


# ===========================================================================
# core.engine — fuzzing phase
# ===========================================================================


def _fuzzing_core(parameters_enabled=True, headers_enabled=False, endpoints_enabled=True):
    core = APILeakCore(
        _make_config(
            endpoints_enabled=endpoints_enabled,
            parameters_enabled=parameters_enabled,
            headers_enabled=headers_enabled,
        )
    )
    core.target = "https://t"
    core.discovered_endpoints = [SimpleNamespace(url="https://t")]
    orch = MagicMock()
    orch.fuzz_parameters = AsyncMock(return_value=[_finding()])
    orch.fuzz_headers = AsyncMock(return_value=[])
    orch.get_fuzzing_statistics = MagicMock(return_value=_stats())
    orch.parameter_fuzzer = SimpleNamespace(parameter_test_details=[{"p": 1}])
    core.fuzzing_orchestrator = orch
    return core, orch


@pytest.mark.asyncio
async def test_execute_fuzzing_phase_success():
    core, orch = _fuzzing_core(headers_enabled=True)
    result = await core._execute_fuzzing_phase()
    assert result["parameters_tested"] == 3
    assert len(result["findings"]) == 1
    assert result["parameter_details"] == [{"p": 1}]
    orch.fuzz_headers.assert_awaited_once()


@pytest.mark.asyncio
async def test_execute_fuzzing_phase_construction_failure_raises():
    core, _ = _fuzzing_core()
    core._ensure_fuzzing_orchestrator = MagicMock(side_effect=RuntimeError("no stack"))
    with pytest.raises(ParameterFuzzingError):
        await core._execute_fuzzing_phase()


@pytest.mark.asyncio
async def test_execute_fuzzing_phase_missing_orchestrator_raises():
    core = APILeakCore(_make_config(endpoints_enabled=False, parameters_enabled=True))
    core.target = "https://t"
    core.discovered_endpoints = [SimpleNamespace(url="https://t")]
    # Both idempotent setup calls are no-ops that never build the orchestrator.
    core._ensure_fuzzing_orchestrator = MagicMock()
    core._prepare_parameter_target = MagicMock()
    assert not hasattr(core, "fuzzing_orchestrator")
    with pytest.raises(ParameterFuzzingError):
        await core._execute_fuzzing_phase()


@pytest.mark.asyncio
async def test_execute_fuzzing_phase_unreachable_target_raises():
    core, orch = _fuzzing_core(endpoints_enabled=False, parameters_enabled=True)
    orch.get_fuzzing_statistics = MagicMock(return_value=_stats(parameters_tested=0))
    with pytest.raises(ParameterFuzzingError):
        await core._execute_fuzzing_phase()


@pytest.mark.asyncio
async def test_execute_fuzzing_phase_inner_exception_returns_fallback():
    core, orch = _fuzzing_core()
    orch.fuzz_parameters = AsyncMock(side_effect=RuntimeError("explode"))
    result = await core._execute_fuzzing_phase()
    assert result == {
        "endpoints_tested": 0,
        "parameters_tested": 0,
        "headers_tested": 0,
        "findings": [],
    }


@pytest.mark.asyncio
async def test_execute_fuzzing_phase_writes_machine_output():
    core, orch = _fuzzing_core()
    core.config.fuzzing.output_format = "jsonl"
    with patch("utils.discovery_output.write_parameter_findings_output") as writer:
        await core._execute_fuzzing_phase()
    writer.assert_called_once()


def test_write_parameter_machine_output_noop_and_explicit_file(tmp_path):
    core = APILeakCore(_make_config())
    # Neither format nor file -> no-op (writer never imported/called).
    core._write_parameter_machine_output([_finding()])

    out_file = str(tmp_path / "findings.jsonl")
    core.config.fuzzing.output_file = out_file
    with patch("utils.discovery_output.write_parameter_findings_output") as writer:
        core._write_parameter_machine_output([_finding()])
    assert writer.call_args.args[1] == out_file


def test_build_fuzzing_results_with_and_without_orchestrator():
    core = APILeakCore(_make_config())
    empty = core._build_fuzzing_results()
    assert empty["total_requests"] == 0

    core.fuzzing_orchestrator = MagicMock()
    core.fuzzing_orchestrator.get_fuzzing_statistics = MagicMock(return_value=_stats())
    built = core._build_fuzzing_results(findings=[_finding()], parameter_details=[{"a": 1}])
    assert built["total_requests"] == 5
    assert len(built["findings"]) == 1


# ===========================================================================
# core.engine — OWASP phase
# ===========================================================================


@pytest.mark.asyncio
async def test_execute_owasp_phase_runs_registered_and_warns_on_missing():
    core = APILeakCore(_make_config(enabled_modules=["bola", "ghost"]))
    good = MagicMock()
    good.execute_tests = AsyncMock(return_value=[_finding(category="BOLA_ANONYMOUS_ACCESS")])
    core.owasp_modules = {"bola": good}
    core.logger = MagicMock()
    core.discovered_endpoints = []

    result = await core._execute_owasp_phase()
    assert "bola" in result["modules_executed"]
    assert len(result["findings"]) == 1
    warnings = [c for c in core.logger.warning.call_args_list if c.args[:1] == ("OWASP module not registered",)]
    assert warnings


@pytest.mark.asyncio
async def test_execute_owasp_phase_module_exception_is_caught():
    core = APILeakCore(_make_config(enabled_modules=["bola"]))
    bad = MagicMock()
    bad.execute_tests = AsyncMock(side_effect=RuntimeError("module boom"))
    core.owasp_modules = {"bola": bad}
    core.discovered_endpoints = []
    result = await core._execute_owasp_phase()
    assert result["modules_executed"] == []


@pytest.mark.asyncio
async def test_execute_owasp_phase_with_advanced_discovery_enabled():
    core = APILeakCore(_make_config(enabled_modules=[], advanced_enabled=True))
    core.owasp_modules = {"placeholder": MagicMock()}  # skip _initialize_owasp_modules
    # No advanced_discovery_engine attribute -> engine logs warning and returns.
    result = await core._execute_owasp_phase()
    assert "advanced_discovery" in result["modules_executed"]


# ===========================================================================
# core.engine — advanced discovery init/phase
# ===========================================================================


@pytest.mark.asyncio
async def test_initialize_advanced_discovery_sets_engine():
    core = APILeakCore(_make_config(advanced_enabled=True))
    await core._initialize_advanced_discovery()
    assert hasattr(core, "advanced_discovery_engine")


@pytest.mark.asyncio
async def test_advanced_discovery_phase_without_engine_warns():
    core = APILeakCore(_make_config())
    core.logger = MagicMock()
    await core._execute_advanced_discovery_phase()
    assert core.logger.warning.called


@pytest.mark.asyncio
async def test_advanced_discovery_phase_with_engine_success():
    core = APILeakCore(_make_config())
    core.discovered_endpoints = [SimpleNamespace(url="https://t/a")]
    core.scan_results = ScanResults(
        scan_id=core.scan_id,
        timestamp=MagicMock(),
        target_url="https://t",
        configuration=core.config,
        statistics=ScanStatistics(),
        performance_metrics=MagicMock(),
        findings_collector=core.findings_collector,
    )
    attack_surface = SimpleNamespace(discovered_subdomains=["a"], high_risk_findings=0)
    engine = MagicMock()
    engine.map_attack_surface = AsyncMock(return_value=attack_surface)
    engine.get_findings = MagicMock(return_value=[_finding()])
    core.advanced_discovery_engine = engine
    await core._execute_advanced_discovery_phase()
    assert core.scan_results.advanced_results is attack_surface


@pytest.mark.asyncio
async def test_advanced_discovery_phase_with_engine_exception():
    core = APILeakCore(_make_config())
    core.discovered_endpoints = []
    engine = MagicMock()
    engine.map_attack_surface = AsyncMock(side_effect=RuntimeError("surface"))
    core.advanced_discovery_engine = engine
    await core._execute_advanced_discovery_phase()  # must not raise


# ===========================================================================
# core.engine — aggregation + accessors
# ===========================================================================


@pytest.mark.asyncio
async def test_aggregate_results_updates_statistics():
    core = APILeakCore(_make_config())
    core.discovered_endpoints = [SimpleNamespace(url="https://t/a")]
    core.scan_results = ScanResults(
        scan_id=core.scan_id,
        timestamp=MagicMock(),
        target_url="https://t",
        configuration=core.config,
        statistics=ScanStatistics(),
        performance_metrics=MagicMock(),
        findings_collector=core.findings_collector,
    )
    core.scan_results.fuzzing_results = {
        "findings": [_finding(category="ENDPOINT_DISCOVERED")],
        "total_requests": 7,
        "successful_requests": 5,
        "failed_requests": 2,
        "parameters_tested": 2,
        "endpoints_tested": 1,
    }
    core.scan_results.owasp_results = {
        "findings": [_finding(category="BOLA_ANONYMOUS_ACCESS", id="2")]
    }
    await core._aggregate_results()
    assert core.scan_results.statistics.total_requests == 7
    # Previously declared but never populated — now split from fuzzing stats.
    assert core.scan_results.statistics.successful_requests == 5
    assert core.scan_results.statistics.failed_requests == 2
    assert core.scan_results.statistics.findings_count == 2
    assert core.scan_results.statistics.endpoints_discovered == 1


def test_register_modules_and_accessors():
    core = APILeakCore(_make_config())
    core.register_fuzzing_module("fuzz", MagicMock())
    core.register_owasp_module("bola", MagicMock())
    assert "fuzz" in core.fuzzing_modules
    assert "bola" in core.owasp_modules
    assert core.get_findings_collector() is core.findings_collector
    assert core.get_discovered_endpoints() == []

    finding = core.add_finding(
        category="BOLA_ANONYMOUS_ACCESS",
        severity=None,
        endpoint="https://t/x",
        method="GET",
        evidence="ev",
        recommendation="rec",
    )
    assert finding.severity == Severity.CRITICAL


def test_discovery_status_and_secret_findings_defensive():
    core = APILeakCore(_make_config())
    # No orchestrator -> defensive defaults.
    status = core.get_discovery_status()
    assert status == {
        "budget_reached": False,
        "catch_all_detected": False,
        "graphql_introspection_endpoint": None,
    }
    assert core.get_secret_findings() == []

    fuzzer = SimpleNamespace(
        budget_reached=True,
        catch_all_detected=True,
        graphql_introspection_endpoint="https://t/graphql",
        secret_findings=["s1"],
    )
    core.fuzzing_orchestrator = SimpleNamespace(endpoint_fuzzer=fuzzer)
    status2 = core.get_discovery_status()
    assert status2["budget_reached"] is True
    assert status2["graphql_introspection_endpoint"] == "https://t/graphql"
    assert core.get_secret_findings() == ["s1"]


def test_get_fuzzing_stats_branches():
    core = APILeakCore(_make_config())
    assert core.get_fuzzing_stats() is None

    core.fuzzing_orchestrator = SimpleNamespace()  # no getter
    assert core.get_fuzzing_stats() is None

    core.fuzzing_orchestrator = MagicMock()
    core.fuzzing_orchestrator.get_fuzzing_statistics = MagicMock(return_value=_stats())
    assert core.get_fuzzing_stats() is not None

    core.fuzzing_orchestrator.get_fuzzing_statistics = MagicMock(side_effect=RuntimeError("x"))
    assert core.get_fuzzing_stats() is None


def test_get_scan_status_with_and_without_results():
    core = APILeakCore(_make_config(enabled_modules=["bola"]))
    status = core.get_scan_status()
    assert status["target"] == "https://api.example.com"
    assert status["is_running"] is False
    assert "total_findings" not in status

    core.scan_results = ScanResults(
        scan_id=core.scan_id,
        timestamp=SimpleNamespace(isoformat=lambda: "now"),
        target_url="https://t",
        configuration=core.config,
        statistics=ScanStatistics(findings_count=3, critical_findings=1),
        performance_metrics=MagicMock(),
        findings_collector=core.findings_collector,
    )
    status2 = core.get_scan_status()
    assert status2["total_findings"] == 3
    assert status2["critical_findings"] == 1


@pytest.mark.asyncio
async def test_run_cloud_audit_merges_findings():
    core = APILeakCore(_make_config())
    cloud_cfg = SimpleNamespace(providers=["aws"])
    orch = MagicMock()
    orch.run = AsyncMock(return_value=[_finding(category="BOLA_ANONYMOUS_ACCESS")])
    with patch(
        "modules.cloud.orchestrator.CloudGatewayAuditCoordinator", return_value=orch
    ):
        findings = await core.run_cloud_audit(cloud_cfg)
    assert len(findings) == 1


@pytest.mark.asyncio
async def test_health_check_healthy_and_degraded():
    core = APILeakCore(_make_config())
    health = await core.health_check()
    assert health["status"] == "healthy"
    assert health["configuration_loaded"] is True

    # Empty base_url -> validation error -> degraded.
    degraded_core = APILeakCore(_make_config(base_url=""))
    degraded = await degraded_core.health_check()
    assert degraded["status"] == "degraded"
    assert "configuration_errors" in degraded


# ===========================================================================
# core.orchestrator
# ===========================================================================


def _orch(config=None):
    config = config or _make_config(enabled_modules=["bola"], parameters_enabled=True)
    return ScanOrchestrator(config, FindingsCollector("scan"))


class _FakeCore:
    """Minimal core-engine stand-in for orchestration coordination tests."""

    def __init__(self, config):
        self.config = config
        self.scan_results = SimpleNamespace(fuzzing_results=None, owasp_results=None)
        self._endpoints = [SimpleNamespace(url="https://t/a")]
        self._emit_phase_progress = AsyncMock()
        self.discovery_raises = None
        self.fuzzing_raises = None

    async def _execute_discovery_phase(self, target):
        if self.discovery_raises:
            raise self.discovery_raises

    def get_discovered_endpoints(self):
        return self._endpoints

    def _build_fuzzing_results(self):
        return {"total_requests": 0, "findings": []}

    async def _execute_fuzzing_phase(self):
        if self.fuzzing_raises:
            raise self.fuzzing_raises
        return {"findings": []}

    async def _execute_owasp_phase(self):
        return {"modules_executed": ["bola"], "findings": []}

    async def _aggregate_results(self):
        self.scan_results.aggregated = True


def test_initialize_phases_flags():
    orch = _orch()
    assert orch.phases["discovery"].enabled is True
    assert orch.phases["traditional_fuzzing"].enabled is True
    assert orch.phases["owasp_testing"].enabled is True
    assert orch.phases["results_aggregation"].enabled is True


def test_get_execution_order_normal():
    orch = _orch()
    order = orch._get_execution_order()
    assert order[0] == "discovery"
    assert "results_aggregation" in order


def test_get_execution_order_circular_dependency_warns():
    orch = _orch()
    orch.logger = MagicMock()
    orch.phases = {
        "a": OrchestrationPhase(
            name="a", description="", enabled=True, dependencies=["missing"], priority=1
        ),
    }
    order = orch._get_execution_order()
    assert order == ["a"]
    assert orch.logger.warning.called


@pytest.mark.asyncio
async def test_execute_orchestration_happy_path():
    config = _make_config(enabled_modules=["bola"], parameters_enabled=True)
    orch = ScanOrchestrator(config, FindingsCollector("scan"))
    orch.framework_detected = object()
    orch.waf_detected = object()
    orch.api_versions_found = ["v1"]
    core = _FakeCore(config)

    results = await orch.execute_orchestration("https://t", core)

    assert "discovery" in results.phases_executed
    assert "traditional_fuzzing" in results.phases_executed
    assert "owasp_testing" in results.phases_executed
    assert "results_aggregation" in results.phases_executed
    assert set(results.advanced_features_used) == {
        "framework_detection",
        "waf_detection",
        "version_fuzzing",
    }
    core._emit_phase_progress.assert_awaited()


@pytest.mark.asyncio
async def test_execute_orchestration_discovery_failure_reraises():
    config = _make_config(enabled_modules=["bola"], parameters_enabled=True)
    orch = ScanOrchestrator(config, FindingsCollector("scan"))
    core = _FakeCore(config)
    core.discovery_raises = RuntimeError("discovery down")
    with pytest.raises(RuntimeError):
        await orch.execute_orchestration("https://t", core)


@pytest.mark.asyncio
async def test_execute_orchestration_param_fuzzing_error_reraises():
    config = _make_config(enabled_modules=[], parameters_enabled=True)
    orch = ScanOrchestrator(config, FindingsCollector("scan"))
    core = _FakeCore(config)
    core.fuzzing_raises = ParameterFuzzingError("unreachable")
    with pytest.raises(ParameterFuzzingError):
        await orch.execute_orchestration("https://t", core)


@pytest.mark.asyncio
async def test_execute_orchestration_noncritical_failure_continues():
    config = _make_config(enabled_modules=["bola"], parameters_enabled=True)
    orch = ScanOrchestrator(config, FindingsCollector("scan"))
    core = _FakeCore(config)
    core._execute_owasp_phase = AsyncMock(side_effect=RuntimeError("owasp down"))
    results = await orch.execute_orchestration("https://t", core)
    assert "owasp_testing" not in results.phases_executed
    assert "discovery" in results.phases_executed


@pytest.mark.asyncio
async def test_execute_phase_unknown_logs_warning():
    orch = _orch()
    orch.logger = MagicMock()
    await orch._execute_phase("nonexistent_phase", "https://t", _FakeCore(orch.config))
    assert orch.logger.warning.called


@pytest.mark.asyncio
async def test_discovery_phase_populates_fuzzing_results_when_none():
    config = _make_config(parameters_enabled=True)
    orch = ScanOrchestrator(config, FindingsCollector("scan"))
    core = _FakeCore(config)
    await orch._execute_discovery_phase("https://t", core)
    assert core.scan_results.fuzzing_results == {"total_requests": 0, "findings": []}
    assert orch.discovered_endpoints == core._endpoints


@pytest.mark.asyncio
async def test_traditional_and_owasp_and_aggregation_phases():
    config = _make_config(enabled_modules=["bola"], parameters_enabled=True)
    orch = ScanOrchestrator(config, FindingsCollector("scan"))
    core = _FakeCore(config)
    await orch._execute_traditional_fuzzing_phase(core)
    assert core.scan_results.fuzzing_results == {"findings": []}
    await orch._execute_owasp_testing_phase(core)
    assert core.scan_results.owasp_results["modules_executed"] == ["bola"]
    await orch._execute_results_aggregation_phase(core)
    assert core.scan_results.orchestration_context == orch.execution_context


def test_get_execution_context_and_advanced_results():
    orch = _orch()
    orch.execution_context["k"] = "v"
    assert orch.get_execution_context() == {"k": "v"}
    adv = orch.get_advanced_results()
    assert set(adv) == {
        "framework_detected",
        "waf_detected",
        "api_versions_found",
        "execution_context",
    }


# --- advanced-discovery / security phases (patched modules.advanced.*) ------


@pytest.mark.asyncio
async def test_framework_detection_success():
    config = _make_config()
    config.advanced_discovery.framework_detection = {"enabled": True}
    orch = ScanOrchestrator(config, FindingsCollector("scan"))
    detector = MagicMock()
    detector.detect_framework = AsyncMock(
        return_value=SimpleNamespace(name="Django", confidence=0.95)
    )
    with patch("modules.advanced.framework_detector.FrameworkDetector", return_value=detector), \
        patch("modules.advanced.framework_detector.FrameworkDetectionConfig", MagicMock()):
        await orch._execute_framework_detection("https://t", _FakeCore(config))
    assert orch.framework_detected is not None


@pytest.mark.asyncio
async def test_framework_detection_import_error():
    orch = _orch()
    orch.logger = MagicMock()
    with patch.dict(sys.modules, {"modules.advanced.framework_detector": None}):
        await orch._execute_framework_detection("https://t", _FakeCore(orch.config))
    assert orch.logger.warning.called


@pytest.mark.asyncio
async def test_version_fuzzing_success():
    config = _make_config()
    config.advanced_discovery.version_fuzzing = {"enabled": True}
    orch = ScanOrchestrator(config, FindingsCollector("scan"))
    fuzzer = MagicMock()
    fuzzer.fuzz_api_versions = AsyncMock(return_value=[SimpleNamespace(version="v1")])
    with patch("modules.advanced.version_fuzzer.VersionFuzzer", return_value=fuzzer), \
        patch("modules.advanced.version_fuzzer.VersionFuzzingConfig", MagicMock()):
        await orch._execute_version_fuzzing("https://t", _FakeCore(config))
    assert orch.api_versions_found == ["v1"]


@pytest.mark.asyncio
async def test_advanced_discovery_phase_dispatches_and_handles_exception():
    config = _make_config()
    config.advanced_discovery.framework_detection = {"enabled": True}
    config.advanced_discovery.version_fuzzing = {"enabled": False}
    orch = ScanOrchestrator(config, FindingsCollector("scan"))
    orch._execute_framework_detection = AsyncMock(side_effect=RuntimeError("boom"))
    # Exception inside the phase is caught (advanced features never fail the run).
    await orch._execute_advanced_discovery_phase("https://t", _FakeCore(config))


@pytest.mark.asyncio
async def test_waf_detection_success_and_import_error():
    config = _make_config()
    orch = ScanOrchestrator(config, FindingsCollector("scan"))
    detector = MagicMock()
    detector.detect_waf = AsyncMock(
        return_value=SimpleNamespace(waf_type="cloudflare", confidence=0.8)
    )
    with patch("modules.advanced.waf_detector.WAFDetector", return_value=detector):
        await orch._execute_waf_detection_phase("https://t", _FakeCore(config))
    assert orch.waf_detected is not None

    orch2 = ScanOrchestrator(config, FindingsCollector("scan"))
    orch2.logger = MagicMock()
    with patch.dict(sys.modules, {"modules.advanced.waf_detector": None}):
        await orch2._execute_waf_detection_phase("https://t", _FakeCore(config))
    assert orch2.logger.warning.called


@pytest.mark.asyncio
async def test_cors_analysis_success_and_import_error():
    config = _make_config()
    orch = ScanOrchestrator(config, FindingsCollector("scan"))
    analyzer = MagicMock()
    analyzer.analyze_cors_policy = AsyncMock(
        return_value={
            "https://t": SimpleNamespace(
                security_risk="HIGH",
                wildcard_origin=True,
                credentials_allowed=True,
                dangerous_methods={"DELETE"},
            )
        }
    )
    with patch("modules.advanced.cors_analyzer.CORSAnalyzer", return_value=analyzer), \
        patch("modules.advanced.cors_analyzer.CORSAnalyzerConfig", MagicMock()):
        await orch._execute_cors_analysis("https://t")
    assert orch.findings_collector.get_statistics()["total_findings"] >= 1

    orch2 = ScanOrchestrator(config, FindingsCollector("scan"))
    orch2.logger = MagicMock()
    with patch.dict(sys.modules, {"modules.advanced.cors_analyzer": None}):
        await orch2._execute_cors_analysis("https://t")
    assert orch2.logger.warning.called


@pytest.mark.asyncio
async def test_security_headers_success_and_import_error():
    config = _make_config()
    orch = ScanOrchestrator(config, FindingsCollector("scan"))
    analyzer = MagicMock()
    analyzer.analyze_security_headers = AsyncMock(
        return_value={
            "https://t": SimpleNamespace(
                missing_headers=["Content-Security-Policy"],
                security_score=40,
                insecure_headers=[],
            )
        }
    )
    with patch(
        "modules.advanced.security_headers_analyzer.SecurityHeadersAnalyzer",
        return_value=analyzer,
    ), patch("modules.advanced.security_headers_analyzer.SecurityHeadersConfig", MagicMock()):
        await orch._execute_security_headers_analysis("https://t")
    assert orch.findings_collector.get_statistics()["total_findings"] >= 1

    orch2 = ScanOrchestrator(config, FindingsCollector("scan"))
    orch2.logger = MagicMock()
    with patch.dict(sys.modules, {"modules.advanced.security_headers_analyzer": None}):
        await orch2._execute_security_headers_analysis("https://t")
    assert orch2.logger.warning.called


@pytest.mark.asyncio
async def test_subdomain_discovery_success_and_import_error():
    config = _make_config()
    orch = ScanOrchestrator(config, FindingsCollector("scan"))
    discovery = MagicMock()
    discovery.discover_subdomains = AsyncMock(
        return_value=[
            SimpleNamespace(
                is_accessible=True,
                subdomain="api.t",
                status_code=200,
                discovered_via="dns",
            )
        ]
    )
    with patch(
        "modules.advanced.subdomain_discovery.SubdomainDiscovery", return_value=discovery
    ), patch("modules.advanced.subdomain_discovery.SubdomainDiscoveryConfig", MagicMock()):
        await orch._execute_subdomain_discovery("https://t")
    assert orch.findings_collector.get_statistics()["total_findings"] >= 1

    orch2 = ScanOrchestrator(config, FindingsCollector("scan"))
    orch2.logger = MagicMock()
    with patch.dict(sys.modules, {"modules.advanced.subdomain_discovery": None}):
        await orch2._execute_subdomain_discovery("https://t")
    assert orch2.logger.warning.called


@pytest.mark.asyncio
async def test_execute_phase_dispatches_each_branch():
    config = _make_config()
    orch = ScanOrchestrator(config, FindingsCollector("scan"))
    orch._execute_advanced_discovery_phase = AsyncMock()
    orch._execute_waf_detection_phase = AsyncMock()
    orch._execute_security_analysis_phase = AsyncMock()
    core = _FakeCore(config)
    await orch._execute_phase("advanced_discovery", "https://t", core)
    await orch._execute_phase("waf_detection", "https://t", core)
    await orch._execute_phase("security_analysis", "https://t", core)
    orch._execute_advanced_discovery_phase.assert_awaited_once()
    orch._execute_waf_detection_phase.assert_awaited_once()
    orch._execute_security_analysis_phase.assert_awaited_once()


@pytest.mark.asyncio
async def test_execute_orchestration_skips_disabled_phase():
    config = _make_config()
    orch = ScanOrchestrator(config, FindingsCollector("scan"))
    # waf_detection is disabled by default; force it into the execution order so
    # the "skipping disabled phase" branch runs.
    orch._get_execution_order = MagicMock(return_value=["waf_detection"])
    orch.logger = MagicMock()
    results = await orch.execute_orchestration("https://t", _FakeCore(config))
    assert results.phases_executed == []
    assert orch.logger.debug.called


@pytest.mark.asyncio
async def test_advanced_discovery_phase_dispatches_version_fuzzing():
    config = _make_config()
    config.advanced_discovery.framework_detection = {"enabled": False}
    config.advanced_discovery.version_fuzzing = {"enabled": True}
    orch = ScanOrchestrator(config, FindingsCollector("scan"))
    orch._execute_version_fuzzing = AsyncMock()
    await orch._execute_advanced_discovery_phase("https://t", _FakeCore(config))
    orch._execute_version_fuzzing.assert_awaited_once()


@pytest.mark.asyncio
async def test_advanced_phase_generic_exceptions_are_caught():
    config = _make_config()
    config.advanced_discovery.framework_detection = {"enabled": True}
    config.advanced_discovery.version_fuzzing = {"enabled": True}
    orch = ScanOrchestrator(config, FindingsCollector("scan"))
    core = _FakeCore(config)

    # Framework detection generic failure.
    detector = MagicMock()
    detector.detect_framework = AsyncMock(side_effect=RuntimeError("fd"))
    with patch("modules.advanced.framework_detector.FrameworkDetector", return_value=detector), \
        patch("modules.advanced.framework_detector.FrameworkDetectionConfig", MagicMock()):
        await orch._execute_framework_detection("https://t", core)

    # Version fuzzing generic failure.
    fuzzer = MagicMock()
    fuzzer.fuzz_api_versions = AsyncMock(side_effect=RuntimeError("vf"))
    with patch("modules.advanced.version_fuzzer.VersionFuzzer", return_value=fuzzer), \
        patch("modules.advanced.version_fuzzer.VersionFuzzingConfig", MagicMock()):
        await orch._execute_version_fuzzing("https://t", core)

    # WAF detection generic failure.
    waf = MagicMock()
    waf.detect_waf = AsyncMock(side_effect=RuntimeError("waf"))
    with patch("modules.advanced.waf_detector.WAFDetector", return_value=waf):
        await orch._execute_waf_detection_phase("https://t", core)

    # CORS generic failure.
    cors = MagicMock()
    cors.analyze_cors_policy = AsyncMock(side_effect=RuntimeError("cors"))
    with patch("modules.advanced.cors_analyzer.CORSAnalyzer", return_value=cors), \
        patch("modules.advanced.cors_analyzer.CORSAnalyzerConfig", MagicMock()):
        await orch._execute_cors_analysis("https://t")

    # Security headers generic failure.
    headers = MagicMock()
    headers.analyze_security_headers = AsyncMock(side_effect=RuntimeError("hdr"))
    with patch(
        "modules.advanced.security_headers_analyzer.SecurityHeadersAnalyzer", return_value=headers
    ), patch("modules.advanced.security_headers_analyzer.SecurityHeadersConfig", MagicMock()):
        await orch._execute_security_headers_analysis("https://t")

    # Subdomain generic failure.
    subs = MagicMock()
    subs.discover_subdomains = AsyncMock(side_effect=RuntimeError("sub"))
    with patch(
        "modules.advanced.subdomain_discovery.SubdomainDiscovery", return_value=subs
    ), patch("modules.advanced.subdomain_discovery.SubdomainDiscoveryConfig", MagicMock()):
        await orch._execute_subdomain_discovery("https://t")


@pytest.mark.asyncio
async def test_security_analysis_phase_catches_exception():
    config = _make_config()
    config.advanced_discovery.cors_analysis = True
    orch = ScanOrchestrator(config, FindingsCollector("scan"))
    orch._execute_cors_analysis = AsyncMock(side_effect=RuntimeError("sa"))
    await orch._execute_security_analysis_phase("https://t", _FakeCore(config))  # no raise


@pytest.mark.asyncio
async def test_results_aggregation_preexisting_context_attr():
    config = _make_config()
    orch = ScanOrchestrator(config, FindingsCollector("scan"))
    core = _FakeCore(config)
    core.scan_results.orchestration_context = {}  # pre-existing attr -> if-branch
    await orch._execute_results_aggregation_phase(core)
    assert core.scan_results.orchestration_context == orch.execution_context


@pytest.mark.asyncio
async def test_security_analysis_phase_dispatch():
    config = _make_config()
    config.advanced_discovery.cors_analysis = True
    config.advanced_discovery.security_headers = True
    config.advanced_discovery.subdomain_discovery = True
    orch = ScanOrchestrator(config, FindingsCollector("scan"))
    orch._execute_cors_analysis = AsyncMock()
    orch._execute_security_headers_analysis = AsyncMock()
    orch._execute_subdomain_discovery = AsyncMock()
    await orch._execute_security_analysis_phase("https://t", _FakeCore(config))
    orch._execute_cors_analysis.assert_awaited_once()
    orch._execute_security_headers_analysis.assert_awaited_once()
    orch._execute_subdomain_discovery.assert_awaited_once()


# ===========================================================================
# core.config — ConfigurationManager
# ===========================================================================


def _valid_config_dict():
    return {
        "target": {"base_url": "https://api.example.com"},
        "owasp_testing": {"enabled_modules": ["bola"]},
    }


def test_load_config_from_dict_success():
    mgr = ConfigurationManager()
    cfg = mgr.load_config_from_dict(_valid_config_dict())
    assert cfg.target.base_url == "https://api.example.com"
    assert cfg.owasp_testing.enabled_modules == ["bola"]


def test_load_config_from_dict_unknown_key_raises():
    mgr = ConfigurationManager()
    bad = _valid_config_dict()
    bad["rate_limiting"] = {"bogus_key": 1}
    with pytest.raises(ValueError) as exc:
        mgr.load_config_from_dict(bad)
    assert "rate_limiting" in str(exc.value)


def test_dict_to_config_missing_base_url():
    mgr = ConfigurationManager()
    with pytest.raises(ValueError) as exc:
        mgr.load_config_from_dict({"target": {}})
    assert "base_url" in str(exc.value)


def test_dict_to_config_wraps_unexpected_error():
    mgr = ConfigurationManager()
    with pytest.raises(ValueError) as exc:
        mgr.load_config_from_dict({"target": {"base_url": "x", "bogus": 1}})
    assert "Configuration validation failed" in str(exc.value) or "bogus" in str(exc.value)


def test_load_config_yaml_and_json(tmp_path):
    yaml_path = tmp_path / "cfg.yaml"
    yaml_path.write_text(
        "target:\n  base_url: https://api.example.com\nowasp_testing:\n  enabled_modules: [bola]\n"
    )
    mgr = ConfigurationManager()
    cfg = mgr.load_config(str(yaml_path))
    assert cfg.target.base_url == "https://api.example.com"

    json_path = tmp_path / "cfg.json"
    json_path.write_text(json.dumps(_valid_config_dict()))
    cfg2 = ConfigurationManager().load_config(str(json_path))
    assert cfg2.owasp_testing.enabled_modules == ["bola"]


def test_load_config_errors(tmp_path):
    mgr = ConfigurationManager()
    with pytest.raises(FileNotFoundError):
        mgr.load_config(str(tmp_path / "missing.yaml"))

    unsupported = tmp_path / "cfg.ini"
    unsupported.write_text("x")
    with pytest.raises(ValueError):
        mgr.load_config(str(unsupported))

    bad_yaml = tmp_path / "bad.yaml"
    bad_yaml.write_text("target: [1, 2")
    with pytest.raises(ValueError):
        mgr.load_config(str(bad_yaml))

    bad_json = tmp_path / "bad.json"
    bad_json.write_text("{not valid json")
    with pytest.raises(ValueError):
        mgr.load_config(str(bad_json))


def test_build_fuzzing_config_hit_confirmation_variants():
    from core.config import HitConfirmationConfig

    mgr = ConfigurationManager()
    # dict form
    cfg = mgr.load_config_from_dict(
        {
            "target": {"base_url": "x"},
            "fuzzing": {"hit_confirmation": {"enabled": True, "count": 3}},
        }
    )
    assert cfg.fuzzing.hit_confirmation.enabled is True
    assert cfg.fuzzing.hit_confirmation.count == 3

    # prebuilt object form
    cfg2 = mgr.load_config_from_dict(
        {
            "target": {"base_url": "x"},
            "fuzzing": {"hit_confirmation": HitConfirmationConfig(enabled=True, count=5)},
        }
    )
    assert cfg2.fuzzing.hit_confirmation.count == 5


def test_build_secret_scan_config_with_patterns():
    mgr = ConfigurationManager()
    cfg = mgr.load_config_from_dict(
        {
            "target": {"base_url": "x"},
            "secret_scan": {"enabled": True, "patterns": {"aws": "AKIA[0-9A-Z]{16}"}},
        }
    )
    assert cfg.secret_scan.enabled is True
    assert "aws" in cfg.secret_scan.patterns


def test_build_cloud_audit_config_string_and_list():
    mgr = ConfigurationManager()
    cfg = mgr.load_config_from_dict(
        {
            "target": {"base_url": "x"},
            "cloud_audit": {
                "providers": "aws",
                "aws_profiles": "default",
                "aws_regions": ["eu-west-1"],
            },
        }
    )
    assert cfg.cloud_audit.providers == ["aws"]
    assert cfg.cloud_audit.aws_profiles == ["default"]
    assert cfg.cloud_audit.aws_regions == ["eu-west-1"]


def test_build_ai_config_with_aliases():
    mgr = ConfigurationManager()
    cfg = mgr.load_config_from_dict(
        {
            "target": {"base_url": "x"},
            "ai": {"ai_provider": "anthropic", "ai_model": "claude-3-5-sonnet"},
        }
    )
    assert cfg.ai.provider == "anthropic"
    assert cfg.ai.model == "claude-3-5-sonnet"


def test_validate_configuration_branches(tmp_path):
    mgr = ConfigurationManager()
    assert mgr.validate_configuration() == ["No configuration loaded"]

    missing_wordlist = str(tmp_path / "nope.txt")
    mgr.load_config_from_dict(
        {
            "target": {"base_url": "https://api.example.com"},
            "fuzzing": {"endpoints": {"enabled": True, "wordlist": missing_wordlist}},
            "authentication": {
                "contexts": [
                    {"name": "anonymous", "type": "bearer", "token": ""},
                    {"name": "user", "type": "bearer", "token": ""},
                ]
            },
        }
    )
    errors = mgr.validate_configuration()
    assert any("Wordlist file not found" in e for e in errors)
    assert any("missing credentials" in e for e in errors)
    # anonymous context is skipped (no credential error for it).
    assert not any("'anonymous'" in e for e in errors)


def test_validate_configuration_missing_base_url():
    mgr = ConfigurationManager()
    cfg = mgr.load_config_from_dict(_valid_config_dict())
    cfg.target.base_url = ""
    assert "target.base_url is required" in mgr.validate_configuration()


def test_getters_require_loaded_config():
    mgr = ConfigurationManager()
    with pytest.raises(ValueError):
        mgr.get_fuzzing_config()
    with pytest.raises(ValueError):
        mgr.get_owasp_config()
    with pytest.raises(ValueError):
        mgr.get_auth_contexts()

    mgr.load_config_from_dict(_valid_config_dict())
    assert mgr.get_fuzzing_config() is mgr.config.fuzzing
    assert mgr.get_owasp_config() is mgr.config.owasp_testing
    assert mgr.get_auth_contexts() == mgr.config.authentication.contexts


def test_merge_cli_overrides():
    mgr = ConfigurationManager()
    with pytest.raises(ValueError):
        mgr.merge_cli_overrides({"target_url": "x"})

    mgr.load_config_from_dict(_valid_config_dict())
    mgr.merge_cli_overrides(
        {
            "target_url": "https://new.example.com",
            "rate_limit": 42,
            "output_dir": "/tmp/out",
            "modules": ["auth"],
        }
    )
    assert mgr.config.target.base_url == "https://new.example.com"
    assert mgr.config.rate_limiting.requests_per_second == 42
    assert mgr.config.reporting.output_dir == "/tmp/out"
    assert mgr.config.owasp_testing.enabled_modules == ["auth"]


# ===========================================================================
# core.findings — helper/branch top-ups
# ===========================================================================


def test_finding_post_init_defaults():
    f = Finding(
        id="1",
        scan_id="s",
        category="X",
        owasp_category=None,
        severity=Severity.INFO,
        endpoint="https://t",
        method="GET",
        status_code=200,
        response_size=0,
        response_time=0.0,
        evidence="e",
        recommendation="r",
        headers=None,
        timestamp=None,
    )
    assert f.headers == {}
    assert f.timestamp is not None


def test_classify_severity_default_medium():
    collector = FindingsCollector("scan")
    assert collector._classify_severity("TOTALLY_UNKNOWN") == Severity.MEDIUM


def test_classify_severity_strict_raises_for_emitted():
    collector = FindingsCollector("scan")
    with patch.object(
        FindingsCollector, "EMITTED_CATEGORIES", frozenset({"FAKE_EMITTED"})
    ):
        with pytest.raises(FindingClassificationError):
            collector._classify_severity("FAKE_EMITTED")


def test_get_owasp_category_strict_missing_and_out_of_scope():
    collector = FindingsCollector("scan")
    with patch.object(
        FindingsCollector, "EMITTED_CATEGORIES", frozenset({"FAKE_MISSING", "FAKE_OOS"})
    ), patch.object(FindingsCollector, "CATEGORY_TO_OWASP", {"FAKE_OOS": "API4"}):
        with pytest.raises(FindingClassificationError):
            collector._get_owasp_category("FAKE_MISSING")
        with pytest.raises(FindingClassificationError):
            collector._get_owasp_category("FAKE_OOS")


def test_get_owasp_priority_handles_bad_value():
    collector = FindingsCollector("scan")
    assert collector._get_owasp_priority(None) == 99
    assert collector._get_owasp_priority("APIx") == 99
    assert collector._get_owasp_priority("API3") == 3


def test_deduplicate_findings_legacy_noop():
    collector = FindingsCollector("scan")
    assert collector.deduplicate_findings() == 0


def test_get_findings_filters_and_prioritized_limit():
    collector = FindingsCollector("scan")
    collector.add_finding("BOLA_ANONYMOUS_ACCESS", None, "/a", "GET", "e1", "r")
    collector.add_finding("MISSING_RATE_LIMITING", None, "/b", "GET", "e2", "r")
    collector.add_finding("ENDPOINT_DISCOVERED", None, "/c", "GET", "e3", "r")

    assert len(collector.get_findings(severity=Severity.CRITICAL)) == 1
    assert len(collector.get_findings(category="MISSING_RATE_LIMITING")) == 1
    assert len(collector.get_findings(owasp_category="API1")) == 1
    assert len(collector.get_prioritized_findings(limit=2)) == 2


def test_export_findings_summary_truncates_long_evidence():
    collector = FindingsCollector("scan")
    long_evidence = "x" * 300
    collector.add_finding("BOLA_ANONYMOUS_ACCESS", None, "/a", "GET", long_evidence, "r")
    summary = collector.export_findings_summary()
    assert summary["top_findings"][0]["evidence"].endswith("...")
    assert summary["summary"]["total_findings"] == 1


def test_findings_by_severity_and_owasp_category_grouping():
    collector = FindingsCollector("scan")
    collector.add_finding("BOLA_ANONYMOUS_ACCESS", None, "/a", "GET", "e1", "r")
    collector.add_finding("ENDPOINT_DISCOVERED", None, "/c", "GET", "e3", "r")
    by_sev = collector.get_findings_by_severity()
    assert len(by_sev[Severity.CRITICAL.value]) == 1
    by_owasp = collector.get_findings_by_owasp_category()
    assert "API1" in by_owasp


# ===========================================================================
# core.config_builders
# ===========================================================================


def test_create_enhanced_config_par_mode_and_options():
    cfg = config_builders.create_enhanced_config(
        "https://t",
        wordlist_path="wl.txt",
        scan_type="par",
        user_agent_config={"random": True},
        basic_auth=("user", "pass"),
        client_cert="cert.pem",
        ca_bundle="ca.pem",
        resolve=("host", "1.2.3.4"),
        parameter_methods=["GET", "POST"],
        confirm_hits=2,
        parameter_max_requests=100,
        query_candidates=["a"],
        body_candidates=["b"],
        fuzz_keyword="MARK",
        fuzz_mode="pitchfork",
        marker_wordlists=[["x"]],
    )
    assert cfg["fuzzing"]["endpoints"]["enabled"] is False
    assert cfg["fuzzing"]["parameters"]["methods"] == ["GET", "POST"]
    assert cfg["fuzzing"]["parameters"]["confirm_hits"] == 2
    assert cfg["fuzzing"]["parameters"]["fuzz_keyword"] == "MARK"
    assert cfg["client_cert"] == "cert.pem"
    assert cfg["ca_bundle"] == "ca.pem"
    assert cfg["resolve"] == ("host", "1.2.3.4")
    assert cfg["authentication"]["contexts"][0]["type"] == "basic"


def test_create_enhanced_config_custom_and_file_user_agent():
    custom = config_builders.create_enhanced_config(
        "https://t", user_agent_config={"custom": "MyAgent/1.0"}
    )
    assert custom["fuzzing"]["headers"]["custom_headers"]["User-Agent"] == "MyAgent/1.0"

    file_list = config_builders.create_enhanced_config(
        "https://t", user_agent_config={"file_list": ["UA-A", "UA-B"]}, scan_type="dir"
    )
    assert file_list["fuzzing"]["headers"]["user_agent_rotation"] is True
    assert file_list["fuzzing"]["headers"]["user_agent_list"] == ["UA-A", "UA-B"]


def test_create_enhanced_config_bola_and_module_configs():
    cfg = config_builders.create_enhanced_config(
        "https://t",
        bola_config={"allow_destructive": True, "destructive_methods": {"DELETE"}},
        module_configs={"auth_testing": {"aggressive": True}},
    )
    owasp = cfg["owasp_testing"]
    assert owasp["bola_testing"]["allow_destructive"] is True
    assert owasp["bola_testing"]["destructive_methods"] == {"DELETE"}
    assert owasp["auth_testing"]["aggressive"] is True


def test_security_headers_independent_of_cors_flag():
    """security_headers can be enabled on its own AND still by the CORS flag.

    Pins the decoupling fix: security_headers used to read enable_cors_analysis
    only (no independent control). It now reads its own enable_security_headers
    key OR enable_cors_analysis (preserving the documented coupling).
    """
    adv = config_builders.create_enhanced_config

    # Independent: only security-headers requested.
    only_sh = adv("https://t", advanced_config={"enable_security_headers": True})
    assert only_sh["advanced_discovery"]["security_headers"] is True
    assert only_sh["advanced_discovery"]["cors_analysis"] is False

    # Documented coupling preserved: CORS flag still enables security headers.
    cors = adv("https://t", advanced_config={"enable_cors_analysis": True})
    assert cors["advanced_discovery"]["cors_analysis"] is True
    assert cors["advanced_discovery"]["security_headers"] is True

    # Neither → both off.
    neither = adv("https://t", advanced_config={})
    assert neither["advanced_discovery"]["security_headers"] is False


def test_create_default_config_delegates():
    cfg = config_builders.create_default_config(
        "https://t",
        wordlist_path="dir-wl.txt",
        scan_type="dir",
        extra_headers={"X-Api-Key": "k"},
    )
    assert cfg["target"]["base_url"] == "https://t"
    assert cfg["fuzzing"]["endpoints"]["enabled"] is True
    assert cfg["fuzzing"]["endpoints"]["wordlist"] == "dir-wl.txt"
    assert cfg["fuzzing"]["headers"]["custom_headers"]["X-Api-Key"] == "k"


def test_collect_module_configs_for_bola():
    desc = SimpleNamespace(key="bola")
    opts = {
        "allow_write_bola": True,
        "bola_composite": True,
        "bola_destructive_methods": "delete, put",
    }
    result = config_builders._collect_module_configs([desc], opts)
    assert result["bola_testing"]["allow_destructive"] is True
    assert result["bola_testing"]["enable_composite"] is True
    assert result["bola_testing"]["destructive_methods"] == {"DELETE", "PUT"}


def test_resolve_max_depth(monkeypatch):
    assert config_builders.resolve_max_depth(7) == 7
    monkeypatch.delenv("APILEAK_MAX_DEPTH", raising=False)
    assert config_builders.resolve_max_depth(None) == 3
    monkeypatch.setenv("APILEAK_MAX_DEPTH", "9")
    assert config_builders.resolve_max_depth(None) == 9


@pytest.mark.asyncio
async def test_load_spec_schema_none_and_merge():
    assert await config_builders._load_spec_schema([], []) is None

    schema_a = SimpleNamespace(operations=["op1"], security_schemes=["s1"], seeds=["seed1"])
    schema_b = SimpleNamespace(operations=["op2"], security_schemes=[], seeds=[])
    with patch(
        "core.config_builders.load_schema",
        AsyncMock(side_effect=[schema_a, schema_b]),
    ):
        merged = await config_builders._load_spec_schema(["a.yaml"], ["b.json"])
    assert merged.operations == ["op1", "op2"]
    assert merged.seeds == ["seed1"]


# ===========================================================================
# core.logging
# ===========================================================================


def test_setup_logging_console_and_json_with_file(tmp_path):
    logger = core_logging.setup_logging(level="DEBUG", json_logs=False)
    assert logger is not None

    log_file = tmp_path / "apileaks.log"
    logger2 = core_logging.setup_logging(
        level="INFO", json_logs=True, log_file=str(log_file)
    )
    assert logger2 is not None


def test_apileak_logger_wrapper_methods():
    logger = core_logging.get_logger("test-logger")
    bound = logger.bind(scan_id="abc")
    assert bound._context["scan_id"] == "abc"
    # Exercise each level (no assertion beyond "does not raise").
    bound.debug("d")
    bound.info("i")
    bound.warning("w")
    bound.error("e")
    bound.exception("x")
