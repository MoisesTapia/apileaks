"""Coverage-focused tests for ``cli/commands/scan_cmds.py``.

These tests exercise the orchestrated ``scan`` command (plus its ``full`` /
``main`` aliases) and the module-resolution helpers through Click's
``CliRunner``. The engine boundary is mocked throughout (a fake
``APILeakCore`` plus a stubbed ``ReportGenerator`` and a no-op
``validate_configuration``) so no real scan, request, or report write ever
runs — the tests isolate CLI option parsing, the ``--modules`` selection, the
multi-target fan-out, auth-context threading, and the error/exit-code paths.

The fake-engine pattern mirrors ``tests/test_cli_ci_gate.py``.
"""

from datetime import datetime, timedelta
from types import SimpleNamespace
from unittest.mock import patch
from uuid import uuid4

import pytest
from click.testing import CliRunner

import apileaks
from apileaks import cli
from cli.commands import scan_cmds
from core.config import Severity
from utils.findings import Finding

TARGET = "http://example.com"


# --------------------------------------------------------------------------- #
# Environment isolation: the orchestrator honors APILEAK_* Environment_Overrides
# (setting-resolution precedence), so clear them for deterministic behavior.
# --------------------------------------------------------------------------- #
@pytest.fixture(autouse=True)
def _clear_apileak_env(monkeypatch):
    for var in (
        "APILEAK_TARGET",
        "APILEAK_MODULES",
        "APILEAK_TIMEOUT",
        "APILEAK_USER_AGENT",
        "APILEAK_MAX_DEPTH",
        "APILEAK_VERIFY_SSL",
        "APILEAK_AI_PROVIDER",
        "APILEAK_AI_MODEL",
    ):
        monkeypatch.delenv(var, raising=False)


# --------------------------------------------------------------------------- #
# Fake engine helpers (same shape as test_cli_ci_gate.py).
# --------------------------------------------------------------------------- #
def _make_finding(severity):
    return Finding(
        id=str(uuid4()),
        scan_id="scan-cov",
        category="TEST_FINDING",
        owasp_category="API1",
        severity=severity,
        endpoint="/e",
        method="GET",
        status_code=200,
        response_size=1,
        response_time=0.1,
        evidence="evidence",
        recommendation="remediation",
    )


def _make_results(findings):
    now = datetime.now()
    statistics = SimpleNamespace(
        findings_count=len(findings),
        critical_findings=sum(1 for f in findings if f.severity == Severity.CRITICAL),
        high_findings=sum(1 for f in findings if f.severity == Severity.HIGH),
        medium_findings=sum(1 for f in findings if f.severity == Severity.MEDIUM),
        low_findings=sum(1 for f in findings if f.severity == Severity.LOW),
        info_findings=sum(1 for f in findings if f.severity == Severity.INFO),
        total_requests=1,
        endpoints_discovered=0,
    )
    performance_metrics = SimpleNamespace(
        duration=timedelta(seconds=1),
        requests_per_second=1.0,
        average_response_time=0.1,
        start_time=now,
        end_time=now,
    )
    return SimpleNamespace(
        scan_id="scan-cov",
        target_url=TARGET,
        timestamp=now,
        statistics=statistics,
        performance_metrics=performance_metrics,
        findings=findings,
        discovered_endpoints=[],
        findings_collector=None,
    )


def _fake_core_class(results, captured=None):
    """Fake ``APILeakCore`` whose ``run_scan`` yields ``results``.

    When ``captured`` is supplied, each constructed config is appended to it so
    tests can assert what the command built (e.g. enabled modules, auth
    contexts).
    """

    class _FakeCore:
        def __init__(self, config):
            self.config = config
            if captured is not None:
                captured.append(config)

        async def health_check(self):
            return {"status": "healthy"}

        async def run_scan(self, target_url, scope_endpoints=None):
            return results

        def get_discovery_status(self):
            return {}

        def get_fuzzing_stats(self):
            return None

        def get_secret_findings(self):
            return []

        def get_discovered_endpoints(self):
            return []

    return _FakeCore


def _invoke_scan(args, findings=None, captured=None, validate_errors=None):
    """Run ``scan`` with a fake engine and stubbed report writer.

    Returns the ``CliRunner`` result. The report generator is stubbed so no
    files are written; ``validate_configuration`` returns ``validate_errors``
    (default: no errors).
    """
    results = _make_results(findings or [])
    runner = CliRunner()
    with runner.isolated_filesystem():
        with patch(
            "cli.runner.APILeakCore", _fake_core_class(results, captured)
        ), patch.object(
            apileaks.ConfigurationManager,
            "validate_configuration",
            return_value=validate_errors or [],
        ), patch("utils.report_generator.ReportGenerator") as report_gen:
            report_gen.return_value.save_reports.return_value = []
            result = runner.invoke(cli, ["--no-banner", *args])
    return result


# --------------------------------------------------------------------------- #
# --modules parsing: valid subset and unknown-module error.
# --------------------------------------------------------------------------- #
def test_modules_valid_subset_enables_only_those():
    """``--modules bola,auth`` enables exactly that ordered subset."""
    captured = []
    result = _invoke_scan(
        ["scan", "--target", TARGET, "--modules", "bola,auth"], captured=captured
    )

    assert result.exit_code == 0, result.output
    assert captured, "engine was never constructed"
    assert captured[0].owasp_testing.enabled_modules == ["bola", "auth"]


def test_modules_unknown_aborts_naming_key():
    """An unregistered ``--modules`` key aborts nonzero and names the key."""
    result = _invoke_scan(["scan", "--target", TARGET, "--modules", "not_a_module"])

    assert result.exit_code != 0
    assert "not_a_module" in result.output


def test_resolve_modules_default_returns_all():
    """No selection resolves to the full registered set in category order."""
    assert scan_cmds._resolve_modules(None) == scan_cmds.all_keys()


def test_resolve_modules_blank_selection_returns_all():
    """A selection of only separators resolves to the full set."""
    assert scan_cmds._resolve_modules(",, ,") == scan_cmds.all_keys()


def test_resolve_modules_env_override(monkeypatch):
    """``APILEAK_MODULES`` selects modules when ``--modules`` is absent."""
    monkeypatch.setenv("APILEAK_MODULES", "ssrf,property")
    assert scan_cmds._resolve_modules(None) == ["ssrf", "property"]


def test_resolve_modules_env_unknown_exits(monkeypatch):
    """An unregistered ``APILEAK_MODULES`` key aborts with a nonzero exit."""
    monkeypatch.setenv("APILEAK_MODULES", "bogus_env_module")
    with pytest.raises(SystemExit) as exc:
        scan_cmds._resolve_modules(None)
    assert exc.value.code != 0


# --------------------------------------------------------------------------- #
# CI gate branches: at/above/below threshold and critical.
# --------------------------------------------------------------------------- #
def test_ci_gate_critical_finding_fails():
    """A critical finding trips the gate at the default ``high`` threshold.

    The severity gate maps a critical finding to exit code 2 (critical) rather
    than 1 (high), so assert only that the gate failed with a nonzero code.
    """
    result = _invoke_scan(
        ["scan", "--target", TARGET, "--ci-mode"], findings=[_make_finding(Severity.CRITICAL)]
    )
    assert result.exit_code == 2, result.output


def test_ci_gate_low_fail_on_passes_info_only():
    """Only informational findings pass even a ``--fail-on low`` gate."""
    result = _invoke_scan(
        ["scan", "--target", TARGET, "--ci-mode", "--fail-on", "low"],
        findings=[_make_finding(Severity.INFO)],
    )
    assert result.exit_code == 0, result.output


def test_sarif_flag_runs_and_exits_zero():
    """``--sarif`` on a zero-finding run completes successfully."""
    result = _invoke_scan(["scan", "--target", TARGET, "--sarif"])
    assert result.exit_code == 0, result.output


def test_bad_fail_on_value_rejected_by_click():
    """An out-of-choice ``--fail-on`` value is rejected by Click (exit 2)."""
    result = _invoke_scan(["scan", "--target", TARGET, "--ci-mode", "--fail-on", "sky-high"])
    assert result.exit_code == 2
    assert "fail-on" in result.output.lower() or "invalid" in result.output.lower()


# --------------------------------------------------------------------------- #
# Multi-target fan-out via --target-file / --max-hosts.
# --------------------------------------------------------------------------- #
def _invoke_scan_with_file(file_contents, extra_args, findings=None, raise_on=None):
    """Run ``scan --target-file`` with a fake engine that optionally errors.

    ``raise_on`` is a substring; when the per-target config's base_url contains
    it, that target's ``run_scan`` raises to drive the error-summary branch.
    """
    results = _make_results(findings or [])

    class _FakeCore:
        def __init__(self, config):
            self.config = config

        async def health_check(self):
            return {"status": "healthy"}

        async def run_scan(self, target_url, scope_endpoints=None):
            if raise_on and raise_on in (target_url or ""):
                raise RuntimeError("boom on this host")
            return results

        def get_discovery_status(self):
            return {}

        def get_fuzzing_stats(self):
            return None

        def get_secret_findings(self):
            return []

        def get_discovered_endpoints(self):
            return []

    runner = CliRunner()
    with runner.isolated_filesystem():
        with open("targets.txt", "w", encoding="utf-8") as fh:
            fh.write(file_contents)
        with patch("cli.runner.APILeakCore", _FakeCore), patch.object(
            apileaks.ConfigurationManager, "validate_configuration", return_value=[]
        ), patch("utils.report_generator.ReportGenerator") as report_gen:
            report_gen.return_value.save_reports.return_value = []
            result = runner.invoke(cli, ["--no-banner", "scan", "--target-file", "targets.txt", *extra_args])
    return result


def test_multi_target_runs_each_host_and_prints_summary():
    """``--target-file`` fans out over every host and prints a summary table.

    ``run_enhanced_apileak`` calls ``sys.exit(0)`` on a clean run; the
    multi-target loop treats exit code 0 as success. This test asserts the
    fan-out and the summary table render for every host.
    """
    result = _invoke_scan_with_file(
        "https://a.example.com\nhttps://b.example.com\n", []
    )
    assert result.exit_code == 0, result.output
    assert "Multi-target OWASP scan: 2 host(s)" in result.output
    assert "MULTI-TARGET SCAN SUMMARY" in result.output
    assert "a.example.com" in result.output
    assert "b.example.com" in result.output


def test_multi_target_clean_host_counts_as_success():
    """A clean host (exit 0) is reported as success, not an error.

    ``run_enhanced_apileak`` terminates every run with ``sys.exit(code)`` (0 on a
    clean scan). ``_run_scan_multi_target`` now treats a ``SystemExit`` with code
    0 (or None) as success and only non-zero codes as errors. This pins the fix
    for the earlier bug where a clean host was mislabeled ``exited with code 0``
    and counted in the ``Errors`` tally.
    """
    result = _invoke_scan_with_file("https://a.example.com\n", [])
    assert result.exit_code == 0, result.output
    assert "exited with code 0" not in result.output
    assert "Scan completed" in result.output
    assert "Success: 1" in result.output
    assert "Errors: 0" in result.output


def test_multi_target_max_hosts_truncates():
    """``--max-hosts 1`` scans only the first host from the file."""
    result = _invoke_scan_with_file(
        "https://a.example.com\nhttps://b.example.com\nhttps://c.example.com\n",
        ["--max-hosts", "1"],
    )
    assert result.exit_code == 0, result.output
    assert "1 host(s)" in result.output
    assert "b.example.com" not in result.output


def test_multi_target_error_host_recorded_in_summary():
    """A host whose scan raises is recorded as an error in the summary."""
    result = _invoke_scan_with_file(
        "https://ok.example.com\nhttps://bad.example.com\n",
        [],
        raise_on="bad.example.com",
    )
    assert result.exit_code == 0, result.output
    assert "ERROR" in result.output
    # A genuine execution error surfaces as "exited with code 3" — _build_and_run
    # maps the RuntimeError to sys.exit(3), distinct from the findings-based
    # codes 1/2 that mean a successful run that found vulnerabilities.
    assert "exited with code 3" in result.output


def test_multi_target_host_with_findings_counts_as_success():
    """A host that finds critical vulns (non-CI exit 2) counts as completed.

    Regression: in non-CI mode run_enhanced_apileak exits 1 (high) / 2 (critical)
    on a successful run that found issues. The multi-target summary used to treat
    those non-zero codes as ERROR, inverting the table for the most important
    hosts. They are now reported as completed-with-findings.
    """
    result = _invoke_scan_with_file(
        "https://a.example.com\n",
        [],
        findings=[_make_finding(Severity.CRITICAL)],
    )
    assert result.exit_code == 0, result.output
    assert "Scan completed (critical+ findings)" in result.output
    assert "Success: 1" in result.output
    assert "Errors: 0" in result.output


def test_target_file_empty_aborts():
    """A target-file with no usable targets aborts nonzero."""
    result = _invoke_scan_with_file("# only comments\n\n", [])
    assert result.exit_code != 0
    assert "no valid targets" in result.output


# --------------------------------------------------------------------------- #
# Auth-context parsing: threaded on success, rejected on malformed input.
# --------------------------------------------------------------------------- #
def test_auth_context_threaded_into_config():
    """A valid ``--auth-context`` is parsed and appended to the config."""
    captured = []
    result = _invoke_scan(
        ["scan", "--target", TARGET, "--auth-context", "alice:tok123:2"],
        captured=captured,
    )
    assert result.exit_code == 0, result.output
    names = [c.name for c in captured[0].authentication.contexts]
    assert "alice" in names


def test_auth_context_missing_colon_rejected():
    """An ``--auth-context`` value without ``:`` is rejected (exit 2)."""
    result = _invoke_scan(["scan", "--target", TARGET, "--auth-context", "aliceonly"])
    assert result.exit_code == 2
    assert "auth-context" in result.output.lower()


def test_auth_context_bad_privilege_rejected():
    """A non-integer privilege suffix is rejected (exit 2)."""
    result = _invoke_scan(["scan", "--target", TARGET, "--auth-context", "alice:tok:notint"])
    assert result.exit_code == 2
    assert "privilege" in result.output.lower() or "integer" in result.output.lower()


# --------------------------------------------------------------------------- #
# Error / exit-code paths.
# --------------------------------------------------------------------------- #
def test_missing_target_aborts():
    """Neither ``--target`` nor ``--config`` supplied aborts nonzero."""
    result = _invoke_scan(["scan"])
    assert result.exit_code != 0
    assert "target" in result.output.lower()


def test_bad_config_path_rejected_by_click():
    """A nonexistent ``--config`` path is rejected by Click (exit 2)."""
    result = _invoke_scan(["scan", "--config", "nope_missing.yaml"])
    assert result.exit_code == 2


def test_validation_errors_abort():
    """Configuration validation errors abort the run nonzero and are printed."""
    result = _invoke_scan(
        ["scan", "--target", TARGET],
        validate_errors=["bad wordlist path", "bad rate limit"],
    )
    assert result.exit_code != 0
    assert "bad wordlist path" in result.output


def test_malformed_baseline_aborts_before_scan():
    """A malformed ``--baseline`` aborts nonzero, naming the file, with no scan."""
    runner = CliRunner()
    with runner.isolated_filesystem():
        with open("bad.json", "w", encoding="utf-8") as fh:
            fh.write("{ not valid ]")
        with patch("cli.runner.run_enhanced_apileak") as mock_run, patch(
            "cli.runner.APILeakCore"
        ) as mock_core:
            result = runner.invoke(
                cli,
                ["--no-banner", "scan", "--target", TARGET, "--baseline", "bad.json"],
            )
    assert result.exit_code != 0
    assert "bad.json" in result.output
    mock_run.assert_not_called()
    mock_core.assert_not_called()


def test_bad_openapi_spec_aborts():
    """An unreadable/unparseable ``--openapi`` source aborts nonzero."""
    runner = CliRunner()
    with runner.isolated_filesystem():
        with open("broken.json", "w", encoding="utf-8") as fh:
            fh.write("{ not an openapi doc ]")
        with patch.object(
            apileaks.ConfigurationManager, "validate_configuration", return_value=[]
        ):
            result = runner.invoke(
                cli,
                ["--no-banner", "scan", "--target", TARGET, "--openapi", "broken.json"],
            )
    assert result.exit_code != 0
    assert "Error" in result.output


def test_bad_actor_profile_aborts():
    """An unparseable ``--actor-profile`` source is rejected (exit 2)."""
    runner = CliRunner()
    with runner.isolated_filesystem():
        with open("actors.json", "w", encoding="utf-8") as fh:
            fh.write("{ broken ]")
        with patch.object(
            apileaks.ConfigurationManager, "validate_configuration", return_value=[]
        ):
            result = runner.invoke(
                cli,
                ["--no-banner", "scan", "--target", TARGET, "--actor-profile", "actors.json"],
            )
    assert result.exit_code != 0


def test_invalid_recursion_scope_aborts():
    """An unrecognized ``--recursion-status`` value aborts nonzero before discovery."""
    result = _invoke_scan(
        ["scan", "--target", TARGET, "--recursion-status", "not-a-status-class"]
    )
    assert result.exit_code != 0
    assert "Error" in result.output


def test_engine_exception_surfaces_as_error_exit():
    """An unexpected engine exception is caught and surfaced as a nonzero exit."""
    runner = CliRunner()

    class _BoomCore:
        def __init__(self, config):
            pass

        async def run_scan(self, *a, **k):
            raise RuntimeError("engine exploded")

    with runner.isolated_filesystem():
        with patch("cli.runner.APILeakCore", _BoomCore), patch.object(
            apileaks.ConfigurationManager, "validate_configuration", return_value=[]
        ):
            result = runner.invoke(cli, ["--no-banner", "scan", "--target", TARGET])
    assert result.exit_code != 0


# --------------------------------------------------------------------------- #
# AI-triage / AI-dedup flags build their AIConfig without failing the scan.
# --------------------------------------------------------------------------- #
def test_ai_triage_flag_runs():
    """``--ai-triage`` with no configured provider still completes the scan."""
    result = _invoke_scan(["scan", "--target", TARGET, "--ai-triage"])
    assert result.exit_code == 0, result.output


def test_ai_dedup_flag_runs():
    """``--ai-dedup`` with no configured provider still completes the scan."""
    result = _invoke_scan(["scan", "--target", TARGET, "--ai-dedup"])
    assert result.exit_code == 0, result.output


# --------------------------------------------------------------------------- #
# Deprecated aliases: full and main forward to scan with a stderr notice.
# --------------------------------------------------------------------------- #
def test_full_alias_emits_deprecation_and_runs():
    """The hidden ``full`` alias emits a deprecation notice and runs like scan."""
    result = _invoke_scan(["full", "--target", TARGET])
    assert result.exit_code == 0, result.output
    assert "DEPRECATION" in result.output


def test_full_alias_with_modules_emits_module_deprecation():
    """``full --modules`` additionally emits the module-selection deprecation."""
    captured = []
    result = _invoke_scan(["full", "--target", TARGET, "--modules", "bola"], captured=captured)
    assert result.exit_code == 0, result.output
    assert "DEPRECATION" in result.output
    assert captured[0].owasp_testing.enabled_modules == ["bola"]


def test_main_alias_emits_deprecation_and_runs():
    """The hidden legacy ``main`` command emits a deprecation notice and runs."""
    result = _invoke_scan(["main", "--target", TARGET])
    assert result.exit_code == 0, result.output
    assert "DEPRECATION" in result.output


# --------------------------------------------------------------------------- #
# Transversal overrides: a broad set of flags is applied onto the run config.
# --------------------------------------------------------------------------- #
def test_transversal_overrides_applied_to_config():
    """A broad set of transversal flags is threaded onto the built config.

    Exercises ``_apply_transversal_overrides`` and the pre-load ``config_dict``
    threading for proxy, rate-limit, safe-mode, hide-status/hide-errors, depth,
    recursion, budget, concurrency, retries, extensions, and timeout.
    """
    captured = []
    result = _invoke_scan(
        [
            "scan",
            "--target",
            TARGET,
            "--proxy",
            "http://127.0.0.1:8080",
            "--rate-limit",
            "5",
            "--safe-mode",
            "--sarif",
            "--hide-status",
            "404",
            "--hide-errors",
            "--depth",
            "2",
            "--recursive",
            "--max-requests",
            "100",
            "--concurrency",
            "3",
            "--retries",
            "2",
            "--extensions",
            "json,php",
            "--timeout",
            "7",
            "--recursion-status",
            "2xx,3xx",
        ],
        captured=captured,
    )
    assert result.exit_code == 0, result.output
    cfg = captured[0]
    assert cfg.proxy == "http://127.0.0.1:8080"
    assert cfg.rate_limiting.requests_per_second == 5
    assert cfg.safe_mode is True
    assert "sarif" in cfg.reporting.formats
    assert cfg.fuzzing.max_depth == 2
    assert cfg.fuzzing.max_requests == 100
    assert cfg.fuzzing.concurrency == 3
    assert cfg.fuzzing.retries == 2
    assert cfg.target.timeout == 7
    assert 404 in cfg.http_output.hide_status_codes


def test_depth_zero_disables_recursion():
    """``--depth 0`` forces a depth-0 pass only (recursion disabled)."""
    captured = []
    result = _invoke_scan(
        ["scan", "--target", TARGET, "--depth", "0"], captured=captured
    )
    assert result.exit_code == 0, result.output
    assert captured[0].fuzzing.max_depth == 0
    assert captured[0].fuzzing.recursive is False


# --------------------------------------------------------------------------- #
# --no-discovery seeds the scan with only the target URL.
# --------------------------------------------------------------------------- #
def test_no_discovery_seeds_target_only():
    """``--no-discovery`` skips wordlist discovery and seeds only the target."""
    result = _invoke_scan(["scan", "--target", TARGET, "--no-discovery"])
    assert result.exit_code == 0, result.output
    assert "Discovery skipped" in result.output


# --------------------------------------------------------------------------- #
# --openapi spec seeds the scan from declared operations.
# --------------------------------------------------------------------------- #
_MINIMAL_OPENAPI = (
    '{"openapi":"3.0.0","info":{"title":"t","version":"1.0"},'
    '"paths":{"/users":{"get":{"responses":{"200":{"description":"ok"}}}}}}'
)


def test_openapi_spec_seeds_scan():
    """A valid ``--openapi`` document seeds the scan from its operations."""
    results = _make_results([])
    runner = CliRunner()
    with runner.isolated_filesystem():
        with open("spec.json", "w", encoding="utf-8") as fh:
            fh.write(_MINIMAL_OPENAPI)
        with patch(
            "cli.runner.APILeakCore", _fake_core_class(results)
        ), patch.object(
            apileaks.ConfigurationManager, "validate_configuration", return_value=[]
        ), patch("utils.report_generator.ReportGenerator") as report_gen:
            report_gen.return_value.save_reports.return_value = []
            result = runner.invoke(
                cli,
                ["--no-banner", "scan", "--target", TARGET, "--openapi", "spec.json"],
            )
    assert result.exit_code == 0, result.output
    assert "Spec endpoints loaded" in result.output


# --------------------------------------------------------------------------- #
# run_apileak legacy coroutine delegates to run_enhanced_apileak.
# --------------------------------------------------------------------------- #
def test_run_apileak_legacy_delegates():
    """``run_apileak`` delegates to the enhanced runner with default CI args."""
    import asyncio

    with patch("cli.runner.run_enhanced_apileak") as mock_run:
        async def _noop(*a, **k):
            return None

        mock_run.side_effect = _noop
        asyncio.run(scan_cmds.run_apileak(SimpleNamespace()))
    mock_run.assert_called_once()
    _, kwargs = mock_run.call_args
    assert kwargs.get("ci_mode") is False
    assert kwargs.get("fail_on") == "critical"
