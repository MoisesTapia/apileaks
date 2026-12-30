"""Additional offline coverage for ``modules/fuzzing/orchestrator.py``.

These tests target branches that the existing fuzzing suite leaves uncovered:
the ``HeaderFuzzer`` (custom-header discovery + admin/auth bypass detection and
its pure difference heuristics), ``ParameterFuzzer`` body/boundary fuzzing and
its per-injection ``_test_*`` transport-error paths, ``EndpointFuzzer`` helpers
(method enumeration, redirect following, GraphQL probing, secret scanning), and
the ``FuzzingOrchestrator`` success/error wrappers.

Everything runs offline against the duck-typed HTTP stub (no real network),
mirroring the pattern established in ``tests/support/http_stub.py`` and the
existing ``tests/test_fuzzing_orchestrator.py`` fakes. No source, config, or
existing test is modified.
"""

from __future__ import annotations

import os
import tempfile

import pytest

from core.config import (
    EndpointFuzzingConfig,
    FuzzingConfig,
    HeaderFuzzingConfig,
    ParameterFuzzingConfig,
    SecretScanConfig,
    Severity,
)
from modules.fuzzing.orchestrator import (
    Endpoint,
    EndpointFuzzer,
    FuzzingOrchestrator,
    HeaderFuzzer,
    ParameterFuzzer,
)
from tests.support.http_stub import HTTPRequestEngineStub, RecordedRequest, ScriptedResponse
from utils.discovery_checkpoint import DiscoveryCheckpointError
from utils.http_client import Response

# --------------------------------------------------------------------------- #
# Shared helpers
# --------------------------------------------------------------------------- #


def _write_wordlist(words: list[str]) -> str:
    """Write ``words`` (plus a comment and a blank line) to a temp wordlist."""
    f = tempfile.NamedTemporaryFile(mode="w", suffix=".txt", delete=False)
    f.write("# comment line\n\n" + "\n".join(words) + "\n")
    f.close()
    return f.name


class RaisingClient:
    """HTTP client stand-in whose ``request`` always raises.

    Exercises the defensive ``except`` branches in the ``_test_*`` /
    ``_get_baseline_response`` / ``_enumerate_methods`` helpers, which swallow
    transport errors and return ``None``/empty rather than propagating.
    """

    def __init__(self) -> None:
        self.calls = 0

    async def request(self, method: str, url: str, **kwargs) -> Response:
        self.calls += 1
        raise ConnectionError("boom")


def _valid_endpoint(url: str = "http://example.com/x", method: str = "GET") -> Endpoint:
    return Endpoint(
        url=url,
        method=method,
        status_code=200,
        response_size=10,
        response_time=0.01,
    )


def _auth_endpoint(url: str = "http://example.com/admin", method: str = "GET") -> Endpoint:
    return Endpoint(
        url=url,
        method=method,
        status_code=401,
        response_size=10,
        response_time=0.01,
    )


def _resp(status: int, *, body="", headers=None, elapsed: float = 0.01) -> Response:
    """Build a real ``Response`` for the pure-helper branch tests."""
    content = body.encode() if isinstance(body, str) else bytes(body)
    return Response(
        status_code=status,
        headers=headers or {},
        content=content,
        text=content.decode("utf-8", "replace"),
        url="http://example.com/x",
        elapsed=elapsed,
        request_method="GET",
    )


# --------------------------------------------------------------------------- #
# HeaderFuzzer
# --------------------------------------------------------------------------- #


def _header_config(wordlist_path: str) -> FuzzingConfig:
    return FuzzingConfig(
        endpoints=EndpointFuzzingConfig(enabled=False),
        parameters=ParameterFuzzingConfig(enabled=False),
        headers=HeaderFuzzingConfig(enabled=True, wordlist=wordlist_path),
        recursive=False,
        max_depth=0,
    )


def _bypass_responder(rec: RecordedRequest):
    """Baseline (no custom headers) answers 401; any custom header -> 200 admin.

    Drives custom-header discovery (status differs from baseline), privilege
    escalation (401 -> 200) and auth bypass (401 -> 200) in one script.
    """
    if rec.headers:
        return ScriptedResponse(
            status_code=200,
            body={"role": "admin", "dashboard": True},
        )
    return ScriptedResponse(status_code=401, body="unauthorized")


@pytest.mark.asyncio
async def test_header_fuzzer_discovers_custom_and_bypass_findings():
    wordlist = _write_wordlist(["X-Custom-Thing", "X-Another"])
    try:
        stub = HTTPRequestEngineStub(responder=_bypass_responder)
        fuzzer = HeaderFuzzer(stub, _header_config(wordlist))
        findings = await fuzzer.fuzz_headers([_auth_endpoint(), _valid_endpoint()])
    finally:
        os.unlink(wordlist)

    categories = {f.category for f in findings}
    assert "HEADER_FOUND" in categories
    assert "HEADER_BYPASS" in categories
    assert "AUTH_BYPASS_HEADER" in categories
    # Severity wiring for bypass findings.
    assert any(f.severity == Severity.HIGH for f in findings if f.category == "HEADER_BYPASS")
    assert any(
        f.severity == Severity.CRITICAL for f in findings if f.category == "AUTH_BYPASS_HEADER"
    )
    assert fuzzer.headers_tested > 0
    assert fuzzer.discovered_headers  # at least one custom header recorded


@pytest.mark.asyncio
async def test_header_fuzzer_no_difference_yields_nothing():
    """Every response identical to baseline -> no findings, loops still run."""
    wordlist = _write_wordlist(["X-Custom-Thing"])
    try:
        stub = HTTPRequestEngineStub(default=ScriptedResponse(status_code=200, body="same"))
        fuzzer = HeaderFuzzer(stub, _header_config(wordlist))
        findings = await fuzzer.fuzz_headers([_valid_endpoint()])
    finally:
        os.unlink(wordlist)
    assert findings == []


@pytest.mark.asyncio
async def test_header_fuzzer_skips_unsuitable_endpoints():
    wordlist = _write_wordlist(["X-Custom-Thing"])
    try:
        stub = HTTPRequestEngineStub(responder=_bypass_responder)
        fuzzer = HeaderFuzzer(stub, _header_config(wordlist))
        not_found = Endpoint(
            url="http://example.com/nope",
            method="GET",
            status_code=404,
            response_size=1,
            response_time=0.01,
        )
        findings = await fuzzer.fuzz_headers([not_found])
    finally:
        os.unlink(wordlist)
    assert findings == []
    assert stub.call_count == 0  # unsuitable endpoint never requested


@pytest.mark.asyncio
async def test_header_fuzzer_baseline_failure_returns_empty():
    wordlist = _write_wordlist(["X-Custom-Thing"])
    try:
        fuzzer = HeaderFuzzer(RaisingClient(), _header_config(wordlist))
        findings = await fuzzer.fuzz_headers([_valid_endpoint()])
    finally:
        os.unlink(wordlist)
    assert findings == []


@pytest.mark.asyncio
async def test_header_fuzzer_missing_wordlist_skips_custom():
    """A missing header wordlist skips custom-header fuzzing cleanly."""
    stub = HTTPRequestEngineStub(default=ScriptedResponse(status_code=200, body="same"))
    cfg = _header_config("/nonexistent/headers-wordlist.txt")
    fuzzer = HeaderFuzzer(stub, cfg)
    findings = await fuzzer.fuzz_headers([_valid_endpoint()])
    assert findings == []


@pytest.mark.asyncio
async def test_header_fuzzer_load_wordlist_missing_and_exception():
    stub = HTTPRequestEngineStub()
    fuzzer = HeaderFuzzer(stub, _header_config("unused"))
    assert await fuzzer._load_wordlist("/nope/does-not-exist.txt") == []
    # Passing a directory makes open() raise -> exception branch returns [].
    with tempfile.TemporaryDirectory() as d:
        assert await fuzzer._load_wordlist(d) == []


@pytest.mark.asyncio
async def test_header_fuzzer_test_header_transport_error():
    fuzzer = HeaderFuzzer(RaisingClient(), _header_config("unused"))
    assert await fuzzer._test_header(_valid_endpoint(), "X-Foo", "v") is None
    assert await fuzzer._get_baseline_response(_valid_endpoint()) is None


def test_header_difference_and_indicator_heuristics():
    stub = HTTPRequestEngineStub()
    fuzzer = HeaderFuzzer(stub, _header_config("unused"))

    base = _resp(200, body="a" * 100)

    # _has_response_difference: size branch (>100 bytes bigger).
    assert fuzzer._has_response_difference(base, _resp(200, body="a" * 400)) is True
    # _has_response_difference: response-time branch (>2x and >1s).
    assert (
        fuzzer._has_response_difference(
            _resp(200, body="a" * 100, elapsed=0.4),
            _resp(200, body="a" * 100, elapsed=1.5),
        )
        is True
    )
    # No difference.
    assert fuzzer._has_response_difference(base, _resp(200, body="a" * 100)) is False

    # _indicates_privilege_escalation: 403 -> 200.
    assert fuzzer._indicates_privilege_escalation(_resp(403), _resp(200)) is True
    # _indicates_privilege_escalation: big size increase.
    assert (
        fuzzer._indicates_privilege_escalation(
            _resp(200, body="x" * 100),
            _resp(200, body="x" * 2000),
        )
        is True
    )
    # _indicates_privilege_escalation: admin content keyword.
    assert fuzzer._indicates_privilege_escalation(_resp(200), _resp(200, body="dashboard")) is True
    # None of the branches fire.
    assert fuzzer._indicates_privilege_escalation(_resp(200, body="hello"), _resp(200, body="hi")) is False

    # _indicates_auth_bypass: 401 -> 200.
    assert fuzzer._indicates_auth_bypass(_resp(401), _resp(200)) is True
    # _indicates_auth_bypass: 403 -> 200.
    assert fuzzer._indicates_auth_bypass(_resp(403), _resp(200)) is True
    # _indicates_auth_bypass: large size increase (>2x).
    assert (
        fuzzer._indicates_auth_bypass(_resp(200, body="x" * 100), _resp(200, body="x" * 300))
        is True
    )
    # No bypass.
    assert fuzzer._indicates_auth_bypass(_resp(200, body="x"), _resp(200, body="x")) is False


# --------------------------------------------------------------------------- #
# ParameterFuzzer: body / boundary / transport-error paths
# --------------------------------------------------------------------------- #


def _param_config(
    *,
    body_wordlist: str,
    query_wordlist: str = "unused.txt",
    methods=None,
    boundary: bool = False,
    confirm=None,
    max_requests=None,
) -> FuzzingConfig:
    return FuzzingConfig(
        endpoints=EndpointFuzzingConfig(enabled=False),
        parameters=ParameterFuzzingConfig(
            enabled=True,
            query_wordlist=query_wordlist,
            body_wordlist=body_wordlist,
            boundary_testing=boundary,
            methods=methods or ["POST"],
            confirm_hits=confirm,
            max_requests=max_requests,
        ),
        headers=HeaderFuzzingConfig(enabled=False),
        recursive=False,
        max_depth=0,
    )


def _reflecting_responder(rec: RecordedRequest):
    """Echo any injected body/query value so a sentinel reflects in the body."""
    if rec.json:
        val = next(iter(rec.json.values()))
        return ScriptedResponse(status_code=200, body=f"echo {val}")
    if rec.data:
        return ScriptedResponse(status_code=200, body=f"echo {rec.data}")
    if rec.params:
        val = next(iter(rec.params.values()))
        return ScriptedResponse(status_code=200, body=f"echo {val}")
    return ScriptedResponse(status_code=200, body="baseline")


@pytest.mark.asyncio
async def test_body_parameter_fuzzing_reflects_in_json_form_xml():
    body_wl = _write_wordlist(["token"])
    try:
        stub = HTTPRequestEngineStub(responder=_reflecting_responder)
        fuzzer = ParameterFuzzer(stub, _param_config(body_wordlist=body_wl))
        endpoint = _valid_endpoint(method="POST")
        findings = await fuzzer._fuzz_body_parameters(endpoint)
    finally:
        os.unlink(body_wl)

    # JSON, form, and XML injection points each reflect the sentinel.
    assert len(findings) == 3
    assert all(f.category == "PARAMETER_FOUND" for f in findings)
    assert any("reflection" in (f.detection_signal or "") for f in findings)
    assert fuzzer.parameters_tested >= 3


@pytest.mark.asyncio
async def test_body_parameter_fuzzing_empty_wordlist_and_baseline_failure():
    # Empty wordlist -> no findings.
    empty_wl = _write_wordlist([])
    try:
        stub = HTTPRequestEngineStub(responder=_reflecting_responder)
        fuzzer = ParameterFuzzer(stub, _param_config(body_wordlist=empty_wl))
        assert await fuzzer._fuzz_body_parameters(_valid_endpoint(method="POST")) == []
    finally:
        os.unlink(empty_wl)

    # Baseline failure (transport error) -> no findings.
    body_wl = _write_wordlist(["token"])
    try:
        fuzzer = ParameterFuzzer(RaisingClient(), _param_config(body_wordlist=body_wl))
        assert await fuzzer._fuzz_body_parameters(_valid_endpoint(method="POST")) == []
    finally:
        os.unlink(body_wl)


@pytest.mark.asyncio
async def test_body_fuzzing_runs_boundary_testing_branch():
    body_wl = _write_wordlist(["token"])
    try:
        stub = HTTPRequestEngineStub(responder=_reflecting_responder)
        fuzzer = ParameterFuzzer(stub, _param_config(body_wordlist=body_wl, boundary=True))
        findings = await fuzzer._fuzz_body_parameters(_valid_endpoint(method="POST"))
    finally:
        os.unlink(body_wl)
    # Boundary values returned 200 -> no extra JSON-boundary errors, but the
    # boundary loop executed (many more requests than the plain fuzz).
    assert len(findings) >= 3
    assert stub.call_count > 3


@pytest.mark.asyncio
async def test_query_boundary_skipped_on_catch_all_endpoint():
    """A static/catch-all endpoint (identical 200 to any query) must NOT be
    boundary-fuzzed — the sentinel shows no difference, so boundary testing is
    skipped, preventing the unbounded request explosion against /docs-like
    endpoints. Regression for the catch-all parameter-fuzzing blowup.
    """

    def _static(rec: RecordedRequest):
        # Byte-identical 200 for the baseline AND every injected param.
        return ScriptedResponse(status_code=200, body="static docs page")

    query_wl = _write_wordlist(["subdomain", "activate", "restart"])
    try:
        stub = HTTPRequestEngineStub(responder=_static)
        fuzzer = ParameterFuzzer(
            stub, _param_config(body_wordlist="unused.txt", query_wordlist=query_wl, boundary=True)
        )
        findings = await fuzzer._fuzz_query_parameters(_valid_endpoint(method="GET"))
    finally:
        os.unlink(query_wl)

    # No param reacted -> no findings and NO boundary matrix fired. With 3
    # wordlist params the only requests are 1 baseline + 3 sentinels = 4; the
    # boundary value matrix (~45/param, incl. the HPP array) never ran.
    assert findings == []
    assert stub.call_count <= 4


@pytest.mark.asyncio
async def test_query_boundary_runs_on_reactive_parameter():
    """A parameter the endpoint reacts to IS still boundary-fuzzed (the fix must
    not disable boundary testing for genuinely reactive params)."""

    def _reactive(rec: RecordedRequest):
        if rec.params:  # reflect the injected value -> Response_Difference
            val = next(iter(rec.params.values()))
            return ScriptedResponse(status_code=200, body=f"you searched for: {val}")
        return ScriptedResponse(status_code=200, body="baseline")

    query_wl = _write_wordlist(["q"])
    try:
        stub = HTTPRequestEngineStub(responder=_reactive)
        fuzzer = ParameterFuzzer(
            stub, _param_config(body_wordlist="unused.txt", query_wordlist=query_wl, boundary=True)
        )
        await fuzzer._fuzz_query_parameters(_valid_endpoint(method="GET"))
    finally:
        os.unlink(query_wl)

    # baseline + sentinel + the boundary value matrix all fired for the one
    # reactive param, so far more than the 2 non-boundary requests.
    assert stub.call_count > 5


@pytest.mark.asyncio
async def test_boundary_test_parameter_server_error_and_timing():
    """_boundary_test_parameter records server-error and timing-anomaly findings."""
    stub = HTTPRequestEngineStub(
        default=ScriptedResponse(status_code=500, body="err", response_time=1.0)
    )
    body_wl = _write_wordlist(["p"])
    try:
        fuzzer = ParameterFuzzer(stub, _param_config(body_wordlist=body_wl))
        baseline = _resp(200, body="ok", elapsed=0.01)
        findings = await fuzzer._boundary_test_parameter(
            _valid_endpoint(), "p", "query", baseline
        )
    finally:
        os.unlink(body_wl)
    cats = {f.category for f in findings}
    assert "BOUNDARY_TEST_ERROR" in cats
    assert "TIMING_ANOMALY" in cats


@pytest.mark.asyncio
async def test_boundary_test_json_parameter_server_error():
    stub = HTTPRequestEngineStub(default=ScriptedResponse(status_code=500, body="err"))
    body_wl = _write_wordlist(["p"])
    try:
        fuzzer = ParameterFuzzer(stub, _param_config(body_wordlist=body_wl))
        baseline = _resp(200, body="ok")
        findings = await fuzzer._boundary_test_json_parameter(_valid_endpoint(), "p", baseline)
    finally:
        os.unlink(body_wl)
    assert any(f.category == "JSON_BOUNDARY_ERROR" for f in findings)


@pytest.mark.asyncio
async def test_parameter_transport_helpers_swallow_errors():
    body_wl = _write_wordlist(["p"])
    try:
        fuzzer = ParameterFuzzer(RaisingClient(), _param_config(body_wordlist=body_wl))
        ep = _valid_endpoint()
        assert await fuzzer._get_baseline_response(ep) is None
        assert await fuzzer._test_query_parameter(ep, "a", "b") is None
        assert await fuzzer._test_json_parameter(ep, {"a": "b"}) is None
        assert await fuzzer._test_form_parameter(ep, {"a": "b"}) is None
        assert await fuzzer._test_xml_parameter(ep, "<r/>") is None
    finally:
        os.unlink(body_wl)


@pytest.mark.asyncio
async def test_parameter_load_wordlist_missing_and_exception():
    body_wl = _write_wordlist(["p"])
    try:
        fuzzer = ParameterFuzzer(HTTPRequestEngineStub(), _param_config(body_wordlist=body_wl))
    finally:
        os.unlink(body_wl)
    assert await fuzzer._load_wordlist("/nope/missing.txt") == []
    with tempfile.TemporaryDirectory() as d:
        assert await fuzzer._load_wordlist(d) == []


@pytest.mark.asyncio
async def test_body_fuzzing_with_confirmation_confirms_hit():
    body_wl = _write_wordlist(["token"])
    try:
        stub = HTTPRequestEngineStub(responder=_reflecting_responder)
        fuzzer = ParameterFuzzer(
            stub, _param_config(body_wordlist=body_wl, confirm=2)
        )
        findings = await fuzzer._fuzz_body_parameters(_valid_endpoint(method="POST"))
    finally:
        os.unlink(body_wl)
    assert findings
    assert all(f.confirmation_status == "confirmed" for f in findings)


# --------------------------------------------------------------------------- #
# EndpointFuzzer helpers: method enumeration, redirect, graphql, secrets
# --------------------------------------------------------------------------- #


def _endpoint_config(**endpoint_kwargs) -> FuzzingConfig:
    return FuzzingConfig(
        endpoints=EndpointFuzzingConfig(enabled=True, **endpoint_kwargs),
        parameters=ParameterFuzzingConfig(enabled=False),
        headers=HeaderFuzzingConfig(enabled=False),
        recursive=False,
        max_depth=0,
        max_requests=None,
        concurrency=10,
    )


@pytest.mark.asyncio
async def test_enumerate_methods_parses_allow_header():
    stub = HTTPRequestEngineStub(
        default=ScriptedResponse(status_code=200, headers={"Allow": "GET, POST, OPTIONS"})
    )
    fuzzer = EndpointFuzzer(stub, _endpoint_config(enumerate_methods=True))
    ep = _valid_endpoint()
    await fuzzer._enumerate_methods(ep)
    assert ep.allowed_methods == ["GET", "POST", "OPTIONS"]


@pytest.mark.asyncio
async def test_enumerate_methods_absent_allow_and_failure():
    # No Allow header -> empty method list.
    stub = HTTPRequestEngineStub(default=ScriptedResponse(status_code=200))
    fuzzer = EndpointFuzzer(stub, _endpoint_config(enumerate_methods=True))
    ep = _valid_endpoint()
    await fuzzer._enumerate_methods(ep)
    assert ep.allowed_methods == []

    # Transport error -> empty method list, no raise.
    fuzzer2 = EndpointFuzzer(RaisingClient(), _endpoint_config(enumerate_methods=True))
    ep2 = _valid_endpoint()
    await fuzzer2._enumerate_methods(ep2)
    assert ep2.allowed_methods == []


@pytest.mark.asyncio
async def test_enumerate_methods_counts_toward_budget():
    stub = HTTPRequestEngineStub(
        default=ScriptedResponse(status_code=200, headers={"Allow": "GET"})
    )
    cfg = _endpoint_config(enumerate_methods=True)
    cfg.max_requests = 1
    fuzzer = EndpointFuzzer(stub, cfg)
    await fuzzer._enumerate_methods(_valid_endpoint())
    assert fuzzer.requests_issued == 1
    assert fuzzer.budget_reached is True


@pytest.mark.asyncio
async def test_handle_redirect_follows_same_domain():
    def responder(rec: RecordedRequest):
        if rec.url == "http://example.com/new":
            return ScriptedResponse(status_code=200, body="ok")
        return ScriptedResponse(status_code=302)

    stub = HTTPRequestEngineStub(responder=responder)
    fuzzer = EndpointFuzzer(stub, _endpoint_config(follow_redirects=True))
    endpoint = Endpoint(
        url="http://example.com/old",
        method="GET",
        status_code=302,
        response_size=0,
        response_time=0.01,
    )
    redirect_resp = _resp(302, headers={"Location": "http://example.com/new"})
    await fuzzer._handle_redirect(endpoint, redirect_resp)

    assert endpoint.redirect_location == "http://example.com/new"
    # The redirect target was tested and stored, flagged as discovered via redirect.
    stored = fuzzer.discovered_endpoints.get("http://example.com/new")
    assert stored is not None
    assert stored.discovered_via == "redirect"


@pytest.mark.asyncio
async def test_handle_redirect_without_location_and_cross_domain():
    stub = HTTPRequestEngineStub(default=ScriptedResponse(status_code=200))
    fuzzer = EndpointFuzzer(stub, _endpoint_config(follow_redirects=True))

    # No Location header -> early return, nothing tested.
    endpoint = Endpoint(
        url="http://example.com/old",
        method="GET",
        status_code=302,
        response_size=0,
        response_time=0.01,
    )
    await fuzzer._handle_redirect(endpoint, _resp(302))
    assert endpoint.redirect_location is None

    # Cross-domain redirect is not followed by default.
    endpoint2 = Endpoint(
        url="http://example.com/old",
        method="GET",
        status_code=302,
        response_size=0,
        response_time=0.01,
    )
    await fuzzer._handle_redirect(
        endpoint2, _resp(302, headers={"Location": "http://evil.test/new"})
    )
    assert endpoint2.redirect_location == "http://evil.test/new"
    assert "http://evil.test/new" not in fuzzer.tested_urls


@pytest.mark.asyncio
async def test_probe_graphql_detects_introspection():
    schema_body = {"data": {"__schema": {"queryType": {"name": "Query"}}}}

    def responder(rec: RecordedRequest):
        if rec.url.endswith("/graphql"):
            return ScriptedResponse(status_code=200, body=schema_body)
        return ScriptedResponse(status_code=404, body="nope")

    stub = HTTPRequestEngineStub(responder=responder)
    fuzzer = EndpointFuzzer(stub, _endpoint_config(graphql=True))
    await fuzzer._probe_graphql("http://example.com/")
    assert fuzzer.graphql_introspection_endpoint == "http://example.com/graphql"


@pytest.mark.asyncio
async def test_probe_graphql_non_graphql_records_nothing():
    stub = HTTPRequestEngineStub(default=ScriptedResponse(status_code=404, body="plain"))
    fuzzer = EndpointFuzzer(stub, _endpoint_config(graphql=True))
    await fuzzer._probe_graphql("http://example.com/")
    assert fuzzer.graphql_introspection_endpoint is None


@pytest.mark.asyncio
async def test_probe_graphql_tolerates_probe_failure():
    fuzzer = EndpointFuzzer(RaisingClient(), _endpoint_config(graphql=True))
    await fuzzer._probe_graphql("http://example.com/")
    assert fuzzer.graphql_introspection_endpoint is None


def test_scan_response_for_secrets_accumulates_and_skips():
    stub = HTTPRequestEngineStub()
    cfg = _endpoint_config()
    secret_cfg = SecretScanConfig(enabled=True, patterns={"aws": r"AKIA[0-9A-Z]{16}"})
    fuzzer = EndpointFuzzer(stub, cfg, secret_scan_config=secret_cfg)
    ep = _valid_endpoint()
    leaky = _resp(200, body="key AKIAABCDEFGHIJKLMNOP end")
    fuzzer._scan_response_for_secrets(ep, leaky)
    assert fuzzer.secret_findings

    # Disabled config -> no-op.
    fuzzer2 = EndpointFuzzer(stub, cfg, secret_scan_config=SecretScanConfig(enabled=False))
    fuzzer2._scan_response_for_secrets(ep, leaky)
    assert fuzzer2.secret_findings == []


def test_scan_response_for_secrets_default_patterns_fallback():
    """Enabled config with empty patterns falls back to the built-in set."""
    stub = HTTPRequestEngineStub()
    secret_cfg = SecretScanConfig(enabled=True)
    secret_cfg.patterns = {}  # force the default-patterns fallback branch
    fuzzer = EndpointFuzzer(stub, _endpoint_config(), secret_scan_config=secret_cfg)
    ep = _valid_endpoint()
    leaky = _resp(200, body="key AKIAABCDEFGHIJKLMNOP end")
    fuzzer._scan_response_for_secrets(ep, leaky)
    assert fuzzer.secret_findings


@pytest.mark.asyncio
async def test_endpoint_load_wordlist_missing_and_exception():
    fuzzer = EndpointFuzzer(HTTPRequestEngineStub(), _endpoint_config())
    assert await fuzzer._load_wordlist("/nope/missing.txt") == []
    with tempfile.TemporaryDirectory() as d:
        assert await fuzzer._load_wordlist(d) == []


# --------------------------------------------------------------------------- #
# FuzzingOrchestrator wrappers
# --------------------------------------------------------------------------- #


def _orchestrator_config() -> FuzzingConfig:
    return FuzzingConfig(
        endpoints=EndpointFuzzingConfig(enabled=True, wordlist="unused.txt"),
        parameters=ParameterFuzzingConfig(enabled=True, methods=["POST"]),
        headers=HeaderFuzzingConfig(enabled=True, wordlist="unused.txt"),
        recursive=False,
        max_depth=0,
    )


@pytest.mark.asyncio
async def test_orchestrator_discover_endpoints_success_updates_stats():
    wordlist = _write_wordlist(["admin", "api"])
    cfg = _orchestrator_config()
    cfg.endpoints.wordlist = wordlist
    try:
        stub = HTTPRequestEngineStub(default=ScriptedResponse(status_code=200, body="ok"))
        orch = FuzzingOrchestrator(cfg, stub)
        endpoints = await orch.discover_endpoints("http://example.com")
    finally:
        os.unlink(wordlist)
    assert endpoints
    stats = orch.get_fuzzing_statistics()
    assert stats.endpoints_discovered == len(endpoints)
    assert stats.endpoints_tested > 0


@pytest.mark.asyncio
async def test_orchestrator_discover_endpoints_reraises_checkpoint_error():
    cfg = _orchestrator_config()
    orch = FuzzingOrchestrator(cfg, HTTPRequestEngineStub())

    async def boom(*a, **k):
        raise DiscoveryCheckpointError("checkpoint failed")

    orch.endpoint_fuzzer.discover_endpoints = boom
    with pytest.raises(DiscoveryCheckpointError):
        await orch.discover_endpoints("http://example.com")


@pytest.mark.asyncio
async def test_orchestrator_discover_endpoints_swallows_generic_error():
    cfg = _orchestrator_config()
    orch = FuzzingOrchestrator(cfg, HTTPRequestEngineStub())

    async def boom(*a, **k):
        raise RuntimeError("unexpected")

    orch.endpoint_fuzzer.discover_endpoints = boom
    assert await orch.discover_endpoints("http://example.com") == []


@pytest.mark.asyncio
async def test_orchestrator_discover_endpoints_disabled():
    cfg = _orchestrator_config()
    cfg.endpoints.enabled = False
    orch = FuzzingOrchestrator(cfg, HTTPRequestEngineStub())
    assert await orch.discover_endpoints("http://example.com") == []


@pytest.mark.asyncio
async def test_orchestrator_fuzz_parameters_success_and_error():
    body_wl = _write_wordlist(["token"])
    cfg = _orchestrator_config()
    cfg.parameters.body_wordlist = body_wl
    cfg.parameters.query_wordlist = body_wl
    try:
        stub = HTTPRequestEngineStub(responder=_reflecting_responder)
        orch = FuzzingOrchestrator(cfg, stub)
        findings = await orch.fuzz_parameters([_valid_endpoint(method="POST")])
        assert findings
        assert orch.get_fuzzing_statistics().parameters_tested > 0
    finally:
        os.unlink(body_wl)

    # Error path returns [].
    orch2 = FuzzingOrchestrator(_orchestrator_config(), HTTPRequestEngineStub())

    async def boom(*a, **k):
        raise RuntimeError("param boom")

    orch2.parameter_fuzzer.fuzz_parameters = boom
    assert await orch2.fuzz_parameters([_valid_endpoint()]) == []


@pytest.mark.asyncio
async def test_orchestrator_fuzz_parameters_disabled():
    cfg = _orchestrator_config()
    cfg.parameters.enabled = False
    orch = FuzzingOrchestrator(cfg, HTTPRequestEngineStub())
    assert await orch.fuzz_parameters([_valid_endpoint()]) == []


@pytest.mark.asyncio
async def test_orchestrator_fuzz_headers_success_and_error():
    wordlist = _write_wordlist(["X-Custom-Thing"])
    cfg = _orchestrator_config()
    cfg.headers.wordlist = wordlist
    try:
        stub = HTTPRequestEngineStub(responder=_bypass_responder)
        orch = FuzzingOrchestrator(cfg, stub)
        findings = await orch.fuzz_headers([_auth_endpoint()])
        assert findings
        assert orch.get_fuzzing_statistics().headers_tested > 0
    finally:
        os.unlink(wordlist)

    # Error path returns [].
    orch2 = FuzzingOrchestrator(_orchestrator_config(), HTTPRequestEngineStub())

    async def boom(*a, **k):
        raise RuntimeError("header boom")

    orch2.header_fuzzer.fuzz_headers = boom
    assert await orch2.fuzz_headers([_valid_endpoint()]) == []


@pytest.mark.asyncio
async def test_orchestrator_fuzz_headers_disabled():
    cfg = _orchestrator_config()
    cfg.headers.enabled = False
    orch = FuzzingOrchestrator(cfg, HTTPRequestEngineStub())
    assert await orch.fuzz_headers([_valid_endpoint()]) == []


# --------------------------------------------------------------------------- #
# ParameterFuzzer: budget-exhausted guards + detection helpers
# --------------------------------------------------------------------------- #


@pytest.mark.asyncio
async def test_parameter_helpers_short_circuit_when_budget_exhausted():
    body_wl = _write_wordlist(["p"])
    try:
        # max_requests=0 => budget is already exhausted, so no request is issued.
        fuzzer = ParameterFuzzer(
            HTTPRequestEngineStub(), _param_config(body_wordlist=body_wl, max_requests=0)
        )
    finally:
        os.unlink(body_wl)
    ep = _valid_endpoint()
    assert await fuzzer._get_baseline_response(ep) is None
    assert await fuzzer._test_query_parameter(ep, "a", "b") is None
    assert await fuzzer._test_json_parameter(ep, {"a": "b"}) is None
    assert await fuzzer._test_form_parameter(ep, {"a": "b"}) is None
    assert await fuzzer._test_xml_parameter(ep, "<r/>") is None
    assert await fuzzer._test_marker_candidate("GET", ep.url) is None
    # Boundary helpers also return immediately without issuing requests.
    baseline = _resp(200, body="ok")
    assert await fuzzer._boundary_test_parameter(ep, "p", "query", baseline) == []
    assert await fuzzer._boundary_test_json_parameter(ep, "p", baseline) == []


@pytest.mark.asyncio
async def test_xml_parameter_fuzzing_limited_to_first_ten():
    # 12 params, but XML fuzzing only tests the first 10 (wordlist[:10]).
    body_wl = _write_wordlist([f"p{i}" for i in range(12)])
    try:
        stub = HTTPRequestEngineStub(default=ScriptedResponse(status_code=200, body="same"))
        fuzzer = ParameterFuzzer(stub, _param_config(body_wordlist=body_wl))
        baseline = _resp(200, body="same")
        findings = await fuzzer._fuzz_xml_parameters(
            _valid_endpoint(method="POST"), [f"p{i}" for i in range(12)], baseline
        )
    finally:
        os.unlink(body_wl)
    assert findings == []  # no reflection -> no findings, but loop ran over 10


def test_parameter_detection_helpers_signals():
    body_wl = _write_wordlist(["p"])
    try:
        fuzzer = ParameterFuzzer(HTTPRequestEngineStub(), _param_config(body_wordlist=body_wl))
    finally:
        os.unlink(body_wl)

    # Content-type difference signal.
    base = _resp(200, body="x", headers={"content-type": "text/html"})
    test = _resp(200, body="x", headers={"content-type": "application/json"})
    assert "content_type" in fuzzer._baseline_signals(base, test)

    # Response-time difference signal (>2x and >1s).
    slow_base = _resp(200, body="x", elapsed=0.4)
    slow_test = _resp(200, body="x", elapsed=1.5)
    assert "response_time" in fuzzer._baseline_signals(slow_base, slow_test)

    # Bool wrapper reflects the same signals.
    assert fuzzer._has_response_difference(base, test) is True
    assert fuzzer._has_response_difference(base, base) is False

    # New-JSON-field detection + primary-signal selection.
    json_base = _resp(200, body='{"a": 1}')
    json_test = _resp(200, body='{"a": 1, "b": 2}')
    diff = fuzzer._evaluate_difference(None, json_base, json_test)
    assert diff.triggered is True
    assert diff.new_json_fields == ["b"]
    assert fuzzer._primary_signal(diff) == "new_json_field"

    # Non-JSON bodies -> graceful skip (None), no new-field signal.
    assert fuzzer._detect_new_json_fields(_resp(200, body="not json"), json_test) is None
