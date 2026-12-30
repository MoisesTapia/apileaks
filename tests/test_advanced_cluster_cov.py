"""Coverage-focused tests for the ADVANCED modules cluster.

These tests exercise the detection / fingerprinting / analysis branches of the
advanced modules using a FAKE async HTTP client that returns canned
``utils.http_client.Response`` objects. No real network or DNS access is
performed (subdomain DNS lookups are monkeypatched).

Modules targeted:
    - modules/advanced/advanced_discovery_engine.py
    - modules/advanced/intelligent_waf_system.py
    - modules/advanced/version_fuzzer.py
    - modules/advanced/framework_detector.py
    - modules/advanced/cors_analyzer.py
    - modules/advanced/subdomain_discovery.py
"""

import socket
from unittest.mock import AsyncMock, Mock, patch

import pytest

from modules.advanced.adaptive_throttling import RateLimitInfo, RateLimitType
from modules.advanced.advanced_discovery_engine import (
    AdvancedDiscoveryConfig,
    AdvancedDiscoveryEngine,
)
from modules.advanced.cors_analyzer import (
    CORSAnalysis,
    CORSAnalyzer,
    CORSAnalyzerConfig,
    CORSTestResult,
)
from modules.advanced.framework_detector import (
    Framework,
    FrameworkDetectionConfig,
    FrameworkDetector,
    FrameworkType,
)
from modules.advanced.intelligent_waf_system import (
    IntelligentWAFConfig,
    IntelligentWAFSystem,
)
from modules.advanced.security_headers_analyzer import SecurityHeadersConfig
from modules.advanced.subdomain_discovery import (
    SubdomainDiscovery,
    SubdomainDiscoveryConfig,
)
from modules.advanced.version_fuzzer import (
    APIVersion,
    VersionComparison,
    VersionFuzzer,
    VersionFuzzingConfig,
)
from modules.advanced.waf_detector import WAFDetectionResult, WAFType
from utils.http_client import Response


# ---------------------------------------------------------------------------
# Fake HTTP client + response helpers
# ---------------------------------------------------------------------------
def make_response(
    status_code: int = 200,
    headers: dict | None = None,
    text: str = "",
    url: str = "https://api.example.com",
    method: str = "GET",
    elapsed: float = 0.01,
) -> Response:
    """Build a canned ``utils.http_client.Response``."""
    body = text.encode("utf-8", errors="ignore")
    return Response(
        status_code=status_code,
        headers=headers or {},
        content=body,
        text=text,
        url=url,
        elapsed=elapsed,
        request_method=method,
    )


class FakeHTTPClient:
    """Minimal async HTTP client stand-in.

    ``handler`` is an optional callable ``(method, url, kwargs) -> Response``;
    it may also raise to simulate transport errors. When it returns ``None`` or
    is absent, ``default`` is returned.
    """

    def __init__(self, handler=None, default: Response | None = None, health=True):
        self.handler = handler
        self.default = default if default is not None else make_response()
        self.calls: list[tuple] = []
        self._health = health

    async def request(self, method, url, **kwargs):
        self.calls.append((method, url, kwargs))
        if self.handler is not None:
            resp = self.handler(method, url, kwargs)
            if resp is not None:
                return resp
        return self.default

    async def health_check(self):
        if isinstance(self._health, Exception):
            raise self._health
        return self._health

    async def close(self):
        return None


# ===========================================================================
# subdomain_discovery.py
# ===========================================================================
@pytest.mark.asyncio
async def test_subdomain_discovery_disabled():
    config = SubdomainDiscoveryConfig(enabled=False)
    sd = SubdomainDiscovery(config, FakeHTTPClient())
    assert await sd.discover_subdomains("example.com") == []


@pytest.mark.asyncio
async def test_subdomain_discovery_dns_success_and_http_accessible():
    config = SubdomainDiscoveryConfig(
        wordlist=["api", "dev"], dns_resolution=True, max_concurrent=2
    )
    client = FakeHTTPClient(default=make_response(status_code=200))
    sd = SubdomainDiscovery(config, client)

    with patch.object(socket, "gethostbyname", return_value="203.0.113.5"):
        # URL input with scheme + port exercises the URL/port parsing branch.
        results = await sd.discover_subdomains("https://example.com:8443")

    assert len(results) == 2
    assert all(r.is_accessible for r in results)
    assert all(r.ip_address == "203.0.113.5" for r in results)
    assert set(sd.get_accessible_subdomains()) == {"api.example.com", "dev.example.com"}
    assert len(sd.get_discovery_results()) == 2


@pytest.mark.asyncio
async def test_subdomain_discovery_dns_failure():
    config = SubdomainDiscoveryConfig(wordlist=["api"], dns_resolution=True)
    sd = SubdomainDiscovery(config, FakeHTTPClient())

    with patch.object(socket, "gethostbyname", side_effect=socket.gaierror):
        results = await sd.discover_subdomains("example.com")

    assert len(results) == 1
    assert results[0].is_accessible is False
    assert results[0].error == "DNS resolution failed"


@pytest.mark.asyncio
async def test_subdomain_discovery_http_connection_failed():
    config = SubdomainDiscoveryConfig(wordlist=["api"], dns_resolution=False)

    def handler(method, url, kwargs):
        raise ConnectionError("boom")

    sd = SubdomainDiscovery(config, FakeHTTPClient(handler=handler))
    results = await sd.discover_subdomains("example.com")

    assert len(results) == 1
    assert results[0].is_accessible is False
    assert results[0].error == "HTTP connection failed"


@pytest.mark.asyncio
async def test_subdomain_discovery_outer_exception_branch():
    # A non-gaierror exception from DNS resolution propagates to the outer
    # try/except in _test_subdomain, setting a "Test failed" error.
    config = SubdomainDiscoveryConfig(wordlist=["api"], dns_resolution=True)
    sd = SubdomainDiscovery(config, FakeHTTPClient())

    with patch.object(socket, "gethostbyname", side_effect=RuntimeError("explode")):
        results = await sd.discover_subdomains("example.com")

    assert len(results) == 1
    assert results[0].error.startswith("Test failed:")


def test_subdomain_generate_findings_and_statistics():
    config = SubdomainDiscoveryConfig()
    sd = SubdomainDiscovery(config, FakeHTTPClient())

    # No accessible subdomains => no findings.
    assert sd.generate_findings() == []

    # Seed accessible subdomains (>5 to exercise the "and N more" branch and
    # sensitive-subdomain detection).
    sd.accessible_subdomains = [
        "api.example.com",
        "dev.example.com",
        "staging.example.com",
        "www.example.com",
        "portal.example.com",
        "admin.example.com",
    ]
    from modules.advanced.subdomain_discovery import SubdomainResult

    sd.discovered_subdomains = [
        SubdomainResult(subdomain="api.example.com", ip_address="1.1.1.1", response_time=0.2),
        SubdomainResult(subdomain="dev.example.com", ip_address="1.1.1.2", response_time=0.4),
    ]

    findings = sd.generate_findings()
    categories = {f.category for f in findings}
    assert "SUBDOMAIN_DISCOVERY" in categories
    assert "SENSITIVE_SUBDOMAIN_EXPOSURE" in categories

    stats = sd.get_statistics()
    assert stats["accessible_found"] == 6
    assert stats["dns_resolved"] == 2
    assert stats["average_response_time"] > 0


# ===========================================================================
# cors_analyzer.py
# ===========================================================================
@pytest.mark.asyncio
async def test_cors_disabled():
    cfg = CORSAnalyzerConfig(enabled=False)
    analyzer = CORSAnalyzer(cfg, FakeHTTPClient())
    assert await analyzer.analyze_cors_policy(["https://a.com"]) == {}


@pytest.mark.asyncio
async def test_cors_analyze_wildcard_credentials_and_statistics():
    cfg = CORSAnalyzerConfig(
        test_origins=["https://evil.com"], test_methods=["GET", "DELETE"], max_concurrent=2
    )

    def handler(method, url, kwargs):
        return make_response(
            status_code=200,
            headers={
                "Access-Control-Allow-Origin": "*",
                "Access-Control-Allow-Methods": "GET, POST, DELETE",
                "Access-Control-Allow-Credentials": "true",
                "Access-Control-Allow-Headers": "Content-Type, Authorization",
                "Access-Control-Max-Age": "600",
            },
            method="OPTIONS",
        )

    analyzer = CORSAnalyzer(cfg, FakeHTTPClient(handler=handler))
    results = await analyzer.analyze_cors_policy(["https://api.example.com"])

    analysis = results["https://api.example.com"]
    assert analysis.wildcard_origin is True
    assert analysis.credentials_allowed is True
    assert analysis.security_risk == "CRITICAL"
    assert "DELETE" in analysis.dangerous_methods

    stats = analyzer.get_statistics()
    assert stats["total_endpoints_analyzed"] == 1
    assert stats["wildcard_origin_endpoints"] == 1
    assert stats["high_risk_endpoints"] == 1
    assert analyzer.get_analysis_results()


@pytest.mark.asyncio
async def test_cors_reflected_origin_with_credentials_is_critical():
    """A server reflecting an attacker Origin + credentials is CRITICAL.

    Regression: this genuinely exploitable misconfiguration (reflected arbitrary
    Origin with Access-Control-Allow-Credentials: true) was only reported as a
    HIGH "suspicious origins" finding that ignored credentials. It now emits a
    dedicated CRITICAL CORS_REFLECTED_ORIGIN_WITH_CREDENTIALS finding.
    """
    cfg = CORSAnalyzerConfig(test_origins=["https://evil.com"], test_methods=["GET"])

    def handler(method, url, kwargs):
        # Reflect whatever Origin the probe sent, and allow credentials.
        origin = kwargs.get("headers", {}).get("Origin", "")
        return make_response(
            status_code=200,
            headers={
                "Access-Control-Allow-Origin": origin,  # reflected, not "*"
                "Access-Control-Allow-Credentials": "true",
            },
            method="OPTIONS",
        )

    analyzer = CORSAnalyzer(cfg, FakeHTTPClient(handler=handler))
    await analyzer.analyze_cors_policy(["https://api.example.com"])
    findings = analyzer.generate_findings()

    reflected = [f for f in findings if f.category == "CORS_REFLECTED_ORIGIN_WITH_CREDENTIALS"]
    assert reflected, [f.category for f in findings]
    assert reflected[0].severity.value == "CRITICAL"
    assert "evil.com" in reflected[0].evidence


@pytest.mark.asyncio
async def test_cors_endpoint_analysis_exception_creates_empty():
    cfg = CORSAnalyzerConfig(test_origins=["https://evil.com"], test_methods=["GET"])
    analyzer = CORSAnalyzer(cfg, FakeHTTPClient())

    with patch.object(
        analyzer, "_analyze_endpoint_cors", new=AsyncMock(side_effect=RuntimeError("nope"))
    ):
        results = await analyzer.analyze_cors_policy(["https://api.example.com"])

    # Failed endpoint gets an empty analysis object.
    assert isinstance(results["https://api.example.com"], CORSAnalysis)
    assert results["https://api.example.com"].security_risk == "LOW"


@pytest.mark.asyncio
async def test_cors_test_request_sets_error_on_transport_failure():
    cfg = CORSAnalyzerConfig(test_origins=["https://evil.com"], test_methods=["GET"])

    def handler(method, url, kwargs):
        raise TimeoutError("slow")

    analyzer = CORSAnalyzer(cfg, FakeHTTPClient(handler=handler))
    results = await analyzer.analyze_cors_policy(["https://api.example.com"])
    analysis = results["https://api.example.com"]
    assert analysis.test_results
    assert analysis.test_results[0].error is not None


def test_cors_is_request_allowed_branches():
    cfg = CORSAnalyzerConfig()
    analyzer = CORSAnalyzer(cfg, FakeHTTPClient())

    # No ACAO header -> not allowed.
    r = CORSTestResult(origin="https://x.com", method="GET", endpoint="e")
    assert analyzer._is_cors_request_allowed(r, "https://x.com", "GET") is False

    # Wildcard + method listed.
    r = CORSTestResult(
        origin="https://x.com",
        method="GET",
        endpoint="e",
        access_control_allow_origin="*",
        access_control_allow_methods="GET, POST",
    )
    assert analyzer._is_cors_request_allowed(r, "https://x.com", "GET") is True

    # Exact origin match, no methods header -> basic method default allowed.
    r = CORSTestResult(
        origin="https://x.com",
        method="POST",
        endpoint="e",
        access_control_allow_origin="https://x.com",
    )
    assert analyzer._is_cors_request_allowed(r, "https://x.com", "POST") is True

    # Origin mismatch -> not allowed.
    r = CORSTestResult(
        origin="https://x.com",
        method="GET",
        endpoint="e",
        access_control_allow_origin="https://other.com",
        access_control_allow_methods="GET",
    )
    assert analyzer._is_cors_request_allowed(r, "https://x.com", "GET") is False


def test_cors_analyze_security_risk_levels():
    cfg = CORSAnalyzerConfig()
    analyzer = CORSAnalyzer(cfg, FakeHTTPClient())

    # Wildcard + dangerous method, no credentials -> HIGH.
    analysis = CORSAnalysis()
    analysis.test_results = [
        CORSTestResult(
            origin="*",
            method="DELETE",
            endpoint="e",
            access_control_allow_origin="*",
            access_control_allow_methods="GET, DELETE",
            access_control_allow_headers="Content-Type",
        )
    ]
    analyzer._analyze_cors_security(analysis)
    assert analysis.wildcard_origin is True
    assert analysis.security_risk == "HIGH"

    # Dangerous method only (no wildcard) -> MEDIUM.
    analysis2 = CORSAnalysis()
    analysis2.test_results = [
        CORSTestResult(
            origin="https://x.com",
            method="PUT",
            endpoint="e",
            access_control_allow_origin="https://x.com",
            access_control_allow_methods="PUT",
        )
    ]
    analyzer._analyze_cors_security(analysis2)
    assert analysis2.security_risk == "MEDIUM"

    # Neither -> LOW.
    analysis3 = CORSAnalysis()
    analysis3.test_results = [
        CORSTestResult(
            origin="https://x.com",
            method="GET",
            endpoint="e",
            access_control_allow_origin="https://x.com",
            access_control_allow_methods="GET",
        )
    ]
    analyzer._analyze_cors_security(analysis3)
    assert analysis3.security_risk == "LOW"


def test_cors_generate_findings_all_categories():
    cfg = CORSAnalyzerConfig()
    analyzer = CORSAnalyzer(cfg, FakeHTTPClient())

    # Endpoint 1: wildcard + credentials + dangerous methods (CRITICAL path).
    a1 = CORSAnalysis(
        wildcard_origin=True,
        credentials_allowed=True,
        dangerous_methods=["DELETE"],
        allowed_origins={"*"},
        allowed_methods={"GET", "DELETE"},
    )
    # Endpoint 2: wildcard only, no dangerous methods (MEDIUM path).
    a2 = CORSAnalysis(
        wildcard_origin=True,
        credentials_allowed=False,
        dangerous_methods=[],
        allowed_origins={"*"},
        allowed_methods={"GET"},
    )
    # Endpoint 3: suspicious origins + dangerous methods, not wildcard.
    a3 = CORSAnalysis(
        wildcard_origin=False,
        dangerous_methods=["PUT"],
        allowed_origins={"https://evil.com"},
        allowed_methods={"PUT"},
    )
    # Endpoint 4: wildcard + dangerous methods, no credentials (HIGH path).
    a4 = CORSAnalysis(
        wildcard_origin=True,
        credentials_allowed=False,
        dangerous_methods=["PATCH"],
        allowed_origins={"*"},
        allowed_methods={"PATCH"},
    )
    analyzer.analysis_results = {"e1": a1, "e2": a2, "e3": a3, "e4": a4}

    findings = analyzer.generate_findings()
    cats = {f.category for f in findings}
    assert "CORS_WILDCARD_WITH_CREDENTIALS" in cats
    assert "CORS_WILDCARD_ORIGIN" in cats
    assert "CORS_DANGEROUS_METHODS" in cats
    assert "CORS_SUSPICIOUS_ORIGINS" in cats


# ===========================================================================
# framework_detector.py
# ===========================================================================
def _fastapi_handler(method, url, kwargs):
    # Root/GET returns FastAPI-ish headers + an OpenAPI body; default endpoints
    # respond 200.
    return make_response(
        status_code=200,
        headers={"server": "uvicorn"},
        text='{"openapi": "3.0.0", "detail": "x"} /docs ValidationError pydantic',
    )


@pytest.mark.asyncio
async def test_framework_detect_disabled():
    cfg = FrameworkDetectionConfig(enabled=False)
    det = FrameworkDetector(cfg, FakeHTTPClient())
    assert await det.detect_framework("https://api.example.com") is None


@pytest.mark.asyncio
async def test_framework_detect_fastapi_positive():
    cfg = FrameworkDetectionConfig(max_error_requests=2)
    det = FrameworkDetector(cfg, FakeHTTPClient(handler=_fastapi_handler))

    fw = await det.detect_framework(
        "https://api.example.com", additional_endpoints=["https://api.example.com/extra"]
    )
    assert fw is not None
    assert fw.name == FrameworkType.FASTAPI
    assert fw.confidence > 0
    assert "headers" in fw.detection_method
    assert det.get_detected_frameworks()


@pytest.mark.asyncio
async def test_framework_detect_additional_endpoint_error_patterns():
    cfg = FrameworkDetectionConfig(test_framework_endpoints=False)

    def handler(method, url, kwargs):
        if url.endswith("/extra"):
            # 4xx response carrying a Django error pattern.
            return make_response(status_code=500, text="django.core.exceptions boom")
        return make_response(status_code=200, text="")

    det = FrameworkDetector(cfg, FakeHTTPClient(handler=handler))
    await det.detect_framework(
        "https://api.example.com", additional_endpoints=["https://api.example.com/extra"]
    )


@pytest.mark.asyncio
async def test_framework_detect_no_match_returns_none():
    cfg = FrameworkDetectionConfig()

    def handler(method, url, kwargs):
        return make_response(status_code=404, headers={}, text="")

    det = FrameworkDetector(cfg, FakeHTTPClient(handler=handler))
    assert await det.detect_framework("https://api.example.com") is None


@pytest.mark.asyncio
async def test_framework_detect_request_errors_are_handled():
    cfg = FrameworkDetectionConfig(max_error_requests=2)

    def handler(method, url, kwargs):
        raise ConnectionError("down")

    det = FrameworkDetector(cfg, FakeHTTPClient(handler=handler))
    # Every HTTP call raises; all detection phases swallow the error and no
    # framework is detected.
    assert await det.detect_framework("https://api.example.com") is None


def test_framework_generate_findings_and_payloads():
    cfg = FrameworkDetectionConfig()
    det = FrameworkDetector(cfg, FakeHTTPClient())

    high_conf = Framework(
        name=FrameworkType.FLASK,
        confidence=0.9,
        detection_method="headers",
        specific_vulnerabilities=["Debug mode exposure", "Jinja2 SSTI", "PIN bypass"],
    )
    low_conf = Framework(
        name=FrameworkType.DJANGO, confidence=0.5, detection_method="headers"
    )
    det.detected_frameworks = [high_conf, low_conf]

    findings = det.generate_findings()
    cats = {f.category for f in findings}
    assert "FRAMEWORK_DETECTION" in cats
    assert "FRAMEWORK_VULNERABILITIES" in cats

    # Payload adaptation enabled -> list; disabled -> empty; unknown -> empty.
    assert det.get_framework_specific_payloads(high_conf)
    det.config.adapt_payloads = False
    assert det.get_framework_specific_payloads(high_conf) == []
    det.config.adapt_payloads = True
    unknown = Framework(name=FrameworkType.UNKNOWN, confidence=0.9)
    assert det.get_framework_specific_payloads(unknown) == []

    stats = det.get_statistics()
    assert stats["frameworks_detected"] == 2
    assert stats["total_findings"] == len(findings)


# ===========================================================================
# version_fuzzer.py
# ===========================================================================
@pytest.mark.asyncio
async def test_version_fuzz_disabled():
    cfg = VersionFuzzingConfig(enabled=False)
    vf = VersionFuzzer(cfg, FakeHTTPClient())
    assert await vf.fuzz_api_versions("https://api.example.com") == []


@pytest.mark.asyncio
async def test_version_fuzz_full_flow_two_versions():
    cfg = VersionFuzzingConfig(
        version_patterns=["/v1", "/v2"],
        test_endpoints=["/health", "/users"],
        max_concurrent_requests=3,
    )

    def handler(method, url, kwargs):
        # v1 root advertises deprecation; v2 root advertises beta.
        if url.endswith("/v1"):
            return make_response(
                status_code=200,
                headers={"content-type": "application/json"},
                text='{"version": "1.0", "title": "API", "description": "legacy", '
                '"openapi": "3.0"} deprecated sunset',
            )
        if url.endswith("/v2"):
            return make_response(
                status_code=200,
                headers={"content-type": "application/json", "x-api-version": "2.0"},
                text='{"version": "2.0"} beta preview',
            )
        # Endpoint probes succeed.
        return make_response(status_code=200, text="ok")

    vf = VersionFuzzer(cfg, FakeHTTPClient(handler=handler))
    versions = await vf.fuzz_api_versions("https://api.example.com/")

    assert len(versions) == 2
    statuses = {v.version: v.status for v in versions}
    assert statuses["v1"] == "deprecated"
    assert statuses["v2"] == "development"
    assert vf.get_version_comparison() is not None

    findings = vf.generate_findings()
    cats = {f.category for f in findings}
    assert "API_VERSION_DISCOVERY" in cats
    assert "DEPRECATED_API_VERSION" in cats
    assert "DEVELOPMENT_API_VERSION" in cats

    stats = vf.get_statistics()
    assert stats["versions_discovered"] == 2
    assert stats["comparison_performed"] is True
    assert "common_endpoints" in stats


def test_version_is_accessible_branches():
    cfg = VersionFuzzingConfig()
    vf = VersionFuzzer(cfg, FakeHTTPClient())

    assert vf._is_version_accessible(make_response(status_code=200)) is True
    assert vf._is_version_accessible(make_response(status_code=403)) is True
    assert vf._is_version_accessible(make_response(status_code=404, text="swagger ui")) is True
    assert vf._is_version_accessible(make_response(status_code=404, text="nope")) is False

    assert vf._is_endpoint_accessible(make_response(status_code=204)) is True
    assert vf._is_endpoint_accessible(make_response(status_code=422)) is True
    assert vf._is_endpoint_accessible(make_response(status_code=500)) is False


def test_version_extract_info_and_status():
    cfg = VersionFuzzingConfig()
    vf = VersionFuzzer(cfg, FakeHTTPClient())

    # JSON body with version field + title + openapi + header + deprecation/dev.
    resp = make_response(
        status_code=200,
        headers={"content-type": "application/json", "api-version": "9"},
        text='{"version": "9", "title": "T", "description": "deprecated beta", '
        '"openapi": "3.1"}',
    )
    info = vf._extract_version_info(resp)
    assert info["version_field"] == "9"
    assert info["title"] == "T"
    assert info["openapi_version"] == "3.1"
    assert info["header_version"] == "9"
    assert info["deprecation_indicator"] == "deprecated"
    assert info["development_indicator"] == "beta"

    # Invalid JSON despite JSON content-type -> JSONDecodeError swallowed.
    bad = make_response(
        status_code=200, headers={"content-type": "application/json"}, text="not json"
    )
    assert isinstance(vf._extract_version_info(bad), dict)

    # Status determinations.
    assert vf._determine_version_status(make_response(410), {}) == "deprecated"
    assert (
        vf._determine_version_status(make_response(200, headers={"sunset": "x"}), {})
        == "deprecated"
    )
    assert vf._determine_version_status(make_response(200), {}) == "active"
    assert vf._determine_version_status(make_response(401), {}) == "active"
    assert vf._determine_version_status(make_response(404), {}) == "unknown"
    assert (
        vf._determine_version_status(make_response(200), {"development_indicator": "beta"})
        == "development"
    )


def test_version_compare_single_and_generate_unique():
    cfg = VersionFuzzingConfig()
    vf = VersionFuzzer(cfg, FakeHTTPClient())

    # Single version -> early-return VersionComparison.
    vf.discovered_versions = [APIVersion(version="v1", base_url="u", endpoints_found=["/a"])]
    single = vf._compare_versions()
    assert isinstance(single, VersionComparison)

    # Two versions with distinct endpoints -> unique endpoint mapping.
    vf.discovered_versions = [
        APIVersion(
            version="v1",
            base_url="u1",
            endpoints_found=["/a", "/b", "/c", "/d", "/shared"],
            status="active",
        ),
        APIVersion(
            version="v2",
            base_url="u2",
            endpoints_found=["/shared"],
            status="deprecated",
        ),
    ]
    comparison = vf._compare_versions()
    vf.version_comparison = comparison
    assert "/shared" in comparison.common_endpoints
    assert "v1" in comparison.unique_endpoints

    findings = vf.generate_findings()
    assert any(f.category == "VERSION_ENDPOINT_DIFFERENCES" for f in findings)


@pytest.mark.asyncio
async def test_version_pattern_and_characteristics_errors():
    cfg = VersionFuzzingConfig(version_patterns=["/v1"], compare_endpoints=False)

    def handler(method, url, kwargs):
        raise ConnectionError("fail")

    vf = VersionFuzzer(cfg, FakeHTTPClient(handler=handler))
    # Pattern test raises -> swallowed; no versions discovered.
    versions = await vf.fuzz_api_versions("https://api.example.com")
    assert versions == []

    # _analyze_version_characteristics error branch -> status "error".
    vf.discovered_versions = [APIVersion(version="v1", base_url="https://api.example.com/v1")]
    await vf._analyze_version_characteristics()
    assert vf.discovered_versions[0].status == "error"


@pytest.mark.asyncio
async def test_version_test_single_endpoint_accessible_and_failure():
    import asyncio

    cfg = VersionFuzzingConfig()
    version = APIVersion(version="v1", base_url="https://api.example.com/v1/")

    # Accessible endpoint -> (True, endpoint).
    vf = VersionFuzzer(cfg, FakeHTTPClient(default=make_response(status_code=200)))
    ok = await vf._test_version_endpoint(asyncio.Semaphore(1), version, "/health")
    assert ok == (True, "/health")

    # Transport failure -> (False, endpoint).
    def raising(method, url, kwargs):
        raise ConnectionError("x")

    vf2 = VersionFuzzer(cfg, FakeHTTPClient(handler=raising))
    bad = await vf2._test_version_endpoint(asyncio.Semaphore(1), version, "/health")
    assert bad == (False, "/health")


@pytest.mark.asyncio
async def test_version_health_check_paths():
    cfg = VersionFuzzingConfig()

    healthy_client = FakeHTTPClient(health=True)
    vf = VersionFuzzer(cfg, healthy_client)
    hc = await vf.health_check()
    assert hc["http_client"] == "healthy"

    degraded_client = FakeHTTPClient(health=False)
    vf2 = VersionFuzzer(cfg, degraded_client)
    hc2 = await vf2.health_check()
    assert hc2["http_client"] == "degraded"

    err_client = FakeHTTPClient(health=RuntimeError("x"))
    vf3 = VersionFuzzer(cfg, err_client)
    hc3 = await vf3.health_check()
    assert hc3["status"] == "degraded"
    assert hc3["http_client"].startswith("error:")


# ===========================================================================
# intelligent_waf_system.py
# ===========================================================================
def _waf_result():
    return WAFDetectionResult(
        detected=True,
        waf_type=WAFType.CLOUDFLARE,
        confidence=0.9,
        detection_method="passive",
        evasion_techniques=["user_agent_rotation", "case_variation", "header_injection"],
    )


@pytest.mark.asyncio
async def test_waf_initialize_detects_waf_and_rate_limits_with_monitoring():
    monitoring = Mock()
    monitoring.logger = Mock()
    config = IntelligentWAFConfig()
    sys = IntelligentWAFSystem(config, monitoring)

    client = FakeHTTPClient()
    with (
        patch.object(sys.waf_detector, "detect_waf", new=AsyncMock(return_value=_waf_result())),
        patch.object(
            sys.rate_limit_detector,
            "detect_rate_limits",
            new=AsyncMock(
                return_value=RateLimitInfo(
                    detected=True,
                    limit_type=RateLimitType.REQUESTS_PER_MINUTE,
                    limit_value=60,
                    detection_confidence=0.8,
                )
            ),
        ),
        patch.object(sys.adaptive_throttling, "initialize_for_target", new=AsyncMock()),
    ):
        await sys.initialize_for_target(client, "https://api.example.com")

    assert sys.state.waf_detected is True
    assert sys.state.rate_limits_detected is True
    monitoring.logger.warning.assert_called()
    monitoring.logger.info.assert_called()

    status = sys.get_system_status()
    assert status["waf_detection"]["detected"] is True
    assert status["rate_limiting"]["detected"] is True


@pytest.mark.asyncio
async def test_waf_detection_errors_are_handled():
    sys = IntelligentWAFSystem()
    sys.http_client = FakeHTTPClient()
    sys.target_url = "https://api.example.com"

    with patch.object(
        sys.waf_detector, "detect_waf", new=AsyncMock(side_effect=RuntimeError("x"))
    ):
        await sys._detect_waf()
    assert sys.state.waf_detected is False

    with patch.object(
        sys.rate_limit_detector,
        "detect_rate_limits",
        new=AsyncMock(side_effect=RuntimeError("y")),
    ):
        await sys._detect_rate_limits()
    assert sys.state.rate_limits_detected is False


@pytest.mark.asyncio
async def test_waf_detect_no_waf_and_no_rate_limits():
    sys = IntelligentWAFSystem()
    sys.http_client = FakeHTTPClient()
    sys.target_url = "https://api.example.com"

    with patch.object(
        sys.waf_detector,
        "detect_waf",
        new=AsyncMock(return_value=WAFDetectionResult(detected=False)),
    ):
        await sys._detect_waf()
    assert sys.state.waf_detected is False

    with patch.object(
        sys.rate_limit_detector,
        "detect_rate_limits",
        new=AsyncMock(return_value=RateLimitInfo(detected=False)),
    ):
        await sys._detect_rate_limits()
    assert sys.state.rate_limits_detected is False


@pytest.mark.asyncio
async def test_waf_intelligent_request_blocked_then_evasion_success():
    monitoring = Mock()
    monitoring.logger = Mock()
    sys = IntelligentWAFSystem(monitoring_system=monitoring)
    sys.http_client = FakeHTTPClient()
    sys.target_url = "https://api.example.com"
    sys.state.waf_detected = True
    sys.state.waf_info = _waf_result()

    blocked = make_response(status_code=403, text="blocked")
    evaded = make_response(status_code=200, text="ok")

    with (
        patch.object(
            sys.adaptive_throttling, "throttled_request", new=AsyncMock(return_value=blocked)
        ),
        patch.object(sys, "_attempt_evasion", new=AsyncMock(return_value=evaded)),
    ):
        resp = await sys.make_intelligent_request("GET", "https://api.example.com/x")

    assert resp.status_code == 200
    assert sys.state.blocked_requests == 1
    assert sys.state.successful_evasions == 1


@pytest.mark.asyncio
async def test_waf_intelligent_request_exception_records_timeout():
    monitoring = Mock()
    monitoring.logger = Mock()
    sys = IntelligentWAFSystem(monitoring_system=monitoring)
    sys.http_client = FakeHTTPClient()
    sys.target_url = "https://api.example.com"

    with patch.object(
        sys.adaptive_throttling,
        "throttled_request",
        new=AsyncMock(side_effect=RuntimeError("boom")),
    ):
        with pytest.raises(RuntimeError):
            await sys.make_intelligent_request("GET", "https://api.example.com/x")

    monitoring.record_timeout.assert_called_once()


@pytest.mark.asyncio
async def test_waf_prepare_evasive_request_variants():
    sys = IntelligentWAFSystem()
    sys.state.waf_detected = True
    sys.state.waf_info = _waf_result()

    with patch.object(sys, "_apply_waf_evasion", new=AsyncMock(return_value="EVADED")):
        # POST with json payload -> _modify_json_payload.
        kw = await sys._prepare_evasive_request(
            "POST", "https://x/y", payload="p", json={"a": 1}
        )
        assert kw["json"]["_evasion_test"] == "EVADED"

        # POST with data payload.
        kw = await sys._prepare_evasive_request(
            "POST", "https://x/y", payload="p", data="orig"
        )
        assert kw["data"] == "EVADED"

        # GET without query string -> appends ?evasion_payload.
        kw = await sys._prepare_evasive_request("GET", "https://x/y", payload="p")
        assert "headers" in kw

        # GET with query string -> appends &evasion_payload (header UA set).
        kw = await sys._prepare_evasive_request("GET", "https://x/y?a=1", payload="p")
        assert "user-agent" in kw["headers"]


@pytest.mark.asyncio
async def test_waf_apply_evasion_payload_paths():
    sys = IntelligentWAFSystem()

    # No waf_info -> returns payload unchanged.
    sys.state.waf_info = None
    assert await sys._apply_waf_evasion("payload") == "payload"

    # With waf_info and evasion payloads available.
    sys.state.waf_info = _waf_result()
    with patch.object(
        sys.waf_detector, "get_evasion_payloads", return_value=["evaded1", "evaded2"]
    ):
        assert await sys._apply_waf_evasion("payload") == "evaded1"

    # Empty evasion payloads -> returns original.
    with patch.object(sys.waf_detector, "get_evasion_payloads", return_value=[]):
        assert await sys._apply_waf_evasion("payload") == "payload"


@pytest.mark.asyncio
async def test_waf_analyze_response_records_metrics():
    monitoring = Mock()
    monitoring.logger = Mock()
    sys = IntelligentWAFSystem(monitoring_system=monitoring)

    await sys._analyze_response(make_response(status_code=200), start_time=0.0)
    monitoring.record_request.assert_called()

    await sys._analyze_response(make_response(status_code=429), start_time=0.0)
    monitoring.record_rate_limit.assert_called()


@pytest.mark.asyncio
async def test_waf_attempt_evasion_paths():
    sys = IntelligentWAFSystem()

    # No waf_info / techniques -> None.
    sys.state.waf_info = None
    sys.state.evasion_techniques_active = []
    assert await sys._attempt_evasion("GET", "https://x/y") is None

    # Techniques active, first request succeeds.
    sys.state.waf_info = _waf_result()
    sys.state.evasion_techniques_active = ["user_agent_rotation"]
    sys.http_client = FakeHTTPClient(default=make_response(status_code=200))
    with patch("modules.advanced.intelligent_waf_system.asyncio.sleep", new=AsyncMock()):
        resp = await sys._attempt_evasion("GET", "https://x/y", payload="p")
    assert resp is not None and resp.status_code == 200

    # All techniques still blocked -> None.
    sys.http_client = FakeHTTPClient(default=make_response(status_code=403))
    with patch("modules.advanced.intelligent_waf_system.asyncio.sleep", new=AsyncMock()):
        assert await sys._attempt_evasion("GET", "https://x/y", payload="p") is None

    # Technique raises -> continue then None.
    def raising(method, url, kwargs):
        raise ConnectionError("x")

    sys.http_client = FakeHTTPClient(handler=raising)
    with patch("modules.advanced.intelligent_waf_system.asyncio.sleep", new=AsyncMock()):
        assert await sys._attempt_evasion("GET", "https://x/y", payload="p") is None


@pytest.mark.asyncio
async def test_waf_apply_evasion_technique_branches():
    sys = IntelligentWAFSystem()

    ua = await sys._apply_evasion_technique("user_agent_rotation", "GET", "u")
    assert "user-agent" in ua["headers"]

    case = await sys._apply_evasion_technique(
        "case_variation", "POST", "u", payload="abc", data="abc"
    )
    assert "data" in case

    inj = await sys._apply_evasion_technique("header_injection", "GET", "u")
    assert inj["headers"]["X-Forwarded-For"] == "127.0.0.1"

    ct = await sys._apply_evasion_technique("content_type_variation", "POST", "u")
    assert ct["headers"]["content-type"] == "application/x-www-form-urlencoded"


def test_waf_reset_system():
    sys = IntelligentWAFSystem()
    sys.state.total_requests = 10
    sys.state.waf_detected = True
    sys.reset_system()
    assert sys.state.total_requests == 0
    assert sys.state.waf_detected is False


# ===========================================================================
# advanced_discovery_engine.py
# ===========================================================================
def _small_discovery_config(enabled=True):
    return AdvancedDiscoveryConfig(
        subdomain_discovery=SubdomainDiscoveryConfig(
            enabled=enabled, wordlist=["api"], dns_resolution=False, max_concurrent=2
        ),
        cors_analysis=CORSAnalyzerConfig(
            enabled=enabled, test_origins=["https://evil.com"], test_methods=["GET", "DELETE"]
        ),
        security_headers=SecurityHeadersConfig(enabled=enabled),
        version_fuzzing=VersionFuzzingConfig(
            enabled=enabled,
            version_patterns=["/v1"],
            test_endpoints=["/health"],
            max_concurrent_requests=2,
        ),
        framework_detection=FrameworkDetectionConfig(enabled=enabled, max_error_requests=1),
    )


@pytest.mark.asyncio
async def test_engine_full_map_attack_surface():
    def handler(method, url, kwargs):
        if method == "OPTIONS":
            return make_response(
                status_code=200,
                headers={
                    "Access-Control-Allow-Origin": "*",
                    "Access-Control-Allow-Credentials": "true",
                    "Access-Control-Allow-Methods": "GET, DELETE",
                },
                method="OPTIONS",
            )
        return make_response(
            status_code=200,
            headers={"server": "uvicorn", "content-type": "application/json"},
            text='{"openapi": "3.0.0"} /docs pydantic',
        )

    engine = AdvancedDiscoveryEngine(_small_discovery_config(), FakeHTTPClient(handler=handler))
    surface = await engine.map_attack_surface(
        "https://api.example.com", additional_endpoints=["https://api.example.com/extra"]
    )

    assert surface.target_domain == "api.example.com"
    assert engine.get_attack_surface() is surface
    # The wildcard+credentials CORS result yields a CRITICAL finding.
    assert surface.high_risk_findings >= 1
    assert engine.get_findings()

    stats = engine.get_statistics()
    assert stats["attack_surface_mapped"] is True
    assert "framework_detection" in stats
    assert "cors_analysis" in stats


@pytest.mark.asyncio
async def test_engine_bare_domain_and_disabled_components():
    # Bare domain input exercises the non-URL parsing branch; all components
    # disabled exercises every "disabled" early return.
    engine = AdvancedDiscoveryEngine(
        _small_discovery_config(enabled=False), FakeHTTPClient()
    )
    surface = await engine.map_attack_surface("example.com")
    assert surface.target_domain == "example.com"
    assert surface.total_findings == 0

    stats = engine.get_statistics()
    assert stats["components_enabled"]["framework_detection"] is False


@pytest.mark.asyncio
async def test_engine_phase_exceptions_are_handled():
    engine = AdvancedDiscoveryEngine(_small_discovery_config(), FakeHTTPClient())

    with (
        patch.object(
            engine.framework_detector,
            "detect_framework",
            new=AsyncMock(side_effect=RuntimeError("fw")),
        ),
        patch.object(
            engine.version_fuzzer,
            "fuzz_api_versions",
            new=AsyncMock(side_effect=RuntimeError("ver")),
        ),
        patch.object(
            engine.subdomain_discovery,
            "discover_subdomains",
            new=AsyncMock(side_effect=RuntimeError("sub")),
        ),
        patch.object(
            engine.cors_analyzer,
            "analyze_cors_policy",
            new=AsyncMock(side_effect=RuntimeError("cors")),
        ),
        patch.object(
            engine.security_headers_analyzer,
            "analyze_security_headers",
            new=AsyncMock(side_effect=RuntimeError("hdr")),
        ),
    ):
        surface = await engine.map_attack_surface("https://api.example.com")

    # Every phase failed but mapping completes with an attack surface.
    assert surface is not None
    assert surface.detected_framework is None


def test_engine_collect_endpoints_dedup_and_statistics_without_surface():
    engine = AdvancedDiscoveryEngine(_small_discovery_config(), FakeHTTPClient())

    # Statistics before any mapping.
    stats = engine.get_statistics()
    assert stats["attack_surface_mapped"] is False

    # Seed an attack surface to exercise endpoint collection branches.
    from modules.advanced.advanced_discovery_engine import AttackSurface

    engine.attack_surface = AttackSurface(target_domain="example.com")
    engine.attack_surface.discovered_subdomains = ["api.example.com", "https://x.example.com"]
    engine.attack_surface.api_versions = [
        APIVersion(
            version="v1",
            base_url="https://api.example.com/v1",
            endpoints_found=["/health"],
            accessible=True,
        ),
        APIVersion(version="v2", base_url="https://api.example.com/v2", accessible=False),
    ]
    endpoints = engine._collect_endpoints_for_analysis(
        "https://api.example.com", additional_endpoints=["https://api.example.com/extra"]
    )
    assert len(endpoints) == len(set(endpoints))
    assert "https://api.example.com/v1/health" in endpoints


@pytest.mark.asyncio
async def test_engine_health_check_paths():
    engine = AdvancedDiscoveryEngine(_small_discovery_config(), FakeHTTPClient(health=True))
    hc = await engine.health_check()
    assert hc["http_client"] == "healthy"

    engine2 = AdvancedDiscoveryEngine(
        _small_discovery_config(), FakeHTTPClient(health=RuntimeError("x"))
    )
    hc2 = await engine2.health_check()
    assert hc2["status"] == "degraded"


if __name__ == "__main__":
    pytest.main([__file__])
