"""
Coverage-focused unit tests for
``modules.advanced.security_headers_analyzer.SecurityHeadersAnalyzer``.

The analyzer is almost entirely pure logic over a response-headers dict, so the
bulk of these tests drive its private header-evaluation helpers directly with
canned header dictionaries and synthesize ``SecurityHeadersAnalysis`` objects to
exercise every finding category (plus the all-good / no-finding path).  The two
async entry points are driven with a mocked HTTP client (no real network).

Tests only — no source modifications.
"""

from __future__ import annotations

import asyncio
from unittest.mock import AsyncMock, MagicMock

import core.logging  # noqa: F401 — bootstrap logging before other imports
from modules.advanced.security_headers_analyzer import (
    SecurityHeaderCheck,
    SecurityHeadersAnalysis,
    SecurityHeadersAnalyzer,
    SecurityHeadersConfig,
)
from utils.findings import Severity

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _run(coro):
    return asyncio.run(coro)


def _analyzer(config: SecurityHeadersConfig | None = None, http_client=None):
    cfg = config or SecurityHeadersConfig()
    client = http_client or MagicMock()
    return SecurityHeadersAnalyzer(cfg, client)


def _secure_headers() -> dict[str, str]:
    """A fully-secure set of response headers (no finding should fire)."""
    return {
        "X-Frame-Options": "DENY",
        "Content-Security-Policy": "default-src 'self'; object-src 'none'",
        "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
        "X-Content-Type-Options": "nosniff",
        "X-XSS-Protection": "1; mode=block",
        "Referrer-Policy": "no-referrer",
        "Permissions-Policy": "geolocation=(), microphone=(), camera=()",
        "X-Permitted-Cross-Domain-Policies": "none",
        "Cache-Control": "no-store",
    }


def _fake_response(headers: dict[str, str], status: int = 200, elapsed: float = 0.1):
    resp = MagicMock()
    resp.status_code = status
    resp.elapsed = elapsed
    resp.headers = headers
    return resp


# ---------------------------------------------------------------------------
# _check_security_header
# ---------------------------------------------------------------------------


class TestCheckSecurityHeader:
    def test_present_and_secure(self):
        a = _analyzer()
        cfg = a.config.check_headers["X-Frame-Options"]
        check = a._check_security_header("X-Frame-Options", {"X-Frame-Options": "DENY"}, cfg)
        assert check.present is True
        assert check.is_secure is True
        assert check.issues == []

    def test_present_case_insensitive_lookup(self):
        a = _analyzer()
        cfg = a.config.check_headers["X-Content-Type-Options"]
        check = a._check_security_header(
            "X-Content-Type-Options", {"x-content-type-options": "nosniff"}, cfg
        )
        assert check.present is True
        assert check.value == "nosniff"

    def test_missing_required_header_records_issue(self):
        a = _analyzer()
        cfg = a.config.check_headers["X-Frame-Options"]
        check = a._check_security_header("X-Frame-Options", {}, cfg)
        assert check.present is False
        assert check.issues
        assert check.recommendations

    def test_missing_optional_header_no_issue(self):
        a = _analyzer()
        cfg = a.config.check_headers["X-XSS-Protection"]  # required=False
        check = a._check_security_header("X-XSS-Protection", {}, cfg)
        assert check.present is False
        assert check.issues == []

    def test_present_but_insecure_collects_issues(self):
        a = _analyzer()
        cfg = a.config.check_headers["Content-Security-Policy"]
        check = a._check_security_header(
            "Content-Security-Policy",
            {"Content-Security-Policy": "default-src 'unsafe-inline'"},
            cfg,
        )
        assert check.present is True
        assert check.is_secure is False
        assert check.issues


# ---------------------------------------------------------------------------
# _is_header_value_secure
# ---------------------------------------------------------------------------


class TestIsHeaderValueSecure:
    def test_empty_value_is_insecure(self):
        a = _analyzer()
        assert a._is_header_value_secure("X-Frame-Options", "", {"secure_values": ["DENY"]}) is False

    def test_secure_values_match(self):
        a = _analyzer()
        assert a._is_header_value_secure(
            "X-Frame-Options", "SAMEORIGIN", {"secure_values": ["DENY", "SAMEORIGIN"]}
        )

    def test_secure_values_no_match(self):
        a = _analyzer()
        assert not a._is_header_value_secure(
            "X-Frame-Options", "ALLOWALL", {"secure_values": ["DENY"]}
        )

    def test_secure_patterns_missing_returns_false(self):
        a = _analyzer()
        # Permissions-Policy style: secure_patterns required but absent
        assert not a._is_header_value_secure(
            "Permissions-Policy", "fullscreen=*", {"secure_patterns": ["geolocation="]}
        )

    def test_insecure_patterns_present_returns_false(self):
        a = _analyzer()
        assert not a._is_header_value_secure(
            "Cache-Control",
            "public, max-age=10",
            {"secure_patterns": ["public"], "insecure_patterns": ["public"]},
        )

    def test_plain_header_defaults_secure(self):
        a = _analyzer()
        # No secure_values / patterns / special header -> True
        assert a._is_header_value_secure("X-Custom", "whatever", {}) is True

    def test_hsts_special_branch(self):
        a = _analyzer()
        cfg = {"secure_patterns": ["max-age="], "min_max_age": 31536000}
        assert a._is_header_value_secure(
            "Strict-Transport-Security", "max-age=31536000; includeSubDomains", cfg
        )

    def test_csp_special_branch(self):
        a = _analyzer()
        cfg = {
            "secure_patterns": ["default-src"],
            "insecure_patterns": ["unsafe-inline"],
        }
        assert a._is_header_value_secure(
            "Content-Security-Policy", "default-src 'self'", cfg
        )


# ---------------------------------------------------------------------------
# _check_hsts_security
# ---------------------------------------------------------------------------


class TestCheckHstsSecurity:
    def test_missing_max_age(self):
        a = _analyzer()
        assert a._check_hsts_security("includeSubDomains", {}) is False

    def test_max_age_above_minimum(self):
        a = _analyzer()
        assert a._check_hsts_security("max-age=31536000", {"min_max_age": 31536000}) is True

    def test_max_age_below_minimum(self):
        a = _analyzer()
        assert a._check_hsts_security("max-age=100", {"min_max_age": 31536000}) is False

    def test_invalid_max_age_value(self):
        a = _analyzer()
        assert a._check_hsts_security("max-age=notanumber", {}) is False


# ---------------------------------------------------------------------------
# _check_csp_security
# ---------------------------------------------------------------------------


class TestCheckCspSecurity:
    def test_insecure_directive_present(self):
        a = _analyzer()
        assert (
            a._check_csp_security("default-src 'unsafe-inline'", {"insecure_patterns": ["unsafe-inline"]})
            is False
        )

    def test_required_directive_present(self):
        a = _analyzer()
        assert a._check_csp_security(
            "default-src 'self'", {"secure_patterns": ["default-src"]}
        )

    def test_required_directive_absent(self):
        a = _analyzer()
        assert a._check_csp_security("img-src 'self'", {"secure_patterns": ["default-src"]}) is False

    def test_no_patterns_defaults_true(self):
        a = _analyzer()
        assert a._check_csp_security("default-src 'self'", {}) is True


# ---------------------------------------------------------------------------
# _get_header_issues
# ---------------------------------------------------------------------------


class TestGetHeaderIssues:
    def test_insecure_pattern_issue(self):
        a = _analyzer()
        issues = a._get_header_issues(
            "Content-Security-Policy",
            "default-src 'unsafe-eval'",
            {"insecure_patterns": ["unsafe-eval"]},
        )
        assert any("insecure directive" in i for i in issues)

    def test_hsts_missing_subdomains_and_short_max_age(self):
        a = _analyzer()
        issues = a._get_header_issues(
            "Strict-Transport-Security", "max-age=100", {}
        )
        assert any("includeSubDomains" in i for i in issues)
        assert any("at least 1 year" in i for i in issues)

    def test_hsts_invalid_max_age(self):
        a = _analyzer()
        issues = a._get_header_issues(
            "Strict-Transport-Security", "max-age=bad; includeSubDomains", {}
        )
        assert any("invalid max-age" in i for i in issues)

    def test_hsts_good_value_no_issue(self):
        a = _analyzer()
        issues = a._get_header_issues(
            "Strict-Transport-Security", "max-age=31536000; includeSubDomains", {}
        )
        assert issues == []


# ---------------------------------------------------------------------------
# _get_header_recommendations
# ---------------------------------------------------------------------------


class TestGetHeaderRecommendations:
    def test_each_known_header(self):
        a = _analyzer()
        for header in (
            "X-Frame-Options",
            "Content-Security-Policy",
            "Strict-Transport-Security",
            "X-Content-Type-Options",
            "Referrer-Policy",
        ):
            assert a._get_header_recommendations(header, {})

    def test_unknown_header_returns_empty(self):
        a = _analyzer()
        assert a._get_header_recommendations("Cache-Control", {}) == []


# ---------------------------------------------------------------------------
# _calculate_security_score
# ---------------------------------------------------------------------------


class TestCalculateSecurityScore:
    def test_full_score_for_all_secure(self):
        a = _analyzer()
        analysis = SecurityHeadersAnalysis(endpoint="e", status_code=200, response_time=0.1)
        for name in a.config.check_headers:
            analysis.headers_checked[name] = SecurityHeaderCheck(
                header_name=name, present=True, is_secure=True
            )
        assert a._calculate_security_score(analysis) == 100

    def test_partial_credit_for_insecure(self):
        a = _analyzer()
        analysis = SecurityHeadersAnalysis(endpoint="e", status_code=200, response_time=0.1)
        for name in a.config.check_headers:
            analysis.headers_checked[name] = SecurityHeaderCheck(
                header_name=name, present=True, is_secure=False
            )
        assert a._calculate_security_score(analysis) == 50

    def test_zero_total_weight_returns_zero(self):
        a = _analyzer(SecurityHeadersConfig(check_headers={}))
        analysis = SecurityHeadersAnalysis(endpoint="e", status_code=200, response_time=0.1)
        assert a._calculate_security_score(analysis) == 0


# ---------------------------------------------------------------------------
# generate_findings
# ---------------------------------------------------------------------------


def _analysis_with(**kwargs) -> SecurityHeadersAnalysis:
    analysis = SecurityHeadersAnalysis(
        endpoint=kwargs.pop("endpoint", "http://t/"),
        status_code=kwargs.pop("status_code", 200),
        response_time=kwargs.pop("response_time", 0.1),
    )
    for k, v in kwargs.items():
        setattr(analysis, k, v)
    return analysis


class TestGenerateFindings:
    def test_many_missing_critical_is_high(self):
        a = _analyzer()
        missing = ["X-Frame-Options", "Content-Security-Policy", "Strict-Transport-Security"]
        a.analysis_results["e"] = _analysis_with(missing_headers=missing, security_score=10)
        findings = a.generate_findings()
        missing_f = [f for f in findings if f.category == "MISSING_SECURITY_HEADERS"]
        assert missing_f and missing_f[0].severity == Severity.HIGH

    def test_few_missing_critical_is_medium(self):
        a = _analyzer()
        missing = ["X-Frame-Options", "Content-Security-Policy"]
        a.analysis_results["e"] = _analysis_with(missing_headers=missing, security_score=70)
        findings = a.generate_findings()
        missing_f = [f for f in findings if f.category == "MISSING_SECURITY_HEADERS"]
        assert missing_f and missing_f[0].severity == Severity.MEDIUM

    def test_insecure_headers_finding(self):
        a = _analyzer()
        a.analysis_results["e"] = _analysis_with(
            insecure_headers=["Content-Security-Policy"], security_score=80
        )
        findings = a.generate_findings()
        assert any(f.category == "INSECURE_SECURITY_HEADERS" for f in findings)

    def test_low_score_finding(self):
        a = _analyzer()
        a.analysis_results["e"] = _analysis_with(security_score=20)
        findings = a.generate_findings()
        assert any(f.category == "LOW_SECURITY_HEADERS_SCORE" for f in findings)

    def test_hsts_specific_issue_is_high(self):
        a = _analyzer()
        analysis = _analysis_with(security_score=90)
        analysis.headers_checked["Strict-Transport-Security"] = SecurityHeaderCheck(
            header_name="Strict-Transport-Security",
            present=True,
            value="max-age=1",
            is_secure=False,
            issues=["HSTS max-age should be at least 1 year (31536000 seconds)"],
            recommendations=["Use max-age of at least 1 year and include includeSubDomains"],
        )
        a.analysis_results["e"] = analysis
        findings = a.generate_findings()
        issue_f = [f for f in findings if f.category.startswith("SECURITY_HEADER_ISSUE_")]
        assert issue_f and issue_f[0].severity == Severity.HIGH

    def test_non_hsts_issue_is_medium_with_recommendation_fallback_and_missing_value(self):
        a = _analyzer()
        analysis = _analysis_with(security_score=90)
        # No recommendations and value=None -> exercise fallback branches
        analysis.headers_checked["Cache-Control"] = SecurityHeaderCheck(
            header_name="Cache-Control",
            present=True,
            value=None,
            is_secure=False,
            issues=["Cache-Control contains insecure directive: public"],
            recommendations=[],
        )
        a.analysis_results["e"] = analysis
        findings = a.generate_findings()
        issue_f = [f for f in findings if f.category.startswith("SECURITY_HEADER_ISSUE_")]
        assert issue_f
        f = issue_f[0]
        assert f.severity == Severity.MEDIUM
        assert "Fix Cache-Control header configuration" in f.recommendation
        assert "missing" in f.response_snippet

    def test_all_good_produces_no_findings(self):
        a = _analyzer()
        a.analysis_results["e"] = _analysis_with(
            missing_headers=[], insecure_headers=[], security_score=100
        )
        assert a.generate_findings() == []


# ---------------------------------------------------------------------------
# Statistics / results accessors
# ---------------------------------------------------------------------------


class TestStatisticsAndResults:
    def test_statistics_empty(self):
        a = _analyzer()
        stats = a.get_statistics()
        assert stats["total_endpoints_analyzed"] == 0
        assert stats["most_common_missing_header"] is None

    def test_statistics_populated(self):
        a = _analyzer()
        a.analysis_results["e1"] = _analysis_with(
            missing_headers=["X-Frame-Options"], insecure_headers=["Cache-Control"], security_score=40
        )
        a.analysis_results["e2"] = _analysis_with(
            missing_headers=["X-Frame-Options"], security_score=60
        )
        stats = a.get_statistics()
        assert stats["total_endpoints_analyzed"] == 2
        assert stats["average_security_score"] == 50.0
        assert stats["endpoints_with_missing_headers"] == 2
        assert stats["endpoints_with_insecure_headers"] == 1
        assert stats["most_common_missing_header"] == "X-Frame-Options"

    def test_get_analysis_results_returns_copy(self):
        a = _analyzer()
        a.analysis_results["e"] = _analysis_with()
        results = a.get_analysis_results()
        assert "e" in results
        results["new"] = _analysis_with()
        assert "new" not in a.analysis_results  # copy, not the live dict


# ---------------------------------------------------------------------------
# Async entry points
# ---------------------------------------------------------------------------


class TestAsyncEntryPoints:
    def test_disabled_returns_empty(self):
        a = _analyzer(SecurityHeadersConfig(enabled=False))
        assert _run(a.analyze_security_headers(["http://t/"])) == {}

    def test_full_analysis_secure_endpoint(self):
        client = MagicMock()
        client.request = AsyncMock(return_value=_fake_response(_secure_headers()))
        a = _analyzer(http_client=client)
        results = _run(a.analyze_security_headers(["http://t/"]))
        assert "http://t/" in results
        analysis = results["http://t/"]
        assert analysis.status_code == 200
        assert analysis.security_score == 100
        assert analysis.missing_headers == []

    def test_analysis_missing_and_insecure_headers(self):
        headers = {"Content-Security-Policy": "default-src 'unsafe-inline'"}
        client = MagicMock()
        client.request = AsyncMock(return_value=_fake_response(headers))
        a = _analyzer(http_client=client)
        results = _run(a.analyze_security_headers(["http://t/"]))
        analysis = results["http://t/"]
        assert "X-Frame-Options" in analysis.missing_headers
        assert "Content-Security-Policy" in analysis.insecure_headers

    def test_endpoint_request_exception_records_zero(self):
        client = MagicMock()
        client.request = AsyncMock(side_effect=RuntimeError("boom"))
        a = _analyzer(http_client=client)
        results = _run(a.analyze_security_headers(["http://t/"]))
        analysis = results["http://t/"]
        assert analysis.status_code == 0
        assert analysis.response_time == 0.0

    def test_gather_exception_produces_empty_analysis(self):
        # Patch the per-endpoint coroutine to raise so asyncio.gather returns a
        # BaseException entry (return_exceptions=True path).
        client = MagicMock()
        a = _analyzer(http_client=client)

        async def _boom(semaphore, endpoint):
            raise ValueError("gather failure")

        a._analyze_endpoint_headers = _boom  # type: ignore[method-assign]
        results = _run(a.analyze_security_headers(["http://t/"]))
        assert results["http://t/"].status_code == 0
