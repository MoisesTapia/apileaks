"""
Coverage-focused tests for utils/report_generator.py.

These exercise the XML, TXT, JSON and HTML generators plus save_reports
end-to-end, including the executive-summary / risk helpers and the
edge branches (no findings, no endpoints, findings_collector vs findings,
empty-content skip, and per-format generation errors).

Source is never modified; where an error path is required it is reached by
monkeypatching a generator *on the instance* (test-only), not the module.
"""

import json
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta
from types import SimpleNamespace
from uuid import uuid4

import pytest

from core.config import Severity
from utils.findings import Finding
from utils.report_generator import ReportGenerator

# ---------------------------------------------------------------------------
# Fixtures / builders
# ---------------------------------------------------------------------------


def make_finding(
    category="SSRF_INTERNAL_ACCESS",
    owasp_category="API7",
    severity=Severity.HIGH,
    endpoint="/api/fetch",
    method="POST",
    payload=None,
    response_snippet=None,
    headers=None,
):
    return Finding(
        id=str(uuid4()),
        scan_id="scan-1",
        category=category,
        owasp_category=owasp_category,
        severity=severity,
        endpoint=endpoint,
        method=method,
        status_code=200,
        response_size=100,
        response_time=0.1,
        evidence="e" * 150,  # long so HTML preview truncation branch fires
        recommendation="r" * 150,
        payload=payload,
        response_snippet=response_snippet,
        headers=headers or {},
    )


def make_endpoint(
    url="https://api.example.com/users",
    method="GET",
    status_code=200,
    response_size=321,
    response_time=0.055,
    discovered_via="wordlist",
    auth_required=False,
):
    return SimpleNamespace(
        url=url,
        method=method,
        status_code=status_code,
        response_size=response_size,
        response_time=response_time,
        discovered_via=discovered_via,
        auth_required=auth_required,
        endpoint_type="standard",
    )


def make_owasp_coverage():
    return {
        "tested_categories": 1,
        "total_categories": 10,
        "coverage_percentage": 10.0,
        "categories": {
            "API7": {
                "description": "Server Side Request Forgery",
                "tested": True,
                "findings_count": 2,
                "risk_level": "HIGH",
                "critical_findings": 1,
                "high_findings": 1,
            },
            "API2": {
                "description": "Broken Authentication",
                "tested": False,
                "findings_count": 0,
                "risk_level": "NONE",
                "critical_findings": 0,
                "high_findings": 0,
            },
        },
    }


def make_collector(findings, coverage=None):
    cov = coverage if coverage is not None else make_owasp_coverage()
    return SimpleNamespace(
        get_prioritized_findings=lambda: findings,
        get_owasp_coverage=lambda: cov,
    )


def make_results(
    findings,
    *,
    use_collector=False,
    endpoints=None,
    fuzzing_results=None,
    statistics=None,
):
    now = datetime.now()
    stats = statistics or SimpleNamespace(
        findings_count=len(findings),
        critical_findings=sum(1 for f in findings if f.severity == Severity.CRITICAL),
        high_findings=sum(1 for f in findings if f.severity == Severity.HIGH),
        medium_findings=sum(1 for f in findings if f.severity == Severity.MEDIUM),
        low_findings=sum(1 for f in findings if f.severity == Severity.LOW),
        info_findings=sum(1 for f in findings if f.severity == Severity.INFO),
        total_requests=1234,
        endpoints_discovered=len(endpoints or []),
    )
    performance_metrics = SimpleNamespace(
        duration=timedelta(seconds=5),
        requests_per_second=2.0,
        average_response_time=0.1,
        start_time=now,
        end_time=now + timedelta(seconds=5),
    )
    ns = SimpleNamespace(
        scan_id="scan-1",
        target_url="https://api.example.com",
        timestamp=now,
        statistics=stats,
        performance_metrics=performance_metrics,
        findings=findings,
        discovered_endpoints=endpoints or [],
        configuration=SimpleNamespace(safe_mode=True),
    )
    if fuzzing_results is not None:
        ns.fuzzing_results = fuzzing_results
    if use_collector:
        ns.findings_collector = make_collector(findings)
    return ns


def rich_findings():
    return [
        make_finding(
            severity=Severity.CRITICAL,
            payload="<script>x</script>",
            response_snippet="s" * 250,  # >200 so TXT snippet truncation fires
            headers={"X-Test": "val"},
        ),
        make_finding(owasp_category="API1", severity=Severity.HIGH),
        make_finding(owasp_category="API2", severity=Severity.MEDIUM),
        make_finding(owasp_category="API3", severity=Severity.LOW),
        make_finding(owasp_category="API5", severity=Severity.INFO),
    ]


# ---------------------------------------------------------------------------
# XML
# ---------------------------------------------------------------------------


class TestGenerateXmlReport:
    def test_xml_with_collector_endpoints_and_metadata(self):
        findings = rich_findings()
        endpoints = [make_endpoint()]
        results = make_results(findings, use_collector=True, endpoints=endpoints)
        xml = ReportGenerator().generate_xml_report(results)

        # Parses as well-formed XML (default xmlns namespaces the tags).
        root = ET.fromstring(xml)
        assert root.tag.endswith("apileak_report")
        assert "<owasp_coverage>" in xml
        assert "<category " in xml
        assert xml.count("<finding ") == len(findings)
        # payload + snippet + headers metadata present on the critical finding
        assert xml.count("<payload>") >= 1
        assert "<response_snippet>" in xml
        assert "<header " in xml
        assert "<discovered_via>" in xml
        assert "<safe_mode>true</safe_mode>" in xml

    def test_xml_findings_only_no_collector(self):
        results = make_results([make_finding()], use_collector=False, endpoints=[])
        xml = ReportGenerator().generate_xml_report(results)
        ET.fromstring(xml)  # well-formed
        assert xml.count("<finding ") == 1
        # No collector -> no owasp_coverage element
        assert "<owasp_coverage>" not in xml

    def test_xml_no_findings_no_endpoints(self):
        results = make_results([], use_collector=False, endpoints=[])
        xml = ReportGenerator().generate_xml_report(results)
        ET.fromstring(xml)  # well-formed
        assert "<finding " not in xml
        assert "<discovered_endpoints>" not in xml


# ---------------------------------------------------------------------------
# JSON
# ---------------------------------------------------------------------------


class TestGenerateJsonReport:
    def test_json_full_structure_with_collector_and_fuzzing(self):
        findings = rich_findings()
        endpoints = [
            make_endpoint(status_code=200),
            make_endpoint(url="https://api.example.com/a", status_code=401),
            make_endpoint(url="https://api.example.com/b", status_code=404),
            make_endpoint(url="https://api.example.com/c", status_code=500),
        ]
        fuzzing = {
            "endpoints_tested": 3,
            "endpoints_discovered": 1,
            "parameters_tested": 4,
            "headers_tested": 2,
            "total_requests": 20,
            "success_rate": 0.5,
            "parameter_details": [{"name": "id", "status": "difference_found"}],
        }
        results = make_results(
            findings, use_collector=True, endpoints=endpoints, fuzzing_results=fuzzing
        )
        doc = json.loads(ReportGenerator().generate_json_report(results))

        assert doc["report_metadata"]["format"] == "JSON"
        assert doc["statistics"]["findings"]["total"] == len(findings)
        assert doc["fuzzing_details"]["parameters_tested"] == 4
        assert doc["parameter_testing_details"] == fuzzing["parameter_details"]
        assert len(doc["discovered_endpoints"]) == 4
        # status classification for the endpoints lacking a `status` attr
        statuses = {e["status"] for e in doc["discovered_endpoints"]}
        assert {"valid", "auth_required", "not_found", "other"} == statuses
        assert doc["summary"]["risk_assessment"] == "CRITICAL"
        assert doc["owasp_coverage"]["tested_categories"] == 1

    def test_json_endpoint_with_explicit_status_attr(self):
        ep = make_endpoint()
        ep.status = SimpleNamespace(value="confirmed")
        results = make_results([make_finding()], use_collector=False, endpoints=[ep])
        doc = json.loads(ReportGenerator().generate_json_report(results))
        assert doc["discovered_endpoints"][0]["status"] == "confirmed"

    def test_json_no_findings_minimal(self):
        results = make_results([], use_collector=False, endpoints=[])
        doc = json.loads(ReportGenerator().generate_json_report(results))
        assert doc["findings"] == []
        assert doc["statistics"]["testing"]["unique_endpoints_tested"] == 0
        assert doc["summary"]["risk_assessment"] == "MINIMAL"
        assert doc["summary"]["recommendations"]  # default recs present


# ---------------------------------------------------------------------------
# TXT
# ---------------------------------------------------------------------------


class TestGenerateTxtReport:
    def test_txt_full_sections(self):
        findings = rich_findings()
        endpoints = [make_endpoint(status_code=200)]
        endpoints += [
            make_endpoint(url=f"https://api.example.com/e{i}", status_code=500)
            for i in range(12)  # >10 to trigger the "... and N more" branch
        ]
        endpoints.append(make_endpoint(url="https://api.example.com/auth", status_code=403))
        endpoints.append(make_endpoint(url="https://api.example.com/other", status_code=302))
        fuzzing = {
            "endpoints_tested": 3,
            "parameters_tested": 5,
            "headers_tested": 1,
            "total_requests": 30,
            "success_rate": 0.33,
            "parameter_details": [
                {"name": "id", "status": "difference_found", "baseline_size": 10, "test_size": 20},
                {"name": "q", "status": "none", "baseline_size": 5},
                {"name": "p2", "status": "none", "baseline_size": 5},
                {"name": "p3", "status": "none", "baseline_size": 5},
                {"name": "p4", "status": "none", "baseline_size": 5},
                {"name": "p5", "status": "none", "baseline_size": 5},
                {"name": "p6", "status": "none", "baseline_size": 5},
            ],
        }
        results = make_results(
            findings, use_collector=True, endpoints=endpoints, fuzzing_results=fuzzing
        )
        txt = ReportGenerator().generate_txt_report(results)

        assert "APILEAK SECURITY ASSESSMENT REPORT" in txt
        assert "DISCOVERED ENDPOINTS" in txt
        assert "ACCESSIBLE ENDPOINTS" in txt
        assert "AUTHENTICATION REQUIRED" in txt
        assert "ERROR RESPONSES" in txt
        assert "more error endpoints" in txt
        # Redirect / <200 endpoints are now rendered (were silently dropped).
        assert "REDIRECTS / OTHER" in txt
        assert "https://api.example.com/other" in txt
        assert "FUZZING ANALYSIS" in txt
        assert "RESPONSIVE PARAMETERS" in txt
        assert "NON-RESPONSIVE PARAMETERS" in txt
        assert "more non-responsive parameters" in txt
        assert "OWASP API SECURITY TOP 10 COVERAGE" in txt
        assert "TESTED CATEGORIES" in txt
        assert "UNTESTED CATEGORIES" in txt
        assert "SECURITY FINDINGS DETAILS" in txt
        assert "PRIORITY RECOMMENDATIONS" in txt

    def test_txt_fuzzing_without_parameter_details(self):
        fuzzing = {"parameters_tested": 2, "total_requests": 3}
        results = make_results(
            [make_finding()], use_collector=False, endpoints=[], fuzzing_results=fuzzing
        )
        txt = ReportGenerator().generate_txt_report(results)
        assert "No detailed parameter results available." in txt

    def test_txt_no_findings_no_endpoints(self):
        results = make_results([], use_collector=False, endpoints=[])
        txt = ReportGenerator().generate_txt_report(results)
        assert "END OF REPORT" in txt
        assert "SECURITY FINDINGS DETAILS" not in txt


# ---------------------------------------------------------------------------
# HTML
# ---------------------------------------------------------------------------


class TestGenerateHtmlReport:
    def test_html_with_collector_and_endpoints(self):
        findings = rich_findings()
        endpoints = [
            make_endpoint(status_code=200),
            make_endpoint(url="https://api.example.com/a", status_code=403),
            make_endpoint(url="https://api.example.com/b", status_code=500),
        ]
        results = make_results(findings, use_collector=True, endpoints=endpoints)
        html = ReportGenerator().generate_html_report(results)
        assert "<html" in html.lower()
        assert "api.example.com" in html

    def test_html_findings_only_branch(self):
        results = make_results([make_finding()], use_collector=False, endpoints=[])
        html = ReportGenerator().generate_html_report(results)
        assert "<html" in html.lower()

    def test_html_no_findings(self):
        results = make_results([], use_collector=False, endpoints=[])
        html = ReportGenerator().generate_html_report(results)
        assert "<html" in html.lower()

    def test_html_escapes_xss_in_finding_fields(self):
        """Regression (audit A01): attacker-controlled finding fields reflected
        into the HTML report must be HTML-escaped by Jinja autoescape, never
        emitted as live markup."""
        xss = "<script>alert('xss')</script>"
        finding = make_finding(
            endpoint=f"/api/{xss}",
            payload=xss,
            response_snippet=xss,
        )
        results = make_results([finding], use_collector=False, endpoints=[])
        html = ReportGenerator().generate_html_report(results)
        # The raw, executable form must never appear verbatim in the output.
        assert "<script>alert('xss')</script>" not in html
        # The escaped form proves the value was rendered as inert text.
        assert "&lt;script&gt;alert(&#39;xss&#39;)&lt;/script&gt;" in html


# ---------------------------------------------------------------------------
# Helpers: risk / top vulns / recommendations
# ---------------------------------------------------------------------------


class TestHelpers:
    @pytest.mark.parametrize(
        "crit,high,med,low,expected",
        [
            (1, 0, 0, 0, "CRITICAL"),
            (0, 1, 0, 0, "HIGH"),
            (0, 0, 1, 0, "MEDIUM"),
            (0, 0, 0, 1, "LOW"),
            (0, 0, 0, 0, "MINIMAL"),
        ],
    )
    def test_risk_assessment_levels(self, crit, high, med, low, expected):
        stats = SimpleNamespace(
            critical_findings=crit, high_findings=high, medium_findings=med, low_findings=low
        )
        assert ReportGenerator()._calculate_risk_assessment(stats) == expected

    def test_top_vulnerability_categories_sorted(self):
        findings = [
            make_finding(owasp_category="API1", severity=Severity.CRITICAL),
            make_finding(owasp_category="API1", severity=Severity.HIGH),
            make_finding(owasp_category=None, category="MISC", severity=Severity.LOW),
        ]
        top = ReportGenerator()._get_top_vulnerability_categories(findings)
        assert top[0]["category"] == "API1"
        assert top[0]["critical_findings"] == 1
        assert top[0]["high_findings"] == 1

    def test_summary_recommendations_specific(self):
        findings = [
            make_finding(owasp_category="API1"),
            make_finding(owasp_category="API2"),
            make_finding(owasp_category="API3"),
            make_finding(owasp_category="API5"),
            make_finding(owasp_category="API7"),
        ]
        recs = ReportGenerator()._generate_summary_recommendations(findings)
        assert 0 < len(recs) <= 5

    def test_summary_recommendations_default(self):
        recs = ReportGenerator()._generate_summary_recommendations([])
        assert any("security configuration" in r.lower() for r in recs)


# ---------------------------------------------------------------------------
# save_reports
# ---------------------------------------------------------------------------


class TestSaveReports:
    def test_all_formats_including_sarif(self, tmp_path):
        results = make_results(rich_findings(), use_collector=True, endpoints=[make_endpoint()])
        gen = ReportGenerator(template_dir=str(tmp_path / "tpl"))
        files = gen.save_reports(
            results,
            str(tmp_path),
            scan_type="full",
            output_filename="r",
            formats=["xml", "json", "html", "txt", "sarif"],
        )
        for ext in ("xml", "json", "html", "txt", "sarif"):
            assert (tmp_path / f"r.{ext}").exists()
        formats = {f["format"] for f in files}
        assert {"metadata", "summary"}.issubset(formats)
        # summary + metadata both written
        assert any(f["format"] == "metadata" for f in files)

    def test_default_naming_without_filename(self, tmp_path):
        results = make_results([make_finding()], use_collector=False, endpoints=[])
        gen = ReportGenerator(template_dir=str(tmp_path / "tpl"))
        files = gen.save_reports(results, str(tmp_path), scan_type="dir")
        paths = [f["path"] for f in files]
        assert any("apileak_report_dir_" in p for p in paths)

    def test_empty_content_is_skipped(self, tmp_path):
        results = make_results([make_finding()], use_collector=False, endpoints=[])
        gen = ReportGenerator(template_dir=str(tmp_path / "tpl"))
        gen.generate_txt_report = lambda r: ""  # test-only instance override
        files = gen.save_reports(
            results, str(tmp_path), output_filename="r", formats=["txt", "json"]
        )
        assert not (tmp_path / "r.txt").exists()
        assert (tmp_path / "r.json").exists()
        assert all(f["format"] != "txt" for f in files)

    def test_generator_exception_recorded_in_metadata(self, tmp_path):
        results = make_results([make_finding()], use_collector=False, endpoints=[])
        gen = ReportGenerator(template_dir=str(tmp_path / "tpl"))

        def boom(_results):
            raise RuntimeError("kaboom")

        gen.generate_xml_report = boom  # test-only instance override
        gen.save_reports(results, str(tmp_path), output_filename="r", formats=["xml", "json"])

        meta_files = list(tmp_path.glob("apileak_metadata_*.json"))
        assert meta_files
        meta = json.loads(meta_files[0].read_text())
        errors = meta["report_generation"].get("errors", [])
        assert any(e["format"] == "xml" and "kaboom" in e["error"] for e in errors)
