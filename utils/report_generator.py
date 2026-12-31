# SPDX-License-Identifier: Apache-2.0
# Copyright 2024-2026 Moises Tapia
#
# This file is part of APILeaks (https://github.com/MoisesTapia/apileaks),
# an API security testing tool. Licensed under the Apache License, Version
# 2.0; you may not use this file except in compliance with the License. See
# the LICENSE and NOTICE files in the project root for the full terms.

"""
Report Generator
Multi-format report generation for scan results with enterprise-grade features
"""

import json
import xml.etree.ElementTree as ET
from datetime import datetime
from pathlib import Path
from typing import Any
from xml.dom import minidom

from jinja2 import Environment, FileSystemLoader, select_autoescape

from core.logging import get_logger
from utils.resources import templates_dir as _templates_dir

#: Directory holding the packaged Jinja2 templates. Resolved via
#: importlib.resources so it works both from a cloned repo / editable install
#: and from an installed wheel (``pip install apileaks``) run from any directory.
_TEMPLATES_DIR = Path(_templates_dir())


class ReportGenerator:
    """
    Enterprise-grade Report Generator for multi-format output

    Generates comprehensive security reports in XML (Nessus/Burp compatible),
    JSON (automation-ready), HTML (interactive), and TXT (human-readable) formats
    with precise timestamps, complete metadata, and OWASP API Security Top 10 mapping
    """

    def __init__(self, template_dir: str = "templates"):
        """
        Initialize Report Generator

        Args:
            template_dir: Directory containing report templates
        """
        self.template_dir = Path(template_dir)
        self.logger = get_logger(__name__)

        # Ensure templates directory exists
        self.template_dir.mkdir(parents=True, exist_ok=True)

        # Jinja2 environment for HTML rendering. ``autoescape`` is the root fix
        # for the stored-XSS class (audit A01/C07): every target-influenced
        # value interpolated into ``report.html`` is HTML-escaped automatically,
        # so no per-field ``html.escape`` calls are needed. Templates load from
        # the packaged ``templates/`` dir, independent of ``template_dir`` above
        # (which remains an output scratch dir for backward compatibility).
        self._jinja_env = Environment(
            loader=FileSystemLoader(str(_TEMPLATES_DIR)),
            autoescape=select_autoescape(["html", "xml"]),
            trim_blocks=True,
            lstrip_blocks=True,
        )

        # OWASP API Security Top 10 2023 mapping for reports
        self.owasp_categories = {
            "API1": "Broken Object Level Authorization",
            "API2": "Broken Authentication",
            "API3": "Broken Object Property Level Authorization",
            "API4": "Unrestricted Resource Consumption",
            "API5": "Broken Function Level Authorization",
            "API6": "Unrestricted Access to Sensitive Business Flows",
            "API7": "Server Side Request Forgery",
            "API8": "Security Misconfiguration",
            "API9": "Improper Inventory Management",
            "API10": "Unsafe Consumption of APIs",
        }

        self.logger.info(
            "Enterprise Report Generator initialized",
            template_dir=template_dir,
            supported_formats=["XML", "JSON", "HTML", "TXT"],
        )

    def generate_xml_report(self, results: Any) -> str:
        """
        Generate XML report compatible with Nessus and Burp Suite

        Produces enterprise-grade XML format with complete vulnerability details,
        CVSS-like scoring, and metadata compatible with security tools

        Args:
            results: Scan results

        Returns:
            XML report content compatible with security tools
        """
        self.logger.info("Generating enterprise XML report compatible with Nessus/Burp Suite")

        # Create root element with proper namespaces
        root = ET.Element("apileak_report")
        root.set("version", "1.0")
        root.set("xmlns", "http://apileak.security/schema/v1")
        root.set("generated_by", "APILeaks v1.1.0")

        # Scan metadata section
        scan_info = ET.SubElement(root, "scan_info")
        ET.SubElement(scan_info, "scan_id").text = results.scan_id
        ET.SubElement(scan_info, "timestamp").text = results.timestamp.isoformat() + "Z"
        ET.SubElement(scan_info, "target").text = results.target_url
        ET.SubElement(scan_info, "duration_seconds").text = str(
            results.performance_metrics.duration.total_seconds()
            if results.performance_metrics.duration
            else 0
        )
        ET.SubElement(scan_info, "tool_version").text = "APILeaks v1.1.0"
        ET.SubElement(scan_info, "scan_type").text = "API Security Assessment"
        ET.SubElement(scan_info, "safe_mode").text = str(
            getattr(getattr(results, "configuration", None), "safe_mode", False)
        ).lower()

        # Statistics section
        statistics = ET.SubElement(root, "statistics")
        ET.SubElement(statistics, "total_findings").text = str(results.statistics.findings_count)
        ET.SubElement(statistics, "critical_findings").text = str(
            results.statistics.critical_findings
        )
        ET.SubElement(statistics, "high_findings").text = str(results.statistics.high_findings)
        ET.SubElement(statistics, "medium_findings").text = str(results.statistics.medium_findings)
        ET.SubElement(statistics, "low_findings").text = str(results.statistics.low_findings)
        ET.SubElement(statistics, "info_findings").text = str(results.statistics.info_findings)
        ET.SubElement(statistics, "total_requests").text = str(results.statistics.total_requests)
        ET.SubElement(statistics, "endpoints_discovered").text = str(
            results.statistics.endpoints_discovered
        )

        # Performance metrics
        performance = ET.SubElement(root, "performance_metrics")
        ET.SubElement(performance, "requests_per_second").text = str(
            results.performance_metrics.requests_per_second
        )
        ET.SubElement(performance, "average_response_time").text = str(
            results.performance_metrics.average_response_time
        )

        # OWASP coverage section
        if hasattr(results, "findings_collector") and results.findings_collector:
            owasp_coverage = results.findings_collector.get_owasp_coverage()
            coverage_elem = ET.SubElement(root, "owasp_coverage")
            ET.SubElement(coverage_elem, "tested_categories").text = str(
                owasp_coverage["tested_categories"]
            )
            ET.SubElement(coverage_elem, "total_categories").text = str(
                owasp_coverage["total_categories"]
            )
            ET.SubElement(
                coverage_elem, "coverage_percentage"
            ).text = f"{owasp_coverage['coverage_percentage']:.1f}"

            # Individual category coverage
            categories_elem = ET.SubElement(coverage_elem, "categories")
            for category, data in owasp_coverage["categories"].items():
                cat_elem = ET.SubElement(categories_elem, "category")
                cat_elem.set("id", category)
                ET.SubElement(cat_elem, "name").text = data["description"]
                ET.SubElement(cat_elem, "tested").text = str(data["tested"]).lower()
                ET.SubElement(cat_elem, "findings_count").text = str(data["findings_count"])
                ET.SubElement(cat_elem, "risk_level").text = data["risk_level"]

        # Findings section (Nessus/Burp compatible format)
        findings_elem = ET.SubElement(root, "findings")

        findings_list = []
        if hasattr(results, "findings_collector") and results.findings_collector:
            findings_list = results.findings_collector.get_prioritized_findings()
        elif hasattr(results, "findings") and results.findings:
            findings_list = results.findings

        for finding in findings_list:
            finding_elem = ET.SubElement(findings_elem, "finding")
            finding_elem.set("id", finding.id)

            # Basic finding information
            ET.SubElement(finding_elem, "category").text = finding.category
            ET.SubElement(finding_elem, "owasp_category").text = finding.owasp_category or "N/A"
            ET.SubElement(finding_elem, "severity").text = finding.severity.value
            ET.SubElement(finding_elem, "endpoint").text = finding.endpoint
            ET.SubElement(finding_elem, "method").text = finding.method
            ET.SubElement(finding_elem, "status_code").text = str(finding.status_code)
            ET.SubElement(finding_elem, "timestamp").text = finding.timestamp.isoformat() + "Z"

            # Evidence and recommendation (CDATA for special characters)
            evidence_elem = ET.SubElement(finding_elem, "evidence")
            evidence_elem.text = finding.evidence

            recommendation_elem = ET.SubElement(finding_elem, "recommendation")
            recommendation_elem.text = finding.recommendation

            # Additional metadata
            metadata_elem = ET.SubElement(finding_elem, "metadata")
            ET.SubElement(metadata_elem, "response_size").text = str(finding.response_size)
            ET.SubElement(metadata_elem, "response_time").text = str(finding.response_time)

            if finding.payload:
                ET.SubElement(metadata_elem, "payload").text = finding.payload

            if finding.response_snippet:
                snippet_elem = ET.SubElement(metadata_elem, "response_snippet")
                snippet_elem.text = finding.response_snippet

            # Headers
            if finding.headers:
                headers_elem = ET.SubElement(metadata_elem, "headers")
                for header_name, header_value in finding.headers.items():
                    header_elem = ET.SubElement(headers_elem, "header")
                    header_elem.set("name", header_name)
                    header_elem.text = header_value

        # Discovered endpoints section
        if hasattr(results, "discovered_endpoints") and results.discovered_endpoints:
            endpoints_elem = ET.SubElement(root, "discovered_endpoints")
            for endpoint in results.discovered_endpoints:
                ep_elem = ET.SubElement(endpoints_elem, "endpoint")
                ET.SubElement(ep_elem, "url").text = endpoint.url
                ET.SubElement(ep_elem, "method").text = endpoint.method
                ET.SubElement(ep_elem, "status_code").text = str(endpoint.status_code)
                ET.SubElement(ep_elem, "response_size").text = str(endpoint.response_size)
                ET.SubElement(ep_elem, "response_time").text = str(endpoint.response_time)
                if hasattr(endpoint, "discovered_via"):
                    ET.SubElement(ep_elem, "discovered_via").text = endpoint.discovered_via

        # Convert to pretty-printed XML string.
        # minidom.parseString is called on XML we generated ourselves via ElementTree,
        # not on untrusted external input, so XXE and XML-injection risks do not apply.
        xml_str = ET.tostring(root, encoding="unicode")
        dom = minidom.parseString(xml_str)  # nosec B318
        pretty_xml = dom.toprettyxml(indent="  ")

        # Remove empty lines and fix encoding declaration
        lines = [line for line in pretty_xml.split("\n") if line.strip()]
        lines[0] = '<?xml version="1.0" encoding="UTF-8"?>'

        return "\n".join(lines)

    def generate_json_report(self, results: Any) -> str:
        """
        Generate structured JSON report for automation and integration

        Produces machine-readable JSON with complete metadata, structured findings,
        and comprehensive metrics suitable for CI/CD integration and automated processing

        Args:
            results: Scan results

        Returns:
            JSON report content with structured metadata
        """
        self.logger.info("Generating structured JSON report for automation")

        # Get discovered endpoints with detailed information
        discovered_endpoints = []
        if hasattr(results, "discovered_endpoints") and results.discovered_endpoints:
            for endpoint in results.discovered_endpoints:
                endpoint_data = {
                    "url": endpoint.url,
                    "method": endpoint.method,
                    "status_code": endpoint.status_code,
                    "response_size": endpoint.response_size,
                    "response_time": endpoint.response_time,
                    "discovered_via": getattr(endpoint, "discovered_via", "unknown"),
                    "endpoint_type": getattr(endpoint, "endpoint_type", "standard"),
                    "auth_required": getattr(endpoint, "auth_required", False),
                }

                # Add status classification
                if hasattr(endpoint, "status"):
                    endpoint_data["status"] = (
                        endpoint.status.value
                        if hasattr(endpoint.status, "value")
                        else str(endpoint.status)
                    )
                else:
                    # Classify based on status code
                    if 200 <= endpoint.status_code < 300:
                        endpoint_data["status"] = "valid"
                    elif endpoint.status_code in [401, 403]:
                        endpoint_data["status"] = "auth_required"
                    elif endpoint.status_code == 404:
                        endpoint_data["status"] = "not_found"
                    else:
                        endpoint_data["status"] = "other"

                discovered_endpoints.append(endpoint_data)

        # Get fuzzing results with detailed breakdown
        fuzzing_details = {}
        parameter_details = []

        if hasattr(results, "fuzzing_results") and results.fuzzing_results:
            fuzzing_details = {
                "endpoints_tested": results.fuzzing_results.get("endpoints_tested", 0),
                "endpoints_discovered": results.fuzzing_results.get("endpoints_discovered", 0),
                "parameters_tested": results.fuzzing_results.get("parameters_tested", 0),
                "headers_tested": results.fuzzing_results.get("headers_tested", 0),
                "total_requests": results.fuzzing_results.get("total_requests", 0),
                "success_rate": results.fuzzing_results.get("success_rate", 0.0),
            }

            # Include parameter testing details if available
            if "parameter_details" in results.fuzzing_results:
                parameter_details = results.fuzzing_results["parameter_details"]

        # Get OWASP coverage analysis
        owasp_coverage = {}
        if hasattr(results, "findings_collector") and results.findings_collector:
            owasp_coverage = results.findings_collector.get_owasp_coverage()

        # Get findings with complete details
        findings_data = []
        findings_list = []

        if hasattr(results, "findings_collector") and results.findings_collector:
            findings_list = results.findings_collector.get_prioritized_findings()
        elif hasattr(results, "findings") and results.findings:
            findings_list = results.findings

        for finding in findings_list:
            finding_data = {
                "id": finding.id,
                "scan_id": finding.scan_id,
                "category": finding.category,
                "owasp_category": finding.owasp_category,
                "owasp_description": self.owasp_categories.get(finding.owasp_category, "Unknown")
                if finding.owasp_category
                else None,
                "severity": finding.severity.value,
                "endpoint": finding.endpoint,
                "method": finding.method,
                "status_code": finding.status_code,
                "response_size": finding.response_size,
                "response_time": finding.response_time,
                "evidence": finding.evidence,
                "recommendation": finding.recommendation,
                "timestamp": finding.timestamp.isoformat() + "Z",
                "metadata": {
                    "payload": finding.payload,
                    "response_snippet": finding.response_snippet,
                    "headers": finding.headers or {},
                },
            }
            findings_data.append(finding_data)

        # Build comprehensive report structure
        report_data = {
            "report_metadata": {
                "format": "JSON",
                "version": "1.0",
                "generated_by": "APILeaks v1.1.0",
                "generated_at": datetime.now().isoformat() + "Z",
                "schema_version": "apileak-v1.0",
            },
            "scan_info": {
                "scan_id": results.scan_id,
                "timestamp": results.timestamp.isoformat() + "Z",
                "target": results.target_url,
                "duration_seconds": results.performance_metrics.duration.total_seconds()
                if results.performance_metrics.duration
                else 0,
                "scan_type": "API Security Assessment",
                "safe_mode": getattr(getattr(results, "configuration", None), "safe_mode", False),
            },
            "statistics": {
                "findings": {
                    "total": results.statistics.findings_count,
                    "by_severity": {
                        "critical": results.statistics.critical_findings,
                        "high": results.statistics.high_findings,
                        "medium": results.statistics.medium_findings,
                        "low": results.statistics.low_findings,
                        "info": results.statistics.info_findings,
                    },
                },
                "testing": {
                    "total_requests": results.statistics.total_requests,
                    "endpoints_discovered": results.statistics.endpoints_discovered,
                    "unique_endpoints_tested": len({f.endpoint for f in findings_list})
                    if findings_list
                    else 0,
                },
            },
            "performance_metrics": {
                "requests_per_second": results.performance_metrics.requests_per_second,
                "average_response_time": results.performance_metrics.average_response_time,
                "start_time": results.performance_metrics.start_time.isoformat() + "Z",
                "end_time": results.performance_metrics.end_time.isoformat() + "Z"
                if results.performance_metrics.end_time
                else None,
            },
            "owasp_coverage": owasp_coverage,
            "discovered_endpoints": discovered_endpoints,
            "fuzzing_details": fuzzing_details,
            "parameter_testing_details": parameter_details,
            "findings": findings_data,
            "summary": {
                "risk_assessment": self._calculate_risk_assessment(results.statistics),
                "top_vulnerabilities": self._get_top_vulnerability_categories(findings_list),
                "recommendations": self._generate_summary_recommendations(findings_list),
            },
        }

        return json.dumps(report_data, indent=2, ensure_ascii=False)

    def generate_sarif_report(self, results: Any) -> str:
        """
        Generate a SARIF 2.1.0 report for code scanning / CI integration.

        Extracts findings the same way as the JSON report generator and delegates
        formatting to :class:`utils.sarif_formatter.SARIFFormatter`. Produces a
        valid SARIF document even when there are zero findings.

        Args:
            results: Scan results with findings (via findings_collector or findings)

        Returns:
            SARIF 2.1.0 report content as a JSON string
        """
        self.logger.info("Generating SARIF 2.1.0 report for code scanning / CI integration")

        findings_list = []
        if hasattr(results, "findings_collector") and results.findings_collector:
            findings_list = results.findings_collector.get_prioritized_findings()
        elif hasattr(results, "findings") and results.findings:
            findings_list = results.findings

        from utils.sarif_formatter import SARIFFormatter

        return SARIFFormatter().to_json(findings_list)

    def _calculate_risk_assessment(self, statistics) -> str:
        """Calculate overall risk assessment based on findings"""
        if statistics.critical_findings > 0:
            return "CRITICAL"
        elif statistics.high_findings > 0:
            return "HIGH"
        elif statistics.medium_findings > 0:
            return "MEDIUM"
        elif statistics.low_findings > 0:
            return "LOW"
        else:
            return "MINIMAL"

    def _get_top_vulnerability_categories(self, findings_list) -> list[dict[str, Any]]:
        """Get top vulnerability categories by frequency and severity"""
        category_counts = {}
        for finding in findings_list:
            category = finding.owasp_category or finding.category
            if category not in category_counts:
                category_counts[category] = {"count": 0, "critical": 0, "high": 0}
            category_counts[category]["count"] += 1
            if finding.severity.value == "CRITICAL":
                category_counts[category]["critical"] += 1
            elif finding.severity.value == "HIGH":
                category_counts[category]["high"] += 1

        # Sort by critical findings first, then by total count
        sorted_categories = sorted(
            category_counts.items(),
            key=lambda x: (x[1]["critical"], x[1]["high"], x[1]["count"]),
            reverse=True,
        )

        return [
            {
                "category": cat,
                "description": self.owasp_categories.get(cat, cat),
                "total_findings": data["count"],
                "critical_findings": data["critical"],
                "high_findings": data["high"],
            }
            for cat, data in sorted_categories[:5]  # Top 5
        ]

    def _generate_summary_recommendations(self, findings_list) -> list[str]:
        """Generate high-level recommendations based on findings"""
        recommendations = []

        # Check for common vulnerability patterns
        categories = {f.owasp_category or f.category for f in findings_list}

        if "API1" in categories:
            recommendations.append("Implement proper object-level authorization checks")
        if "API2" in categories:
            recommendations.append("Strengthen authentication mechanisms and token validation")
        if "API3" in categories:
            recommendations.append(
                "Review data exposure and implement property-level authorization"
            )
        if "API5" in categories:
            recommendations.append("Implement function-level authorization controls")
        if "API7" in categories:
            recommendations.append("Validate and sanitize all user inputs to prevent SSRF")

        # Add general recommendations if no specific patterns found
        if not recommendations:
            recommendations.extend(
                [
                    "Review API security configuration",
                    "Implement comprehensive input validation",
                    "Add security headers and CORS policies",
                ]
            )

        return recommendations[:5]  # Limit to top 5 recommendations

    def generate_html_report(self, results: Any) -> str:
        """
        Generate interactive HTML report with charts and navigation

        Creates a comprehensive, interactive HTML report with JavaScript charts,
        responsive design, and detailed vulnerability analysis suitable for
        executive and technical audiences

        Args:
            results: Scan results

        Returns:
            Interactive HTML report content
        """
        self.logger.info("Generating interactive HTML report with charts")

        # Get findings and statistics
        findings_list = []
        if hasattr(results, "findings_collector") and results.findings_collector:
            findings_list = results.findings_collector.get_prioritized_findings()
            owasp_coverage = results.findings_collector.get_owasp_coverage()
        elif hasattr(results, "findings") and results.findings:
            findings_list = results.findings
            owasp_coverage = {"categories": {}, "coverage_percentage": 0}
        else:
            owasp_coverage = {"categories": {}, "coverage_percentage": 0}

        stats = results.statistics

        # Chart data. Passed to the template and emitted via the ``|tojson``
        # filter, which produces valid, <script>-safe JSON (replacing the old
        # ``list(...)`` repr injection).
        severity_labels = ["Critical", "High", "Medium", "Low", "Info"]
        severity_values = [
            stats.critical_findings,
            stats.high_findings,
            stats.medium_findings,
            stats.low_findings,
            stats.info_findings,
        ]

        owasp_labels: list[str] = []
        owasp_values: list[int] = []
        for category, data in owasp_coverage.get("categories", {}).items():
            if data.get("tested", False):
                owasp_labels.append(f"{category}: {data['description'][:30]}...")
                owasp_values.append(data["findings_count"])
        if not owasp_labels:
            owasp_labels = ["No OWASP findings"]
            owasp_values = [0]

        duration_seconds = (
            results.performance_metrics.duration.total_seconds()
            if results.performance_metrics.duration
            else 0
        )

        context = {
            "target_url": str(results.target_url),
            "scan_id": str(results.scan_id),
            "generated": datetime.now().strftime("%Y-%m-%d %H:%M:%S UTC"),
            "duration_str": f"{duration_seconds:.1f}",
            "stats": {
                "critical": stats.critical_findings,
                "high": stats.high_findings,
                "medium": stats.medium_findings,
                "low": stats.low_findings,
                "info": stats.info_findings,
            },
            "findings_count": len(findings_list),
            "endpoints_discovered": stats.endpoints_discovered,
            "findings": self._build_findings_rows(findings_list),
            "endpoints": self._build_endpoint_rows(results),
            "owasp_pct_str": f"{owasp_coverage.get('coverage_percentage', 0):.1f}",
            "owasp_tested": owasp_coverage.get("tested_categories", 0),
            "owasp_total": owasp_coverage.get("total_categories", 10),
            "severity_labels": severity_labels,
            "severity_values": severity_values,
            "owasp_labels": owasp_labels,
            "owasp_values": owasp_values,
        }
        context.update(self._build_executive_summary_context(results, findings_list))

        return self._jinja_env.get_template("report.html").render(**context)

    def _build_findings_rows(self, findings_list) -> list[dict[str, Any]]:
        """Build per-finding template rows for the HTML findings table.

        Values are passed raw; the template's autoescape handles all HTML
        escaping (audit A01/C07), so no manual escaping happens here. Evidence
        and recommendation are provided both in full (for the cell ``title``
        tooltip) and truncated to 100 chars (for the visible cell text).
        """
        rows: list[dict[str, Any]] = []
        for finding in findings_list:
            evidence = finding.evidence
            recommendation = finding.recommendation
            evidence_preview = evidence[:100] + "..." if len(evidence) > 100 else evidence
            recommendation_preview = (
                recommendation[:100] + "..." if len(recommendation) > 100 else recommendation
            )
            rows.append(
                {
                    "severity": finding.severity.value,
                    "severity_class": f"severity-{finding.severity.value.lower()}",
                    "category": str(finding.category),
                    "owasp": str(finding.owasp_category) if finding.owasp_category else "",
                    "endpoint": str(finding.endpoint),
                    "method": str(finding.method),
                    "evidence_full": str(evidence),
                    "evidence_preview": str(evidence_preview),
                    "recommendation_full": str(recommendation),
                    "recommendation_preview": str(recommendation_preview),
                }
            )
        return rows

    def _build_endpoint_rows(self, results) -> list[dict[str, Any]]:
        """Build per-endpoint template rows for the HTML endpoints table.

        Returns an empty list when no endpoints were discovered (the template
        then renders the "no endpoints" message). Status-code coloring mirrors
        the previous behavior: 2xx green, 401/403 yellow, >=400 orange.
        """
        if not getattr(results, "discovered_endpoints", None):
            return []
        rows: list[dict[str, Any]] = []
        for endpoint in results.discovered_endpoints:
            status_class = ""
            if 200 <= endpoint.status_code < 300:
                status_class = "severity-low"
            elif endpoint.status_code in (401, 403):
                status_class = "severity-medium"
            elif endpoint.status_code >= 400:
                status_class = "severity-high"
            rows.append(
                {
                    "url": str(endpoint.url),
                    "method": str(endpoint.method),
                    "status_code": endpoint.status_code,
                    "status_class": status_class,
                    "response_size": endpoint.response_size,
                    "response_time_str": f"{endpoint.response_time:.3f}",
                    "discovered_via": str(getattr(endpoint, "discovered_via", "unknown")),
                    "auth_required": "Yes" if getattr(endpoint, "auth_required", False) else "No",
                }
            )
        return rows

    def _build_executive_summary_context(self, results, findings_list) -> dict[str, Any]:
        """Build the executive-summary template context (risk level, key
        statistics, top vulnerability categories, priority recommendations)."""
        risk_assessment = self._calculate_risk_assessment(results.statistics)
        top_vulns = self._get_top_vulnerability_categories(findings_list)
        recommendations = self._generate_summary_recommendations(findings_list)
        return {
            "risk_assessment": risk_assessment,
            "risk_class": f"risk-{risk_assessment.lower()}",
            "total_findings": results.statistics.findings_count,
            "critical_high": (
                results.statistics.critical_findings + results.statistics.high_findings
            ),
            "total_requests_str": f"{results.statistics.total_requests:,}",
            "avg_response_time_str": (f"{results.performance_metrics.average_response_time:.3f}"),
            "top_vulns": [
                {
                    "category": str(vuln["category"]),
                    "total_findings": vuln["total_findings"],
                    "critical_findings": vuln["critical_findings"],
                }
                for vuln in top_vulns[:3]
            ],
            "recommendations": list(recommendations),
        }

    def generate_txt_report(self, results: Any) -> str:
        """
        Generate comprehensive human-readable text report

        Creates a detailed, well-formatted text report suitable for technical
        teams, with clear sections, statistics, and actionable findings

        Args:
            results: Scan results

        Returns:
            Human-readable text report content
        """
        self.logger.info("Generating comprehensive human-readable TXT report")

        # Get findings and statistics
        findings_list = []
        if hasattr(results, "findings_collector") and results.findings_collector:
            findings_list = results.findings_collector.get_prioritized_findings()
            owasp_coverage = results.findings_collector.get_owasp_coverage()
        elif hasattr(results, "findings") and results.findings:
            findings_list = results.findings
            owasp_coverage = {"categories": {}, "coverage_percentage": 0}
        else:
            owasp_coverage = {"categories": {}, "coverage_percentage": 0}

        # Calculate risk assessment
        risk_assessment = self._calculate_risk_assessment(results.statistics)

        # Get discovered endpoints with detailed breakdown
        discovered_endpoints_section = ""
        if hasattr(results, "discovered_endpoints") and results.discovered_endpoints:
            discovered_endpoints_section = "\n" + "=" * 80 + "\n"
            discovered_endpoints_section += "DISCOVERED ENDPOINTS\n"
            discovered_endpoints_section += "=" * 80 + "\n"

            # Group endpoints by status
            valid_endpoints = []
            auth_required = []
            error_endpoints = []
            other_endpoints = []

            for endpoint in results.discovered_endpoints:
                if hasattr(endpoint, "status_code"):
                    if 200 <= endpoint.status_code < 300:
                        valid_endpoints.append(endpoint)
                    elif endpoint.status_code in [401, 403]:
                        auth_required.append(endpoint)
                    elif endpoint.status_code >= 400:
                        error_endpoints.append(endpoint)
                    else:
                        other_endpoints.append(endpoint)

            if valid_endpoints:
                discovered_endpoints_section += (
                    f"\n✅ ACCESSIBLE ENDPOINTS ({len(valid_endpoints)}):\n"
                )
                discovered_endpoints_section += "-" * 50 + "\n"
                for endpoint in valid_endpoints:
                    discovered_endpoints_section += f"  {endpoint.method:6} {endpoint.url}\n"
                    discovered_endpoints_section += f"         Status: {endpoint.status_code} | Size: {endpoint.response_size}B | Time: {endpoint.response_time:.3f}s\n"
                    if hasattr(endpoint, "discovered_via"):
                        discovered_endpoints_section += (
                            f"         Found via: {endpoint.discovered_via}\n"
                        )
                    discovered_endpoints_section += "\n"

            if auth_required:
                discovered_endpoints_section += (
                    f"\n🔐 AUTHENTICATION REQUIRED ({len(auth_required)}):\n"
                )
                discovered_endpoints_section += "-" * 50 + "\n"
                for endpoint in auth_required:
                    discovered_endpoints_section += (
                        f"  {endpoint.method:6} {endpoint.url} ({endpoint.status_code})\n"
                    )
                    if hasattr(endpoint, "discovered_via"):
                        discovered_endpoints_section += (
                            f"         Found via: {endpoint.discovered_via}\n"
                        )
                    discovered_endpoints_section += "\n"

            if error_endpoints:
                discovered_endpoints_section += f"\n❌ ERROR RESPONSES ({len(error_endpoints)}):\n"
                discovered_endpoints_section += "-" * 50 + "\n"
                for endpoint in error_endpoints[:10]:  # Limit to first 10
                    discovered_endpoints_section += (
                        f"  {endpoint.method:6} {endpoint.url} ({endpoint.status_code})\n"
                    )
                if len(error_endpoints) > 10:
                    discovered_endpoints_section += (
                        f"  ... and {len(error_endpoints) - 10} more error endpoints\n"
                    )
                discovered_endpoints_section += "\n"

            # Redirects and any other <200 responses. Previously bucketed but
            # never rendered, so these endpoints silently vanished from the TXT
            # report (the JSON/XML/HTML reports already include them).
            if other_endpoints:
                discovered_endpoints_section += (
                    f"\n↪️  REDIRECTS / OTHER ({len(other_endpoints)}):\n"
                )
                discovered_endpoints_section += "-" * 50 + "\n"
                for endpoint in other_endpoints[:10]:  # Limit to first 10
                    discovered_endpoints_section += (
                        f"  {endpoint.method:6} {endpoint.url} ({endpoint.status_code})\n"
                    )
                if len(other_endpoints) > 10:
                    discovered_endpoints_section += (
                        f"  ... and {len(other_endpoints) - 10} more endpoints\n"
                    )
                discovered_endpoints_section += "\n"

        # Get fuzzing details with comprehensive breakdown
        fuzzing_section = ""
        parameters_section = ""

        if hasattr(results, "fuzzing_results") and results.fuzzing_results:
            fuzzing_section = "\n" + "=" * 80 + "\n"
            fuzzing_section += "FUZZING ANALYSIS\n"
            fuzzing_section += "=" * 80 + "\n"
            fuzzing_details = results.fuzzing_results

            fuzzing_section += f"Endpoints Tested: {fuzzing_details.get('endpoints_tested', 0)}\n"
            fuzzing_section += f"Parameters Tested: {fuzzing_details.get('parameters_tested', 0)}\n"
            fuzzing_section += f"Headers Tested: {fuzzing_details.get('headers_tested', 0)}\n"
            fuzzing_section += f"Total Requests: {fuzzing_details.get('total_requests', 0)}\n"
            fuzzing_section += f"Success Rate: {fuzzing_details.get('success_rate', 0.0):.1%}\n"

            # Add detailed parameter testing information
            if fuzzing_details.get("parameters_tested", 0) > 0:
                parameters_section = "\n" + "-" * 50 + "\n"
                parameters_section += "PARAMETER TESTING DETAILS\n"
                parameters_section += "-" * 50 + "\n"

                if "parameter_details" in fuzzing_details and fuzzing_details["parameter_details"]:
                    param_details = fuzzing_details["parameter_details"]

                    # Group by status
                    responsive_params = []
                    non_responsive_params = []

                    for param_info in param_details:
                        if param_info.get("status") == "difference_found":
                            responsive_params.append(param_info)
                        else:
                            non_responsive_params.append(param_info)

                    if responsive_params:
                        parameters_section += (
                            f"\n✅ RESPONSIVE PARAMETERS ({len(responsive_params)}):\n"
                        )
                        for param_info in responsive_params:
                            param_name = param_info.get("name", "unknown")
                            baseline_size = param_info.get("baseline_size", 0)
                            test_size = param_info.get("test_size", 0)
                            parameters_section += f"  • {param_name}: Response changed from {baseline_size}B to {test_size}B\n"

                    if non_responsive_params:
                        parameters_section += (
                            f"\n❌ NON-RESPONSIVE PARAMETERS ({len(non_responsive_params)}):\n"
                        )
                        for param_info in non_responsive_params[:5]:  # Show first 5
                            param_name = param_info.get("name", "unknown")
                            baseline_size = param_info.get("baseline_size", 0)
                            parameters_section += f"  • {param_name}: No significant response change ({baseline_size}B baseline)\n"
                        if len(non_responsive_params) > 5:
                            parameters_section += f"  ... and {len(non_responsive_params) - 5} more non-responsive parameters\n"
                else:
                    parameters_section += "No detailed parameter results available.\n"
                    parameters_section += "This usually indicates no parameters caused significant response differences.\n"

        # Generate OWASP coverage section
        owasp_section = ""
        if owasp_coverage.get("categories"):
            owasp_section = "\n" + "=" * 80 + "\n"
            owasp_section += "OWASP API SECURITY TOP 10 COVERAGE\n"
            owasp_section += "=" * 80 + "\n"
            owasp_section += (
                f"Overall Coverage: {owasp_coverage.get('coverage_percentage', 0):.1f}% "
            )
            owasp_section += f"({owasp_coverage.get('tested_categories', 0)}/{owasp_coverage.get('total_categories', 10)} categories)\n\n"

            # Show tested categories
            tested_categories = []
            untested_categories = []

            for category, data in owasp_coverage["categories"].items():
                if data.get("tested", False):
                    tested_categories.append((category, data))
                else:
                    untested_categories.append((category, data))

            if tested_categories:
                owasp_section += "✅ TESTED CATEGORIES:\n"
                owasp_section += "-" * 30 + "\n"
                for category, data in tested_categories:
                    owasp_section += f"  {category}: {data['description']}\n"
                    owasp_section += (
                        f"    Findings: {data['findings_count']} (Risk: {data['risk_level']})\n"
                    )
                    if data["critical_findings"] > 0:
                        owasp_section += f"    Critical: {data['critical_findings']}\n"
                    if data["high_findings"] > 0:
                        owasp_section += f"    High: {data['high_findings']}\n"
                    owasp_section += "\n"

            if untested_categories:
                owasp_section += "❌ UNTESTED CATEGORIES:\n"
                owasp_section += "-" * 30 + "\n"
                for category, data in untested_categories:
                    owasp_section += f"  {category}: {data['description']}\n"
                owasp_section += "\n"

        # Generate detailed findings section
        findings_section = ""
        if findings_list:
            findings_section = "\n" + "=" * 80 + "\n"
            findings_section += "SECURITY FINDINGS DETAILS\n"
            findings_section += "=" * 80 + "\n"

            # Group findings by severity
            findings_by_severity: dict[str, list[Any]] = {}
            for finding in findings_list:
                severity = finding.severity.value
                if severity not in findings_by_severity:
                    findings_by_severity[severity] = []
                findings_by_severity[severity].append(finding)

            # Display findings by severity (Critical first)
            severity_order = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
            severity_icons = {
                "CRITICAL": "🚨",
                "HIGH": "⚠️",
                "MEDIUM": "⚡",
                "LOW": "ℹ️",
                "INFO": "📋",
            }

            for severity in severity_order:
                if severity in findings_by_severity:
                    findings_section += f"\n{severity_icons[severity]} {severity} SEVERITY ({len(findings_by_severity[severity])} findings):\n"
                    findings_section += "-" * 60 + "\n"

                    for i, finding in enumerate(findings_by_severity[severity], 1):
                        findings_section += f"\n{i}. {finding.category}"
                        if finding.owasp_category:
                            findings_section += f" ({finding.owasp_category})"
                        findings_section += "\n"
                        findings_section += f"   Endpoint: {finding.method} {finding.endpoint}\n"
                        findings_section += f"   Status: {finding.status_code} | Size: {finding.response_size}B | Time: {finding.response_time:.3f}s\n"
                        findings_section += f"   Evidence: {finding.evidence}\n"
                        findings_section += f"   Recommendation: {finding.recommendation}\n"

                        if finding.payload:
                            findings_section += f"   Payload: {finding.payload}\n"

                        if finding.response_snippet:
                            snippet = (
                                finding.response_snippet[:200] + "..."
                                if len(finding.response_snippet) > 200
                                else finding.response_snippet
                            )
                            findings_section += f"   Response: {snippet}\n"

                        findings_section += (
                            f"   Timestamp: {finding.timestamp.strftime('%Y-%m-%d %H:%M:%S UTC')}\n"
                        )

        # Generate recommendations section
        recommendations_section = ""
        if findings_list:
            recommendations = self._generate_summary_recommendations(findings_list)
            if recommendations:
                recommendations_section = "\n" + "=" * 80 + "\n"
                recommendations_section += "PRIORITY RECOMMENDATIONS\n"
                recommendations_section += "=" * 80 + "\n"
                for i, rec in enumerate(recommendations, 1):
                    recommendations_section += f"{i}. {rec}\n"

        # Build the complete report
        txt_content = f"""
{"=" * 80}
APILEAK SECURITY ASSESSMENT REPORT
{"=" * 80}

SCAN INFORMATION:
{"-" * 20}
Scan ID:           {results.scan_id}
Target:            {results.target_url}
Timestamp:         {results.timestamp.strftime("%Y-%m-%d %H:%M:%S UTC")}
Duration:          {results.performance_metrics.duration.total_seconds() if results.performance_metrics.duration else 0:.2f} seconds
Tool Version:      APILeaks v1.1.0
Report Generated:  {datetime.now().strftime("%Y-%m-%d %H:%M:%S UTC")}

EXECUTIVE SUMMARY:
{"-" * 20}
Overall Risk Level: {risk_assessment}
Total Findings:     {results.statistics.findings_count}
Critical Findings:  {results.statistics.critical_findings}
High Findings:      {results.statistics.high_findings}
Medium Findings:    {results.statistics.medium_findings}
Low Findings:       {results.statistics.low_findings}
Info Findings:      {results.statistics.info_findings}

PERFORMANCE METRICS:
{"-" * 20}
Total Requests:     {results.statistics.total_requests:,}
Requests/Second:    {results.performance_metrics.requests_per_second:.2f}
Avg Response Time:  {results.performance_metrics.average_response_time:.3f}s
Endpoints Found:    {results.statistics.endpoints_discovered}
{fuzzing_section}
{parameters_section}
{discovered_endpoints_section}
{owasp_section}
{findings_section}
{recommendations_section}

{"=" * 80}
END OF REPORT
{"=" * 80}

Generated by APILeaks v1.1.0 - Enterprise API Security Testing Tool
For support and documentation: https://github.com/apileak/apileak
"""

        return txt_content

    def _extract_findings(self, results: Any) -> tuple[list[Any], dict[str, Any]]:
        """Return (findings_list, owasp_coverage) from a results object.

        Mirrors the extraction used by the JSON/TXT generators so every format
        sees the same prioritized finding set.
        """
        owasp_coverage: dict[str, Any] = {"categories": {}, "coverage_percentage": 0}
        if getattr(results, "findings_collector", None):
            return (
                results.findings_collector.get_prioritized_findings(),
                results.findings_collector.get_owasp_coverage(),
            )
        if getattr(results, "findings", None):
            return list(results.findings), owasp_coverage
        return [], owasp_coverage

    def generate_pdf_report(self, results: Any) -> bytes:
        """Generate a professional, print-ready PDF report (returns raw bytes).

        Requires the optional ``reportlab`` dependency (``pip install
        'apileaks[pdf]'``). Layout: cover page with a risk banner, an executive
        summary (severity breakdown + OWASP coverage), a findings overview table,
        and a detailed section per finding (endpoint, evidence, recommendation).
        """
        from html import escape as _esc
        from io import BytesIO

        try:
            from reportlab.lib import colors
            from reportlab.lib.enums import TA_CENTER
            from reportlab.lib.pagesizes import A4
            from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
            from reportlab.lib.units import mm
            from reportlab.platypus import (
                HRFlowable,
                PageBreak,
                Paragraph,
                SimpleDocTemplate,
                Spacer,
                Table,
                TableStyle,
            )
        except ImportError as exc:  # pragma: no cover - exercised via a skip in tests
            raise RuntimeError(
                "PDF report generation requires 'reportlab'. "
                "Install it with: pip install 'apileaks[pdf]'"
            ) from exc

        self.logger.info("Generating professional PDF report")

        findings_list, owasp_coverage = self._extract_findings(results)
        stats = results.statistics
        risk = self._calculate_risk_assessment(stats)

        sev_palette = {
            "CRITICAL": colors.HexColor("#7f1d1d"),
            "HIGH": colors.HexColor("#b91c1c"),
            "MEDIUM": colors.HexColor("#b45309"),
            "LOW": colors.HexColor("#1d4ed8"),
            "INFO": colors.HexColor("#334155"),
        }
        brand = colors.HexColor("#0f172a")
        accent = colors.HexColor("#2563eb")

        styles = getSampleStyleSheet()
        styles.add(
            ParagraphStyle(
                "Cover",
                parent=styles["Title"],
                fontSize=26,
                leading=30,
                textColor=brand,
                alignment=TA_CENTER,
                spaceAfter=6,
            )
        )
        styles.add(
            ParagraphStyle(
                "CoverSub",
                parent=styles["Normal"],
                fontSize=12,
                textColor=colors.HexColor("#475569"),
                alignment=TA_CENTER,
            )
        )
        styles.add(
            ParagraphStyle(
                "H2",
                parent=styles["Heading2"],
                textColor=brand,
                fontSize=15,
                spaceBefore=14,
                spaceAfter=6,
            )
        )
        styles.add(
            ParagraphStyle(
                "FindTitle",
                parent=styles["Heading3"],
                textColor=brand,
                fontSize=12,
                spaceBefore=12,
                spaceAfter=2,
            )
        )
        styles.add(ParagraphStyle("Body", parent=styles["Normal"], fontSize=9.5, leading=13))
        styles.add(
            ParagraphStyle(
                "Label", parent=styles["Normal"], fontSize=8, textColor=colors.HexColor("#64748b")
            )
        )

        def _p(text: str, style: str = "Body") -> Paragraph:
            return Paragraph(_esc(str(text)) if text is not None else "", styles[style])

        story: list[Any] = []

        # ── Cover ─────────────────────────────────────────────────────────
        story.append(Spacer(1, 55 * mm))
        story.append(Paragraph("APILeaks", styles["Cover"]))
        story.append(Paragraph("API Security Assessment Report", styles["CoverSub"]))
        story.append(Spacer(1, 10 * mm))
        risk_color = {
            "CRITICAL": sev_palette["CRITICAL"],
            "HIGH": sev_palette["HIGH"],
            "MEDIUM": sev_palette["MEDIUM"],
            "LOW": sev_palette["LOW"],
            "MINIMAL": sev_palette["INFO"],
            "INFO": sev_palette["INFO"],
        }.get(str(risk).upper(), accent)
        banner = Table(
            [
                [
                    Paragraph(
                        f"<b>Overall risk: {_esc(str(risk)).upper()}</b>",
                        ParagraphStyle(
                            "rb",
                            parent=styles["Normal"],
                            fontSize=13,
                            textColor=colors.white,
                            alignment=TA_CENTER,
                        ),
                    )
                ]
            ],
            colWidths=[120 * mm],
        )
        banner.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, -1), risk_color),
                    ("TOPPADDING", (0, 0), (-1, -1), 8),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
                    ("ALIGN", (0, 0), (-1, -1), "CENTER"),
                ]
            )
        )
        story.append(banner)
        story.append(Spacer(1, 12 * mm))
        meta_rows = [
            ["Target", str(getattr(results, "target_url", "-"))],
            ["Scan ID", str(getattr(results, "scan_id", "-"))],
            ["Generated", datetime.now().strftime("%Y-%m-%d %H:%M:%S")],
            ["Total findings", str(stats.findings_count)],
        ]
        meta = Table([[_p(k, "Label"), _p(v)] for k, v in meta_rows], colWidths=[40 * mm, 100 * mm])
        meta.setStyle(
            TableStyle(
                [
                    ("LINEBELOW", (0, 0), (-1, -1), 0.3, colors.HexColor("#e2e8f0")),
                    ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                    ("TOPPADDING", (0, 0), (-1, -1), 5),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
                ]
            )
        )
        tbl_wrap = Table([[meta]], colWidths=[140 * mm])
        tbl_wrap.setStyle(TableStyle([("ALIGN", (0, 0), (-1, -1), "CENTER")]))
        story.append(tbl_wrap)
        story.append(PageBreak())

        # ── Executive summary ─────────────────────────────────────────────
        story.append(Paragraph("Executive Summary", styles["H2"]))
        story.append(HRFlowable(width="100%", thickness=1, color=accent, spaceAfter=8))
        sev_data = [["Severity", "Count"]]
        for label, value in (
            ("Critical", stats.critical_findings),
            ("High", stats.high_findings),
            ("Medium", stats.medium_findings),
            ("Low", stats.low_findings),
            ("Info", stats.info_findings),
        ):
            sev_data.append([label, str(value)])
        sev_table = Table(sev_data, colWidths=[60 * mm, 30 * mm])
        sev_style = [
            ("BACKGROUND", (0, 0), (-1, 0), brand),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTSIZE", (0, 0), (-1, -1), 9.5),
            ("GRID", (0, 0), (-1, -1), 0.3, colors.HexColor("#e2e8f0")),
            ("TOPPADDING", (0, 0), (-1, -1), 5),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
        ]
        for i, (label, _k) in enumerate(
            [("CRITICAL", 0), ("HIGH", 0), ("MEDIUM", 0), ("LOW", 0), ("INFO", 0)], start=1
        ):
            sev_style.append(("TEXTCOLOR", (0, i), (0, i), sev_palette[label]))
        sev_table.setStyle(TableStyle(sev_style))
        story.append(sev_table)
        story.append(Spacer(1, 6 * mm))
        cov_pct = owasp_coverage.get("coverage_percentage", 0)
        story.append(
            _p(
                f"OWASP API Security Top 10 coverage: <b>{cov_pct}%</b>. "
                f"Total requests issued: <b>{getattr(stats, 'total_requests', 0):,}</b>. "
                f"Endpoints discovered: <b>{getattr(stats, 'endpoints_discovered', 0)}</b>."
            )
        )
        recs = self._generate_summary_recommendations(findings_list)
        if recs:
            story.append(Spacer(1, 4 * mm))
            story.append(Paragraph("Priority recommendations", styles["FindTitle"]))
            for rec in list(recs)[:5]:
                story.append(_p(f"• {rec}"))

        # ── Findings overview table ───────────────────────────────────────
        story.append(Paragraph("Findings Overview", styles["H2"]))
        story.append(HRFlowable(width="100%", thickness=1, color=accent, spaceAfter=8))
        if not findings_list:
            story.append(_p("No findings were reported for this scan."))
        else:
            header = ["#", "Severity", "OWASP", "Method", "Endpoint"]
            rows = [header]
            for idx, f in enumerate(findings_list, start=1):
                rows.append(
                    [
                        str(idx),
                        f.severity.value.upper(),
                        str(f.owasp_category or "-"),
                        str(f.method),
                        Paragraph(_esc(str(f.endpoint)), styles["Body"]),
                    ]
                )
            ov = Table(rows, colWidths=[10 * mm, 22 * mm, 20 * mm, 18 * mm, 100 * mm], repeatRows=1)
            ov_style = [
                ("BACKGROUND", (0, 0), (-1, 0), brand),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTSIZE", (0, 0), (-1, -1), 8.5),
                ("GRID", (0, 0), (-1, -1), 0.3, colors.HexColor("#e2e8f0")),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ("TOPPADDING", (0, 0), (-1, -1), 4),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f8fafc")]),
            ]
            for i, f in enumerate(findings_list, start=1):
                ov_style.append(
                    ("TEXTCOLOR", (1, i), (1, i), sev_palette.get(f.severity.value.upper(), brand))
                )
            ov.setStyle(TableStyle(ov_style))
            story.append(ov)

            # ── Detailed findings ─────────────────────────────────────────
            story.append(PageBreak())
            story.append(Paragraph("Detailed Findings", styles["H2"]))
            story.append(HRFlowable(width="100%", thickness=1, color=accent, spaceAfter=4))
            for idx, f in enumerate(findings_list, start=1):
                sev = f.severity.value.upper()
                story.append(
                    Paragraph(f"{idx}. [{_esc(sev)}] {_esc(str(f.category))}", styles["FindTitle"])
                )
                story.append(
                    _p(
                        f"<b>OWASP:</b> {_esc(str(f.owasp_category or '-'))}  "
                        f"<b>Method:</b> {_esc(str(f.method))}  "
                        f"<b>Status:</b> {_esc(str(getattr(f, 'status_code', '-')))}"
                    )
                )
                story.append(_p(f"<b>Endpoint:</b> {_esc(str(f.endpoint))}"))
                if getattr(f, "payload", None):
                    story.append(_p(f"<b>Payload:</b> {_esc(str(f.payload))}"))
                if f.evidence:
                    story.append(_p(f"<b>Evidence:</b> {_esc(str(f.evidence))[:1500]}"))
                if f.recommendation:
                    story.append(_p(f"<b>Recommendation:</b> {_esc(str(f.recommendation))[:1500]}"))
                story.append(
                    HRFlowable(
                        width="100%",
                        thickness=0.3,
                        color=colors.HexColor("#e2e8f0"),
                        spaceBefore=6,
                        spaceAfter=2,
                    )
                )

        def _decorate(canvas, doc_):  # page header/footer with page numbers
            canvas.saveState()
            canvas.setFont("Helvetica", 7.5)
            canvas.setFillColor(colors.HexColor("#94a3b8"))
            canvas.drawString(18 * mm, 10 * mm, "APILeaks — Confidential")
            canvas.drawRightString(A4[0] - 18 * mm, 10 * mm, f"Page {doc_.page}")
            canvas.restoreState()

        buf = BytesIO()
        doc = SimpleDocTemplate(
            buf,
            pagesize=A4,
            leftMargin=18 * mm,
            rightMargin=18 * mm,
            topMargin=18 * mm,
            bottomMargin=18 * mm,
            title="APILeaks API Security Assessment",
            author="APILeaks",
        )
        doc.build(story, onFirstPage=_decorate, onLaterPages=_decorate)
        return buf.getvalue()

    def save_reports(
        self,
        results: Any,
        output_dir: str,
        scan_type: str = "full",
        output_filename: str | None = None,
        formats: list[str] | None = None,
    ) -> list[dict[str, Any]]:
        # Return type corrected to list[dict[str, Any]]: this returns
        # `generated_files` (file_info records), not plain path strings — the
        # previous `-> list[str]` signature didn't match (see
        # technical-debt/audit-2026-12-full-module-audit.md (Apéndice A)). `cli/runner.py`'s caller
        # was fixed in the same pass to read `report_file["path"]` instead of
        # treating each entry as a string.
        """
        Save comprehensive reports in all configured formats with precise timestamps

        Generates and saves reports in XML (Nessus/Burp compatible), JSON (automation-ready),
        HTML (interactive), TXT (human-readable), and SARIF (CI/code scanning) formats
        with complete metadata

        Args:
            results: Scan results with findings and statistics
            output_dir: Output directory for reports
            scan_type: Type of scan (dir, param, full) for naming
            output_filename: Custom filename (without extension) for reports
            formats: Optional list of format names to generate. When None (default),
                the original four formats (xml, json, html, txt) are generated for
                backward compatibility. When provided, exactly those formats are
                generated (intersected with the known formats map, which includes
                "sarif").

        Returns:
            List of generated report file paths with metadata
        """
        output_path = Path(output_dir)
        output_path.mkdir(parents=True, exist_ok=True)

        generated_files = []
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")

        # Enhanced report generation with error handling and validation
        formats_all: dict[str, dict[str, Any]] = {
            "xml": {
                "generator": self.generate_xml_report,
                "description": "XML report compatible with Nessus and Burp Suite",
                "mime_type": "application/xml",
            },
            "json": {
                "generator": self.generate_json_report,
                "description": "Structured JSON report for automation and CI/CD",
                "mime_type": "application/json",
            },
            "html": {
                "generator": self.generate_html_report,
                "description": "Interactive HTML report with charts and navigation",
                "mime_type": "text/html",
            },
            "txt": {
                "generator": self.generate_txt_report,
                "description": "Human-readable text report for technical teams",
                "mime_type": "text/plain",
            },
            "sarif": {
                "generator": self.generate_sarif_report,
                "description": "SARIF 2.1.0 report for code scanning / CI integration",
                "mime_type": "application/sarif+json",
            },
            "pdf": {
                "generator": self.generate_pdf_report,
                "description": "Professional print-ready PDF report",
                "mime_type": "application/pdf",
            },
        }

        # Honor configured formats when provided. When `formats` is None,
        # preserve the original behavior (xml, json, html, txt). When provided,
        # generate exactly those formats that are known.
        # Named distinctly from the `formats` parameter (list[str] | None of
        # requested format names) instead of reassigning it to a dict —
        # reusing the parameter name for a different type was confusing and
        # is what mypy was flagging here (see
        # technical-debt/audit-2026-12-full-module-audit.md (Apéndice A)); behavior is unchanged.
        if formats is not None:
            selected_formats = {name: info for name, info in formats_all.items() if name in formats}
        else:
            selected_formats = {
                name: info
                for name, info in formats_all.items()
                if name in ("xml", "json", "html", "txt")
            }

        # Generate metadata file
        metadata = {
            "report_generation": {
                "timestamp": datetime.now().isoformat() + "Z",
                "tool_version": "APILeaks v1.1.0",
                "scan_id": results.scan_id,
                "target": results.target_url,
                "scan_type": scan_type,
                "formats_generated": [],
                "total_findings": results.statistics.findings_count,
                "critical_findings": results.statistics.critical_findings,
                "generation_duration_seconds": 0,
            }
        }

        generation_start = datetime.now()

        for format_name, format_info in selected_formats.items():
            try:
                self.logger.info(
                    "Generating report", format=format_name, description=format_info["description"]
                )

                format_start = datetime.now()
                content = format_info["generator"](results)
                format_duration = (datetime.now() - format_start).total_seconds()

                # Binary formats (e.g. PDF) return bytes and are written in
                # binary mode; text formats return str and are validated/written
                # as UTF-8 text.
                is_binary = isinstance(content, bytes | bytearray)

                # Validate content
                if not content or (not is_binary and len(content.strip()) == 0):
                    self.logger.warning("Empty content generated", format=format_name)
                    continue

                # Use custom filename if provided, otherwise use default naming
                if output_filename:
                    filename = f"{output_filename}.{format_name}"
                else:
                    filename = f"apileak_report_{scan_type}_{timestamp}.{format_name}"

                filepath = output_path / filename

                # Write file with the appropriate mode/encoding
                if is_binary:
                    encoding = "binary"
                    with open(filepath, "wb") as fbin:
                        fbin.write(content)
                else:
                    encoding = "utf-8"
                    with open(filepath, "w", encoding=encoding, newline="") as f:
                        f.write(content)

                # Verify file was written correctly
                file_size = filepath.stat().st_size
                if file_size == 0:
                    self.logger.error(
                        "Generated file is empty", format=format_name, path=str(filepath)
                    )
                    continue

                file_info = {
                    "path": str(filepath),
                    "format": format_name,
                    "description": format_info["description"],
                    "mime_type": format_info["mime_type"],
                    "size_bytes": file_size,
                    "generation_time_seconds": format_duration,
                    "encoding": encoding,
                }

                generated_files.append(file_info)
                metadata["report_generation"]["formats_generated"].append(
                    {
                        "format": format_name,
                        "filename": filename,
                        "size_bytes": file_size,
                        "generation_time_seconds": format_duration,
                    }
                )

                self.logger.info(
                    "Report generated successfully",
                    format=format_name,
                    path=str(filepath),
                    size_mb=file_size / 1024 / 1024,
                    generation_time=format_duration,
                )

            except Exception as e:
                self.logger.error(
                    "Failed to generate report",
                    format=format_name,
                    error=str(e),
                    error_type=type(e).__name__,
                )

                # Add error info to metadata
                metadata["report_generation"].setdefault("errors", []).append(
                    {"format": format_name, "error": str(e), "error_type": type(e).__name__}
                )

        # Calculate total generation time
        total_duration = (datetime.now() - generation_start).total_seconds()
        metadata["report_generation"]["generation_duration_seconds"] = total_duration

        # Save metadata file
        try:
            metadata_filename = f"apileak_metadata_{scan_type}_{timestamp}.json"
            metadata_filepath = output_path / metadata_filename

            with open(metadata_filepath, "w", encoding="utf-8") as f:
                json.dump(metadata, f, indent=2, ensure_ascii=False)

            metadata_info = {
                "path": str(metadata_filepath),
                "format": "metadata",
                "description": "Report generation metadata and statistics",
                "mime_type": "application/json",
                "size_bytes": metadata_filepath.stat().st_size,
                "generation_time_seconds": 0,
                "encoding": "utf-8",
            }

            generated_files.append(metadata_info)

            self.logger.info("Metadata file generated", path=str(metadata_filepath))

        except Exception as e:
            self.logger.error(
                "Failed to generate metadata file",
                error=str(e),
                error_type=type(e).__name__,
                exc_info=True,
            )

        # Generate summary report
        try:
            summary_content = self._generate_summary_report(
                results, generated_files, total_duration
            )
            summary_filename = f"apileak_summary_{scan_type}_{timestamp}.txt"
            summary_filepath = output_path / summary_filename

            with open(summary_filepath, "w", encoding="utf-8") as f:
                f.write(summary_content)

            summary_info = {
                "path": str(summary_filepath),
                "format": "summary",
                "description": "Executive summary of report generation",
                "mime_type": "text/plain",
                "size_bytes": summary_filepath.stat().st_size,
                "generation_time_seconds": 0,
                "encoding": "utf-8",
            }

            generated_files.append(summary_info)

        except Exception as e:
            self.logger.error(
                "Failed to generate summary report",
                error=str(e),
                error_type=type(e).__name__,
                exc_info=True,
            )

        self.logger.info(
            "Report generation completed",
            files_generated=len([f for f in generated_files if f["format"] != "metadata"]),
            total_size_mb=sum(f["size_bytes"] for f in generated_files) / 1024 / 1024,
            total_duration=total_duration,
            output_directory=str(output_path),
        )

        return generated_files

    def _generate_summary_report(
        self, results: Any, generated_files: list[dict], generation_duration: float
    ) -> str:
        """Generate executive summary of report generation"""

        summary = f"""
APILeaks Report Generation Summary
================================

Scan Information:
- Scan ID: {results.scan_id}
- Target: {results.target_url}
- Timestamp: {results.timestamp.strftime("%Y-%m-%d %H:%M:%S UTC")}
- Duration: {results.performance_metrics.duration.total_seconds() if results.performance_metrics.duration else 0:.2f}s

Report Generation:
- Generated: {datetime.now().strftime("%Y-%m-%d %H:%M:%S UTC")}
- Generation Time: {generation_duration:.2f}s
- Files Created: {len([f for f in generated_files if f["format"] not in ["metadata", "summary"]])}
- Total Size: {sum(f["size_bytes"] for f in generated_files) / 1024 / 1024:.2f} MB

Generated Files:
"""

        for file_info in generated_files:
            if file_info["format"] not in ["metadata", "summary"]:
                summary += f"- {file_info['format'].upper()}: {Path(file_info['path']).name} "
                summary += f"({file_info['size_bytes'] / 1024:.1f} KB)\n"
                summary += f"  {file_info['description']}\n"

        summary += f"""
Findings Summary:
- Total: {results.statistics.findings_count}
- Critical: {results.statistics.critical_findings}
- High: {results.statistics.high_findings}
- Medium: {results.statistics.medium_findings}
- Low: {results.statistics.low_findings}
- Info: {results.statistics.info_findings}

Performance:
- Requests: {results.statistics.total_requests:,}
- Endpoints: {results.statistics.endpoints_discovered}
- Req/sec: {results.performance_metrics.requests_per_second:.2f}

Generated by APILeaks v1.1.0
"""

        return summary
