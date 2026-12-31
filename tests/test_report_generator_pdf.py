# SPDX-License-Identifier: Apache-2.0
# Copyright 2024-2026 Moises Tapia
#
# This file is part of APILeaks (https://github.com/MoisesTapia/apileaks),
# an API security testing tool. Licensed under the Apache License, Version
# 2.0; you may not use this file except in compliance with the License. See
# the LICENSE and NOTICE files in the project root for the full terms.

"""Tests for the professional PDF report format in ReportGenerator."""
from datetime import datetime, timedelta
from types import SimpleNamespace
from uuid import uuid4

import pytest

from core.config import Severity
from utils.findings import Finding
from utils.report_generator import ReportGenerator

pytest.importorskip("reportlab")  # skip whole module when the [pdf] extra is absent


def make_finding(
    category="SQL_INJECTION",
    owasp_category="API8:2023",
    severity=Severity.CRITICAL,
    endpoint="/api/v1/search/users",
    method="GET",
    evidence="' OR 1=1-- dumped users <script>alert(1)</script>",
    payload="' OR 1=1--",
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
        evidence=evidence,
        recommendation="Use parameterized queries & output encoding.",
        payload=payload,
    )


def make_results(findings):
    now = datetime.now()
    statistics = SimpleNamespace(
        findings_count=len(findings),
        critical_findings=sum(1 for f in findings if f.severity == Severity.CRITICAL),
        high_findings=sum(1 for f in findings if f.severity == Severity.HIGH),
        medium_findings=sum(1 for f in findings if f.severity == Severity.MEDIUM),
        low_findings=sum(1 for f in findings if f.severity == Severity.LOW),
        info_findings=sum(1 for f in findings if f.severity == Severity.INFO),
        total_requests=3695,
        endpoints_discovered=5,
    )
    performance_metrics = SimpleNamespace(
        duration=timedelta(seconds=5),
        requests_per_second=2.0,
        average_response_time=0.1,
        start_time=now,
        end_time=now + timedelta(seconds=5),
    )
    return SimpleNamespace(
        scan_id="scan-1",
        target_url="https://api.example.com",
        timestamp=now,
        statistics=statistics,
        performance_metrics=performance_metrics,
        findings=findings,
        discovered_endpoints=[],
    )


def test_generate_pdf_report_returns_pdf_bytes():
    results = make_results([make_finding(), make_finding(severity=Severity.MEDIUM)])
    pdf = ReportGenerator().generate_pdf_report(results)
    assert isinstance(pdf, bytes)
    assert pdf[:4] == b"%PDF"
    assert len(pdf) > 1500


def test_generate_pdf_report_no_findings_still_valid():
    pdf = ReportGenerator().generate_pdf_report(make_results([]))
    assert pdf[:4] == b"%PDF"


def test_save_reports_pdf_writes_binary_file(tmp_path):
    results = make_results([make_finding()])
    files = ReportGenerator().save_reports(
        results, str(tmp_path), scan_type="full", formats=["pdf"]
    )
    pdf_files = [f for f in files if f.get("format") == "pdf"]
    assert len(pdf_files) == 1
    info = pdf_files[0]
    assert info["encoding"] == "binary"
    assert info["mime_type"] == "application/pdf"
    assert info["size_bytes"] > 0
    with open(info["path"], "rb") as fh:
        assert fh.read(4) == b"%PDF"


def test_save_reports_default_formats_exclude_pdf(tmp_path):
    results = make_results([make_finding()])
    files = ReportGenerator().save_reports(results, str(tmp_path), scan_type="full")
    assert not any(f.get("format") == "pdf" for f in files)
