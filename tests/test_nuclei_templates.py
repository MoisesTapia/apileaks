# SPDX-License-Identifier: Apache-2.0
# Copyright 2024-2026 Moises Tapia
#
# This file is part of APILeaks (https://github.com/MoisesTapia/apileaks),
# an API security testing tool. Licensed under the Apache License, Version
# 2.0; you may not use this file except in compliance with the License. See
# the LICENSE and NOTICE files in the project root for the full terms.

"""Tests for utils.nuclei_templates and the export-nuclei command."""

import json

import yaml
from click.testing import CliRunner

from cli.commands.export_nuclei_cmds import export_nuclei_cmd
from utils.nuclei_templates import (
    finding_to_template,
    findings_to_templates,
    template_to_yaml,
)


def _finding(**kw):
    base = {
        "category": "SSRF_BLIND_CONFIRMED",
        "owasp_category": "API7",
        "severity": "CRITICAL",
        "endpoint": "http://api.example.com/payments/notify",
        "method": "POST",
        "payload": "ssrf:body[callback_url] -> abc123.<oast>",
        "evidence": "Confirmed blind SSRF via body injection into 'callback_url'.",
        "recommendation": "Allow-list outbound destinations.",
        "status_code": 200,
    }
    base.update(kw)
    return base


def _yaml_ok(template):
    text = template_to_yaml(template)
    reparsed = yaml.safe_load(text)
    assert reparsed == template  # round-trips
    return reparsed


class TestTemplateMapping:
    def test_oob_ssrf_uses_interactsh(self):
        t = finding_to_template(_finding())
        _yaml_ok(t)
        assert t["info"]["severity"] == "critical"
        assert "oast" in t["info"]["tags"] and "api7" in t["info"]["tags"]
        req = t["http"][0]
        assert req["method"] == "POST"
        assert req["path"] == ["{{BaseURL}}/payments/notify"]
        assert "{{interactsh-url}}" in req["body"]
        assert req["matchers"][0]["part"] == "interactsh_protocol"
        assert req["matchers"][0]["words"] == ["dns", "http"]

    def test_inband_ssrf_matches_signatures(self):
        t = finding_to_template(
            _finding(
                category="SSRF_CLOUD_METADATA",
                payload="body[url]=http://169.254.169.254/",
            )
        )
        _yaml_ok(t)
        req = t["http"][0]
        m = req["matchers"][0]
        assert m["part"] == "body"
        assert "iam/security-credentials" in m["words"]

    def test_xxe_emits_xml_body_with_interactsh(self):
        t = finding_to_template(
            _finding(
                category="XXE_OOB_CONFIRMED",
                owasp_category="API8",
                endpoint="http://x/internal/xml-parse",
                payload="xxe:xml-body[variant0] -> a.<oast>",
            )
        )
        _yaml_ok(t)
        req = t["http"][0]
        assert req["headers"]["Content-Type"] == "application/xml"
        assert "<!DOCTYPE" in req["body"] and "{{interactsh-url}}" in req["body"]
        assert req["matchers"][0]["part"] == "interactsh_protocol"

    def test_cmdi_query_routed_to_body_no_space_in_path(self):
        t = finding_to_template(
            _finding(
                category="CMDI_OOB_CONFIRMED",
                owasp_category="API8",
                method="GET",
                endpoint="http://x/ping",
                payload="cmdi:query[host#0] -> a.<oast>",
            )
        )
        _yaml_ok(t)
        req = t["http"][0]
        # Shell payload moved to the body so the URL path stays valid.
        assert req["path"] == ["{{BaseURL}}/ping"]
        assert " " not in req["path"][0]
        assert "curl" in req["body"] and "{{interactsh-url}}" in req["body"]
        assert req["matchers"][0]["part"] == "interactsh_protocol"

    def test_ssti_uses_non_double_brace_engine(self):
        t = finding_to_template(
            _finding(
                category="SSTI_OOB_CONFIRMED",
                owasp_category="API8",
                endpoint="http://x/preview",
                payload="ssti:body[template#1] -> a.<oast>",
            )
        )
        _yaml_ok(t)
        body = t["http"][0]["body"]
        # Must not introduce a literal {{ that collides with Nuclei templating,
        # other than the intended {{interactsh-url}} variable.
        assert "{{interactsh-url}}" in body
        assert body.count("{{") == body.count("{{interactsh-url}}")

    def test_generic_finding_uses_status_matcher(self):
        t = finding_to_template(
            _finding(
                category="BOLA_ANONYMOUS_ACCESS",
                owasp_category="API1",
                method="GET",
                endpoint="http://x/users/1",
                payload=None,
                status_code=200,
            )
        )
        _yaml_ok(t)
        m = t["http"][0]["matchers"][0]
        assert m["type"] == "status" and m["status"] == [200]

    def test_ids_are_deterministic_and_deduped(self):
        f1 = _finding()
        f2 = _finding()  # identical -> same id
        f3 = _finding(endpoint="http://x/other")
        pairs = findings_to_templates([f1, f2, f3])
        ids = [p[0] for p in pairs]
        assert len(ids) == 2  # f1/f2 collapsed
        assert all(i.startswith("apileaks-") for i in ids)


class TestExportNucleiCommand:
    def test_writes_templates_from_report(self, tmp_path):
        report = tmp_path / "scan.json"
        report.write_text(
            json.dumps(
                {
                    "findings": [
                        _finding(),
                        _finding(
                            category="BOLA_ANONYMOUS_ACCESS",
                            severity="HIGH",
                            endpoint="http://x/users/1",
                            method="GET",
                            payload=None,
                        ),
                    ]
                }
            ),
            encoding="utf-8",
        )
        out = tmp_path / "templates"
        result = CliRunner().invoke(
            export_nuclei_cmd, [str(report), "--out", str(out)], obj={"no_banner": True}
        )
        assert result.exit_code == 0, result.output
        files = list(out.glob("*.yaml"))
        assert len(files) == 2
        for f in files:
            yaml.safe_load(f.read_text())  # every file is valid YAML

    def test_min_severity_filter(self, tmp_path):
        report = tmp_path / "scan.json"
        report.write_text(
            json.dumps(
                {
                    "findings": [
                        _finding(severity="CRITICAL"),
                        _finding(
                            category="INFO_LEAK",
                            severity="LOW",
                            endpoint="http://x/info",
                            payload=None,
                        ),
                    ]
                }
            ),
            encoding="utf-8",
        )
        out = tmp_path / "t"
        result = CliRunner().invoke(
            export_nuclei_cmd,
            [str(report), "--out", str(out), "--min-severity", "high"],
            obj={"no_banner": True},
        )
        assert result.exit_code == 0, result.output
        assert len(list(out.glob("*.yaml"))) == 1  # only the CRITICAL one
