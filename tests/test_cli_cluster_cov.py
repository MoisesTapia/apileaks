"""Coverage-focused tests for the CLI cluster.

Targets the previously-uncovered branches of:

* ``cli/module_options.py``        — per-module option appliers (auth/ssrf/pp/…)
* ``cli/parsers.py``               — pure input parsers / validators
* ``cli/commands/mcp_cmds.py``     — ``mcp-server`` / ``mcp-audit`` commands
* ``cli/runner.py``                — ``run_enhanced_apileak`` + helpers
* ``cli/output.py``                — console render helpers
* ``cli/commands/wordlist_cmds.py``— ``wordlist list/fetch/cache``
* ``cli/commands/version_cmd.py``  — ``version`` update-check surface
* ``cli/commands/replay_cmds.py``  — ``replay`` command
* ``modules/owasp/registry.py``    — OWASP module registry
* ``cli/shared_options.py``        — transversal option validators
* ``cli/owasp_descriptors.py``     — descriptor lookup

These are tests only: no source/config/existing tests are modified. All heavy
work (engine, MCP server, HTTP, wordlist download) is mocked so there is no real
network, subprocess, or socket activity.
"""

from __future__ import annotations

import asyncio
import json
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import click
import pytest
from click.testing import CliRunner

from cli import module_options as mo
from cli import output, parsers, runner
from cli import owasp_descriptors as desc
from cli import shared_options as so
from cli.commands.mcp_cmds import mcp_audit_cmd, mcp_server_cmd
from cli.commands.replay_cmds import replay_cmd
from cli.commands.version_cmd import version_cmd
from cli.commands.wordlist_cmds import wordlist_cache, wordlist_fetch, wordlist_list
from core.config import ConfigurationManager, Severity
from modules.owasp.registry import OWASPModule, OWASPModuleRegistry

# ===========================================================================
# cli/parsers.py
# ===========================================================================


class TestParseResponseCodes:
    def test_empty_returns_empty(self):
        assert parsers.parse_response_codes("") == []

    def test_single_range_and_dedup_sort(self):
        assert parsers.parse_response_codes("200,200-202") == [200, 201, 202]

    def test_invalid_range_warns(self, capsys):
        assert parsers.parse_response_codes("200-abc,201") == [201]
        assert "Invalid range format" in capsys.readouterr().err

    def test_invalid_single_warns(self, capsys):
        assert parsers.parse_response_codes("xx,404") == [404]
        assert "Invalid response code" in capsys.readouterr().err


class TestParseStatusCodes:
    def test_empty(self):
        assert parsers.parse_status_codes("") == []

    def test_range_and_single(self):
        assert parsers.parse_status_codes("500-501,200") == [200, 500, 501]

    def test_invalid_range_warns(self, capsys):
        assert parsers.parse_status_codes("x-y") == []
        assert "status code range" in capsys.readouterr().err

    def test_invalid_single_warns(self, capsys):
        assert parsers.parse_status_codes("nope") == []
        assert "Invalid status code" in capsys.readouterr().err


class TestParseStatusCodesWithClasses:
    def test_empty(self):
        assert parsers.parse_status_codes_with_classes("") == []

    def test_class_token_expands(self):
        codes = parsers.parse_status_codes_with_classes("4xx")
        assert codes[0] == 400 and codes[-1] == 499 and len(codes) == 100

    def test_blank_token_skipped_and_plain_codes(self):
        assert parsers.parse_status_codes_with_classes(" ,200,201") == [200, 201]


class TestValidateConfirmHits:
    def test_none_ok(self):
        assert parsers._validate_confirm_hits(None, None, None) is None

    def test_valid(self):
        assert parsers._validate_confirm_hits(None, None, 3) == 3

    def test_below_one_rejected(self):
        with pytest.raises(click.BadParameter):
            parsers._validate_confirm_hits(None, None, 0)


class TestAssertReadable:
    def test_missing_path(self, tmp_path):
        with pytest.raises(click.BadParameter, match="does not exist"):
            parsers._assert_readable(str(tmp_path / "nope"), "--x")

    def test_directory_not_file(self, tmp_path):
        with pytest.raises(click.BadParameter, match="cannot be read"):
            parsers._assert_readable(str(tmp_path), "--x")

    def test_readable_file_ok(self, tmp_path):
        f = tmp_path / "ok.pem"
        f.write_text("x")
        # No exception means success.
        parsers._assert_readable(str(f), "--x")


class TestValidateHeaderOptions:
    def test_ok(self):
        parsers.validate_header_options(["A: b"])

    def test_malformed_exits(self, capsys):
        with pytest.raises(SystemExit):
            parsers.validate_header_options(["bad"])
        assert "Malformed --header" in capsys.readouterr().err


class TestLoadUserAgentsFromFile:
    def test_reads_filtering_comments(self, tmp_path):
        f = tmp_path / "ua.txt"
        f.write_text("# comment\n\nAgent1\nAgent2\n")
        assert parsers.load_user_agents_from_file(str(f)) == ["Agent1", "Agent2"]

    def test_empty_exits(self, tmp_path, capsys):
        f = tmp_path / "ua.txt"
        f.write_text("# only comment\n")
        with pytest.raises(SystemExit):
            parsers.load_user_agents_from_file(str(f))
        assert "No valid user agents" in capsys.readouterr().err

    def test_read_error_exits(self, tmp_path, capsys):
        with pytest.raises(SystemExit):
            parsers.load_user_agents_from_file(str(tmp_path / "missing.txt"))
        assert "Error reading user agent file" in capsys.readouterr().err


class TestValidateUserAgentOptions:
    def test_conflict_exits(self, capsys):
        with pytest.raises(SystemExit):
            parsers.validate_user_agent_options(True, "custom", None)
        assert "Only one user agent option" in capsys.readouterr().err

    def test_missing_file_exits(self, capsys):
        with pytest.raises(SystemExit):
            parsers.validate_user_agent_options(False, None, "/no/such/file")
        assert "User agent file not found" in capsys.readouterr().err

    def test_ok_single(self):
        parsers.validate_user_agent_options(True, None, None)


class TestParseTargetFile:
    def test_prefixes_and_skips(self, tmp_path):
        f = tmp_path / "t.txt"
        f.write_text("# c\n\napi.example.com\nhttp://h/\n")
        assert parsers.parse_target_file(str(f)) == [
            "https://api.example.com",
            "http://h/",
        ]

    def test_unreadable_raises(self, tmp_path):
        with pytest.raises(click.BadParameter, match="cannot be read"):
            parsers.parse_target_file(str(tmp_path / "nope.txt"))


class TestResolveTargets:
    def test_target_only(self):
        assert parsers.resolve_targets("http://a", None, None, usage_hint="h") == ["http://a"]

    def test_file_with_dedup_and_max_hosts(self, tmp_path):
        f = tmp_path / "t.txt"
        f.write_text("http://a\nhttp://b\nhttp://c\n")
        out = parsers.resolve_targets("http://a", str(f), 2, usage_hint="h")
        assert out == ["http://a", "http://b"]

    def test_file_only(self, tmp_path):
        f = tmp_path / "t.txt"
        f.write_text("http://a\n")
        assert parsers.resolve_targets(None, str(f), None, usage_hint="h") == ["http://a"]

    def test_empty_file_exits(self, tmp_path, capsys):
        f = tmp_path / "t.txt"
        f.write_text("# only comment\n")
        with pytest.raises(SystemExit):
            parsers.resolve_targets(None, str(f), None, usage_hint="h")
        assert "contains no valid targets" in capsys.readouterr().err

    def test_unreadable_file_exits(self, tmp_path, capsys):
        with pytest.raises(SystemExit):
            parsers.resolve_targets(None, str(tmp_path / "x.txt"), None, usage_hint="h")
        assert "Error:" in capsys.readouterr().err

    def test_neither_exits(self, capsys):
        with pytest.raises(SystemExit):
            parsers.resolve_targets(None, None, None, usage_hint="  hint")
        assert "Either --target" in capsys.readouterr().err


class TestPrepareOutputFilename:
    def test_none(self):
        assert parsers.prepare_output_filename(None) is None

    def test_strips_path_and_ext(self):
        assert parsers.prepare_output_filename("/a/b/report.json") == "report"


class TestParseSelectionIndices:
    def test_empty_returns_none(self):
        assert parsers._parse_selection_indices("  ", 5) is None

    def test_simple_and_range(self):
        assert parsers._parse_selection_indices("1,3-5", 5) == [1, 3, 4, 5]

    def test_blank_token(self):
        assert parsers._parse_selection_indices("1,,2", 5) is None

    def test_bad_range_parts(self):
        assert parsers._parse_selection_indices("1-2-3", 5) is None

    def test_non_digit_range(self):
        assert parsers._parse_selection_indices("a-b", 5) is None

    def test_reversed_range(self):
        assert parsers._parse_selection_indices("4-2", 5) is None

    def test_range_out_of_bounds(self):
        assert parsers._parse_selection_indices("4-6", 5) is None

    def test_non_digit_single(self):
        assert parsers._parse_selection_indices("x", 5) is None

    def test_single_out_of_bounds(self):
        assert parsers._parse_selection_indices("9", 5) is None


class TestRequireTargetOrConfig:
    def test_config_path(self):
        parsers._require_target_or_config({}, "cfg.yaml")

    def test_target(self):
        parsers._require_target_or_config({"target": "http://a"}, None)

    def test_target_file(self):
        parsers._require_target_or_config({"target_file": "t.txt"}, None)

    def test_env_override(self, monkeypatch):
        monkeypatch.setenv("APILEAK_TARGET", "http://a")
        parsers._require_target_or_config({}, None)

    def test_none_exits(self, monkeypatch, capsys):
        monkeypatch.delenv("APILEAK_TARGET", raising=False)
        with pytest.raises(SystemExit):
            parsers._require_target_or_config({}, None)
        assert "--target or --target-file is required" in capsys.readouterr().err


class TestParseCustomHeaders:
    def test_ok(self):
        assert parsers._parse_custom_headers(["A: b", "C:d"]) == {"A": "b", "C": "d"}

    def test_malformed_exits(self, capsys):
        with pytest.raises(SystemExit):
            parsers._parse_custom_headers(["bad"])
        assert "Invalid header format" in capsys.readouterr().err


class TestCountBySeverity:
    def test_counts(self):
        findings = [
            SimpleNamespace(severity=SimpleNamespace(value="critical")),
            SimpleNamespace(severity=SimpleNamespace(value="HIGH")),
            SimpleNamespace(severity="low"),
            SimpleNamespace(severity=SimpleNamespace(value="unknown")),
        ]
        assert parsers._count_by_severity(findings) == {
            "critical": 1,
            "high": 1,
            "medium": 0,
            "low": 1,
        }


class TestHeaderAndAuthParsers:
    def test_parse_header_options(self):
        assert parsers.parse_header_options(["A: b", "C", "A: z"]) == {"A": "z", "C": ""}

    def test_parse_basic_auth_none(self):
        assert parsers.parse_basic_auth(None) is None

    def test_parse_basic_auth_split(self):
        assert parsers.parse_basic_auth("user:pass:extra") == ("user", "pass:extra")

    def test_auth_context_basic(self):
        ctxs = parsers.parse_auth_context_option(["alice:tok"])
        assert ctxs[0].name == "alice" and ctxs[0].privilege_level == 1

    def test_auth_context_privilege(self):
        ctxs = parsers.parse_auth_context_option(["bob:tok:5"])
        assert ctxs[0].privilege_level == 5

    def test_auth_context_missing_colon(self):
        with pytest.raises(click.BadParameter, match="missing ':'"):
            parsers.parse_auth_context_option(["nocolon"])

    def test_auth_context_bad_privilege(self):
        with pytest.raises(click.BadParameter, match="privilege suffix"):
            parsers.parse_auth_context_option(["bob:tok:xx"])

    def test_auth_context_empty(self):
        assert parsers.parse_auth_context_option(()) == []


class TestValidateBasicAuthOptions:
    def test_none(self):
        parsers.validate_basic_auth_options(None, None)

    def test_jwt_conflict_exits(self, capsys):
        with pytest.raises(SystemExit):
            parsers.validate_basic_auth_options("u:p", "jwt")
        assert "Conflicting authentication" in capsys.readouterr().err

    def test_malformed_exits(self, capsys):
        with pytest.raises(SystemExit):
            parsers.validate_basic_auth_options("nopass", None)
        assert "Malformed --basic-auth" in capsys.readouterr().err

    def test_ok(self):
        parsers.validate_basic_auth_options("u:p", None)


# ===========================================================================
# cli/shared_options.py — validator callbacks
# ===========================================================================



class TestSharedOptionValidators:
    def test_depth(self):
        assert so._validate_depth(None, None, 0) == 0
        with pytest.raises(click.BadParameter):
            so._validate_depth(None, None, -1)

    def test_max_requests(self):
        assert so._validate_max_requests(None, None, None) is None
        with pytest.raises(click.BadParameter):
            so._validate_max_requests(None, None, 0)

    def test_concurrency(self):
        assert so._validate_concurrency(None, None, 1) == 1
        with pytest.raises(click.BadParameter):
            so._validate_concurrency(None, None, 0)

    def test_timeout(self):
        assert so._validate_timeout(None, None, 1.5) == 1.5
        with pytest.raises(click.BadParameter):
            so._validate_timeout(None, None, 0)

    def test_retries(self):
        assert so._validate_retries(None, None, 0) == 0
        with pytest.raises(click.BadParameter):
            so._validate_retries(None, None, -1)

    def test_methods(self):
        assert so._validate_methods(None, None, "get,post,get") == ["GET", "POST"]
        with pytest.raises(click.BadParameter):
            so._validate_methods(None, None, "   ")
        with pytest.raises(click.BadParameter):
            so._validate_methods(None, None, "foo,bar")

    def test_client_cert_single(self, tmp_path):
        cert = tmp_path / "c.pem"
        cert.write_text("x")
        assert so._validate_client_cert(None, None, str(cert)) == str(cert)
        assert so._validate_client_cert(None, None, None) is None

    def test_client_cert_pair(self, tmp_path):
        cert = tmp_path / "c.pem"
        key = tmp_path / "k.pem"
        cert.write_text("x")
        key.write_text("y")
        value = f"{cert}:{key}"
        assert so._validate_client_cert(None, None, value) == (str(cert), str(key))

    def test_ca_bundle(self, tmp_path):
        ca = tmp_path / "ca.pem"
        ca.write_text("x")
        assert so._validate_ca_bundle(None, None, str(ca)) == str(ca)
        assert so._validate_ca_bundle(None, None, None) is None

    def test_resolve(self):
        assert so._validate_resolve(None, None, None) is None
        assert so._validate_resolve(None, None, "host:1.2.3.4") == ("host", "1.2.3.4")
        with pytest.raises(click.BadParameter):
            so._validate_resolve(None, None, "garbage-without-ip")


# ===========================================================================
# cli/owasp_descriptors.py
# ===========================================================================



class TestOwaspDescriptors:
    def test_get_descriptor_ok(self):
        assert desc.get_descriptor("bola").owasp_category == "API1"

    def test_get_descriptor_unknown_raises(self):
        with pytest.raises(KeyError, match="Unknown OWASP module key"):
            desc.get_descriptor("does_not_exist")

    def test_all_keys_and_iter(self):
        assert "bola" in desc.all_keys()
        assert list(desc.iter_descriptors())[0].key == "bola"

    def test_consistency_guard_detects_drift(self):
        # Patch the descriptor registry to drop a key so the import-time guard's
        # mismatch branch (normally unreachable in a healthy build) is exercised.
        reduced = [d for d in desc.OWASP_MODULE_DESCRIPTORS if d.key != "bola"]
        with patch.object(desc, "OWASP_MODULE_DESCRIPTORS", reduced):
            with pytest.raises(RuntimeError, match="out of sync"):
                desc._assert_descriptor_engine_consistency()


# ===========================================================================
# cli/module_options.py — appliers
# ===========================================================================



class TestModuleOptionAppliers:
    def test_function_auth(self):
        cfg = SimpleNamespace()
        mo.apply_function_auth_options(
            cfg,
            {
                "bfla_admin_endpoints": ("/admin",),
                "bfla_dangerous_methods": "delete,put",
                "bfla_role_fields": ("role",),
                "bfla_role_values": ("admin",),
                "bfla_api_versions": "v1,v2",
                "bfla_output_file": "out.json",
                "allow_destructive_bfla": True,
            },
        )
        assert cfg.dangerous_methods == ["DELETE", "PUT"]
        assert cfg.role_fields == ["role"]
        assert cfg.api_versions == ["v1", "v2"]
        assert cfg.allow_destructive is True

    def test_business_flow(self):
        cfg = SimpleNamespace()
        mo.apply_business_flow_options(
            cfg,
            {
                "flow_patterns": ("/checkout",),
                "flow_repetitions": 5,
                "flow_check_quota": False,
                "flow_quota_fields": ("stock",),
                "flow_delay_ms": 10,
            },
        )
        assert cfg.repetition_limit == 5
        assert cfg.check_quota_decrement is False
        assert cfg.inter_request_delay_ms == 10

    def test_property(self):
        cfg = SimpleNamespace()
        mo.apply_property_options(
            cfg,
            {
                "property_sensitive_fields": ("password",),
                "property_mass_assignment_fields": ("is_admin",),
            },
        )
        assert cfg.sensitive_fields == ["password"]
        assert cfg.mass_assignment_fields == ["is_admin"]

    def test_resource(self):
        cfg = SimpleNamespace()
        mo.apply_resource_options(
            cfg,
            {
                "resource_burst_size": 10,
                "resource_payload_sizes": "100,abc,200",
                "resource_json_depth": 50,
            },
        )
        assert cfg.burst_size == 10
        assert cfg.large_payload_sizes == [100, 200]
        assert cfg.json_depth_limit == 50

    def test_security_misconfig(self):
        cfg = SimpleNamespace()
        mo.apply_security_misconfig_options(cfg, {"misconfig_required_headers": ("X-Frame",)})
        assert cfg.required_headers == ["X-Frame"]

    def test_inventory(self):
        cfg = SimpleNamespace()
        mo.apply_inventory_options(cfg, {"inventory_detect_deprecated": False})
        assert cfg.detect_deprecated is False

    def test_unsafe_consumption(self):
        cfg = SimpleNamespace()
        mo.apply_unsafe_consumption_options(
            cfg,
            {
                "unsafe_upstream_indicators": ("proxy",),
                "unsafe_payloads": ("x",),
                "unsafe_check_redirects": False,
                "unsafe_redirect_url": "http://cb",
                "unsafe_check_cleartext": False,
            },
        )
        assert cfg.upstream_indicators == ["proxy"]
        assert cfg.malformed_payloads == ["x"]
        assert cfg.check_redirects is False
        assert cfg.redirect_test_url == "http://cb"
        assert cfg.check_cleartext_upstream is False

    def test_bola(self):
        cfg = SimpleNamespace()
        mo.apply_bola_options(
            cfg,
            {
                "allow_write_bola": True,
                "bola_destructive_methods": "patch,delete",
                "bola_composite": True,
                "bola_id_leakage": True,
                "bola_verb_tampering": True,
                "bola_parameter_pollution": True,
                "bola_dry_run": True,
            },
        )
        assert cfg.allow_destructive is True
        assert cfg.destructive_methods == {"PATCH", "DELETE"}
        assert cfg.dry_run is True

    def test_auth_full(self):
        cfg = SimpleNamespace()
        opts = {
            "public_key": "PEM",
            "jwks_url": "http://jwks",
            "signing_secret": "secret",
            "allow_aggressive_auth": True,
            "auth_rate_limit_attempts": 3,
            "auth_revocation_race_requests": 4,
            "auth_benign_username": "benign",
            "mfa_provisional_token": "prov",
            "mfa_protected_endpoint": "http://mfa",
            "oauth_authorize_url": "http://oauth",
            "oauth_attacker_redirect": "http://evil",
            "oauth_foreign_aud_token": "ftoken",
            "reset_token_sample": ("t1",),
            "reset_token_known_input": ("a@b",),
            "otp_endpoint": "http://otp",
            "otp_digits": 6,
            "otp_field": "otp",
            "otp_session_field": "sess",
            "otp_session_token": "stoken",
            "otp_race_concurrency": 10,
            "otp_extra_field": ("Email=x@y", "bad_no_eq"),
            "otp_success_match": "ok",
            "otp_failure_match": "fail",
            "otp_filter_size": 100,
            "otp_exhaustive": True,
            "users_wordlist": "users.txt",
            "spray_password": "pw",
            "spray_batch_size": 20,
            "brute_username": "admin",
            "passwords_wordlist": "pw.txt",
            "brute_batch_size": 50,
            "success_match": "welcome",
            "failure_match": "invalid",
            "success_status": "200,302",
            "login_username_field": "user",
            "login_password_field": "pass",
            "login_endpoint": "http://login",
            "login_send_mode": "FORM",
            "login_method": "get",
            "ip_rotation_burst": 15,
            "extra_ip_headers": ("X-Real-IP",),
            "timing_samples": 10,
            "timing_threshold": 0.05,
        }
        mo.apply_auth_options(cfg, opts)
        assert cfg.public_key_material == "PEM"
        assert cfg.allow_aggressive is True
        assert cfg.mfa_flow_inputs == {
            "provisional_token": "prov",
            "protected_endpoint": "http://mfa",
        }
        assert cfg.oauth_flow_inputs["authorize_url"] == "http://oauth"
        assert cfg.reset_token_samples == ["t1"]
        assert cfg.otp_extra_fields == {"Email": "x@y"}
        assert cfg.success_status_codes == [200, 302]
        assert cfg.login_send_mode == "form"
        assert cfg.login_method == "GET"
        assert cfg.extra_ip_headers == ["X-Real-IP"]

    def test_auth_success_status_non_numeric_raises_bad_parameter(self):
        """A non-numeric --success-status reports a clear usage error.

        Regression: ``int(code.strip())`` raised a bare ValueError (unhandled
        crash) on non-numeric input. It now raises ``click.BadParameter`` naming
        the offending value(s).
        """
        import click

        cfg = SimpleNamespace()
        with pytest.raises(click.BadParameter) as exc:
            mo.apply_auth_options(cfg, {"success_status": "200,abc,xyz"})
        msg = str(exc.value)
        assert "abc" in msg
        assert "xyz" in msg

    def test_ssrf_full(self, capsys):
        cfg = SimpleNamespace(additional_internal_targets=["127.0.0.1"])
        mo.apply_ssrf_options(
            cfg,
            {
                "ssrf_callback_url": "http://cb",
                "ssrf_internal_targets": ("127.0.0.1", "10.0.0.1"),
                "ssrf_schemes": ("gopher://",),
                "ssrf_scan_ports": "22,80",
                "ssrf_body_injection": False,
                "ssrf_body_methods": "post,put",
                "ssrf_body_field": ("imageUrl",),
                "burp_xml": "cap.xml",
                "har": "cap.har",
                "allow_aggressive_ssrf": False,
                "ssrf_require_signature": True,
                "ssrf_match_status": "200,201-202,bad",
            },
        )
        assert cfg.callback_url == "http://cb"
        assert cfg.additional_internal_targets == ["127.0.0.1", "10.0.0.1"]
        assert cfg.additional_schemes == ["gopher://"]
        assert cfg.scan_ports == [22, 80]
        assert cfg.body_injection is True
        assert cfg.body_injection_methods == ["POST", "PUT"]
        assert cfg.burp_xml_path == "cap.xml"
        assert cfg.har_path == "cap.har"
        assert cfg.require_signature is True
        assert cfg.success_status_codes == [200, 201, 202]
        err = capsys.readouterr().err
        assert "body injection enabled automatically" in err
        assert "has no effect without --allow-aggressive-ssrf" in err

    def test_ssrf_aggressive_no_warning(self, capsys):
        cfg = SimpleNamespace(additional_internal_targets=[])
        mo.apply_ssrf_options(
            cfg,
            {"ssrf_scan_ports": "22", "allow_aggressive_ssrf": True},
        )
        assert cfg.allow_port_scan is True
        assert "has no effect" not in capsys.readouterr().err

    def test_ssrf_scan_ports_non_numeric_raises(self):
        """Non-numeric --ssrf-scan-ports reports a clear usage error (no crash)."""
        import click

        cfg = SimpleNamespace(additional_internal_targets=[])
        with pytest.raises(click.BadParameter) as exc:
            mo.apply_ssrf_options(cfg, {"ssrf_scan_ports": "22,http,443"})
        assert "http" in str(exc.value)

    def test_ssrf_scan_ports_out_of_range_raises(self):
        """A port outside 1-65535 reports a clear usage error."""
        import click

        cfg = SimpleNamespace(additional_internal_targets=[])
        with pytest.raises(click.BadParameter) as exc:
            mo.apply_ssrf_options(cfg, {"ssrf_scan_ports": "80,70000"})
        assert "70000" in str(exc.value)

    def test_ssrf_match_status_malformed_range_skipped(self):
        """A non-numeric match-status range is skipped, not crashed on."""
        cfg = SimpleNamespace(additional_internal_targets=[])
        mo.apply_ssrf_options(cfg, {"ssrf_match_status": "200,abc-def,418"})
        assert cfg.success_status_codes == [200, 418]

    def test_parameter_pollution(self):
        cfg = SimpleNamespace()
        mo.apply_parameter_pollution_options(
            cfg,
            {"burp_xml": "b.xml", "har": "h.har", "pp_max_candidates": 25},
        )
        assert cfg.burp_xml_path == "b.xml"
        assert cfg.har_path == "h.har"
        assert cfg.max_candidates == 25

    def test_spec_driven(self):
        cfg = SimpleNamespace()
        mo.apply_spec_driven_options(cfg, {"sdt_max_operations": 15})
        assert cfg.max_operations == 15

    def test_appliers_noop_on_empty(self):
        # Every applier must be a no-op when no options are supplied.
        cfg = SimpleNamespace(additional_internal_targets=[])
        mo.apply_auth_options(SimpleNamespace(), {})
        mo.apply_ssrf_options(cfg, {})
        mo.apply_parameter_pollution_options(SimpleNamespace(), {})
        mo.apply_spec_driven_options(SimpleNamespace(), {})
        mo.apply_bola_options(SimpleNamespace(), {})
        assert cfg.additional_internal_targets == []


# ===========================================================================
# modules/owasp/registry.py
# ===========================================================================



class _FakeModule(OWASPModule):
    def __init__(self, name, findings=None, error=None):
        super().__init__(config=None)
        self._name = name
        self._findings = findings if findings is not None else []
        self._error = error

    async def execute_tests(self, endpoints):
        if self._error is not None:
            raise self._error
        return self._findings

    def get_module_name(self):
        return self._name


class TestOwaspRegistry:
    def test_register_and_lookup(self):
        reg = OWASPModuleRegistry()
        mod = _FakeModule("bola", findings=["f"])
        reg.register_module(mod)
        assert reg.get_module("bola") is mod
        assert reg.get_module("missing") is None
        assert reg.get_registered_modules() == ["bola"]

    def test_execute_module_success(self):
        reg = OWASPModuleRegistry()
        reg.register_module(_FakeModule("bola", findings=["f1", "f2"]))
        out = asyncio.run(reg.execute_module("bola", []))
        assert out == ["f1", "f2"]

    def test_execute_module_not_registered(self):
        reg = OWASPModuleRegistry()
        with pytest.raises(ValueError, match="not registered"):
            asyncio.run(reg.execute_module("ghost", []))

    def test_execute_module_reraises(self):
        reg = OWASPModuleRegistry()
        reg.register_module(_FakeModule("boom", error=RuntimeError("x")))
        with pytest.raises(RuntimeError):
            asyncio.run(reg.execute_module("boom", []))

    def test_execute_all_modules(self):
        reg = OWASPModuleRegistry()
        reg.register_module(_FakeModule("ok", findings=["f"]))
        reg.register_module(_FakeModule("bad", error=RuntimeError("x")))
        results = asyncio.run(reg.execute_all_modules(["ok", "bad", "absent"], []))
        assert results == {"ok": ["f"], "bad": [], "absent": []}

    def test_parse_json_body_valid(self):
        resp = SimpleNamespace(text='{"a": 1}', content=b"")
        assert OWASPModule._parse_json_body(resp) == {"a": 1}

    def test_parse_json_body_content_fallback(self):
        resp = SimpleNamespace(text="", content=b'{"b": 2}')
        assert OWASPModule._parse_json_body(resp) == {"b": 2}

    def test_parse_json_body_empty(self):
        resp = SimpleNamespace(text="", content=b"")
        assert OWASPModule._parse_json_body(resp) is None

    def test_parse_json_body_invalid(self):
        resp = SimpleNamespace(text="{not json", content=b"")
        assert OWASPModule._parse_json_body(resp) is None


# ===========================================================================
# cli/output.py
# ===========================================================================



class TestOutputHelpers:
    def test_print_banner(self, capsys):
        output.print_banner()
        assert "APILeaks" in capsys.readouterr().out

    def test_fuzzing_stats_no_accessor(self, capsys):
        output._echo_fuzzing_stats(SimpleNamespace())
        assert capsys.readouterr().out == ""

    def test_fuzzing_stats_none(self, capsys):
        core = SimpleNamespace(get_fuzzing_stats=lambda: None)
        output._echo_fuzzing_stats(core)
        assert capsys.readouterr().out == ""

    def test_fuzzing_stats_values(self, capsys):
        stats = SimpleNamespace(
            endpoints_tested=3,
            endpoints_discovered=2,
            total_requests=10,
            success_rate=50.0,
            recursive_depth_reached=1,
        )
        core = SimpleNamespace(get_fuzzing_stats=lambda: stats)
        output._echo_fuzzing_stats(core)
        assert "Discovery stats" in capsys.readouterr().out

    def test_secret_findings_no_accessor(self, capsys):
        output._echo_secret_findings(SimpleNamespace())
        assert capsys.readouterr().out == ""

    def test_secret_findings_empty(self, capsys):
        output._echo_secret_findings(SimpleNamespace(get_secret_findings=lambda: []))
        assert capsys.readouterr().out == ""

    def test_secret_findings_values(self, capsys):
        finding = SimpleNamespace(
            endpoint="/x", method="GET", pattern_name="aws", redacted="AK***"
        )
        core = SimpleNamespace(get_secret_findings=lambda: [finding])
        output._echo_secret_findings(core)
        out = capsys.readouterr().out
        assert "SECRET_FINDINGS" in out
        assert "aws" in out

    def test_emit_deprecation_single(self, capsys):
        output._emit_module_selection_deprecation("bola")
        assert "apileaks owasp bola" in capsys.readouterr().err

    def test_emit_deprecation_multi(self, capsys):
        output._emit_module_selection_deprecation("bola,auth")
        assert "apileaks scan --modules bola,auth" in capsys.readouterr().err

    def test_print_owasp_module_listing(self, capsys):
        output._print_owasp_module_listing()
        assert "bola" in capsys.readouterr().out

    def test_display_generated_tokens(self, capsys):
        engine = SimpleNamespace(generate_token=lambda at: ["tok1", "tok2"])
        tokens = output._display_generated_tokens(engine, "alg_none")
        assert tokens == ["tok1", "tok2"]
        assert "Generated 2 attack token" in capsys.readouterr().out

    def test_report_attack_result_none(self, capsys):
        assert output._report_attack_result(None) is False
        assert "No response obtained" in capsys.readouterr().out

    def test_report_attack_result_vulnerable(self, capsys):
        result = _attack_result(is_vulnerable=True, body="leaked")
        assert output._report_attack_result(result) is True
        out = capsys.readouterr().out
        assert "VULNERABILITY CONFIRMED" in out
        assert "leaked" in out

    def test_report_attack_result_blocked_with_body_diff(self, capsys):
        result = _attack_result(is_vulnerable=False, body="x" * 40, content_length_diff=100)
        assert output._report_attack_result(result) is False
        out = capsys.readouterr().out
        assert "Response body differs from baseline" in out
        assert "Attack blocked" in out

    def test_report_attack_result_blocked_plain(self, capsys):
        result = _attack_result(is_vulnerable=False, body="", content_length_diff=0)
        assert output._report_attack_result(result) is False
        assert "Attack blocked" in capsys.readouterr().out


def _attack_result(*, is_vulnerable, body, content_length_diff=0):
    assessment = SimpleNamespace(
        confidence_score=0.9,
        is_vulnerable=is_vulnerable,
        vulnerability_type="JWT_NONE",
        severity=SimpleNamespace(value="high"),
        evidence=["evidence line"],
    )
    response = SimpleNamespace(status_code=200, content_length=len(body), body=body)
    return SimpleNamespace(
        attack_type=SimpleNamespace(value="alg_none"),
        vulnerability_assessment=assessment,
        response_details=response,
        baseline_comparison={
            "baseline_status": 401,
            "attack_status": 200,
            "content_length_diff": content_length_diff,
        },
    )


# ===========================================================================
# cli/commands/version_cmd.py
# ===========================================================================



class TestVersionCmd:
    def _invoke(self, args):
        return CliRunner().invoke(version_cmd, args)

    def test_up_to_date(self):
        info = SimpleNamespace(current="2.0.0", latest="2.0.0")
        with patch("cli.commands.version_cmd.update_check_disabled", return_value=False), patch(
            "cli.commands.version_cmd.check_for_update", return_value=info
        ), patch("cli.commands.version_cmd.update_notice", return_value=None):
            result = self._invoke([])
        assert result.exit_code == 0
        assert "up to date" in result.output

    def test_newer_available(self):
        info = SimpleNamespace(current="2.0.0", latest="2.1.0")
        with patch("cli.commands.version_cmd.update_check_disabled", return_value=False), patch(
            "cli.commands.version_cmd.check_for_update", return_value=info
        ), patch("cli.commands.version_cmd.update_notice", return_value="upgrade now"):
            result = self._invoke([])
        assert "upgrade now" in result.output

    def test_offline(self):
        with patch("cli.commands.version_cmd.update_check_disabled", return_value=False), patch(
            "cli.commands.version_cmd.check_for_update", return_value=None
        ):
            result = self._invoke([])
        assert "Could not determine" in result.output

    def test_no_check(self):
        with patch("cli.commands.version_cmd.check_for_update") as chk:
            result = self._invoke(["--no-check"])
        chk.assert_not_called()
        assert "APILeaks v" in result.output

    def test_opt_out(self):
        with patch("cli.commands.version_cmd.update_check_disabled", return_value=True), patch(
            "cli.commands.version_cmd.check_for_update"
        ) as chk:
            result = self._invoke([])
        chk.assert_not_called()
        assert "Update check disabled" in result.output


# ===========================================================================
# cli/commands/wordlist_cmds.py
# ===========================================================================



def _wl_entry(**over):
    base = {
        "alias": "apiroutes-210328",
        "count": 20000,
        "filesize": "1.2 MB",
        "cached": True,
        "name": "httparchive_apiroutes_2021_03_28.txt",
    }
    base.update(over)
    return base


class TestWordlistList:
    def test_entries_rendered(self):
        with patch("utils.wordlist_manager.list_wordlists", return_value=[_wl_entry()]):
            result = CliRunner().invoke(wordlist_list, [])
        assert result.exit_code == 0
        assert "apiroutes-210328" in result.output

    def test_no_entries_with_filter(self):
        with patch("utils.wordlist_manager.list_wordlists", return_value=[]):
            result = CliRunner().invoke(wordlist_list, ["--filter", "zzz"])
        assert "No wordlists matched" in result.output

    def test_no_entries_plain(self):
        with patch("utils.wordlist_manager.list_wordlists", return_value=[]):
            result = CliRunner().invoke(wordlist_list, [])
        assert "No wordlists found" in result.output

    def test_entry_with_missing_counts(self):
        entry = _wl_entry(count=0, filesize="", cached=False, alias="x" * 50)
        with patch("utils.wordlist_manager.list_wordlists", return_value=[entry]):
            result = CliRunner().invoke(wordlist_list, ["--limit", "0"])
        assert result.exit_code == 0

    def test_catalogue_error_exits(self):
        with patch("utils.wordlist_manager.list_wordlists", side_effect=RuntimeError("boom")):
            result = CliRunner().invoke(wordlist_list, [])
        assert result.exit_code == 1
        assert "Error fetching catalogue" in result.output


class TestWordlistFetch:
    def test_success(self, tmp_path):
        with patch("utils.wordlist_manager.fetch_wordlist", return_value=str(tmp_path / "w.txt")):
            result = CliRunner().invoke(wordlist_fetch, ["apiroutes-210328"])
        assert result.exit_code == 0
        assert "Wordlist ready" in result.output

    def test_system_exit(self):
        with patch("utils.wordlist_manager.fetch_wordlist", side_effect=SystemExit("nope")):
            result = CliRunner().invoke(wordlist_fetch, ["bad"])
        assert result.exit_code == 1
        assert "nope" in result.output

    def test_generic_error(self):
        with patch("utils.wordlist_manager.fetch_wordlist", side_effect=RuntimeError("boom")):
            result = CliRunner().invoke(wordlist_fetch, ["bad"])
        assert result.exit_code == 1
        assert "Error: boom" in result.output


class TestWordlistCache:
    def test_missing_dir(self, tmp_path, monkeypatch):
        monkeypatch.setattr("utils.wordlist_manager._CACHE_ROOT", tmp_path / "absent")
        result = CliRunner().invoke(wordlist_cache, [])
        assert "empty" in result.output

    def test_lists_files(self, tmp_path, monkeypatch):
        (tmp_path / "words.txt").write_bytes(b"a" * 2048)
        (tmp_path / "_catalogue_automated.json").write_bytes(b"{}")
        monkeypatch.setattr("utils.wordlist_manager._CACHE_ROOT", tmp_path)
        result = CliRunner().invoke(wordlist_cache, [])
        assert "words.txt" in result.output
        assert "1 file(s)" in result.output
        assert "_catalogue_automated.json" not in result.output

    def test_only_catalogue_files(self, tmp_path, monkeypatch):
        (tmp_path / "_catalogue_manual.json").write_bytes(b"{}")
        monkeypatch.setattr("utils.wordlist_manager._CACHE_ROOT", tmp_path)
        result = CliRunner().invoke(wordlist_cache, [])
        assert "no wordlists cached yet" in result.output


# ===========================================================================
# cli/commands/replay_cmds.py
# ===========================================================================



def _write_report(tmp_path, data):
    path = tmp_path / "report.json"
    path.write_text(json.dumps(data))
    return str(path)


_REPORT = {
    "discovered_endpoints": [
        {"url": "https://api.example.com/a", "method": "GET", "status_code": 200},
    ],
    "findings": [
        {
            "endpoint": "https://api.example.com/admin",
            "method": "POST",
            "status_code": 200,
            "severity": "HIGH",
            "category": "BOLA",
            "payload": "{\"x\": 1}",
        },
        {
            "endpoint": "https://api.example.com/admin2",
            "method": "POST",
            "status_code": 200,
            "severity": "HIGH",
            "category": "BOLA",
        },
    ],
}


class TestReplayCmd:
    def test_list_mode(self, tmp_path):
        report = _write_report(tmp_path, _REPORT)
        result = CliRunner().invoke(replay_cmd, [report, "--list"], obj={"no_banner": True})
        assert result.exit_code == 0

    def test_no_replayable_requests(self, tmp_path):
        report = _write_report(tmp_path, {"discovered_endpoints": [], "findings": []})
        result = CliRunner().invoke(replay_cmd, [report], obj={"no_banner": True})
        assert result.exit_code == 1
        assert "No replayable requests" in result.output

    def test_no_match_filter(self, tmp_path):
        report = _write_report(tmp_path, _REPORT)
        result = CliRunner().invoke(
            replay_cmd, [report, "--url", "no-such-path"], obj={"no_banner": True}
        )
        assert result.exit_code == 1
        assert "No requests matched" in result.output

    def test_replay_all(self, tmp_path):
        report = _write_report(tmp_path, _REPORT)
        fake = AsyncMock(return_value={"status_code": 200})
        with patch("utils.replay.replay_request", fake):
            result = CliRunner().invoke(
                replay_cmd,
                [report, "--source", "finding", "--method", "POST", "--all", "-H", "X-A: b"],
                obj={"no_banner": True},
            )
        assert result.exit_code == 0
        assert "Replaying 2 request" in result.output
        assert fake.await_count == 2

    def test_replay_single_failure_handled(self, tmp_path):
        report = _write_report(tmp_path, _REPORT)
        fake = AsyncMock(side_effect=RuntimeError("conn refused"))
        with patch("utils.replay.replay_request", fake):
            result = CliRunner().invoke(
                replay_cmd, [report, "--index", "1"], obj={"no_banner": True}
            )
        assert result.exit_code == 0
        assert "Replay failed" in result.output

    def test_banner_printed_without_no_banner(self, tmp_path):
        report = _write_report(tmp_path, _REPORT)
        result = CliRunner().invoke(replay_cmd, [report, "--list"], obj=None)
        assert result.exit_code == 0


# ===========================================================================
# cli/commands/mcp_cmds.py
# ===========================================================================



class TestMcpServerCmd:
    def test_stdio_launch(self):
        fake_server = MagicMock()
        fake_server.serve = MagicMock(return_value="coro")
        with patch("mcp_server.server.APILeakMCPServer", return_value=fake_server), patch(
            "cli.commands.mcp_cmds.asyncio.run"
        ) as run:
            result = CliRunner().invoke(mcp_server_cmd, ["--transport", "stdio"])
        assert result.exit_code == 0
        run.assert_called_once()

    def test_http_requires_token(self):
        with patch("mcp_server.server.APILeakMCPServer"), patch(
            "cli.commands.mcp_cmds.asyncio.run"
        ):
            result = CliRunner().invoke(mcp_server_cmd, ["--transport", "http"])
        assert result.exit_code != 0
        assert "requires an authentication token" in result.output

    def test_http_with_token(self):
        fake_server = MagicMock()
        fake_server.serve = MagicMock(return_value="coro")
        with patch("mcp_server.server.APILeakMCPServer", return_value=fake_server), patch(
            "cli.commands.mcp_cmds.asyncio.run"
        ) as run:
            result = CliRunner().invoke(
                mcp_server_cmd, ["--transport", "http", "--mcp-auth-token", "tok"]
            )
        assert result.exit_code == 0
        run.assert_called_once()


def _audit_finding(severity):
    return SimpleNamespace(
        id="f1",
        category="TOOL_POISONING",
        severity=severity,
        endpoint="tool_x",
        evidence="evidence text",
        recommendation="fix it",
        response_snippet="snippet",
        payload="payload",
    )


class TestMcpAuditCmd:
    def _run(self, args, findings):
        auditor = MagicMock()
        auditor.audit = MagicMock(return_value=findings)
        with patch(
            "modules.mcp_security.mcp_target_auditor.MCPTargetAuditor", return_value=auditor
        ), patch("cli.commands.mcp_cmds.asyncio.run", side_effect=lambda coro: coro):
            return CliRunner().invoke(mcp_audit_cmd, args)

    def test_text_no_findings(self):
        result = self._run(["--target", "http://localhost:9000"], [])
        assert result.exit_code == 0
        assert "No findings detected" in result.output

    def test_text_with_findings(self):
        result = self._run(
            ["--target", "http://localhost:9000"], [_audit_finding(Severity.HIGH)]
        )
        assert result.exit_code == 0
        assert "MCP Audit" in result.output
        assert "TOOL_POISONING" in result.output

    def test_json_output(self):
        result = self._run(
            ["--target", "http://localhost:9000", "--output", "json"],
            [_audit_finding(Severity.LOW)],
        )
        assert result.exit_code == 0
        # The JSON array is printed to stdout; a structlog line may precede it.
        json_text = result.output[result.output.index("[\n") :]
        parsed = json.loads(json_text)
        assert parsed[0]["category"] == "TOOL_POISONING"

    def test_fail_on_findings_high(self):
        result = self._run(
            ["--target", "http://x", "--fail-on-findings"], [_audit_finding(Severity.CRITICAL)]
        )
        assert result.exit_code == 1

    def test_fail_on_findings_low_passes(self):
        result = self._run(
            ["--target", "http://x", "--fail-on-findings"], [_audit_finding(Severity.LOW)]
        )
        assert result.exit_code == 0


# ===========================================================================
# cli/runner.py
# ===========================================================================



class TestEvaluateSeverityGate:
    def test_no_findings(self):
        assert runner.evaluate_severity_gate({}, "high") == 0

    def test_below_threshold(self):
        assert runner.evaluate_severity_gate({"medium": 2}, "high") == 0

    def test_critical_present(self):
        assert runner.evaluate_severity_gate({"critical": 1}, "high") == 2

    def test_high_meets_threshold(self):
        assert runner.evaluate_severity_gate({"high": 1}, "high") == 1

    def test_unknown_fail_on_defaults_critical(self):
        assert runner.evaluate_severity_gate({"high": 1}, "bogus") == 0


class TestEchoDiscoveryControlStatus:
    def test_all_flags(self, capsys):
        core = SimpleNamespace(
            get_discovery_status=lambda: {
                "budget_reached": True,
                "catch_all_detected": True,
                "graphql_introspection_endpoint": "https://api/graphql",
            },
            get_fuzzing_stats=lambda: None,
            get_secret_findings=lambda: [],
        )
        runner._echo_discovery_control_status(core)
        out = capsys.readouterr().out
        assert "Request budget reached" in out
        assert "Catch-all response detected" in out
        assert "GRAPHQL_INTROSPECTION_ENABLED" in out

    def test_no_flags(self, capsys):
        core = SimpleNamespace(
            get_discovery_status=lambda: {},
            get_fuzzing_stats=lambda: None,
            get_secret_findings=lambda: [],
        )
        runner._echo_discovery_control_status(core)
        assert capsys.readouterr().out == ""


class TestAiSections:
    def test_triage_renders_report(self, capsys):
        report = SimpleNamespace(
            narrative_summary="summary",
            prioritized_finding_ids=["f1", "f2"],
            per_finding_notes={"f1": "note1"},
        )

        class _Assistant:
            def __init__(self, provider):
                pass

            async def safe_triage(self, findings):
                return report

        collector = SimpleNamespace(get_prioritized_findings=lambda: ["f"])
        results = SimpleNamespace(findings_collector=collector)
        with patch("utils.ai.triage_assistant.FindingTriageAssistant", _Assistant):
            runner._run_ai_triage_section(results, None)
        out = capsys.readouterr().out
        assert "AI Triage Report" in out
        assert "note1" in out

    def test_triage_none_report(self, capsys):
        class _Assistant:
            def __init__(self, provider):
                pass

            async def safe_triage(self, findings):
                return None

        results = SimpleNamespace(findings=[], findings_collector=None)
        with patch("utils.ai.triage_assistant.FindingTriageAssistant", _Assistant):
            runner._run_ai_triage_section(results, None)
        assert "AI Triage Report" not in capsys.readouterr().out

    def test_dedup_renders_groups(self, capsys):
        findings = [
            SimpleNamespace(
                id="f1",
                severity=SimpleNamespace(value="high"),
                method="GET",
                endpoint="/a",
                category="BOLA",
                evidence="ev",
                recommendation="rec",
            ),
            SimpleNamespace(
                id="f2",
                severity=SimpleNamespace(value="low"),
                method="POST",
                endpoint="/b",
                category="SSRF",
                evidence="",
                recommendation="",
            ),
        ]
        groups = [
            SimpleNamespace(
                group_id="group123456",
                root_cause_summary="shared cause",
                member_finding_ids=["f1", "f2"],
            ),
            SimpleNamespace(
                group_id="solo1",
                root_cause_summary="solo",
                member_finding_ids=["f1"],
            ),
            SimpleNamespace(
                group_id="missing",
                root_cause_summary="missing",
                member_finding_ids=["unknown-id"],
            ),
        ]

        class _Dedup:
            def __init__(self, provider):
                pass

            async def safe_deduplicate(self, findings):
                return groups

        collector = SimpleNamespace(get_prioritized_findings=lambda: findings)
        results = SimpleNamespace(findings_collector=collector)
        with patch("utils.ai.semantic_dedup.SemanticDeduplicator", _Dedup):
            runner._run_ai_dedup_section(results, None)
        out = capsys.readouterr().out
        assert "Semantic Deduplication" in out
        assert "Consolidated Groups" in out
        assert "Ungrouped Findings" in out

    def test_dedup_no_findings(self, capsys):
        results = SimpleNamespace(findings=[], findings_collector=None)
        runner._run_ai_dedup_section(results, None)
        assert "No findings to deduplicate" in capsys.readouterr().out

    def test_triage_unexpected_error_swallowed(self, capsys):
        class _Assistant:
            def __init__(self, provider):
                pass

            async def safe_triage(self, findings):
                raise RuntimeError("triage boom")

        results = SimpleNamespace(findings=["f"], findings_collector=None)
        with patch("utils.ai.triage_assistant.FindingTriageAssistant", _Assistant):
            runner._run_ai_triage_section(results, None)
        # The error is swallowed; no triage section is rendered.
        assert "AI Triage Report" not in capsys.readouterr().out

    def test_dedup_unexpected_error_swallowed(self, capsys):
        class _Dedup:
            def __init__(self, provider):
                pass

            async def safe_deduplicate(self, findings):
                raise RuntimeError("dedup boom")

        results = SimpleNamespace(findings=["f"], findings_collector=None)
        with patch("utils.ai.semantic_dedup.SemanticDeduplicator", _Dedup):
            runner._run_ai_dedup_section(results, None)
        # Error swallowed before the group render; header may print but no groups.
        assert "Consolidated Groups" not in capsys.readouterr().out


# --- run_enhanced_apileak -------------------------------------------------


def _make_config(*, scan_type="full"):
    cm = ConfigurationManager()
    cfg = cm.load_config_from_dict(
        {
            "target": {"base_url": "http://example.com"},
            "authentication": {"contexts": [{"name": "anonymous", "token": ""}]},
        }
    )
    if scan_type == "dir":
        cfg.fuzzing.endpoints.enabled = True
        cfg.fuzzing.parameters.enabled = False
    elif scan_type == "param":
        cfg.fuzzing.endpoints.enabled = False
        cfg.fuzzing.parameters.enabled = True
    return cfg


class _FakeCore:
    def __init__(self, config, results, endpoints=None, status=None):
        self.config = config
        self._results = results
        self._endpoints = endpoints or []
        self._status = status or {}

    async def health_check(self):
        return {"status": "healthy"}

    async def run_scan(self, target_url, scope_endpoints=None):
        if isinstance(self._results, Exception):
            raise self._results
        return self._results

    def get_discovery_status(self):
        return self._status

    def get_fuzzing_stats(self):
        return None

    def get_secret_findings(self):
        return []

    def get_discovered_endpoints(self):
        return self._endpoints


def _collector_results(scan_type="dir", endpoints_count=12):
    import datetime

    stats = {
        "total_findings": 1,
        "critical_findings": 0,
        "high_findings": 0,
        "medium_findings": 0,
        "low_findings": 1,
        "info_findings": 0,
        "most_critical_category": "BOLA",
    }
    collector = SimpleNamespace(
        get_statistics=lambda: stats,
        get_owasp_coverage=lambda: {
            "coverage_percentage": 50.0,
            "tested_categories": 5,
            "total_categories": 10,
        },
        get_prioritized_findings=lambda: [],
    )
    advanced_results = SimpleNamespace(
        framework_detected=SimpleNamespace(name="Flask", confidence=0.9),
        api_versions_found=["v1", "v2"],
        subdomains_discovered=["a.example.com"],
        waf_detected=SimpleNamespace(name="Cloudflare", confidence=0.8),
    )
    statistics = SimpleNamespace(
        endpoints_tested=20,
        parameters_tested=7,
        findings_count=1,
        critical_findings=0,
        high_findings=0,
        medium_findings=0,
        low_findings=1,
        info_findings=0,
    )
    return SimpleNamespace(
        scan_id="scan-1",
        performance_metrics=SimpleNamespace(duration=datetime.timedelta(seconds=1)),
        statistics=statistics,
        findings_collector=collector,
        advanced_results=advanced_results,
        discovered_endpoints=[],
        findings=[],
    )


def _basic_results(*, critical=0, high=0):
    import datetime

    statistics = SimpleNamespace(
        findings_count=critical + high,
        critical_findings=critical,
        high_findings=high,
        medium_findings=0,
        low_findings=0,
        info_findings=0,
    )
    return SimpleNamespace(
        scan_id="scan-2",
        performance_metrics=SimpleNamespace(duration=datetime.timedelta(seconds=1)),
        statistics=statistics,
        findings_collector=None,
        findings=[],
    )


def _run(core_factory, **kwargs):
    with patch("cli.runner.APILeakCore", core_factory), patch(
        "utils.report_generator.ReportGenerator"
    ) as rg:
        rg.return_value.save_reports.return_value = [{"path": "reports/x.json"}]
        return asyncio.run(runner.run_enhanced_apileak(**kwargs))


class TestRunEnhancedApileak:
    def test_ci_mode_dir_full_display(self):
        cfg = _make_config(scan_type="dir")
        cfg.advanced_discovery.framework_detection = {"enabled": True}
        cfg.advanced_discovery.version_fuzzing = {"enabled": True}
        cfg.advanced_discovery.payload_encoding = {"enabled": True}
        cfg.advanced_discovery.waf_detection = {"enabled": True}
        cfg.advanced_discovery.subdomain_discovery = True
        cfg.advanced_discovery.cors_analysis = True
        cfg.fuzzing.response_filter = "200"
        cfg.http_output.status_code_filter = "2xx"
        cfg.authentication.contexts[0].token = "jwt-token"
        cfg.fuzzing.headers.random_user_agent = True
        cfg.safe_mode = True

        endpoints = [
            SimpleNamespace(method="GET", url=f"http://e/{i}", status_code=200)
            for i in range(12)
        ]
        results = _collector_results()

        def factory(config):
            return _FakeCore(config, results, endpoints=endpoints)

        with pytest.raises(SystemExit) as exc:
            _run(factory, config=cfg, ci_mode=True, fail_on="low")
        assert exc.value.code in (0, 1, 2)

    def test_param_scan_non_ci_exit_zero(self):
        cfg = _make_config(scan_type="param")
        results = _collector_results()

        def factory(config):
            return _FakeCore(config, results)

        with pytest.raises(SystemExit) as exc:
            _run(factory, config=cfg)
        assert exc.value.code == 0

    def test_non_ci_critical_exit_two(self):
        cfg = _make_config()

        def factory(config):
            return _FakeCore(config, _basic_results(critical=1))

        with pytest.raises(SystemExit) as exc:
            _run(factory, config=cfg)
        assert exc.value.code == 2

    def test_non_ci_high_exit_one(self):
        cfg = _make_config()

        def factory(config):
            return _FakeCore(config, _basic_results(high=1))

        with pytest.raises(SystemExit) as exc:
            _run(factory, config=cfg)
        assert exc.value.code == 1

    def test_non_ci_clean_exit_zero(self):
        cfg = _make_config()

        def factory(config):
            return _FakeCore(config, _basic_results())

        with pytest.raises(SystemExit) as exc:
            _run(factory, config=cfg)
        assert exc.value.code == 0

    def test_ci_mode_scan_failure_exit_three(self):
        cfg = _make_config()

        def factory(config):
            return _FakeCore(config, RuntimeError("scan boom"))

        with pytest.raises(SystemExit) as exc:
            _run(factory, config=cfg, ci_mode=True)
        assert exc.value.code == 3

    def test_non_ci_scan_failure_reraises(self):
        cfg = _make_config()

        def factory(config):
            return _FakeCore(config, RuntimeError("scan boom"))

        with pytest.raises(RuntimeError, match="scan boom"):
            _run(factory, config=cfg)
