"""
Coverage-focused tests for modules/owasp/ssrf_testing.py (OWASP API7).

These tests exercise the detection, gating and error-handling paths that the
existing ssrf suites leave uncovered:
  - execute_tests safe-mode gating, per-stage exception swallowing, and the
    import-source (Full_Replay_Mode) branch.
  - _test_body_injection positive detections (internal / bypass / cloud-metadata
    / file-protocol / scheme-bypass) and method-override gating.
  - _test_oob_injection blind-SSRF detection across query/header/body.
  - _test_port_scan status-based and timing-anomaly detection plus gating.
  - _test_redirect_chain internal-access detection and gating.
  - _build_ssrf_body_fields spec-schema branch.
  - _load_import_sources and _test_imported_request detection paths.
  - _build_probe_set URL-target branches and small helper/analyzer methods.

All HTTP is mocked via a Mock(spec=HTTPRequestEngine) whose request is an
AsyncMock returning canned utils.http_client.Response objects. No real network.
"""

import json
from dataclasses import dataclass
from unittest.mock import AsyncMock, Mock

import pytest

from core.config import AuthContext, AuthType, Severity, SSRFConfig
from modules.owasp.ssrf_testing import (
    INTERNAL_TARGET_SIGNATURES,
    JSON_BODY_FIELDS,
    InternalProbe,
    SchemeProbe,
    SSRFTestingModule,
)
from utils.http_client import HTTPRequestEngine, Response
from utils.import_sources import ImportedRequest

# ---------------------------------------------------------------------------
# Shared helpers
# ---------------------------------------------------------------------------


def make_response(
    status_code=200,
    body="",
    url="https://api.example.com/fetch",
    method="GET",
    elapsed=0.1,
):
    """Build a Response with consistent text/content fields."""
    content = body.encode("utf-8")
    return Response(
        status_code=status_code,
        headers={"content-type": "text/plain"},
        content=content,
        text=body,
        url=url,
        elapsed=elapsed,
        request_method=method,
    )


def make_module(config=None, side_effect_fn=None, return_value=None):
    """Create an SSRFTestingModule with a mocked HTTP client."""
    if config is None:
        config = SSRFConfig()
    client = Mock(spec=HTTPRequestEngine)
    client.set_auth_context = Mock()
    if side_effect_fn is not None:
        client.request = AsyncMock(side_effect=side_effect_fn)
    else:
        client.request = AsyncMock(return_value=return_value or make_response(404, ""))
    auth = AuthContext(name="tester", type=AuthType.BEARER, token="tok", privilege_level=1)
    return SSRFTestingModule(config, client, [auth])


@dataclass
class EP:
    url: str
    method: str = "GET"


SIGNATURE_BODY = "local-hostname\npublic-ipv4\nmeta-data"
FILE_BODY = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin/nologin"


# ===========================================================================
# execute_tests: safe-mode gating + exception handling + import sources
# ===========================================================================


class TestExecuteTestsGatingAndErrors:
    @pytest.mark.asyncio
    async def test_safe_mode_skips_state_changing_endpoint(self):
        """A POST endpoint in safe mode is skipped entirely (no probing)."""
        module = make_module(SSRFConfig(safe_mode=True))
        module._test_endpoint = AsyncMock(return_value=[])
        module._test_port_scan = AsyncMock(return_value=[])
        module._test_redirect_chain = AsyncMock(return_value=[])

        findings = await module.execute_tests([EP("https://api.example.com/x", "POST")])

        assert findings == []
        module._test_endpoint.assert_not_awaited()
        module._test_port_scan.assert_not_awaited()

    @pytest.mark.asyncio
    async def test_safe_mode_coerces_unknown_method_to_get(self):
        """A non-safe, non-state-changing method (OPTIONS) becomes GET in safe mode."""
        module = make_module(SSRFConfig(safe_mode=True))
        module._test_endpoint = AsyncMock(return_value=[])
        module._test_port_scan = AsyncMock(return_value=[])
        module._test_redirect_chain = AsyncMock(return_value=[])

        await module.execute_tests([EP("https://api.example.com/x", "OPTIONS")])

        called_method = module._test_endpoint.await_args.args[1]
        assert called_method == "GET"

    @pytest.mark.asyncio
    async def test_execute_tests_swallows_per_stage_exceptions(self):
        """Exceptions raised by endpoint/port-scan/redirect stages are caught."""
        module = make_module(SSRFConfig())
        module._test_endpoint = AsyncMock(side_effect=RuntimeError("boom-endpoint"))
        module._test_port_scan = AsyncMock(side_effect=RuntimeError("boom-port"))
        module._test_redirect_chain = AsyncMock(side_effect=RuntimeError("boom-redirect"))

        findings = await module.execute_tests([EP("https://api.example.com/x", "GET")])

        assert findings == []

    @pytest.mark.asyncio
    async def test_execute_tests_runs_har_import_source(self, tmp_path):
        """burp/har import source triggers Full_Replay_Mode without crashing."""
        har = {
            "log": {
                "version": "1.2",
                "entries": [
                    {
                        "request": {
                            "method": "POST",
                            "url": "https://api.example.com/api/upload",
                            "headers": [
                                {"name": "Content-Type", "value": "application/json"}
                            ],
                            "postData": {
                                "mimeType": "application/json",
                                "text": json.dumps(
                                    {"imageUrl": "https://cdn.example.com/a.jpg"}
                                ),
                            },
                        }
                    }
                ],
            }
        }
        p = tmp_path / "import.har"
        p.write_text(json.dumps(har))

        config = SSRFConfig(har_path=str(p), body_injection=True, internal_targets=["127.0.0.1"])
        module = make_module(config, return_value=make_response(404, "nope"))

        findings = await module.execute_tests([EP("https://api.example.com/fetch", "GET")])
        assert isinstance(findings, list)
        # The imported POST request must have been replayed at least once.
        assert module.http_client.request.await_count >= 1

    @pytest.mark.asyncio
    async def test_execute_tests_handles_import_source_load_failure(self):
        """A missing burp XML path is handled; scan still returns a list."""
        config = SSRFConfig(burp_xml_path="/nonexistent/does-not-exist.xml")
        module = make_module(config, return_value=make_response(404, ""))

        findings = await module.execute_tests([EP("https://api.example.com/fetch", "GET")])
        assert isinstance(findings, list)

    @pytest.mark.asyncio
    async def test_execute_tests_swallows_imported_request_exception(self, tmp_path):
        """An exception raised while probing an imported request is caught."""
        har = {
            "log": {
                "version": "1.2",
                "entries": [
                    {
                        "request": {
                            "method": "POST",
                            "url": "https://api.example.com/api/upload",
                            "headers": [
                                {"name": "Content-Type", "value": "application/json"}
                            ],
                            "postData": {
                                "mimeType": "application/json",
                                "text": json.dumps({"imageUrl": "https://cdn/a.jpg"}),
                            },
                        }
                    }
                ],
            }
        }
        p = tmp_path / "import.har"
        p.write_text(json.dumps(har))

        config = SSRFConfig(har_path=str(p), body_injection=True)
        module = make_module(config, return_value=make_response(404, ""))
        module._test_imported_request = AsyncMock(side_effect=RuntimeError("replay boom"))

        findings = await module.execute_tests([EP("https://api.example.com/fetch", "GET")])
        assert isinstance(findings, list)


# ===========================================================================
# _test_body_injection: positive detections + method gating
# ===========================================================================


class TestBodyInjectionDetection:
    def _module(self, **overrides):
        config = SSRFConfig(safe_mode=False, body_injection=True, **overrides)
        return config

    @pytest.mark.asyncio
    async def test_internal_signature_hit_in_body(self):
        module = make_module(self._module(), return_value=make_response(200, SIGNATURE_BODY))
        probe = InternalProbe("http://192.168.1.1/", "192.168.1.1", {}, False)
        findings = await module._test_body_injection(
            "https://api.example.com/create", "POST", [probe], []
        )
        internal = [f for f in findings if f.category == "SSRF_INTERNAL_ACCESS"]
        assert len(internal) == 1
        assert internal[0].severity == Severity.CRITICAL
        assert internal[0].evidence.startswith("[body:")
        assert internal[0].payload.startswith("body[")

    @pytest.mark.asyncio
    async def test_bypass_probe_hit_in_body(self):
        module = make_module(self._module(), return_value=make_response(200, SIGNATURE_BODY))
        probe = InternalProbe("http://2130706433/", "127.0.0.1", {}, True)
        findings = await module._test_body_injection(
            "https://api.example.com/create", "POST", [probe], []
        )
        bypass = [f for f in findings if f.category == "SSRF_SCHEME_BYPASS"]
        assert len(bypass) == 1
        assert bypass[0].severity == Severity.HIGH

    @pytest.mark.asyncio
    async def test_cloud_metadata_hit_in_body(self):
        module = make_module(self._module(), return_value=make_response(200, SIGNATURE_BODY))
        probe = InternalProbe(
            "http://169.254.169.254/latest/meta-data/",
            "169.254.169.254",
            {},
            False,
        )
        findings = await module._test_body_injection(
            "https://api.example.com/create", "POST", [probe], []
        )
        cloud = [f for f in findings if f.category == "SSRF_CLOUD_METADATA"]
        assert len(cloud) == 1
        assert cloud[0].severity == Severity.CRITICAL

    @pytest.mark.asyncio
    async def test_file_protocol_hit_in_body(self):
        module = make_module(self._module(), return_value=make_response(200, FILE_BODY))
        scheme = SchemeProbe("file://etc/passwd", "file")
        findings = await module._test_body_injection(
            "https://api.example.com/create", "POST", [], [scheme]
        )
        files = [f for f in findings if f.category == "FILE_PROTOCOL_ACCESS"]
        assert len(files) == 1
        assert files[0].severity == Severity.CRITICAL
        assert files[0].evidence.startswith("[body:")

    @pytest.mark.asyncio
    async def test_scheme_bypass_hit_in_body(self):
        module = make_module(self._module(), return_value=make_response(200, "ok no fs sig"))
        scheme = SchemeProbe("gopher://127.0.0.1/", "gopher")
        findings = await module._test_body_injection(
            "https://api.example.com/create", "POST", [], [scheme]
        )
        bypass = [f for f in findings if f.category == "SSRF_SCHEME_BYPASS"]
        assert len(bypass) == 1
        assert bypass[0].severity == Severity.HIGH

    @pytest.mark.asyncio
    async def test_non_matching_internal_probe_produces_no_finding(self):
        """A 404 with no signature yields no body-injection finding (continue path)."""
        module = make_module(self._module(), return_value=make_response(404, "not found"))
        probe = InternalProbe("http://192.168.1.1/", "192.168.1.1", {}, False)
        findings = await module._test_body_injection(
            "https://api.example.com/create", "POST", [probe], []
        )
        assert findings == []

    @pytest.mark.asyncio
    async def test_method_override_non_body_methods_returns_empty(self):
        """body_injection_methods with no POST/PUT/PATCH entries skips injection."""
        config = SSRFConfig(
            safe_mode=False, body_injection=True, body_injection_methods=["GET", "HEAD"]
        )
        module = make_module(config, return_value=make_response(200, SIGNATURE_BODY))
        probe = InternalProbe("http://192.168.1.1/", "192.168.1.1", {}, False)
        findings = await module._test_body_injection(
            "https://api.example.com/create", "GET", [probe], []
        )
        assert findings == []
        module.http_client.request.assert_not_called()

    @pytest.mark.asyncio
    async def test_method_override_forces_post_on_get_endpoint(self):
        """body_injection_methods=['POST'] probes even a GET-discovered endpoint."""
        config = SSRFConfig(
            safe_mode=False, body_injection=True, body_injection_methods=["POST"]
        )
        module = make_module(config, return_value=make_response(200, SIGNATURE_BODY))
        probe = InternalProbe("http://192.168.1.1/", "192.168.1.1", {}, False)
        findings = await module._test_body_injection(
            "https://api.example.com/fetch", "GET", [probe], []
        )
        internal = [f for f in findings if f.category == "SSRF_INTERNAL_ACCESS"]
        assert len(internal) == 1
        assert internal[0].method == "POST"


# ===========================================================================
# _test_oob_injection: blind SSRF detection
# ===========================================================================


class TestOobInjection:
    @pytest.mark.asyncio
    async def test_no_callback_url_returns_empty(self):
        module = make_module(SSRFConfig(callback_url=None))
        findings = await module._test_oob_injection("https://api.example.com/fetch", "GET")
        assert findings == []
        module.http_client.request.assert_not_called()

    @pytest.mark.asyncio
    async def test_blind_hit_query_header_and_body(self):
        config = SSRFConfig(callback_url="http://oob.example.com", safe_mode=False)
        module = make_module(config, return_value=make_response(200, "harmless ok"))
        findings = await module._test_oob_injection("https://api.example.com/fetch", "POST")
        blind = [f for f in findings if f.category == "SSRF_BLIND"]
        assert len(blind) >= 1
        assert blind[0].severity == Severity.CRITICAL

    @pytest.mark.asyncio
    async def test_probe_failure_no_blind_finding(self):
        """When every probe request fails (result None) no blind finding is emitted."""
        config = SSRFConfig(callback_url="http://oob.example.com")
        module = make_module(config, side_effect_fn=RuntimeError("network down"))
        findings = await module._test_oob_injection("https://api.example.com/fetch", "GET")
        assert findings == []

    @pytest.mark.asyncio
    async def test_blind_hit_only_via_header_injection(self):
        """Query probes miss but header probes hit: header branch appends the finding."""
        config = SSRFConfig(callback_url="http://oob.example.com", safe_mode=False)

        async def se(method, url, **kwargs):
            if "params" in kwargs:
                return make_response(404, "not found")
            return make_response(200, "harmless ok")

        module = make_module(config, side_effect_fn=se)
        findings = await module._test_oob_injection("https://api.example.com/fetch", "GET")
        assert any(f.category == "SSRF_BLIND" for f in findings)

    @pytest.mark.asyncio
    async def test_blind_hit_only_via_body_injection(self):
        """Query/header probes miss but JSON-body probes hit: body branch appends."""
        config = SSRFConfig(callback_url="http://oob.example.com", safe_mode=False)

        async def se(method, url, **kwargs):
            if "json" in kwargs:
                return make_response(200, "harmless ok")
            return make_response(404, "not found")

        module = make_module(config, side_effect_fn=se)
        findings = await module._test_oob_injection("https://api.example.com/fetch", "POST")
        assert any(f.category == "SSRF_BLIND" for f in findings)

    @pytest.mark.asyncio
    async def test_non_2xx_response_no_blind_finding(self):
        config = SSRFConfig(callback_url="http://oob.example.com")
        module = make_module(config, return_value=make_response(404, "not found"))
        findings = await module._test_oob_injection("https://api.example.com/fetch", "GET")
        assert findings == []

    @pytest.mark.asyncio
    async def test_reflected_signature_suppresses_blind_finding(self):
        """A 2xx whose body reflects internal content is not a blind hit."""
        config = SSRFConfig(callback_url="http://oob.example.com")
        module = make_module(config, return_value=make_response(200, SIGNATURE_BODY))
        findings = await module._test_oob_injection("https://api.example.com/fetch", "GET")
        assert findings == []

    @pytest.mark.asyncio
    async def test_body_injection_skipped_in_safe_mode(self):
        """safe_mode suppresses the JSON-body OOB branch (query/header still run)."""
        config = SSRFConfig(callback_url="http://oob.example.com", safe_mode=True)
        module = make_module(config, return_value=make_response(200, "ok"))
        await module._test_oob_injection("https://api.example.com/fetch", "POST")
        # No request carried a JSON body (content-type application/json).
        for call in module.http_client.request.call_args_list:
            assert call.kwargs.get("json") is None


# ===========================================================================
# _test_port_scan: detection + gating
# ===========================================================================


class TestPortScanDetection:
    @pytest.mark.asyncio
    async def test_status_based_open_port(self):
        config = SSRFConfig(allow_port_scan=True, safe_mode=False, scan_ports=[80])
        module = make_module(config, return_value=make_response(200, "open"))
        findings = await module._test_port_scan("https://api.example.com/fetch", "GET")
        ps = [f for f in findings if f.category == "SSRF_PORT_SCAN"]
        assert len(ps) == 1
        assert ps[0].severity == Severity.MEDIUM

    @pytest.mark.asyncio
    async def test_connection_failure_produces_no_finding(self):
        config = SSRFConfig(allow_port_scan=True, safe_mode=False, scan_ports=[80])
        module = make_module(config, side_effect_fn=RuntimeError("conn refused"))
        findings = await module._test_port_scan("https://api.example.com/fetch", "GET")
        assert findings == []

    @pytest.mark.asyncio
    async def test_timing_anomaly_open_port(self):
        config = SSRFConfig(allow_port_scan=True, safe_mode=False, scan_ports=[80, 443])

        async def se(method, url, **kwargs):
            params = kwargs.get("params", {})
            val = next(iter(params.values()), "")
            if ":80/" in val:
                # A fast 4xx response relative to the slow peer -> timing anomaly.
                return make_response(404, "closed", elapsed=0.001)
            return make_response(404, "closed", elapsed=5.0)

        module = make_module(config, side_effect_fn=se)
        findings = await module._test_port_scan("https://api.example.com/fetch", "GET")
        ps = [f for f in findings if f.category == "SSRF_PORT_SCAN"]
        assert len(ps) == 1
        assert "80" in ps[0].evidence

    @pytest.mark.asyncio
    async def test_empty_scan_ports_warns_and_returns_empty(self):
        config = SSRFConfig(allow_port_scan=True, safe_mode=False, scan_ports=[])
        module = make_module(config)
        findings = await module._test_port_scan("https://api.example.com/fetch", "GET")
        assert findings == []
        module.http_client.request.assert_not_called()


# ===========================================================================
# _test_redirect_chain: detection + gating
# ===========================================================================


class TestRedirectChainDetection:
    @pytest.mark.asyncio
    async def test_signature_hit_emits_internal_access(self):
        config = SSRFConfig(allow_port_scan=True, safe_mode=False)
        module = make_module(config, return_value=make_response(200, SIGNATURE_BODY))
        probe = InternalProbe("http://169.254.169.254/", "169.254.169.254", {}, False)
        findings = await module._test_redirect_chain(
            "https://api.example.com/fetch", "GET", [probe]
        )
        internal = [f for f in findings if f.category == "SSRF_INTERNAL_ACCESS"]
        assert len(internal) == 1
        assert internal[0].severity == Severity.CRITICAL
        assert "redirect-chain" in internal[0].evidence

    @pytest.mark.asyncio
    async def test_no_signature_no_finding(self):
        config = SSRFConfig(allow_port_scan=True, safe_mode=False)
        module = make_module(config, return_value=make_response(200, "harmless"))
        probe = InternalProbe("http://169.254.169.254/", "169.254.169.254", {}, False)
        findings = await module._test_redirect_chain(
            "https://api.example.com/fetch", "GET", [probe]
        )
        assert findings == []

    @pytest.mark.asyncio
    async def test_probe_failure_is_skipped(self):
        """A failed probe (result None) is skipped without a finding (continue path)."""
        config = SSRFConfig(allow_port_scan=True, safe_mode=False)
        module = make_module(config, side_effect_fn=RuntimeError("down"))
        probe = InternalProbe("http://169.254.169.254/", "169.254.169.254", {}, False)
        findings = await module._test_redirect_chain(
            "https://api.example.com/fetch", "GET", [probe]
        )
        assert findings == []

    @pytest.mark.asyncio
    async def test_gated_when_not_aggressive(self):
        config = SSRFConfig(allow_port_scan=False, safe_mode=False)
        module = make_module(config, return_value=make_response(200, SIGNATURE_BODY))
        probe = InternalProbe("http://169.254.169.254/", "169.254.169.254", {}, False)
        findings = await module._test_redirect_chain(
            "https://api.example.com/fetch", "GET", [probe]
        )
        assert findings == []
        module.http_client.request.assert_not_called()

    @pytest.mark.asyncio
    async def test_gated_in_safe_mode(self):
        config = SSRFConfig(allow_port_scan=True, safe_mode=True)
        module = make_module(config, return_value=make_response(200, SIGNATURE_BODY))
        probe = InternalProbe("http://169.254.169.254/", "169.254.169.254", {}, False)
        findings = await module._test_redirect_chain(
            "https://api.example.com/fetch", "GET", [probe]
        )
        assert findings == []
        module.http_client.request.assert_not_called()


# ===========================================================================
# _build_ssrf_body_fields: spec-schema branch
# ===========================================================================


class _FakeOperation:
    def __init__(self, schema):
        self.request_body_schema = schema


class _FakeSpec:
    def __init__(self, schema, path=None, method=None):
        self._schema = schema
        self._path = path
        self._method = method

    def operation_for(self, path, method):
        if self._path is not None and path != self._path:
            return None
        return _FakeOperation(self._schema)


class TestBuildBodyFieldsSpecBranch:
    def test_spec_url_like_fields_included_before_generic(self):
        schema = {"properties": {"webhookUrl": {}, "name": {}, "target": {}}}
        config = SSRFConfig(body_injection=True)
        module = make_module(config)
        module.spec_schema = _FakeSpec(schema)
        fields = module._build_ssrf_body_fields("https://api.example.com/create", "POST")
        assert "webhookUrl" in fields  # matched by URL keyword
        assert "target" in fields  # already in JSON_BODY_FIELDS
        assert "name" not in fields  # not URL-like, not declared SSRF-prone
        # Generic fallback still present.
        assert "url" in fields

    def test_spec_operation_none_falls_back_to_generic(self):
        config = SSRFConfig(body_injection=True)
        module = make_module(config)
        module.spec_schema = _FakeSpec({}, path="/other")
        fields = module._build_ssrf_body_fields("https://api.example.com/create", "POST")
        assert fields == list(dict.fromkeys(list(JSON_BODY_FIELDS)))

    def test_spec_without_properties_falls_back(self):
        config = SSRFConfig(body_injection=True)
        module = make_module(config)
        module.spec_schema = _FakeSpec({"type": "object"})
        fields = module._build_ssrf_body_fields("https://api.example.com/create", "POST")
        assert fields == list(dict.fromkeys(list(JSON_BODY_FIELDS)))


# ===========================================================================
# _load_import_sources
# ===========================================================================


class TestLoadImportSources:
    def test_loads_burp_and_har(self, tmp_path):
        import base64

        raw = (
            "POST /api/upload HTTP/1.1\r\n"
            "Host: api.example.com\r\n"
            "Content-Type: application/json\r\n"
            "\r\n"
            '{"imageUrl": "https://cdn.example.com/a.jpg"}'
        ).encode("latin-1")
        encoded = base64.b64encode(raw).decode()
        burp_xml = f'<items><item><request base64="true">{encoded}</request></item></items>'
        burp_path = tmp_path / "burp.xml"
        burp_path.write_text(burp_xml)

        har = {
            "log": {
                "version": "1.2",
                "entries": [
                    {
                        "request": {
                            "method": "POST",
                            "url": "https://api.example.com/api/webhook",
                            "headers": [
                                {"name": "Content-Type", "value": "application/json"}
                            ],
                            "postData": {
                                "mimeType": "application/json",
                                "text": json.dumps({"callback": "https://hooks.example.com"}),
                            },
                        }
                    }
                ],
            }
        }
        har_path = tmp_path / "import.har"
        har_path.write_text(json.dumps(har))

        config = SSRFConfig(burp_xml_path=str(burp_path), har_path=str(har_path))
        module = make_module(config)
        imported = module._load_import_sources()
        assert len(imported) == 2
        paths = {r.path for r in imported}
        assert "/api/upload" in paths
        assert "/api/webhook" in paths


# ===========================================================================
# _test_imported_request: Full_Replay_Mode detection paths
# ===========================================================================


class TestImportedRequestDetection:
    _DEFAULT = object()

    def _imp(self, body=_DEFAULT, method="POST", path="/api/v1/upload"):
        if body is self._DEFAULT:
            body = {"imageUrl": "https://cdn.example.com/a.jpg"}
        return ImportedRequest(
            method=method,
            path=path,
            headers={"Authorization": "Bearer secret"},
            body=body,
            url_like_fields=["imageUrl"],
            raw_body=None,
        )

    @pytest.mark.asyncio
    async def test_internal_signature_hit(self):
        config = SSRFConfig(body_injection=True)
        module = make_module(config, return_value=make_response(200, SIGNATURE_BODY))
        probe = InternalProbe("http://192.168.1.1/", "192.168.1.1", {}, False)
        findings = await module._test_imported_request(
            self._imp(), "https://api.example.com", [probe], []
        )
        internal = [f for f in findings if f.category == "SSRF_INTERNAL_ACCESS"]
        assert len(internal) == 1
        assert internal[0].evidence.startswith("[replay:body:")

    @pytest.mark.asyncio
    async def test_bypass_hit(self):
        config = SSRFConfig(body_injection=True)
        module = make_module(config, return_value=make_response(200, SIGNATURE_BODY))
        probe = InternalProbe("http://2130706433/", "127.0.0.1", {}, True)
        findings = await module._test_imported_request(
            self._imp(), "https://api.example.com", [probe], []
        )
        assert any(f.category == "SSRF_SCHEME_BYPASS" for f in findings)

    @pytest.mark.asyncio
    async def test_cloud_metadata_hit(self):
        config = SSRFConfig(body_injection=True)
        module = make_module(config, return_value=make_response(200, SIGNATURE_BODY))
        probe = InternalProbe(
            "http://169.254.169.254/latest/meta-data/", "169.254.169.254", {}, False
        )
        findings = await module._test_imported_request(
            self._imp(), "https://api.example.com", [probe], []
        )
        assert any(f.category == "SSRF_CLOUD_METADATA" for f in findings)

    @pytest.mark.asyncio
    async def test_scheme_file_hit(self):
        config = SSRFConfig(body_injection=True)
        module = make_module(config, return_value=make_response(200, FILE_BODY))
        scheme = SchemeProbe("file://etc/passwd", "file")
        findings = await module._test_imported_request(
            self._imp(), "https://api.example.com", [], [scheme]
        )
        assert any(f.category == "FILE_PROTOCOL_ACCESS" for f in findings)

    @pytest.mark.asyncio
    async def test_scheme_bypass_hit(self):
        config = SSRFConfig(body_injection=True)
        module = make_module(config, return_value=make_response(200, "ok no fs sig"))
        scheme = SchemeProbe("gopher://127.0.0.1/", "gopher")
        findings = await module._test_imported_request(
            self._imp(), "https://api.example.com", [], [scheme]
        )
        assert any(f.category == "SSRF_SCHEME_BYPASS" for f in findings)

    @pytest.mark.asyncio
    async def test_full_url_path_is_stripped(self):
        """An imported request whose path is a full URL keeps only path+query."""
        config = SSRFConfig(body_injection=True)
        sent_urls = []

        async def capture(method, url, **kwargs):
            sent_urls.append(url)
            return make_response(404, "")

        module = make_module(config, side_effect_fn=capture)
        imp = self._imp(path="https://evil.example.com/api/v1/upload?x=1")
        probe = InternalProbe("http://127.0.0.1/", "127.0.0.1", {}, False)
        await module._test_imported_request(imp, "https://api.example.com", [probe], [])
        assert sent_urls
        assert sent_urls[0] == "https://api.example.com/api/v1/upload?x=1"

    @pytest.mark.asyncio
    async def test_safe_mode_skips_state_changing(self):
        config = SSRFConfig(body_injection=True, safe_mode=True)
        module = make_module(config, return_value=make_response(200, SIGNATURE_BODY))
        probe = InternalProbe("http://127.0.0.1/", "127.0.0.1", {}, False)
        findings = await module._test_imported_request(
            self._imp(), "https://api.example.com", [probe], []
        )
        assert findings == []
        module.http_client.request.assert_not_called()

    @pytest.mark.asyncio
    async def test_no_body_skips(self):
        config = SSRFConfig(body_injection=True)
        module = make_module(config, return_value=make_response(200, SIGNATURE_BODY))
        probe = InternalProbe("http://127.0.0.1/", "127.0.0.1", {}, False)
        findings = await module._test_imported_request(
            self._imp(body=None), "https://api.example.com", [probe], []
        )
        assert findings == []
        module.http_client.request.assert_not_called()


# ===========================================================================
# _build_probe_set URL-target branches + helpers + analyzers
# ===========================================================================


class TestProbeSetUrlBranches:
    def test_url_internal_targets_kept_verbatim(self):
        config = SSRFConfig(
            internal_targets=["http://10.1.1.1/already-url"],
            additional_internal_targets=["https://10.2.2.2/"],
            bypass_encodings=False,
        )
        module = make_module(config)
        internal, _schemes = module._build_probe_set()
        payloads = [p.payload for p in internal]
        assert "http://10.1.1.1/already-url" in payloads
        assert "https://10.2.2.2/" in payloads

    def test_additional_schemes_file_branch(self):
        config = SSRFConfig(additional_schemes=["ldap://", "file://"])
        module = make_module(config)
        _internal, schemes = module._build_probe_set()
        names = [s.scheme for s in schemes]
        assert names.count("file") >= 1
        assert "ldap" in names


class TestPayloadHelpers:
    def test_build_internal_payload_url_passthrough(self):
        module = make_module(SSRFConfig())
        assert module._build_internal_payload("http://1.2.3.4/") == "http://1.2.3.4/"

    def test_build_internal_payload_wraps_bare_host(self):
        module = make_module(SSRFConfig())
        assert module._build_internal_payload("127.0.0.1") == "http://127.0.0.1/"

    def test_build_file_payload_file_scheme(self):
        module = make_module(SSRFConfig())
        assert module._build_file_payload("file://") == "file://etc/passwd"

    def test_build_file_payload_ftp_scheme(self):
        module = make_module(SSRFConfig())
        assert module._build_file_payload("ftp://") == "ftp://127.0.0.1/etc/passwd"


class TestProbeErrorHandling:
    @pytest.mark.asyncio
    async def test_probe_returns_none_on_exception(self):
        module = make_module(SSRFConfig(), side_effect_fn=RuntimeError("down"))
        result = await module._probe("https://api.example.com/x", "GET", params={"url": "x"})
        assert result is None

    @pytest.mark.asyncio
    async def test_probe_forwards_json_body(self):
        module = make_module(SSRFConfig(), return_value=make_response(200, "ok"))
        await module._probe(
            "https://api.example.com/x", "POST", json={"a": 1}, headers={"H": "v"}
        )
        call = module.http_client.request.call_args
        assert call.kwargs.get("json") == {"a": 1}
        assert call.kwargs.get("headers") == {"H": "v"}


class TestAnalyzers:
    def test_internal_response_none_returns_none(self):
        module = make_module(SSRFConfig())
        assert (
            module._analyze_internal_response("u", "GET", "p", None, "query") is None
        )

    def test_require_signature_suppresses_plain_success(self):
        module = make_module(SSRFConfig(require_signature=True))
        resp = make_response(200, "plain ok, no signature")
        assert module._analyze_internal_response("u", "GET", "p", resp, "query") is None

    def test_require_signature_allows_signature_hit(self):
        module = make_module(SSRFConfig(require_signature=True))
        resp = make_response(200, SIGNATURE_BODY)
        finding = module._analyze_internal_response("u", "GET", "p", resp, "query")
        assert finding is not None
        assert finding.category == "SSRF_INTERNAL_ACCESS"

    def test_success_hit_without_signature_emits_finding(self):
        module = make_module(SSRFConfig(require_signature=False))
        resp = make_response(200, "plain ok, no signature")
        finding = module._analyze_internal_response("u", "GET", "p", resp, "query")
        assert finding is not None
        assert "successful response" in finding.evidence

    def test_file_response_none_returns_none(self):
        module = make_module(SSRFConfig())
        assert module._analyze_file_response("u", "GET", "p", None, "query") is None

    def test_file_response_no_signature_returns_none(self):
        module = make_module(SSRFConfig())
        resp = make_response(200, "nothing interesting")
        assert module._analyze_file_response("u", "GET", "p", resp, "query") is None


class TestTextAndSignatureHelpers:
    def test_response_text_prefers_text(self):
        resp = make_response(200, "hello")
        assert SSRFTestingModule._response_text(resp) == "hello"

    def test_response_text_decodes_content_when_text_empty(self):
        resp = Response(
            status_code=200,
            headers={},
            content=b"decoded-bytes",
            text="",
            url="u",
            elapsed=0.1,
            request_method="GET",
        )
        assert SSRFTestingModule._response_text(resp) == "decoded-bytes"

    def test_response_text_returns_empty_when_decode_raises(self):
        class _BadBytes:
            def __bool__(self):
                return True

            def decode(self, *args, **kwargs):
                raise ValueError("cannot decode")

        resp = Response(
            status_code=200,
            headers={},
            content=_BadBytes(),
            text="",
            url="u",
            elapsed=0.1,
            request_method="GET",
        )
        assert SSRFTestingModule._response_text(resp) == ""

    def test_response_text_empty_when_no_content(self):
        resp = Response(
            status_code=200,
            headers={},
            content=b"",
            text="",
            url="u",
            elapsed=0.1,
            request_method="GET",
        )
        assert SSRFTestingModule._response_text(resp) == ""

    def test_match_signature_empty_body(self):
        assert SSRFTestingModule._match_signature("", INTERNAL_TARGET_SIGNATURES) is None

    def test_match_signature_no_match(self):
        assert (
            SSRFTestingModule._match_signature("nothing here", INTERNAL_TARGET_SIGNATURES)
            is None
        )

    def test_match_signature_match_case_insensitive(self):
        assert (
            SSRFTestingModule._match_signature("LOCAL-HOSTNAME x", INTERNAL_TARGET_SIGNATURES)
            == "local-hostname"
        )


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
