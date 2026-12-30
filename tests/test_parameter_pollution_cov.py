"""
Coverage-focused tests for the HTTP Parameter Pollution module
(``modules/owasp/parameter_pollution.py``, OWASP API8).

All HTTP is mocked — no real network. Tests exercise:
  * module init / name,
  * discovered-endpoint query pollution (positive MEDIUM + HIGH, negative),
  * safe-mode suppression of state-changing probes,
  * per-run probe ceiling (max_candidates),
  * probe-level exception handling (request raises -> no finding),
  * execute_tests re-raising on an internal failure,
  * imported-capture probes (query / JSON body / form body) via mocked
    BurpXmlImporter / HarImporter,
  * base-URL inference and probe-URL resolution helpers.
"""

from dataclasses import dataclass
from unittest.mock import AsyncMock, Mock

import pytest

import utils.import_sources as import_sources
from core.config import ParameterPollutionConfig, Severity
from modules.owasp.parameter_pollution import ParameterPollutionModule
from utils.http_client import HTTPRequestEngine, Response
from utils.import_sources import ImportedRequest


@dataclass
class MockEndpoint:
    """Minimal discovered-endpoint stand-in."""

    url: str
    method: str = "GET"


def make_response(status_code=200, body="ok", url="https://api.example.com/x",
                  method="GET"):
    content = body.encode("utf-8")
    return Response(
        status_code=status_code,
        headers={"content-type": "text/plain"},
        content=content,
        text=body,
        url=url,
        elapsed=0.01,
        request_method=method,
    )


def mock_client(responses=None):
    """An HTTPRequestEngine mock whose .request yields queued responses."""
    client = Mock(spec=HTTPRequestEngine)
    client.request = AsyncMock()
    if responses is not None:
        client.request.side_effect = list(responses)
    return client


def make_module(config=None, client=None, auth_contexts=None):
    config = config or ParameterPollutionConfig()
    client = client if client is not None else mock_client()
    return ParameterPollutionModule(config, client, auth_contexts or [])


# ---------------------------------------------------------------------------
# Init / metadata
# ---------------------------------------------------------------------------

class TestInit:
    def test_module_name(self):
        assert make_module().get_module_name() == "parameter_pollution"

    def test_defaults(self):
        module = make_module()
        assert module.safe_mode is False
        assert module.max_candidates == 40

    def test_config_overrides(self):
        config = ParameterPollutionConfig(
            safe_mode=True, max_candidates=5, burp_xml_path="/tmp/b.xml",
            har_path="/tmp/c.har",
        )
        module = make_module(config=config)
        assert module.safe_mode is True
        assert module.max_candidates == 5


# ---------------------------------------------------------------------------
# Discovered endpoints
# ---------------------------------------------------------------------------

class TestDiscoveredEndpoints:
    @pytest.mark.asyncio
    async def test_inconsistent_resolution_medium_finding(self):
        # a=200, b=201 (not rejected), polluted=500 -> matches neither baseline.
        client = mock_client([
            make_response(200), make_response(201), make_response(500),
        ])
        module = make_module(client=client)
        endpoints = [MockEndpoint("https://api.example.com/search?q=foo")]

        findings = await module.execute_tests(endpoints)

        assert len(findings) == 1
        f = findings[0]
        assert f.category == "HTTP_PARAMETER_POLLUTION"
        assert f.owasp_category == "API8"
        assert f.severity == Severity.MEDIUM
        assert f.status_code == 500
        assert "query:q=" in f.payload

    @pytest.mark.asyncio
    async def test_bypass_via_pollution_high_finding(self):
        # b alone rejected (403), polluted succeeds (200) -> bypass, HIGH.
        client = mock_client([
            make_response(200), make_response(403), make_response(200),
        ])
        module = make_module(client=client)
        endpoints = [MockEndpoint("https://api.example.com/search?q=foo")]

        findings = await module.execute_tests(endpoints)

        assert len(findings) == 1
        assert findings[0].severity == Severity.HIGH
        assert "rejected" in findings[0].evidence

    @pytest.mark.asyncio
    async def test_no_finding_when_consistent(self):
        client = mock_client([
            make_response(200), make_response(200), make_response(200),
        ])
        module = make_module(client=client)
        endpoints = [MockEndpoint("https://api.example.com/search?q=foo")]

        findings = await module.execute_tests(endpoints)
        assert findings == []

    @pytest.mark.asyncio
    async def test_endpoint_without_query_is_skipped(self):
        client = mock_client()
        module = make_module(client=client)
        endpoints = [MockEndpoint("https://api.example.com/no-query")]

        findings = await module.execute_tests(endpoints)
        assert findings == []
        client.request.assert_not_called()

    @pytest.mark.asyncio
    async def test_bare_string_endpoint(self):
        # Endpoint lacking .url/.method attributes -> str() + default GET.
        client = mock_client([
            make_response(200), make_response(200), make_response(200),
        ])
        module = make_module(client=client)

        findings = await module.execute_tests(["https://api.example.com/s?a=1"])
        assert findings == []
        assert client.request.await_count == 3

    @pytest.mark.asyncio
    async def test_empty_endpoints(self):
        client = mock_client()
        module = make_module(client=client)
        assert await module.execute_tests([]) == []
        client.request.assert_not_called()


# ---------------------------------------------------------------------------
# Safe mode / limits / errors
# ---------------------------------------------------------------------------

class TestSafeModeLimitsErrors:
    @pytest.mark.asyncio
    async def test_safe_mode_skips_state_changing(self):
        client = mock_client()
        module = make_module(
            config=ParameterPollutionConfig(safe_mode=True), client=client,
        )
        endpoints = [MockEndpoint("https://api.example.com/s?a=1", method="POST")]

        findings = await module.execute_tests(endpoints)
        assert findings == []
        client.request.assert_not_called()

    @pytest.mark.asyncio
    async def test_max_candidates_limit(self):
        # Two params but ceiling of 1 -> only one probe (3 requests) issued.
        client = mock_client([
            make_response(200), make_response(200), make_response(200),
        ])
        module = make_module(
            config=ParameterPollutionConfig(max_candidates=1), client=client,
        )
        endpoints = [MockEndpoint("https://api.example.com/s?a=1&b=2")]

        await module.execute_tests(endpoints)
        assert client.request.await_count == 3

    @pytest.mark.asyncio
    async def test_max_candidates_limit_across_endpoints(self):
        client = mock_client([
            make_response(200), make_response(200), make_response(200),
        ])
        module = make_module(
            config=ParameterPollutionConfig(max_candidates=1), client=client,
        )
        endpoints = [
            MockEndpoint("https://api.example.com/s?a=1"),
            MockEndpoint("https://api.example.com/t?b=2"),
        ]
        await module.execute_tests(endpoints)
        assert client.request.await_count == 3

    @pytest.mark.asyncio
    async def test_probe_exception_yields_no_finding(self):
        client = mock_client()
        client.request.side_effect = RuntimeError("boom")
        module = make_module(client=client)
        endpoints = [MockEndpoint("https://api.example.com/s?a=1")]

        findings = await module.execute_tests(endpoints)
        assert findings == []

    @pytest.mark.asyncio
    async def test_execute_tests_reraises_internal_error(self):
        module = make_module()
        module._test_discovered_endpoints = AsyncMock(
            side_effect=ValueError("explode")
        )
        with pytest.raises(ValueError, match="explode"):
            await module.execute_tests([MockEndpoint("https://x/y?a=1")])


# ---------------------------------------------------------------------------
# Imported capture sources
# ---------------------------------------------------------------------------

def imported_request(method="GET", path="/s?a=1", headers=None, body=None,
                     raw_body=None):
    return ImportedRequest(
        method=method,
        path=path,
        headers=headers if headers is not None else {},
        body=body,
        url_like_fields=[],
        raw_body=raw_body,
    )


class FakeImporter:
    """Stand-in for BurpXmlImporter / HarImporter returning canned requests."""

    _requests: list = []

    def __init__(self, path):
        self.path = path

    def parse(self):
        return list(type(self)._requests)


class TestImportedRequests:
    @pytest.mark.asyncio
    async def test_imported_query_pollution(self, monkeypatch):
        FakeImporter._requests = [imported_request(path="/items?cat=books")]
        monkeypatch.setattr(import_sources, "BurpXmlImporter", FakeImporter)

        client = mock_client([
            make_response(200), make_response(201), make_response(500),
        ])
        module = make_module(
            config=ParameterPollutionConfig(burp_xml_path="/tmp/b.xml"),
            client=client,
        )
        endpoints = [MockEndpoint("https://api.example.com/home")]

        findings = await module.execute_tests(endpoints)
        assert len(findings) == 1
        assert findings[0].category == "HTTP_PARAMETER_POLLUTION"

    @pytest.mark.asyncio
    async def test_imported_json_body_pollution(self, monkeypatch):
        FakeImporter._requests = [
            imported_request(
                method="POST",
                path="/orders",
                headers={"Content-Type": "application/json"},
                body={"qty": 2, "note": {"nested": 1}},
            )
        ]
        monkeypatch.setattr(import_sources, "HarImporter", FakeImporter)

        # Only the scalar "qty" field is probed (3 requests); the dict "note"
        # field is skipped as a non-scalar.
        client = mock_client([
            make_response(200), make_response(403), make_response(200),
        ])
        module = make_module(
            config=ParameterPollutionConfig(har_path="/tmp/c.har"),
            client=client,
        )
        endpoints = [MockEndpoint("https://api.example.com/home")]

        findings = await module.execute_tests(endpoints)
        assert client.request.await_count == 3
        assert len(findings) == 1
        assert findings[0].severity == Severity.HIGH

    @pytest.mark.asyncio
    async def test_imported_form_body_pollution(self, monkeypatch):
        FakeImporter._requests = [
            imported_request(
                method="POST",
                path="/login",
                headers={"Content-Type": "application/x-www-form-urlencoded"},
                raw_body="user=alice&role=guest",
            )
        ]
        monkeypatch.setattr(import_sources, "HarImporter", FakeImporter)

        # Two form fields -> two probes -> 6 requests; all consistent -> none.
        client = mock_client([make_response(200)] * 6)
        module = make_module(
            config=ParameterPollutionConfig(har_path="/tmp/c.har"),
            client=client,
        )
        endpoints = [MockEndpoint("https://api.example.com/home")]

        findings = await module.execute_tests(endpoints)
        assert client.request.await_count == 6
        assert findings == []

    @pytest.mark.asyncio
    async def test_imported_no_base_url_skips(self, monkeypatch):
        FakeImporter._requests = [imported_request(path="/items?cat=books")]
        monkeypatch.setattr(import_sources, "BurpXmlImporter", FakeImporter)

        client = mock_client()
        module = make_module(
            config=ParameterPollutionConfig(burp_xml_path="/tmp/b.xml"),
            client=client,
        )
        # No endpoints -> base URL cannot be inferred -> skip, no requests.
        findings = await module.execute_tests([])
        assert findings == []
        client.request.assert_not_called()

    @pytest.mark.asyncio
    async def test_imported_safe_mode_skips_state_changing(self, monkeypatch):
        FakeImporter._requests = [
            imported_request(method="POST", path="/items?cat=books")
        ]
        monkeypatch.setattr(import_sources, "BurpXmlImporter", FakeImporter)

        client = mock_client()
        module = make_module(
            config=ParameterPollutionConfig(
                burp_xml_path="/tmp/b.xml", safe_mode=True
            ),
            client=client,
        )
        endpoints = [MockEndpoint("https://api.example.com/home")]
        findings = await module.execute_tests(endpoints)
        assert findings == []
        client.request.assert_not_called()

    @pytest.mark.asyncio
    async def test_imported_path_is_full_url(self, monkeypatch):
        # Captured path recorded as a full URL -> _resolve_probe_url strips host.
        FakeImporter._requests = [
            imported_request(path="https://capture.host/items?cat=books")
        ]
        monkeypatch.setattr(import_sources, "BurpXmlImporter", FakeImporter)

        client = mock_client([
            make_response(200), make_response(200), make_response(200),
        ])
        module = make_module(
            config=ParameterPollutionConfig(burp_xml_path="/tmp/b.xml"),
            client=client,
        )
        endpoints = [MockEndpoint("https://api.example.com/home")]
        await module.execute_tests(endpoints)
        probed_url = client.request.await_args_list[0].args[1]
        assert probed_url.startswith("https://api.example.com/items")


# ---------------------------------------------------------------------------
# Static helpers
# ---------------------------------------------------------------------------

class TestHelpers:
    def test_infer_base_url_none_without_endpoints(self):
        assert ParameterPollutionModule._infer_base_url([]) is None

    def test_infer_base_url_none_when_no_scheme(self):
        assert ParameterPollutionModule._infer_base_url(["/relative/path"]) is None

    def test_infer_base_url_from_endpoint(self):
        base = ParameterPollutionModule._infer_base_url(
            [MockEndpoint("https://api.example.com/a/b?x=1")]
        )
        assert base == "https://api.example.com"

    def test_resolve_probe_url_plain_path(self):
        url = ParameterPollutionModule._resolve_probe_url(
            "https://h.example.com", "/api/x?a=1"
        )
        assert url == "https://h.example.com/api/x?a=1"

    def test_resolve_probe_url_full_url_path(self):
        url = ParameterPollutionModule._resolve_probe_url(
            "https://h.example.com", "https://other.host/api/x?a=1"
        )
        assert url == "https://h.example.com/api/x?a=1"

    def test_is_form_urlencoded_true(self):
        assert ParameterPollutionModule._is_form_urlencoded(
            {"Content-Type": "application/x-www-form-urlencoded; charset=utf-8"}
        )

    def test_is_form_urlencoded_false(self):
        assert not ParameterPollutionModule._is_form_urlencoded(
            {"Content-Type": "application/json"}
        )


if __name__ == "__main__":
    pytest.main([__file__])
