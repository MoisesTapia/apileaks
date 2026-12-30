"""
Coverage-focused test suite for the Spec-Driven Security Testing Module
(``modules/owasp/spec_driven_testing.py``).

The module audits whether a live API enforces the input contract declared in its
own OpenAPI/Swagger (or Postman) ``SpecSchema``. These tests drive it entirely
from in-memory ``SpecSchema`` objects and a fake async HTTP client that returns
canned ``Response`` objects, so no real network traffic occurs.
"""

import pytest

from core.config import AuthContext, AuthType, Severity, SpecDrivenTestingConfig
from modules.owasp.spec_driven_testing import (
    _ENUM_VIOLATION_SENTINEL,
    _TYPE_CONFUSION_VALUES,
    SpecDrivenTestingModule,
    _build_minimal_body,
    _default_value_for,
)
from utils.http_client import Response
from utils.spec_import import SpecOperation, SpecParameter, SpecSchema

# ---------------------------------------------------------------------------
# Test helpers
# ---------------------------------------------------------------------------


def make_response(status=200, body=b"{}", url="https://api.example.com/x", method="GET"):
    """Build a canned :class:`Response` with sensible defaults."""
    if isinstance(body, str):
        text, content = body, body.encode()
    else:
        text, content = body.decode(), body
    return Response(
        status_code=status,
        headers={"content-type": "application/json"},
        content=content,
        text=text,
        url=url,
        elapsed=0.1,
        request_method=method,
    )


class FakeHTTPClient:
    """Async HTTP client stub driven by a per-call ``handler`` callable.

    ``handler(method, url, kwargs)`` returns a :class:`Response` or raises to
    simulate a transport error. Every call is recorded in ``self.calls``.
    """

    def __init__(self, handler):
        self.handler = handler
        self.calls = []

    async def request(self, method, url, **kwargs):
        self.calls.append((method, url, kwargs))
        return self.handler(method, url, kwargs)


class Endpoint:
    """Minimal discovered-endpoint stand-in exposing ``.url``."""

    def __init__(self, url):
        self.url = url


def always_ok(method, url, kwargs):
    """Handler that treats every request as successful (status 200)."""
    return make_response(status=200, url=url, method=method)


def always_rejecting(method, url, kwargs):
    """Handler that rejects every request (status 400)."""
    return make_response(status=400, url=url, method=method)


def auth_contexts():
    return [
        AuthContext(name="user", type=AuthType.BEARER, token="t", privilege_level=1),
    ]


def make_config(**overrides):
    return SpecDrivenTestingConfig(
        enabled=True,
        safe_mode=overrides.get("safe_mode", False),
        max_operations=overrides.get("max_operations", 30),
    )


def make_module(handler, spec_schema=None, **config_overrides):
    client = FakeHTTPClient(handler)
    module = SpecDrivenTestingModule(
        make_config(**config_overrides),
        client,
        auth_contexts(),
        spec_schema=spec_schema,
    )
    return module, client


ENDPOINTS = [Endpoint("https://api.example.com/discovered")]


def rich_operation():
    """A GET operation exercising enum, type-confusion, required and path params."""
    return SpecOperation(
        path="/items/{id}",
        method="GET",
        parameters=[
            SpecParameter(name="id", location="path", type="integer"),
            SpecParameter(
                name="status",
                location="query",
                type="string",
                required=True,
                enum=["active", "inactive"],
            ),
            SpecParameter(name="count", location="query", type="integer"),
            SpecParameter(name="X-Trace", location="header", type="integer", required=True),
        ],
    )


# ---------------------------------------------------------------------------
# Module-level helper functions
# ---------------------------------------------------------------------------


def test_default_value_for_prefers_example():
    param = SpecParameter(name="p", location="query", type="integer", example=42)
    assert _default_value_for(param) == "42"


def test_default_value_for_uses_first_enum_value():
    param = SpecParameter(name="p", location="query", type="string", enum=["a", "b"])
    assert _default_value_for(param) == "a"


def test_default_value_for_uses_type_default():
    assert _default_value_for(SpecParameter(name="p", location="query", type="integer")) == "1"
    assert _default_value_for(SpecParameter(name="p", location="query", type="boolean")) == "true"


def test_default_value_for_unknown_type_fallback():
    param = SpecParameter(name="p", location="query", type="exotic")
    assert _default_value_for(param) == "apileak_test"


def test_build_minimal_body_none_schema():
    assert _build_minimal_body(None) is None


def test_build_minimal_body_non_object_schema():
    assert _build_minimal_body({"type": "array"}) is None


def test_build_minimal_body_no_required_returns_none():
    assert _build_minimal_body({"type": "object", "properties": {"a": {"type": "string"}}}) is None


def test_build_minimal_body_builds_required_properties():
    schema = {
        "type": "object",
        "required": ["name", "age", "unknown"],
        "properties": {
            "name": {"type": "string"},
            "age": {"type": "integer"},
        },
    }
    body = _build_minimal_body(schema)
    assert body == {"name": "apileak_test", "age": "1", "unknown": "apileak_test"}


# ---------------------------------------------------------------------------
# Construction / identity
# ---------------------------------------------------------------------------


def test_module_name_and_init():
    schema = SpecSchema(operations=[rich_operation()])
    module, _ = make_module(always_ok, spec_schema=schema)
    assert module.get_module_name() == "spec_driven_testing"
    assert module.spec_schema is schema
    assert module.max_operations == 30
    assert module.safe_mode is False


def test_init_without_spec_schema():
    module, _ = make_module(always_ok, spec_schema=None)
    assert module.spec_schema is None


# ---------------------------------------------------------------------------
# execute_tests short-circuits
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_execute_tests_none_spec_schema_returns_empty():
    module, client = make_module(always_ok, spec_schema=None)
    findings = await module.execute_tests(ENDPOINTS)
    assert findings == []
    assert client.calls == []


@pytest.mark.asyncio
async def test_execute_tests_empty_operations_returns_empty():
    module, client = make_module(always_ok, spec_schema=SpecSchema(operations=[]))
    findings = await module.execute_tests(ENDPOINTS)
    assert findings == []
    assert client.calls == []


@pytest.mark.asyncio
async def test_execute_tests_no_base_url_returns_empty():
    schema = SpecSchema(operations=[rich_operation()])
    module, client = make_module(always_ok, spec_schema=schema)
    # No discovered endpoints -> no base URL can be inferred.
    findings = await module.execute_tests([])
    assert findings == []
    assert client.calls == []


@pytest.mark.asyncio
async def test_execute_tests_endpoint_without_scheme_returns_empty():
    schema = SpecSchema(operations=[rich_operation()])
    module, client = make_module(always_ok, spec_schema=schema)
    findings = await module.execute_tests([Endpoint("/relative/only")])
    assert findings == []
    assert client.calls == []


# ---------------------------------------------------------------------------
# Detection paths
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_contract_violations_emit_findings():
    """A server that accepts every mutated request yields not-enforced findings."""
    schema = SpecSchema(operations=[rich_operation()])
    module, client = make_module(always_ok, spec_schema=schema)

    findings = await module.execute_tests(ENDPOINTS)

    categories = {f.category for f in findings}
    assert "SPEC_ENUM_NOT_ENFORCED" in categories
    assert "SPEC_TYPE_NOT_ENFORCED" in categories
    assert "SPEC_REQUIRED_PARAM_NOT_ENFORCED" in categories

    for finding in findings:
        assert finding.owasp_category == "API8"
        assert finding.endpoint == "/items/{id}"
        assert finding.method == "GET"

    # Type findings are LOW severity, enum/required are MEDIUM.
    type_findings = [f for f in findings if f.category == "SPEC_TYPE_NOT_ENFORCED"]
    assert type_findings and all(f.severity == Severity.LOW for f in type_findings)
    enum_findings = [f for f in findings if f.category == "SPEC_ENUM_NOT_ENFORCED"]
    assert enum_findings and all(f.severity == Severity.MEDIUM for f in enum_findings)

    # The enum/type sentinels really were sent on the wire.
    urls = " ".join(url for _, url, _ in client.calls)
    assert _ENUM_VIOLATION_SENTINEL in urls
    assert _TYPE_CONFUSION_VALUES["integer"] in urls
    # The path placeholder was substituted with a concrete value.
    assert "{id}" not in urls


@pytest.mark.asyncio
async def test_no_findings_when_server_enforces_contract():
    """When the baseline itself fails (non-2xx), nothing can be flagged."""
    schema = SpecSchema(operations=[rich_operation()])
    module, client = make_module(always_rejecting, spec_schema=schema)

    findings = await module.execute_tests(ENDPOINTS)

    assert findings == []
    # The audit still issued probes (baseline + mutations).
    assert client.calls


@pytest.mark.asyncio
async def test_mutated_rejected_yields_no_finding():
    """Baseline succeeds but mutated input is rejected -> contract enforced."""

    def enforcing(method, url, kwargs):
        headers = kwargs.get("headers", {})
        blob = url + str(headers)
        markers = [_ENUM_VIOLATION_SENTINEL, *_TYPE_CONFUSION_VALUES.values()]
        if any(m in blob for m in markers):
            return make_response(status=400, url=url, method=method)
        # Required omission: a required param is missing (query in URL / header).
        if "status=" not in url or "X-Trace" not in headers:
            return make_response(status=400, url=url, method=method)
        return make_response(status=200, url=url, method=method)

    schema = SpecSchema(operations=[rich_operation()])
    module, _ = make_module(enforcing, spec_schema=schema)

    findings = await module.execute_tests(ENDPOINTS)
    assert findings == []


@pytest.mark.asyncio
async def test_baseline_request_error_skips_operation():
    """A transport error on the baseline probe aborts the operation cleanly."""

    def boom(method, url, kwargs):
        raise RuntimeError("connection reset")

    schema = SpecSchema(operations=[rich_operation()])
    module, client = make_module(boom, spec_schema=schema)

    findings = await module.execute_tests(ENDPOINTS)
    assert findings == []
    # The baseline probe was attempted (and raised, caught inside _probe).
    assert client.calls


@pytest.mark.asyncio
async def test_request_body_schema_is_posted():
    """A POST operation with a request body builds a minimal JSON body."""
    op = SpecOperation(
        path="/orders",
        method="POST",
        parameters=[],
        request_body_schema={
            "type": "object",
            "required": ["sku"],
            "properties": {"sku": {"type": "string"}},
        },
    )
    module, client = make_module(always_ok, spec_schema=SpecSchema(operations=[op]))

    findings = await module.execute_tests(ENDPOINTS)
    # No constrained params, so no findings, but the body was sent.
    assert findings == []
    assert client.calls
    _, _, kwargs = client.calls[0]
    assert kwargs["json"] == {"sku": "apileak_test"}
    assert kwargs["headers"].get("Content-Type") == "application/json"


# ---------------------------------------------------------------------------
# Bounds and gating
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_max_operations_limit_stops_audit():
    op_a = SpecOperation(path="/a", method="GET", parameters=[])
    op_b = SpecOperation(path="/b", method="GET", parameters=[])
    schema = SpecSchema(operations=[op_a, op_b])
    module, client = make_module(always_rejecting, spec_schema=schema, max_operations=1)

    findings = await module.execute_tests(ENDPOINTS)
    assert findings == []
    # Only the first operation was probed; "/b" was never requested.
    urls = " ".join(url for _, url, _ in client.calls)
    assert "/a" in urls
    assert "/b" not in urls


@pytest.mark.asyncio
async def test_safe_mode_skips_state_changing_operations():
    op = SpecOperation(path="/orders", method="POST", parameters=[])
    schema = SpecSchema(operations=[op])
    module, client = make_module(always_ok, spec_schema=schema, safe_mode=True)

    findings = await module.execute_tests(ENDPOINTS)
    assert findings == []
    # The state-changing POST probe was suppressed entirely.
    assert client.calls == []


@pytest.mark.asyncio
async def test_audit_operation_exception_is_caught(monkeypatch):
    """An unexpected error inside an operation audit is swallowed per-operation."""
    schema = SpecSchema(operations=[rich_operation()])
    module, _ = make_module(always_ok, spec_schema=schema)

    async def explode(base_url, operation):
        raise RuntimeError("unexpected")

    monkeypatch.setattr(module, "_audit_operation", explode)

    findings = await module.execute_tests(ENDPOINTS)
    assert findings == []


# ---------------------------------------------------------------------------
# Static helpers / finding gating
# ---------------------------------------------------------------------------


def test_infer_base_url_variants():
    assert SpecDrivenTestingModule._infer_base_url([]) is None
    # Plain-string endpoint (no ``.url`` attribute) exercises the str() fallback.
    assert (
        SpecDrivenTestingModule._infer_base_url(["https://host.example.com/path?q=1"])
        == "https://host.example.com"
    )
    assert SpecDrivenTestingModule._infer_base_url([Endpoint("not-a-url")]) is None


def test_finding_if_not_enforced_returns_none_for_missing_response():
    module, _ = make_module(always_ok, spec_schema=SpecSchema(operations=[rich_operation()]))
    op = rich_operation()
    param = op.parameters[1]
    result = module._finding_if_not_enforced(
        op, param, "enum", baseline_success=True, mutated=None, evidence_detail="x"
    )
    assert result is None


def test_finding_if_not_enforced_requires_both_successes():
    module, _ = make_module(always_ok, spec_schema=SpecSchema(operations=[rich_operation()]))
    op = rich_operation()
    param = op.parameters[1]
    mutated = make_response(status=200)
    # Baseline failed -> no finding even though the mutated request succeeded.
    result = module._finding_if_not_enforced(
        op, param, "enum", baseline_success=False, mutated=mutated, evidence_detail="x"
    )
    assert result is None
