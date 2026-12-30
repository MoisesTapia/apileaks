"""
Coverage top-up tests for the OWASP testing modules.

This module adds tests exclusively (no source/config/existing-test changes) to
raise coverage of:

  * modules/owasp/property_level_auth.py   (primary target, >= 92%)
  * modules/owasp/function_level_auth.py
  * modules/owasp/business_flows.py
  * modules/owasp/resource_consumption.py
  * modules/owasp/inventory_management.py
  * modules/owasp/security_misconfiguration.py
  * modules/owasp/unsafe_consumption.py

Mocking pattern mirrors the existing OWASP module tests: configs come from
``core.config``; the HTTP engine is a ``Mock(spec=HTTPRequestEngine)`` whose
``request`` is an ``AsyncMock`` returning canned ``utils.http_client.Response``
objects. No real network is used.
"""

import json
from dataclasses import dataclass
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock, patch

import pytest

from core.config import (
    AuthContext,
    AuthType,
    BusinessFlowConfig,
    FunctionAuthConfig,
    InventoryConfig,
    PropertyTestingConfig,
    ResourceTestingConfig,
    SecurityMisconfigConfig,
    Severity,
    UnsafeConsumptionConfig,
)
from modules.advanced.cors_analyzer import CORSAnalysis
from modules.advanced.version_fuzzer import APIVersion
from modules.owasp.business_flows import BusinessFlowsTestingModule
from modules.owasp.function_level_auth import (
    AdminEndpointRecord,
    FunctionLevelAuthModule,
    _is_anonymous,
    _privilege_level,
)
from modules.owasp.inventory_management import InventoryManagementModule
from modules.owasp.property_level_auth import PropertyLevelAuthModule, SensitiveField
from modules.owasp.resource_consumption import (
    ResourceConsumptionModule,
    _safe_json_size,
)
from modules.owasp.security_misconfiguration import SecurityMisconfigModule
from modules.owasp.unsafe_consumption import UnsafeConsumptionModule
from utils.http_client import HTTPRequestEngine, Response

# Synthetic credential-shaped token. The Stripe live-key prefix is reconstructed
# at runtime (never a contiguous literal) so GitHub push protection / secret
# scanners don't false-positive on this fixture, while the detector under test
# still sees a real-shaped Stripe key.
_SK = "sk_" + "live_"
_FAKE_STRIPE = _SK + "abcdefghijklmnopqrstuvwx"
_FAKE_STRIPE_SHORT = _SK + "zzz"
_FAKE_STRIPE_JSON = _SK + "1234567890abcdefghij"

# ---------------------------------------------------------------------------
# Shared helpers
# ---------------------------------------------------------------------------


@dataclass
class MockEndpoint:
    url: str
    method: str = "GET"


def resp(
    status_code=200,
    body="",
    headers=None,
    method="GET",
    url="https://api.example.com/resource",
    elapsed=0.01,
):
    """Build a Response with consistent text/content."""
    if headers is None:
        headers = {"content-type": "application/json"}
    content = body.encode("utf-8") if isinstance(body, str) else body
    text = body if isinstance(body, str) else body.decode("utf-8", errors="ignore")
    return Response(
        status_code=status_code,
        headers=headers,
        content=content,
        text=text,
        url=url,
        elapsed=elapsed,
        request_method=method,
    )


def make_client():
    client = Mock(spec=HTTPRequestEngine)
    client.request = AsyncMock()
    client.set_auth_context = Mock()
    client.current_auth_context = None
    return client


# ===========================================================================
# property_level_auth.py
# ===========================================================================


class TestPropertyLevelAuthExecuteTests:
    """Drive the full execute_tests orchestration (covers the Step 1-5 body)."""

    def _contexts(self):
        return [
            AuthContext(name="user", type=AuthType.BEARER, token="t1", privilege_level=1),
            AuthContext(name="admin", type=AuthType.BEARER, token="t2", privilege_level=3),
        ]

    def _vulnerable_client(self):
        client = make_client()
        # Stateful: a genuinely vulnerable server where writes PERSIST, so a GET
        # re-read reflects mass-assignment and read-only modifications. (The
        # read-only detector now requires persistence confirmed by re-read, not
        # a mere write-response echo.)
        data = {
            "id": 123,
            "created_at": "2020-01-01T00:00:00Z",
            "password": "secret123",
            "email": "victim@example.com",
            "role": "user",
            "name": "Victim",
        }

        async def _request(method, url, **kwargs):
            if method.upper() not in ("GET", "HEAD", "OPTIONS"):
                data.update(kwargs.get("json") or {})
            return resp(status_code=200, body=json.dumps(data), url=url, method=method)

        client.request = AsyncMock(side_effect=_request)
        return client

    @pytest.mark.asyncio
    async def test_execute_tests_end_to_end(self):
        config = PropertyTestingConfig(enabled=True)
        module = PropertyLevelAuthModule(config, self._vulnerable_client(), self._contexts())

        endpoints = [MockEndpoint("https://api.example.com/users/123")]
        findings = await module.execute_tests(endpoints)

        assert isinstance(findings, list)
        categories = {f.category for f in findings}
        assert "SENSITIVE_DATA_EXPOSURE" in categories
        assert "MASS_ASSIGNMENT" in categories
        assert "READONLY_PROPERTY_MODIFICATION" in categories

    @pytest.mark.asyncio
    async def test_execute_tests_raises_wraps_logging(self):
        config = PropertyTestingConfig(enabled=True)
        module = PropertyLevelAuthModule(config, make_client(), self._contexts())
        # Force the first inner step to raise so the except/raise path runs.
        module._test_sensitive_data_exposure = AsyncMock(side_effect=RuntimeError("boom"))

        with pytest.raises(RuntimeError, match="boom"):
            await module.execute_tests([MockEndpoint("https://api.example.com/x")])

    @pytest.mark.asyncio
    async def test_execute_tests_safe_mode_skips_state_changing(self):
        config = PropertyTestingConfig(enabled=True)
        config.safe_mode = True
        client = self._vulnerable_client()
        module = PropertyLevelAuthModule(config, client, self._contexts())

        findings = await module.execute_tests([MockEndpoint("https://api.example.com/users/1")])

        # No mass-assignment / readonly (state-changing) findings in safe mode.
        assert not any(f.category == "MASS_ASSIGNMENT" for f in findings)
        assert not any(f.category == "READONLY_PROPERTY_MODIFICATION" for f in findings)
        # Only safe methods were ever issued.
        for call in client.request.await_args_list:
            assert call.args[0].upper() in ("GET", "HEAD", "OPTIONS")


class TestPropertyLevelAuthSensitiveDetection:
    def _module(self, client=None, contexts=None):
        contexts = contexts or [
            AuthContext(name="anon", type=AuthType.BEARER, token="", privilege_level=0)
        ]
        return PropertyLevelAuthModule(
            PropertyTestingConfig(enabled=True), client or make_client(), contexts
        )

    def test_detect_sensitive_fields_in_headers_and_text(self):
        module = self._module()
        # A JSON content-type with a NON-JSON body triggers the text-pattern
        # fallback (the json.loads failure path), while sensitive headers are
        # detected separately.
        r = resp(
            status_code=200,
            body=f"password: hunter2\napi_key={_FAKE_STRIPE}",
            headers={"content-type": "application/json", "X-Api-Key": _FAKE_STRIPE_SHORT},
            url="https://api.example.com/debug",
        )
        fields = module._detect_sensitive_fields(r, "https://api.example.com/debug")
        names = {f.field_name.lower() for f in fields}
        assert any("api" in n or "key" in n for n in names)
        contexts = {f.context for f in fields}
        assert "response_headers" in contexts
        assert "response_text" in contexts

    def test_extract_sensitive_fields_from_json_list_branch(self):
        module = self._module()
        data = [
            {"password": "x"},
            "ignored string",
            [{"api_key": _FAKE_STRIPE_JSON}],
        ]
        fields = module._extract_sensitive_fields_from_json(data, "/e")
        names = {f.field_name for f in fields}
        assert "password" in names
        assert "api_key" in names

    def test_get_sensitivity_type_unknown(self):
        module = self._module()
        assert module._get_sensitivity_type("totally_benign_field") == "unknown"

    def test_shannon_entropy_empty(self):
        module = self._module()
        assert module._shannon_entropy("") == 0.0

    def test_detect_value_sensitivity_type_variants(self):
        module = self._module()
        assert module._detect_value_sensitivity_type("A" * 40) == "api_key"
        assert module._detect_value_sensitivity_type("123-45-6789") == "personal_data"
        assert module._detect_value_sensitivity_type("4111 1111 1111 1111") == "financial"
        assert module._detect_value_sensitivity_type("user@example.com") == "personal_data"
        assert module._detect_value_sensitivity_type("plain") == "unknown"

    def test_classify_internal_sensitivity_is_medium(self):
        module = self._module()
        field = SensitiveField(
            field_name="internal_debug",
            field_value="x",
            field_path="internal_debug",
            endpoint="/e",
            sensitivity_type="internal",
            context="response_body",
        )
        ctx = AuthContext(name="user", type=AuthType.BEARER, token="t", privilege_level=1)
        assert module._classify_sensitive_data_severity(field, ctx) == Severity.MEDIUM

    def test_is_authorized_to_view_matrix(self):
        module = self._module()
        field = SensitiveField(
            field_name="email",
            field_value="alice@example.com",
            field_path="email",
            endpoint="/e",
            sensitivity_type="personal_data",
            context="response_body",
        )
        anon = AuthContext(name="anon", type=AuthType.BEARER, token="", privilege_level=0)
        admin = AuthContext(name="admin", type=AuthType.BEARER, token="t", privilege_level=3)
        user = AuthContext(name="user", type=AuthType.BEARER, token="t", privilege_level=1)
        assert module._is_authorized_to_view(field, anon) is False
        assert module._is_authorized_to_view(field, admin) is True
        # Regular user without matching identity -> not authorized.
        assert module._is_authorized_to_view(field, user) is False

    def test_data_belongs_to_context(self):
        module = self._module()
        field = SensitiveField(
            field_name="email",
            field_value="alice@example.com",
            field_path="email",
            endpoint="/e",
            sensitivity_type="personal_data",
            context="response_body",
        )
        # No username -> cannot establish ownership.
        no_name = AuthContext(name="user", type=AuthType.BEARER, token="t", privilege_level=1)
        assert module._data_belongs_to_context(field, no_name) is False
        # Username appears in the value -> belongs to the context.
        owner = AuthContext(
            name="user",
            type=AuthType.BEARER,
            token="t",
            privilege_level=1,
            username="alice@example.com",
        )
        assert module._data_belongs_to_context(field, owner) is True

    def test_extract_fields_from_response_non_json(self):
        module = self._module()
        r = resp(status_code=200, body="not json", headers={"content-type": "text/plain"})
        assert module._extract_fields_from_response(r) == {}

    def test_extract_fields_from_response_invalid_json(self):
        # application/json content-type but invalid body -> json.loads failure
        # path (the except: pass branch).
        module = self._module()
        r = resp(status_code=200, body="{bad json", headers={"content-type": "application/json"})
        assert module._extract_fields_from_response(r) == {}

    @pytest.mark.asyncio
    async def test_sensitive_exposure_request_exception_swallowed(self):
        client = make_client()
        client.request = AsyncMock(side_effect=RuntimeError("net"))
        module = self._module(
            client,
            [AuthContext(name="user", type=AuthType.BEARER, token="t", privilege_level=1)],
        )
        findings = await module._test_sensitive_data_exposure(
            [MockEndpoint("https://api.example.com/x")]
        )
        assert findings == []


class TestPropertyLevelAuthReflectionHelpers:
    def _module(self):
        return PropertyLevelAuthModule(
            PropertyTestingConfig(enabled=True),
            make_client(),
            [AuthContext(name="user", type=AuthType.BEARER, token="t", privilege_level=1)],
        )

    def test_reflects_injected_value_edge_cases(self):
        module = self._module()
        assert module._reflects_injected_value(None, "f", 1) is False
        # No text.
        assert module._reflects_injected_value(resp(body=""), "f", 1) is False
        # Non-JSON content type.
        assert (
            module._reflects_injected_value(
                resp(body="x=1", headers={"content-type": "text/plain"}), "f", 1
            )
            is False
        )
        # Invalid JSON body.
        assert (
            module._reflects_injected_value(resp(body="{bad json"), "f", 1) is False
        )
        # Nested reflection match.
        nested = json.dumps({"outer": {"is_admin": True}, "arr": [{"x": 1}]})
        assert module._reflects_injected_value(resp(body=nested), "is_admin", True) is True
        # Top-level list body exercises the list recursion branch.
        list_body = json.dumps([{"is_admin": True}, [1, 2]])
        assert module._reflects_injected_value(resp(body=list_body), "is_admin", True) is True

    def test_values_match_normalized(self):
        module = self._module()
        assert module._values_match(True, "true") is True
        assert module._values_match("ADMIN", "admin") is True
        assert module._values_match("x", "y") is False

    @pytest.mark.asyncio
    async def test_reget_object_failure_returns_none(self):
        module = self._module()
        module.http_client.request = AsyncMock(side_effect=RuntimeError("down"))
        assert await module._reget_object("https://api.example.com/x") is None

    @pytest.mark.asyncio
    async def test_reget_object_non_success_returns_none(self):
        module = self._module()
        module.http_client.request = AsyncMock(return_value=resp(status_code=500))
        assert await module._reget_object("https://api.example.com/x") is None


class TestPropertyLevelAuthMassAndReadonlyNegatives:
    def _module(self, client):
        return PropertyLevelAuthModule(
            PropertyTestingConfig(enabled=True),
            client,
            [AuthContext(name="user", type=AuthType.BEARER, token="t", privilege_level=1)],
        )

    @pytest.mark.asyncio
    async def test_mass_assignment_baseline_failure(self):
        client = make_client()
        client.request = AsyncMock(return_value=resp(status_code=404, body="{}"))
        module = self._module(client)
        findings = await module._test_endpoint_mass_assignment(
            "https://api.example.com/x", "POST", module.auth_contexts[0]
        )
        assert findings == []

    @pytest.mark.asyncio
    async def test_mass_assignment_baseline_exception(self):
        client = make_client()
        client.request = AsyncMock(side_effect=RuntimeError("boom"))
        module = self._module(client)
        findings = await module._test_endpoint_mass_assignment(
            "https://api.example.com/x", "POST", module.auth_contexts[0]
        )
        assert findings == []

    @pytest.mark.asyncio
    async def test_readonly_baseline_failure(self):
        client = make_client()
        client.request = AsyncMock(return_value=resp(status_code=404, body="{}"))
        module = self._module(client)
        findings = await module._test_endpoint_readonly_modification(
            "https://api.example.com/x", "PUT", module.auth_contexts[0]
        )
        assert findings == []

    @pytest.mark.asyncio
    async def test_readonly_modification_detected(self):
        # The read-only 'id' change PERSISTS: a GET re-read reflects the modified
        # value -> finding (true positive). The fake is stateful so writes mutate
        # the object the subsequent GET returns.
        client = make_client()
        state = {"id": 1, "name": "x"}

        async def _request(method, url, **kwargs):
            if method.upper() not in ("GET", "HEAD", "OPTIONS"):
                state.update(kwargs.get("json") or {})
            return resp(status_code=200, body=json.dumps(state), url=url, method=method)

        client.request = AsyncMock(side_effect=_request)
        module = self._module(client)
        findings = await module._test_endpoint_readonly_modification(
            "https://api.example.com/x", "PATCH", module.auth_contexts[0]
        )
        assert any(f.category == "READONLY_PROPERTY_MODIFICATION" for f in findings)

    @pytest.mark.asyncio
    async def test_readonly_echo_only_is_not_flagged(self):
        # The write response ECHOES the modified id, but the GET re-read still
        # returns the ORIGINAL id (the server ignored the read-only field). This
        # must NOT be flagged — echo is not persistence. Pins the FP fix.
        client = make_client()

        async def _request(method, url, **kwargs):
            if method.upper() in ("GET", "HEAD", "OPTIONS"):
                return resp(status_code=200, body=json.dumps({"id": 1, "name": "x"}), url=url)
            # Write echoes the submitted (modified) body but nothing persists.
            echoed = {"id": 1, "name": "x"}
            echoed.update(kwargs.get("json") or {})
            return resp(status_code=200, body=json.dumps(echoed), url=url, method=method)

        client.request = AsyncMock(side_effect=_request)
        module = self._module(client)
        findings = await module._test_endpoint_readonly_modification(
            "https://api.example.com/x", "PATCH", module.auth_contexts[0]
        )
        assert not any(f.category == "READONLY_PROPERTY_MODIFICATION" for f in findings)

    @pytest.mark.asyncio
    async def test_is_readonly_modification_unsuccessful_non_success(self):
        module = self._module(make_client())
        # A non-success write is never a successful modification (no re-read).
        assert (
            await module._is_readonly_modification_successful(
                "https://api.example.com/x", resp(status_code=500), "id", 9
            )
            is False
        )

    @pytest.mark.asyncio
    async def test_mass_assignment_outer_exception_swallowed(self):
        client = make_client()
        module = self._module(client)
        module._test_endpoint_mass_assignment = AsyncMock(side_effect=RuntimeError("boom"))
        findings = await module._test_mass_assignment(
            [MockEndpoint("https://api.example.com/x")]
        )
        assert findings == []

    @pytest.mark.asyncio
    async def test_mass_assignment_per_field_exception(self):
        # Baseline GET succeeds; the write request raises for every field.
        client = make_client()
        calls = {"n": 0}

        async def _request(method, url, **kwargs):
            calls["n"] += 1
            if method.upper() == "GET":
                return resp(status_code=200, body=json.dumps({"id": 1}), url=url, method=method)
            raise RuntimeError("write down")

        client.request = AsyncMock(side_effect=_request)
        module = self._module(client)
        findings = await module._test_endpoint_mass_assignment(
            "https://api.example.com/x", "POST", module.auth_contexts[0]
        )
        assert findings == []
        assert calls["n"] > 1

    @pytest.mark.asyncio
    async def test_readonly_outer_exception_swallowed(self):
        client = make_client()
        module = self._module(client)
        module._test_endpoint_readonly_modification = AsyncMock(side_effect=RuntimeError("boom"))
        findings = await module._test_readonly_property_modification(
            [MockEndpoint("https://api.example.com/x")]
        )
        assert findings == []

    @pytest.mark.asyncio
    async def test_readonly_baseline_exception(self):
        client = make_client()
        client.request = AsyncMock(side_effect=RuntimeError("baseline down"))
        module = self._module(client)
        findings = await module._test_endpoint_readonly_modification(
            "https://api.example.com/x", "PUT", module.auth_contexts[0]
        )
        assert findings == []

    @pytest.mark.asyncio
    async def test_readonly_per_field_exception(self):
        # Baseline has an 'id' readonly field; the modification write raises.
        client = make_client()

        async def _request(method, url, **kwargs):
            if method.upper() == "GET":
                return resp(status_code=200, body=json.dumps({"id": 1}), url=url, method=method)
            raise RuntimeError("write down")

        client.request = AsyncMock(side_effect=_request)
        module = self._module(client)
        findings = await module._test_endpoint_readonly_modification(
            "https://api.example.com/x", "PATCH", module.auth_contexts[0]
        )
        assert findings == []

    def test_generate_readonly_test_value_variants(self):
        module = self._module(make_client())
        assert module._generate_readonly_test_value("id", "abc") == "modified_id"
        assert module._generate_readonly_test_value("created_at", "x").startswith("2099")
        assert module._generate_readonly_test_value("timestamp", "x").startswith("2099")
        assert module._generate_readonly_test_value("version", 1) == 999
        assert module._generate_readonly_test_value("hash", "x") == "modified_hash_value"
        assert module._generate_readonly_test_value("other", "x") == "modified_readonly_value"


class TestPropertyLevelAuthUndocumented:
    def _module(self, client, contexts):
        return PropertyLevelAuthModule(PropertyTestingConfig(enabled=True), client, contexts)

    def test_extract_all_fields_non_json(self):
        module = self._module(
            make_client(),
            [AuthContext(name="u", type=AuthType.BEARER, token="t", privilege_level=1)],
        )
        r = resp(body="plain text", headers={"content-type": "text/plain"})
        assert module._extract_all_fields_from_response(r) == set()
        # application/json content-type with invalid body -> except branch.
        bad = resp(body="{bad", headers={"content-type": "application/json"})
        assert module._extract_all_fields_from_response(bad) == set()

    def test_get_all_json_fields_list_and_nested(self):
        module = self._module(
            make_client(),
            [AuthContext(name="u", type=AuthType.BEARER, token="t", privilege_level=1)],
        )
        data = {"a": 1, "b": {"c": 2}, "items": [{"d": 3}, 4]}
        fields = module._get_all_json_fields(data)
        assert "a" in fields
        assert "b.c" in fields
        assert any(f.startswith("items") for f in fields)

    def test_analyze_field_variations_emits_findings(self):
        module = self._module(
            make_client(),
            [AuthContext(name="u", type=AuthType.BEARER, token="t", privilege_level=1)],
        )
        context_fields = {
            "admin": {"id", "secret_admin_field", "name"},
            "user": {"id", "name", "regular_user_only"},
        }
        findings = module._analyze_field_variations("https://api.example.com/x", context_fields)
        payloads = " ".join(f.payload for f in findings)
        assert "secret_admin_field" in payloads
        assert "regular_user_only" in payloads
        assert all(f.category == "UNDOCUMENTED_FIELD" for f in findings)

    def test_analyze_field_variations_single_context(self):
        module = self._module(
            make_client(),
            [AuthContext(name="u", type=AuthType.BEARER, token="t", privilege_level=1)],
        )
        assert module._analyze_field_variations("/x", {"only": {"a"}}) == []

    def test_extract_all_fields_json(self):
        module = self._module(
            make_client(),
            [AuthContext(name="u", type=AuthType.BEARER, token="t", privilege_level=1)],
        )
        r = resp(body=json.dumps({"a": 1, "nested": {"b": 2}}))
        fields = module._extract_all_fields_from_response(r)
        assert "a" in fields and "nested.b" in fields

    @pytest.mark.asyncio
    async def test_undocumented_request_exception_is_swallowed(self):
        client = make_client()
        client.request = AsyncMock(side_effect=RuntimeError("net"))
        module = self._module(
            client,
            [
                AuthContext(name="user", type=AuthType.BEARER, token="t1", privilege_level=1),
                AuthContext(name="admin", type=AuthType.BEARER, token="t2", privilege_level=3),
            ],
        )
        findings = await module._test_undocumented_fields(
            [MockEndpoint("https://api.example.com/x")]
        )
        assert findings == []


class TestPropertyLevelAuthActorProfileAndSpec:
    """Cover the Actor_Profile overlay params path and the Spec_Schema
    typed-payload branch in mass assignment."""

    def _vulnerable_client(self):
        client = make_client()

        async def _request(method, url, **kwargs):
            data = {"id": 1, "name": "x"}
            if method.upper() not in ("GET", "HEAD", "OPTIONS"):
                data.update(kwargs.get("json") or {})
            return resp(status_code=200, body=json.dumps(data), url=url, method=method)

        client.request = AsyncMock(side_effect=_request)
        return client

    def _ctx_with_profile(self, endpoint):
        profile = SimpleNamespace(
            query={endpoint: {"q": "1"}},
            body={endpoint: {"extra": "v"}},
        )
        return AuthContext(
            name="user",
            type=AuthType.BEARER,
            token="t",
            privilege_level=1,
            actor_profile=profile,
        )

    @pytest.mark.asyncio
    async def test_mass_assignment_with_actor_profile_params(self):
        endpoint = "https://api.example.com/users/1"
        client = self._vulnerable_client()
        ctx = self._ctx_with_profile(endpoint)
        module = PropertyLevelAuthModule(PropertyTestingConfig(enabled=True), client, [ctx])
        findings = await module._test_endpoint_mass_assignment(endpoint, "POST", ctx)
        assert any(f.category == "MASS_ASSIGNMENT" for f in findings)
        # The actor-profile query overlay means params were attached to requests.
        assert any(
            call.kwargs.get("params") == {"q": "1"}
            for call in client.request.await_args_list
        )

    @pytest.mark.asyncio
    async def test_readonly_with_actor_profile_params(self):
        endpoint = "https://api.example.com/items/1"
        client = self._vulnerable_client()
        ctx = self._ctx_with_profile(endpoint)
        module = PropertyLevelAuthModule(PropertyTestingConfig(enabled=True), client, [ctx])
        await module._test_endpoint_readonly_modification(endpoint, "PATCH", ctx)
        assert any(
            call.kwargs.get("params") == {"q": "1"}
            for call in client.request.await_args_list
        )

    @pytest.mark.asyncio
    async def test_mass_assignment_uses_spec_schema_typed_payload(self):
        endpoint = "https://api.example.com/users/1"
        client = self._vulnerable_client()
        ctx = AuthContext(name="user", type=AuthType.BEARER, token="t", privilege_level=1)
        spec_schema = Mock()
        spec_schema.operation_for = Mock(return_value=Mock(name="operation"))
        module = PropertyLevelAuthModule(
            PropertyTestingConfig(enabled=True), client, [ctx], spec_schema=spec_schema
        )
        with patch(
            "modules.owasp.property_level_auth.build_typed_payload",
            side_effect=lambda op, overrides=None: dict(overrides or {}),
        ) as btp:
            findings = await module._test_endpoint_mass_assignment(endpoint, "POST", ctx)
        btp.assert_called()
        spec_schema.operation_for.assert_called_with(endpoint, "POST")
        assert any(f.category == "MASS_ASSIGNMENT" for f in findings)


# ===========================================================================
# function_level_auth.py
# ===========================================================================


def bfla_contexts():
    return [
        AuthContext(name="admin", type=AuthType.BEARER, token="admin_tok", privilege_level=100),
        AuthContext(name="user", type=AuthType.BEARER, token="user_tok", privilege_level=1),
    ]


class TestFunctionLevelAuthHelpers:
    def test_privilege_level_name_heuristics(self):
        # No explicit privilege_level -> derived from the name.
        ctx = AuthContext(name="manager_bob", type=AuthType.BEARER, token="t")
        ctx.privilege_level = None
        assert _privilege_level(ctx) == 80
        # Unknown name -> medium default (covers the 50 fallback).
        ctx2 = AuthContext(name="zxqw", type=AuthType.BEARER, token="t")
        ctx2.privilege_level = None
        assert _privilege_level(ctx2) == 50

    def test_is_anonymous(self):
        assert _is_anonymous(
            AuthContext(name="a", type=AuthType.BEARER, token="")
        )
        assert not _is_anonymous(
            AuthContext(name="a", type=AuthType.BEARER, token="x")
        )


class TestFunctionLevelAuthMapping:
    @pytest.mark.asyncio
    async def test_admin_map_probe_exception_skipped(self):
        client = make_client()
        client.request = AsyncMock(side_effect=RuntimeError("down"))
        module = FunctionLevelAuthModule(FunctionAuthConfig(), client, bfla_contexts())
        records = await module._map_admin_endpoints(
            [MockEndpoint("https://api.example.com/admin/users", "DELETE")]
        )
        assert records == []

    @pytest.mark.asyncio
    async def test_admin_map_skips_not_found(self):
        client = make_client()
        client.request = AsyncMock(return_value=resp(status_code=404))
        module = FunctionLevelAuthModule(FunctionAuthConfig(), client, bfla_contexts())
        records = await module._map_admin_endpoints(
            [MockEndpoint("https://api.example.com/admin/users", "DELETE")]
        )
        assert records == []


class TestFunctionLevelAuthLevels:
    def _record(self, url="https://api.example.com/admin/users", method="DELETE", status=200):
        return AdminEndpointRecord(
            url=url, method=method, status_code=status, admin_score=0.8,
            admin_indicators=["path:admin"],
        )

    @pytest.mark.asyncio
    async def test_level1_replay_exception_swallowed(self):
        client = make_client()
        client.request = AsyncMock(side_effect=RuntimeError("replay down"))
        module = FunctionLevelAuthModule(FunctionAuthConfig(), client, bfla_contexts())
        findings = await module._level1_multi_token_replay([self._record()])
        # The informational BFLA_ADMIN_ENDPOINT_EXPOSED finding is still emitted,
        # but no access findings because every replay raised.
        assert any(f.category == "BFLA_ADMIN_ENDPOINT_EXPOSED" for f in findings)
        assert not any(f.category == "BFLA_LOW_PRIV_ACCESS" for f in findings)

    @pytest.mark.asyncio
    async def test_level1_low_priv_access_confirmed(self):
        client = make_client()
        client.request = AsyncMock(return_value=resp(status_code=200, body="{}"))
        module = FunctionLevelAuthModule(FunctionAuthConfig(), client, bfla_contexts())
        findings = await module._level1_multi_token_replay([self._record()])
        cats = {f.category for f in findings}
        assert "BFLA_LOW_PRIV_ACCESS" in cats or "BFLA_ANONYMOUS_ADMIN_ACCESS" in cats

    @pytest.mark.asyncio
    async def test_level2_verb_tamper_exception_swallowed(self):
        client = make_client()
        client.request = AsyncMock(side_effect=RuntimeError("tamper down"))
        module = FunctionLevelAuthModule(FunctionAuthConfig(), client, bfla_contexts())
        findings = await module._level2_verb_tampering(
            [MockEndpoint("https://api.example.com/admin/users", "GET")], [self._record()]
        )
        assert not any(f.category == "BFLA_VERB_TAMPERING" for f in findings)

    @pytest.mark.asyncio
    async def test_level3_mass_assignment_exceptions(self):
        # Baseline raises for the first probe, confirming baseline-except path;
        # a second endpoint succeeds baseline but injection raises.
        client = make_client()
        calls = {"n": 0}

        async def _request(method, url, **kwargs):
            calls["n"] += 1
            raise RuntimeError("body probe down")

        client.request = AsyncMock(side_effect=_request)
        config = FunctionAuthConfig(role_fields=["role"], role_values=["admin"])
        module = FunctionLevelAuthModule(config, client, bfla_contexts())
        findings = await module._level3_mass_assignment_role(
            [MockEndpoint("https://api.example.com/users", "POST")]
        )
        assert findings == []
        assert calls["n"] >= 1

    @pytest.mark.asyncio
    async def test_level3_injection_exception_after_baseline(self):
        client = make_client()
        state = {"baseline_done": False}

        async def _request(method, url, **kwargs):
            body = kwargs.get("json") or {}
            if "role" in body:
                raise RuntimeError("inject down")
            state["baseline_done"] = True
            return resp(status_code=200, body="{}", url=url, method=method)

        client.request = AsyncMock(side_effect=_request)
        config = FunctionAuthConfig(role_fields=["role"], role_values=["admin"])
        module = FunctionLevelAuthModule(config, client, bfla_contexts())
        findings = await module._level3_mass_assignment_role(
            [MockEndpoint("https://api.example.com/users", "POST")]
        )
        assert findings == []
        assert state["baseline_done"] is True

    @pytest.mark.asyncio
    async def test_level4_version_downgrade_404_skipped(self):
        client = make_client()
        client.request = AsyncMock(return_value=resp(status_code=404))
        config = FunctionAuthConfig(api_versions=["v1", "v2", "v3"])
        module = FunctionLevelAuthModule(config, client, bfla_contexts())
        rec = self._record(url="https://api.example.com/api/v3/users/9/suspend")
        findings = await module._level4_version_downgrade([rec])
        assert not any(f.category == "BFLA_VERSION_DOWNGRADE" for f in findings)

    @pytest.mark.asyncio
    async def test_level4_version_downgrade_confirmed(self):
        client = make_client()
        client.request = AsyncMock(return_value=resp(status_code=200, body="{}"))
        config = FunctionAuthConfig(api_versions=["v1", "v2", "v3"])
        module = FunctionLevelAuthModule(config, client, bfla_contexts())
        rec = self._record(url="https://api.example.com/api/v3/users/9/suspend")
        findings = await module._level4_version_downgrade([rec])
        assert any(f.category == "BFLA_VERSION_DOWNGRADE" for f in findings)


class TestFunctionLevelAuthPersist:
    @pytest.mark.asyncio
    async def test_persist_results_writes_file(self, tmp_path):
        out = tmp_path / "bfla.json"
        client = make_client()
        client.request = AsyncMock(return_value=resp(status_code=200, body="{}"))
        config = FunctionAuthConfig(
            admin_endpoints=["/admin"], bfla_output_file=str(out)
        )
        module = FunctionLevelAuthModule(config, client, bfla_contexts())
        await module.execute_tests(
            [MockEndpoint("https://api.example.com/admin/users", "DELETE")]
        )
        assert out.exists()
        data = json.loads(out.read_text())
        assert "results" in data
        assert data["total_probes"] >= 1

    def test_persist_results_oserror_handled(self, tmp_path):
        client = make_client()
        config = FunctionAuthConfig(bfla_output_file=str(tmp_path / "x.json"))
        module = FunctionLevelAuthModule(config, client, bfla_contexts())
        module._probe_results.append(
            SimpleNamespace(is_confirmed=False)
        )
        # Make asdict fail path irrelevant: force write_text to raise OSError.
        with patch(
            "modules.owasp.function_level_auth.Path.write_text",
            side_effect=OSError("no space"),
        ), patch(
            "modules.owasp.function_level_auth.asdict", return_value={}
        ):
            module._persist_results()  # must not raise


# ===========================================================================
# business_flows.py
# ===========================================================================


def bf_contexts():
    return [AuthContext(name="u", type=AuthType.BEARER, token="t", privilege_level=1)]


class TestBusinessFlowsGaps:
    def _module(self, config, client):
        return BusinessFlowsTestingModule(config, client, bf_contexts())

    @pytest.mark.asyncio
    async def test_safe_mode_skips_state_changing_endpoint(self):
        config = BusinessFlowConfig(sensitive_flow_patterns=["/checkout"], repetition_limit=3)
        config.safe_mode = True
        client = make_client()
        client.request = AsyncMock(return_value=resp(status_code=200))
        module = self._module(config, client)
        findings = await module.execute_tests(
            [MockEndpoint("https://api.example.com/checkout", "POST")]
        )
        assert findings == []
        client.request.assert_not_called()

    @pytest.mark.asyncio
    async def test_safe_mode_downgrades_unusual_method(self):
        # A method that is neither state-changing nor "safe" is downgraded to GET.
        config = BusinessFlowConfig(sensitive_flow_patterns=["/checkout"], repetition_limit=1)
        config.safe_mode = True
        client = make_client()
        client.request = AsyncMock(return_value=resp(status_code=200))
        module = self._module(config, client)
        await module.execute_tests([MockEndpoint("https://api.example.com/checkout", "TRACE")])
        assert client.request.await_args.args[0] == "GET"

    @pytest.mark.asyncio
    async def test_endpoint_test_exception_swallowed(self):
        config = BusinessFlowConfig(sensitive_flow_patterns=["/checkout"], repetition_limit=2)
        client = make_client()
        client.request = AsyncMock(side_effect=RuntimeError("down"))
        module = self._module(config, client)
        findings = await module.execute_tests(
            [MockEndpoint("https://api.example.com/checkout")]
        )
        assert findings == []

    @pytest.mark.asyncio
    async def test_inter_request_delay_and_anti_automation_break(self):
        config = BusinessFlowConfig(
            sensitive_flow_patterns=["/checkout"],
            repetition_limit=4,
            inter_request_delay_ms=1,
        )
        client = make_client()
        client.request = AsyncMock(
            return_value=resp(
                status_code=200,
                headers={"content-type": "application/json", "X-RateLimit-Remaining": "0"},
            )
        )
        module = self._module(config, client)
        findings = await module.execute_tests(
            [MockEndpoint("https://api.example.com/checkout")]
        )
        assert findings == []
        # Broke out after the first response carrying the anti-automation header.
        assert client.request.await_count == 1

    @pytest.mark.asyncio
    async def test_multi_step_flow_level_exception_swallowed(self):
        # steps is a non-iterable truthy value -> list() raises inside
        # _test_multi_step_flow, exercising the flow-level except in execute_tests.
        bad_flow = SimpleNamespace(name="bad", steps=123)
        config = BusinessFlowConfig(
            sensitive_flow_patterns=[], repetition_limit=1, multi_step_flows=[bad_flow]
        )
        client = make_client()
        module = self._module(config, client)
        findings = await module.execute_tests([])
        assert findings == []

    @pytest.mark.asyncio
    async def test_multi_step_inter_request_delay_and_step_exception(self):
        flow = SimpleNamespace(
            name="flow",
            steps=[{"method": "POST", "path": "https://api.example.com/cart/add"}],
        )
        config = BusinessFlowConfig(
            sensitive_flow_patterns=[],
            repetition_limit=1,
            multi_step_flows=[flow],
            inter_request_delay_ms=1,
        )
        client = make_client()
        client.request = AsyncMock(side_effect=RuntimeError("step down"))
        module = self._module(config, client)
        findings = await module.execute_tests([])
        assert not any(f.category == "BUSINESS_FLOW_MULTI_STEP_BYPASS" for f in findings)

    @pytest.mark.asyncio
    async def test_test_endpoint_empty_responses(self):
        # repetition_limit of 0 drives the "no responses" guard.
        config = BusinessFlowConfig(sensitive_flow_patterns=["/x"], repetition_limit=1)
        client = make_client()
        module = self._module(config, client)
        findings = await module._test_endpoint("https://api.example.com/x", "GET", 0)
        assert findings == []
        client.request.assert_not_called()

    def test_is_sensitive_flow_no_patterns(self):
        module = self._module(BusinessFlowConfig(), make_client())
        assert module._is_sensitive_flow("https://api.example.com/checkout", []) is False

    def test_has_anti_automation_headers_none(self):
        module = self._module(BusinessFlowConfig(), make_client())
        assert module._has_anti_automation_headers(None) is False

    def test_extract_field_case_insensitive_top_level(self):
        module = self._module(BusinessFlowConfig(), make_client())
        assert module._extract_field({"Stock": 5}, "stock") == 5

    @pytest.mark.asyncio
    async def test_multi_step_flow_with_step_body(self):
        # A step carrying a "body" exercises the json-kwargs branch.
        flow = SimpleNamespace(
            name="body_flow",
            steps=[
                {
                    "method": "POST",
                    "path": "https://api.example.com/cart/add",
                    "body": {"item": "x"},
                }
            ],
        )
        config = BusinessFlowConfig(
            sensitive_flow_patterns=[], repetition_limit=1, multi_step_flows=[flow]
        )
        client = make_client()
        client.request = AsyncMock(return_value=resp(status_code=200))
        module = self._module(config, client)
        findings = await module.execute_tests([])
        assert any(f.category == "BUSINESS_FLOW_MULTI_STEP_BYPASS" for f in findings)
        assert client.request.await_args.kwargs.get("json") == {"item": "x"}


# ===========================================================================
# resource_consumption.py
# ===========================================================================


def rc_contexts():
    return [AuthContext(name="u", type=AuthType.BEARER, token="t", privilege_level=1)]


def rc_config(**kw):
    base = {
        "enabled": True,
        "burst_size": 3,
        "large_payload_sizes": [1024 * 1024],
        "json_depth_limit": 5,
    }
    base.update(kw)
    return ResourceTestingConfig(**base)


class TestResourceConsumptionGaps:
    def _module(self, client, config=None):
        return ResourceConsumptionModule(config or rc_config(), client, rc_contexts())

    def test_safe_json_size_empty(self):
        assert _safe_json_size(None) == 0
        assert _safe_json_size({}) == 0

    @pytest.mark.asyncio
    async def test_execute_tests_raises(self):
        module = self._module(make_client())
        module._test_rate_limiting = AsyncMock(side_effect=RuntimeError("boom"))
        with pytest.raises(RuntimeError):
            await module.execute_tests([MockEndpoint("https://api.example.com/x")])

    @pytest.mark.asyncio
    async def test_rate_limiting_outer_exception_swallowed(self):
        module = self._module(make_client())
        module._perform_burst_test = AsyncMock(side_effect=RuntimeError("burst down"))
        findings = await module._test_rate_limiting(
            [MockEndpoint("https://api.example.com/x")]
        )
        assert findings == []

    @pytest.mark.asyncio
    async def test_large_payload_outer_exception_swallowed(self):
        module = self._module(make_client())
        module._test_single_large_payload = AsyncMock(side_effect=RuntimeError("down"))
        findings = await module._test_large_payloads(
            [MockEndpoint("https://api.example.com/x", "POST")]
        )
        assert findings == []

    @pytest.mark.asyncio
    async def test_json_nesting_outer_exception_swallowed(self):
        module = self._module(make_client())
        module._test_deeply_nested_json = AsyncMock(side_effect=RuntimeError("down"))
        findings = await module._test_json_nesting(
            [MockEndpoint("https://api.example.com/x", "POST")]
        )
        assert findings == []

    @pytest.mark.asyncio
    async def test_redos_outer_exception_swallowed(self):
        module = self._module(make_client())
        module._test_redos_pattern = AsyncMock(side_effect=RuntimeError("down"))
        findings = await module._test_redos_patterns(
            [MockEndpoint("https://api.example.com/x")]
        )
        assert findings == []

    @pytest.mark.asyncio
    async def test_complex_query_outer_exception_swallowed(self):
        module = self._module(make_client())
        module._test_complex_query = AsyncMock(side_effect=RuntimeError("down"))
        findings = await module._test_complex_queries(
            [MockEndpoint("https://api.example.com/x")]
        )
        assert findings == []

    @pytest.mark.asyncio
    async def test_burst_with_exceptions_and_errors(self):
        client = make_client()
        calls = {"n": 0}

        async def _request(method, url, **kwargs):
            calls["n"] += 1
            if calls["n"] % 2 == 0:
                raise RuntimeError("boom")
            return resp(status_code=500)

        client.request = AsyncMock(side_effect=_request)
        module = self._module(client, rc_config(burst_size=4))
        result = await module._perform_burst_test("https://api.example.com/x", "GET")
        # All responses either raised or were 500 -> all counted as blocked.
        assert result.successful_requests == 0
        assert result.blocked_requests == 4

    @pytest.mark.asyncio
    async def test_large_payload_get_fallback_and_exception(self):
        # Only GET endpoints -> fallback to endpoints[:3]; requests raise so the
        # per-size except inside _test_single_large_payload runs.
        client = make_client()
        client.request = AsyncMock(side_effect=RuntimeError("payload down"))
        module = self._module(client)
        findings = await module._test_large_payloads(
            [MockEndpoint("https://api.example.com/search", "GET")]
        )
        assert findings == []

    @pytest.mark.asyncio
    async def test_large_payload_get_accepted(self):
        client = make_client()
        client.request = AsyncMock(return_value=resp(status_code=200, body="ok", elapsed=0.2))
        module = self._module(client)
        result = await module._test_single_large_payload(
            "https://api.example.com/search", "GET", 1024
        )
        assert result.success is True

    @pytest.mark.asyncio
    async def test_json_nesting_get_fallback_and_payload_exception(self):
        client = make_client()
        client.request = AsyncMock(side_effect=RuntimeError("json down"))
        module = self._module(client)
        findings = await module._test_json_nesting(
            [MockEndpoint("https://api.example.com/search", "GET")]
        )
        assert findings == []

    @pytest.mark.asyncio
    async def test_json_array_finding(self):
        client = make_client()
        client.request = AsyncMock(return_value=resp(status_code=200, body="ok", elapsed=0.1))
        module = self._module(client)
        findings = await module._test_json_nesting(
            [MockEndpoint("https://api.example.com/batch", "POST")]
        )
        cats = {f.category for f in findings}
        assert "LARGE_JSON_ARRAY_ACCEPTED" in cats
        assert "DEEP_JSON_NESTING_ACCEPTED" in cats

    @pytest.mark.asyncio
    async def test_redos_post_branch_and_exception(self):
        client = make_client()
        client.request = AsyncMock(return_value=resp(status_code=200, body="ok", elapsed=6.0))
        module = self._module(client)
        findings = await module._test_redos_patterns(
            [MockEndpoint("https://api.example.com/validate", "POST")]
        )
        assert any(f.category == "REDOS_VULNERABILITY" for f in findings)

    @pytest.mark.asyncio
    async def test_redos_request_exception(self):
        client = make_client()
        client.request = AsyncMock(side_effect=RuntimeError("redos down"))
        module = self._module(client)
        result = await module._test_redos_pattern(
            "https://api.example.com/validate", "POST", "(a+)+$"
        )
        assert result.success is False

    @pytest.mark.asyncio
    async def test_complex_query_post_branch(self):
        client = make_client()
        client.request = AsyncMock(
            return_value=resp(status_code=500, body="sql error", elapsed=4.0)
        )
        module = self._module(client)
        findings = await module._test_complex_queries(
            [MockEndpoint("https://api.example.com/search", "POST")]
        )
        assert any(f.category == "COMPLEX_QUERY_PROCESSED" for f in findings)

    @pytest.mark.asyncio
    async def test_complex_query_request_exception(self):
        client = make_client()
        client.request = AsyncMock(side_effect=RuntimeError("cq down"))
        module = self._module(client)
        result = await module._test_complex_query(
            "https://api.example.com/search", "POST", "SELECT 1"
        )
        assert result.success is False


# ===========================================================================
# inventory_management.py
# ===========================================================================


def inv_contexts():
    return [AuthContext(name="u", type=AuthType.BEARER, token="t", privilege_level=1)]


class TestInventoryGaps:
    def _module(self, client, config=None):
        return InventoryManagementModule(config or InventoryConfig(), client, inv_contexts())

    def _patch_fuzzer(self, versions=None, exc=None):
        inst = Mock()
        if exc is not None:
            inst.fuzz_api_versions = AsyncMock(side_effect=exc)
        else:
            inst.fuzz_api_versions = AsyncMock(return_value=versions)
        return patch(
            "modules.owasp.inventory_management.VersionFuzzer", return_value=inst
        )

    @pytest.mark.asyncio
    async def test_execute_tests_discovery_exception_swallowed(self):
        module = self._module(make_client())
        with self._patch_fuzzer(exc=RuntimeError("fuzz down")):
            findings = await module.execute_tests(
                [MockEndpoint("https://api.example.com/users")]
            )
        assert findings == []

    def test_collect_base_urls_fallback(self):
        module = self._module(make_client())
        # A value with no scheme/netloc hits the rstrip fallback branch.
        urls = module._collect_base_urls([MockEndpoint("just-a-path/")])
        assert urls == ["just-a-path"]

    def test_classify_versions_empty(self):
        module = self._module(make_client())
        assert module._classify_versions("https://api.example.com", []) == []

    def test_extract_version_number_non_numeric(self):
        module = self._module(make_client())
        assert module._extract_version_number("beta") is None
        assert module._extract_version_number("") is None

    def test_determine_current_version_no_numeric(self):
        module = self._module(make_client())
        versions = [
            APIVersion(
                version="beta",
                base_url="https://api.example.com/beta",
                status="active",
                status_code=200,
                response_time=0.1,
                accessible=True,
            )
        ]
        assert module._determine_current_version(versions) is None


# ===========================================================================
# security_misconfiguration.py
# ===========================================================================


def sm_contexts():
    return [AuthContext(name="u", type=AuthType.BEARER, token="t", privilege_level=1)]


class TestSecurityMisconfigGaps:
    def test_custom_required_header_not_in_defaults(self):
        # A required header absent from the analyzer defaults exercises the
        # "add missing required header" branch in _build_security_headers_config.
        config = SecurityMisconfigConfig(required_headers=["X-Custom-Required-Header"])
        module = SecurityMisconfigModule(config, make_client(), sm_contexts())
        cfg = module.security_headers_analyzer.config
        assert "X-Custom-Required-Header" in cfg.check_headers
        assert cfg.check_headers["X-Custom-Required-Header"]["required"] is True

    @pytest.mark.asyncio
    async def test_execute_tests_reraises(self):
        module = SecurityMisconfigModule(
            SecurityMisconfigConfig(), make_client(), sm_contexts()
        )
        module.cors_analyzer.analyze_cors_policy = AsyncMock(side_effect=RuntimeError("boom"))
        with pytest.raises(RuntimeError):
            await module.execute_tests([MockEndpoint("https://api.example.com/x")])

    @pytest.mark.asyncio
    async def test_medium_risk_cors_severity_and_allowed_origins(self):
        endpoint = "https://api.example.com/x"
        module = SecurityMisconfigModule(
            SecurityMisconfigConfig(), make_client(), sm_contexts()
        )
        medium = CORSAnalysis(
            wildcard_origin=False,
            credentials_allowed=False,
            dangerous_methods=[],
            security_risk="MEDIUM",
            allowed_origins={"https://evil.example.com"},
            allowed_methods={"GET"},
        )
        module.cors_analyzer.analyze_cors_policy = AsyncMock(return_value={endpoint: medium})
        findings = await module._test_cors([endpoint])
        assert len(findings) == 1
        assert findings[0].severity == Severity.MEDIUM
        assert "Allowed origins" in findings[0].evidence


# ===========================================================================
# unsafe_consumption.py
# ===========================================================================


def uc_contexts():
    return [AuthContext(name="u", type=AuthType.BEARER, token="t", privilege_level=1)]


class TestUnsafeConsumptionGaps:
    def _module(self, config, client):
        return UnsafeConsumptionModule(config, client, uc_contexts())

    @pytest.mark.asyncio
    async def test_safe_mode_skips_state_changing_endpoint(self):
        config = UnsafeConsumptionConfig(
            upstream_indicators=["proxy"],
            malformed_payloads=["<x>"],
            check_redirects=False,
            check_cleartext_upstream=False,
        )
        config.safe_mode = True
        client = make_client()
        client.request = AsyncMock(return_value=resp(status_code=200, body="ok"))
        module = self._module(config, client)
        findings = await module.execute_tests(
            [MockEndpoint("https://api.example.com/proxy/x", "POST")]
        )
        assert findings == []
        client.request.assert_not_called()

    @pytest.mark.asyncio
    async def test_safe_mode_downgrades_unusual_method(self):
        config = UnsafeConsumptionConfig(
            upstream_indicators=["proxy"],
            malformed_payloads=[],
            check_redirects=False,
            check_cleartext_upstream=False,
        )
        config.safe_mode = True
        client = make_client()
        client.request = AsyncMock(return_value=resp(status_code=200, body="ok"))
        module = self._module(config, client)
        await module.execute_tests([MockEndpoint("https://api.example.com/proxy/x", "TRACE")])
        assert client.request.await_args.args[0] == "GET"

    @pytest.mark.asyncio
    async def test_execute_tests_endpoint_exception_swallowed(self):
        config = UnsafeConsumptionConfig(
            upstream_indicators=["proxy"],
            malformed_payloads=["<x>"],
            check_cleartext_upstream=False,
        )
        client = make_client()
        module = self._module(config, client)
        # _test_endpoint raising directly exercises the execute_tests except.
        module._test_endpoint = AsyncMock(side_effect=RuntimeError("down"))
        findings = await module.execute_tests(
            [MockEndpoint("https://api.example.com/proxy/x")]
        )
        assert findings == []

    def test_analyze_reflection_none_response(self):
        module = self._module(UnsafeConsumptionConfig(), make_client())
        # None response short-circuits.
        assert (
            module._analyze_reflection(
                "https://api.example.com/x", "GET", "p", None, "proxy", "query"
            )
            is None
        )
        # Non-None response but empty body -> the "no body" return.
        empty = resp(status_code=200, body="")
        assert (
            module._analyze_reflection(
                "https://api.example.com/x", "GET", "p", empty, "proxy", "query"
            )
            is None
        )

    @pytest.mark.asyncio
    async def test_blind_redirect_none_probe_continues(self):
        config = UnsafeConsumptionConfig(check_redirects=True)
        module = self._module(config, make_client())
        # Every probe returns None -> the loop continues past each param.
        module._probe = AsyncMock(return_value=None)
        assert (
            await module._test_blind_redirect("https://api.example.com/x", "GET", "proxy")
            is None
        )

    @pytest.mark.asyncio
    async def test_blind_redirect_empty_test_url_returns_none(self):
        config = UnsafeConsumptionConfig(check_redirects=True, redirect_test_url="")
        module = self._module(config, make_client())
        assert (
            await module._test_blind_redirect("https://api.example.com/x", "GET", "proxy")
            is None
        )

    @pytest.mark.asyncio
    async def test_probe_with_headers_and_json(self):
        module = self._module(UnsafeConsumptionConfig(), make_client())
        module.http_client.request = AsyncMock(return_value=resp(status_code=200, body="ok"))
        out = await module._probe(
            "https://api.example.com/x",
            "POST",
            headers={"X-H": "1"},
            json={"a": 1},
        )
        assert out is not None
        assert module.http_client.request.await_args.kwargs["headers"] == {"X-H": "1"}
        assert module.http_client.request.await_args.kwargs["json"] == {"a": 1}

    def test_response_text_decode_exception(self):
        module = self._module(UnsafeConsumptionConfig(), make_client())
        broken = SimpleNamespace(text="", content=Mock())
        broken.content.decode = Mock(side_effect=ValueError("bad bytes"))
        # content is truthy (a Mock) but decode raises -> except branch -> "".
        assert module._response_text(broken) == ""

    @pytest.mark.asyncio
    async def test_body_injection_reflection_for_state_changing(self):
        # Query injection does not reflect; body injection on a POST does.
        payload = "<inject>"
        config = UnsafeConsumptionConfig(
            upstream_indicators=["proxy"],
            malformed_payloads=[payload],
            check_redirects=False,
            check_cleartext_upstream=False,
        )
        client = make_client()

        async def _request(method, url, **kwargs):
            if kwargs.get("json"):
                return resp(status_code=200, body=f"echo {payload}", url=url, method=method)
            if kwargs.get("params"):
                return resp(status_code=200, body="no reflection", url=url, method=method)
            # baseline
            return resp(status_code=200, body="proxy upstream", url=url, method=method)

        client.request = AsyncMock(side_effect=_request)
        module = self._module(config, client)
        findings = await module.execute_tests(
            [MockEndpoint("https://api.example.com/proxy/x", "POST")]
        )
        assert any(f.category == "UNSAFE_UPSTREAM_DATA" for f in findings)

    def test_is_upstream_sourced_body_and_header(self):
        config = UnsafeConsumptionConfig(upstream_indicators=["aggregate"])
        module = self._module(config, make_client())
        # Matched via response body.
        ok_body, ind = module._is_upstream_sourced(
            "https://api.example.com/x",
            resp(body="this is an aggregate response"),
            ["aggregate"],
        )
        assert ok_body is True and ind == "aggregate"
        # Matched via response header.
        ok_hdr, ind2 = module._is_upstream_sourced(
            "https://api.example.com/x",
            resp(body="plain", headers={"X-Aggregate": "yes"}),
            ["aggregate"],
        )
        assert ok_hdr is True and ind2 == "aggregate"
        # None response -> not sourced.
        assert module._is_upstream_sourced("https://api.example.com/x", None, ["aggregate"]) == (
            False,
            None,
        )

    def test_check_cleartext_channel_empty_url(self):
        module = self._module(UnsafeConsumptionConfig(), make_client())
        assert module._check_cleartext_channel("", "GET") is None

    @pytest.mark.asyncio
    async def test_blind_redirect_probe_none_response_continues(self):
        config = UnsafeConsumptionConfig(
            upstream_indicators=["proxy"],
            malformed_payloads=[],
            check_redirects=True,
            check_cleartext_upstream=False,
        )
        client = make_client()
        client.request = AsyncMock(side_effect=RuntimeError("probe down"))
        module = self._module(config, client)
        # _probe swallows exceptions and returns None, so the redirect loop
        # continues past every None response and emits nothing.
        result = await module._test_blind_redirect(
            "https://api.example.com/proxy/x", "GET", "proxy"
        )
        assert result is None

    @pytest.mark.asyncio
    async def test_probe_exception_returns_none(self):
        module = self._module(UnsafeConsumptionConfig(), make_client())
        module.http_client.request = AsyncMock(side_effect=RuntimeError("down"))
        assert await module._probe("https://api.example.com/x", "GET", params={"q": "1"}) is None

    def test_response_text_decode_and_empty(self):
        module = self._module(UnsafeConsumptionConfig(), make_client())
        # text empty but content present -> decode path.
        r = resp(body="")
        r.text = ""
        r.content = b"byte-body"
        assert module._response_text(r) == "byte-body"
        # No text, no content -> "".
        r2 = resp(body="")
        r2.text = ""
        r2.content = b""
        assert module._response_text(r2) == ""


if __name__ == "__main__":
    pytest.main([__file__])
