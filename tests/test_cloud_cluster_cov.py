"""
Coverage-raising tests for the CLOUD cluster.

This module adds breadth to the existing ``tests/cloud/`` suite. It focuses on
the code paths that the current tests either skip (GCP/Azure auditors + clients,
which ``importorskip`` away when the optional SDKs are not installed) or never
exercise (full ``audit`` / ``discover_resources`` flows, the shared base
error-handling / backoff skeleton, the ``CloudAuditRunner`` orchestrator, and
the normalizer remainders).

Everything is mocked — no real cloud calls or credentials are used:
  * AWS: ``boto3`` clients are replaced with ``MagicMock``; ``botocore``
    ``ClientError`` instances with canned error codes drive classification.
  * GCP: ``google.cloud.apigateway_v1`` / ``google.auth`` / ``googleapiclient``
    are injected into ``sys.modules`` as fake modules.
  * Azure: ``azure-mgmt-*`` and ``azure-identity`` are injected as fake modules;
    the auditor itself only ever touches the mocked client object.
"""

from __future__ import annotations

import datetime
import json
import sys
import types
import urllib.parse
from unittest.mock import MagicMock, patch

import pytest
from botocore.exceptions import ClientError

from core.cloud_audit import AuditSummary, CloudAuditRunner
from core.config_cloud import CloudAuditConfig
from modules.cloud.aws_api_gateway import AWSGatewayAuditor
from modules.cloud.azure_apim import AzureAPIMAuditor
from modules.cloud.base import (
    CloudGatewayAuditor,
    GatewayFinding,
    GatewaySeverity,
    InsufficientPermissionsError,
    ProviderThrottledError,
    http_status_of,
)
from modules.cloud.gcp_api_gateway import GCPGatewayAuditor
from modules.cloud.normalizer import GatewayFindingNormalizer, _format_evidence
from modules.cloud.orchestrator import CloudGatewayAuditCoordinator
from utils.cloud.aws_client import AWSGatewayClient
from utils.cloud.azure_client import AzureAPIMClient
from utils.cloud.gcp_client import GCPGatewayClient
from utils.cloud.readonly_guard import CloudReadOnlyGuard

pytestmark = pytest.mark.asyncio


# ===========================================================================
# Shared helpers
# ===========================================================================


def _client_error(code: str, op: str = "op") -> ClientError:
    return ClientError({"Error": {"Code": code, "Message": f"{code} message"}}, op)


def _encode_policy(policy: dict) -> str:
    return urllib.parse.quote(json.dumps(policy))


# ===========================================================================
# 1. base.py — http_status_of, _handle_cloud_error, _call_with_backoff
# ===========================================================================


class _ConfigurableAuditor(CloudGatewayAuditor):
    """Minimal concrete auditor used to drive the shared base-class logic."""

    def __init__(self, classify: str | None = "__default__") -> None:
        self._classify = classify

    def get_provider_name(self) -> str:
        return "dummy"

    async def discover_resources(self):  # pragma: no cover - not under test
        return []

    async def audit(self):  # pragma: no cover - not under test
        return []

    def _classify_error(self, exc: Exception):
        if self._classify == "__default__":
            return super()._classify_error(exc)
        return self._classify

    def _error_log_context(self):
        return {"dummy": "ctx"}


class TestHttpStatusOf:
    async def test_status_code_attribute(self):
        exc = type("E", (Exception,), {"status_code": 429})()
        assert http_status_of(exc) == 429

    async def test_code_attribute(self):
        exc = type("E", (Exception,), {"code": 403})()
        assert http_status_of(exc) == 403

    async def test_nested_response_status_code(self):
        resp = type("R", (), {"status_code": 500})()
        exc = type("E", (Exception,), {"response": resp})()
        assert http_status_of(exc) == 500

    async def test_returns_none_when_absent(self):
        assert http_status_of(Exception("no status")) is None

    async def test_non_int_attributes_ignored(self):
        exc = type("E", (Exception,), {"status_code": "not-int", "code": None})()
        assert http_status_of(exc) is None


class TestHandleCloudError:
    async def test_default_classify_non_fatal_does_not_raise(self):
        auditor = _ConfigurableAuditor(classify="__default__")
        # Default _classify_error returns None → logged, no raise.
        auditor._handle_cloud_error("op", Exception("boom"))

    async def test_throttle_raises_provider_throttled(self):
        auditor = _ConfigurableAuditor(classify="throttle")
        with pytest.raises(ProviderThrottledError):
            auditor._handle_cloud_error("op", Exception("429"))

    async def test_permission_raises_insufficient(self):
        auditor = _ConfigurableAuditor(classify="permission")
        with pytest.raises(InsufficientPermissionsError):
            auditor._handle_cloud_error("op", Exception("403"))

    async def test_default_error_log_context_empty(self):
        # A subclass that does not override _error_log_context uses the base {}.
        class _Bare(_ConfigurableAuditor):
            def _error_log_context(self):
                return super()._error_log_context()

        _Bare(classify=None)._handle_cloud_error("op", Exception("x"))


class TestCallWithBackoff:
    async def test_success_returns_value(self):
        auditor = _ConfigurableAuditor(classify=None)
        result = await auditor._call_with_backoff(lambda: 7, operation="op")
        assert result == 7

    async def test_non_fatal_error_returns_none(self):
        auditor = _ConfigurableAuditor(classify=None)  # generic → logged, not raised

        def _boom():
            raise ValueError("transient")

        result = await auditor._call_with_backoff(_boom, operation="op")
        assert result is None

    async def test_throttle_exhausts_and_raises(self):
        auditor = _ConfigurableAuditor(classify="throttle")

        def _always():
            raise Exception("429")

        with patch("utils.cloud.backoff.asyncio.sleep"):
            with pytest.raises(ProviderThrottledError):
                await auditor._call_with_backoff(_always, operation="op")

    async def test_permission_raises_immediately(self):
        auditor = _ConfigurableAuditor(classify="permission")

        def _denied():
            raise Exception("403")

        with pytest.raises(InsufficientPermissionsError):
            await auditor._call_with_backoff(_denied, operation="op")

    async def test_args_and_kwargs_forwarded(self):
        auditor = _ConfigurableAuditor(classify=None)
        result = await auditor._call_with_backoff(
            lambda a, b=0: a + b, 3, operation="op", b=4
        )
        assert result == 7


# ===========================================================================
# 2. normalizer.py — remainder lines
# ===========================================================================


def _gf(**overrides) -> GatewayFinding:
    base = {
        "provider": "aws",
        "resource_id": "arn:aws:apigateway:::restapis/api1",
        "resource_type": "rest_api",
        "check_id": "aws_test_check",
        "title": "Test finding",
        "severity": GatewaySeverity.HIGH,
        "evidence": {"api_id": "api1", "secret": "value"},
        "remediation": "Fix it.",
        "account_context": "aws:acct",
    }
    base.update(overrides)
    return GatewayFinding(**base)


class TestNormalizer:
    async def test_format_evidence_standalone_with_region(self):
        gf = _gf(region_or_location="us-east-1")
        text = _format_evidence(gf)
        assert "Region/Location: us-east-1" in text
        assert "api_id: api1" in text

    async def test_format_evidence_empty_detail(self):
        gf = _gf(evidence={})
        text = _format_evidence(gf)
        assert "Check: aws_test_check" in text
        # No trailing detail separator content
        assert text.endswith("aws_test_check")

    async def test_to_finding_maps_fields(self):
        gf = _gf(region_or_location="eu-west-1")
        finding = GatewayFindingNormalizer().to_finding(gf, scan_id="scan-1")
        assert finding.owasp_category == "API8"
        assert finding.endpoint == gf.resource_id
        assert finding.recommendation == "Fix it."
        assert finding.scan_id == "scan-1"
        assert "eu-west-1" in finding.evidence

    async def test_to_findings_batch_shares_scan_id(self):
        findings = GatewayFindingNormalizer().to_findings([_gf(), _gf()], scan_id="s")
        assert len(findings) == 2
        assert all(f.scan_id == "s" for f in findings)

    async def test_to_finding_empty_evidence_no_redaction(self):
        gf = _gf(evidence={})
        finding = GatewayFindingNormalizer().to_finding(gf)
        assert "aws_test_check" in finding.evidence

    async def test_redact_fallback_on_exception(self):
        norm = GatewayFindingNormalizer()
        broken = MagicMock()
        broken.redact_secrets.side_effect = RuntimeError("redactor down")
        norm._secret_redactor = broken
        gf = _gf()
        finding = norm.to_finding(gf)
        # Falls back to the un-redacted detail (never crashes).
        assert "api_id: api1" in finding.evidence

    async def test_redactor_property_builds_bola_instance(self):
        norm = GatewayFindingNormalizer()
        redactor = norm._redactor
        assert redactor is not None
        # Cached on second access.
        assert norm._redactor is redactor


# ===========================================================================
# 3. AWS auditor — discover_resources / audit / http v2 / classify
# ===========================================================================


def _make_aws_auditor() -> tuple[AWSGatewayAuditor, MagicMock]:
    client = MagicMock()
    guard = CloudReadOnlyGuard(allow_destructive=False)
    return AWSGatewayAuditor(client=client, guard=guard, account_context="aws:test"), client


def _wildcard_policy() -> str:
    return _encode_policy(
        {"Statement": [{"Effect": "Allow", "Principal": "*", "Action": "execute-api:Invoke"}]}
    )


def _full_aws_client() -> MagicMock:
    """Build a MagicMock AWS client that drives a full audit through every check."""
    client = MagicMock()

    rest_api = {"id": "api1", "name": "API One", "policy": _wildcard_policy()}
    resource = {
        "id": "res1",
        "path": "/users",
        "resourceMethods": {
            "POST": {"methodIntegration": {"type": "HTTP"}},
            "OPTIONS": {
                "methodIntegration": {
                    "integrationResponses": {
                        "200": {
                            "responseParameters": {
                                "method.response.header.Access-Control-Allow-Origin": "'*'",
                                "method.response.header.Access-Control-Allow-Credentials": "'true'",
                            }
                        }
                    }
                }
            },
        },
    }

    def _paginate_v1(op, key, **kw):
        return {
            "get_rest_apis": [rest_api],
            "get_resources": [resource],
            "get_domain_names": [{"domainName": "api.example.com", "securityPolicy": "TLS_1_0"}],
            "get_usage_plans": [{"id": "plan1", "name": "basic", "throttle": {}}],
            "get_usage_plan_keys": [],
            "get_api_keys": [{"id": "key1", "name": "orphan", "enabled": True}],
        }.get(op, [])

    client.paginate_v1.side_effect = _paginate_v1
    client.paginate_v2.side_effect = lambda op, key, **kw: (
        [{"ApiId": "h1", "Name": "HTTP API"}] if op == "get_apis" else []
    )

    client.apigateway.get_method.return_value = {
        "httpMethod": "POST",
        "authorizationType": "NONE",
    }
    client.apigateway.get_stages.return_value = {"item": [{"stageName": "prod"}]}
    client.apigatewayv2.get_routes.return_value = {
        "Items": [{"RouteId": "r1", "RouteKey": "POST /x", "AuthorizationType": "NONE"}]
    }
    client.apigatewayv2.get_stages.return_value = {
        "Items": [{"StageName": "$default", "AccessLogSettings": {}}]
    }
    return client


class TestAWSDiscover:
    async def test_discover_rest_and_http(self):
        auditor, client = _make_aws_auditor()
        client.paginate_v1.side_effect = lambda op, key, **kw: (
            [{"id": "api1", "name": "A"}] if op == "get_rest_apis" else []
        )
        client.paginate_v2.side_effect = lambda op, key, **kw: (
            [{"ApiId": "h1", "Name": "H"}] if op == "get_apis" else []
        )
        resources = await auditor.discover_resources()
        types_seen = {r["api_type"] for r in resources}
        assert types_seen == {"REST", "HTTP"}

    async def test_discover_handles_permission_error(self):
        auditor, client = _make_aws_auditor()

        def _p1(op, key, **kw):
            raise _client_error("AccessDeniedException", op)

        client.paginate_v1.side_effect = _p1
        client.paginate_v2.side_effect = lambda op, key, **kw: []
        # Should swallow the permission error during discovery and still return.
        resources = await auditor.discover_resources()
        assert resources == []


class TestAWSAuditFullFlow:
    async def test_audit_produces_expected_findings(self):
        auditor, _ = _make_aws_auditor()
        auditor._client = _full_aws_client()
        findings = await auditor.audit()
        check_ids = {f.check_id for f in findings}
        assert "aws_apigw_resource_policy_wildcard_principal" in check_ids
        assert "aws_apigw_method_no_authorizer" in check_ids
        assert "aws_apigw_cors_wildcard_with_credentials" in check_ids
        assert "aws_apigw_stage_no_waf" in check_ids
        assert "aws_apigw_stage_logging_disabled" in check_ids
        assert "aws_apigw_domain_weak_tls" in check_ids
        assert "aws_apigw_usage_plan_no_throttling" in check_ids
        assert "aws_apigw_orphan_api_key" in check_ids
        assert "aws_apigwv2_route_no_authorizer" in check_ids
        assert "aws_apigwv2_stage_logging_disabled" in check_ids

    async def test_audit_get_method_exception_is_non_fatal(self):
        auditor, _ = _make_aws_auditor()
        client = _full_aws_client()
        # get_method raising a non-classified error must not abort the audit.
        client.apigateway.get_method.side_effect = Exception("transient")
        auditor._client = client
        findings = await auditor.audit()
        assert isinstance(findings, list)

    async def test_audit_get_stages_permission_yields_info(self):
        auditor, _ = _make_aws_auditor()
        client = _full_aws_client()
        client.apigateway.get_stages.side_effect = _client_error("AccessDenied", "get_stages")
        auditor._client = client
        findings = await auditor.audit()
        assert any(f.check_id == "cloud_resource_not_auditable" for f in findings)

    async def test_audit_http_apis_permission_yields_info(self):
        auditor, _ = _make_aws_auditor()
        client = _full_aws_client()

        def _p2(op, key, **kw):
            raise _client_error("UnauthorizedException", op)

        client.paginate_v2.side_effect = _p2
        auditor._client = client
        findings = await auditor.audit()
        assert any(
            f.check_id == "cloud_resource_not_auditable" and f.resource_type == "http_api_v2_list"
            for f in findings
        )


class TestAWSHttpV2Direct:
    async def test_audit_http_api_v2_route_and_stage_findings(self):
        auditor, client = _make_aws_auditor()
        client.apigatewayv2.get_routes.return_value = {
            "Items": [{"RouteId": "r1", "RouteKey": "DELETE /x", "AuthorizationType": "NONE"}]
        }
        client.apigatewayv2.get_stages.return_value = {
            "Items": [{"StageName": "$default", "AccessLogSettings": {}}]
        }
        findings = auditor._audit_http_api_v2({"ApiId": "h1", "Name": "HTTP"})
        ids = {f.check_id for f in findings}
        assert "aws_apigwv2_route_no_authorizer" in ids
        assert "aws_apigwv2_stage_logging_disabled" in ids

    async def test_audit_http_api_v2_errors_non_fatal(self):
        auditor, client = _make_aws_auditor()
        client.apigatewayv2.get_routes.side_effect = Exception("boom")
        client.apigatewayv2.get_stages.side_effect = Exception("boom")
        findings = auditor._audit_http_api_v2({"ApiId": "h1"})
        assert findings == []

    async def test_audit_http_api_v2_clean_route_and_stage(self):
        auditor, client = _make_aws_auditor()
        client.apigatewayv2.get_routes.return_value = {
            "Items": [{"RouteId": "r1", "RouteKey": "GET /x", "AuthorizationType": "JWT"}]
        }
        client.apigatewayv2.get_stages.return_value = {
            "Items": [{"StageName": "prod", "AccessLogSettings": {"DestinationArn": "arn:logs"}}]
        }
        assert auditor._audit_http_api_v2({"ApiId": "h1"}) == []


class TestAWSLambdaRole:
    def _method_data(self) -> dict:
        return {
            "methodIntegration": {
                "type": "AWS_PROXY",
                "credentials": "arn:aws:iam::123456789012:role/MyRole",
            }
        }

    async def test_lambda_role_wildcard_emits_info(self):
        auditor, client = _make_aws_auditor()
        client.iam.list_attached_role_policies.return_value = {
            "AttachedPolicies": [{"PolicyArn": "arn:aws:iam::123:policy/P"}]
        }
        client.iam.get_policy.return_value = {"Policy": {"DefaultVersionId": "v1"}}
        client.iam.get_policy_version.return_value = {
            "PolicyVersion": {
                "Document": {"Statement": [{"Action": "*", "Resource": "*"}]}
            }
        }
        finding = auditor._check_lambda_role_overprivilege(
            "api1", "API", {"id": "res1"}, "POST", self._method_data()
        )
        assert finding is not None
        assert finding.check_id == "aws_apigw_lambda_role_overprivilege"

    async def test_lambda_role_iam_error_is_swallowed(self):
        auditor, client = _make_aws_auditor()
        client.iam.list_attached_role_policies.side_effect = Exception("iam denied")
        finding = auditor._check_lambda_role_overprivilege(
            "api1", "API", {"id": "res1"}, "POST", self._method_data()
        )
        assert finding is None


class TestAWSClassify:
    async def test_classify_permission_code(self):
        auditor, _ = _make_aws_auditor()
        assert auditor._classify_error(_client_error("AccessDenied")) == "permission"

    async def test_classify_throttle_code(self):
        auditor, _ = _make_aws_auditor()
        assert auditor._classify_error(_client_error("TooManyRequestsException")) == "throttle"

    async def test_classify_unknown_code_returns_none(self):
        auditor, _ = _make_aws_auditor()
        assert auditor._classify_error(_client_error("ValidationError")) is None

    async def test_classify_non_clienterror_returns_none(self):
        auditor, _ = _make_aws_auditor()
        assert auditor._classify_error(Exception("plain")) is None

    async def test_handle_aws_error_throttle_raises(self):
        auditor, _ = _make_aws_auditor()
        with pytest.raises(ProviderThrottledError):
            auditor._handle_aws_error("op", _client_error("ThrottlingException"))


# ===========================================================================
# 4. AWS client — session resolution & pagination
# ===========================================================================


class TestAWSClient:
    def _fake_session(self) -> MagicMock:
        session = MagicMock()
        session.client.side_effect = lambda svc, **kw: MagicMock(name=f"client:{svc}")
        return session

    async def test_session_profile_and_region(self):
        sess = self._fake_session()
        with patch("boto3.Session", return_value=sess) as cls:
            client = AWSGatewayClient(profile="p", region="us-west-2")
            _ = client.apigateway
        cls.assert_called_once_with(profile_name="p", region_name="us-west-2")

    async def test_role_assumption(self):
        sts = MagicMock()
        sts.assume_role.return_value = {
            "Credentials": {
                "AccessKeyId": "AK",
                "SecretAccessKey": "SK",
                "SessionToken": "TK",
            }
        }
        base = MagicMock()
        base.client.return_value = sts
        assumed = self._fake_session()
        with patch("boto3.Session", side_effect=[base, assumed]) as cls:
            client = AWSGatewayClient(role_arn="arn:aws:iam::1:role/R", region="eu-west-1")
            _ = client.sts
        sts.assume_role.assert_called_once()
        assert cls.call_args_list[1][1]["aws_session_token"] == "TK"

    async def test_missing_boto3_raises(self):
        from modules.cloud.base import CredentialResolutionError

        with patch.dict(sys.modules, {"boto3": None}):
            client = AWSGatewayClient()
            with pytest.raises(CredentialResolutionError):
                _ = client.apigateway

    async def test_paginate_v1_follows_position(self):
        client = object.__new__(AWSGatewayClient)
        client._session = self._fake_session()
        gw = MagicMock()
        gw.get_rest_apis.side_effect = [
            {"items": [{"id": "a"}], "position": "p2"},
            {"items": [{"id": "b"}]},
        ]
        client._session.client.side_effect = lambda svc, **kw: gw
        result = client.paginate_v1("get_rest_apis", "items")
        assert result == [{"id": "a"}, {"id": "b"}]

    async def test_paginate_v2_follows_next_token(self):
        client = object.__new__(AWSGatewayClient)
        client._session = self._fake_session()
        gw2 = MagicMock()
        gw2.get_apis.side_effect = [
            {"Items": [{"ApiId": "x"}], "NextToken": "n2"},
            {"Items": [{"ApiId": "y"}]},
        ]
        client._session.client.side_effect = lambda svc, **kw: gw2
        result = client.paginate_v2("get_apis", "Items")
        assert result == [{"ApiId": "x"}, {"ApiId": "y"}]


# ===========================================================================
# 5. GCP auditor — requires fake google.cloud.apigateway_v1
# ===========================================================================


@pytest.fixture
def fake_gcp_apigw():
    apigw = types.ModuleType("google.cloud.apigateway_v1")
    for name in ("ListApiConfigsRequest", "ListGatewaysRequest", "ListApisRequest"):
        setattr(apigw, name, lambda **kw: MagicMock())
    google_mod = types.ModuleType("google")
    cloud_mod = types.ModuleType("google.cloud")
    google_mod.cloud = cloud_mod
    cloud_mod.apigateway_v1 = apigw
    with patch.dict(
        sys.modules,
        {
            "google": google_mod,
            "google.cloud": cloud_mod,
            "google.cloud.apigateway_v1": apigw,
        },
    ):
        yield apigw


def _gcp_http_error(status: int) -> Exception:
    return type("GoogleAPIError", (Exception,), {"status_code": status})(f"http {status}")


def _make_gcp_auditor() -> tuple[GCPGatewayAuditor, MagicMock]:
    client = MagicMock()
    client.project_id = "proj"
    client.location = "global"
    client.parent.return_value = "projects/proj/locations/global"
    guard = CloudReadOnlyGuard(allow_destructive=False)
    return GCPGatewayAuditor(client=client, guard=guard, account_context="gcp:proj"), client


def _sdk_config(name: str, yaml_text: str | None = None) -> MagicMock:
    cfg = MagicMock()
    cfg.name = name
    cfg.state = "ACTIVE"
    if yaml_text is None:
        cfg.openapi_documents = []
    else:
        inner = MagicMock()
        inner.contents = yaml_text.encode("utf-8")
        doc = MagicMock()
        doc.document = inner
        cfg.openapi_documents = [doc]
    return cfg


_GCP_CLEAN_YAML = """
swagger: "2.0"
securityDefinitions:
  apiKey:
    type: apiKey
    in: header
    name: X-API-Key
security:
  - apiKey: []
x-google-backend:
  address: https://secure.example.com/api
paths:
  /users:
    get:
      operationId: listUsers
"""

_GCP_BAD_YAML = """
swagger: "2.0"
x-google-backend:
  address: http://insecure.example.com
paths:
  /admin:
    post: {}
"""


class TestGCPDiscover:
    async def test_discover_all_types(self, fake_gcp_apigw):
        auditor, client = _make_gcp_auditor()
        gw = MagicMock()
        gw.name = "projects/proj/locations/global/gateways/gw1"
        gw.state = "ACTIVE"
        api = MagicMock()
        api.name = "projects/proj/locations/global/apis/a1"
        api.display_name = "A1"
        client.gateway.list_gateways.return_value = [gw]
        client.gateway.list_apis.return_value = [api]
        client.gateway.list_api_configs.return_value = [_sdk_config("cfg1")]
        resources = await auditor.discover_resources()
        assert {r["type"] for r in resources} == {"gateway", "api", "api_config"}

    async def test_discover_sdk_not_installed_returns_empty(self):
        # No fake_gcp_apigw fixture here → the import inside discover fails.
        auditor, client = _make_gcp_auditor()
        with patch.dict(sys.modules, {"google.cloud.apigateway_v1": None}):
            resources = await auditor.discover_resources()
        assert resources == []

    async def test_discover_error_is_non_fatal(self, fake_gcp_apigw):
        auditor, client = _make_gcp_auditor()
        client.gateway.list_gateways.side_effect = Exception("boom")
        client.gateway.list_apis.return_value = []
        client.gateway.list_api_configs.return_value = []
        resources = await auditor.discover_resources()
        assert isinstance(resources, list)


class TestGCPAudit:
    def _wire_iam(self, client, bindings):
        (
            client.iam.projects.return_value.getIamPolicy.return_value.execute.return_value
        ) = {"bindings": bindings}

    async def test_clean_config_no_findings(self, fake_gcp_apigw):
        auditor, client = _make_gcp_auditor()
        client.gateway.list_api_configs.return_value = [_sdk_config("cfg1", _GCP_CLEAN_YAML)]
        self._wire_iam(client, [])
        findings = await auditor.audit()
        assert findings == []

    async def test_bad_config_and_public_iam(self, fake_gcp_apigw):
        auditor, client = _make_gcp_auditor()
        client.gateway.list_api_configs.return_value = [_sdk_config("cfg1", _GCP_BAD_YAML)]
        self._wire_iam(client, [{"role": "roles/apigateway.viewer", "members": ["allUsers"]}])
        findings = await auditor.audit()
        ids = {f.check_id for f in findings}
        assert "gcp_apigw_http_backend" in ids
        assert "gcp_apigw_no_security_definitions" in ids
        assert "gcp_apigw_iam_public_invoker" in ids

    async def test_sdk_not_installed_audit_returns_empty(self):
        auditor, client = _make_gcp_auditor()
        with patch.dict(sys.modules, {"google.cloud.apigateway_v1": None}):
            findings = await auditor.audit()
        assert findings == []

    async def test_permission_denied_on_configs(self, fake_gcp_apigw):
        auditor, client = _make_gcp_auditor()
        # A google-style 403 error drives classification → InsufficientPermissionsError.
        client.gateway.list_api_configs.side_effect = _gcp_http_error(403)
        self._wire_iam(client, [])
        findings = await auditor.audit()
        assert any(f.check_id == "cloud_resource_not_auditable" for f in findings)

    async def test_throttle_on_configs(self, fake_gcp_apigw):
        auditor, client = _make_gcp_auditor()
        client.gateway.list_api_configs.side_effect = _gcp_http_error(429)
        self._wire_iam(client, [])
        with patch("utils.cloud.backoff.asyncio.sleep"):
            findings = await auditor.audit()
        assert any(f.check_id == "cloud_resource_not_auditable" for f in findings)

    async def test_permission_denied_on_iam(self, fake_gcp_apigw):
        auditor, client = _make_gcp_auditor()
        client.gateway.list_api_configs.return_value = [_sdk_config("cfg1", _GCP_CLEAN_YAML)]
        client.iam.projects.return_value.getIamPolicy.return_value.execute.side_effect = (
            _gcp_http_error(403)
        )
        findings = await auditor.audit()
        assert any(
            f.check_id == "cloud_resource_not_auditable" and f.resource_type == "gcp_iam_binding"
            for f in findings
        )


class TestGCPClassify:
    async def test_resource_exhausted_is_throttle(self):
        auditor, _ = _make_gcp_auditor()
        exc = type("ResourceExhausted", (Exception,), {})()
        with pytest.raises(ProviderThrottledError):
            auditor._handle_gcp_error("op", exc)

    async def test_403_is_permission(self):
        auditor, _ = _make_gcp_auditor()
        exc = type("E", (Exception,), {"status_code": 403})()
        with pytest.raises(InsufficientPermissionsError):
            auditor._handle_gcp_error("op", exc)

    async def test_permission_denied_classname(self):
        auditor, _ = _make_gcp_auditor()
        exc = type("PermissionDenied", (Exception,), {})()
        assert auditor._classify_error(exc) == "permission"

    async def test_unknown_is_non_fatal(self):
        auditor, _ = _make_gcp_auditor()
        auditor._handle_gcp_error("op", Exception("503 unavailable"))


# ===========================================================================
# 6. Azure auditor — no SDK import needed (uses mocked client)
# ===========================================================================


def _make_azure_auditor() -> tuple[AzureAPIMAuditor, MagicMock]:
    client = MagicMock(spec=AzureAPIMClient)
    client.subscription_id = "sub-1"
    client.client = MagicMock()
    guard = CloudReadOnlyGuard(allow_destructive=False)
    auditor = AzureAPIMAuditor(
        client=client,
        resource_group="rg",
        guard=guard,
        account_context="azure:sub-1/rg",
    )
    return auditor, client


def _svc(name: str = "apim1") -> MagicMock:
    svc = MagicMock()
    svc.name = name
    svc.location = "eastus"
    return svc


def _policy(xml: str) -> MagicMock:
    resp = MagicMock()
    resp.value = xml
    return resp


class TestAzureDiscover:
    async def test_discover_services_products_apis(self):
        auditor, client = _make_azure_auditor()
        client.client.api_management_service.list_by_resource_group.return_value = [_svc()]
        product = MagicMock()
        product.name = "p1"
        client.list_products.return_value = [product]
        api = MagicMock()
        api.name = "a1"
        client.list_apis.return_value = [api]
        resources = await auditor.discover_resources()
        assert {r["type"] for r in resources} == {"apim_service", "apim_product", "apim_api"}

    async def test_discover_list_error_non_fatal(self):
        auditor, client = _make_azure_auditor()
        client.client.api_management_service.list_by_resource_group.side_effect = Exception("boom")
        resources = await auditor.discover_resources()
        assert resources == []

    async def test_discover_products_error_swallowed(self):
        auditor, client = _make_azure_auditor()
        client.client.api_management_service.list_by_resource_group.return_value = [_svc()]
        client.list_products.side_effect = Exception("denied")
        client.list_apis.return_value = []
        resources = await auditor.discover_resources()
        assert any(r["type"] == "apim_service" for r in resources)


class TestAzureAudit:
    def _configure(self, client, *, products=None, apis=None, api_policy=None,
                   service_policy=None, backends=None, subscriptions=None):
        client.client.api_management_service.list_by_resource_group.return_value = [_svc()]
        client.list_products.return_value = products or []
        client.list_apis.return_value = apis or []
        client.get_api_policy.return_value = api_policy
        client.get_service_policy.return_value = service_policy
        client.list_backends.return_value = backends or []
        client.list_subscriptions.return_value = subscriptions or []

    async def test_clean_no_findings(self):
        auditor, client = _make_azure_auditor()
        product = MagicMock()
        product.name = "p1"
        product.subscription_required = True
        api = MagicMock()
        api.name = "a1"
        api.display_name = "A1"
        jwt_xml = (
            "<policies><inbound>"
            "<validate-jwt header-name='Authorization'>"
            "<issuer-signing-keys><key>s</key></issuer-signing-keys>"
            "</validate-jwt></inbound></policies>"
        )
        backend = MagicMock()
        backend.name = "b1"
        backend.url = "https://secure.example.com"
        creds = MagicMock()
        creds.certificate = ["AABB"]
        backend.credentials = creds
        sub = MagicMock()
        sub.name = "s1"
        sub.state = "active"
        sub.expiration_date = datetime.datetime(2030, 1, 1)
        self._configure(
            client,
            products=[product],
            apis=[api],
            api_policy=_policy(jwt_xml),
            service_policy=None,
            backends=[backend],
            subscriptions=[sub],
        )
        findings = await auditor.audit()
        assert findings == []

    async def test_vulnerable_mix(self):
        auditor, client = _make_azure_auditor()
        product = MagicMock()
        product.name = "open"
        product.subscription_required = False
        api = MagicMock()
        api.name = "a1"
        api.display_name = "A1"
        backend = MagicMock()
        backend.name = "b1"
        backend.url = "https://secure.example.com"
        backend.credentials = None
        sub = MagicMock()
        sub.name = "s1"
        sub.state = "active"
        sub.expiration_date = None
        self._configure(
            client,
            products=[product],
            apis=[api],
            api_policy=_policy("<policies><inbound><base /></inbound></policies>"),
            service_policy=None,
            backends=[backend],
            subscriptions=[sub],
        )
        findings = await auditor.audit()
        ids = {f.check_id for f in findings}
        assert "azure_apim_product_no_subscription_required" in ids
        assert "azure_apim_api_no_auth_policy" in ids
        assert "azure_apim_backend_no_mtls" in ids
        assert "azure_apim_subscription_no_expiry" in ids

    async def test_api_with_no_policy_flags_missing_auth(self):
        auditor, client = _make_azure_auditor()
        api = MagicMock()
        api.name = "a1"
        api.display_name = "A1"
        self._configure(client, apis=[api], api_policy=None)
        findings = await auditor.audit()
        assert any(f.check_id == "azure_apim_api_no_auth_policy" for f in findings)

    async def test_service_level_cors_finding(self):
        auditor, client = _make_azure_auditor()
        cors_xml = (
            "<policies><inbound>"
            '<cors allow-credentials="true">'
            "<allowed-origins><origin>*</origin></allowed-origins>"
            "</cors></inbound></policies>"
        )
        self._configure(client, service_policy=_policy(cors_xml))
        findings = await auditor.audit()
        assert any(
            f.check_id == "azure_apim_service_cors_wildcard_with_credentials" for f in findings
        )

    async def test_sdk_import_error_returns_empty(self):
        auditor, client = _make_azure_auditor()
        client.client.api_management_service.list_by_resource_group.side_effect = ImportError(
            "azure-mgmt-apimanagement not installed"
        )
        findings = await auditor.audit()
        assert findings == []

    async def test_permission_denied_on_services(self):
        auditor, client = _make_azure_auditor()
        client.client.api_management_service.list_by_resource_group.side_effect = (
            _azure_http_error(403)
        )
        findings = await auditor.audit()
        assert any(f.check_id == "cloud_resource_not_auditable" for f in findings)

    async def test_throttle_on_services(self):
        auditor, client = _make_azure_auditor()
        client.client.api_management_service.list_by_resource_group.side_effect = (
            _azure_http_error(429)
        )
        findings = await auditor.audit()
        assert any(f.check_id == "cloud_resource_not_auditable" for f in findings)

    async def test_generic_error_on_services_non_fatal(self):
        auditor, client = _make_azure_auditor()
        client.client.api_management_service.list_by_resource_group.side_effect = Exception("503")
        findings = await auditor.audit()
        assert findings == []


def _azure_http_error(status: int) -> Exception:
    return type("AzureHttpError", (Exception,), {"status_code": status})(f"http {status}")


class TestAzureHelpers:
    async def test_fetch_api_policy_none_when_absent(self):
        auditor, client = _make_azure_auditor()
        client.get_api_policy.return_value = None
        assert auditor._fetch_api_policy_xml("svc", "api") is None

    async def test_fetch_api_policy_error_returns_none(self):
        auditor, client = _make_azure_auditor()
        client.get_api_policy.side_effect = Exception("boom")
        assert auditor._fetch_api_policy_xml("svc", "api") is None

    async def test_fetch_service_policy_none(self):
        auditor, client = _make_azure_auditor()
        client.get_service_policy.return_value = None
        assert auditor._fetch_service_policy_xml("svc") is None

    async def test_parse_policy_xml_malformed(self):
        auditor, _ = _make_azure_auditor()
        assert auditor._parse_policy_xml("<not-closed>") is None

    async def test_parse_policy_xml_empty(self):
        auditor, _ = _make_azure_auditor()
        assert auditor._parse_policy_xml("   ") is None

    async def test_build_resource_id_service_only(self):
        auditor, _ = _make_azure_auditor()
        rid = auditor._build_resource_id("svc", None, None)
        assert rid.endswith("/service/svc")


class TestAzureClassify:
    async def test_429_is_throttle(self):
        auditor, _ = _make_azure_auditor()
        with pytest.raises(ProviderThrottledError):
            auditor._handle_azure_error("op", _azure_http_error(429))

    async def test_403_is_permission(self):
        auditor, _ = _make_azure_auditor()
        with pytest.raises(InsufficientPermissionsError):
            auditor._handle_azure_error("op", _azure_http_error(403))

    async def test_authorization_failed_error_code(self):
        auditor, _ = _make_azure_auditor()
        err = type("E", (Exception,), {})()
        err.error = type("Inner", (), {"code": "AuthorizationFailed"})()
        assert auditor._classify_error(err) == "permission"

    async def test_too_many_requests_classname(self):
        auditor, _ = _make_azure_auditor()
        exc = type("TooManyRequestsError", (Exception,), {})()
        assert auditor._classify_error(exc) == "throttle"

    async def test_unknown_non_fatal(self):
        auditor, _ = _make_azure_auditor()
        auditor._handle_azure_error("op", Exception("503"))


# ===========================================================================
# 7. GCP client — fake google.* / googleapiclient modules
# ===========================================================================


class TestGCPClient:
    async def test_parent_and_location(self):
        client = GCPGatewayClient("proj", location="europe-west1")
        assert client.parent() == "projects/proj/locations/europe-west1"
        assert client.location == "europe-west1"
        assert client.project_id == "proj"

    async def test_adc_resolution(self):
        fake_creds = MagicMock()
        google_auth = MagicMock()
        google_auth.default.return_value = (fake_creds, "detected")
        exceptions = MagicMock()
        exceptions.DefaultCredentialsError = Exception
        google_auth.exceptions = exceptions
        with patch.dict(
            sys.modules,
            {"google.auth": google_auth, "google.auth.exceptions": exceptions},
        ):
            client = GCPGatewayClient("proj")
            assert client._resolve_credentials() is fake_creds

    async def test_adc_default_credentials_error(self):
        from modules.cloud.base import CredentialResolutionError

        class _DCE(Exception):
            pass

        exceptions = MagicMock()
        exceptions.DefaultCredentialsError = _DCE
        google_auth = MagicMock()
        google_auth.default.side_effect = _DCE("no adc")
        google_auth.exceptions = exceptions
        with patch.dict(
            sys.modules,
            {"google.auth": google_auth, "google.auth.exceptions": exceptions},
        ):
            client = GCPGatewayClient("proj")
            with pytest.raises(CredentialResolutionError):
                client._resolve_credentials()

    async def test_service_account_file(self):
        fake_creds = MagicMock()
        sa = MagicMock()
        sa.Credentials.from_service_account_file.return_value = fake_creds
        with patch.dict(
            sys.modules,
            {"google.oauth2": MagicMock(service_account=sa), "google.oauth2.service_account": sa},
        ):
            client = GCPGatewayClient("proj", service_account_file="/tmp/sa.json")
            assert client._resolve_credentials() is fake_creds

    async def test_gateway_client_property(self):
        fake_creds = MagicMock()
        svc_client = MagicMock()
        apigw = MagicMock()
        apigw.ApiGatewayServiceClient.return_value = svc_client
        with patch.dict(sys.modules, {"google.cloud.apigateway_v1": apigw}):
            client = GCPGatewayClient("proj")
            client._cached_credentials = fake_creds
            assert client.gateway_client is svc_client
            assert client.gateway is svc_client  # alias, cached

    async def test_iam_property(self):
        fake_creds = MagicMock()
        discovery = MagicMock()
        built = MagicMock()
        discovery.build.return_value = built
        googleapiclient = MagicMock()
        googleapiclient.discovery = discovery
        with patch.dict(
            sys.modules,
            {"googleapiclient": googleapiclient, "googleapiclient.discovery": discovery},
        ):
            client = GCPGatewayClient("proj")
            client._cached_credentials = fake_creds
            assert client.iam is built

    async def test_missing_sdk_raises(self):
        from modules.cloud.base import CredentialResolutionError

        with patch.dict(sys.modules, {"google.cloud.apigateway_v1": None}):
            client = GCPGatewayClient("proj")
            with pytest.raises(CredentialResolutionError):
                _ = client.gateway_client


# ===========================================================================
# 8. Azure client — fake azure.* modules
# ===========================================================================


@pytest.fixture
def fake_azure_sdk():
    class _Cred:
        def __init__(self, *a, **k):
            pass

    identity = types.ModuleType("azure.identity")
    identity.ClientSecretCredential = _Cred
    identity.DefaultAzureCredential = _Cred
    apim = types.ModuleType("azure.mgmt.apimanagement")
    apim.ApiManagementClient = MagicMock(return_value=MagicMock())
    authz = types.ModuleType("azure.mgmt.authorization")
    authz.AuthorizationManagementClient = MagicMock(return_value=MagicMock())
    azure_mod = types.ModuleType("azure")
    mgmt_mod = types.ModuleType("azure.mgmt")
    azure_mod.identity = identity
    azure_mod.mgmt = mgmt_mod
    mgmt_mod.apimanagement = apim
    mgmt_mod.authorization = authz
    with patch.dict(
        sys.modules,
        {
            "azure": azure_mod,
            "azure.identity": identity,
            "azure.mgmt": mgmt_mod,
            "azure.mgmt.apimanagement": apim,
            "azure.mgmt.authorization": authz,
        },
    ):
        yield types.SimpleNamespace(identity=identity, apim=apim, authz=authz)


class TestAzureClient:
    async def test_subscription_id(self):
        assert AzureAPIMClient("sub-1").subscription_id == "sub-1"

    async def test_client_secret_credential(self, fake_azure_sdk):
        client = AzureAPIMClient(
            "sub-1", tenant_id="t", client_id="c", client_secret="s"
        )
        cred = client._resolve_credential()
        assert isinstance(cred, fake_azure_sdk.identity.ClientSecretCredential)

    async def test_default_credential(self, fake_azure_sdk):
        client = AzureAPIMClient("sub-1")
        cred = client._resolve_credential()
        assert isinstance(cred, fake_azure_sdk.identity.DefaultAzureCredential)

    async def test_credential_cached(self, fake_azure_sdk):
        client = AzureAPIMClient("sub-1")
        first = client._get_credential()
        assert client._get_credential() is first

    async def test_missing_azure_identity_raises(self):
        from modules.cloud.base import CredentialResolutionError

        with patch.dict(sys.modules, {"azure.identity": None}):
            client = AzureAPIMClient("sub-1")
            with pytest.raises(CredentialResolutionError):
                client._resolve_credential()

    async def test_apim_client_property(self, fake_azure_sdk):
        client = AzureAPIMClient("sub-1")
        client._cached_credential = MagicMock()
        assert client.client is not None
        # Cached on second access.
        assert client.client is client._apim_client

    async def test_authz_client_property(self, fake_azure_sdk):
        client = AzureAPIMClient("sub-1")
        client._cached_credential = MagicMock()
        assert client.authz_client is not None

    async def test_missing_apim_sdk_raises(self, fake_azure_sdk):
        from modules.cloud.base import CredentialResolutionError

        client = AzureAPIMClient("sub-1")
        client._cached_credential = MagicMock()
        with patch.dict(sys.modules, {"azure.mgmt.apimanagement": None}):
            with pytest.raises(CredentialResolutionError):
                _ = client.client

    async def test_list_methods_delegate(self, fake_azure_sdk):
        client = AzureAPIMClient("sub-1")
        fake_sdk = MagicMock()
        fake_sdk.product.list_by_service.return_value = ["p"]
        fake_sdk.api.list_by_service.return_value = ["a"]
        fake_sdk.backend.list_by_service.return_value = ["b"]
        fake_sdk.subscription.list.return_value = ["s"]
        fake_sdk.api_management_service.list.return_value = ["svc"]
        client._apim_client = fake_sdk
        assert client.list_products("rg", "svc") == ["p"]
        assert client.list_apis("rg", "svc") == ["a"]
        assert client.list_backends("rg", "svc") == ["b"]
        assert client.list_subscriptions("rg", "svc") == ["s"]
        assert client.list_services() == ["svc"]
        client.get_service("rg", "svc")
        fake_sdk.api_management_service.get.assert_called_once()

    async def test_get_api_policy_success_and_error(self, fake_azure_sdk):
        client = AzureAPIMClient("sub-1")
        fake_sdk = MagicMock()
        fake_sdk.api_policy.get.return_value = "policy-obj"
        client._apim_client = fake_sdk
        assert client.get_api_policy("rg", "svc", "api") == "policy-obj"
        fake_sdk.api_policy.get.side_effect = Exception("404")
        assert client.get_api_policy("rg", "svc", "api") is None

    async def test_get_service_policy_success_and_error(self, fake_azure_sdk):
        client = AzureAPIMClient("sub-1")
        fake_sdk = MagicMock()
        fake_sdk.policy.get.return_value = "svc-policy"
        client._apim_client = fake_sdk
        assert client.get_service_policy("rg", "svc") == "svc-policy"
        assert client.get_cors_config("rg", "svc") == "svc-policy"
        fake_sdk.policy.get.side_effect = Exception("404")
        assert client.get_service_policy("rg", "svc") is None

    async def test_list_iam_bindings(self, fake_azure_sdk):
        client = AzureAPIMClient("sub-1")
        fake_authz = MagicMock()
        fake_authz.role_assignments.list_for_scope.return_value = ["binding"]
        client._authz_client = fake_authz
        assert client.list_iam_bindings("rg", "svc") == ["binding"]


# ===========================================================================
# 9. CloudAuditRunner (core/cloud_audit.py)
# ===========================================================================


def _mock_auditor(provider, ctx, findings=None, side_effect=None):
    from unittest.mock import AsyncMock

    m = MagicMock()
    m.get_provider_name.return_value = provider
    m._account_context = ctx
    if side_effect is not None:
        m.audit = AsyncMock(side_effect=side_effect)
    else:
        m.audit = AsyncMock(return_value=findings or [])
    return m


class TestCloudAuditRunnerBuild:
    async def test_build_aws_auditors(self):
        cfg = CloudAuditConfig(
            providers=["aws"], aws_profiles=["p1"], aws_regions=["us-east-1", "us-west-2"]
        )
        runner = CloudAuditRunner(cfg)
        auditors = runner._build_auditors()
        assert len(auditors) == 2
        assert all(lbl.startswith("aws:") for lbl, _ in auditors)

    async def test_build_aws_role_arns(self):
        cfg = CloudAuditConfig(
            providers=["aws"],
            aws_role_arns=["arn:aws:iam::1:role/Audit"],
            aws_regions=["us-east-1"],
        )
        auditors = CloudAuditRunner(cfg)._build_auditors()
        assert any("assumed" in lbl for lbl, _ in auditors)

    async def test_build_gcp_auditors(self):
        cfg = CloudAuditConfig(providers=["gcp"], gcp_project_ids=["proj-a", "proj-b"])
        auditors = CloudAuditRunner(cfg)._build_auditors()
        assert len(auditors) == 2
        assert all(lbl.startswith("gcp:") for lbl, _ in auditors)

    async def test_build_azure_auditors(self):
        cfg = CloudAuditConfig(
            providers=["azure"],
            azure_subscription_ids=["sub-1"],
            azure_resource_groups=["rg-a", "rg-b"],
        )
        auditors = CloudAuditRunner(cfg)._build_auditors()
        assert len(auditors) == 2
        assert all(lbl.startswith("azure:") for lbl, _ in auditors)

    async def test_build_all_providers(self):
        cfg = CloudAuditConfig(
            providers=["aws", "gcp", "azure"],
            aws_regions=["us-east-1"],
            gcp_project_ids=["p"],
            azure_subscription_ids=["sub-1"],
            azure_resource_groups=["rg"],
        )
        auditors = CloudAuditRunner(cfg)._build_auditors()
        providers = {a.get_provider_name() for _, a in auditors}
        assert providers == {"aws", "gcp", "azure"}


class TestCloudAuditRunnerRun:
    async def test_run_collects_findings(self):
        cfg = CloudAuditConfig(providers=["aws"])
        runner = CloudAuditRunner(cfg)
        gf = _gf()
        runner._build_auditors = lambda: [("aws:x", _mock_auditor("aws", "aws:x", [gf]))]
        summary = await runner.run()
        assert isinstance(summary, AuditSummary)
        assert len(summary.findings) == 1
        assert "aws:x" in summary.auditors_succeeded
        assert len(summary.gateway_findings) == 1

    async def test_run_credential_error_skips(self):
        from modules.cloud.base import CredentialResolutionError

        cfg = CloudAuditConfig(providers=["aws"])
        runner = CloudAuditRunner(cfg)
        auditor = _mock_auditor(
            "aws", "aws:bad", side_effect=CredentialResolutionError("no creds")
        )
        runner._build_auditors = lambda: [("aws:bad", auditor)]
        summary = await runner.run()
        assert "aws:bad" in summary.auditors_skipped_no_credentials

    async def test_run_permission_error_fails(self):
        cfg = CloudAuditConfig(providers=["aws"])
        runner = CloudAuditRunner(cfg)
        auditor = _mock_auditor(
            "aws", "aws:perm", side_effect=InsufficientPermissionsError("denied")
        )
        runner._build_auditors = lambda: [("aws:perm", auditor)]
        summary = await runner.run()
        assert "aws:perm" in summary.auditors_failed

    async def test_run_throttle_retries_then_fails(self):
        cfg = CloudAuditConfig(providers=["aws"])
        runner = CloudAuditRunner(cfg)
        auditor = _mock_auditor(
            "aws", "aws:throttle", side_effect=ProviderThrottledError("429")
        )
        runner._build_auditors = lambda: [("aws:throttle", auditor)]
        with patch("core.cloud_audit.asyncio.sleep"):
            summary = await runner.run()
        assert "aws:throttle" in summary.auditors_failed
        assert auditor.audit.call_count == 3

    async def test_run_generic_error_fails(self):
        cfg = CloudAuditConfig(providers=["aws"])
        runner = CloudAuditRunner(cfg)
        auditor = _mock_auditor("aws", "aws:err", side_effect=RuntimeError("boom"))
        runner._build_auditors = lambda: [("aws:err", auditor)]
        summary = await runner.run()
        assert "aws:err" in summary.auditors_failed

    async def test_run_throttle_then_success(self):
        from unittest.mock import AsyncMock

        cfg = CloudAuditConfig(providers=["aws"])
        runner = CloudAuditRunner(cfg)
        gf = _gf()
        auditor = MagicMock()
        auditor.get_provider_name.return_value = "aws"
        auditor._account_context = "aws:retry"
        auditor.audit = AsyncMock(side_effect=[ProviderThrottledError("429"), [gf]])
        runner._build_auditors = lambda: [("aws:retry", auditor)]
        with patch("core.cloud_audit.asyncio.sleep"):
            summary = await runner.run()
        assert "aws:retry" in summary.auditors_succeeded
        assert len(summary.findings) == 1


# ===========================================================================
# 10. Orchestrator remainder — build paths
# ===========================================================================


class TestOrchestratorBuild:
    async def test_default_aws_credential_chain(self):
        cfg = CloudAuditConfig(providers=["aws"], aws_regions=["us-east-1"])
        coord = CloudGatewayAuditCoordinator(cfg)
        assert len(coord.auditors) == 1

    async def test_gcp_without_projects_builds_none(self):
        cfg = CloudAuditConfig(providers=["gcp"])
        coord = CloudGatewayAuditCoordinator(cfg)
        assert coord.auditors == []

    async def test_azure_without_subscriptions_builds_none(self):
        cfg = CloudAuditConfig(providers=["azure"])
        coord = CloudGatewayAuditCoordinator(cfg)
        assert coord.auditors == []

    async def test_run_normalizes_findings(self):
        cfg = CloudAuditConfig(providers=["aws"], aws_regions=["us-east-1"])
        coord = CloudGatewayAuditCoordinator(cfg)
        coord.auditors = [_mock_auditor("aws", "aws:x", [_gf()])]
        findings = await coord.run()
        assert len(findings) == 1
        assert findings[0].owasp_category == "API8"
