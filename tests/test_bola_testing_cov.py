"""
Additional coverage tests for ``modules/owasp/bola_testing.py``.

These tests target detection categories and branches not exercised by the
existing bola test suite: the ``execute_tests`` orchestration (safe-mode log,
the opt-in composite / id-leakage branches, and the per-step exception
handlers), the pure helper functions (write-candidate derivation, mutation
generation, secret redaction, confidence scoring, value reflection,
identifier-predictability classification), the verb-tampering / parameter-
pollution / placement probe builders, and negative / exception paths across the
write-BOLA, chained-state-manipulation, composite, harvesting and id-leakage
flows.

No source, config, or existing test is modified. All HTTP is mocked; no real
network access occurs.
"""

import json as _json
from unittest.mock import AsyncMock, Mock

import pytest

from core.config import AuthContext, AuthType, BOLAConfig
from modules.owasp.bola_testing import (
    BOLATestingModule,
    CompositeIdentifier,
    CompositeIdentifierSlot,
    ObjectIdentifier,
)
from utils.http_client import HTTPRequestEngine, Request, Response
from utils.safe_mode import SAFE_METHODS, STATE_CHANGING_METHODS

# ---------------------------------------------------------------------------
# Shared fixtures / helpers
# ---------------------------------------------------------------------------


def _response(status_code, url, body, method="GET"):
    """Build a JSON ``Response`` with the fields the module expects."""
    text = body if isinstance(body, str) else _json.dumps(body)
    return Response(
        status_code=status_code,
        headers={"content-type": "application/json"},
        content=text.encode(),
        text=text,
        url=url,
        elapsed=0.01,
        request_method=method,
    )


class MockEndpoint:
    def __init__(self, url, method="GET"):
        self.url = url
        self.method = method


class StatefulHTTPEngine:
    """In-memory object store recording every issued request.

    Safe reads return the stored object (200) or 404; state-changing methods
    merge the JSON body into the stored object. Every ``(method, url, json)``
    tuple is captured in ``self.calls``.
    """

    def __init__(self, store=None):
        self.store = {k: dict(v) for k, v in (store or {}).items()}
        self.calls = []
        self.current_auth_context = None

    def set_auth_context(self, ctx):
        self.current_auth_context = ctx

    @property
    def issued_methods(self):
        return [m for (m, _u, _b) in self.calls]

    async def request(self, method, url, json=None, **kwargs):
        self.calls.append((method.upper(), url, json))
        m = method.upper()
        if m in SAFE_METHODS:
            obj = self.store.get(url)
            if obj is None:
                return _response(404, url, {"error": "not found"}, m)
            return _response(200, url, obj, m)
        obj = self.store.get(url)
        if obj is None:
            return _response(404, url, {"error": "not found"}, m)
        if isinstance(json, dict):
            obj.update(json)
        return _response(200, url, obj, m)


def _user(name="user1", privilege_level=1, token="tok"):
    return AuthContext(
        name=name, type=AuthType.BEARER, token=token, privilege_level=privilege_level
    )


def _mock_client():
    client = Mock(spec=HTTPRequestEngine)
    client.request = AsyncMock()
    client.set_auth_context = Mock()
    client.current_auth_context = None
    return client


def _module(client=None, contexts=None, **cfg_overrides):
    """Build a BOLA module with a read-only config by default."""
    cfg = BOLAConfig(
        enabled=True,
        id_patterns=["sequential", "guid", "uuid"],
        test_contexts=["anonymous", "user"],
    )
    for key, value in cfg_overrides.items():
        setattr(cfg, key, value)
    client = client if client is not None else _mock_client()
    contexts = contexts if contexts is not None else [_user()]
    return BOLATestingModule(cfg, client, contexts)


def _write_module(client, contexts=None, **cfg_overrides):
    """Build a module authorizing destructive writes (safe-mode off)."""
    defaults = {
        "allow_destructive": True,
        "destructive_methods": {"PATCH", "PUT"},
        "dry_run": False,
        "safe_mode": False,
    }
    defaults.update(cfg_overrides)
    return _module(client, contexts, **defaults)


# ---------------------------------------------------------------------------
# _analyze_access_patterns
# ---------------------------------------------------------------------------


class TestAnalyzeAccessPatterns:
    def _identifier(self):
        return ObjectIdentifier(
            value="7", type="sequential",
            endpoint="https://api.example.com/users/7",
            parameter_name="user_id", location="path",
        )

    def test_no_accessible_contexts_returns_none(self):
        module = _module()
        results = {
            "anonymous": {"accessible": False, "response": None, "privilege_level": 0},
        }
        assert module._analyze_access_patterns(self._identifier(), results) is None

    def test_single_accessible_context_returns_none(self):
        module = _module()
        results = {
            "user1": {"accessible": True, "response": None, "privilege_level": 1},
        }
        assert module._analyze_access_patterns(self._identifier(), results) is None

    def test_small_privilege_gap_returns_none(self):
        module = _module()
        results = {
            "user1": {"accessible": True, "response": None, "privilege_level": 1},
            "user2": {"accessible": True, "response": None, "privilege_level": 2},
        }
        assert module._analyze_access_patterns(self._identifier(), results) is None

    def test_large_privilege_gap_raises_finding(self):
        module = _module()
        results = {
            "low": {"accessible": True, "response": None, "privilege_level": 1},
            "admin": {"accessible": True, "response": None, "privilege_level": 3},
        }
        finding = module._analyze_access_patterns(self._identifier(), results)
        assert finding is not None
        assert finding.category == "BOLA_OBJECT_ACCESS"
        assert finding.owasp_category == "API1"
        assert finding.severity.value == "HIGH"


# ---------------------------------------------------------------------------
# _object_belongs_to_context
# ---------------------------------------------------------------------------


class TestObjectBelongsToContext:
    def test_empty_candidate_belongs(self):
        module = _module()
        assert module._object_belongs_to_context({}, {"id": 1}) is True

    def test_owner_field_match(self):
        module = _module()
        assert module._object_belongs_to_context({"owner_id": 1}, {"owner_id": 1}) is True
        assert module._object_belongs_to_context({"owner_id": 2}, {"owner_id": 1}) is False

    def test_id_identity_match(self):
        module = _module()
        assert module._object_belongs_to_context({"id": 5}, {"id": 5}) is True
        assert module._object_belongs_to_context({"id": 5}, {"id": 6}) is False

    def test_no_comparable_field_defaults_to_belongs(self):
        module = _module()
        # candidate has a field not comparable to own fields -> belongs (True).
        assert module._object_belongs_to_context({"name": "x"}, {"id": 1}) is True


# ---------------------------------------------------------------------------
# _is_object_accessible (fallback, no baseline)
# ---------------------------------------------------------------------------


class TestIsObjectAccessibleFallback:
    def test_none_or_zero_status(self):
        module = _module()
        assert module._is_object_accessible(None) is False
        zero = _response(0, "u", {})
        assert module._is_object_accessible(zero) is False

    def test_success_with_error_body(self):
        module = _module()
        r = _response(200, "u", {"error": "not found"})
        assert module._is_object_accessible(r) is False

    def test_success_clean_body(self):
        module = _module()
        r = _response(200, "u", {"name": "real object"})
        assert module._is_object_accessible(r) is True

    def test_server_error_not_accessible(self):
        module = _module()
        r = _response(500, "u", {"oops": True})
        assert module._is_object_accessible(r) is False


# ---------------------------------------------------------------------------
# Destructive guardrails / dry-run record / guarded probe skip
# ---------------------------------------------------------------------------


class TestGuardrailHelpers:
    def test_dry_run_record_appends_without_issuing(self):
        client = _mock_client()
        module = _write_module(client, dry_run=True)
        record = module._dry_run_record("PATCH", "https://x/users/2", "2", {"a": 1})
        assert record["method"] == "PATCH"
        assert record["url"] == "https://x/users/2"
        assert record["substituted_id"] == "2"
        assert module._dry_run_records == [record]
        client.request.assert_not_called()

    @pytest.mark.asyncio
    async def test_guarded_probe_skipped_when_not_allowed(self):
        client = _mock_client()
        module = _module(client)  # read-only: destructive not allowed
        result = await module._issue_guarded_write_probe(
            "https://x/users/2", "2", body={"a": 1}
        )
        assert result is None
        client.request.assert_not_called()

    @pytest.mark.asyncio
    async def test_guarded_probe_skipped_when_no_write_method(self):
        client = _mock_client()
        module = _write_module(client, destructive_methods=set())
        result = await module._issue_guarded_write_probe("https://x/users/2", "2")
        assert result is None
        client.request.assert_not_called()

    def test_select_write_method_prefers_patch(self):
        module = _write_module(_mock_client(), destructive_methods={"PUT", "PATCH", "POST"})
        assert module._select_write_method() == "PATCH"

    def test_select_write_method_delete_only_when_opted_in(self):
        module = _write_module(_mock_client(), destructive_methods={"DELETE"})
        assert module._select_write_method() == "DELETE"

    def test_select_write_method_none_when_unconfigured(self):
        module = _write_module(_mock_client(), destructive_methods=set())
        assert module._select_write_method() is None


# ---------------------------------------------------------------------------
# Credential / entropy / token-secret / confidence helpers
# ---------------------------------------------------------------------------


class TestCredentialAndEntropyHelpers:
    def test_is_credential_field_non_string(self):
        module = _module()
        assert module._is_credential_field(123) is False
        assert module._is_credential_field("password") is True
        assert module._is_credential_field("nickname") is False

    def test_shannon_entropy_empty_is_zero(self):
        module = _module()
        assert module._shannon_entropy("") == 0.0
        assert module._shannon_entropy("aaaa") == 0.0
        assert module._shannon_entropy("ab") > 0.0

    def test_token_is_secret_short_token(self):
        module = _module()
        assert module._token_is_secret("short") is False
        assert module._token_is_secret(123) is False

    def test_token_is_secret_self_sufficient_patterns(self):
        module = _module()
        assert module._token_is_secret("123-45-6789") is True  # SSN
        assert module._token_is_secret("sk_" + "a" * 24) is True  # stripe-style
        assert module._token_is_secret("AKIAIOSFODNN7EXAMPLE") is True  # prefix

    def test_token_is_secret_shape_requires_entropy(self):
        module = _module()
        # Credential-shaped but low entropy -> not a secret.
        assert module._token_is_secret("a" * 40) is False
        # High-entropy 32+ alphanumeric blob -> secret.
        assert module._token_is_secret("A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6") is True

    def test_token_is_secret_non_credential_shape(self):
        module = _module()
        # 8+ chars but contains spaces -> not matched by shape regexes.
        assert module._token_is_secret("hello wo") is False

    def test_score_confidence_levels(self):
        module = _module()
        assert module._score_confidence(
            persisted=True, baseline_discriminating=True, identity_matched=True
        ) == "high"
        assert module._score_confidence(
            persisted=True, baseline_discriminating=True, identity_matched=False
        ) == "medium"
        assert module._score_confidence(
            persisted=False, baseline_discriminating=False, identity_matched=False
        ) == "low"


class TestRedactSecrets:
    def test_non_string_input_returned_unchanged(self):
        module = _module()
        assert module.redact_secrets("") == ""
        assert module.redact_secrets(None) is None

    def test_json_credential_field_redacted(self):
        module = _module()
        out = module.redact_secrets('{"password": "hunter2", "name": "bob"}')
        assert "hunter2" not in out
        assert "<redacted>" in out
        assert "bob" in out

    def test_key_value_credential_redacted(self):
        module = _module()
        out = module.redact_secrets("token=abc123def456 other=keep")
        assert "abc123def456" not in out
        assert "keep" in out

    def test_bare_secret_token_redacted(self):
        module = _module()
        out = module.redact_secrets("prefix sk_" + "a" * 24 + " tail")
        assert "<redacted>" in out


# ---------------------------------------------------------------------------
# _field_value_reflected / _scalar_value_equal
# ---------------------------------------------------------------------------


class TestFieldValueReflected:
    def test_none_response(self):
        module = _module()
        assert module._field_value_reflected(None, "x", 1) is False

    def test_unparseable_body(self):
        module = _module()
        r = Response(
            status_code=200, headers={}, content=b"not json", text="not json",
            url="u", elapsed=0.0, request_method="GET",
        )
        assert module._field_value_reflected(r, "x", 1) is False

    def test_dict_body_match_case_insensitive(self):
        module = _module()
        r = _response(200, "u", {"NickName": "bob"})
        assert module._field_value_reflected(r, "nickname", "bob") is True
        assert module._field_value_reflected(r, "nickname", "other") is False

    def test_list_body_first_dict(self):
        module = _module()
        r = _response(200, "u", [{"id": 1}, {"id": 2}])
        assert module._field_value_reflected(r, "id", 1) is True

    def test_non_object_json_returns_false(self):
        module = _module()
        r = _response(200, "u", 42)
        assert module._field_value_reflected(r, "id", 42) is False

    def test_missing_field(self):
        module = _module()
        r = _response(200, "u", {"name": "x"})
        assert module._field_value_reflected(r, "id", 1) is False


class TestScalarValueEqual:
    def test_bool_vs_int(self):
        module = _module()
        assert module._scalar_value_equal(True, 1) is False

    def test_direct_equality(self):
        module = _module()
        assert module._scalar_value_equal(5, 5) is True

    def test_string_form_fallback(self):
        module = _module()
        assert module._scalar_value_equal(1, "1") is True

    def test_not_equal(self):
        module = _module()
        assert module._scalar_value_equal("a", "b") is False


# ---------------------------------------------------------------------------
# _build_write_candidates / _generate_write_mutation
# ---------------------------------------------------------------------------


class TestBuildWriteCandidates:
    def test_none_response(self):
        module = _module()
        assert module._build_write_candidates(None) == {}

    def test_unparseable(self):
        module = _module()
        r = Response(
            status_code=200, headers={}, content=b"x", text="x",
            url="u", elapsed=0.0, request_method="GET",
        )
        assert module._build_write_candidates(r) == {}

    def test_non_object_json(self):
        module = _module()
        assert module._build_write_candidates(_response(200, "u", 5)) == {}

    def test_skips_id_null_and_containers(self):
        module = _module()
        r = _response(200, "u", {
            "id": 1,
            "nickname": "bob",
            "age": 30,
            "active": True,
            "nothing": None,
            "tags": ["a"],
            "meta": {"k": "v"},
        })
        candidates = module._build_write_candidates(r)
        assert "id" not in candidates
        assert "nothing" not in candidates
        assert "tags" not in candidates
        assert "meta" not in candidates
        assert candidates["nickname"] == "bola-mutated-nickname"
        assert candidates["age"] == 31
        assert candidates["active"] is False

    def test_list_body_first_dict(self):
        module = _module()
        r = _response(200, "u", [{"id": 1, "nickname": "x"}])
        assert "nickname" in module._build_write_candidates(r)


class TestGenerateWriteMutation:
    def test_email(self):
        module = _module()
        assert module._generate_write_mutation("email", "a@b.c") == "attacker.bola@evil.example"

    def test_credential_field(self):
        module = _module()
        assert module._generate_write_mutation("password", "x") == "bola-takeover-value"

    def test_bool(self):
        module = _module()
        assert module._generate_write_mutation("active", True) is False

    def test_numeric(self):
        module = _module()
        assert module._generate_write_mutation("age", 10) == 11

    def test_string_default(self):
        module = _module()
        assert module._generate_write_mutation("nickname", "x") == "bola-mutated-nickname"


# ---------------------------------------------------------------------------
# _privileged_injection_candidates
# ---------------------------------------------------------------------------


class TestPrivilegedInjectionCandidates:
    def test_none_response_returns_catalog(self):
        module = _module()
        assert module._privileged_injection_candidates(None) == dict(
            module.PRIVILEGED_INJECTION_FIELDS
        )

    def test_unparseable_body_returns_catalog(self):
        module = _module()
        r = Response(
            status_code=200, headers={}, content=b"x", text="x",
            url="u", elapsed=0.0, request_method="GET",
        )
        assert module._privileged_injection_candidates(r) == dict(
            module.PRIVILEGED_INJECTION_FIELDS
        )

    def test_skips_fields_already_at_injection_value(self):
        module = _module()
        field, value = next(iter(module.PRIVILEGED_INJECTION_FIELDS.items()))
        r = _response(200, "u", {field: value})
        candidates = module._privileged_injection_candidates(r)
        assert field not in candidates

    def test_list_body_first_dict(self):
        module = _module()
        r = _response(200, "u", [{"unrelated": 1}])
        assert module._privileged_injection_candidates(r)


# ---------------------------------------------------------------------------
# Composite helper functions
# ---------------------------------------------------------------------------


class TestCompositeHelpers:
    def test_extract_single_slot_returns_none(self):
        module = _module()
        assert module._extract_composite_from_path("https://api.example.com/users/1") is None

    def test_extract_two_slots(self):
        module = _module()
        comp = module._extract_composite_from_path(
            "https://api.example.com/tenants/10/projects/5"
        )
        assert comp is not None
        assert len(comp.slots) == 2
        assert comp.slots[0].role == "parent"
        assert comp.slots[1].role == "child"

    def test_infer_slot_name_variants(self):
        module = _module()
        assert module._infer_slot_name("") == "id"
        assert module._infer_slot_name("users") == "user_id"
        assert module._infer_slot_name("accounts") == "account_id"
        assert module._infer_slot_name("orders") == "order_id"
        assert module._infer_slot_name("projects") == "project_id"
        assert module._infer_slot_name("widget") == "widget_id"

    def test_composite_requesting_context_prefers_user(self):
        admin = _user("admin", privilege_level=3)
        u = _user("u1", privilege_level=1)
        module = _module(contexts=[admin, u])
        assert module._composite_requesting_context().name == "u1"

    def test_composite_requesting_context_falls_back_to_first(self):
        admin = _user("admin", privilege_level=3)
        module = _module(contexts=[admin])
        assert module._composite_requesting_context().name == "admin"

    def test_composite_child_candidates_non_sequential_empty(self):
        module = _module()
        slot = CompositeIdentifierSlot(
            value="abc", type="guid", name="child_id", segment_index=3, role="child"
        )
        assert module._composite_child_candidates(slot) == []

    def test_composite_child_candidates_sequential(self):
        module = _module()
        slot = CompositeIdentifierSlot(
            value="5", type="sequential", name="child_id", segment_index=3, role="child"
        )
        candidates = module._composite_child_candidates(slot)
        assert "5" not in candidates
        assert len(candidates) > 0

    def test_substitute_composite_slot_preserves_siblings(self):
        module = _module()
        comp = module._extract_composite_from_path(
            "https://api.example.com/tenants/10/projects/5"
        )
        out = module._substitute_composite_slot(comp, 1, "7")
        assert out == "https://api.example.com/tenants/10/projects/7"


# ---------------------------------------------------------------------------
# _leakage_probe_context
# ---------------------------------------------------------------------------


class TestLeakageProbeContext:
    def test_no_contexts_returns_none(self):
        module = _module(contexts=[])
        assert module._leakage_probe_context() is None

    def test_anonymous_lowest_returns_none(self):
        anon = _user("anonymous", privilege_level=0, token="")
        u = _user("u1", privilege_level=1)
        module = _module(contexts=[anon, u])
        assert module._leakage_probe_context() is None

    def test_lowest_privilege_context(self):
        u1 = _user("u1", privilege_level=1)
        admin = _user("admin", privilege_level=3)
        module = _module(contexts=[u1, admin])
        assert module._leakage_probe_context().name == "u1"


# ---------------------------------------------------------------------------
# UUID version / epoch / identifier predictability
# ---------------------------------------------------------------------------


class TestUuidAndPredictability:
    def test_uuid_version_non_string(self):
        module = _module()
        assert module._uuid_version(123) is None

    def test_uuid_version_invalid(self):
        module = _module()
        assert module._uuid_version("not-a-uuid") is None

    def test_uuid_version_v4(self):
        module = _module()
        assert module._uuid_version("f47ac10b-58cc-4372-a567-0e02b2c3d479") == 4

    def test_is_plausible_epoch(self):
        module = _module()
        assert module._is_plausible_epoch(1_600_000_000) is True
        assert module._is_plausible_epoch(5) is False

    def test_analyze_empty_samples(self):
        module = _module()
        a = module.analyze_identifier_predictability([])
        assert a.scheme == "unknown"
        assert a.predictable is False

    def test_analyze_single_string(self):
        module = _module()
        a = module.analyze_identifier_predictability("123")
        assert a.predictable is True

    def test_analyze_uuid_v1(self):
        module = _module()
        # version-1 UUIDs (time-based).
        samples = [
            "a8098c1a-f86e-11da-bd1a-00112444be1e",
            "b8098c1a-f86e-11da-bd1a-00112444be1e",
        ]
        a = module.analyze_identifier_predictability(samples)
        assert a.scheme == "uuid-v1"
        assert a.predictable is True

    def test_analyze_uuid_v4_not_predictable(self):
        module = _module()
        samples = [
            "f47ac10b-58cc-4372-a567-0e02b2c3d479",
            "9f8c8b1e-1c2d-4e3f-8a9b-0c1d2e3f4a5b",
        ]
        a = module.analyze_identifier_predictability(samples)
        assert a.scheme == "uuid-v4"
        assert a.predictable is False

    def test_analyze_mixed_uuid_versions(self):
        module = _module()
        samples = [
            "a8098c1a-f86e-11da-bd1a-00112444be1e",  # v1
            "f47ac10b-58cc-4372-a567-0e02b2c3d479",  # v4
        ]
        a = module.analyze_identifier_predictability(samples)
        assert a.scheme == "unknown"
        assert a.predictable is False

    def test_analyze_sequential_integers(self):
        module = _module()
        a = module.analyze_identifier_predictability(["1", "2", "3"])
        assert a.scheme == "sequential-integer"
        assert a.predictable is True

    def test_analyze_timestamp_based(self):
        module = _module()
        a = module.analyze_identifier_predictability(["1600000000", "1600000050"])
        # not a constant small-step monotonic? 50 step <=1000, so this is
        # classified sequential. Use far-apart timestamps to hit epoch branch.
        a2 = module.analyze_identifier_predictability(["1600000000", "1700000000"])
        assert a2.scheme == "timestamp-based"
        assert a2.predictable is True
        assert a.predictable is True

    def test_analyze_default_digit_single(self):
        module = _module()
        a = module.analyze_identifier_predictability(["42"])
        assert a.scheme == "sequential-integer"

    def test_analyze_unknown_scheme(self):
        module = _module()
        a = module.analyze_identifier_predictability(["abc-xyz"])
        assert a.scheme == "unknown"
        assert a.predictable is False

    def test_analyze_hash_of_known_input(self):
        import hashlib

        module = _module()
        email = "victim@example.com"
        digest = hashlib.md5(email.encode()).hexdigest()
        a = module.analyze_identifier_predictability([digest], known_inputs=[email])
        assert a.scheme == "hash-of-known-input"
        assert a.predictable is True

    def test_match_hash_of_known_input_none(self):
        module = _module()
        matched, algo = module._match_hash_of_known_input(["deadbeef"], ["x@y.z"])
        assert matched is None and algo is None

    def test_test_identifier_predictability_empty(self):
        module = _module()
        assert module._test_identifier_predictability(set()) == []

    def test_test_identifier_predictability_groups(self):
        module = _module()
        findings = module._test_identifier_predictability(
            {"1", "2", "3", "f47ac10b-58cc-4372-a567-0e02b2c3d479", "abc"}
        )
        # Sequential digits -> predictable finding; uuid-v4 and other -> none.
        categories = {f.category for f in findings}
        assert categories == {"BOLA_PREDICTABLE_IDENTIFIER"}


# ---------------------------------------------------------------------------
# encode_identifier_variants
# ---------------------------------------------------------------------------


class TestEncodeIdentifierVariants:
    def test_round_trips(self):
        import base64
        from urllib.parse import unquote

        module = _module()
        variants = module.encode_identifier_variants("abc/42")
        assert base64.b64decode(variants["base64"]).decode() == "abc/42"
        assert unquote(variants["url_encoded"]) == "abc/42"
        assert variants["object_wrapped"]["id"] == "abc/42"


# ---------------------------------------------------------------------------
# Spec path slots / identifier_from_spec edge cases
# ---------------------------------------------------------------------------


class _FakeParam:
    def __init__(self, name, location):
        self.name = name
        self.location = location


class _FakeOp:
    def __init__(self, path, parameters):
        self.path = path
        self.parameters = parameters


class TestSpecSlots:
    def test_spec_path_slots_none_operation(self):
        module = _module()
        assert module._spec_path_slots(None) == []

    def test_spec_path_slots_no_path_param(self):
        module = _module()
        op = _FakeOp("/accounts", [_FakeParam("verbose", "query")])
        assert module._spec_path_slots(op) == []

    def test_spec_path_slots_ordered(self):
        module = _module()
        op = _FakeOp(
            "/tenants/{tenant_id}/projects/{project_id}",
            [
                _FakeParam("project_id", "path"),
                _FakeParam("tenant_id", "path"),
            ],
        )
        slots = module._spec_path_slots(op)
        assert [s.name for s in slots] == ["tenant_id", "project_id"]

    def test_identifier_from_spec_no_slots(self):
        module = _module()
        op = _FakeOp("/accounts", [_FakeParam("verbose", "query")])
        assert module._identifier_from_spec(op, "https://api.example.com/accounts") is None

    def test_identifier_from_spec_slot_index_out_of_range(self):
        module = _module()
        op = _FakeOp("/users/{id}", [_FakeParam("id", "path")])
        assert module._identifier_from_spec(
            op, "https://api.example.com/users/1", slot_index=5
        ) is None

    def test_identifier_from_spec_targets_slot(self):
        module = _module()
        op = _FakeOp("/users/{id}", [_FakeParam("id", "path")])
        identifier = module._identifier_from_spec(op, "https://api.example.com/users/42")
        assert identifier is not None
        assert identifier.value == "42"
        assert identifier.parameter_name == "id"

    def test_identifier_from_spec_offset_negative(self):
        module = _module()
        op = _FakeOp("/a/b/c/{id}", [_FakeParam("id", "path")])
        # Concrete path shorter than template -> offset < 0 -> None.
        assert module._identifier_from_spec(op, "https://api.example.com/x") is None


# ---------------------------------------------------------------------------
# Verb-tampering / parameter-pollution / placement probe builders
# ---------------------------------------------------------------------------


def _base_request(method="GET", url="https://api.example.com/users/1"):
    return Request(method=method, url=url, headers={"X-Test": "1"}, params={})


class TestVerbTamperingProbes:
    def test_effective_method_state_changing(self):
        module = _module()
        assert module._effective_method_is_state_changing("GET", None) is False
        assert module._effective_method_is_state_changing("POST", None) is True
        assert module._effective_method_is_state_changing("GET", "DELETE") is True

    def test_safe_mode_only_safe_probes(self):
        module = _module(safe_mode=True)
        probes = module._build_verb_tampering_probes(_base_request("GET"))
        for p in probes:
            eff = p.headers.get(module.METHOD_OVERRIDE_HEADER, p.method)
            assert eff.upper() in SAFE_METHODS

    def test_destructive_allowed_includes_state_changing(self):
        module = _write_module(_mock_client())
        probes = module._build_verb_tampering_probes(_base_request("GET"))
        methods = {p.method.upper() for p in probes}
        # Direct state-changing variants present when opted in.
        assert methods & STATE_CHANGING_METHODS

    def test_read_only_skips_state_changing(self):
        module = _module()  # destructive not allowed, not safe mode
        probes = module._build_verb_tampering_probes(_base_request("GET"))
        for p in probes:
            eff = p.headers.get(module.METHOD_OVERRIDE_HEADER, p.method)
            assert eff.upper() in SAFE_METHODS


class TestParameterPollutionProbe:
    def test_safe_mode_skips_state_changing(self):
        module = _module(safe_mode=True)
        probe = module._build_parameter_pollution_probe(
            _base_request("POST"), "id", "1", "2"
        )
        assert probe is None

    def test_builds_duplicated_param(self):
        module = _module()
        probe = module._build_parameter_pollution_probe(
            _base_request("GET", "https://api.example.com/users?id=1"), "id", "1", "2"
        )
        assert probe is not None
        assert "id=1" in probe.url and "id=2" in probe.url


class TestPlacementProbes:
    def test_safe_mode_skips_state_changing(self):
        module = _module(safe_mode=True)
        identifier = ObjectIdentifier(
            value="1", type="sequential",
            endpoint="https://api.example.com/users/1",
            parameter_name="user_id", location="path",
        )
        assert module._build_placement_probes(_base_request("PUT"), identifier, "2") == {}

    def test_path_location_probes(self):
        module = _module()
        identifier = ObjectIdentifier(
            value="1", type="sequential",
            endpoint="https://api.example.com/users/1",
            parameter_name="user_id", location="path",
        )
        probes = module._build_placement_probes(
            _base_request("GET", "https://api.example.com/users/1"), identifier, "2"
        )
        assert set(probes) == {"path", "query", "body", "header"}
        assert "/users/2" in probes["path"].url
        assert probes["header"].headers["user_id"] == "2"
        assert probes["body"].json["user_id"] == "2"

    def test_non_path_location_substitutes_in_path_segment(self):
        module = _module()
        identifier = ObjectIdentifier(
            value="1", type="sequential",
            endpoint="https://api.example.com/users?user_id=1",
            parameter_name="user_id", location="query",
        )
        probes = module._build_placement_probes(
            _base_request("GET", "https://api.example.com/users/1"), identifier, "2"
        )
        assert "/users/2" in probes["path"].url


# ---------------------------------------------------------------------------
# _clone_request
# ---------------------------------------------------------------------------


class TestCloneRequest:
    def test_clone_deep_copies_and_overrides(self):
        module = _module()
        base = Request(
            method="GET", url="https://x/1", headers={"a": "1"}, params={"p": "v"},
            json={"k": "v"},
        )
        clone = module._clone_request(base, method="POST")
        assert clone.method == "POST"
        assert clone.url == base.url
        clone.headers["a"] = "mutated"
        clone.json["k"] = "mutated"
        assert base.headers["a"] == "1"
        assert base.json["k"] == "v"


# ---------------------------------------------------------------------------
# Write-BOLA negative / skip branches
# ---------------------------------------------------------------------------


class TestWriteBolaBranches:
    @pytest.mark.asyncio
    async def test_skipped_when_destructive_not_allowed(self):
        client = _mock_client()
        module = _module(client)
        identifier = ObjectIdentifier(
            value="1", type="sequential",
            endpoint="https://api.example.com/users/1",
            parameter_name="user_id", location="path",
        )
        findings = await module._test_write_bola(identifier, "2", [_user()])
        assert findings == []
        client.request.assert_not_called()

    @pytest.mark.asyncio
    async def test_skipped_when_no_write_method(self):
        client = _mock_client()
        module = _write_module(client, destructive_methods=set())
        identifier = ObjectIdentifier(
            value="1", type="sequential",
            endpoint="https://api.example.com/users/1",
            parameter_name="user_id", location="path",
        )
        findings = await module._test_write_bola(identifier, "2", [_user()])
        assert findings == []

    @pytest.mark.asyncio
    async def test_no_candidate_fields(self):
        # Victim object has only an id -> no mutable candidate fields.
        store = {
            "https://api.example.com/users/1": {"id": 1},
            "https://api.example.com/users/2": {"id": 2},
        }
        engine = StatefulHTTPEngine(store)
        module = _write_module(engine)
        identifier = ObjectIdentifier(
            value="1", type="sequential",
            endpoint="https://api.example.com/users/1",
            parameter_name="user_id", location="path",
        )
        findings = await module._test_write_bola(identifier, "2", [_user()])
        assert findings == []

    @pytest.mark.asyncio
    async def test_no_finding_when_object_owned(self):
        # Both objects share the same primary id (never mutated) -> the mutated
        # object still resolves to the requester's identity -> no finding.
        store = {
            "https://api.example.com/users/1": {"id": 1, "nickname": "me"},
            "https://api.example.com/users/2": {"id": 1, "nickname": "mine"},
        }
        engine = StatefulHTTPEngine(store)
        module = _write_module(engine)
        identifier = ObjectIdentifier(
            value="1", type="sequential",
            endpoint="https://api.example.com/users/1",
            parameter_name="user_id", location="path",
        )
        findings = await module._test_write_bola(identifier, "2", [_user()])
        assert findings == []

    @pytest.mark.asyncio
    async def test_exception_path_handled(self):
        client = _mock_client()
        client.request.side_effect = RuntimeError("boom")
        module = _write_module(client)
        identifier = ObjectIdentifier(
            value="1", type="sequential",
            endpoint="https://api.example.com/users/1",
            parameter_name="user_id", location="path",
        )
        findings = await module._test_write_bola(identifier, "2", [_user()])
        assert findings == []


# ---------------------------------------------------------------------------
# Chained state manipulation branches
# ---------------------------------------------------------------------------


class TestChainedBranches:
    @pytest.mark.asyncio
    async def test_skipped_when_destructive_not_allowed(self):
        client = _mock_client()
        module = _module(client)
        identifier = ObjectIdentifier(
            value="1", type="sequential",
            endpoint="https://api.example.com/users/1",
            parameter_name="user_id", location="path",
        )
        findings = await module._test_chained_state_manipulation(identifier, "2", [_user()])
        assert findings == []

    @pytest.mark.asyncio
    async def test_skipped_when_no_write_method(self):
        client = _mock_client()
        module = _write_module(client, destructive_methods=set())
        identifier = ObjectIdentifier(
            value="1", type="sequential",
            endpoint="https://api.example.com/users/1",
            parameter_name="user_id", location="path",
        )
        findings = await module._test_chained_state_manipulation(identifier, "2", [_user()])
        assert findings == []

    @pytest.mark.asyncio
    async def test_exception_path_handled(self):
        client = _mock_client()
        client.request.side_effect = RuntimeError("boom")
        module = _write_module(client)
        identifier = ObjectIdentifier(
            value="1", type="sequential",
            endpoint="https://api.example.com/users/1",
            parameter_name="user_id", location="path",
        )
        findings = await module._test_chained_state_manipulation(identifier, "2", [_user()])
        assert findings == []


# ---------------------------------------------------------------------------
# Composite BOLA branches
# ---------------------------------------------------------------------------


class TestCompositeBolaBranches:
    @pytest.mark.asyncio
    async def test_empty_composites(self):
        module = _module()
        assert await module._test_composite_bola([]) == []

    @pytest.mark.asyncio
    async def test_single_composite_too_few_slots(self):
        module = _module()
        comp = CompositeIdentifier(
            endpoint="https://api.example.com/users/1",
            slots=[CompositeIdentifierSlot("1", "sequential", "id", 2, "parent")],
        )
        assert await module._test_single_composite(comp, _user()) == []

    @pytest.mark.asyncio
    async def test_non_enumerable_child_slot(self):
        # Child slot is a GUID -> not enumerable -> skipped.
        store = {
            "https://api.example.com/tenants/10/projects/"
            "f47ac10b-58cc-4372-a567-0e02b2c3d479": {"id": "x", "owner_id": 1},
        }
        engine = StatefulHTTPEngine(store)
        module = _module(engine)
        comp = module._extract_composite_from_path(
            "https://api.example.com/tenants/10/projects/"
            "f47ac10b-58cc-4372-a567-0e02b2c3d479"
        )
        findings = await module._test_single_composite(comp, _user())
        assert findings == []

    @pytest.mark.asyncio
    async def test_composite_exception_handled(self):
        client = _mock_client()
        client.request.side_effect = RuntimeError("boom")
        module = _module(client)
        comp = module._extract_composite_from_path(
            "https://api.example.com/tenants/10/projects/5"
        )
        findings = await module._test_composite_bola([comp])
        assert findings == []


# ---------------------------------------------------------------------------
# Harvesting + ID leakage
# ---------------------------------------------------------------------------


class TestHarvestAndLeakage:
    @pytest.mark.asyncio
    async def test_harvest_identifiers_collects_ids(self):
        store = {
            "https://api.example.com/users": {"user_id": 7, "account_id": 9},
        }
        engine = StatefulHTTPEngine(store)
        module = _module(engine)
        harvested = await module._harvest_identifiers([MockEndpoint(
            "https://api.example.com/users"
        )])
        assert "7" in harvested

    @pytest.mark.asyncio
    async def test_harvest_identifiers_handles_error(self):
        client = _mock_client()
        client.request.side_effect = RuntimeError("boom")
        module = _module(client)
        harvested = await module._harvest_identifiers([MockEndpoint("https://x/users")])
        assert harvested == set()

    @pytest.mark.asyncio
    async def test_id_leakage_empty_inputs(self):
        module = _module()
        assert await module._test_id_leakage(set(), []) == []
        identifier = ObjectIdentifier(
            value="1", type="sequential",
            endpoint="https://api.example.com/users/1",
            parameter_name="user_id", location="path",
        )
        assert await module._test_id_leakage(set(), [identifier]) == []

    @pytest.mark.asyncio
    async def test_id_leakage_authenticated_lower_privilege(self):
        # A user accessing a foreign harvested object -> leakage finding.
        store = {
            # user1 owns object 1
            "https://api.example.com/users/1": {"id": 1, "owner_id": 1},
            # foreign object 2
            "https://api.example.com/users/2": {"id": 2, "owner_id": 999},
        }
        engine = StatefulHTTPEngine(store)
        module = _module(engine, contexts=[_user("u1", privilege_level=1)])
        identifier = ObjectIdentifier(
            value="1", type="sequential",
            endpoint="https://api.example.com/users/1",
            parameter_name="user_id", location="path",
        )
        findings = await module._test_id_leakage({"2"}, [identifier])
        assert len(findings) == 1
        assert findings[0].category == "BOLA_ID_LEAKAGE"

    @pytest.mark.asyncio
    async def test_id_leakage_skips_own_object(self):
        # Harvested id equals the endpoint's own value -> skipped.
        store = {
            "https://api.example.com/users/1": {"id": 1, "owner_id": 1},
        }
        engine = StatefulHTTPEngine(store)
        module = _module(engine, contexts=[_user("u1", privilege_level=1)])
        identifier = ObjectIdentifier(
            value="1", type="sequential",
            endpoint="https://api.example.com/users/1",
            parameter_name="user_id", location="path",
        )
        findings = await module._test_id_leakage({"1"}, [identifier])
        assert findings == []

    @pytest.mark.asyncio
    async def test_id_leakage_exception_handled(self):
        client = _mock_client()
        client.request.side_effect = RuntimeError("boom")
        module = _module(client, contexts=[_user("u1", privilege_level=1)])
        identifier = ObjectIdentifier(
            value="1", type="sequential",
            endpoint="https://api.example.com/users/1",
            parameter_name="user_id", location="path",
        )
        findings = await module._test_id_leakage({"2"}, [identifier])
        assert findings == []


# ---------------------------------------------------------------------------
# Discovery / anonymous / enumeration branches
# ---------------------------------------------------------------------------


class TestDiscoveryAndEnumeration:
    @pytest.mark.asyncio
    async def test_discover_handles_request_error(self):
        client = _mock_client()
        client.request.side_effect = RuntimeError("boom")
        module = _module(client)
        identifiers = await module._discover_object_identifiers(
            [MockEndpoint("https://api.example.com/users/1")]
        )
        # Path ids are still extracted even when the probe request fails.
        assert any(i.location == "path" for i in identifiers)

    @pytest.mark.asyncio
    async def test_discover_skips_invalid_identifier_type(self, monkeypatch):
        module = _module()
        monkeypatch.setattr(module, "_extract_ids_from_path", lambda url: ["not-an-identifier"])
        module.http_client.request = AsyncMock(
            return_value=_response(200, "https://api.example.com/users/1", {})
        )
        identifiers = await module._discover_object_identifiers(
            [MockEndpoint("https://api.example.com/users/1")]
        )
        assert all(isinstance(i, ObjectIdentifier) for i in identifiers)

    @pytest.mark.asyncio
    async def test_anonymous_skips_invalid_identifier(self):
        module = _module()
        findings = await module._test_anonymous_access(["not-an-identifier"])
        assert findings == []

    @pytest.mark.asyncio
    async def test_anonymous_reraises_on_probe_failure(self):
        client = _mock_client()
        client.request.side_effect = RuntimeError("boom")
        module = _module(client)
        identifier = ObjectIdentifier(
            value="1", type="sequential",
            endpoint="https://api.example.com/users/1",
            parameter_name="user_id", location="path",
        )
        with pytest.raises(RuntimeError):
            await module._test_anonymous_access([identifier])

    @pytest.mark.asyncio
    async def test_id_enumeration_routes_guid(self):
        module = _module()
        identifier = ObjectIdentifier(
            value="f47ac10b-58cc-4372-a567-0e02b2c3d479", type="guid",
            endpoint="https://api.example.com/users/f47ac10b-58cc-4372-a567-0e02b2c3d479",
            parameter_name="user_id", location="path",
        )
        findings = await module._test_id_enumeration([identifier])
        assert findings == []

    @pytest.mark.asyncio
    async def test_sequential_enumeration_exception_handled(self):
        client = _mock_client()
        client.request.side_effect = RuntimeError("boom")
        module = _module(client)
        identifier = ObjectIdentifier(
            value="100", type="sequential",
            endpoint="https://api.example.com/users/100",
            parameter_name="user_id", location="path",
        )
        findings = await module._test_sequential_enumeration([identifier])
        assert findings == []

    @pytest.mark.asyncio
    async def test_object_access_validation_exception_handled(self):
        client = _mock_client()
        client.request.side_effect = RuntimeError("boom")
        module = _module(client)
        identifier = ObjectIdentifier(
            value="1", type="sequential",
            endpoint="https://api.example.com/users/1",
            parameter_name="user_id", location="path",
        )
        findings = await module._test_object_access_validation([identifier])
        assert findings == []

    @pytest.mark.asyncio
    async def test_horizontal_escalation_exception_handled(self):
        client = _mock_client()
        client.request.side_effect = RuntimeError("boom")
        module = _module(client, contexts=[
            _user("u1", privilege_level=1), _user("u2", privilege_level=1)
        ])
        identifier = ObjectIdentifier(
            value="1", type="sequential",
            endpoint="https://api.example.com/users/1",
            parameter_name="user_id", location="path",
        )
        findings = await module._test_horizontal_privilege_escalation([identifier])
        assert findings == []


# ---------------------------------------------------------------------------
# execute_tests orchestration
# ---------------------------------------------------------------------------


class TestExecuteTestsOrchestration:
    @pytest.mark.asyncio
    async def test_safe_mode_and_no_identifiers(self):
        client = _mock_client()
        module = _module(client, safe_mode=True)
        findings = await module.execute_tests([])
        assert findings == []

    @pytest.mark.asyncio
    async def test_full_run_with_composite_and_id_leakage(self):
        store = {
            "https://api.example.com/users/1": {"id": 1, "owner_id": 1},
            "https://api.example.com/tenants/1/projects/2": {"id": 2, "owner_id": 1},
        }
        engine = StatefulHTTPEngine(store)
        module = _module(
            engine,
            contexts=[_user("u1", privilege_level=1), _user("u2", privilege_level=1)],
            enable_composite=True,
            enable_id_leakage=True,
        )
        endpoints = [
            MockEndpoint("https://api.example.com/users/1"),
            MockEndpoint("https://api.example.com/tenants/1/projects/2"),
        ]
        findings = await module.execute_tests(endpoints)
        assert isinstance(findings, list)

    @pytest.mark.asyncio
    async def test_anonymous_failure_propagates(self, monkeypatch):
        module = _module()
        monkeypatch.setattr(
            module, "_discover_object_identifiers",
            AsyncMock(return_value=[ObjectIdentifier(
                value="1", type="sequential",
                endpoint="https://api.example.com/users/1",
                parameter_name="user_id", location="path",
            )]),
        )
        monkeypatch.setattr(
            module, "_test_anonymous_access", AsyncMock(side_effect=RuntimeError("boom"))
        )
        with pytest.raises(RuntimeError):
            await module.execute_tests([MockEndpoint("https://api.example.com/users/1")])

    @pytest.mark.asyncio
    async def test_non_fatal_step_failures_are_swallowed(self, monkeypatch):
        module = _module()
        identifier = ObjectIdentifier(
            value="1", type="sequential",
            endpoint="https://api.example.com/users/1",
            parameter_name="user_id", location="path",
        )
        monkeypatch.setattr(
            module, "_discover_object_identifiers", AsyncMock(return_value=[identifier])
        )
        monkeypatch.setattr(module, "_test_anonymous_access", AsyncMock(return_value=[]))
        monkeypatch.setattr(
            module, "_test_horizontal_privilege_escalation",
            AsyncMock(side_effect=RuntimeError("h")),
        )
        monkeypatch.setattr(
            module, "_test_object_access_validation", AsyncMock(side_effect=RuntimeError("v")),
        )
        monkeypatch.setattr(
            module, "_test_id_enumeration", AsyncMock(side_effect=RuntimeError("e")),
        )
        monkeypatch.setattr(
            module, "_run_unauthorized_assertions", AsyncMock(return_value=[]),
        )
        findings = await module.execute_tests([MockEndpoint("https://api.example.com/users/1")])
        assert findings == []

    @pytest.mark.asyncio
    async def test_composite_step_failure_swallowed(self, monkeypatch):
        module = _module(enable_composite=True)
        identifier = ObjectIdentifier(
            value="1", type="sequential",
            endpoint="https://api.example.com/users/1",
            parameter_name="user_id", location="path",
        )
        monkeypatch.setattr(
            module, "_discover_object_identifiers", AsyncMock(return_value=[identifier])
        )
        monkeypatch.setattr(module, "_test_anonymous_access", AsyncMock(return_value=[]))
        monkeypatch.setattr(
            module, "_test_horizontal_privilege_escalation", AsyncMock(return_value=[])
        )
        monkeypatch.setattr(
            module, "_test_object_access_validation", AsyncMock(return_value=[])
        )
        monkeypatch.setattr(module, "_test_id_enumeration", AsyncMock(return_value=[]))
        monkeypatch.setattr(
            module, "_discover_composite_identifiers",
            Mock(side_effect=RuntimeError("composite boom")),
        )
        monkeypatch.setattr(module, "_run_unauthorized_assertions", AsyncMock(return_value=[]))
        findings = await module.execute_tests([MockEndpoint("https://api.example.com/users/1")])
        assert findings == []

    @pytest.mark.asyncio
    async def test_id_leakage_step_failure_swallowed(self, monkeypatch):
        module = _module(enable_id_leakage=True)
        identifier = ObjectIdentifier(
            value="1", type="sequential",
            endpoint="https://api.example.com/users/1",
            parameter_name="user_id", location="path",
        )
        monkeypatch.setattr(
            module, "_discover_object_identifiers", AsyncMock(return_value=[identifier])
        )
        monkeypatch.setattr(module, "_test_anonymous_access", AsyncMock(return_value=[]))
        monkeypatch.setattr(
            module, "_test_horizontal_privilege_escalation", AsyncMock(return_value=[])
        )
        monkeypatch.setattr(
            module, "_test_object_access_validation", AsyncMock(return_value=[])
        )
        monkeypatch.setattr(module, "_test_id_enumeration", AsyncMock(return_value=[]))
        monkeypatch.setattr(
            module, "_harvest_identifiers", AsyncMock(side_effect=RuntimeError("harvest boom"))
        )
        monkeypatch.setattr(module, "_run_unauthorized_assertions", AsyncMock(return_value=[]))
        findings = await module.execute_tests([MockEndpoint("https://api.example.com/users/1")])
        assert findings == []

    @pytest.mark.asyncio
    async def test_unauthorized_assertion_failure_swallowed(self, monkeypatch):
        module = _module()
        identifier = ObjectIdentifier(
            value="1", type="sequential",
            endpoint="https://api.example.com/users/1",
            parameter_name="user_id", location="path",
        )
        monkeypatch.setattr(
            module, "_discover_object_identifiers", AsyncMock(return_value=[identifier])
        )
        monkeypatch.setattr(module, "_test_anonymous_access", AsyncMock(return_value=[]))
        monkeypatch.setattr(
            module, "_test_horizontal_privilege_escalation", AsyncMock(return_value=[])
        )
        monkeypatch.setattr(
            module, "_test_object_access_validation", AsyncMock(return_value=[])
        )
        monkeypatch.setattr(module, "_test_id_enumeration", AsyncMock(return_value=[]))
        monkeypatch.setattr(
            module, "_run_unauthorized_assertions",
            AsyncMock(side_effect=RuntimeError("assert boom")),
        )
        findings = await module.execute_tests([MockEndpoint("https://api.example.com/users/1")])
        assert findings == []


if __name__ == "__main__":
    pytest.main([__file__])
