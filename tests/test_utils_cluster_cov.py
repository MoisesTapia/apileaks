"""
Coverage-focused unit tests for the UTILS cluster.

Tests ONLY (no source/config changes). Each section targets the uncovered
branches, error paths, and edge cases of a single utils module so that the
combined suite reaches >=92% line coverage for every module below:

    utils/update_check.py       utils/spec_import.py
    utils/payload_generator.py  utils/http_client.py
    utils/response_analyzer.py  utils/authz_baseline.py
    utils/typed_payload.py      utils/discovery_progress.py
    utils/import_sources.py     utils/baseline.py
    utils/url_normalize.py      utils/graphql_probe.py

Network (httpx / urllib) and the filesystem are mocked; no real I/O is done.
"""

from __future__ import annotations

import json
import re
import time
import urllib.error
from datetime import timedelta
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock, patch

import httpx
import pytest

from core.config import AuthContext, AuthType, RateLimitConfig, Severity
from utils import graphql_probe as gp
from utils import import_sources as isrc
from utils import spec_import as si
from utils import typed_payload as tp
from utils import update_check as uc
from utils.authz_baseline import (
    NegativeControlBaseline,
    NegativeControlMixin,
    extract_identifying_fields,
    responses_equivalent,
    responses_identify_same_object,
)
from utils.baseline import BaselineComparator, FindingKey
from utils.discovery_progress import DiscoveryProgress
from utils.findings import Finding
from utils.http_client import (
    HTTPRequestEngine,
    PerformanceMetrics,
    RateLimiter,
    Request,
    RetryConfig,
    UserAgentRotator,
    _ResolveOverrideTransport,
    parse_resolve,
)
from utils.http_client import Response as HttpResponse
from utils.import_sources import BurpXmlImporter, HarImporter, ImportSourceError
from utils.payload_generator import (
    EncodingType,
    ObfuscationType,
    PayloadGenerationConfig,
    PayloadGenerator,
    VulnerabilityType,
)
from utils.response_analyzer import RequestContext, ResponseAnalyzer
from utils.spec_import import (
    SpecImportError,
    SpecOperation,
    SpecParameter,
    SpecSchema,
    import_openapi,
    import_postman,
    load_spec,
    merge_candidates,
    normalize_candidate_path,
)
from utils.url_normalize import normalize_url

# ===========================================================================
# utils/update_check.py
# ===========================================================================


class _FakeUrlopen:
    """Minimal context-manager stand-in for urllib.request.urlopen's return."""

    def __init__(self, payload: bytes):
        self._payload = payload

    def read(self):
        return self._payload

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def test_update_check_disabled_env(monkeypatch):
    monkeypatch.delenv("APILEAKS_NO_UPDATE_CHECK", raising=False)
    assert uc.update_check_disabled() is False
    monkeypatch.setenv("APILEAKS_NO_UPDATE_CHECK", "1")
    assert uc.update_check_disabled() is True


def test_version_tuple_variants():
    assert uc._version_tuple("v2.0.0") == (2, 0, 0)
    assert uc._version_tuple("2.0.0-rc1") == (2, 0, 0)
    assert uc._version_tuple("2.1.0+build5") == (2, 1, 0)
    # Non-numeric parts map to 0.
    assert uc._version_tuple("1.x.3") == (1, 0, 3)
    # Empty collapses to (0,).
    assert uc._version_tuple("") == (0,)
    assert uc._version_tuple("v3.0.0") > uc._version_tuple("2.9.9")


def test_cache_read_write_roundtrip(monkeypatch, tmp_path):
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path))
    # Nothing cached yet -> None.
    assert uc._read_cache(uc._CACHE_TTL_SECONDS) is None
    uc._write_cache("v4.5.6")
    assert uc._cache_file().exists()
    assert uc._read_cache(uc._CACHE_TTL_SECONDS) == "v4.5.6"


def test_cache_stale_and_corrupt(monkeypatch, tmp_path):
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path))
    path = uc._cache_file()
    path.parent.mkdir(parents=True, exist_ok=True)
    # Stale entry (checked_at far in the past).
    path.write_text(json.dumps({"checked_at": 0.0, "tag": "v1.0.0"}))
    assert uc._read_cache(uc._CACHE_TTL_SECONDS) is None
    # Fresh but no tag -> None.
    path.write_text(json.dumps({"checked_at": time.time()}))
    assert uc._read_cache(uc._CACHE_TTL_SECONDS) is None
    # Corrupt JSON -> None (swallowed).
    path.write_text("{not json")
    assert uc._read_cache(uc._CACHE_TTL_SECONDS) is None


def test_fetch_latest_tag_success(monkeypatch):
    fake = _FakeUrlopen(json.dumps({"tag_name": "v9.9.9"}).encode())
    monkeypatch.setattr(uc.urllib.request, "urlopen", Mock(return_value=fake))
    assert uc._fetch_latest_tag(1.0) == "v9.9.9"


def test_fetch_latest_tag_missing_tag(monkeypatch):
    fake = _FakeUrlopen(json.dumps({"something": "else"}).encode())
    monkeypatch.setattr(uc.urllib.request, "urlopen", Mock(return_value=fake))
    assert uc._fetch_latest_tag(1.0) is None


def test_fetch_latest_tag_network_error_returns_none(monkeypatch):
    monkeypatch.setattr(
        uc.urllib.request,
        "urlopen",
        Mock(side_effect=urllib.error.URLError("boom")),
    )
    assert uc._fetch_latest_tag(1.0) is None


def test_check_for_update_disabled(monkeypatch):
    monkeypatch.setenv("APILEAKS_NO_UPDATE_CHECK", "yes")
    assert uc.check_for_update() is None


def test_check_for_update_from_cache(monkeypatch, tmp_path):
    monkeypatch.delenv("APILEAKS_NO_UPDATE_CHECK", raising=False)
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path))
    uc._write_cache("v3.0.0")
    # Network must NOT be used when the cache is fresh.
    sentinel = Mock(side_effect=AssertionError("network should not be hit"))
    monkeypatch.setattr(uc.urllib.request, "urlopen", sentinel)
    info = uc.check_for_update(current="2.0.0")
    assert info is not None
    assert info.latest == "3.0.0"
    assert info.is_newer is True


def test_check_for_update_force_fetches_and_writes_cache(monkeypatch, tmp_path):
    monkeypatch.delenv("APILEAKS_NO_UPDATE_CHECK", raising=False)
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path))
    fake = _FakeUrlopen(json.dumps({"tag_name": "v5.0.0"}).encode())
    monkeypatch.setattr(uc.urllib.request, "urlopen", Mock(return_value=fake))
    info = uc.check_for_update(current="2.0.0", force=True)
    assert info is not None and info.latest == "5.0.0" and info.is_newer
    # Cache written as a side effect of the fetch.
    assert uc._read_cache(uc._CACHE_TTL_SECONDS) == "v5.0.0"


def test_check_for_update_not_newer(monkeypatch, tmp_path):
    monkeypatch.delenv("APILEAKS_NO_UPDATE_CHECK", raising=False)
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path))
    fake = _FakeUrlopen(json.dumps({"tag_name": "v1.0.0"}).encode())
    monkeypatch.setattr(uc.urllib.request, "urlopen", Mock(return_value=fake))
    info = uc.check_for_update(current="2.0.0", force=True, use_cache=False)
    assert info is not None and info.is_newer is False


def test_check_for_update_network_none(monkeypatch, tmp_path):
    monkeypatch.delenv("APILEAKS_NO_UPDATE_CHECK", raising=False)
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path))
    monkeypatch.setattr(
        uc.urllib.request, "urlopen", Mock(side_effect=urllib.error.URLError("x"))
    )
    assert uc.check_for_update(current="2.0.0", use_cache=False) is None


def test_update_notice():
    assert uc.update_notice(None) is None
    not_newer = uc.UpdateInfo(current="2.0.0", latest="2.0.0", is_newer=False, url="u")
    assert uc.update_notice(not_newer) is None
    newer = uc.UpdateInfo(current="2.0.0", latest="3.0.0", is_newer=True, url="https://x")
    notice = uc.update_notice(newer)
    assert notice is not None and "3.0.0" in notice and "https://x" in notice


# ===========================================================================
# utils/url_normalize.py
# ===========================================================================


def test_url_normalize_empty_netloc_and_relative_segments():
    # Relative URL -> empty netloc branch; dot-segments collapse.
    assert normalize_url("/a/./b/../c") == "/a/c"
    # Bare relative segment with no slash (final-append branch).
    assert normalize_url("abc") == "abc"
    # "." / ".." standalone segments collapse to empty.
    assert normalize_url(".") == ""
    assert normalize_url("..") == ""
    # Leading relative "../" and "./" prefixes (no leading slash) are stripped.
    assert normalize_url("../x") == "x"
    assert normalize_url("./x") == "x"


def test_url_normalize_userinfo_and_host_case():
    out = normalize_url("http://User:P%2fss@Example.COM/Path")
    # Host lower-cased, userinfo preserved (case-sensitive), %xx upper-cased.
    assert out.startswith("http://User:P%2Fss@example.com/")
    assert "/Path" in out


def test_url_normalize_default_and_explicit_ports():
    assert normalize_url("HTTP://Host.com:80/x") == "http://host.com/x"
    assert normalize_url("https://Host.com:443/x") == "https://host.com/x"
    assert normalize_url("http://host.com:8080/x/") == "http://host.com:8080/x"
    # Bare trailing colon (empty port) dropped.
    assert normalize_url("http://host.com:/x") == "http://host.com/x"


def test_url_normalize_ipv6():
    assert normalize_url("http://[::1]:8080/a/") == "http://[::1]:8080/a"
    assert normalize_url("http://[::1]:80/a") == "http://[::1]/a"


def test_url_normalize_malformed_bracket_netloc():
    # urlsplit rejects an unmatched '[' in a URL, so the malformed-bracket
    # branch is exercised directly on the netloc helper.
    from utils.url_normalize import _normalize_netloc

    assert _normalize_netloc("[::1", "http") == "[::1"
    # Empty netloc short-circuit.
    assert _normalize_netloc("", "http") == ""


def test_url_normalize_dot_segment_branches():
    assert normalize_url("http://h/../x") == "http://h/x"
    assert normalize_url("http://h/a/..") == "http://h/"
    assert normalize_url("http://h/a/.") == "http://h/a"
    assert normalize_url("http://h/./a") == "http://h/a"
    # Trailing slash policy: collapse-to-empty -> root.
    assert normalize_url("http://h///") == "http://h/"


def test_url_normalize_idempotent():
    for u in ["http://User@Host.COM:80/a/./b/../c/", "https://h/x%2fy?q=A%2fB#F"]:
        assert normalize_url(normalize_url(u)) == normalize_url(u)


# ===========================================================================
# utils/graphql_probe.py
# ===========================================================================


def test_graphql_response_body_extraction():
    # text attribute (str) preferred.
    assert gp._response_body(SimpleNamespace(text='{"data":1}')) == '{"data":1}'
    # content bytes fallback when text is absent.
    assert gp._response_body(SimpleNamespace(text=None, content=b'{"data":1}')) == '{"data":1}'
    # neither -> None.
    assert gp._response_body(SimpleNamespace(text=None, content=None)) is None


def test_is_graphql_response():
    assert gp.is_graphql_response(SimpleNamespace(text='{"data":{"x":1}}')) is True
    assert gp.is_graphql_response(SimpleNamespace(text='{"errors":[{"m":"x"}]}')) is True
    assert gp.is_graphql_response(SimpleNamespace(text='{"other":1}')) is False
    # Non-JSON / non-object bodies -> False.
    assert gp.is_graphql_response(SimpleNamespace(text="not json")) is False
    assert gp.is_graphql_response(SimpleNamespace(text="[1,2,3]")) is False
    assert gp.is_graphql_response(SimpleNamespace(text=None, content=None)) is False


def test_introspection_enabled():
    ok = SimpleNamespace(status_code=200, text='{"data":{"__schema":{"queryType":{"name":"Q"}}}}')
    assert gp.introspection_enabled(ok) is True
    # Non-200.
    assert gp.introspection_enabled(SimpleNamespace(status_code=403, text="{}")) is False
    # data not a dict.
    assert gp.introspection_enabled(SimpleNamespace(status_code=200, text='{"data":1}')) is False
    # empty __schema.
    empty = SimpleNamespace(status_code=200, text='{"data":{"__schema":{}}}')
    assert gp.introspection_enabled(empty) is False
    # non-JSON body.
    assert gp.introspection_enabled(SimpleNamespace(status_code=200, text="x")) is False


# ===========================================================================
# utils/discovery_progress.py
# ===========================================================================


def test_discovery_progress_disabled_is_noop():
    p = DiscoveryProgress(enabled=False, total=10)
    p.update(issued=1, elapsed=1.0)  # no-op
    p.stop()
    assert p.format_status(issued=0, elapsed=0.0)  # rate guard: elapsed 0


def test_discovery_progress_format_status_with_budget():
    p = DiscoveryProgress(enabled=False, total=100)
    status = p.format_status(issued=10, elapsed=2.0)
    assert "budget 10/100" in status and "remaining" in status and "ETA" in status


def test_discovery_progress_enabled_with_budget():
    p = DiscoveryProgress(enabled=True, total=10)
    with p:
        p.update(issued=3, elapsed=1.0)
        p.update(issued=6, elapsed=2.0)
    # Idempotent stop.
    p.stop()


def test_discovery_progress_enabled_unbounded():
    p = DiscoveryProgress(enabled=True, total=None)
    try:
        p.update(issued=4, elapsed=1.0)
        status = p.format_status(issued=4, elapsed=1.0)
        assert "budget" not in status and "ETA" not in status
    finally:
        p.stop()


# ===========================================================================
# utils/baseline.py
# ===========================================================================


def _mk_finding(category="BOLA", endpoint="/a", method="GET"):
    return Finding(
        id="1",
        scan_id="s",
        category=category,
        owasp_category="API1",
        severity=Severity.HIGH,
        endpoint=endpoint,
        method=method,
        status_code=200,
        response_size=0,
        response_time=0.0,
        evidence="e",
        recommendation="r",
    )


def test_baseline_load_missing_path():
    assert BaselineComparator().load("/nonexistent/path.json") == set()
    assert BaselineComparator().load("") == set()


def test_baseline_load_report_object(tmp_path):
    report = tmp_path / "baseline.json"
    report.write_text(
        json.dumps(
            {
                "findings": [
                    {"category": "BOLA", "endpoint": "/a", "method": "GET"},
                    {"category": "SSRF", "endpoint": "/b", "method": "POST"},
                    "not-a-dict",
                ]
            }
        )
    )
    keys = BaselineComparator().load(str(report))
    assert FindingKey("BOLA", "/a", "GET") in keys
    assert FindingKey("SSRF", "/b", "POST") in keys
    assert len(keys) == 2


def test_baseline_load_bare_list(tmp_path):
    report = tmp_path / "list.json"
    report.write_text(json.dumps([{"category": "C", "endpoint": "/x", "method": "GET"}]))
    keys = BaselineComparator().load(str(report))
    assert FindingKey("C", "/x", "GET") in keys


def test_baseline_load_unparseable(tmp_path):
    bad = tmp_path / "bad.json"
    bad.write_text("{not valid")
    assert BaselineComparator().load(str(bad)) == set()


def test_baseline_extract_findings_variants():
    assert BaselineComparator._extract_findings({"findings": "nope"}) == []
    assert BaselineComparator._extract_findings([1, 2]) == [1, 2]
    assert BaselineComparator._extract_findings(42) == []


def test_baseline_classify_partitions():
    comp = BaselineComparator()
    baseline = {FindingKey("BOLA", "/a", "GET")}
    findings = [_mk_finding(), _mk_finding(category="NEW", endpoint="/z")]
    new, known = comp.classify(findings, baseline)
    assert len(known) == 1 and len(new) == 1
    assert len(new) + len(known) == len(findings)


# ===========================================================================
# utils/typed_payload.py
# ===========================================================================


def test_typed_payload_required_without_property_node():
    schema = {"required": ["must"], "properties": {"opt": {"type": "string"}}}
    op = SpecOperation(path="/x", method="POST", request_body_schema=schema)
    body = tp.build_typed_payload(op)
    assert "must" in body and "opt" in body


def test_typed_payload_no_body_with_overrides():
    op = SpecOperation(path="/x", method="POST", request_body_schema=None)
    assert tp.build_typed_payload(op, overrides={"is_admin": True}) == {"is_admin": True}


def test_typed_payload_type_variants():
    schema = {
        "properties": {
            "arr": {"type": "array", "items": {"type": "integer"}},
            "obj": {"type": "object"},
            "weird": {"type": "mystery"},
            "num": {"type": "number"},
            "flag": {"type": "boolean"},
        }
    }
    op = SpecOperation(path="/x", method="POST", request_body_schema=schema)
    body = tp.build_typed_payload(op)
    assert body["arr"] == [1]
    assert body["obj"] == {}
    assert body["weird"] == "x"  # unknown type -> string default
    assert body["num"] == 1.0
    assert body["flag"] is True


def test_typed_payload_enum_and_example():
    schema = {
        "properties": {
            "status": {"type": "string", "enum": ["active", "closed"]},
            "name": {"type": "string", "example": "alice"},
            "ex2": {"type": "string", "examples": ["first", "second"]},
        }
    }
    op = SpecOperation(path="/x", method="POST", request_body_schema=schema)
    body = tp.build_typed_payload(op)
    assert body["status"] == "active"
    assert body["name"] == "alice"
    assert body["ex2"] == "first"


def test_typed_params_from_parameters():
    params = [
        SpecParameter(name="q", location="query", type="integer"),
        SpecParameter(name="X-Tok", location="header", type="string", example="hdr"),
        SpecParameter(name="id", location="path", type="string"),  # excluded
    ]
    op = SpecOperation(path="/x", method="GET", parameters=params)
    grouped = tp.build_typed_params(op)
    assert grouped["query"]["q"] == 1
    assert grouped["header"]["X-Tok"] == "hdr"
    assert "id" not in grouped["query"] and "id" not in grouped["header"]


def test_apply_actor_profile():
    # No auth context -> unchanged.
    assert tp.apply_actor_profile(None, "/e", query={"a": 1}, body=None) == ({"a": 1}, None)
    # Auth context without a profile -> unchanged.
    assert tp.apply_actor_profile(SimpleNamespace(actor_profile=None), "/e", query={"a": 1}) == (
        {"a": 1},
        None,
    )
    # Profile overlays query + body for the matching endpoint.
    profile = SimpleNamespace(query={"/e": {"tenant": "t1"}}, body={"/e": {"role": "admin"}})
    ctx = SimpleNamespace(actor_profile=profile)
    q, b = tp.apply_actor_profile(ctx, "/e", query={"a": 1}, body={"x": 0})
    assert q == {"a": 1, "tenant": "t1"} and b == {"x": 0, "role": "admin"}
    # Endpoint not in profile -> base preserved (including None body).
    q2, b2 = tp.apply_actor_profile(ctx, "/other", query=None, body=None)
    assert q2 is None and b2 is None


# ===========================================================================
# utils/import_sources.py
# ===========================================================================


def test_detect_url_like_fields_and_parse_json():
    assert isrc._detect_url_like_fields(None) == []
    assert isrc._detect_url_like_fields("notadict") == []
    nested = {"config": {"webhook": "http://x"}, "list": [{"callback": "y"}]}
    found = isrc._detect_url_like_fields(nested)
    assert "webhook" in found and "callback" in found
    # Value-based detection: a non-URL field name whose value is an http(s) URL.
    assert isrc._is_url_like_field("data", "https://evil.example") is True
    assert isrc._is_url_like_field("data", "plain-text") is False
    assert isrc._parse_json_body(None) is None
    assert isrc._parse_json_body("not json") is None
    assert isrc._parse_json_body('{"a":1}') == {"a": 1}


def test_burp_importer_file_not_found():
    with pytest.raises(ImportSourceError):
        BurpXmlImporter("/nonexistent/burp.xml").parse()


def test_burp_importer_invalid_xml(tmp_path):
    f = tmp_path / "b.xml"
    f.write_text("<<<not xml")
    with pytest.raises(ImportSourceError):
        BurpXmlImporter(str(f)).parse()


def test_burp_importer_plain_and_malformed_items(tmp_path):
    import base64

    raw = (
        "POST /api/v1/fetch HTTP/1.1\r\n"
        "Host: example.com\r\n"
        "Content-Type: application/json\r\n"
        "X-Forwarded-For: 1.1.1.1\r\n"
        "X-Forwarded-For: 2.2.2.2\r\n"
        "\r\n"
        '{"url": "http://internal/", "name": "x"}'
    )
    b64 = base64.b64encode(raw.encode()).decode()
    # A request with no header/body separator at all.
    no_sep = base64.b64encode(b"GET /nosep HTTP/1.1").decode()
    # A malformed request line (single token).
    bad_line = base64.b64encode(b"GARBAGE\r\n\r\n").decode()
    # An empty request (blank line first -> no header lines).
    empty_req = base64.b64encode(b"\r\n\r\nbody").decode()
    xml = f"""<items>
      <item><request base64="true">{b64}</request></item>
      <item><request>GET /plain HTTP/1.1\nHost: h\n\n</request></item>
      <item></item>
      <item><request base64="true">%%%notbase64%%%</request></item>
      <item><request base64="true">{no_sep}</request></item>
      <item><request base64="true">{bad_line}</request></item>
      <item><request base64="true">{empty_req}</request></item>
    </items>"""
    f = tmp_path / "burp.xml"
    f.write_text(xml)
    reqs = BurpXmlImporter(str(f)).parse()
    # Three well-formed items parse (b64 POST, plain GET, no-separator GET);
    # the empty, bad-base64, and malformed-request-line items are skipped.
    assert len(reqs) == 3
    first = reqs[0]
    assert first.method == "POST" and first.path == "/api/v1/fetch"
    assert "url" in first.url_like_fields
    # Repeated header combined with ", ".
    assert first.headers["X-Forwarded-For"] == "1.1.1.1, 2.2.2.2"


def test_burp_importer_flat_item_root(tmp_path):
    xml = (
        '<item><request>GET /solo HTTP/1.1\nHost: h\n\n</request></item>'
    )
    f = tmp_path / "flat.xml"
    f.write_text(xml)
    reqs = BurpXmlImporter(str(f)).parse()
    assert len(reqs) == 1 and reqs[0].path == "/solo"


def test_har_importer_errors(tmp_path):
    with pytest.raises(ImportSourceError):
        HarImporter("/nonexistent.har").parse()
    bad = tmp_path / "bad.har"
    bad.write_text("not json")
    with pytest.raises(ImportSourceError):
        HarImporter(str(bad)).parse()
    nolog = tmp_path / "nolog.har"
    nolog.write_text(json.dumps({"notlog": {}}))
    with pytest.raises(ImportSourceError):
        HarImporter(str(nolog)).parse()


def test_har_importer_entries(tmp_path):
    har = {
        "log": {
            "entries": [
                {
                    "request": {
                        "method": "post",
                        "url": "https://api.example.com/v1/send?x=1",
                        "headers": [
                            {"name": "Cookie", "value": "a=1"},
                            {"name": "Cookie", "value": "b=2"},
                            {"name": "nope"},
                        ],
                        "postData": {
                            "mimeType": "application/json",
                            "text": '{"webhook": "http://x", "n": 1}',
                        },
                    }
                },
                {
                    "request": {
                        "method": "GET",
                        "url": "https://api.example.com/plain",
                        "postData": {"text": '{"callback":"http://y"}'},
                    }
                },
                "not-a-dict-entry",
                {"no_request": True},
            ]
        }
    }
    f = tmp_path / "ok.har"
    f.write_text(json.dumps(har))
    reqs = HarImporter(str(f)).parse()
    assert len(reqs) == 2
    assert reqs[0].method == "POST" and reqs[0].path == "/v1/send?x=1"
    assert reqs[0].headers["Cookie"] == "a=1, b=2"
    assert "webhook" in reqs[0].url_like_fields
    # Empty mimeType falls back to a JSON parse attempt.
    assert reqs[1].body == {"callback": "http://y"}


def test_har_importer_empty_entries(tmp_path):
    f = tmp_path / "empty.har"
    f.write_text(json.dumps({"log": {"entries": []}}))
    assert HarImporter(str(f)).parse() == []


# ===========================================================================
# utils/payload_generator.py
# ===========================================================================


def test_payload_encoded_combinations():
    gen = PayloadGenerator()
    out = gen.generate_encoded_payloads(
        "a' b", [EncodingType.URL, EncodingType.BASE64, EncodingType.HTML]
    )
    assert "a' b" in out  # original included
    assert len(out) > 3  # includes combination encodings


def test_payload_all_encodings_apply():
    gen = PayloadGenerator()
    for enc in EncodingType:
        assert gen._apply_encoding("x y", enc)


def test_payload_obfuscation_techniques():
    gen = PayloadGenerator()
    out = gen.apply_obfuscation(
        "SELECT a FROM b WHERE c",
        [
            ObfuscationType.WHITESPACE_INSERTION,
            ObfuscationType.COMMENT_INSERTION,
            ObfuscationType.CONCATENATION,
            ObfuscationType.CASE_VARIATION,
            ObfuscationType.MUTATION,
        ],
    )
    assert len(out) >= 1


def test_payload_injection_payloads_with_templates():
    gen = PayloadGenerator()
    sql = gen.generate_injection_payloads(VulnerabilityType.SQL_INJECTION)
    assert sql
    # Unloaded type -> empty.
    assert gen.generate_injection_payloads(VulnerabilityType.LDAP_INJECTION) == []


def test_payload_framework_specific():
    gen = PayloadGenerator()
    assert gen.generate_framework_specific_payloads("flask", VulnerabilityType.SSTI)
    assert gen.generate_framework_specific_payloads("FastAPI", VulnerabilityType.XSS)
    assert gen.generate_framework_specific_payloads("unknown", VulnerabilityType.XSS) == []


def test_payload_expand_wordlist():
    out = PayloadGenerator().expand_wordlist(["admin"], prefixes=["x-"], suffixes=["-y"])
    assert "x-admin" in out and "admin-y" in out and "x-admin-y" in out


def test_payload_template_info():
    gen = PayloadGenerator()
    assert VulnerabilityType.SQL_INJECTION in gen.get_available_vulnerability_types()
    info = gen.get_template_info(VulnerabilityType.SQL_INJECTION)
    assert info and "payload_count" in info[0]
    # Unloaded type -> empty list.
    assert gen.get_template_info(VulnerabilityType.XPATH_INJECTION) == []


def test_payload_custom_templates(tmp_path):
    good = tmp_path / "custom.yaml"
    # Target a vulnerability type NOT present in the defaults so the
    # new-type registration branch is exercised.
    good.write_text(
        "name: Custom\n"
        "vulnerability_type: ldap_injection\n"
        "base_payloads:\n  - \"*)(uid=*\"\n"
        "variations: []\n"
        "encodings: [url]\n"
        "obfuscations: [mutation]\n"
        "description: d\n"
    )
    bad = tmp_path / "bad.yaml"
    bad.write_text("not: [valid, template]\n")
    cfg = PayloadGenerationConfig(custom_templates_dir=str(tmp_path))
    gen = PayloadGenerator(config=cfg)
    # The custom LDAP template registers a brand-new vulnerability type.
    assert VulnerabilityType.LDAP_INJECTION in gen.templates
    assert gen.templates[VulnerabilityType.LDAP_INJECTION]


def test_payload_custom_templates_absent_dir(tmp_path):
    cfg = PayloadGenerationConfig(custom_templates_dir=str(tmp_path / "missing"))
    gen = PayloadGenerator(config=cfg)  # dir does not exist -> early return
    assert gen.templates
    # Direct call with no configured dir -> early return.
    gen.config.custom_templates_dir = None
    gen._load_custom_templates()


# ===========================================================================
# utils/response_analyzer.py
# ===========================================================================


def _resp(status_code=200, text="", headers=None):
    return SimpleNamespace(status_code=status_code, text=text, headers=headers or {})


def test_response_analyzer_sensitive_data_masking():
    ra = ResponseAnalyzer()
    ctx = RequestContext(endpoint="/e", method="GET")
    body = (
        'api_key="abcdefghij1234567890XYZ" '
        "token=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abc123 "
    )
    findings = ra._detect_sensitive_data(body, ctx)
    cats = {f.category for f in findings}
    assert "SENSITIVE_DATA_EXPOSURE" in cats


def test_response_analyzer_directory_listing_and_mime():
    ra = ResponseAnalyzer()
    ctx = RequestContext(endpoint="/e", method="GET")
    info = ra._detect_information_disclosure(
        "<title>Index of /</title>", {"Server": "nginx/1.2"}, ctx
    )
    assert any(f.category == "DIRECTORY_LISTING" for f in info)
    ct = ra._analyze_content_type(
        {"Content-Type": "text/html"}, "<script>alert(1)</script>"
    )
    assert any(f.finding_type == "POTENTIAL_XSS_VECTOR" for f in ct)


def test_response_analyzer_security_issues():
    ra = ResponseAnalyzer()
    # Auth-bypass indicator at HTTP 200.
    r = _resp(200, "Welcome to the admin panel dashboard", {})
    findings = ra.detect_security_issues(r)
    assert any(f.finding_type == "POTENTIAL_AUTH_BYPASS" for f in findings)
    # SQL + command injection indicators.
    sql = ra._detect_injection_indicators("you have an sql syntax error near 'x'")
    assert any(f.finding_type == "SQL_INJECTION_INDICATOR" for f in sql)
    cmd = ra._detect_injection_indicators("bash: foo: command not found")
    assert any(f.finding_type == "COMMAND_INJECTION_INDICATOR" for f in cmd)


def test_response_analyzer_timing_patterns():
    ra = ResponseAnalyzer()
    # response_time attr, elapsed attr (timedelta), and neither (default 0.0).
    responses = [SimpleNamespace(response_time=0.1)]
    responses += [SimpleNamespace(elapsed=timedelta(seconds=0.2))]
    responses += [SimpleNamespace(other=1)]  # neither -> 0.0
    # Add a clear slow outlier to trigger an anomaly.
    responses += [SimpleNamespace(response_time=9.0)]
    result = ra.analyze_timing_patterns(responses)
    assert result.timing_anomalies  # the 9.0s response is flagged
    # Consistently slow (avg > 5s) -> potential attack flagged.
    slow = [SimpleNamespace(response_time=6.0) for _ in range(3)]
    slow_result = ra.analyze_timing_patterns(slow)
    assert slow_result.potential_timing_attacks


def test_response_analyzer_timing_empty():
    ra = ResponseAnalyzer()
    assert ra.analyze_timing_patterns([]).average_response_time == 0.0


def test_response_analyzer_classify_endpoint_status():
    from utils.response_analyzer import EndpointStatus

    ra = ResponseAnalyzer()
    assert ra.classify_endpoint_status(_resp(429, "")) == EndpointStatus.RATE_LIMITED
    assert ra.classify_endpoint_status(_resp(200, "rate limit hit text")) == EndpointStatus.RATE_LIMITED
    assert ra.classify_endpoint_status(_resp(204, "")) == EndpointStatus.VALID
    assert ra.classify_endpoint_status(_resp(302, "")) == EndpointStatus.REDIRECT
    # 401 with auth indicators, and 403 without -> both AUTH_REQUIRED.
    assert ra.classify_endpoint_status(_resp(401, "login required")) == EndpointStatus.AUTH_REQUIRED
    assert ra.classify_endpoint_status(_resp(403, "nope")) == EndpointStatus.AUTH_REQUIRED
    assert ra.classify_endpoint_status(_resp(404, "")) == EndpointStatus.NOT_FOUND
    assert ra.classify_endpoint_status(_resp(500, "")) == EndpointStatus.SERVER_ERROR
    assert ra.classify_endpoint_status(_resp(418, "")) == EndpointStatus.ERROR
    assert ra.classify_endpoint_status(_resp(100, "")) == EndpointStatus.ERROR


def test_response_analyzer_get_text_edges():
    ra = ResponseAnalyzer()
    # No text/content attributes -> str(response).
    assert ra._get_response_text(SimpleNamespace(x=1)) == str(SimpleNamespace(x=1))
    # content present but not decodable -> except branch returns "".
    assert ra._get_response_text(SimpleNamespace(content=12345)) == ""
    # content bytes decode path.
    assert ra._get_response_text(SimpleNamespace(content=b"hi")) == "hi"


def test_response_analyzer_exception_paths():
    ra = ResponseAnalyzer()
    ctx = RequestContext(endpoint="/e", method="GET")
    # headers is a list -> _analyze_security_headers raises -> outer except handled.
    bad = SimpleNamespace(status_code=200, text="x", headers=["not-a-dict"])
    assert ra.analyze_response(bad, ctx) == []
    # detect_security_issues swallows the same error class.
    assert ra.detect_security_issues(bad) == []


def test_response_analyzer_full_analyze():
    ra = ResponseAnalyzer()
    ctx = RequestContext(endpoint="/e", method="GET")
    r = _resp(200, "ok", {"Server": "nginx/1.0", "X-Powered-By": "PHP/8"})
    findings = ra.analyze_response(r, ctx)
    assert isinstance(findings, list)


# ===========================================================================
# utils/http_client.py
# ===========================================================================


def test_parse_resolve_valid_and_invalid():
    assert parse_resolve("example.com:1.2.3.4") == ("example.com", "1.2.3.4")
    with pytest.raises(ValueError):
        parse_resolve("no-colon")
    with pytest.raises(ValueError):
        parse_resolve("host:")  # empty ip
    with pytest.raises(ValueError):
        parse_resolve(":1.2.3.4")  # empty host


def test_user_agent_rotator_modes():
    with pytest.raises(ValueError):
        UserAgentRotator(mode="rotate")  # list required
    assert UserAgentRotator(mode="custom", custom_user_agent="UA").get_user_agent() == "UA"
    assert UserAgentRotator(mode="random").get_user_agent()
    rot = UserAgentRotator(mode="rotate", user_agent_list=["a", "b"])
    assert rot.get_user_agent() == "a"
    assert rot.get_user_agent() == "b"
    assert rot.get_user_agent() == "a"  # wraps around
    assert UserAgentRotator(mode="default").get_user_agent()


def test_performance_metrics_rates():
    pm = PerformanceMetrics()
    assert pm.success_rate == 0.0 and pm.average_response_time == 0.0
    pm.total_requests = 4
    pm.successful_requests = 2
    pm.total_response_time = 2.0
    assert pm.success_rate == 50.0
    assert pm.average_response_time == 0.5


@pytest.mark.asyncio
async def test_resolve_override_transport_rewrites_host():
    t = _ResolveOverrideTransport("target.local", "127.0.0.1")
    req = httpx.Request("GET", "http://target.local/path")
    sentinel = object()
    with patch.object(
        httpx.AsyncHTTPTransport, "handle_async_request", AsyncMock(return_value=sentinel)
    ):
        result = await t.handle_async_request(req)
    assert result is sentinel
    assert req.url.host == "127.0.0.1"
    assert req.headers["Host"] == "target.local"
    await t.aclose()


@pytest.mark.asyncio
async def test_rate_limiter_retry_after_numeric_and_bad():
    cfg = RateLimitConfig(requests_per_second=10, respect_retry_after=True)
    rl = RateLimiter(cfg)
    good = Response_factory(429, {"Retry-After": "3"})
    await rl.handle_rate_limit_response(good)
    assert rl.backoff_until > time.time()
    bad = Response_factory(429, {"Retry-After": "not-a-number"})
    await rl.handle_rate_limit_response(bad)  # ValueError swallowed


def test_rate_limiter_reset_restores_rps():
    cfg = RateLimitConfig(requests_per_second=10, adaptive=True)
    rl = RateLimiter(cfg)
    rl.consecutive_rate_limits = 3
    rl.current_rps = 2.0
    rl.reset_rate_limit_state()
    assert rl.consecutive_rate_limits == 0
    assert rl.current_rps > 2.0


def Response_factory(status, headers):
    from utils.http_client import Response

    return Response(
        status_code=status,
        headers=headers,
        content=b"",
        text="",
        url="http://t/x",
        elapsed=0.0,
        request_method="GET",
    )


def _mk_engine(**kwargs):
    rl = RateLimiter(RateLimitConfig(requests_per_second=1000, burst_size=100))
    return HTTPRequestEngine(rl, RetryConfig(max_attempts=2), **kwargs)


def _fake_httpx_response(status=200, text="{}", headers=None):
    m = Mock()
    m.status_code = status
    m.headers = headers or {}
    m.content = text.encode()
    m.text = text
    m.url = "http://example.com/x"
    return m


def _make_self_signed_pem(path):
    """Write a throwaway self-signed cert+key PEM so httpx can load_cert_chain."""
    import datetime as _dt

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "test.local")])
    now = _dt.datetime.now(_dt.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - _dt.timedelta(days=1))
        .not_valid_after(now + _dt.timedelta(days=1))
        .sign(key, hashes.SHA256())
    )
    pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption(),
    ) + cert.public_bytes(serialization.Encoding.PEM)
    path.write_bytes(pem)
    return str(path)


@pytest.mark.asyncio
async def test_engine_ensure_client_with_resolve_cert_proxy(tmp_path):
    cert_path = _make_self_signed_pem(tmp_path / "client.pem")
    engine = _mk_engine(
        resolve=("h.local", "127.0.0.1"),
        cert=cert_path,
        proxy="http://127.0.0.1:8080",
        ca_bundle=cert_path,
    )
    await engine._ensure_client()
    assert engine._client_initialized
    assert engine.client is not None
    await engine.close()


@pytest.mark.asyncio
async def test_engine_request_with_data_and_auth_contexts():
    engine = _mk_engine()
    engine._client_initialized = True
    named = AuthContext(name="svc", type=AuthType.API_KEY, token="k")
    engine.add_auth_context("svc", named)
    with patch.object(engine, "client") as client:
        client.request = AsyncMock(return_value=_fake_httpx_response(200, "ok"))
        resp = await engine.request(
            "POST", "http://example.com/x", data="raw-body", auth_context="svc"
        )
        assert resp.status_code == 200
        headers = client.request.call_args[1]["headers"]
        assert headers["X-API-Key"] == "k"
        assert client.request.call_args[1]["content"] == "raw-body"


@pytest.mark.asyncio
async def test_engine_request_current_context_and_json():
    engine = _mk_engine()
    engine._client_initialized = True
    engine.set_auth_context(AuthContext(name="u", type=AuthType.JWT, token="jwt-tok"))
    with patch.object(engine, "client") as client:
        client.request = AsyncMock(return_value=_fake_httpx_response(200, "ok"))
        await engine.request("POST", "http://example.com/x", json={"a": 1})
        assert client.request.call_args[1]["json"] == {"a": 1}
        assert client.request.call_args[1]["headers"]["Authorization"] == "Bearer jwt-tok"


@pytest.mark.asyncio
async def test_engine_request_timeout_exhausts_retries():
    engine = _mk_engine()
    engine.retry_config = RetryConfig(max_attempts=1, retry_on_timeout=True)
    engine._client_initialized = True
    with patch.object(engine, "client") as client:
        client.request = AsyncMock(side_effect=httpx.TimeoutException("to"))
        resp = await engine.request("GET", "http://example.com/x")
        assert resp.status_code == 0  # error response after exhausting retries
        assert engine.metrics.failed_requests == 1


@pytest.mark.asyncio
async def test_engine_timeout_no_retry_makes_single_attempt():
    """retry_on_timeout=False must stop after the first failure.

    Regression: the exception handler used to fall through without
    break/continue when retries were disabled, so the for-loop re-issued the
    request on every attempt and inflated total/failed metrics. With the fix a
    timing-out request is attempted exactly once and counted once.
    """
    engine = _mk_engine()
    engine.retry_config = RetryConfig(
        max_attempts=3, retry_on_timeout=False, backoff_factor=0.0
    )
    engine._client_initialized = True
    with patch.object(engine, "client") as client:
        client.request = AsyncMock(side_effect=httpx.TimeoutException("to"))
        resp = await engine.request("GET", "http://example.com/x")
        assert resp.status_code == 0
        assert client.request.call_count == 1  # no retries issued
        assert engine.metrics.total_requests == 1
        assert engine.metrics.failed_requests == 1
        assert engine.metrics.retried_requests == 0


@pytest.mark.asyncio
async def test_engine_request_retry_on_status():
    engine = _mk_engine()
    engine.retry_config = RetryConfig(max_attempts=2, retry_on_status=[503], backoff_factor=0.0)
    engine._client_initialized = True
    with patch.object(engine, "client") as client:
        client.request = AsyncMock(
            side_effect=[_fake_httpx_response(503), _fake_httpx_response(200)]
        )
        resp = await engine.request("GET", "http://example.com/x")
        assert resp.status_code == 200
        assert engine.metrics.retried_requests == 1


@pytest.mark.asyncio
async def test_engine_batch_request_handles_exceptions():
    engine = _mk_engine()
    engine._client_initialized = True
    reqs = [
        Request(method="GET", url="http://example.com/ok"),
        Request(method="GET", url="http://example.com/boom"),
    ]
    with patch.object(engine, "client") as client:
        client.request = AsyncMock(
            side_effect=[_fake_httpx_response(200, "ok"), RuntimeError("kaboom")]
        )
        results = await engine.batch_request(reqs)
    assert len(results) == 2
    assert results[0].status_code == 200
    assert results[1].status_code == 0  # exception -> error response


@pytest.mark.asyncio
async def test_engine_request_params_and_default_headers():
    engine = _mk_engine(default_headers={"X-Discovery": "1"})
    engine._client_initialized = True
    with patch.object(engine, "client") as client:
        client.request = AsyncMock(return_value=_fake_httpx_response(200, "ok"))
        await engine.request("GET", "http://example.com/x", params={"a": 1})
        call = client.request.call_args[1]
        assert call["params"] == {"a": 1}
        assert call["headers"]["X-Discovery"] == "1"


def test_engine_log_colored_all_status_classes():
    engine = _mk_engine()
    # Each status class exercises a distinct color/symbol branch.
    for code in (0, 200, 301, 404, 500, 600):
        engine._log_colored_request("GET", "http://x", code)
    # Known status codes map to a descriptive message.
    engine._log_colored_request("GET", "http://x", 429)
    # Code passes the allowlist filter but is then suppressed by the denylist.
    engine._log_colored_request("GET", "http://x", 404, [404], [404])


@pytest.mark.asyncio
async def test_engine_log_filters_and_health_check():
    engine = _mk_engine(status_code_filter=[200], hide_status_codes=[404])
    engine._client_initialized = True
    # Filtered-out code (skipped) and hidden code (skipped) exercise log guards.
    engine._log_colored_request("GET", "http://x", 301, [200], [404])
    engine._log_colored_request("GET", "http://x", 404, [200], [404])
    with patch.object(engine, "request", AsyncMock(return_value=Response_factory(200, {}))):
        assert await engine.health_check() is True
    with patch.object(engine, "request", AsyncMock(side_effect=RuntimeError("x"))):
        assert await engine.health_check() is False


@pytest.mark.asyncio
async def test_engine_context_manager_and_close():
    async with _mk_engine() as engine:
        assert engine._client_initialized
    assert engine._client_initialized is False


# ===========================================================================
# utils/authz_baseline.py
# ===========================================================================


def _httpresp(status=200, text="", content=None):
    return HttpResponse(
        status_code=status,
        headers={},
        content=content if content is not None else text.encode(),
        text=text,
        url="http://t/x",
        elapsed=0.01,
        request_method="GET",
    )


def test_extract_identifying_fields_variants():
    assert extract_identifying_fields(None) == {}
    assert extract_identifying_fields(_httpresp(text="")) == {}
    assert extract_identifying_fields(_httpresp(text="not json")) == {}
    # Top-level non-dict/non-list JSON -> {}.
    assert extract_identifying_fields(_httpresp(text="123")) == {}
    # Top-level list -> first object inspected.
    fields = extract_identifying_fields(_httpresp(text='[{"id":5,"email":"a@b"}]'))
    assert fields == {"id": 5, "email": "a@b"}
    # Nested / null / non-scalar values skipped.
    f2 = extract_identifying_fields(
        _httpresp(text='{"id":7,"owner_id":null,"nested":{},"arr":[]}')
    )
    assert f2 == {"id": 7}


def test_responses_identify_same_object():
    same = responses_identify_same_object(
        _httpresp(text='{"id":5}'), _httpresp(text='{"id":5}')
    )
    assert same == (True, "id", 5)
    # bool vs int are distinct (not same).
    diff = responses_identify_same_object(
        _httpresp(text='{"id":true}'), _httpresp(text='{"id":1}')
    )
    assert diff == (False, None, None)
    # One side has no fields.
    assert responses_identify_same_object(_httpresp(text="{}"), _httpresp(text='{"id":1}')) == (
        False,
        None,
        None,
    )


def test_responses_equivalent():
    baseline = NegativeControlBaseline(status_code=404, identifying_fields={})
    assert responses_equivalent(None, baseline) is True
    # Different status class -> not equivalent.
    assert responses_equivalent(_httpresp(status=200, text="{}"), baseline) is False
    base2 = NegativeControlBaseline(status_code=200, identifying_fields={"id": 1})
    # Candidate surfaces a field absent from the baseline -> not equivalent.
    assert responses_equivalent(_httpresp(status=200, text='{"email":"a@b"}'), base2) is False
    # Same field, different value -> not equivalent.
    assert responses_equivalent(_httpresp(status=200, text='{"id":2}'), base2) is False
    # Same field, same value -> equivalent.
    assert responses_equivalent(_httpresp(status=200, text='{"id":1}'), base2) is True


class _FakeAuthzClient:
    def __init__(self, handler):
        self._handler = handler
        self.current_auth_context = None

    def set_auth_context(self, ctx):
        self.current_auth_context = ctx

    async def request(self, method, url):
        return self._handler(method, url, self.current_auth_context)


class _AuthzHost(NegativeControlMixin):
    def __init__(self, client, auth_contexts=None):
        self.http_client = client
        self.auth_contexts = auth_contexts or []
        self.logger = Mock()


def _ctx(name, patterns=None):
    return SimpleNamespace(name=name, unauthorized_patterns=patterns)


@pytest.mark.asyncio
async def test_build_negative_control_discriminating_and_not():
    # Non-discriminating: invalid id returns success.
    client = _FakeAuthzClient(lambda m, u, c: _httpresp(200, '{"id":1}'))
    host = _AuthzHost(client)
    baseline = await host.build_negative_control("/users", auth_context=_ctx("john"))
    assert baseline.non_discriminating is True
    assert baseline.content_length > 0
    # Discriminating: invalid id returns 404 with a substitute.
    client2 = _FakeAuthzClient(lambda m, u, c: _httpresp(404, ""))
    host2 = _AuthzHost(client2)
    b2 = await host2.build_negative_control(
        "/users", substitute=lambda cid: f"/users/{cid}"
    )
    assert b2.non_discriminating is False


@pytest.mark.asyncio
async def test_evaluate_unauthorized_assertions_no_or_unmatched_patterns():
    client = _FakeAuthzClient(lambda m, u, c: _httpresp(200))
    host = _AuthzHost(client)
    # No patterns.
    assert await host._evaluate_unauthorized_assertions("/admin", _ctx("x", None)) == []
    # Patterns that do not match the endpoint.
    assert (
        await host._evaluate_unauthorized_assertions(
            "/admin", _ctx("x", [re.compile("/nope")])
        )
        == []
    )


@pytest.mark.asyncio
async def test_evaluate_non_discriminating_suppressed():
    client = _FakeAuthzClient(lambda m, u, c: _httpresp(200, '{"ok":1}'))
    host = _AuthzHost(client)
    out = await host._evaluate_unauthorized_assertions("/admin", _ctx("x", [re.compile("/admin")]))
    assert out == []


@pytest.mark.asyncio
async def test_evaluate_real_probe_raises():
    def handler(method, url, ctx):
        if "nonexistent" in url:
            return _httpresp(404, "")
        raise RuntimeError("network down")

    host = _AuthzHost(_FakeAuthzClient(handler))
    out = await host._evaluate_unauthorized_assertions("/admin", _ctx("x", [re.compile("/admin")]))
    assert out == []


@pytest.mark.asyncio
async def test_evaluate_access_denied():
    def handler(method, url, ctx):
        if "nonexistent" in url:
            return _httpresp(404, "")
        return _httpresp(403, "")

    host = _AuthzHost(_FakeAuthzClient(handler))
    out = await host._evaluate_unauthorized_assertions("/admin", _ctx("x", [re.compile("/admin")]))
    assert out == []


@pytest.mark.asyncio
async def test_evaluate_granted_single_context():
    def handler(method, url, ctx):
        if "nonexistent" in url:
            return _httpresp(404, "")
        return _httpresp(200, '{"id":42}')

    host = _AuthzHost(_FakeAuthzClient(handler))
    out = await host._evaluate_unauthorized_assertions("/admin", _ctx("x", [re.compile("/admin")]))
    assert len(out) == 1
    assert out[0].category == NegativeControlMixin.UNAUTHORIZED_ASSERTION_CATEGORY


@pytest.mark.asyncio
async def test_evaluate_granted_multi_context_corroborated():
    def handler(method, url, ctx):
        if "nonexistent" in url:
            return _httpresp(404, "")
        name = getattr(ctx, "name", None)
        if name == "admin":
            return _httpresp(403, "")  # other context denied
        return _httpresp(200, '{"id":42}')

    john = _ctx("john", [re.compile("/admin")])
    admin = _ctx("admin", None)
    host = _AuthzHost(_FakeAuthzClient(handler), auth_contexts=[john, admin])
    out = await host._evaluate_unauthorized_assertions("/admin", john)
    assert len(out) == 1
    assert "corroborated" in out[0].evidence


@pytest.mark.asyncio
async def test_evaluate_granted_multi_context_reachable_and_other_probe_error():
    def handler(method, url, ctx):
        if "nonexistent" in url:
            return _httpresp(404, "")
        if getattr(ctx, "name", None) == "broken":
            raise RuntimeError("other-context probe failed")
        return _httpresp(200, '{"id":42}')  # every usable context reaches it

    john = _ctx("john", [re.compile("/admin")])
    broken = _ctx("broken", None)  # its probe raises -> except/continue
    admin = _ctx("admin", None)
    host = _AuthzHost(_FakeAuthzClient(handler), auth_contexts=[john, broken, admin])
    out = await host._evaluate_unauthorized_assertions("/admin", john)
    assert len(out) == 1
    assert "reachable by multiple" in out[0].evidence


@pytest.mark.asyncio
async def test_run_unauthorized_assertions():
    # No patterns anywhere -> short-circuit.
    host = _AuthzHost(_FakeAuthzClient(lambda m, u, c: _httpresp(200)), auth_contexts=[_ctx("a")])
    assert await host._run_unauthorized_assertions(["/admin"]) == []

    def handler(method, url, ctx):
        if "nonexistent" in url:
            return _httpresp(404, "")
        return _httpresp(200, '{"id":42}')

    john = _ctx("john", [re.compile("/admin")])
    # A second context without patterns exercises the per-context skip branch.
    anon = _ctx("anon", None)
    host2 = _AuthzHost(_FakeAuthzClient(handler), auth_contexts=[anon, john])
    endpoints = [SimpleNamespace(url="/admin/users"), "/admin/users", "/public"]
    out = await host2._run_unauthorized_assertions(endpoints)
    assert isinstance(out, list)
    # The probe's auth context is cleared afterwards.
    assert host2.http_client.current_auth_context is None


def test_probe_variant_path_building():
    v1 = NegativeControlMixin._unauthorized_probe_variant("http://h/admin", "x")
    v2 = NegativeControlMixin._unauthorized_probe_variant("http://h/admin/", "x")
    assert "apileaks-nonexistent-x" in v1 and "apileaks-nonexistent-x" in v2


# ===========================================================================
# utils/spec_import.py
# ===========================================================================


def test_normalize_candidate_path():
    assert normalize_candidate_path("") == ""
    assert normalize_candidate_path("   ") == ""
    assert normalize_candidate_path("/users/") == "users"
    assert normalize_candidate_path("http://h/api/v1/") == "api/v1"
    assert normalize_candidate_path("/") == ""


def test_import_openapi_errors_and_seeds():
    with pytest.raises(SpecImportError):
        import_openapi(["not", "a", "dict"])
    with pytest.raises(SpecImportError):
        import_openapi({"no": "paths"})
    doc = {
        "openapi": "3.0.0",
        "paths": {
            "/users": {"get": {}, "post": {}, "parameters": []},
            "/noop": {"summary": "x"},  # no operation -> default GET seed
            "": {"get": {}},  # blank path skipped
            "/weird": "not-a-dict",
        },
    }
    seeds = import_openapi(doc)
    methods = {(s.path, s.method) for s in seeds}
    assert ("/users", "GET") in methods and ("/users", "POST") in methods
    assert ("/noop", "GET") in methods


def test_postman_url_path_helpers():
    assert si._postman_request_path({"path": ["api", "v1", "users"]}) == "/api/v1/users"
    assert si._postman_request_path({"raw": "http://h/x/y"}) == "/x/y"
    assert si._postman_request_path({}) == ""
    assert si._postman_request_path(12345) == ""
    assert si._path_from_raw_url("") == ""
    assert si._path_from_raw_url("{{baseUrl}}/api/x?q=1") == "/api/x"
    assert si._path_from_raw_url("{{baseUrl}}") == ""
    assert si._path_from_raw_url("relative/path") == "/relative/path"


def test_import_postman_errors_and_shapes():
    with pytest.raises(SpecImportError):
        import_postman("nope")
    with pytest.raises(SpecImportError):
        import_postman({"no": "item"})
    doc = {
        "item": [
            {"request": {"method": "post", "url": {"path": ["a", "b"]}}},
            {"request": "http://h/shorthand"},  # string shorthand
            {"request": 999},  # non-dict/str request -> no url
            {
                "name": "folder",
                "item": [{"request": {"method": "GET", "url": "http://h/nested"}}],
            },
            "not-a-dict-node",
        ]
    }
    seeds = import_postman(doc)
    paths = {s.path for s in seeds}
    assert "/a/b" in paths and "/shorthand" in paths and "/nested" in paths


def test_looks_like_postman_via_schema():
    assert si._looks_like_postman(
        {"info": {"schema": "https://schema.getpostman.com/json/collection/v2.1.0/"}}
    )
    assert si._looks_like_postman({"info": {"schema": "other"}}) is False


def test_parse_document_and_load_spec(tmp_path):
    # Unreadable path.
    with pytest.raises(SpecImportError):
        si._parse_document("/nonexistent/spec.json")
    # Empty YAML/JSON doc.
    empty = tmp_path / "empty.yaml"
    empty.write_text("")
    with pytest.raises(SpecImportError):
        si._parse_document(str(empty))
    # Invalid JSON+YAML.
    bad = tmp_path / "bad.yaml"
    bad.write_text(": : :\n- [unbalanced")
    with pytest.raises(SpecImportError):
        si._parse_document(str(bad))
    # Non-dict top-level document -> load_spec rejects.
    arr = tmp_path / "arr.json"
    arr.write_text(json.dumps([1, 2, 3]))
    with pytest.raises(SpecImportError):
        load_spec(str(arr))
    # Unrecognized object -> load_spec rejects.
    other = tmp_path / "other.json"
    other.write_text(json.dumps({"hello": "world"}))
    with pytest.raises(SpecImportError):
        load_spec(str(other))
    # Valid OpenAPI via YAML fallback dispatch.
    oapi = tmp_path / "spec.yaml"
    oapi.write_text("openapi: 3.0.0\npaths:\n  /x:\n    get: {}\n")
    assert any(s.path == "/x" for s in load_spec(str(oapi)))
    # Postman dispatch.
    pm = tmp_path / "pm.json"
    pm.write_text(json.dumps({"item": [{"request": {"method": "GET", "url": "http://h/p"}}]}))
    assert any(s.path == "/p" for s in load_spec(str(pm)))


def test_merge_candidates_dedup_and_blanks():
    seeds = [si.SpecSeed(path="/users", method="GET"), si.SpecSeed(path="/new", method="GET")]
    merged = merge_candidates(["users", "", "   ", None, "admin"], seeds)
    # "users" and seed "/users" collapse; blanks dropped; "/new" added.
    assert "users" in merged and "admin" in merged
    assert "/new" in merged
    assert merged.count("users") == 1


def test_normalize_examples():
    assert si._normalize_examples(None) is None
    assert si._normalize_examples({"a": {"value": 1}, "b": 2}) == [1, 2]
    assert si._normalize_examples([1, 2]) == [1, 2]
    assert si._normalize_examples("scalar") == ["scalar"]
    assert si._normalize_examples({}) is None


def test_extract_parameters_v2_and_v3():
    assert si._extract_parameters("not-a-list", False) == []
    v3 = [
        {"name": "q", "in": "query", "schema": {"type": "integer", "enum": [1, 2]}},
        {"name": "x", "in": "header", "example": "e"},
        {"in": "query"},  # missing name -> skipped
        {"name": "c", "in": "cookie"},  # cookie location -> skipped
        "not-a-dict",
    ]
    params = si._extract_parameters(v3, False)
    assert {p.name for p in params} == {"q", "x"}
    v2 = [{"name": "p", "in": "query", "type": "string", "enum": ["a"], "example": "ex"}]
    params2 = si._extract_parameters(v2, True)
    assert params2[0].type == "string" and params2[0].enum == ["a"]


def test_extract_request_body_v2_v3():
    # v2 body parameter.
    op_v2 = {"parameters": [{"in": "body", "schema": {"type": "object"}}]}
    assert si._extract_request_body(op_v2, True) == {"type": "object"}
    assert si._extract_request_body({"parameters": []}, True) is None
    # v3 requestBody preferring application/json.
    op_v3 = {
        "requestBody": {
            "content": {
                "application/xml": {"schema": {"type": "string"}},
                "application/json": {"schema": {"type": "object"}},
            }
        }
    }
    assert si._extract_request_body(op_v3, False) == {"type": "object"}
    # v3 non-json only -> first media type.
    op_v3b = {"requestBody": {"content": {"text/plain": {"schema": {"type": "string"}}}}}
    assert si._extract_request_body(op_v3b, False) == {"type": "string"}
    assert si._extract_request_body({"requestBody": {}}, False) is None
    assert si._extract_request_body({}, False) is None


def test_extract_security_and_schemes():
    assert si._extract_security({"no": "security"}) == []
    op = {"security": [{"apiKey": []}, {"apiKey": []}, {"oauth": ["r"]}, "bad"]}
    assert si._extract_security(op) == ["apiKey", "oauth"]
    # v3 components.securitySchemes.
    doc_v3 = {
        "components": {
            "securitySchemes": {
                "bearerAuth": {"type": "http", "scheme": "bearer"},
                "apiKeyAuth": {"type": "apiKey", "in": "header"},
                "bad": "not-a-dict",
            }
        }
    }
    schemes = si._extract_security_schemes(doc_v3, False)
    assert {s.name for s in schemes} == {"bearerAuth", "apiKeyAuth"}
    # v2 securityDefinitions.
    doc_v2 = {"securityDefinitions": {"k": {"type": "apiKey", "in": "query"}}}
    assert si._extract_security_schemes(doc_v2, True)[0].location == "query"
    # Missing definitions -> [].
    assert si._extract_security_schemes({}, False) == []


def test_import_schema_full():
    doc = {
        "openapi": "3.0.0",
        "components": {"securitySchemes": {"b": {"type": "http", "scheme": "bearer"}}},
        "paths": {
            "": {"get": {}},  # blank path skipped
            "/weird": "not-a-dict",  # non-dict path item skipped
            "/users/{id}": {
                "parameters": [{"name": "id", "in": "path", "schema": {"type": "string"}}],
                "get": {"security": [{"b": []}]},
                "post": {
                    "requestBody": {
                        "content": {"application/json": {"schema": {"type": "object"}}}
                    }
                },
                "summary": "ignored",
            },
        },
    }
    schema = si.import_schema(doc)
    op = schema.operation_for("/users/{id}", "get")
    assert op is not None and any(p.location == "path" for p in op.parameters)
    assert schema.path_parameters("/users/{id}", "POST")
    assert schema.operation_for("/missing", "get") is None
    assert schema.path_parameters("/missing", "get") == []
    assert schema.security_schemes


def test_postman_schema_helpers_and_import():
    url = {
        "path": ["a"],
        "query": [{"key": "q"}, {"no": "key"}],
        "variable": [{"key": "id"}],
    }
    qp = si._postman_query_parameters(url)
    assert {p.name for p in qp} == {"q", "id"}
    assert si._postman_query_parameters("not-dict") == []
    req = {"header": [{"key": "X-H"}, {"no": "key"}]}
    assert si._postman_header_parameters(req)[0].name == "X-H"
    # request body raw JSON / invalid / non-raw.
    assert si._postman_request_body({"body": {"mode": "raw", "raw": '{"a":1}'}}) == {"a": 1}
    assert si._postman_request_body({"body": {"mode": "raw", "raw": "not json"}}) is None
    assert si._postman_request_body({"body": {"mode": "formdata"}}) is None
    assert si._postman_request_body({}) is None


def test_import_postman_schema_full():
    doc = {
        "item": [
            {
                "request": {
                    "method": "POST",
                    "url": {"path": ["users"], "query": [{"key": "q"}]},
                    "header": [{"key": "X-H"}],
                    "body": {"mode": "raw", "raw": '{"n":1}'},
                }
            },
            {"request": "http://h/shorthand"},  # string request shorthand
            "not-a-dict",
        ]
    }
    schema = si.import_postman_schema(doc)
    assert any(o.path == "/users" for o in schema.operations)
    assert any(o.path == "/shorthand" for o in schema.operations)
    # Empty item array -> empty operations.
    assert si.import_postman_schema({"item": []}).operations == []


def test_is_spec_url_and_parse_spec_text():
    assert si._is_spec_url("http://h/spec.json") is True
    assert si._is_spec_url("https://h/spec.json") is True
    assert si._is_spec_url("/local/path") is False
    # JSON then YAML fallback then empty/invalid.
    assert si._parse_spec_text('{"a":1}', "src") == {"a": 1}
    assert si._parse_spec_text("a: 1", "src") == {"a": 1}
    with pytest.raises(SpecImportError):
        si._parse_spec_text("", "src")
    with pytest.raises(SpecImportError):
        si._parse_spec_text(": : :\n- [bad", "src")


class _FakeSpecEngine:
    def __init__(self, response=None, raise_exc=None):
        self._response = response
        self._raise = raise_exc

    async def request(self, method, url):
        if self._raise is not None:
            raise self._raise
        return self._response


@pytest.mark.asyncio
async def test_fetch_spec_document():
    # No engine.
    with pytest.raises(SpecImportError):
        await si._fetch_spec_document("http://h/s.json", None)
    # Network error.
    with pytest.raises(SpecImportError):
        await si._fetch_spec_document(
            "http://h/s.json", _FakeSpecEngine(raise_exc=RuntimeError("down"))
        )
    # Non-success response.
    fail = SimpleNamespace(is_success=False, status_code=500, text="")
    with pytest.raises(SpecImportError):
        await si._fetch_spec_document("http://h/s.json", _FakeSpecEngine(response=fail))
    # Success.
    ok = SimpleNamespace(is_success=True, status_code=200, text='{"openapi":"3.0.0","paths":{}}')
    doc = await si._fetch_spec_document("http://h/s.json", _FakeSpecEngine(response=ok))
    assert doc["openapi"] == "3.0.0"


@pytest.mark.asyncio
async def test_load_schema_url_and_file(tmp_path):
    # URL without engine.
    with pytest.raises(SpecImportError):
        await si.load_schema("http://h/s.json", http_engine=None)
    # URL with engine -> OpenAPI schema.
    ok = SimpleNamespace(
        is_success=True,
        status_code=200,
        text=json.dumps({"openapi": "3.0.0", "paths": {"/x": {"get": {}}}}),
    )
    schema = await si.load_schema("http://h/s.json", http_engine=_FakeSpecEngine(response=ok))
    assert isinstance(schema, SpecSchema) and schema.seeds
    # Local Postman file.
    pm = tmp_path / "pm.json"
    pm.write_text(json.dumps({"item": [{"request": {"method": "GET", "url": "http://h/p"}}]}))
    pm_schema = await si.load_schema(str(pm))
    assert any(o.path == "/p" for o in pm_schema.operations)
    # Unrecognized document.
    other = tmp_path / "o.json"
    other.write_text(json.dumps({"hello": 1}))
    with pytest.raises(SpecImportError):
        await si.load_schema(str(other))
    # Non-dict doc from URL.
    arr = SimpleNamespace(is_success=True, status_code=200, text=json.dumps([1, 2]))
    with pytest.raises(SpecImportError):
        await si.load_schema("https://h/a.json", http_engine=_FakeSpecEngine(response=arr))
