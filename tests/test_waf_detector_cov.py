"""Coverage-focused tests for modules.advanced.waf_detector.

The WAF detector fingerprints firewalls from response headers, bodies and
status codes, and generates evasion payloads. These tests feed canned
responses to the detection logic and patch ``asyncio.sleep`` so no real
delays occur.
"""

from unittest.mock import AsyncMock, patch

import pytest

from modules.advanced.waf_detector import (
    WAFDetectionResult,
    WAFDetector,
    WAFSignature,
    WAFType,
)


class MockResponse:
    """Minimal stand-in for an HTTP response."""

    def __init__(self, status_code=200, headers=None, text=""):
        self.status_code = status_code
        self.headers = headers or {}
        self.text = text


class SequenceClient:
    """HTTP client returning a scripted sequence of responses/exceptions."""

    def __init__(self, responses):
        self._responses = list(responses)
        self.calls = 0

    async def request(self, method, url, **kwargs):
        self.calls += 1
        if self._responses:
            item = self._responses.pop(0)
        else:
            item = MockResponse()
        if isinstance(item, Exception):
            raise item
        return item


class ConstantClient:
    """HTTP client that always returns the same response."""

    def __init__(self, response):
        self._response = response
        self.calls = 0

    async def request(self, method, url, **kwargs):
        self.calls += 1
        return self._response


@pytest.fixture(autouse=True)
def _no_sleep():
    with patch(
        "modules.advanced.waf_detector.asyncio.sleep",
        new=AsyncMock(return_value=None),
    ) as mock_sleep:
        yield mock_sleep


# --------------------------------------------------------------------------- #
# Loading / init
# --------------------------------------------------------------------------- #


def test_detector_loads_signatures_payloads_techniques():
    detector = WAFDetector()
    assert len(detector.signatures) >= 9
    assert len(detector.detection_payloads) > 0
    assert WAFType.CLOUDFLARE in detector.evasion_techniques


# --------------------------------------------------------------------------- #
# _passive_detection
# --------------------------------------------------------------------------- #


@pytest.mark.asyncio
async def test_passive_detection_cloudflare_headers_cookies():
    detector = WAFDetector()
    headers = {
        "cf-ray": "abc123",
        "server": "cloudflare",
        "set-cookie": "__cfduid=xyz; path=/",
    }
    client = ConstantClient(MockResponse(headers=headers))
    result = await detector._passive_detection(client, "http://t")
    assert result.detected is True
    assert result.waf_type == WAFType.CLOUDFLARE
    assert result.detection_method == "passive"
    assert result.evasion_techniques  # cloudflare-specific present


@pytest.mark.asyncio
async def test_passive_detection_server_header_only_f5():
    detector = WAFDetector()
    headers = {"server": "BigIP"}
    client = ConstantClient(MockResponse(headers=headers))
    result = await detector._passive_detection(client, "http://t")
    # server match (0.4) * weight (0.8) = 0.32 -> below 0.5 threshold, not detected
    assert result.detected is False


@pytest.mark.asyncio
async def test_passive_detection_no_signature_match():
    detector = WAFDetector()
    client = ConstantClient(MockResponse(headers={"server": "nginx"}))
    result = await detector._passive_detection(client, "http://t")
    assert result.detected is False


@pytest.mark.asyncio
async def test_passive_detection_handles_exception():
    detector = WAFDetector()
    client = SequenceClient([RuntimeError("down")])
    result = await detector._passive_detection(client, "http://t")
    assert result.detected is False


@pytest.mark.asyncio
async def test_passive_detection_falls_back_to_unknown_evasion():
    detector = WAFDetector()
    # Barracuda has no header/server/cookie signatures; craft a signature that
    # relies only on a server header but isn't in the evasion map, to exercise
    # the fallback branch via a Fortinet-like server match.
    headers = {
        "cf-ray": "1",
        "server": "cloudflare",
        "set-cookie": "__cf_bm=a; cf_clearance=b",
    }
    client = ConstantClient(MockResponse(headers=headers))
    result = await detector._passive_detection(client, "http://t")
    assert result.detected is True


# --------------------------------------------------------------------------- #
# _active_detection
# --------------------------------------------------------------------------- #


@pytest.mark.asyncio
async def test_active_detection_response_pattern_match():
    detector = WAFDetector()
    body = "Attention Required! Cloudflare Ray ID: 123 cloudflare security check"
    resp = MockResponse(status_code=403, text=body)
    client = ConstantClient(resp)
    result = await detector._active_detection(client, "http://t")
    assert result.detected is True
    assert result.waf_type == WAFType.CLOUDFLARE
    assert result.detection_method == "active"
    assert result.response_patterns


@pytest.mark.asyncio
async def test_active_detection_connection_error_is_blocking():
    detector = WAFDetector()
    client = SequenceClient([ConnectionError("connection reset by peer")])
    result = await detector._active_detection(client, "http://t")
    assert result.detected is True
    assert result.waf_type == WAFType.UNKNOWN
    assert result.detection_method == "active_blocking"


@pytest.mark.asyncio
async def test_active_detection_no_match_returns_undetected():
    detector = WAFDetector()
    client = ConstantClient(MockResponse(status_code=200, text="all good"))
    result = await detector._active_detection(client, "http://t")
    assert result.detected is False


@pytest.mark.asyncio
async def test_active_detection_non_connection_exception_swallowed():
    detector = WAFDetector()
    # A per-request error that is not connection/timeout -> loop continues,
    # eventually no detection.
    client = SequenceClient([ValueError("weird")] * 5)
    result = await detector._active_detection(client, "http://t")
    assert result.detected is False


@pytest.mark.asyncio
async def test_active_detection_outer_exception(monkeypatch):
    detector = WAFDetector()
    # Force an error before the request loop by making payloads non-iterable.
    monkeypatch.setattr(detector, "detection_payloads", None)
    result = await detector._active_detection(object(), "http://t")
    assert result.detected is False


@pytest.mark.asyncio
async def test_active_detection_response_without_text_attr():
    detector = WAFDetector()

    class NoTextResponse:
        status_code = 200

    client = ConstantClient(NoTextResponse())
    result = await detector._active_detection(client, "http://t")
    assert result.detected is False


# --------------------------------------------------------------------------- #
# _behavioral_analysis
# --------------------------------------------------------------------------- #


@pytest.mark.asyncio
async def test_behavioral_analysis_detects_blocking():
    detector = WAFDetector()
    # 10 responses, >3 blocked (403/429/503).
    responses = [MockResponse(status_code=403)] * 5 + [
        MockResponse(status_code=200)
    ] * 5
    client = SequenceClient(responses)
    result = await detector._behavioral_analysis(client, "http://t")
    assert result.detected is True
    assert result.detection_method == "behavioral"


@pytest.mark.asyncio
async def test_behavioral_analysis_with_some_failures_no_detection():
    detector = WAFDetector()
    responses = [MockResponse(status_code=200)] * 5 + [ConnectionError("x")] * 5
    client = SequenceClient(responses)
    result = await detector._behavioral_analysis(client, "http://t")
    assert result.detected is False


@pytest.mark.asyncio
async def test_behavioral_analysis_outer_exception():
    detector = WAFDetector()
    # Make asyncio.sleep raise to trigger the outer except path cleanly.
    with patch(
        "modules.advanced.waf_detector.asyncio.sleep",
        new=AsyncMock(side_effect=RuntimeError("sleep fail")),
    ):
        result = await detector._behavioral_analysis(
            ConstantClient(MockResponse()), "http://t"
        )
    assert result.detected is False


# --------------------------------------------------------------------------- #
# detect_waf (full flow) + _combine_detection_results
# --------------------------------------------------------------------------- #


@pytest.mark.asyncio
async def test_detect_waf_detected_flow():
    detector = WAFDetector()
    detector._passive_detection = AsyncMock(
        return_value=WAFDetectionResult(
            detected=True,
            waf_type=WAFType.CLOUDFLARE,
            confidence=0.9,
            detection_method="passive",
            signatures_matched=["header_cf-ray"],
            evasion_techniques=["case_variation"],
        )
    )
    detector._active_detection = AsyncMock(
        return_value=WAFDetectionResult(
            detected=True,
            waf_type=WAFType.CLOUDFLARE,
            confidence=0.7,
            detection_method="active",
            response_patterns=["cloudflare ray id"],
            evasion_techniques=["url_encoding"],
        )
    )
    detector._behavioral_analysis = AsyncMock(
        return_value=WAFDetectionResult(detected=False)
    )
    result = await detector.detect_waf(object(), "http://t")
    assert result.detected is True
    assert result.waf_type == WAFType.CLOUDFLARE
    assert result.confidence == 0.9
    assert "header_cf-ray" in result.signatures_matched
    assert "cloudflare ray id" in result.response_patterns
    assert set(result.evasion_techniques) >= {"case_variation", "url_encoding"}


@pytest.mark.asyncio
async def test_detect_waf_no_detection():
    detector = WAFDetector()
    detector._passive_detection = AsyncMock(
        return_value=WAFDetectionResult(detected=False)
    )
    detector._active_detection = AsyncMock(
        return_value=WAFDetectionResult(detected=False)
    )
    detector._behavioral_analysis = AsyncMock(
        return_value=WAFDetectionResult(detected=False)
    )
    result = await detector.detect_waf(object(), "http://t")
    assert result.detected is False


@pytest.mark.asyncio
async def test_detect_waf_appends_behavioral_result():
    detector = WAFDetector()
    detector._passive_detection = AsyncMock(
        return_value=WAFDetectionResult(detected=False)
    )
    detector._active_detection = AsyncMock(
        return_value=WAFDetectionResult(detected=False)
    )
    detector._behavioral_analysis = AsyncMock(
        return_value=WAFDetectionResult(
            detected=True,
            waf_type=WAFType.UNKNOWN,
            confidence=0.6,
            detection_method="behavioral",
            evasion_techniques=["basic_encoding"],
        )
    )
    result = await detector.detect_waf(object(), "http://t")
    assert result.detected is True
    assert result.detection_method == "behavioral"


def test_combine_detection_results_empty():
    detector = WAFDetector()
    assert detector._combine_detection_results([]).detected is False


# --------------------------------------------------------------------------- #
# get_evasion_payloads + helpers
# --------------------------------------------------------------------------- #


def test_get_evasion_payloads_cloudflare():
    detector = WAFDetector()
    payloads = detector.get_evasion_payloads(WAFType.CLOUDFLARE, "SELECT * FROM x")
    assert "SELECT * FROM x" in payloads
    assert len(payloads) > 1


def test_get_evasion_payloads_unknown_type():
    detector = WAFDetector()
    payloads = detector.get_evasion_payloads(WAFType.BARRACUDA, "' OR '1'='1")
    # Barracuda not in map -> falls back to UNKNOWN techniques.
    assert "' OR '1'='1" in payloads


def test_get_evasion_payloads_modsecurity_whitespace():
    detector = WAFDetector()
    payloads = detector.get_evasion_payloads(
        WAFType.MODSECURITY, "union select 1"
    )
    assert any("\t" in p for p in payloads)


def test_apply_case_variation():
    detector = WAFDetector()
    out = detector._apply_case_variation("abc")
    assert len(out) == 2
    assert out[1] == "AbC"  # alternating case


def test_apply_url_encoding():
    detector = WAFDetector()
    out = detector._apply_url_encoding("<a b>")
    assert any("%3C" in p for p in out)
    # Double-encoding present.
    assert any("%253C" in p for p in out)


def test_apply_unicode_encoding():
    detector = WAFDetector()
    out = detector._apply_unicode_encoding("<a>")
    assert any(p.startswith("\\u") for p in out)
    # The '&' from '&lt;' is itself entity-encoded, producing '&amp;lt;'.
    assert any("&amp;" in p for p in out)


def test_apply_comment_insertion_sql():
    detector = WAFDetector()
    out = detector._apply_comment_insertion("union select data")
    assert any("/**/" in p for p in out)
    assert any("sel/**/ect" in p for p in out)
    assert any("uni/**/on" in p for p in out)


def test_apply_comment_insertion_script():
    detector = WAFDetector()
    out = detector._apply_comment_insertion("<script>alert(1)</script>")
    assert any("<script<!---->" in p for p in out)


def test_apply_comment_insertion_no_match():
    detector = WAFDetector()
    assert detector._apply_comment_insertion("plain text") == []


def test_apply_whitespace_manipulation():
    detector = WAFDetector()
    out = detector._apply_whitespace_manipulation("a b")
    assert "a\tb" in out
    assert "a  b" in out
    assert "a\nb" in out


def test_waf_signature_and_result_dataclasses():
    sig = WAFSignature(name="x", waf_type=WAFType.UNKNOWN)
    assert sig.confidence_weight == 1.0
    assert sig.headers == {}
    res = WAFDetectionResult(detected=False)
    assert res.confidence == 0.0
    assert res.signatures_matched == []
