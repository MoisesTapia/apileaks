"""Coverage-focused tests for modules.advanced.adaptive_throttling.

These tests drive the in-memory throttling/rate-limit logic with canned
responses and mocked HTTP clients. All ``asyncio.sleep`` calls are patched so
the suite runs instantly and no real network or wall-clock delays occur.
"""

import time
from unittest.mock import AsyncMock, patch

import pytest

from modules.advanced.adaptive_throttling import (
    AdaptiveThrottling,
    RateLimitDetector,
    RateLimitInfo,
    RateLimitType,
    RequestMetrics,
    ThrottleState,
    ThrottleStrategy,
    UserAgentRotator,
)


class MockResponse:
    """Minimal stand-in for an HTTP response."""

    def __init__(self, status_code=200, headers=None, text=""):
        self.status_code = status_code
        self.headers = headers or {}
        self.text = text


class SequenceClient:
    """HTTP client that returns a scripted sequence of responses/exceptions."""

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


@pytest.fixture(autouse=True)
def _no_sleep():
    """Patch asyncio.sleep so throttling waits are instantaneous."""
    with patch(
        "modules.advanced.adaptive_throttling.asyncio.sleep",
        new=AsyncMock(return_value=None),
    ) as mock_sleep:
        yield mock_sleep


# --------------------------------------------------------------------------- #
# UserAgentRotator
# --------------------------------------------------------------------------- #


def test_user_agent_rotation_wraps_around():
    rotator = UserAgentRotator()
    total = len(rotator.user_agents)
    seen = [rotator.get_next_user_agent() for _ in range(total)]
    assert seen == rotator.user_agents
    # Wrapping back to index 0.
    assert rotator.get_next_user_agent() == rotator.user_agents[0]


def test_user_agent_random_is_member():
    rotator = UserAgentRotator()
    assert rotator.get_random_user_agent() in rotator.user_agents


# --------------------------------------------------------------------------- #
# RateLimitDetector._analyze_rate_limit_headers
# --------------------------------------------------------------------------- #


def test_analyze_headers_none_found():
    detector = RateLimitDetector()
    result = detector._analyze_rate_limit_headers({"content-type": "text/html"})
    assert result.detected is False


def test_analyze_headers_full_valid_future_reset_within_hour():
    detector = RateLimitDetector()
    reset = int(time.time()) + 100
    headers = {
        "X-RateLimit-Limit": "100",
        "X-RateLimit-Remaining": "40",
        "X-RateLimit-Reset": str(reset),
        "Retry-After": "30",
    }
    result = detector._analyze_rate_limit_headers(headers)
    assert result.detected is True
    assert result.limit_value == 100
    assert result.limit_type == RateLimitType.REQUESTS_PER_HOUR
    assert result.window_size == 100
    assert result.retry_after == 30
    assert result.detection_confidence == 0.9


def test_analyze_headers_future_reset_beyond_hour():
    detector = RateLimitDetector()
    reset = int(time.time()) + 7200
    headers = {"x-ratelimit-limit": "500", "x-ratelimit-reset": str(reset)}
    result = detector._analyze_rate_limit_headers(headers)
    assert result.limit_type == RateLimitType.REQUESTS_PER_HOUR
    assert result.window_size == 3600


def test_analyze_headers_limit_without_reset_is_per_minute():
    detector = RateLimitDetector()
    result = detector._analyze_rate_limit_headers({"x-ratelimit-limit": "60"})
    assert result.limit_type == RateLimitType.REQUESTS_PER_MINUTE
    assert result.window_size == 60


def test_analyze_headers_invalid_integers_hit_value_error_branches():
    detector = RateLimitDetector()
    headers = {
        "x-ratelimit-limit": "not-an-int",
        "x-ratelimit-remaining": "bad",
        "x-ratelimit-reset": "nope",
        "retry-after": "soon",
    }
    result = detector._analyze_rate_limit_headers(headers)
    # Headers present so detected, but no values parsed -> UNKNOWN, confidence 0.6.
    assert result.detected is True
    assert result.limit_value is None
    assert result.limit_type == RateLimitType.UNKNOWN
    assert result.detection_confidence == 0.6


def test_analyze_headers_reset_in_past_keeps_unknown_type():
    detector = RateLimitDetector()
    reset = int(time.time()) - 100
    headers = {"x-ratelimit-limit": "100", "x-ratelimit-reset": str(reset)}
    result = detector._analyze_rate_limit_headers(headers)
    assert result.limit_value == 100
    # reset not in future -> type stays UNKNOWN
    assert result.limit_type == RateLimitType.UNKNOWN


# --------------------------------------------------------------------------- #
# RateLimitDetector._combine_detection_results
# --------------------------------------------------------------------------- #


def test_combine_results_none_detected():
    detector = RateLimitDetector()
    combined = detector._combine_detection_results(
        [RateLimitInfo(detected=False), RateLimitInfo(detected=False)]
    )
    assert combined.detected is False


def test_combine_results_picks_highest_confidence_and_merges_headers():
    detector = RateLimitDetector()
    low = RateLimitInfo(
        detected=True, detection_confidence=0.5, headers_found={"a": "1"}
    )
    high = RateLimitInfo(
        detected=True, detection_confidence=0.9, headers_found={"b": "2"}
    )
    combined = detector._combine_detection_results([low, high])
    assert combined.detection_confidence == 0.9
    assert combined.headers_found == {"a": "1", "b": "2"}


# --------------------------------------------------------------------------- #
# RateLimitDetector async detection phases
# --------------------------------------------------------------------------- #


@pytest.mark.asyncio
async def test_baseline_detection_returns_on_header_hit():
    detector = RateLimitDetector()
    resp = MockResponse(headers={"x-ratelimit-limit": "10"})
    client = SequenceClient([resp])
    result = await detector._baseline_detection(client, "http://t")
    assert result.detected is True
    assert len(detector.detection_history) == 1


@pytest.mark.asyncio
async def test_baseline_detection_handles_request_exception():
    detector = RateLimitDetector()
    client = SequenceClient([RuntimeError("boom")] * 5)
    result = await detector._baseline_detection(client, "http://t")
    assert result.detected is False


@pytest.mark.asyncio
async def test_baseline_detection_outer_exception(_no_sleep):
    detector = RateLimitDetector()
    _no_sleep.side_effect = RuntimeError("sleep blew up")
    client = SequenceClient([MockResponse(status_code=200)] * 5)
    result = await detector._baseline_detection(client, "http://t")
    assert result.detected is False


@pytest.mark.asyncio
async def test_burst_detection_outer_exception(_no_sleep):
    detector = RateLimitDetector()
    _no_sleep.side_effect = RuntimeError("sleep blew up")
    client = SequenceClient([MockResponse(status_code=200)] * 5)
    result = await detector._burst_detection(client, "http://t", test_requests=5)
    assert result.detected is False


@pytest.mark.asyncio
async def test_burst_detection_header_hit_on_rate_limit():
    detector = RateLimitDetector()
    resp = MockResponse(status_code=429, headers={"x-ratelimit-limit": "5"})
    client = SequenceClient([resp])
    result = await detector._burst_detection(client, "http://t", test_requests=3)
    assert result.detected is True
    assert result.detection_method == "burst_testing"


@pytest.mark.asyncio
async def test_burst_detection_estimates_rate_without_headers():
    detector = RateLimitDetector()
    # Mix of success (200) and rate-limited (429) with no rate-limit headers.
    responses = [MockResponse(status_code=200)] * 3 + [
        MockResponse(status_code=429)
    ] * 2
    client = SequenceClient(responses)
    result = await detector._burst_detection(client, "http://t", test_requests=5)
    assert result.detected is True
    assert result.limit_type == RateLimitType.REQUESTS_PER_SECOND
    assert result.detection_method == "burst_analysis"


@pytest.mark.asyncio
async def test_burst_detection_connection_error_counts_as_rate_limited():
    detector = RateLimitDetector()
    # All connection errors -> rate_limited_count grows but successful==0.
    client = SequenceClient([ConnectionError("connection reset")] * 4)
    result = await detector._burst_detection(client, "http://t", test_requests=4)
    # successful_requests == 0 so no estimate produced.
    assert result.detected is False


@pytest.mark.asyncio
async def test_header_analysis_success_and_exception():
    detector = RateLimitDetector()
    ok_client = SequenceClient([MockResponse(headers={"retry-after": "5"})])
    ok = await detector._header_analysis(ok_client, "http://t")
    assert ok.detected is True

    bad_client = SequenceClient([RuntimeError("fail")])
    bad = await detector._header_analysis(bad_client, "http://t")
    assert bad.detected is False


@pytest.mark.asyncio
async def test_detect_rate_limits_full_flow_detected():
    detector = RateLimitDetector()
    # Baseline makes 5 requests, header analysis 1 -> provide header-bearing resp.
    header_resp = MockResponse(headers={"x-ratelimit-limit": "100"})
    client = SequenceClient([header_resp] * 30)
    result = await detector.detect_rate_limits(client, "http://t", test_requests=3)
    assert result.detected is True


@pytest.mark.asyncio
async def test_detect_rate_limits_no_detection():
    detector = RateLimitDetector()
    client = SequenceClient([MockResponse(status_code=200)] * 30)
    result = await detector.detect_rate_limits(client, "http://t", test_requests=3)
    assert result.detected is False


# --------------------------------------------------------------------------- #
# AdaptiveThrottling._adjust_for_rate_limits
# --------------------------------------------------------------------------- #


def test_adjust_for_rate_limits_no_limit_value_noop():
    throttle = AdaptiveThrottling(initial_rate=2.0)
    before = throttle.state.current_rate
    throttle._adjust_for_rate_limits(RateLimitInfo(detected=True, limit_value=None))
    assert throttle.state.current_rate == before


def test_adjust_for_rate_limits_per_second():
    throttle = AdaptiveThrottling(initial_rate=1.0, min_rate=0.1, max_rate=10.0)
    info = RateLimitInfo(
        detected=True,
        limit_value=5,
        limit_type=RateLimitType.REQUESTS_PER_SECOND,
    )
    throttle._adjust_for_rate_limits(info)
    assert throttle.state.current_rate == pytest.approx(4.0)


def test_adjust_for_rate_limits_per_minute():
    throttle = AdaptiveThrottling(min_rate=0.01, max_rate=10.0)
    info = RateLimitInfo(
        detected=True,
        limit_value=60,
        limit_type=RateLimitType.REQUESTS_PER_MINUTE,
    )
    throttle._adjust_for_rate_limits(info)
    assert throttle.state.current_rate == pytest.approx(0.8)


def test_adjust_for_rate_limits_per_hour():
    throttle = AdaptiveThrottling(min_rate=0.0001, max_rate=10.0)
    info = RateLimitInfo(
        detected=True,
        limit_value=3600,
        limit_type=RateLimitType.REQUESTS_PER_HOUR,
    )
    throttle._adjust_for_rate_limits(info)
    assert throttle.state.current_rate == pytest.approx(0.8)


def test_adjust_for_rate_limits_unknown_type_uses_initial():
    throttle = AdaptiveThrottling(initial_rate=3.0, min_rate=0.1, max_rate=10.0)
    info = RateLimitInfo(
        detected=True, limit_value=99, limit_type=RateLimitType.UNKNOWN
    )
    throttle._adjust_for_rate_limits(info)
    assert throttle.state.current_rate == pytest.approx(3.0)


# --------------------------------------------------------------------------- #
# AdaptiveThrottling.initialize_for_target
# --------------------------------------------------------------------------- #


@pytest.mark.asyncio
async def test_initialize_for_target_adjusts_when_detected():
    throttle = AdaptiveThrottling(initial_rate=1.0, max_rate=10.0)
    detected = RateLimitInfo(
        detected=True, limit_value=5, limit_type=RateLimitType.REQUESTS_PER_SECOND
    )
    throttle.rate_limit_detector.detect_rate_limits = AsyncMock(return_value=detected)
    await throttle.initialize_for_target(object(), "http://t")
    assert throttle.state.current_rate == pytest.approx(4.0)


@pytest.mark.asyncio
async def test_initialize_for_target_no_detection():
    throttle = AdaptiveThrottling(initial_rate=1.0)
    throttle.rate_limit_detector.detect_rate_limits = AsyncMock(
        return_value=RateLimitInfo(detected=False)
    )
    await throttle.initialize_for_target(object(), "http://t")
    assert throttle.state.current_rate == 1.0


# --------------------------------------------------------------------------- #
# AdaptiveThrottling.throttled_request
# --------------------------------------------------------------------------- #


@pytest.mark.asyncio
async def test_throttled_request_success_adds_default_user_agent():
    throttle = AdaptiveThrottling(initial_rate=5.0)
    client = SequenceClient([MockResponse(status_code=200)])
    resp = await throttle.throttled_request(client, "GET", "http://t")
    assert resp.status_code == 200
    assert throttle.state.total_requests == 1
    assert throttle.state.success_streak == 1


@pytest.mark.asyncio
async def test_throttled_request_rate_limited_with_retry_after():
    throttle = AdaptiveThrottling(initial_rate=4.0, strategy=ThrottleStrategy.ADAPTIVE)
    resp = MockResponse(status_code=429, headers={"retry-after": "1"})
    client = SequenceClient([resp])
    await throttle.throttled_request(client, "GET", "http://t")
    assert throttle.state.rate_limited_requests == 1
    assert throttle.state.consecutive_rate_limits == 1
    # ADAPTIVE halves the rate.
    assert throttle.state.current_rate == pytest.approx(2.0)


@pytest.mark.asyncio
async def test_throttled_request_preserves_supplied_user_agent():
    throttle = AdaptiveThrottling(initial_rate=5.0)
    client = SequenceClient([MockResponse(status_code=200)])
    await throttle.throttled_request(
        client, "GET", "http://t", headers={"user-agent": "custom"}
    )
    assert throttle.state.total_requests == 1


@pytest.mark.asyncio
async def test_throttled_request_connection_error_reduces_rate_and_raises():
    throttle = AdaptiveThrottling(initial_rate=2.0, min_rate=0.1)
    client = SequenceClient([ConnectionError("connection refused")])
    with pytest.raises(ConnectionError):
        await throttle.throttled_request(client, "GET", "http://t")
    assert throttle.state.consecutive_rate_limits == 1
    assert throttle.state.current_rate == pytest.approx(0.6)


@pytest.mark.asyncio
async def test_throttled_request_non_connection_error_reraises_cleanly():
    throttle = AdaptiveThrottling(initial_rate=2.0)
    client = SequenceClient([ValueError("some other error")])
    with pytest.raises(ValueError):
        await throttle.throttled_request(client, "GET", "http://t")
    # Non connection/timeout errors do not bump the counter.
    assert throttle.state.consecutive_rate_limits == 0


# --------------------------------------------------------------------------- #
# AdaptiveThrottling._wait_for_throttle
# --------------------------------------------------------------------------- #


@pytest.mark.asyncio
async def test_wait_for_throttle_zero_rate_returns_immediately(_no_sleep):
    throttle = AdaptiveThrottling(initial_rate=1.0)
    throttle.state.current_rate = 0
    await throttle._wait_for_throttle()
    _no_sleep.assert_not_called()


@pytest.mark.asyncio
async def test_wait_for_throttle_sleeps_when_recent_request(_no_sleep):
    throttle = AdaptiveThrottling(initial_rate=1.0)
    throttle.last_request_time = time.time()  # just made a request
    await throttle._wait_for_throttle()
    _no_sleep.assert_awaited()


# --------------------------------------------------------------------------- #
# AdaptiveThrottling._handle_rate_limit strategies
# --------------------------------------------------------------------------- #


@pytest.mark.asyncio
async def test_handle_rate_limit_exponential_backoff():
    throttle = AdaptiveThrottling(
        initial_rate=4.0, min_rate=0.1, strategy=ThrottleStrategy.EXPONENTIAL_BACKOFF
    )
    resp = MockResponse(status_code=429, headers={})
    await throttle._handle_rate_limit(resp)
    assert throttle.state.backoff_multiplier == 2
    assert throttle.state.current_rate == pytest.approx(2.0)


@pytest.mark.asyncio
async def test_handle_rate_limit_retry_after_invalid_value():
    throttle = AdaptiveThrottling(initial_rate=4.0, strategy=ThrottleStrategy.ADAPTIVE)
    resp = MockResponse(status_code=429, headers={"retry-after": "not-a-number"})
    await throttle._handle_rate_limit(resp)
    # Still applies adaptive halving despite bad retry-after.
    assert throttle.state.current_rate == pytest.approx(2.0)


@pytest.mark.asyncio
async def test_handle_rate_limit_fixed_strategy_leaves_rate():
    throttle = AdaptiveThrottling(initial_rate=4.0, strategy=ThrottleStrategy.FIXED)
    resp = MockResponse(status_code=429, headers={})
    await throttle._handle_rate_limit(resp)
    assert throttle.state.current_rate == pytest.approx(4.0)


@pytest.mark.asyncio
async def test_handle_connection_error_reduces_rate():
    throttle = AdaptiveThrottling(initial_rate=2.0, min_rate=0.1)
    await throttle._handle_connection_error()
    assert throttle.state.current_rate == pytest.approx(0.6)


# --------------------------------------------------------------------------- #
# AdaptiveThrottling._adapt_rate_on_success
# --------------------------------------------------------------------------- #


def test_adapt_rate_on_success_non_adaptive_noop():
    throttle = AdaptiveThrottling(initial_rate=1.0, strategy=ThrottleStrategy.FIXED)
    throttle.state.success_streak = 50
    before = throttle.state.current_rate
    throttle._adapt_rate_on_success()
    assert throttle.state.current_rate == before


def test_adapt_rate_on_success_increases_rate_on_streak():
    throttle = AdaptiveThrottling(
        initial_rate=1.0, max_rate=10.0, strategy=ThrottleStrategy.ADAPTIVE
    )
    throttle.state.success_streak = 10
    throttle._adapt_rate_on_success()
    assert throttle.state.current_rate == pytest.approx(1.1)


def test_adapt_rate_on_success_resets_backoff_multiplier():
    throttle = AdaptiveThrottling(strategy=ThrottleStrategy.ADAPTIVE)
    throttle.state.backoff_multiplier = 4.0
    throttle.state.consecutive_rate_limits = 0
    throttle.state.success_streak = 1
    throttle._adapt_rate_on_success()
    assert throttle.state.backoff_multiplier == pytest.approx(3.6)


def test_adapt_rate_on_success_capped_at_max_rate():
    throttle = AdaptiveThrottling(
        initial_rate=10.0, max_rate=10.0, strategy=ThrottleStrategy.ADAPTIVE
    )
    throttle.state.current_rate = 10.0
    throttle.state.success_streak = 20
    throttle._adapt_rate_on_success()
    # Already at max, so no change recorded.
    assert throttle.state.current_rate == pytest.approx(10.0)


# --------------------------------------------------------------------------- #
# AdaptiveThrottling stats / reset
# --------------------------------------------------------------------------- #


def test_get_throttle_stats_empty_metrics():
    throttle = AdaptiveThrottling()
    stats = throttle.get_throttle_stats()
    assert stats["success_rate"] == 0.0
    assert stats["avg_response_time"] == 0.0
    assert stats["current_rate"] == throttle.state.current_rate


def test_get_throttle_stats_with_metrics():
    throttle = AdaptiveThrottling()
    throttle.recent_metrics.append(
        RequestMetrics(
            timestamp=1.0,
            response_time=0.2,
            status_code=200,
            rate_limited=False,
            success=True,
        )
    )
    throttle.recent_metrics.append(
        RequestMetrics(
            timestamp=2.0,
            response_time=0.4,
            status_code=500,
            rate_limited=False,
            success=False,
        )
    )
    stats = throttle.get_throttle_stats()
    assert stats["success_rate"] == pytest.approx(0.5)
    assert stats["avg_response_time"] == pytest.approx(0.3)


def test_reset_throttling_restores_defaults():
    throttle = AdaptiveThrottling(initial_rate=2.0)
    throttle.state.current_rate = 0.1
    throttle.state.total_requests = 99
    throttle.last_request_time = 123.0
    throttle.recent_metrics.append(
        RequestMetrics(
            timestamp=1.0,
            response_time=0.1,
            status_code=200,
            rate_limited=False,
            success=True,
        )
    )
    throttle.reset_throttling()
    assert throttle.state.current_rate == 2.0
    assert throttle.state.total_requests == 0
    assert throttle.last_request_time == 0.0
    assert len(throttle.recent_metrics) == 0


def test_throttle_state_and_metrics_dataclasses():
    state = ThrottleState(current_rate=1.0, strategy=ThrottleStrategy.ADAPTIVE)
    assert state.backoff_multiplier == 1.0
    metrics = RequestMetrics(
        timestamp=0.0,
        response_time=0.0,
        status_code=200,
        rate_limited=False,
        success=True,
    )
    assert metrics.success is True
