"""Coverage-focused tests for :mod:`utils.jwt_attack_response_analyzer`.

Builds baseline/attack ``ResponseDetails`` objects and exercises the uncovered
scoring, severity, evidence, and edge-case branches of the analyzer.
"""

from __future__ import annotations

from utils.jwt_attack_models import (
    AttackType,
    BaselineResponse,
    RequestDetails,
    ResponseDetails,
    VulnerabilitySeverity,
)
from utils.jwt_attack_response_analyzer import JWTAttackResponseAnalyzer

# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #


def _response(
    status_code=200,
    body="",
    response_time=0.1,
    content_length=None,
    headers=None,
):
    if content_length is None:
        content_length = len(body)
    return ResponseDetails(
        status_code=status_code,
        headers=headers or {},
        body=body,
        response_time=response_time,
        content_length=content_length,
    )


def _analyzer(baseline_resp):
    req = RequestDetails(url="http://t/", method="GET", headers={})
    baseline = BaselineResponse(request_details=req, response_details=baseline_resp)
    return JWTAttackResponseAnalyzer(baseline)


# --------------------------------------------------------------------------- #
# analyze_attack_response — full pipeline branches
# --------------------------------------------------------------------------- #


def test_analyze_authentication_bypass_critical():
    baseline = _response(status_code=401, body='{"error":"unauthorized"}')
    analyzer = _analyzer(baseline)
    attack = _response(status_code=200, body='{"success": true, "user": {"id": 1}}')
    assessment = analyzer.analyze_attack_response(attack, AttackType.ALG_NONE)
    assert assessment.is_vulnerable is True
    assert assessment.severity == VulnerabilitySeverity.CRITICAL
    assert assessment.exploitation_steps


def test_analyze_privilege_escalation_pipeline():
    # Drives the full pipeline through the privilege-escalation branch.
    baseline = _response(status_code=200, body='{"role": "user"}')
    analyzer = _analyzer(baseline)
    attack = _response(status_code=200, body='{"role": "admin"}')
    assessment = analyzer.analyze_attack_response(attack, AttackType.PRIVILEGE_ESCALATION)
    assert assessment.is_vulnerable is True


def test_analyze_identical_responses_not_vulnerable():
    body = '{"data": "same"}'
    baseline = _response(status_code=200, body=body)
    analyzer = _analyzer(baseline)
    attack = _response(status_code=200, body=body)
    assessment = analyzer.analyze_attack_response(attack, AttackType.WEAK_SECRET)
    assert assessment.is_vulnerable is False


def test_analyze_content_difference_same_status_vulnerable():
    # Same (non-2xx) status, very different large body -> content branch flags vuln.
    baseline = _response(status_code=200, body="alpha beta gamma delta " * 3)
    analyzer = _analyzer(baseline)
    attack = _response(
        status_code=200,
        body="zeta eta theta iota kappa lambda mu nu xi omicron pi rho sigma " * 3,
    )
    assessment = analyzer.analyze_attack_response(attack, AttackType.CLAIM_FUZZING)
    assert assessment.confidence_score > 0


def test_analyze_timing_difference_contributes_confidence():
    baseline = _response(status_code=200, body="hello world", response_time=0.1)
    analyzer = _analyzer(baseline)
    attack = _response(status_code=200, body="hello world", response_time=1.5)
    assessment = analyzer.analyze_attack_response(attack, AttackType.WEAK_SECRET)
    assert any("timing difference" in e.lower() for e in assessment.evidence)


def test_analyze_ambiguous_returns_manual_review_assessment():
    # Redirect response with low confidence -> ambiguous assessment path.
    baseline = _response(status_code=200, body="baseline body content here")
    analyzer = _analyzer(baseline)
    attack = _response(status_code=302, body="", content_length=0)
    assessment = analyzer.analyze_attack_response(attack, AttackType.KID_INJECTION)
    assert assessment.is_vulnerable is False
    assert "Potential" in assessment.vulnerability_type
    assert assessment.severity == VulnerabilitySeverity.MEDIUM


# --------------------------------------------------------------------------- #
# detect_authentication_bypass
# --------------------------------------------------------------------------- #


def test_detect_authentication_bypass_status_only_critical():
    # Baseline body has no failure-indicator pattern and attack has no success
    # indicator, so only the status-bypass branch fires -> stays CRITICAL.
    baseline = _response(status_code=403, body="access denied, sorry")
    analyzer = _analyzer(baseline)
    attack = _response(status_code=200, body="welcome")
    result = analyzer.detect_authentication_bypass(attack)
    assert result["is_vulnerable"] is True
    assert result["severity"] == VulnerabilitySeverity.CRITICAL


def test_detect_authentication_bypass_status_and_success():
    baseline = _response(status_code=403, body='{"error":"forbidden"}')
    analyzer = _analyzer(baseline)
    attack = _response(status_code=200, body='{"authenticated": true, "token": "abc"}')
    result = analyzer.detect_authentication_bypass(attack)
    assert result["is_vulnerable"] is True
    # NOTE: when both the status-bypass (CRITICAL) and the success-indicator
    # (HIGH) branches fire, the success branch overwrites severity with HIGH,
    # downgrading the earlier CRITICAL. See BUG report in the summary.
    assert result["severity"] == VulnerabilitySeverity.HIGH


def test_detect_authentication_bypass_success_indicator_without_401_baseline():
    baseline = _response(status_code=200, body="plain")
    analyzer = _analyzer(baseline)
    attack = _response(status_code=200, body='{"access_token": "xyz123"}')
    result = analyzer.detect_authentication_bypass(attack)
    # Success indicator present but baseline not 401/403 -> lower confidence only.
    assert result["confidence"] >= 0.4


def test_detect_authentication_bypass_failure_indicators_removed():
    baseline = _response(status_code=200, body='{"authenticated": false}')
    analyzer = _analyzer(baseline)
    attack = _response(status_code=200, body='{"data": "ok"}')
    result = analyzer.detect_authentication_bypass(attack)
    assert any("failure indicators removed" in e.lower() for e in result["evidence"])
    assert result["is_vulnerable"] is True


# --------------------------------------------------------------------------- #
# detect_privilege_escalation (standalone method)
# --------------------------------------------------------------------------- #


def test_detect_privilege_escalation_new_indicators_and_admin_content():
    baseline = _response(status_code=200, body='{"role": "user"}')
    analyzer = _analyzer(baseline)
    attack = _response(
        status_code=200,
        body='{"role": "admin"} admin_panel user_management',
    )
    result = analyzer.detect_privilege_escalation(attack)
    assert result["is_vulnerable"] is True
    assert result["severity"] == VulnerabilitySeverity.HIGH
    assert result["evidence"]


def test_detect_privilege_escalation_none():
    baseline = _response(status_code=200, body='{"role": "user"}')
    analyzer = _analyzer(baseline)
    attack = _response(status_code=200, body='{"role": "user"}')
    result = analyzer.detect_privilege_escalation(attack)
    assert result["is_vulnerable"] is False


# --------------------------------------------------------------------------- #
# detect_privilege_escalation_indicators (enhanced)
# --------------------------------------------------------------------------- #


def test_detect_privilege_escalation_indicators_json_critical():
    baseline = _response(status_code=200, body="<html>normal</html>")
    analyzer = _analyzer(baseline)
    attack = _response(status_code=200, body='{"role": "admin"}')
    result = analyzer.detect_privilege_escalation_indicators(
        attack, analyzer.baseline_response.response_details
    )
    assert result["is_vulnerable"] is True
    assert result["severity"] == VulnerabilitySeverity.CRITICAL


def test_detect_privilege_escalation_indicators_json_and_nav():
    baseline = _response(status_code=200, body="<html>normal</html>")
    analyzer = _analyzer(baseline)
    attack = _response(
        status_code=200,
        body='{"role": "admin"} <nav class="admin-nav"><a href="/admin/dashboard">x</a></nav>',
    )
    result = analyzer.detect_privilege_escalation_indicators(
        attack, analyzer.baseline_response.response_details
    )
    assert result["is_vulnerable"] is True
    # NOTE: the trailing navigation branch overwrites severity with HIGH,
    # downgrading the CRITICAL set by the privilege-JSON branch. See BUG report.
    assert result["severity"] == VulnerabilitySeverity.HIGH


# --------------------------------------------------------------------------- #
# calculate_confidence_score
# --------------------------------------------------------------------------- #


def test_calculate_confidence_score_empty():
    analyzer = _analyzer(_response())
    assert analyzer.calculate_confidence_score([], False) == 0.0


def test_calculate_confidence_score_quality_tiers():
    analyzer = _analyzer(_response())
    evidence = [
        "Authentication bypass detected",
        "Content length changed by 60 bytes",
        "some other note",
    ]
    high = analyzer.calculate_confidence_score(evidence, True)
    low = analyzer.calculate_confidence_score(evidence, False)
    assert high > low
    assert 0.0 < high <= 1.0


# --------------------------------------------------------------------------- #
# _analyze_status_codes
# --------------------------------------------------------------------------- #


def test_analyze_status_codes_success_without_bypass():
    analyzer = _analyzer(_response(status_code=500))
    attack = _response(status_code=200)
    result = analyzer._analyze_status_codes(attack, analyzer.baseline_response.response_details)
    assert result["is_vulnerable"] is True
    assert result["severity"] == VulnerabilitySeverity.HIGH


def test_analyze_status_codes_other_change():
    analyzer = _analyzer(_response(status_code=500))
    attack = _response(status_code=404)
    result = analyzer._analyze_status_codes(attack, analyzer.baseline_response.response_details)
    assert result["is_vulnerable"] is False
    assert result["confidence"] == 0.3


# --------------------------------------------------------------------------- #
# _analyze_content_differences
# --------------------------------------------------------------------------- #


def test_analyze_content_differences_significant_length():
    analyzer = _analyzer(_response(body="x"))
    attack = _response(body="y" * 200, content_length=200)
    result = analyzer._analyze_content_differences(
        attack, analyzer.baseline_response.response_details
    )
    assert result["confidence"] >= 0.3


def test_analyze_content_differences_moderate_length():
    analyzer = _analyzer(_response(body="x", content_length=10))
    attack = _response(body="y", content_length=70)
    result = analyzer._analyze_content_differences(
        attack, analyzer.baseline_response.response_details
    )
    assert any("Content length changed" in e for e in result["evidence"])


# --------------------------------------------------------------------------- #
# _analyze_timing_differences — all tiers
# --------------------------------------------------------------------------- #


def test_analyze_timing_tiers():
    analyzer = _analyzer(_response(response_time=0.0))
    for delta, needle in ((6.0, "Significant"), (3.0, "Notable"), (1.5, "Minor")):
        attack = _response(response_time=delta)
        result = analyzer._analyze_timing_differences(
            attack, analyzer.baseline_response.response_details
        )
        assert any(needle in e for e in result["evidence"])


# --------------------------------------------------------------------------- #
# _detect_success_responses
# --------------------------------------------------------------------------- #


def test_detect_success_responses_bypass():
    analyzer = _analyzer(_response(status_code=401))
    result = analyzer._detect_success_responses(_response(status_code=200))
    assert result["is_vulnerable"] is True
    assert result["severity"] == VulnerabilitySeverity.HIGH


def test_detect_success_responses_plain_success():
    analyzer = _analyzer(_response(status_code=200))
    result = analyzer._detect_success_responses(_response(status_code=204))
    assert result["is_vulnerable"] is False
    assert result["confidence"] == 0.4


# --------------------------------------------------------------------------- #
# _find_pattern_matches
# --------------------------------------------------------------------------- #


def test_find_pattern_matches_empty_text():
    analyzer = _analyzer(_response())
    assert analyzer._find_pattern_matches("", [r"anything"]) == []


def test_find_pattern_matches_invalid_regex_skipped():
    analyzer = _analyzer(_response())
    # An unbalanced bracket is an invalid regex and must be skipped silently.
    assert analyzer._find_pattern_matches("some text", ["[invalid(", "text"]) == ["text"]


# --------------------------------------------------------------------------- #
# flag_success_responses — all baseline branches
# --------------------------------------------------------------------------- #


def test_flag_success_responses_unauthorized_baseline():
    analyzer = _analyzer(_response(status_code=401))
    result = analyzer.flag_success_responses(
        _response(status_code=200), analyzer.baseline_response.response_details
    )
    assert result["severity"] == VulnerabilitySeverity.CRITICAL


def test_flag_success_responses_client_error_baseline():
    analyzer = _analyzer(_response(status_code=404))
    result = analyzer.flag_success_responses(
        _response(status_code=200), analyzer.baseline_response.response_details
    )
    assert result["is_vulnerable"] is True
    assert result["severity"] == VulnerabilitySeverity.HIGH


def test_flag_success_responses_server_error_baseline():
    analyzer = _analyzer(_response(status_code=500))
    result = analyzer.flag_success_responses(
        _response(status_code=200), analyzer.baseline_response.response_details
    )
    assert result["severity"] == VulnerabilitySeverity.MEDIUM
    assert result["is_vulnerable"] is False


def test_flag_success_responses_both_success_larger_content():
    analyzer = _analyzer(_response(status_code=200, content_length=10))
    result = analyzer.flag_success_responses(
        _response(status_code=200, content_length=500),
        analyzer.baseline_response.response_details,
    )
    assert result["severity"] == VulnerabilitySeverity.MEDIUM
    assert result["confidence"] == 0.6


# --------------------------------------------------------------------------- #
# handle_ambiguous_responses — mixed signals / short body / slow / redirect
# --------------------------------------------------------------------------- #


def test_handle_ambiguous_mixed_signals():
    analyzer = _analyzer(_response())
    attack = _response(status_code=200, body='{"error": "something failed"}', content_length=400)
    result = analyzer.handle_ambiguous_responses(attack, AttackType.ALG_NONE, 0.8)
    assert result["requires_manual_review"] is True
    assert any("Mixed signals" in e for e in result["evidence"])


def test_handle_ambiguous_short_body():
    analyzer = _analyzer(_response())
    attack = _response(status_code=200, body="ok", content_length=5)
    result = analyzer.handle_ambiguous_responses(attack, AttackType.ALG_NONE, 0.9)
    assert any("short response body" in e.lower() for e in result["evidence"])


def test_handle_ambiguous_slow_response():
    analyzer = _analyzer(_response())
    attack = _response(status_code=200, body="x" * 200, content_length=200, response_time=45.0)
    result = analyzer.handle_ambiguous_responses(attack, AttackType.ALG_NONE, 0.9)
    assert any("Slow response time" in e for e in result["evidence"])


def test_handle_ambiguous_redirect_low_priority():
    analyzer = _analyzer(_response())
    attack = _response(status_code=301, body="", content_length=0)
    result = analyzer.handle_ambiguous_responses(attack, AttackType.ALG_NONE, 0.2)
    assert result["requires_manual_review"] is True
    assert result["review_priority"] == "high"


# --------------------------------------------------------------------------- #
# _generate_exploitation_steps / _get_vulnerability_details variants
# --------------------------------------------------------------------------- #


def test_exploitation_steps_kid_injection():
    analyzer = _analyzer(_response())
    steps = analyzer._generate_exploitation_steps(AttackType.KID_INJECTION, [])
    assert any("kid" in s.lower() for s in steps)


def test_exploitation_steps_jwks_with_admin_evidence():
    analyzer = _analyzer(_response())
    steps = analyzer._generate_exploitation_steps(
        AttackType.JWKS_SPOOF, ["New admin content: admin_panel"]
    )
    assert any("admin access" in s.lower() for s in steps)


def test_exploitation_steps_privilege_escalation():
    analyzer = _analyzer(_response())
    steps = analyzer._generate_exploitation_steps(AttackType.PRIVILEGE_ESCALATION, [])
    assert any("escalate" in s.lower() for s in steps)


def test_exploitation_steps_default():
    analyzer = _analyzer(_response())
    steps = analyzer._generate_exploitation_steps(AttackType.TIMESTAMP_TAMPERING, [])
    assert steps


def test_get_vulnerability_details_variants():
    analyzer = _analyzer(_response())
    for attack_type in (
        AttackType.ALG_NONE,
        AttackType.KID_INJECTION,
        AttackType.JWKS_SPOOF,
        AttackType.PRIVILEGE_ESCALATION,
        AttackType.EXPIRATION_BYPASS,
        AttackType.PSYCHIC_SIGNATURE,
    ):
        vuln_type, remediation = analyzer._get_vulnerability_details(attack_type)
        assert vuln_type
        assert remediation


# --------------------------------------------------------------------------- #
# _escalate_severity
# --------------------------------------------------------------------------- #


def test_escalate_severity_keeps_higher():
    analyzer = _analyzer(_response())
    result = analyzer._escalate_severity(
        VulnerabilitySeverity.CRITICAL, VulnerabilitySeverity.LOW
    )
    assert result == VulnerabilitySeverity.CRITICAL
