"""
tests/test_jwt_attack_storage_cov.py

Coverage-focused tests for ``utils/jwt_attack_storage.py``.

Exercises ``AttackStorageManager`` end-to-end against the pytest ``tmp_path``
temp dir: session-id generation, directory creation, token/result/baseline
persistence, JSON + human-readable report generation, the internal
``_attack_result_to_dict`` serializer, and session file listing. Every written
file is asserted to exist and (for JSON) parsed back to verify its content.
"""

import json
from datetime import datetime, timedelta

import pytest

from utils.jwt_attack_models import (
    AttackConfiguration,
    AttackResult,
    AttackSession,
    AttackSummary,
    AttackType,
    BaselineResponse,
    RequestDetails,
    ResponseDetails,
    VulnerabilityAssessment,
    VulnerabilitySeverity,
)
from utils.jwt_attack_storage import AttackStorageManager

# ---------------------------------------------------------------------------
# Model-construction helpers (mirrors the style in test_jwt_attack_engine.py)
# ---------------------------------------------------------------------------

TARGET_URL = "https://target.example/api/account"


def _make_request_details(url=TARGET_URL):
    return RequestDetails(
        url=url,
        method="GET",
        headers={"Authorization": "Bearer token"},
        body=None,
        timestamp=datetime(2024, 1, 1, 12, 0, 0),
    )


def _make_response_details(status_code=200, body="{}"):
    return ResponseDetails(
        status_code=status_code,
        headers={"Content-Type": "application/json"},
        body=body,
        response_time=0.123,
        content_length=len(body),
        timestamp=datetime(2024, 1, 1, 12, 0, 1),
    )


def _make_assessment(
    is_vulnerable=True,
    severity=VulnerabilitySeverity.HIGH,
    confidence=0.9,
):
    return VulnerabilityAssessment(
        is_vulnerable=is_vulnerable,
        vulnerability_type="Authentication Bypass",
        severity=severity,
        evidence=["Baseline 401 -> attack 200"],
        exploitation_steps=["Swap token", "Replay request"],
        remediation_advice="Validate the JWT signature.",
        confidence_score=confidence,
    )


def _make_attack_result(
    attack_type=AttackType.ALG_NONE,
    severity=VulnerabilitySeverity.HIGH,
    is_vulnerable=True,
    status_code=200,
):
    return AttackResult(
        attack_type=attack_type,
        attack_variant="standard",
        jwt_token="header.payload.signature",
        request_details=_make_request_details(),
        response_details=_make_response_details(status_code=status_code),
        vulnerability_assessment=_make_assessment(
            is_vulnerable=is_vulnerable, severity=severity
        ),
        timestamp=datetime(2024, 1, 1, 12, 0, 2),
        success_indicators=["status_code_change"],
        baseline_comparison={"baseline_status": 401, "attack_status": status_code},
    )


def _make_baseline():
    return BaselineResponse(
        request_details=_make_request_details(),
        response_details=_make_response_details(status_code=401, body='{"error":"x"}'),
        timestamp=datetime(2024, 1, 1, 11, 59, 0),
    )


def _make_summary(
    vulnerabilities=None,
    potential=None,
    failed=None,
    with_end_time=True,
):
    config = AttackConfiguration(
        target_url=TARGET_URL,
        original_jwt="orig.jwt.token",
        custom_headers={"X-Test": "1"},
        post_data="payload=1",
        attack_vectors=[AttackType.ALG_NONE, AttackType.WEAK_SECRET],
        timeout=30,
        verify_ssl=True,
    )
    start = datetime(2024, 1, 1, 12, 0, 0)
    session = AttackSession(
        session_id="jwt_attack_test_session",
        configuration=config,
        start_time=start,
        end_time=start + timedelta(seconds=42) if with_end_time else None,
        total_attacks=4,
        successful_attacks=2,
    )
    return AttackSummary(
        session=session,
        vulnerabilities_found=vulnerabilities or [],
        potential_vulnerabilities=potential or [],
        failed_attacks=failed or [],
    )


def _manager(tmp_path):
    return AttackStorageManager(base_dir=str(tmp_path / "jwtattack"))


# ---------------------------------------------------------------------------
# generate_session_id
# ---------------------------------------------------------------------------


def test_generate_session_id_format_and_uniqueness(tmp_path):
    mgr = _manager(tmp_path)
    sid1 = mgr.generate_session_id()
    sid2 = mgr.generate_session_id()

    assert sid1.startswith("jwt_attack_")
    # jwt_attack_<YYYYMMDD>_<HHMMSS>_<8 hex> => 5 underscore-separated fields
    parts = sid1.split("_")
    assert parts[0] == "jwt" and parts[1] == "attack"
    assert len(parts[-1]) == 8
    # The unique suffix differs between consecutive calls.
    assert sid1 != sid2


# ---------------------------------------------------------------------------
# create_session_directory
# ---------------------------------------------------------------------------


def test_create_session_directory_creates_all_subdirs(tmp_path):
    mgr = _manager(tmp_path)
    mgr.create_session_directory()

    session_dir = mgr.session_dir
    assert session_dir.exists() and session_dir.is_dir()
    assert (session_dir / "tokens").is_dir()
    assert (session_dir / "responses").is_dir()
    assert (session_dir / "reports").is_dir()

    # Idempotent: a second call must not raise.
    mgr.create_session_directory()
    assert (session_dir / "tokens").is_dir()


# ---------------------------------------------------------------------------
# save_attack_token
# ---------------------------------------------------------------------------


def test_save_attack_token_without_variant_autocreates_session(tmp_path):
    mgr = _manager(tmp_path)
    # Session dir does not exist yet; save must auto-create it.
    assert not mgr.session_dir.exists()

    token = "aaa.bbb.ccc"
    path = mgr.save_attack_token(AttackType.ALG_NONE, token)

    assert path.exists()
    assert path.name == "alg_none.jwt"
    assert path.parent == mgr.session_dir / "tokens"
    assert path.read_text(encoding="utf-8") == token


def test_save_attack_token_with_variant_id(tmp_path):
    mgr = _manager(tmp_path)
    mgr.create_session_directory()

    path = mgr.save_attack_token(AttackType.WEAK_SECRET, "x.y.z", variant_id=3)

    assert path.exists()
    assert path.name == "weak_secret_variant_3.jwt"
    assert path.read_text(encoding="utf-8") == "x.y.z"


# ---------------------------------------------------------------------------
# save_attack_result
# ---------------------------------------------------------------------------


def test_save_attack_result_writes_parseable_json(tmp_path):
    mgr = _manager(tmp_path)
    result = _make_attack_result()

    path = mgr.save_attack_result(result)

    assert path.exists()
    assert path.parent == mgr.session_dir / "responses"
    assert path.name.startswith("alg_none_") and path.name.endswith("_result.json")

    data = json.loads(path.read_text(encoding="utf-8"))
    assert data["attack_type"] == "alg_none"
    assert data["attack_variant"] == "standard"
    assert data["jwt_token"] == "header.payload.signature"
    assert data["request_details"]["url"] == TARGET_URL
    assert data["response_details"]["status_code"] == 200
    assert data["vulnerability_assessment"]["is_vulnerable"] is True
    assert data["vulnerability_assessment"]["severity"] == "High"
    assert data["vulnerability_assessment"]["confidence_score"] == 0.9
    assert data["success_indicators"] == ["status_code_change"]
    assert data["baseline_comparison"]["baseline_status"] == 401


# ---------------------------------------------------------------------------
# save_baseline_response
# ---------------------------------------------------------------------------


def test_save_baseline_response_writes_parseable_json(tmp_path):
    mgr = _manager(tmp_path)
    baseline = _make_baseline()

    path = mgr.save_baseline_response(baseline)

    assert path.exists()
    assert path.name == "baseline_response.json"
    assert path.parent == mgr.session_dir

    data = json.loads(path.read_text(encoding="utf-8"))
    assert data["request_details"]["method"] == "GET"
    assert data["response_details"]["status_code"] == 401
    assert data["response_details"]["body"] == '{"error":"x"}'


# ---------------------------------------------------------------------------
# generate_attack_report (JSON)
# ---------------------------------------------------------------------------


def test_generate_attack_report_structure(tmp_path):
    mgr = _manager(tmp_path)
    critical = _make_attack_result(severity=VulnerabilitySeverity.CRITICAL)
    high = _make_attack_result(
        attack_type=AttackType.WEAK_SECRET, severity=VulnerabilitySeverity.HIGH
    )
    potential = _make_attack_result(
        attack_type=AttackType.KID_INJECTION, is_vulnerable=False, status_code=500
    )
    failed = _make_attack_result(
        attack_type=AttackType.NULL_SIGNATURE, is_vulnerable=False, status_code=403
    )
    summary = _make_summary(
        vulnerabilities=[critical, high],
        potential=[potential],
        failed=[failed],
    )

    path = mgr.generate_attack_report(summary)

    assert path.exists()
    assert path.parent == mgr.session_dir / "reports"
    assert path.name == "attack_report.json"

    data = json.loads(path.read_text(encoding="utf-8"))

    # session_info block
    assert data["session_info"]["session_id"] == "jwt_attack_test_session"
    assert data["session_info"]["duration_seconds"] == 42.0
    assert data["session_info"]["total_attacks"] == 4
    assert data["session_info"]["successful_attacks"] == 2
    assert data["session_info"]["success_rate"] == 50.0
    assert data["session_info"]["end_time"] is not None

    # configuration block
    assert data["configuration"]["target_url"] == TARGET_URL
    assert data["configuration"]["attack_vectors"] == ["alg_none", "weak_secret"]
    assert data["configuration"]["custom_headers"] == {"X-Test": "1"}
    assert data["configuration"]["timeout"] == 30
    assert data["configuration"]["verify_ssl"] is True

    # summary block
    assert data["summary"]["vulnerabilities_found"] == 2
    assert data["summary"]["potential_vulnerabilities"] == 1
    assert data["summary"]["failed_attacks"] == 1
    assert data["summary"]["critical_vulnerabilities"] == 1
    assert data["summary"]["high_vulnerabilities"] == 1
    assert data["summary"]["has_critical_findings"] is True
    assert data["summary"]["has_high_findings"] is True

    # nested result lists use the compact _attack_result_to_dict shape
    assert len(data["vulnerabilities"]) == 2
    assert len(data["potential_vulnerabilities"]) == 1
    assert len(data["failed_attacks"]) == 1
    first = data["vulnerabilities"][0]
    assert first["attack_type"] == "alg_none"
    assert first["vulnerability_assessment"]["severity"] == "Critical"
    assert "status_code" in first["response_details"]


def test_generate_attack_report_handles_no_end_time(tmp_path):
    mgr = _manager(tmp_path)
    summary = _make_summary(with_end_time=False)

    path = mgr.generate_attack_report(summary)
    data = json.loads(path.read_text(encoding="utf-8"))

    assert data["session_info"]["end_time"] is None
    assert data["session_info"]["duration_seconds"] is None


# ---------------------------------------------------------------------------
# generate_human_readable_report (text)
# ---------------------------------------------------------------------------


def test_generate_human_readable_report_contains_key_text(tmp_path):
    mgr = _manager(tmp_path)
    vuln = _make_attack_result(severity=VulnerabilitySeverity.CRITICAL)
    potential = _make_attack_result(
        attack_type=AttackType.KID_INJECTION, is_vulnerable=False, status_code=500
    )
    summary = _make_summary(vulnerabilities=[vuln], potential=[potential])

    path = mgr.generate_human_readable_report(summary)

    assert path.exists()
    assert path.name == "attack_report.txt"

    text = path.read_text(encoding="utf-8")
    assert "JWT ATTACK TESTING REPORT" in text
    assert "SESSION INFORMATION" in text
    assert "jwt_attack_test_session" in text
    assert TARGET_URL in text
    assert "Duration: 42.00 seconds" in text
    assert "Success Rate: 50.0%" in text
    assert "ATTACK SUMMARY" in text
    assert "CONFIRMED VULNERABILITIES" in text
    assert "ALG_NONE - Critical" in text
    assert "POTENTIAL VULNERABILITIES (MANUAL REVIEW REQUIRED)" in text
    assert "KID_INJECTION" in text
    assert "Report generated by APILeaks JWT Attack Tester" in text


def test_generate_human_readable_report_without_findings_or_end_time(tmp_path):
    mgr = _manager(tmp_path)
    summary = _make_summary(with_end_time=False)

    path = mgr.generate_human_readable_report(summary)
    text = path.read_text(encoding="utf-8")

    # No end_time => the Duration/End Time lines are skipped.
    assert "End Time:" not in text
    assert "Duration:" not in text
    # No vulnerabilities => the confirmed/potential sections are omitted.
    assert "CONFIRMED VULNERABILITIES" not in text
    assert "POTENTIAL VULNERABILITIES" not in text
    assert "Vulnerabilities Found: 0" in text


# ---------------------------------------------------------------------------
# _attack_result_to_dict
# ---------------------------------------------------------------------------


def test_attack_result_to_dict_shape(tmp_path):
    mgr = _manager(tmp_path)
    result = _make_attack_result(severity=VulnerabilitySeverity.MEDIUM)

    d = mgr._attack_result_to_dict(result)

    assert d["attack_type"] == "alg_none"
    assert d["attack_variant"] == "standard"
    assert d["timestamp"] == datetime(2024, 1, 1, 12, 0, 2).isoformat()
    assessment = d["vulnerability_assessment"]
    assert assessment["is_vulnerable"] is True
    assert assessment["vulnerability_type"] == "Authentication Bypass"
    assert assessment["severity"] == "Medium"
    assert assessment["confidence_score"] == 0.9
    assert assessment["evidence"] == ["Baseline 401 -> attack 200"]
    assert assessment["exploitation_steps"] == ["Swap token", "Replay request"]
    response = d["response_details"]
    assert response["status_code"] == 200
    assert response["response_time"] == 0.123
    assert "content_length" in response
    # The compact dict intentionally omits request_details / jwt_token.
    assert "request_details" not in d
    assert "jwt_token" not in d


# ---------------------------------------------------------------------------
# get_session_directory
# ---------------------------------------------------------------------------


def test_get_session_directory_matches_session_dir(tmp_path):
    mgr = _manager(tmp_path)
    assert mgr.get_session_directory() == mgr.session_dir
    assert mgr.session_id in str(mgr.get_session_directory())


# ---------------------------------------------------------------------------
# list_session_files
# ---------------------------------------------------------------------------


def test_list_session_files_empty_when_no_directory(tmp_path):
    mgr = _manager(tmp_path)
    assert not mgr.session_dir.exists()

    listing = mgr.list_session_files()
    assert listing == {"tokens": [], "responses": [], "reports": []}


def test_list_session_files_populated(tmp_path):
    mgr = _manager(tmp_path)
    mgr.save_attack_token(AttackType.ALG_NONE, "a.b.c")
    mgr.save_attack_token(AttackType.WEAK_SECRET, "d.e.f", variant_id=1)
    mgr.save_attack_result(_make_attack_result())
    summary = _make_summary(vulnerabilities=[_make_attack_result()])
    mgr.generate_attack_report(summary)
    mgr.generate_human_readable_report(summary)

    listing = mgr.list_session_files()

    assert len(listing["tokens"]) == 2
    assert all(p.suffix == ".jwt" for p in listing["tokens"])
    assert len(listing["responses"]) == 1
    assert all(p.suffix == ".json" for p in listing["responses"])
    # reports glob("*") picks up both the JSON and the TXT report.
    report_names = {p.name for p in listing["reports"]}
    assert report_names == {"attack_report.json", "attack_report.txt"}


def test_list_session_files_existing_but_empty_subdirs(tmp_path):
    mgr = _manager(tmp_path)
    mgr.create_session_directory()

    listing = mgr.list_session_files()
    assert listing == {"tokens": [], "responses": [], "reports": []}


# ---------------------------------------------------------------------------
# Error-handling paths
#
# Each persistence method wraps its work in a try/except that logs and
# re-raises. These tests force the underlying filesystem call to fail and
# assert the exception propagates, exercising the except branches.
# ---------------------------------------------------------------------------


def _raise_open(*args, **kwargs):
    raise OSError("boom")


def test_create_session_directory_reraises_on_mkdir_failure(tmp_path, monkeypatch):
    mgr = _manager(tmp_path)

    def _boom(*args, **kwargs):
        raise OSError("mkdir failed")

    monkeypatch.setattr("pathlib.Path.mkdir", _boom)

    with pytest.raises(OSError, match="mkdir failed"):
        mgr.create_session_directory()


def test_save_attack_token_reraises_on_write_failure(tmp_path, monkeypatch):
    mgr = _manager(tmp_path)
    mgr.create_session_directory()
    monkeypatch.setattr("builtins.open", _raise_open)

    with pytest.raises(OSError, match="boom"):
        mgr.save_attack_token(AttackType.ALG_NONE, "a.b.c")


def test_save_attack_result_reraises_on_write_failure(tmp_path, monkeypatch):
    mgr = _manager(tmp_path)
    mgr.create_session_directory()
    monkeypatch.setattr("builtins.open", _raise_open)

    with pytest.raises(OSError, match="boom"):
        mgr.save_attack_result(_make_attack_result())


def test_save_baseline_response_reraises_on_write_failure(tmp_path, monkeypatch):
    mgr = _manager(tmp_path)
    mgr.create_session_directory()
    monkeypatch.setattr("builtins.open", _raise_open)

    with pytest.raises(OSError, match="boom"):
        mgr.save_baseline_response(_make_baseline())


def test_generate_attack_report_reraises_on_write_failure(tmp_path, monkeypatch):
    mgr = _manager(tmp_path)
    mgr.create_session_directory()
    monkeypatch.setattr("builtins.open", _raise_open)

    with pytest.raises(OSError, match="boom"):
        mgr.generate_attack_report(_make_summary())


def test_generate_human_readable_report_reraises_on_write_failure(tmp_path, monkeypatch):
    mgr = _manager(tmp_path)
    mgr.create_session_directory()
    monkeypatch.setattr("builtins.open", _raise_open)

    with pytest.raises(OSError, match="boom"):
        mgr.generate_human_readable_report(_make_summary())
