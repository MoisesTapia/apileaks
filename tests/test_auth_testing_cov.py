"""
Coverage-focused tests for ``modules/owasp/auth_testing.py``.

These tests exercise the OWASP API2 "Broken Authentication" advanced sub-attack
methods that the main module test file does not reach: OTP brute-force / race,
password spraying / brute-force, IP-header rate-limit bypass, timing oracle,
token-revocation race, secret-in-URL, MFA bypass, reset-token predictability and
OAuth-flow abuse, plus their helpers and gating branches.

Everything runs offline against a ``Mock(spec=HTTPRequestEngine)`` whose
``request`` is an ``AsyncMock`` returning canned ``Response`` objects. No source,
config or existing test is modified. Aggressive probes are enabled by setting the
``allow_aggressive`` / ``allow_destructive`` opt-in flags on the config (they are
fail-closed by default).
"""

import asyncio
from unittest.mock import AsyncMock, Mock

import pytest

from core.config import AuthContext, AuthTestingConfig, AuthType, Severity
from modules.owasp.auth_testing import (
    AuthenticationTestingModule,
    OAuthFlowInputs,
)
from utils.http_client import HTTPRequestEngine, Response

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _resp(status_code, body="", url="https://api.example.com/data",
          headers=None, elapsed=0.1, method="POST"):
    """Build a Response using the dataclass positional field order."""
    content = body.encode() if isinstance(body, str) else body
    text = body if isinstance(body, str) else body.decode(errors="ignore")
    return Response(
        status_code,
        headers if headers is not None else {"content-type": "application/json"},
        content, text, url, elapsed, method,
    )


def _make_module(contexts=None, **config_overrides):
    """Create a module with a Mock HTTP client and optional config overrides."""
    config = AuthTestingConfig()
    for key, value in config_overrides.items():
        setattr(config, key, value)
    http_client = Mock(spec=HTTPRequestEngine)
    http_client.request = AsyncMock()
    http_client.set_auth_context = Mock()
    http_client.current_auth_context = None
    module = AuthenticationTestingModule(config, http_client, contexts or [])
    return module, http_client


def _aggressive(**overrides):
    """Config overrides that enable aggressive probing (opt-in on, safe mode off)."""
    base = {"safe_mode": False, "allow_aggressive": True}
    base.update(overrides)
    return base


class _Ep:
    def __init__(self, url, method="POST"):
        self.url = url
        self.method = method


# ===========================================================================
# Gating helpers
# ===========================================================================

def test_aggressive_allowed_gate_matrix():
    # opt-in on + safe mode off => allowed
    module, _ = _make_module(**_aggressive())
    assert module._aggressive_allowed() is True
    # opt-in on but safe mode on => blocked
    module, _ = _make_module(safe_mode=True, allow_aggressive=True)
    assert module._aggressive_allowed() is False
    # opt-in off => blocked
    module, _ = _make_module(safe_mode=False, allow_aggressive=False)
    assert module._aggressive_allowed() is False


def test_reset_request_allowed_gate_matrix():
    module, _ = _make_module(safe_mode=False, allow_destructive=True)
    assert module._reset_request_allowed() is True
    module, _ = _make_module(safe_mode=True, allow_destructive=True)
    assert module._reset_request_allowed() is False
    module, _ = _make_module(safe_mode=False, allow_destructive=False)
    assert module._reset_request_allowed() is False


# ===========================================================================
# Success-detection helpers: _otp_attempt_succeeded / _login_attempt_succeeded
# ===========================================================================

def test_otp_attempt_succeeded_rules():
    # success_match: regex found => success
    module, _ = _make_module(otp_success_match="welcome")
    assert module._otp_attempt_succeeded(_resp(200, "welcome home")) is True
    assert module._otp_attempt_succeeded(_resp(200, "nope")) is False
    # bad success regex => falls back to is_success
    module, _ = _make_module(otp_success_match="(")
    assert module._otp_attempt_succeeded(_resp(200, "x")) is True
    assert module._otp_attempt_succeeded(_resp(401, "x")) is False
    # failure_match: regex ABSENT => success
    module, _ = _make_module(otp_failure_match="invalid")
    assert module._otp_attempt_succeeded(_resp(200, "all good")) is True
    assert module._otp_attempt_succeeded(_resp(200, "invalid otp")) is False
    # bad failure regex => falls back to is_success
    module, _ = _make_module(otp_failure_match="(")
    assert module._otp_attempt_succeeded(_resp(200, "x")) is True
    # filter_size: size != filtered size => success
    module, _ = _make_module(otp_filter_size=5)
    assert module._otp_attempt_succeeded(_resp(200, "abc")) is True     # len 3 != 5
    assert module._otp_attempt_succeeded(_resp(200, "abcde")) is False  # len 5 == 5
    # default 2xx
    module, _ = _make_module()
    assert module._otp_attempt_succeeded(_resp(204, "")) is True
    assert module._otp_attempt_succeeded(_resp(403, "")) is False


def test_login_attempt_succeeded_rules():
    module, _ = _make_module(success_match="token")
    assert module._login_attempt_succeeded(_resp(200, '{"token":"x"}')) is True
    assert module._login_attempt_succeeded(_resp(200, "no")) is False
    module, _ = _make_module(success_match="(")
    assert module._login_attempt_succeeded(_resp(200, "x")) is True
    module, _ = _make_module(failure_match="Invalid credentials")
    assert module._login_attempt_succeeded(_resp(200, "ok")) is True
    assert module._login_attempt_succeeded(_resp(200, "Invalid credentials")) is False
    module, _ = _make_module(failure_match="(")
    assert module._login_attempt_succeeded(_resp(200, "x")) is True
    module, _ = _make_module(success_status_codes=[302])
    assert module._login_attempt_succeeded(_resp(302, "")) is True
    assert module._login_attempt_succeeded(_resp(200, "")) is False
    module, _ = _make_module()
    assert module._login_attempt_succeeded(_resp(201, "")) is True
    assert module._login_attempt_succeeded(_resp(401, "")) is False


def test_generate_otp_codes():
    module, _ = _make_module()
    codes = module._generate_otp_codes(4)
    assert len(codes) == 10000
    assert codes[0] == "0000"
    assert codes[-1] == "9999"


def test_compute_timing_stats():
    module, _ = _make_module()
    empty = module._compute_timing_stats([])
    assert empty == {"mean": 0.0, "stddev": 0.0, "min": 0.0, "max": 0.0}
    stats = module._compute_timing_stats([1.0, 2.0, 3.0])
    assert stats["mean"] == 2.0
    assert stats["min"] == 1.0
    assert stats["max"] == 3.0
    assert round(stats["stddev"], 6) == round((2.0 / 3) ** 0.5, 6)


def test_build_ip_spoof_header():
    module, _ = _make_module()
    assert module._build_ip_spoof_header("X-Forwarded-For", 0) == {"X-Forwarded-For": "192.0.2.1"}
    fwd = module._build_ip_spoof_header("Forwarded", 4)
    assert fwd == {"Forwarded": "for=192.0.2.5;proto=https"}


def test_build_login_request_kwargs_modes():
    # JSON (default)
    module, _ = _make_module()
    method, url, kwargs = module._build_login_request_kwargs(
        "https://x/login", "u", "p"
    )
    assert method == "POST"
    assert kwargs["json"] == {"username": "u", "password": "p"}
    # form
    module, _ = _make_module(login_send_mode="form")
    _, _, kwargs = module._build_login_request_kwargs("https://x/login", "u", "p")
    assert kwargs["data"] == {"username": "u", "password": "p"}
    assert "x-www-form-urlencoded" in kwargs["headers"]["Content-Type"]
    # query
    module, _ = _make_module(login_send_mode="query", login_method="GET")
    method, url, kwargs = module._build_login_request_kwargs(
        "https://x/login?foo=bar", "u", "p"
    )
    assert method == "GET"
    assert "username=u" in url and "password=p" in url and "foo=bar" in url
    assert kwargs == {}
    # xml
    module, _ = _make_module(login_send_mode="xml")
    _, _, kwargs = module._build_login_request_kwargs("https://x/login", "u<", "p&")
    assert "application/xml" in kwargs["headers"]["Content-Type"]
    assert "<username>u&lt;</username>" in kwargs["data"]


# ===========================================================================
# Wordlist loaders
# ===========================================================================

def test_load_users_wordlist(tmp_path):
    # not configured
    module, _ = _make_module()
    assert module._load_users_wordlist() == []
    # missing file
    module, _ = _make_module(users_wordlist=str(tmp_path / "missing.txt"))
    assert module._load_users_wordlist() == []
    # valid file (comments + blanks skipped)
    f = tmp_path / "users.txt"
    f.write_text("# comment\nalice\n\nbob\n")
    module, _ = _make_module(users_wordlist=str(f))
    assert module._load_users_wordlist() == ["alice", "bob"]


def test_load_users_wordlist_oserror(tmp_path):
    # Point at a directory so read_text raises OSError.
    module, _ = _make_module(users_wordlist=str(tmp_path))
    assert module._load_users_wordlist() == []


def test_load_passwords_wordlist(tmp_path):
    module, _ = _make_module()
    assert module._load_passwords_wordlist() == []
    module, _ = _make_module(passwords_wordlist=str(tmp_path / "missing.txt"))
    assert module._load_passwords_wordlist() == []
    f = tmp_path / "pw.txt"
    f.write_text("# c\npassword1\nhunter2\n")
    module, _ = _make_module(passwords_wordlist=str(f))
    assert module._load_passwords_wordlist() == ["password1", "hunter2"]


def test_load_passwords_wordlist_oserror(tmp_path):
    module, _ = _make_module(passwords_wordlist=str(tmp_path))
    assert module._load_passwords_wordlist() == []


# ===========================================================================
# _detect_login_endpoints
# ===========================================================================

def test_detect_login_endpoints():
    module, _ = _make_module()
    endpoints = [
        _Ep("https://api.example.com/api/login", "POST"),
        _Ep("https://api.example.com/users", "GET"),       # not login
        _Ep("https://api.example.com/signin", "GET"),       # login path but GET
        _Ep("https://api.example.com/token", "PUT"),
    ]
    detected = module._detect_login_endpoints(endpoints)
    assert "https://api.example.com/api/login" in detected
    assert "https://api.example.com/token" in detected
    assert "https://api.example.com/users" not in detected
    assert "https://api.example.com/signin" not in detected


# ===========================================================================
# _test_rate_limiting
# ===========================================================================

def test_rate_limiting_skipped_when_not_aggressive():
    module, http_client = _make_module()  # not aggressive
    findings = asyncio.run(module._test_rate_limiting("https://x/login"))
    assert findings == []
    http_client.request.assert_not_called()


def test_rate_limiting_no_findings_when_throttled():
    module, http_client = _make_module(**_aggressive(rate_limit_attempts=5))
    http_client.request = AsyncMock(return_value=_resp(429, "slow down"))
    findings = asyncio.run(module._test_rate_limiting("https://x/login"))
    assert findings == []


def test_rate_limiting_reports_when_no_throttle():
    module, http_client = _make_module(**_aggressive(rate_limit_attempts=3))
    http_client.request = AsyncMock(return_value=_resp(401, "bad creds"))
    findings = asyncio.run(module._test_rate_limiting("https://x/login"))
    cats = {f.category for f in findings}
    assert "AUTH_NO_RATE_LIMITING" in cats
    assert "AUTH_CREDENTIAL_STUFFING_EXPOSURE" in cats


def test_rate_limiting_no_observable_responses():
    module, http_client = _make_module(**_aggressive(rate_limit_attempts=3))
    http_client.request = AsyncMock(side_effect=RuntimeError("boom"))
    findings = asyncio.run(module._test_rate_limiting("https://x/login"))
    assert findings == []


# ===========================================================================
# _test_revocation_race
# ===========================================================================

def test_revocation_race_skipped_when_not_aggressive():
    module, _ = _make_module()
    findings = asyncio.run(
        module._test_revocation_race("tok", "https://x/logout", "https://x/me")
    )
    assert findings == []


def test_revocation_race_no_token():
    module, _ = _make_module(**_aggressive())
    findings = asyncio.run(
        module._test_revocation_race("", "https://x/logout", "https://x/me")
    )
    assert findings == []


def test_revocation_race_bound_too_small():
    module, _ = _make_module(**_aggressive(revocation_race_requests=1))
    findings = asyncio.run(
        module._test_revocation_race("tok", "https://x/logout", "https://x/me")
    )
    assert findings == []


def test_revocation_race_logout_not_accepted():
    module, http_client = _make_module(**_aggressive(revocation_race_requests=4))

    async def side_effect(method, url, **kwargs):
        if "logout" in url:
            return _resp(500, "err", url)
        return _resp(200, "ok", url)

    http_client.request.side_effect = side_effect
    findings = asyncio.run(
        module._test_revocation_race("tok", "https://x/logout", "https://x/me")
    )
    assert findings == []


def test_revocation_race_token_not_accepted_after_logout():
    module, http_client = _make_module(**_aggressive(revocation_race_requests=4))

    async def side_effect(method, url, **kwargs):
        if "logout" in url:
            return _resp(200, "bye", url)
        return _resp(401, "revoked", url)

    http_client.request.side_effect = side_effect
    findings = asyncio.run(
        module._test_revocation_race("tok", "https://x/logout", "https://x/me")
    )
    assert findings == []


def test_revocation_race_detected():
    module, http_client = _make_module(**_aggressive(revocation_race_requests=4))

    async def side_effect(method, url, **kwargs):
        if "logout" in url:
            return _resp(200, "bye", url)
        return _resp(200, '{"ok":1}', url)

    http_client.request.side_effect = side_effect
    findings = asyncio.run(
        module._test_revocation_race("tok", "https://x/logout", "https://x/me")
    )
    assert len(findings) == 1
    assert findings[0].category == "AUTH_TOKEN_REVOCATION_RACE"
    assert findings[0].severity == Severity.HIGH


def test_revocation_race_protected_request_exception():
    module, http_client = _make_module(**_aggressive(revocation_race_requests=4))
    calls = {"n": 0}

    async def side_effect(method, url, **kwargs):
        if "logout" in url:
            return _resp(200, "bye", url)
        calls["n"] += 1
        if calls["n"] == 1:
            raise RuntimeError("network")
        return _resp(200, "ok", url)

    http_client.request.side_effect = side_effect
    findings = asyncio.run(
        module._test_revocation_race("tok", "https://x/logout", "https://x/me")
    )
    assert len(findings) == 1


# ===========================================================================
# _test_otp_brute_force
# ===========================================================================

def test_otp_brute_force_skipped_when_not_aggressive():
    module, _ = _make_module(otp_endpoint="https://x/otp", otp_session_token="s")
    assert asyncio.run(module._test_otp_brute_force()) == []


def test_otp_brute_force_no_endpoint():
    module, _ = _make_module(**_aggressive(otp_session_token="s"))
    assert asyncio.run(module._test_otp_brute_force()) == []


def test_otp_brute_force_no_session_or_extra():
    module, _ = _make_module(**_aggressive(otp_endpoint="https://x/otp"))
    assert asyncio.run(module._test_otp_brute_force()) == []


def test_otp_brute_force_success():
    module, http_client = _make_module(
        **_aggressive(otp_endpoint="https://x/otp", otp_session_token="s",
                      otp_digits=4, rate_limit_attempts=5)
    )
    calls = {"n": 0}

    async def side_effect(method, url, **kwargs):
        calls["n"] += 1
        if calls["n"] == 3:
            return _resp(200, '{"access":"granted"}', url)
        return _resp(401, "nope", url)

    http_client.request.side_effect = side_effect
    findings = asyncio.run(module._test_otp_brute_force())
    assert len(findings) == 1
    assert findings[0].category == "AUTH_OTP_BRUTEFORCE_SUCCESS"
    assert findings[0].severity == Severity.CRITICAL


def test_otp_brute_force_no_rate_limiting():
    module, http_client = _make_module(
        **_aggressive(otp_endpoint="https://x/otp", otp_session_token="s",
                      otp_digits=4, rate_limit_attempts=4)
    )
    http_client.request = AsyncMock(return_value=_resp(401, "bad otp"))
    findings = asyncio.run(module._test_otp_brute_force())
    assert len(findings) == 1
    assert findings[0].category == "AUTH_OTP_NO_RATE_LIMITING"


def test_otp_brute_force_throttled():
    module, http_client = _make_module(
        **_aggressive(otp_endpoint="https://x/otp", otp_session_token="s",
                      otp_digits=4, rate_limit_attempts=4)
    )
    http_client.request = AsyncMock(return_value=_resp(429, "rate limit"))
    findings = asyncio.run(module._test_otp_brute_force())
    assert findings == []


def test_otp_brute_force_all_requests_fail():
    module, http_client = _make_module(
        **_aggressive(otp_endpoint="https://x/otp", otp_session_token="s",
                      otp_digits=4, rate_limit_attempts=3)
    )
    http_client.request = AsyncMock(side_effect=RuntimeError("down"))
    findings = asyncio.run(module._test_otp_brute_force())
    assert findings == []


def test_otp_brute_force_extra_fields_no_session():
    module, http_client = _make_module(
        **_aggressive(otp_endpoint="https://x/otp", otp_digits=4,
                      rate_limit_attempts=2,
                      otp_extra_fields={"Email": "a@b.c"})
    )
    http_client.request = AsyncMock(return_value=_resp(401, "bad"))
    findings = asyncio.run(module._test_otp_brute_force())
    assert len(findings) == 1
    assert findings[0].category == "AUTH_OTP_NO_RATE_LIMITING"


def test_otp_brute_force_exhaustive():
    module, http_client = _make_module(
        **_aggressive(otp_endpoint="https://x/otp", otp_session_token="s",
                      otp_digits=4, otp_exhaustive=True)
    )
    # Return 429 immediately so the exhaustive loop stops after one request.
    http_client.request = AsyncMock(return_value=_resp(429, "stop"))
    findings = asyncio.run(module._test_otp_brute_force())
    assert findings == []


# ===========================================================================
# _test_otp_race_condition
# ===========================================================================

def test_otp_race_skipped_when_not_aggressive():
    module, _ = _make_module(otp_endpoint="https://x/otp", otp_session_token="s")
    assert asyncio.run(module._test_otp_race_condition()) == []


def test_otp_race_missing_inputs():
    module, _ = _make_module(**_aggressive(otp_endpoint="https://x/otp"))
    assert asyncio.run(module._test_otp_race_condition()) == []


def test_otp_race_no_accepted():
    module, http_client = _make_module(
        **_aggressive(otp_endpoint="https://x/otp", otp_session_token="s",
                      otp_race_concurrency=3)
    )
    http_client.request = AsyncMock(return_value=_resp(401, "bad"))
    findings = asyncio.run(module._test_otp_race_condition())
    assert findings == []


def test_otp_race_detected():
    module, http_client = _make_module(
        **_aggressive(otp_endpoint="https://x/otp", otp_session_token="s",
                      otp_race_concurrency=4)
    )
    http_client.request = AsyncMock(return_value=_resp(200, '{"ok":1}'))
    findings = asyncio.run(module._test_otp_race_condition())
    assert len(findings) == 1
    assert findings[0].category == "AUTH_OTP_RACE_CONDITION"
    assert findings[0].severity == Severity.CRITICAL


def test_otp_race_gather_exception_filtered():
    module, http_client = _make_module(
        **_aggressive(otp_endpoint="https://x/otp", otp_session_token="s",
                      otp_race_concurrency=3)
    )
    calls = {"n": 0}

    async def side_effect(method, url, **kwargs):
        calls["n"] += 1
        if calls["n"] == 1:
            raise RuntimeError("boom")
        return _resp(200, "ok")

    http_client.request.side_effect = side_effect
    findings = asyncio.run(module._test_otp_race_condition())
    # Surviving accepted responses still trigger a finding.
    assert len(findings) == 1
    assert findings[0].category == "AUTH_OTP_RACE_CONDITION"


# ===========================================================================
# _test_ip_header_rate_limit_bypass
# ===========================================================================

def test_ip_bypass_skipped_when_not_aggressive():
    module, _ = _make_module()
    assert asyncio.run(module._test_ip_header_rate_limit_bypass("https://x/login")) == []


def test_ip_bypass_detected():
    module, http_client = _make_module(**_aggressive(ip_rotation_burst=2))
    http_client.request = AsyncMock(return_value=_resp(401, "bad creds"))
    findings = asyncio.run(module._test_ip_header_rate_limit_bypass("https://x/login"))
    assert len(findings) == 1
    assert findings[0].category == "AUTH_RATE_LIMIT_IP_BYPASS"
    assert findings[0].severity == Severity.HIGH


def test_ip_bypass_throttled_no_finding():
    module, http_client = _make_module(**_aggressive(ip_rotation_burst=2))
    http_client.request = AsyncMock(return_value=_resp(429, "rate limited"))
    findings = asyncio.run(module._test_ip_header_rate_limit_bypass("https://x/login"))
    assert findings == []


def test_ip_bypass_request_exception():
    module, http_client = _make_module(**_aggressive(ip_rotation_burst=2))
    http_client.request = AsyncMock(side_effect=RuntimeError("net"))
    findings = asyncio.run(module._test_ip_header_rate_limit_bypass("https://x/login"))
    assert findings == []


# ===========================================================================
# _test_password_spraying
# ===========================================================================

def test_spray_skipped_when_not_aggressive(tmp_path):
    module, _ = _make_module()
    assert asyncio.run(module._test_password_spraying("https://x/login")) == []


def test_spray_no_password():
    module, _ = _make_module(**_aggressive())
    assert asyncio.run(module._test_password_spraying("https://x/login")) == []


def test_spray_no_users(tmp_path):
    module, _ = _make_module(**_aggressive(spray_password="Spring2024!"))
    assert asyncio.run(module._test_password_spraying("https://x/login")) == []


def _users_file(tmp_path, names=("alice", "bob", "carol")):
    f = tmp_path / "users.txt"
    f.write_text("\n".join(names) + "\n")
    return str(f)


def test_spray_valid_credential(tmp_path):
    module, http_client = _make_module(
        **_aggressive(spray_password="Spring2024!",
                      users_wordlist=_users_file(tmp_path))
    )
    calls = {"n": 0}

    async def side_effect(method, url, **kwargs):
        calls["n"] += 1
        if calls["n"] == 2:
            return _resp(200, '{"token":"x"}', url)
        return _resp(401, "bad", url)

    http_client.request.side_effect = side_effect
    findings = asyncio.run(module._test_password_spraying("https://x/login"))
    assert len(findings) == 1
    assert findings[0].category == "AUTH_PASSWORD_SPRAY_VALID_CREDENTIAL"
    assert "Spring2024!" not in findings[0].evidence


def test_spray_no_detection(tmp_path):
    module, http_client = _make_module(
        **_aggressive(spray_password="Spring2024!",
                      users_wordlist=_users_file(tmp_path))
    )
    http_client.request = AsyncMock(return_value=_resp(401, "bad"))
    findings = asyncio.run(module._test_password_spraying("https://x/login"))
    assert len(findings) == 1
    assert findings[0].category == "AUTH_PASSWORD_SPRAY_NO_DETECTION"


def test_spray_global_throttle(tmp_path):
    module, http_client = _make_module(
        **_aggressive(spray_password="Spring2024!",
                      users_wordlist=_users_file(tmp_path))
    )
    http_client.request = AsyncMock(return_value=_resp(429, "rate limit"))
    findings = asyncio.run(module._test_password_spraying("https://x/login"))
    assert findings == []


def test_spray_request_exception(tmp_path):
    module, http_client = _make_module(
        **_aggressive(spray_password="Spring2024!",
                      users_wordlist=_users_file(tmp_path))
    )
    http_client.request = AsyncMock(side_effect=RuntimeError("net"))
    findings = asyncio.run(module._test_password_spraying("https://x/login"))
    assert findings == []


# ===========================================================================
# _test_password_brute_force
# ===========================================================================

def _pw_file(tmp_path, pwds=("a", "b", "c")):
    f = tmp_path / "pw.txt"
    f.write_text("\n".join(pwds) + "\n")
    return str(f)


def test_brute_skipped_when_not_aggressive():
    module, _ = _make_module()
    assert asyncio.run(module._test_password_brute_force("https://x/login")) == []


def test_brute_no_username():
    module, _ = _make_module(**_aggressive())
    assert asyncio.run(module._test_password_brute_force("https://x/login")) == []


def test_brute_no_passwords():
    module, _ = _make_module(**_aggressive(brute_username="admin"))
    assert asyncio.run(module._test_password_brute_force("https://x/login")) == []


def test_brute_valid_credential(tmp_path):
    module, http_client = _make_module(
        **_aggressive(brute_username="admin", passwords_wordlist=_pw_file(tmp_path))
    )
    calls = {"n": 0}

    async def side_effect(method, url, **kwargs):
        calls["n"] += 1
        if calls["n"] == 2:
            return _resp(200, '{"token":"x"}', url)
        return _resp(401, "bad", url)

    http_client.request.side_effect = side_effect
    findings = asyncio.run(module._test_password_brute_force("https://x/login"))
    assert len(findings) == 1
    assert findings[0].category == "AUTH_PASSWORD_BRUTE_FORCE_VALID_CREDENTIAL"


def test_brute_no_lockout(tmp_path):
    module, http_client = _make_module(
        **_aggressive(brute_username="admin", passwords_wordlist=_pw_file(tmp_path))
    )
    http_client.request = AsyncMock(return_value=_resp(401, "bad"))
    findings = asyncio.run(module._test_password_brute_force("https://x/login"))
    assert len(findings) == 1
    assert findings[0].category == "AUTH_PASSWORD_BRUTE_FORCE_NO_LOCKOUT"


def test_brute_throttled(tmp_path):
    module, http_client = _make_module(
        **_aggressive(brute_username="admin", passwords_wordlist=_pw_file(tmp_path))
    )
    http_client.request = AsyncMock(return_value=_resp(429, "slow"))
    findings = asyncio.run(module._test_password_brute_force("https://x/login"))
    assert findings == []


def test_brute_request_exception(tmp_path):
    module, http_client = _make_module(
        **_aggressive(brute_username="admin", passwords_wordlist=_pw_file(tmp_path))
    )
    http_client.request = AsyncMock(side_effect=RuntimeError("net"))
    findings = asyncio.run(module._test_password_brute_force("https://x/login"))
    assert findings == []


# ===========================================================================
# _test_timing_oracle / _collect_timing_samples
# ===========================================================================

def test_timing_oracle_skipped_when_not_aggressive():
    module, _ = _make_module()
    assert asyncio.run(module._test_timing_oracle("https://x/login")) == []


def test_timing_oracle_insufficient_samples():
    module, http_client = _make_module(**_aggressive(timing_samples=3))
    http_client.request = AsyncMock(side_effect=RuntimeError("net"))
    findings = asyncio.run(module._test_timing_oracle("https://x/login"))
    assert findings == []


def test_timing_oracle_detected():
    module, http_client = _make_module(
        **_aggressive(timing_samples=3, timing_threshold=0.05)
    )

    async def side_effect(method, url, **kwargs):
        body = kwargs.get("json", {})
        user = body.get("username", "")
        if "nonexistent" in user:
            # Invalid user: fast + smaller body.
            return _resp(401, "no", url)
        # Valid user: slower work (e.g. bcrypt) + larger body.
        await asyncio.sleep(0.08)
        return _resp(401, "no such account, please retry later", url)

    http_client.request.side_effect = side_effect
    findings = asyncio.run(module._test_timing_oracle("https://x/login"))
    cats = {f.category for f in findings}
    assert "AUTH_TIMING_ORACLE" in cats
    assert "AUTH_USERNAME_ENUMERATION_CONTENT_LENGTH" in cats


def test_timing_oracle_no_leak():
    module, http_client = _make_module(
        **_aggressive(timing_samples=3, timing_threshold=0.5)
    )
    # Same (fast) handling and identical body size for both populations => no leak.
    http_client.request = AsyncMock(return_value=_resp(401, "same body here"))
    findings = asyncio.run(module._test_timing_oracle("https://x/login"))
    assert findings == []


# ===========================================================================
# _run_advanced_auth_probes
# ===========================================================================

def test_run_advanced_probes_skipped_when_not_aggressive():
    module, _ = _make_module()
    assert asyncio.run(module._run_advanced_auth_probes([])) == []


def test_run_advanced_probes_no_login_endpoints():
    module, http_client = _make_module(**_aggressive())
    http_client.request = AsyncMock(return_value=_resp(401, "x"))
    # No endpoints look like login routes; config has no explicit login endpoint.
    findings = asyncio.run(module._run_advanced_auth_probes([_Ep("https://x/data", "GET")]))
    assert isinstance(findings, list)


def test_run_advanced_probes_explicit_login(tmp_path):
    ctx = AuthContext(name="u", type=AuthType.BEARER, token="tok123")
    module, http_client = _make_module(
        contexts=[ctx],
        **_aggressive(
            login_endpoint="https://x/custom-login",
            rate_limit_attempts=2,
            ip_rotation_burst=1,
            spray_password="P@ss1",
            users_wordlist=_users_file(tmp_path),
            brute_username="admin",
            passwords_wordlist=_pw_file(tmp_path),
            timing_samples=3,
            timing_threshold=5.0,
            otp_endpoint="https://x/otp",
            otp_session_token="s",
            otp_digits=4,
        )
    )
    http_client.request = AsyncMock(return_value=_resp(401, "bad creds"))
    findings = asyncio.run(
        module._run_advanced_auth_probes([_Ep("https://x/data", "GET")])
    )
    # Many no-throttle / no-detection findings expected from the login probes.
    cats = {f.category for f in findings}
    assert "AUTH_NO_RATE_LIMITING" in cats
    assert isinstance(findings, list)


# ===========================================================================
# Reset-token predictability
# ===========================================================================

def test_reset_token_no_tokens_safe_mode():
    module, _ = _make_module(safe_mode=True)
    assert asyncio.run(module._test_reset_token_predictability([])) == []


def test_reset_token_no_tokens_no_optin():
    module, _ = _make_module(safe_mode=False, allow_destructive=False)
    assert asyncio.run(module._test_reset_token_predictability([])) == []


def test_reset_token_no_tokens_with_optin():
    module, _ = _make_module(safe_mode=False, allow_destructive=True)
    assert asyncio.run(module._test_reset_token_predictability([])) == []


def test_reset_token_predictable_sequential():
    module, _ = _make_module()
    tokens = [str(n) for n in range(1000, 1010)]
    findings = asyncio.run(module._test_reset_token_predictability(tokens))
    assert any(f.category == "AUTH_PREDICTABLE_RESET_TOKEN" for f in findings)


def test_reset_token_random_not_flagged():
    module, _ = _make_module()
    import uuid as _uuid
    tokens = [_uuid.uuid4().hex + _uuid.uuid4().hex for _ in range(5)]
    findings = asyncio.run(module._test_reset_token_predictability(tokens))
    assert findings == []


# ===========================================================================
# OAuth flow abuse
# ===========================================================================

def test_coerce_oauth_inputs_variants():
    module, _ = _make_module()
    assert module._coerce_oauth_inputs(None) is None
    assert module._coerce_oauth_inputs({}) is None
    assert module._coerce_oauth_inputs({"foo": "bar"}) is None
    obj = OAuthFlowInputs("https://x/authorize", "", "")
    assert module._coerce_oauth_inputs(obj) is obj
    empty_obj = OAuthFlowInputs("", "", "")
    assert module._coerce_oauth_inputs(empty_obj) is None
    coerced = module._coerce_oauth_inputs({
        "authorize_url": "https://x/authorize",
        "attacker_redirect_uri": "https://evil/cb",
    })
    assert isinstance(coerced, OAuthFlowInputs)
    assert coerced.authorize_url == "https://x/authorize"
    assert module._coerce_oauth_inputs(12345) is None


def test_build_redirect_uri_probe():
    module, _ = _make_module()
    url = module._build_redirect_uri_probe(
        "https://x/authorize?client_id=abc", "https://evil/cb"
    )
    assert "redirect_uri=https%3A%2F%2Fevil%2Fcb" in url
    assert "client_id=abc" in url


def test_redirect_uri_finding_none_without_attacker_uri():
    module, _ = _make_module()
    inputs = OAuthFlowInputs("https://x/authorize", "https://app/cb", "")
    assert asyncio.run(module._build_redirect_uri_finding(inputs)) is None


def test_redirect_uri_finding_accepted_2xx():
    module, http_client = _make_module()
    http_client.request = AsyncMock(return_value=_resp(200, "ok"))
    inputs = OAuthFlowInputs("https://x/authorize", "https://app/cb", "https://evil/cb")
    finding = asyncio.run(module._build_redirect_uri_finding(inputs))
    assert finding is not None
    assert finding.category == "AUTH_OAUTH_REDIRECT_URI"


def test_redirect_uri_finding_accepted_via_redirect_location():
    module, http_client = _make_module()
    http_client.request = AsyncMock(return_value=_resp(
        302, "", headers={"Location": "https://evil/cb?code=123"}
    ))
    inputs = OAuthFlowInputs("https://x/authorize", "https://app/cb", "https://evil/cb")
    finding = asyncio.run(module._build_redirect_uri_finding(inputs))
    assert finding is not None
    assert finding.category == "AUTH_OAUTH_REDIRECT_URI"


def test_redirect_uri_finding_rejected():
    module, http_client = _make_module()
    http_client.request = AsyncMock(return_value=_resp(400, "invalid redirect"))
    inputs = OAuthFlowInputs("https://x/authorize", "https://app/cb", "https://evil/cb")
    assert asyncio.run(module._build_redirect_uri_finding(inputs)) is None


def test_redirect_uri_finding_request_exception():
    module, http_client = _make_module()
    http_client.request = AsyncMock(side_effect=RuntimeError("net"))
    inputs = OAuthFlowInputs("https://x/authorize", "https://app/cb", "https://evil/cb")
    assert asyncio.run(module._build_redirect_uri_finding(inputs)) is None


def test_audience_confusion_none_without_token():
    module, _ = _make_module()
    inputs = OAuthFlowInputs("https://x/authorize", "https://app/cb", "https://evil/cb")
    assert asyncio.run(module._check_audience_confusion(inputs)) is None


def test_audience_confusion_accepted():
    module, http_client = _make_module()
    http_client.request = AsyncMock(return_value=_resp(200, "ok"))
    inputs = OAuthFlowInputs(
        "https://x/authorize", "https://app/cb", "", foreign_aud_token="FOREIGNtoken123"
    )
    finding = asyncio.run(module._check_audience_confusion(inputs))
    assert finding is not None
    assert finding.category == "AUTH_TOKEN_AUDIENCE_CONFUSION"
    assert "FOREIGNtoken123" not in finding.evidence


def test_audience_confusion_rejected():
    module, http_client = _make_module()
    http_client.request = AsyncMock(return_value=_resp(401, "bad aud"))
    inputs = OAuthFlowInputs(
        "https://x/authorize", "https://app/cb", "", foreign_aud_token="FOREIGNtoken123"
    )
    assert asyncio.run(module._check_audience_confusion(inputs)) is None


def test_audience_confusion_request_exception():
    module, http_client = _make_module()
    http_client.request = AsyncMock(side_effect=RuntimeError("net"))
    inputs = OAuthFlowInputs(
        "https://x/authorize", "https://app/cb", "", foreign_aud_token="FOREIGNtoken123"
    )
    assert asyncio.run(module._check_audience_confusion(inputs)) is None


def test_check_missing_state_detected():
    module, _ = _make_module()
    inputs = OAuthFlowInputs("https://x/authorize", "https://app/cb", "", state_present=False)
    finding = module._check_missing_state(inputs)
    assert finding is not None
    assert finding.category == "AUTH_OAUTH_MISSING_STATE"


def test_check_missing_state_present():
    module, _ = _make_module()
    inputs = OAuthFlowInputs(
        "https://x/authorize?state=abc123", "https://app/cb", "", state_present=True
    )
    assert module._check_missing_state(inputs) is None


def test_test_oauth_flow_skipped_without_inputs():
    module, _ = _make_module()
    assert asyncio.run(module._test_oauth_flow(None)) == []


def test_test_oauth_flow_aggregates_findings():
    module, http_client = _make_module()
    http_client.request = AsyncMock(return_value=_resp(200, "ok"))
    inputs = {
        "authorize_url": "https://x/authorize",
        "registered_redirect_uri": "https://app/cb",
        "attacker_redirect_uri": "https://evil/cb",
        "foreign_aud_token": "FOREIGNtoken123",
        "state_present": False,
    }
    findings = asyncio.run(module._test_oauth_flow(inputs))
    cats = {f.category for f in findings}
    assert "AUTH_OAUTH_REDIRECT_URI" in cats
    assert "AUTH_TOKEN_AUDIENCE_CONFUSION" in cats
    assert "AUTH_OAUTH_MISSING_STATE" in cats


# ===========================================================================
# Secret-in-URL and MFA bypass (negative-control calibrated)
# ===========================================================================

SECRET = "VALIDSECRETTOKEN0123456789"


def test_secret_in_url_reports_when_accepted():
    module, http_client = _make_module()
    module.SECRET_URL_PARAM_NAMES = ["access_token"]

    async def side_effect(method, url, **kwargs):
        if SECRET in url:
            return _resp(200, '{"id": 1}', url)
        return _resp(401, "unauthorized", url)

    http_client.request.side_effect = side_effect
    ctx = AuthContext(name="u", type=AuthType.BEARER, token=SECRET)
    findings = asyncio.run(module._test_secret_in_url("https://api.example.com/data", ctx))
    assert len(findings) == 1
    assert findings[0].category == "AUTH_SECRET_IN_URL"
    assert SECRET not in findings[0].evidence


def test_secret_in_url_suppressed_when_non_discriminating():
    module, http_client = _make_module()
    module.SECRET_URL_PARAM_NAMES = ["access_token"]
    # Every request (incl. the invalid-secret baseline) succeeds => suppressed.
    http_client.request = AsyncMock(return_value=_resp(200, '{"id": 1}'))
    ctx = AuthContext(name="u", type=AuthType.BEARER, token=SECRET)
    findings = asyncio.run(module._test_secret_in_url("https://api.example.com/data", ctx))
    assert findings == []


def test_secret_in_url_not_accepted():
    module, http_client = _make_module()
    module.SECRET_URL_PARAM_NAMES = ["access_token"]
    # Both invalid baseline and valid probe rejected => no finding.
    http_client.request = AsyncMock(return_value=_resp(401, "unauthorized"))
    ctx = AuthContext(name="u", type=AuthType.BEARER, token=SECRET)
    findings = asyncio.run(module._test_secret_in_url("https://api.example.com/data", ctx))
    assert findings == []


def test_secret_in_url_skipped_without_token():
    module, http_client = _make_module()
    ctx = AuthContext(name="u", type=AuthType.BEARER, token="")
    findings = asyncio.run(module._test_secret_in_url("https://api.example.com/data", ctx))
    assert findings == []
    http_client.request.assert_not_called()


def test_mfa_bypass_reports_when_access_granted():
    module, http_client = _make_module()
    http_client.request.side_effect = [
        _resp(401, "unauthorized"),
        _resp(200, '{"id": 7}'),
    ]
    findings = asyncio.run(
        module._test_mfa_bypass("PROVtoken123", "https://api.example.com/protected")
    )
    assert len(findings) == 1
    assert findings[0].category == "AUTH_MFA_BYPASS"


def test_mfa_bypass_skipped_without_inputs():
    module, http_client = _make_module()
    assert asyncio.run(module._test_mfa_bypass("", "https://x/p")) == []
    assert asyncio.run(module._test_mfa_bypass("tok", "")) == []
    http_client.request.assert_not_called()


def test_mfa_bypass_suppressed_when_non_discriminating():
    module, http_client = _make_module()
    # Invalid token also granted access => non-discriminating => suppressed.
    http_client.request = AsyncMock(return_value=_resp(200, '{"id": 1}'))
    findings = asyncio.run(
        module._test_mfa_bypass("PROVtoken123", "https://api.example.com/protected")
    )
    assert findings == []


def test_mfa_bypass_access_denied():
    module, http_client = _make_module()
    http_client.request.side_effect = [
        _resp(401, "unauthorized"),
        _resp(401, "mfa required"),
    ]
    findings = asyncio.run(
        module._test_mfa_bypass("PROVtoken123", "https://api.example.com/protected")
    )
    assert findings == []


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
