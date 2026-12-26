"""Tests for the JWT x5u/x5c injection, JWE decoding, and tamper features."""

from __future__ import annotations

import base64
import json

from click.testing import CliRunner

from apileaks import cli
from utils.jwt_attack_engine import _ATTACK_TYPE_TO_CATEGORY, JWTAttackEngine
from utils.jwt_attack_models import AttackType
from utils.jwt_utils import decode_jwe, decode_jwt, encode_jwt, is_jwe, verify_hmac_secret


def _invoke(*args):
    return CliRunner().invoke(cli, ["--no-banner", "jwt", *args])


def _base_token():
    return encode_jwt({"alg": "HS256"}, {"sub": "john", "role": "user"}, "secret")


def _jwe(alg="RSA1_5", enc="A128CBC-HS256"):
    hdr = (
        base64.urlsafe_b64encode(json.dumps({"alg": alg, "enc": enc}).encode()).decode().rstrip("=")
    )
    return ".".join([hdr, "key", "iv", "ct", "tag"])


# --------------------------------------------------------------------------- #
# x5u / x5c engine generators
# --------------------------------------------------------------------------- #


def test_x5u_generator_sets_x5u_header_and_rs256():
    eng = JWTAttackEngine(target_url="", original_token=_base_token(), http_engine=None)
    tokens = eng.generate_token(AttackType.X5U_INJECTION)
    assert tokens
    hdr = decode_jwt(tokens[0])["header"]
    assert hdr["alg"] == "RS256"
    assert "x5u" in hdr


def test_x5c_generator_embeds_cert_array():
    eng = JWTAttackEngine(target_url="", original_token=_base_token(), http_engine=None)
    tokens = eng.generate_token(AttackType.X5C_INJECTION)
    assert tokens
    hdr = decode_jwt(tokens[0])["header"]
    assert hdr["alg"] == "RS256"
    assert isinstance(hdr["x5c"], list) and hdr["x5c"]


def test_x5u_x5c_categories_registered():
    assert _ATTACK_TYPE_TO_CATEGORY[AttackType.X5U_INJECTION] == "JWT_X5U_INJECTION"
    assert _ATTACK_TYPE_TO_CATEGORY[AttackType.X5C_INJECTION] == "JWT_X5C_INJECTION"


def test_cli_test_x5u_no_url_runs():
    result = _invoke("test-x5u", _base_token())
    assert result.exit_code == 0, result.output
    assert "x5u" in result.output.lower()


def test_cli_test_x5c_no_url_runs():
    result = _invoke("test-x5c", _base_token())
    assert result.exit_code == 0, result.output
    assert "x5c" in result.output.lower()


# --------------------------------------------------------------------------- #
# JWE detection / decoding
# --------------------------------------------------------------------------- #


def test_is_jwe_true_for_5_segment_with_enc():
    assert is_jwe(_jwe()) is True


def test_is_jwe_false_for_jws():
    assert is_jwe(_base_token()) is False


def test_decode_jwe_flags_weak_alg_and_enc():
    info = decode_jwe(_jwe("RSA1_5", "A128CBC-HS256"))
    assert info["alg"] == "RSA1_5"
    assert info["enc"] == "A128CBC-HS256"
    # one warning for the weak alg, one for the weak enc
    assert len(info["warnings"]) >= 2


def test_cli_decode_detects_jwe():
    result = _invoke("decode", _jwe("RSA-OAEP", "A256GCM"))
    assert result.exit_code == 0, result.output
    assert "JWE" in result.output


# --------------------------------------------------------------------------- #
# tamper
# --------------------------------------------------------------------------- #


def test_tamper_none_sets_claim_and_alg_none():
    result = _invoke("tamper", _base_token(), "--set", "role=admin", "--sign", "none")
    assert result.exit_code == 0, result.output
    token = next(line for line in result.output.splitlines() if line.startswith("eyJ"))
    decoded = decode_jwt(token)
    assert decoded["payload"]["role"] == "admin"
    assert decoded["header"]["alg"] == "none"


def test_tamper_hs256_resigns_verifiably():
    result = _invoke(
        "tamper", _base_token(), "--set", "role=admin", "--sign", "hs256", "--secret", "s3cr3t"
    )
    assert result.exit_code == 0, result.output
    token = next(line for line in result.output.splitlines() if line.startswith("eyJ"))
    assert verify_hmac_secret(token, "s3cr3t") is True


def test_tamper_set_header_and_delete_claim():
    result = _invoke(
        "tamper",
        _base_token(),
        "--set-header",
        "kid=../../dev/null",
        "--delete",
        "role",
        "--sign",
        "none",
    )
    assert result.exit_code == 0, result.output
    token = next(line for line in result.output.splitlines() if line.startswith("eyJ"))
    decoded = decode_jwt(token)
    assert decoded["header"]["kid"] == "../../dev/null"
    assert "role" not in decoded["payload"]
