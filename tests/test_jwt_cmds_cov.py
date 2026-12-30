"""
Coverage-focused unit tests for ``cli.commands.jwt_cmds``.

These tests exercise the ``jwt`` Click group and its 18 subcommands directly
through ``click.testing.CliRunner``. Offline subcommands (decode/encode/verify/
genkey/jwks-to-key/tamper) are driven for real with crafted tokens and key
material; network subcommands (test-*/login/attack-test/brute-secret --url) have
their HTTP/engine layer mocked so NO real network I/O occurs.

Scope: this file only adds tests. It does not modify any production code,
configuration, or existing test. It targets the many argument-parsing and
error/exit-code branches plus the success-output branches that the existing
suite leaves uncovered.
"""

from __future__ import annotations

import base64
import json
import types

import httpx
import pytest
from click.testing import CliRunner
from cryptography.hazmat.primitives.serialization import load_pem_public_key

from cli.commands import jwt_cmds
from cli.commands.jwt_cmds import jwt
from utils.jwt_utils import (
    base64url_encode,
    decode_jwt,
    encode_jwt,
    encode_jwt_rsa,
    generate_rsa_keypair,
    load_rsa_private_key_pem,
)

runner = CliRunner()


# ---------------------------------------------------------------------------
# Crafted token / key material (built once with the real utilities)
# ---------------------------------------------------------------------------

HS_TOKEN = encode_jwt({"alg": "HS256", "typ": "JWT"}, {"sub": "user", "role": "user"}, "secret")
WEAK_TOKEN = encode_jwt({"alg": "HS256", "typ": "JWT"}, {"sub": "user"}, "secret")
STRONG_TOKEN = encode_jwt(
    {"alg": "HS256", "typ": "JWT"}, {"sub": "user"}, "a-very-strong-secret-not-listed"
)
TOKEN_WITH_EXP = encode_jwt(
    {"alg": "HS256", "typ": "JWT"}, {"sub": "alice", "exp": 9999999999}, "secret"
)

PRIV_PEM, PUB_PEM = generate_rsa_keypair(bits=2048)
RS_TOKEN = encode_jwt_rsa(
    {"alg": "RS256", "typ": "JWT"}, {"sub": "user"}, load_rsa_private_key_pem(PRIV_PEM)
)


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


# A 5-segment JWE whose protected header declares weak alg/enc + zip to exercise
# every warning branch of decode_jwe.
_JWE_HEADER = {"alg": "RSA1_5", "enc": "A128CBC-HS256", "zip": "DEF"}
JWE_TOKEN = ".".join(
    [
        _b64(json.dumps(_JWE_HEADER).encode()),
        _b64(b"enc-key"),
        _b64(b"iv"),
        _b64(b"ciphertext"),
        _b64(b"tag"),
    ]
)

# A valid RSA JWKS reconstructed from the generated public key.
_PUB = load_pem_public_key(PUB_PEM.encode())
_NUMS = _PUB.public_numbers()


def _int_b64(value: int) -> str:
    return base64url_encode(value.to_bytes((value.bit_length() + 7) // 8, "big"))


JWK = {"kty": "RSA", "n": _int_b64(_NUMS.n), "e": _int_b64(_NUMS.e)}
JWKS = {"keys": [JWK]}


def _invoke(*args, **kwargs):
    return runner.invoke(jwt, list(args), **kwargs)


# ---------------------------------------------------------------------------
# Spy engine + fake HTTP engine for the network subcommands
# ---------------------------------------------------------------------------


def _make_summary(vulns=(), potential=(), critical=False, high=False):
    session = types.SimpleNamespace(
        session_id="spy-session",
        duration=1.5,
        total_attacks=5,
        successful_attacks=1,
        success_rate=20.0,
    )
    return types.SimpleNamespace(
        session=session,
        vulnerabilities_found=list(vulns),
        potential_vulnerabilities=list(potential),
        has_critical_findings=critical,
        has_high_findings=high,
    )


def _make_vuln(attack="alg_none", vtype="Auth Bypass", severity="Critical", conf=0.9):
    assessment = types.SimpleNamespace(
        severity=types.SimpleNamespace(value=severity),
        vulnerability_type=vtype,
        confidence_score=conf,
    )
    return types.SimpleNamespace(
        vulnerability_assessment=assessment,
        attack_type=types.SimpleNamespace(value=attack),
    )


class SpyEngine:
    """Stand-in for :class:`JWTAttackEngine` — records use, never touches network."""

    instances: list = []
    summary = None  # set per test for attack-test result rendering

    def __init__(
        self,
        target_url,
        original_token,
        http_engine=None,
        signing_secret=None,
        public_key_material=None,
        custom_headers=None,
        post_data=None,
        method=None,
        fuzz_target=None,
        fuzz_values=None,
        canary_value=None,
    ):
        self.target_url = target_url
        self.original_token = original_token
        self.http_engine = http_engine
        self.signing_secret = signing_secret
        self.public_key_material = public_key_material
        self.custom_headers = custom_headers or {}
        self.post_data = post_data
        self.method = method
        self.fuzz_target = fuzz_target
        self.fuzz_values = list(fuzz_values) if fuzz_values else []
        self.canary_value = canary_value
        self.generate_calls = []
        self.execute_attack_calls = []
        SpyEngine.instances.append(self)

    def generate_token(self, attack_type):
        self.generate_calls.append(attack_type)
        return ["header.payload.sig1", "header.payload.sig2"]

    async def execute_attack(self, attack_type):
        self.execute_attack_calls.append(attack_type)
        return None

    async def execute_all(self):
        return SpyEngine.summary if SpyEngine.summary is not None else _make_summary()


class FakeHTTPEngine:
    """Fake shared HTTP engine; a real request would fail the test."""

    def __init__(self, *args, **kwargs):
        self.closed = False

    async def request(self, *args, **kwargs):  # pragma: no cover - must not run
        raise AssertionError("no real HTTP request expected")

    async def close(self):
        self.closed = True


@pytest.fixture(autouse=True)
def _reset_spy():
    SpyEngine.instances.clear()
    SpyEngine.summary = None
    yield
    SpyEngine.instances.clear()
    SpyEngine.summary = None


@pytest.fixture
def spy(monkeypatch):
    monkeypatch.setattr(jwt_cmds, "JWTAttackEngine", SpyEngine)
    import utils.http_client as http_client_mod

    monkeypatch.setattr(http_client_mod, "HTTPRequestEngine", FakeHTTPEngine)
    return SpyEngine


# ---------------------------------------------------------------------------
# Fake httpx client for login / tamper replay
# ---------------------------------------------------------------------------


class FakeResponse:
    def __init__(self, status_code=200, json_data=None, text="", content=b"body"):
        self.status_code = status_code
        self._json_data = json_data
        self.text = text
        self.content = content

    def json(self):
        if self._json_data is None:
            raise ValueError("not JSON")
        return self._json_data


def _fake_client_factory(response=None, raise_exc=None, record=None):
    class _FakeClient:
        def __init__(self, *args, **kwargs):
            if record is not None:
                record["init_kwargs"] = kwargs

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def request(self, method, url, **kwargs):
            if record is not None:
                record.setdefault("requests", []).append((method, url, kwargs))
            if raise_exc is not None:
                raise raise_exc
            return response

    return _FakeClient


# ===========================================================================
# decode
# ===========================================================================


def test_decode_valid_token():
    result = _invoke("decode", HS_TOKEN)
    assert result.exit_code == 0, result.output
    assert '"sub": "user"' in result.output
    assert "JSON Output" in result.output


def test_decode_jwe_structure_with_warnings():
    result = _invoke("decode", JWE_TOKEN)
    assert result.exit_code == 0, result.output
    assert "JWE" in result.output
    assert "Security notes" in result.output
    assert "RSA1_5" in result.output


def test_decode_invalid_token_exits_1():
    result = _invoke("decode", "not-a-jwt")
    assert result.exit_code == 1
    assert "Error decoding JWT" in result.output


# ===========================================================================
# encode
# ===========================================================================


def test_encode_basic_token():
    result = _invoke("encode", json.dumps({"sub": "admin"}), "--secret", "k")
    assert result.exit_code == 0, result.output
    assert "JWT Token Generated" in result.output
    assert "Secret Used: k" in result.output


def test_encode_bad_header_json():
    result = _invoke("encode", json.dumps({"sub": "x"}), "--header", "{bad")
    assert result.exit_code == 1
    assert "Header must be valid JSON" in result.output


def test_encode_bad_payload_json():
    result = _invoke("encode", "{not-json")
    assert result.exit_code == 1
    assert "Payload must be valid JSON" in result.output


def test_encode_alg_none():
    result = _invoke(
        "encode", json.dumps({"sub": "admin"}), "--header", json.dumps({"alg": "none"})
    )
    assert result.exit_code == 0, result.output
    assert "alg:none" in result.output
    assert "no signature" in result.output


def test_encode_with_public_key_file(tmp_path):
    import hashlib
    import hmac

    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    pub = tmp_path / "pub.pem"
    pub.write_text(PUB_PEM)
    header = {"alg": "HS256", "typ": "JWT"}
    payload = {"sub": "admin"}
    result = _invoke(
        "encode",
        json.dumps(payload),
        "--header",
        json.dumps(header),
        "--public-key",
        str(pub),
    )
    assert result.exit_code == 0, result.output
    assert "JWT Token Generated" in result.output
    assert "Key confusion" in result.output

    # The emitted token must be signed with the public key's DER bytes as the
    # HMAC secret (RS256→HS256 key confusion), NOT a plain HS256 token signed
    # with the default --secret. This pins the BUG-002 fix: a stray second
    # encode_jwt() call used to overwrite the DER-signed token.
    der_bytes = load_pem_public_key(PUB_PEM.encode()).public_bytes(
        Encoding.DER, PublicFormat.SubjectPublicKeyInfo
    )
    signing_input = f"{_b64(json.dumps(header, separators=(',', ':')).encode())}." + _b64(
        json.dumps(payload, separators=(",", ":")).encode()
    )
    expected_sig = _b64(hmac.new(der_bytes, signing_input.encode(), hashlib.sha256).digest())
    expected_der_token = f"{signing_input}.{expected_sig}"
    plain_secret_token = encode_jwt(header, payload, "secret")

    assert expected_der_token in result.output
    # The plain-secret signature must NOT be what gets emitted.
    assert plain_secret_token.rsplit(".", 1)[1] not in result.output


def test_encode_bad_public_key_file(tmp_path):
    bad = tmp_path / "bad.pem"
    bad.write_text("not a pem key")
    result = _invoke(
        "encode",
        json.dumps({"sub": "admin"}),
        "--public-key",
        str(bad),
    )
    assert result.exit_code == 1
    assert "Could not load public key" in result.output


# ===========================================================================
# verify
# ===========================================================================


def test_verify_hs256_valid_exit_0():
    result = _invoke("verify", HS_TOKEN, "--secret", "secret")
    assert result.exit_code == 0, result.output
    assert "VALID" in result.output


def test_verify_hs256_invalid_exit_1():
    result = _invoke("verify", HS_TOKEN, "--secret", "wrong-secret")
    assert result.exit_code == 1
    assert "INVALID" in result.output


def test_verify_with_jwks_file(tmp_path):
    jwks = tmp_path / "jwks.json"
    jwks.write_text(json.dumps(JWKS))
    result = _invoke("verify", RS_TOKEN, "--jwks", str(jwks))
    assert result.exit_code == 0, result.output
    assert "VALID" in result.output


def test_verify_with_pem_inline():
    result = _invoke("verify", RS_TOKEN, "--pem", PUB_PEM)
    assert result.exit_code == 0, result.output
    assert "Algorithm: RS256" in result.output


def test_verify_with_key_file(tmp_path):
    pub = tmp_path / "pub.pem"
    pub.write_text(PUB_PEM)
    result = _invoke("verify", RS_TOKEN, "--key-file", str(pub))
    assert result.exit_code == 0, result.output


def test_verify_jwks_file_not_found():
    result = _invoke("verify", RS_TOKEN, "--jwks", "/nonexistent/jwks.json")
    assert result.exit_code == 1
    assert "file not found" in result.output


def test_verify_jwks_bad_json(tmp_path):
    jwks = tmp_path / "jwks.json"
    jwks.write_text("{not json")
    result = _invoke("verify", RS_TOKEN, "--jwks", str(jwks))
    assert result.exit_code == 1
    assert "Could not parse JWKS" in result.output


# ===========================================================================
# genkey
# ===========================================================================


def test_genkey_rsa_default():
    result = _invoke("genkey")
    assert result.exit_code == 0, result.output
    assert "RSA 2048-bit keypair" in result.output
    assert "PRIVATE KEY" in result.output


def test_genkey_ec():
    result = _invoke("genkey", "--type", "ec", "--curve", "ES256")
    assert result.exit_code == 0, result.output
    assert "EC ES256" in result.output


def test_genkey_value_error(monkeypatch):
    def _boom(bits=2048):
        raise ValueError("bad bits")

    monkeypatch.setattr(jwt_cmds, "generate_rsa_keypair", _boom)
    result = _invoke("genkey")
    assert result.exit_code == 1
    assert "Error generating keypair" in result.output


# ===========================================================================
# jwks-to-key
# ===========================================================================


def test_jwks_to_key_full_jwks(tmp_path):
    jwks = tmp_path / "jwks.json"
    jwks.write_text(json.dumps(JWKS))
    result = _invoke("jwks-to-key", "--jwks", str(jwks))
    assert result.exit_code == 0, result.output
    assert "PUBLIC KEY" in result.output


def test_jwks_to_key_single_jwk(tmp_path):
    jwks = tmp_path / "jwk.json"
    jwks.write_text(json.dumps(JWK))
    result = _invoke("jwks-to-key", "--jwks", str(jwks))
    assert result.exit_code == 0, result.output


def test_jwks_to_key_file_not_found():
    result = _invoke("jwks-to-key", "--jwks", "/nonexistent/jwks.json")
    assert result.exit_code == 1
    assert "file not found" in result.output


def test_jwks_to_key_bad_json(tmp_path):
    jwks = tmp_path / "jwks.json"
    jwks.write_text("{not json")
    result = _invoke("jwks-to-key", "--jwks", str(jwks))
    assert result.exit_code == 1
    assert "Could not parse JWKS" in result.output


def test_jwks_to_key_no_keys(tmp_path):
    jwks = tmp_path / "jwks.json"
    jwks.write_text(json.dumps({"keys": []}))
    result = _invoke("jwks-to-key", "--jwks", str(jwks))
    assert result.exit_code == 1
    assert "no key entries" in result.output


def test_jwks_to_key_unreconstructable(tmp_path):
    jwks = tmp_path / "jwk.json"
    jwks.write_text(json.dumps({"kty": "RSA"}))
    result = _invoke("jwks-to-key", "--jwks", str(jwks))
    assert result.exit_code == 1
    assert "Error reconstructing public key" in result.output


# ===========================================================================
# test-alg-none
# ===========================================================================


def test_alg_none_no_url_generates(spy):
    result = _invoke("test-alg-none", HS_TOKEN)
    assert result.exit_code == 0, result.output
    assert "Manual Testing Required" in result.output
    assert spy.instances


def test_alg_none_with_custom_payload(spy):
    result = _invoke("test-alg-none", HS_TOKEN, "--payload", json.dumps({"role": "admin"}))
    assert result.exit_code == 0, result.output


def test_alg_none_invalid_payload_json(spy):
    result = _invoke("test-alg-none", HS_TOKEN, "--payload", "{bad")
    assert result.exit_code == 0, result.output
    assert "Invalid JSON payload" in result.output


def test_alg_none_with_url_runs_engine(spy):
    result = _invoke("test-alg-none", HS_TOKEN, "--url", "https://api.example.com/a")
    assert result.exit_code == 0, result.output
    assert "Testing against endpoint" in result.output


def test_alg_none_invalid_token_exits_1(spy):
    result = _invoke("test-alg-none", "not-a-jwt")
    assert result.exit_code == 1
    assert "Error" in result.output


# ===========================================================================
# test-null-signature
# ===========================================================================


def test_null_signature_basic(spy):
    result = _invoke("test-null-signature", HS_TOKEN)
    assert result.exit_code == 0, result.output


def test_null_signature_invalid_payload(spy):
    result = _invoke("test-null-signature", HS_TOKEN, "--payload", "{bad")
    assert result.exit_code == 0
    assert "Invalid JSON payload" in result.output


def test_null_signature_with_url(spy):
    result = _invoke("test-null-signature", HS_TOKEN, "-u", "https://api.example.com/x")
    assert result.exit_code == 0, result.output


def test_null_signature_invalid_token(spy):
    result = _invoke("test-null-signature", "bad")
    assert result.exit_code == 1


# ===========================================================================
# test-alg-confusion
# ===========================================================================


def test_alg_confusion_inline_pem(spy):
    result = _invoke("test-alg-confusion", RS_TOKEN, "--public-key", PUB_PEM)
    assert result.exit_code == 0, result.output
    assert spy.instances
    assert spy.instances[0].public_key_material == PUB_PEM


def test_alg_confusion_key_file(spy, tmp_path):
    pub = tmp_path / "pub.pem"
    pub.write_text(PUB_PEM)
    result = _invoke("test-alg-confusion", RS_TOKEN, "--public-key", str(pub))
    assert result.exit_code == 0, result.output
    assert isinstance(spy.instances[0].public_key_material, bytes)


def test_alg_confusion_invalid_payload(spy):
    result = _invoke(
        "test-alg-confusion", RS_TOKEN, "--public-key", PUB_PEM, "--payload", "{bad"
    )
    assert result.exit_code == 0
    assert "Invalid JSON payload" in result.output


def test_alg_confusion_with_url(spy):
    result = _invoke(
        "test-alg-confusion", RS_TOKEN, "--public-key", PUB_PEM, "-u", "https://x/y"
    )
    assert result.exit_code == 0, result.output


def test_alg_confusion_missing_public_key_errors():
    result = _invoke("test-alg-confusion", RS_TOKEN)
    assert result.exit_code != 0
    assert "public-key" in result.output.lower()


def test_alg_confusion_invalid_token(spy):
    result = _invoke("test-alg-confusion", "bad", "--public-key", PUB_PEM)
    assert result.exit_code == 1


# ===========================================================================
# brute-secret
# ===========================================================================


def _write_wordlist(tmp_path, secrets):
    path = tmp_path / "secrets.txt"
    path.write_text("\n".join(secrets) + "\n")
    return str(path)


def test_brute_secret_recovers(tmp_path):
    wordlist = _write_wordlist(tmp_path, ["nope", "secret"])
    result = _invoke("brute-secret", WEAK_TOKEN, "-w", wordlist)
    assert result.exit_code == 0, result.output
    assert "HMAC SECRET RECOVERED" in result.output
    assert "CRITICAL: Using extremely weak secret 'secret'" in result.output


def test_brute_secret_not_found(tmp_path):
    wordlist = _write_wordlist(tmp_path, ["nope1", "nope2"])
    result = _invoke("brute-secret", STRONG_TOKEN, "-w", wordlist)
    assert result.exit_code == 0, result.output
    assert "Secret not found" in result.output


def test_brute_secret_creates_default_wordlist(tmp_path):
    missing = tmp_path / "subdir_wl.txt"
    result = _invoke("brute-secret", WEAK_TOKEN, "-w", str(missing))
    assert result.exit_code == 0, result.output
    assert "Creating default wordlist" in result.output
    assert missing.exists()
    assert "HMAC SECRET RECOVERED" in result.output


def test_brute_secret_invalid_header(tmp_path):
    result = _invoke("brute-secret", WEAK_TOKEN, "-H", "badheader")
    assert result.exit_code == 1
    assert "Invalid header format" in result.output


def test_brute_secret_non_hmac_declined(tmp_path):
    wordlist = _write_wordlist(tmp_path, ["secret"])
    result = _invoke("brute-secret", RS_TOKEN, "-w", wordlist, input="n\n")
    assert result.exit_code == 0, result.output
    assert "not HMAC" in result.output


def test_brute_secret_non_hmac_continue(tmp_path):
    wordlist = _write_wordlist(tmp_path, ["nope"])
    result = _invoke("brute-secret", RS_TOKEN, "-w", wordlist, input="y\n")
    assert result.exit_code == 0, result.output
    assert "Secret not found" in result.output


def test_brute_secret_progress_line(tmp_path):
    # >50 wrong candidates before the real secret triggers the progress print.
    wordlist = _write_wordlist(tmp_path, [f"wrong{i}" for i in range(60)] + ["secret"])
    result = _invoke("brute-secret", WEAK_TOKEN, "-w", wordlist)
    assert result.exit_code == 0, result.output
    assert "Progress:" in result.output
    assert "HMAC SECRET RECOVERED" in result.output


def test_brute_secret_with_url_forges_through_engine(spy, tmp_path):
    wordlist = _write_wordlist(tmp_path, ["secret"])
    result = _invoke(
        "brute-secret", WEAK_TOKEN, "-w", wordlist, "--url", "https://api.example.com/admin"
    )
    assert result.exit_code == 0, result.output
    assert "Forging and testing exploitation tokens" in result.output
    assert spy.instances[-1].signing_secret == "secret"


# ===========================================================================
# test-kid-injection
# ===========================================================================


def test_kid_injection_basic(spy):
    result = _invoke("test-kid-injection", HS_TOKEN)
    assert result.exit_code == 0, result.output


def test_kid_injection_invalid_header(spy):
    result = _invoke("test-kid-injection", HS_TOKEN, "-H", "badheader")
    assert result.exit_code == 1
    assert "Invalid header format" in result.output


def test_kid_injection_invalid_payload(spy):
    result = _invoke("test-kid-injection", HS_TOKEN, "--payload", "{bad")
    assert result.exit_code == 0
    assert "Invalid JSON payload" in result.output


def test_kid_injection_invalid_token(spy):
    result = _invoke("test-kid-injection", "bad")
    assert result.exit_code == 1


# ===========================================================================
# test-jwks-spoof
# ===========================================================================


def test_jwks_spoof_basic(spy):
    result = _invoke("test-jwks-spoof", HS_TOKEN)
    assert result.exit_code == 0, result.output


def test_jwks_spoof_invalid_header(spy):
    result = _invoke("test-jwks-spoof", HS_TOKEN, "-H", "badheader")
    assert result.exit_code == 1


def test_jwks_spoof_invalid_token(spy):
    result = _invoke("test-jwks-spoof", "bad")
    assert result.exit_code == 1


# ===========================================================================
# test-inline-jwks
# ===========================================================================


def test_inline_jwks_basic(spy):
    result = _invoke("test-inline-jwks", HS_TOKEN)
    assert result.exit_code == 0, result.output


def test_inline_jwks_invalid_header(spy):
    result = _invoke("test-inline-jwks", HS_TOKEN, "-H", "badheader")
    assert result.exit_code == 1


def test_inline_jwks_invalid_token(spy):
    result = _invoke("test-inline-jwks", "bad")
    assert result.exit_code == 1


# ===========================================================================
# test-x5u / test-x5c
# ===========================================================================


def test_x5u_basic(spy):
    result = _invoke("test-x5u", HS_TOKEN)
    assert result.exit_code == 0, result.output


def test_x5u_invalid_header(spy):
    result = _invoke("test-x5u", HS_TOKEN, "-H", "badheader")
    assert result.exit_code == 1


def test_x5u_invalid_token(spy):
    result = _invoke("test-x5u", "bad")
    assert result.exit_code == 1


def test_x5c_basic(spy):
    result = _invoke("test-x5c", HS_TOKEN)
    assert result.exit_code == 0, result.output


def test_x5c_invalid_header(spy):
    result = _invoke("test-x5c", HS_TOKEN, "-H", "badheader")
    assert result.exit_code == 1


def test_x5c_invalid_token(spy):
    result = _invoke("test-x5c", "bad")
    assert result.exit_code == 1


# ===========================================================================
# attack-test (result rendering / exit codes)
# ===========================================================================


def test_attack_test_critical_findings_exit_2(spy):
    SpyEngine.summary = _make_summary(
        vulns=[_make_vuln(severity="Critical"), _make_vuln(attack="kid", severity="High")],
        potential=[_make_vuln(attack="weak_secret", severity="Low", conf=0.3)],
        critical=True,
    )
    result = _invoke(
        "attack-test",
        HS_TOKEN,
        "--url",
        "https://api.example.com/p",
        "-H",
        "Authorization: Bearer supersecretvalue",
        "-d",
        "x" * 150,
    )
    assert result.exit_code == 2, result.output
    assert "VULNERABILITIES FOUND" in result.output
    assert "POTENTIAL VULNERABILITIES" in result.output
    assert "code 2" in result.output


def test_attack_test_high_findings_exit_1(spy):
    SpyEngine.summary = _make_summary(
        vulns=[_make_vuln(attack="kid", severity="High")],
        high=True,
    )
    result = _invoke("attack-test", HS_TOKEN, "--url", "https://api.example.com/p")
    assert result.exit_code == 1, result.output
    assert "code 1" in result.output


def test_attack_test_no_findings_exit_0(spy):
    result = _invoke("attack-test", HS_TOKEN, "--url", "https://api.example.com/p")
    assert result.exit_code == 0, result.output
    assert "No vulnerabilities detected" in result.output


def test_attack_test_missing_url(spy):
    result = _invoke("attack-test", HS_TOKEN)
    assert result.exit_code == 1
    assert "No target URL" in result.output


def test_attack_test_invalid_token(spy):
    result = _invoke("attack-test", "not-a-jwt", "--url", "https://x/y")
    assert result.exit_code == 1
    assert "Invalid JWT token" in result.output


def test_attack_test_fuzz_and_canary(spy, tmp_path):
    vf = tmp_path / "vectors.txt"
    vf.write_text("admin\nroot\n")
    result = _invoke(
        "attack-test",
        HS_TOKEN,
        "--url",
        "https://api.example.com/p",
        "--fuzz-target",
        "role",
        "--vector-file",
        str(vf),
        "--canary",
        "FLAG",
    )
    assert result.exit_code == 0, result.output
    assert "Fuzz Target: role" in result.output
    assert "Canary:" in result.output
    assert spy.instances[0].canary_value == "FLAG"


def test_attack_test_fuzz_target_without_vector_file(spy):
    result = _invoke(
        "attack-test", HS_TOKEN, "--url", "https://x/y", "--fuzz-target", "role"
    )
    assert result.exit_code == 1
    assert "--vector-file" in result.output


def test_attack_test_token_with_exp_display(spy):
    result = _invoke("attack-test", TOKEN_WITH_EXP, "--url", "https://x/y")
    assert result.exit_code == 0, result.output
    assert "Expires:" in result.output


def test_attack_test_invalid_header(spy):
    result = _invoke("attack-test", HS_TOKEN, "--url", "https://x/y", "-H", "badheader")
    assert result.exit_code == 1
    assert "Invalid header format" in result.output


def test_attack_test_raw_request_display(spy, tmp_path):
    raw = tmp_path / "req.txt"
    raw.write_text(
        "POST /api/data HTTP/1.1\r\n"
        "Host: api.example.com\r\n"
        f"Authorization: Bearer {HS_TOKEN}\r\n"
        "\r\n"
        '{"q":1}',
        newline="",
    )
    result = _invoke("attack-test", "--raw-request", str(raw))
    assert result.exit_code == 0, result.output
    assert "Raw Request File" in result.output


# ===========================================================================
# login (HTTP mocked)
# ===========================================================================


def test_login_bad_body_json():
    result = _invoke("login", "--url", "http://h/login", "--body", "{bad")
    assert result.exit_code == 1
    assert "not valid JSON" in result.output


def test_login_bad_header():
    result = _invoke(
        "login", "--url", "http://h/login", "--body", "{}", "-H", "badheader"
    )
    assert result.exit_code == 1
    assert "Invalid header format" in result.output


def test_login_success_autodetect(monkeypatch):
    resp = FakeResponse(json_data={"access_token": TOKEN_WITH_EXP})
    monkeypatch.setattr(httpx, "Client", _fake_client_factory(response=resp))
    result = _invoke(
        "login", "--url", "http://h/login", "--body", json.dumps({"u": "a"})
    )
    assert result.exit_code == 0, result.output
    assert "Token captured from field: 'access_token'" in result.output
    assert "alg=HS256" in result.output


def test_login_explicit_token_field_and_save(monkeypatch, tmp_path):
    resp = FakeResponse(json_data={"auth": "Bearer " + HS_TOKEN})
    monkeypatch.setattr(httpx, "Client", _fake_client_factory(response=resp))
    save = tmp_path / "out" / "tok.jwt"
    result = _invoke(
        "login",
        "--url",
        "http://h/login",
        "--body",
        "{}",
        "--token-field",
        "auth",
        "--save",
        str(save),
    )
    assert result.exit_code == 0, result.output
    assert save.read_text() == HS_TOKEN  # Bearer prefix stripped
    assert "Token saved to" in result.output


def test_login_token_field_missing(monkeypatch):
    resp = FakeResponse(json_data={"other": "x"})
    monkeypatch.setattr(httpx, "Client", _fake_client_factory(response=resp))
    result = _invoke(
        "login", "--url", "http://h/login", "--body", "{}", "--token-field", "token"
    )
    assert result.exit_code == 1
    assert "not found in response" in result.output


def test_login_response_not_json(monkeypatch):
    resp = FakeResponse(json_data=None, text="<html>")
    monkeypatch.setattr(httpx, "Client", _fake_client_factory(response=resp))
    result = _invoke("login", "--url", "http://h/login", "--body", "{}")
    assert result.exit_code == 1
    assert "not JSON" in result.output


def test_login_token_not_located(monkeypatch):
    resp = FakeResponse(json_data={"foo": "bar"})
    monkeypatch.setattr(httpx, "Client", _fake_client_factory(response=resp))
    result = _invoke("login", "--url", "http://h/login", "--body", "{}")
    assert result.exit_code == 1
    assert "Could not locate a JWT" in result.output


def test_login_connect_error(monkeypatch):
    monkeypatch.setattr(
        httpx, "Client", _fake_client_factory(raise_exc=httpx.ConnectError("refused"))
    )
    result = _invoke("login", "--url", "http://h/login", "--body", "{}")
    assert result.exit_code == 1
    assert "Connection failed" in result.output


def test_login_timeout(monkeypatch):
    monkeypatch.setattr(
        httpx, "Client", _fake_client_factory(raise_exc=httpx.TimeoutException("slow"))
    )
    result = _invoke("login", "--url", "http://h/login", "--body", "{}")
    assert result.exit_code == 1
    assert "timed out" in result.output


# ===========================================================================
# tamper
# ===========================================================================


def test_tamper_set_and_delete_sign_none():
    result = _invoke(
        "tamper", HS_TOKEN, "--set", "role=admin", "--delete", "sub", "--sign", "none"
    )
    assert result.exit_code == 0, result.output
    assert "Tampered token" in result.output
    tampered = result.output.splitlines()[1].strip()
    decoded = decode_jwt(tampered)
    assert decoded["payload"].get("role") == "admin"
    assert "sub" not in decoded["payload"]


def test_tamper_set_quoted_claim_name_sets_real_claim():
    """--set '"sub"=victim' sets the real `sub` claim, not a bogus '"sub"' key.

    Regression: the claim name kept its surrounding quotes, so the documented
    '"sub"=victim' form created a junk '"sub"' key and left `sub` untouched.
    """
    result = _invoke("tamper", HS_TOKEN, "--set", '"sub"=victim', "--sign", "none")
    assert result.exit_code == 0, result.output
    tampered = result.output.splitlines()[1].strip()
    decoded = decode_jwt(tampered)
    assert decoded["payload"].get("sub") == "victim"
    assert '"sub"' not in decoded["payload"]


def test_tamper_set_header_sign_hs256():
    result = _invoke(
        "tamper",
        HS_TOKEN,
        "--set-header",
        "kid=abc",
        "--sign",
        "hs256",
        "--secret",
        "k",
    )
    assert result.exit_code == 0, result.output


def test_tamper_sign_rs256(tmp_path):
    key = tmp_path / "priv.pem"
    key.write_text(PRIV_PEM)
    result = _invoke(
        "tamper", HS_TOKEN, "--set", "role=admin", "--sign", "rs256", "--key", str(key)
    )
    assert result.exit_code == 0, result.output
    tampered = result.output.splitlines()[1].strip()
    assert decode_jwt(tampered)["header"]["alg"] == "RS256"


def test_tamper_invalid_set():
    result = _invoke("tamper", HS_TOKEN, "--set", "noequals")
    assert result.exit_code == 1
    assert "Invalid --set" in result.output


def test_tamper_invalid_set_header():
    result = _invoke("tamper", HS_TOKEN, "--set-header", "noequals")
    assert result.exit_code == 1
    assert "Invalid --set-header" in result.output


def test_tamper_rs256_without_key_errors():
    result = _invoke("tamper", HS_TOKEN, "--sign", "rs256")
    assert result.exit_code == 1
    assert "requires --key" in result.output


def test_tamper_invalid_token():
    result = _invoke("tamper", "not-a-jwt")
    assert result.exit_code == 1
    assert "Error" in result.output


def test_tamper_replay_accepted(monkeypatch):
    resp = FakeResponse(status_code=200, content=b"ok")
    monkeypatch.setattr(httpx, "Client", _fake_client_factory(response=resp))
    result = _invoke(
        "tamper", HS_TOKEN, "--set", "role=admin", "--url", "http://h/admin"
    )
    assert result.exit_code == 0, result.output
    assert "ACCEPTED" in result.output


def test_tamper_replay_rejected(monkeypatch):
    resp = FakeResponse(status_code=403, content=b"no")
    monkeypatch.setattr(httpx, "Client", _fake_client_factory(response=resp))
    result = _invoke(
        "tamper", HS_TOKEN, "--set", "role=admin", "--url", "http://h/admin"
    )
    assert result.exit_code == 0, result.output
    assert "rejected" in result.output


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
