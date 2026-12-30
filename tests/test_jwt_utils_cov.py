"""Coverage-focused tests for :mod:`utils.jwt_utils`.

These tests exercise the uncovered crypto/token/parse/error branches of the
module without any network access. Tokens and keys are crafted locally.
"""

from __future__ import annotations

import base64
import json

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

from utils.jwt_utils import (
    _load_public_key_for_verify,
    _locate_jwt,
    _public_key_variants,
    _verify_rsa_signature,
    base64url_decode,
    base64url_encode,
    colorize_jwt,
    decode_jwe,
    decode_jwt,
    encode_jwt,
    encode_jwt_ecdsa,
    encode_jwt_rsa,
    generate_ec_keypair,
    generate_rsa_keypair,
    generate_rsa_private_key,
    get_random_user_agents,
    is_jwe,
    load_rsa_private_key_pem,
    parse_raw_request,
    print_jwt_info,
    psychic_signature_segment,
    read_vector_file,
    reconstruct_public_key_from_jwks,
    verify_ecdsa_signature,
    verify_hmac_secret,
    verify_token,
)

# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #


def _b64url(obj: dict) -> str:
    return base64.urlsafe_b64encode(json.dumps(obj).encode()).decode().rstrip("=")


def _seg_token(header: dict, payload: dict, sig: str = "sig") -> str:
    return f"{_b64url(header)}.{_b64url(payload)}.{sig}"


# --------------------------------------------------------------------------- #
# base64url + encode_jwt
# --------------------------------------------------------------------------- #


def test_base64url_roundtrip_with_padding():
    for raw in (b"a", b"ab", b"abc", b"abcd"):
        assert base64url_decode(base64url_encode(raw)) == raw


def test_encode_jwt_defaults_alg_and_typ():
    token = encode_jwt({}, {"sub": "x"}, "secret")
    header = decode_jwt(token)["header"]
    assert header["alg"] == "HS256"
    assert header["typ"] == "JWT"


def test_encode_jwt_alg_none_has_trailing_dot():
    token = encode_jwt({"alg": "none"}, {"sub": "x"})
    assert token.endswith(".")
    assert token.count(".") == 2


def test_encode_jwt_non_serializable_raises():
    with pytest.raises(ValueError, match="Failed to encode JWT"):
        encode_jwt({"alg": "HS256"}, {"bad": object()}, "secret")


def test_decode_jwt_wrong_segment_count_raises():
    with pytest.raises(ValueError, match="Invalid JWT format"):
        decode_jwt("only.two")


# --------------------------------------------------------------------------- #
# verify_hmac_secret
# --------------------------------------------------------------------------- #


def test_verify_hmac_secret_roundtrip():
    token = encode_jwt({"alg": "HS256"}, {"sub": "x"}, "s3cret")
    assert verify_hmac_secret(token, "s3cret") is True
    assert verify_hmac_secret(token, "wrong") is False


def test_verify_hmac_secret_hs384_hs512():
    for alg in ("HS384", "HS512"):
        import hashlib
        import hmac

        header_b64 = _b64url({"alg": alg, "typ": "JWT"})
        payload_b64 = _b64url({"sub": "x"})
        digest = {"HS384": hashlib.sha384, "HS512": hashlib.sha512}[alg]
        sig = base64url_encode(
            hmac.new(b"k", f"{header_b64}.{payload_b64}".encode(), digest).digest()
        )
        token = f"{header_b64}.{payload_b64}.{sig}"
        assert verify_hmac_secret(token, "k") is True


def test_verify_hmac_secret_bad_segment_count():
    assert verify_hmac_secret("a.b", "k") is False


def test_verify_hmac_secret_undecodable_header():
    assert verify_hmac_secret("!!!.payload.sig", "k") is False


def test_verify_hmac_secret_unsupported_alg_returns_false():
    token = _seg_token({"alg": "RS256"}, {"sub": "x"})
    assert verify_hmac_secret(token, "k") is False


# --------------------------------------------------------------------------- #
# ECDSA encode/verify + psychic signature
# --------------------------------------------------------------------------- #


def test_encode_verify_ecdsa_roundtrip_all_curves():
    for alg in ("ES256", "ES384", "ES512"):
        priv_pem, pub_pem = generate_ec_keypair(alg)
        priv = serialization.load_pem_private_key(priv_pem.encode(), password=None)
        pub = serialization.load_pem_public_key(pub_pem.encode())
        token = encode_jwt_ecdsa({"alg": alg}, {"sub": "x"}, priv)
        assert verify_ecdsa_signature(token, pub) is True


def test_encode_jwt_ecdsa_defaults_and_bad_alg():
    priv_pem, _ = generate_ec_keypair("ES256")
    priv = serialization.load_pem_private_key(priv_pem.encode(), password=None)
    token = encode_jwt_ecdsa({}, {"sub": "x"}, priv)  # defaults ES256 + typ
    assert decode_jwt(token)["header"]["alg"] == "ES256"
    with pytest.raises(ValueError, match="Unsupported ECDSA algorithm"):
        encode_jwt_ecdsa({"alg": "ES999"}, {"sub": "x"}, priv)


def test_verify_ecdsa_signature_error_branches():
    priv_pem, pub_pem = generate_ec_keypair("ES256")
    pub = serialization.load_pem_public_key(pub_pem.encode())
    # wrong segment count
    assert verify_ecdsa_signature("a.b", pub) is False
    # undecodable header
    assert verify_ecdsa_signature("!!!.b.c", pub) is False
    # non-ECDSA alg
    assert verify_ecdsa_signature(_seg_token({"alg": "HS256"}, {}), pub) is False
    # wrong signature length
    short = f"{_b64url({'alg': 'ES256'})}.{_b64url({'sub': 'x'})}.{base64url_encode(b'short')}"
    assert verify_ecdsa_signature(short, pub) is False


def test_verify_ecdsa_rejects_psychic_signature():
    priv_pem, pub_pem = generate_ec_keypair("ES256")
    pub = serialization.load_pem_public_key(pub_pem.encode())
    header_b64 = _b64url({"alg": "ES256"})
    payload_b64 = _b64url({"sub": "x"})
    null_sig = psychic_signature_segment("ES256")
    token = f"{header_b64}.{payload_b64}.{null_sig}"
    assert verify_ecdsa_signature(token, pub) is False


def test_verify_ecdsa_undecodable_signature():
    priv_pem, pub_pem = generate_ec_keypair("ES256")
    pub = serialization.load_pem_public_key(pub_pem.encode())
    token = f"{_b64url({'alg': 'ES256'})}.{_b64url({'sub': 'x'})}.@@@@"
    assert verify_ecdsa_signature(token, pub) is False


# --------------------------------------------------------------------------- #
# _public_key_variants
# --------------------------------------------------------------------------- #


def test_public_key_variants_non_bytes_input():
    assert _public_key_variants(12345) == []  # type: ignore[arg-type]


def test_public_key_variants_unparseable():
    assert _public_key_variants("not a key at all") == []


def test_public_key_variants_pem_public_key():
    _, pub_pem = generate_rsa_keypair(2048)
    names = {name for name, _ in _public_key_variants(pub_pem)}
    assert "pem_with_newline" in names
    assert "pem_without_newline" in names
    assert "der" in names


def test_public_key_variants_ssh_key():
    priv = generate_rsa_private_key(2048)
    ssh_bytes = priv.public_key().public_bytes(
        serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH
    )
    names = {name for name, _ in _public_key_variants(ssh_bytes)}
    assert "ssh_original" in names


def test_public_key_variants_certificate_has_x5c():
    from utils.jwt_utils import generate_self_signed_cert_der

    priv = generate_rsa_private_key(2048)
    cert_der = generate_self_signed_cert_der(priv)
    cert_pem = (
        b"-----BEGIN CERTIFICATE-----\n"
        + base64.encodebytes(cert_der)
        + b"-----END CERTIFICATE-----\n"
    )
    names = {name for name, _ in _public_key_variants(cert_pem)}
    assert "x5c_cert_der" in names


# --------------------------------------------------------------------------- #
# RSA encode/verify + verify_token dispatch
# --------------------------------------------------------------------------- #


def test_encode_verify_rsa_rs_and_ps():
    priv = generate_rsa_private_key(2048)
    pub = priv.public_key()
    for alg in ("RS256", "RS384", "RS512", "PS256", "PS384", "PS512"):
        token = encode_jwt_rsa({"alg": alg}, {"sub": "x"}, priv)
        assert _verify_rsa_signature(token, pub, alg) is True


def test_encode_jwt_rsa_unsupported_alg():
    priv = generate_rsa_private_key(2048)
    with pytest.raises(ValueError, match="Unsupported RSA algorithm"):
        encode_jwt_rsa({"alg": "RX999"}, {"sub": "x"}, priv)


def test_verify_rsa_signature_error_branches():
    priv = generate_rsa_private_key(2048)
    pub = priv.public_key()
    assert _verify_rsa_signature("a.b", pub, "RS256") is False
    assert _verify_rsa_signature(_seg_token({"alg": "HS256"}, {}), pub, "HS256") is False
    bad = f"{_b64url({'alg': 'RS256'})}.{_b64url({'sub': 'x'})}.@@@"
    assert _verify_rsa_signature(bad, pub, "RS256") is False


def test_verify_token_hs_requires_secret():
    token = encode_jwt({"alg": "HS256"}, {"sub": "x"}, "sek")
    assert verify_token(token, secret="sek").valid is True
    with pytest.raises(ValueError, match="requires a secret"):
        verify_token(token)


def test_verify_token_rsa_with_pem():
    priv_pem, pub_pem = generate_rsa_keypair(2048)
    priv = load_rsa_private_key_pem(priv_pem)
    token = encode_jwt_rsa({"alg": "RS256"}, {"sub": "x"}, priv)
    result = verify_token(token, pem=pub_pem)
    assert result.valid is True
    assert result.key_source == "pem"


def test_verify_token_es_with_pem():
    priv_pem, pub_pem = generate_ec_keypair("ES256")
    priv = serialization.load_pem_private_key(priv_pem.encode(), password=None)
    token = encode_jwt_ecdsa({"alg": "ES256"}, {"sub": "x"}, priv)
    result = verify_token(token, pem=pub_pem)
    assert result.valid is True


def test_verify_token_invalid_format():
    with pytest.raises(ValueError, match="Invalid JWT format"):
        verify_token("a.b")


def test_verify_token_undecodable_header():
    with pytest.raises(ValueError, match="Could not decode JWT header"):
        verify_token("!!!.b.c", secret="x")


def test_verify_token_es_requires_ec_key():
    priv_pem, pub_pem = generate_rsa_keypair(2048)
    token = _seg_token({"alg": "ES256"}, {"sub": "x"})
    with pytest.raises(ValueError, match="requires an EC public key"):
        verify_token(token, pem=pub_pem)


def test_verify_token_rsa_requires_rsa_key():
    _, ec_pub_pem = generate_ec_keypair("ES256")
    token = _seg_token({"alg": "RS256"}, {"sub": "x"})
    with pytest.raises(ValueError, match="requires an RSA public key"):
        verify_token(token, pem=ec_pub_pem)


def test_verify_token_unsupported_alg():
    token = _seg_token({"alg": "FOO1"}, {"sub": "x"})
    with pytest.raises(ValueError, match="Unsupported algorithm"):
        verify_token(token, secret="x")


# --------------------------------------------------------------------------- #
# _load_public_key_for_verify
# --------------------------------------------------------------------------- #


def test_load_public_key_pem_certificate_fallback():
    from utils.jwt_utils import generate_self_signed_cert_der

    priv = generate_rsa_private_key(2048)
    cert_der = generate_self_signed_cert_der(priv)
    cert_pem = (
        "-----BEGIN CERTIFICATE-----\n"
        + base64.encodebytes(cert_der).decode()
        + "-----END CERTIFICATE-----\n"
    )
    key, source = _load_public_key_for_verify(None, cert_pem, None)
    assert source == "pem"
    assert key is not None


def test_load_public_key_bad_pem_raises():
    with pytest.raises(ValueError, match="Could not parse public key from PEM"):
        _load_public_key_for_verify(None, "not a pem", None)


def test_load_public_key_key_file(tmp_path):
    _, pub_pem = generate_rsa_keypair(2048)
    kf = tmp_path / "pub.pem"
    kf.write_text(pub_pem)
    key, source = _load_public_key_for_verify(str(kf), None, None)
    assert source == "key file"


def test_load_public_key_key_file_certificate(tmp_path):
    from utils.jwt_utils import generate_self_signed_cert_der

    priv = generate_rsa_private_key(2048)
    cert_der = generate_self_signed_cert_der(priv)
    kf = tmp_path / "cert.der"
    kf.write_bytes(cert_der)
    key, source = _load_public_key_for_verify(str(kf), None, None)
    assert source == "key file"


def test_load_public_key_key_file_unreadable():
    with pytest.raises(ValueError, match="Could not read key file"):
        _load_public_key_for_verify("/nonexistent/path/key.pem", None, None)


def test_load_public_key_key_file_unparseable(tmp_path):
    kf = tmp_path / "junk.bin"
    kf.write_bytes(b"not a key")
    with pytest.raises(ValueError, match="Could not parse public key from key file"):
        _load_public_key_for_verify(str(kf), None, None)


def test_load_public_key_jwks_empty_keys():
    with pytest.raises(ValueError, match="JWKS contains no keys"):
        _load_public_key_for_verify(None, None, {"keys": []})


def test_load_public_key_jwks_single_entry():
    _, pub_pem = generate_rsa_keypair(2048)
    pub = serialization.load_pem_public_key(pub_pem.encode())
    numbers = pub.public_numbers()
    n = base64url_encode(numbers.n.to_bytes((numbers.n.bit_length() + 7) // 8, "big"))
    e = base64url_encode(numbers.e.to_bytes((numbers.e.bit_length() + 7) // 8, "big"))
    jwk = {"kty": "RSA", "n": n, "e": e}
    key, source = _load_public_key_for_verify(None, None, {"keys": [jwk]})
    assert source == "jwks"


def test_load_public_key_no_source():
    with pytest.raises(ValueError, match="No asymmetric key source supplied"):
        _load_public_key_for_verify(None, None, None)


# --------------------------------------------------------------------------- #
# reconstruct_public_key_from_jwks
# --------------------------------------------------------------------------- #


def _rsa_jwk(include_kty=True):
    _, pub_pem = generate_rsa_keypair(2048)
    pub = serialization.load_pem_public_key(pub_pem.encode())
    numbers = pub.public_numbers()
    n = base64url_encode(numbers.n.to_bytes((numbers.n.bit_length() + 7) // 8, "big"))
    e = base64url_encode(numbers.e.to_bytes((numbers.e.bit_length() + 7) // 8, "big"))
    jwk = {"n": n, "e": e}
    if include_kty:
        jwk["kty"] = "RSA"
    return jwk


def _ec_jwk(include_kty=True):
    _, pub_pem = generate_ec_keypair("ES256")
    pub = serialization.load_pem_public_key(pub_pem.encode())
    numbers = pub.public_numbers()
    size = 32
    x = base64url_encode(numbers.x.to_bytes(size, "big"))
    y = base64url_encode(numbers.y.to_bytes(size, "big"))
    jwk = {"crv": "P-256", "x": x, "y": y}
    if include_kty:
        jwk["kty"] = "EC"
    return jwk


def test_reconstruct_rsa_jwk():
    pem = reconstruct_public_key_from_jwks(_rsa_jwk())
    assert "PUBLIC KEY" in pem


def test_reconstruct_rsa_jwk_infer_kty():
    pem = reconstruct_public_key_from_jwks(_rsa_jwk(include_kty=False))
    assert "PUBLIC KEY" in pem


def test_reconstruct_ec_jwk():
    pem = reconstruct_public_key_from_jwks(_ec_jwk())
    assert "PUBLIC KEY" in pem


def test_reconstruct_ec_jwk_infer_kty():
    pem = reconstruct_public_key_from_jwks(_ec_jwk(include_kty=False))
    assert "PUBLIC KEY" in pem


def test_reconstruct_not_a_dict():
    with pytest.raises(ValueError, match="expected a JWK object"):
        reconstruct_public_key_from_jwks("notdict")  # type: ignore[arg-type]


def test_reconstruct_rsa_missing_params():
    with pytest.raises(ValueError, match="missing the 'n'/'e'"):
        reconstruct_public_key_from_jwks({"kty": "RSA"})


def test_reconstruct_ec_unsupported_curve():
    with pytest.raises(ValueError, match="unsupported curve"):
        reconstruct_public_key_from_jwks({"kty": "EC", "crv": "P-999", "x": "AA", "y": "AA"})


def test_reconstruct_ec_missing_params():
    with pytest.raises(ValueError, match="missing the 'x'/'y'"):
        reconstruct_public_key_from_jwks({"kty": "EC", "crv": "P-256"})


def test_reconstruct_unsupported_kty():
    with pytest.raises(ValueError, match="unsupported or missing key type"):
        reconstruct_public_key_from_jwks({"kty": "OCT"})


def test_reconstruct_rsa_bad_values_wrapped():
    with pytest.raises(ValueError):
        reconstruct_public_key_from_jwks({"kty": "RSA", "n": "@@@", "e": "@@@"})


# --------------------------------------------------------------------------- #
# read_vector_file
# --------------------------------------------------------------------------- #


def test_read_vector_file(tmp_path):
    vf = tmp_path / "vectors.txt"
    vf.write_text("one\n\ntwo\r\nthree\n")
    assert read_vector_file(str(vf)) == ["one", "two", "three"]


def test_read_vector_file_unreadable():
    with pytest.raises(ValueError, match="Could not read vector file"):
        read_vector_file("/nonexistent/vectors.txt")


# --------------------------------------------------------------------------- #
# parse_raw_request + _locate_jwt
# --------------------------------------------------------------------------- #


def _valid_token():
    return encode_jwt({"alg": "HS256"}, {"sub": "x"}, "s")


def test_parse_raw_request_authorization(tmp_path):
    token = _valid_token()
    raw = f"GET /api HTTP/1.1\r\nHost: example.com\r\nAuthorization: Bearer {token}\r\n\r\n"
    rf = tmp_path / "req.txt"
    rf.write_text(raw)
    parsed = parse_raw_request(str(rf))
    assert parsed.token == token
    assert parsed.method == "GET"
    assert parsed.url == "http://example.com/api"


def test_parse_raw_request_cookie_and_body(tmp_path):
    token = _valid_token()
    raw = (
        f"POST /login HTTP/1.1\nHost: h\nCookie: session={token}; other=1\n\n"
        "field=value"
    )
    rf = tmp_path / "req.txt"
    rf.write_text(raw)
    parsed = parse_raw_request(str(rf))
    assert parsed.token == token
    assert parsed.cookies["session"] == token
    assert parsed.body == "field=value"


def test_parse_raw_request_token_in_body(tmp_path):
    token = _valid_token()
    raw = f"POST /x HTTP/1.1\nHost: h\n\ntoken={token}"
    rf = tmp_path / "req.txt"
    rf.write_text(raw)
    assert parse_raw_request(str(rf)).token == token


def test_parse_raw_request_absolute_url(tmp_path):
    token = _valid_token()
    raw = f"GET https://abs.example/api HTTP/1.1\nAuthorization: Bearer {token}\n\n"
    rf = tmp_path / "req.txt"
    rf.write_text(raw)
    assert parse_raw_request(str(rf)).url == "https://abs.example/api"


def test_parse_raw_request_no_blank_line_header_only(tmp_path):
    token = _valid_token()
    raw = f"GET /x HTTP/1.1\nHost: h\nAuthorization: Bearer {token}"
    rf = tmp_path / "req.txt"
    rf.write_text(raw)
    parsed = parse_raw_request(str(rf))
    assert parsed.body is None


def test_parse_raw_request_unreadable():
    with pytest.raises(ValueError, match="Could not read raw request file"):
        parse_raw_request("/nonexistent/req.txt")


def test_parse_raw_request_empty(tmp_path):
    rf = tmp_path / "empty.txt"
    rf.write_text("   \n  ")
    with pytest.raises(ValueError, match="is empty"):
        parse_raw_request(str(rf))


def test_parse_raw_request_malformed_request_line(tmp_path):
    rf = tmp_path / "bad.txt"
    rf.write_text("GET\n\n")
    with pytest.raises(ValueError, match="malformed request line"):
        parse_raw_request(str(rf))


def test_parse_raw_request_no_token(tmp_path):
    rf = tmp_path / "notoken.txt"
    rf.write_text("GET /x HTTP/1.1\nHost: h\nX-Weird line without colon\n\n")
    with pytest.raises(ValueError, match="contains no locatable JWT"):
        parse_raw_request(str(rf))


def test_locate_jwt_fallback_header():
    token = _valid_token()
    assert _locate_jwt({"X-Custom": token}, {}, None) == token


def test_locate_jwt_none():
    assert _locate_jwt({"X": "nope"}, {}, None) is None


# --------------------------------------------------------------------------- #
# get_random_user_agents
# --------------------------------------------------------------------------- #


def test_get_random_user_agents():
    agents = get_random_user_agents()
    assert isinstance(agents, list)
    assert len(agents) > 5


# --------------------------------------------------------------------------- #
# colorize_jwt + print_jwt_info
# --------------------------------------------------------------------------- #


def test_colorize_jwt():
    decoded = decode_jwt(encode_jwt({"alg": "HS256"}, {"sub": "x"}, "s"))
    out = colorize_jwt(decoded)
    assert decoded["raw_header"] in out


def test_print_jwt_info_none_alg_and_timestamps(capsys):
    import time

    future = int(time.time()) + 3600
    token = encode_jwt(
        {"alg": "none"}, {"sub": "x", "exp": future, "iat": int(time.time())}
    )
    decoded = decode_jwt(token)
    print_jwt_info(decoded)
    out = capsys.readouterr().out
    assert "WARNING" in out
    assert "expires in" in out


def test_print_jwt_info_expired_and_rs_alg(capsys):
    priv = generate_rsa_private_key(2048)
    token = encode_jwt_rsa({"alg": "RS256"}, {"sub": "x", "exp": 1, "iat": 0}, priv)
    decoded = decode_jwt(token)
    print_jwt_info(decoded)
    out = capsys.readouterr().out
    assert "EXPIRED" in out
    assert "asymmetric" in out


def test_print_jwt_info_hs_alg_bad_timestamp(capsys):
    # exp as a non-numeric value exercises the timestamp-parse except branch.
    token = encode_jwt({"alg": "HS256"}, {"sub": "x", "iat": "notanumber"}, "s")
    decoded = decode_jwt(token)
    print_jwt_info(decoded)
    out = capsys.readouterr().out
    assert "HMAC" in out


# --------------------------------------------------------------------------- #
# JWE detection + decode
# --------------------------------------------------------------------------- #


def _jwe(alg="RSA1_5", enc="A128CBC-HS256", extra=None):
    header = {"alg": alg, "enc": enc}
    if extra:
        header.update(extra)
    return ".".join([_b64url(header), "key", "iv", "ct", "tag"])


def test_is_jwe_true():
    assert is_jwe(_jwe()) is True


def test_is_jwe_wrong_segments():
    assert is_jwe("a.b.c") is False


def test_is_jwe_undecodable_header():
    assert is_jwe("!!!.b.c.d.e") is False


def test_decode_jwe_warnings():
    result = decode_jwe(_jwe(alg="RSA1_5", enc="A128CBC-HS256", extra={"zip": "DEF"}))
    joined = " ".join(result["warnings"])
    assert "RSA1_5" in joined
    assert "A128CBC-HS256" in joined
    assert "zip" in joined


def test_decode_jwe_wrong_segments():
    with pytest.raises(ValueError, match="Invalid JWE format"):
        decode_jwe("a.b.c")


def test_decode_jwe_undecodable_header():
    with pytest.raises(ValueError, match="Failed to decode JWE header"):
        decode_jwe("!!!.b.c.d.e")


def test_decode_jwe_header_not_object():
    token = ".".join([base64url_encode(b"[1,2,3]"), "k", "iv", "ct", "tag"])
    with pytest.raises(ValueError, match="not a JSON object"):
        decode_jwe(token)


# --------------------------------------------------------------------------- #
# load_rsa_private_key_pem
# --------------------------------------------------------------------------- #


def test_load_rsa_private_key_pem_roundtrip():
    priv_pem, _ = generate_rsa_keypair(2048)
    key = load_rsa_private_key_pem(priv_pem)
    assert key is not None


def test_load_rsa_private_key_pem_bad():
    with pytest.raises(ValueError, match="Could not load RSA private key"):
        load_rsa_private_key_pem("not a pem")


def test_load_rsa_private_key_pem_not_rsa():
    ed_key = ed25519.Ed25519PrivateKey.generate()
    pem = ed_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode()
    with pytest.raises(ValueError, match="not an RSA private key"):
        load_rsa_private_key_pem(pem)


def test_generate_ec_keypair_bad_curve():
    with pytest.raises(ValueError, match="Unsupported EC curve"):
        generate_ec_keypair("ES999")


def test_psychic_signature_segment_length():
    assert len(base64url_decode(psychic_signature_segment("ES256"))) == 64


# --------------------------------------------------------------------------- #
# Additional branch coverage
# --------------------------------------------------------------------------- #


def test_verify_ecdsa_valid_length_but_invalid_signature():
    priv_pem, pub_pem = generate_ec_keypair("ES256")
    pub = serialization.load_pem_public_key(pub_pem.encode())
    header_b64 = _b64url({"alg": "ES256"})
    payload_b64 = _b64url({"sub": "x"})
    # 64 non-zero bytes: correct length, passes the null check, fails verify.
    bogus = base64url_encode(b"\x01" * 64)
    token = f"{header_b64}.{payload_b64}.{bogus}"
    assert verify_ecdsa_signature(token, pub) is False


def test_verify_ecdsa_signature_decode_raises():
    priv_pem, pub_pem = generate_ec_keypair("ES256")
    pub = serialization.load_pem_public_key(pub_pem.encode())
    # A single-char signature forces invalid base64 padding -> decode raises.
    token = f"{_b64url({'alg': 'ES256'})}.{_b64url({'sub': 'x'})}.A"
    assert verify_ecdsa_signature(token, pub) is False


def test_verify_rsa_signature_decode_raises():
    priv = generate_rsa_private_key(2048)
    pub = priv.public_key()
    token = f"{_b64url({'alg': 'RS256'})}.{_b64url({'sub': 'x'})}.A"
    assert _verify_rsa_signature(token, pub, "RS256") is False


def test_assess_claim_hygiene_all_missing():
    from utils.jwt_utils import assess_claim_hygiene

    findings = assess_claim_hygiene({})
    categories = [f.category for f in findings]
    assert "JWT_MISSING_EXP_CLAIM" in categories
    assert "JWT_MISSING_ISS_CLAIM" in categories
    assert "JWT_MISSING_AUD_CLAIM" in categories
    assert "JWT_MISSING_JTI_CLAIM" in categories


def test_assess_claim_hygiene_all_present():
    from utils.jwt_utils import assess_claim_hygiene

    payload = {"exp": 1, "iss": "a", "aud": "b", "jti": "c"}
    assert assess_claim_hygiene(payload) == []


def test_assess_lifetime_excessive_and_missing_jti():
    from utils.jwt_utils import assess_lifetime

    findings = assess_lifetime({"exp": 100000, "iat": 0}, threshold_seconds=3600)
    categories = [f.category for f in findings]
    assert "JWT_EXCESSIVE_TOKEN_LIFETIME" in categories
    assert "JWT_MISSING_JTI_CLAIM" in categories
    lifetime_finding = next(f for f in findings if f.category == "JWT_EXCESSIVE_TOKEN_LIFETIME")
    assert lifetime_finding.detail["lifetime"] == 100000
    assert lifetime_finding.detail["threshold"] == 3600


def test_assess_lifetime_within_threshold_with_jti():
    from utils.jwt_utils import assess_lifetime

    findings = assess_lifetime({"exp": 100, "iat": 0, "jti": "unique"}, threshold_seconds=3600)
    assert findings == []


def test_parse_cookie_header_skips_blank_and_no_equals(tmp_path):
    token = _valid_token()
    raw = f"GET /x HTTP/1.1\nHost: h\nCookie: ; noequals; session={token}\n\n"
    rf = tmp_path / "req.txt"
    rf.write_text(raw)
    parsed = parse_raw_request(str(rf))
    assert parsed.cookies["session"] == token
    assert "noequals" not in parsed.cookies


def test_parse_raw_request_no_request_line(tmp_path):
    token = _valid_token()
    # Leading blank line makes the header block before the first "\n\n" empty.
    raw = f"\n\nAuthorization: Bearer {token}"
    rf = tmp_path / "req.txt"
    rf.write_text(raw)
    with pytest.raises(ValueError, match="has no request line"):
        parse_raw_request(str(rf))


def test_x5c_header_value():
    from utils.jwt_utils import generate_self_signed_cert_der, x5c_header_value

    priv = generate_rsa_private_key(2048)
    cert_der = generate_self_signed_cert_der(priv)
    encoded = x5c_header_value(cert_der)
    assert base64.b64decode(encoded) == cert_der
