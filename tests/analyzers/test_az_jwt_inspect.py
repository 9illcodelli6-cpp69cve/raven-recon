"""Offline JWT decoder/auditor: decoding, discovery, auditing, HMAC checks."""
import base64
import hashlib
import hmac
import json
import time

import pytest

from raven.analyzers.jwt_inspect import (
    DecodedJwt,
    JweError,
    JwtError,
    analyze_jwt,
    check_hmac_secret,
    decode_jwt,
    find_jwts,
)


# --- helpers ---------------------------------------------------------------

def b64u(data):
    if isinstance(data, (dict, list)):
        data = json.dumps(data, separators=(",", ":")).encode("utf-8")
    elif isinstance(data, str):
        data = data.encode("utf-8")
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def mk(header, payload, sig=b""):
    h, p = b64u(header), b64u(payload)
    return f"{h}.{p}.{b64u(sig)}"


def mk_hs(header, payload, secret, digest=hashlib.sha256):
    h, p = b64u(header), b64u(payload)
    key = secret.encode() if isinstance(secret, str) else secret
    sig = hmac.new(key, f"{h}.{p}".encode("ascii"), digest).digest()
    return f"{h}.{p}.{b64u(sig)}"


def kinds(signals):
    return {s.kind for s in signals}


def by_kind(signals, kind):
    return [s for s in signals if s.kind == kind]


# --- decode_jwt ------------------------------------------------------------

def test_decode_valid_hs256():
    tok = mk_hs({"alg": "HS256", "typ": "JWT"}, {"sub": "1", "role": "user"}, "k")
    d = decode_jwt(tok)
    assert isinstance(d, DecodedJwt)
    assert d.header["alg"] == "HS256"
    assert d.payload["sub"] == "1"
    assert d.signature_length == 32
    assert d.alg == "HS256" and d.typ == "JWT"


def test_decode_hs384_hs512_signature_lengths():
    t384 = mk_hs({"alg": "HS384"}, {"a": 1}, "k", hashlib.sha384)
    t512 = mk_hs({"alg": "HS512"}, {"a": 1}, "k", hashlib.sha512)
    assert decode_jwt(t384).signature_length == 48
    assert decode_jwt(t512).signature_length == 64


def test_decode_alg_none_empty_signature():
    d = decode_jwt(mk({"alg": "none"}, {"sub": "x"}, b""))
    assert d.signature_length == 0
    assert d.alg == "none"


def test_decode_to_dict_excludes_raw_signature():
    tok = mk_hs({"alg": "HS256"}, {"sub": "1"}, "k")
    d = decode_jwt(tok)
    out = d.to_dict()
    assert out["signature_length"] == 32
    assert "segments" not in out
    assert tok.rsplit(".", 1)[1] not in json.dumps(out)
    assert out["header"]["alg"] == "HS256"


def test_decode_segments_tuple_preserved():
    tok = mk({"alg": "none"}, {"a": 1}, b"")
    d = decode_jwt(tok)
    assert d.segments == tuple(tok.split("."))


def test_decode_unicode_payload():
    d = decode_jwt(mk({"alg": "HS256"}, {"name": "محمود", "e": "é"}, b"s"))
    assert d.payload["name"] == "محمود"


def test_decode_wrong_segment_count():
    with pytest.raises(JwtError):
        decode_jwt("a.b")
    with pytest.raises(JwtError):
        decode_jwt("a.b.c.d")


def test_decode_jwe_five_segments_raises_jweerror():
    header = b64u({"alg": "RSA-OAEP", "enc": "A256GCM"})
    tok = ".".join([header, b64u(b"k"), b64u(b"iv"), b64u(b"ct"), b64u(b"tag")])
    with pytest.raises(JweError) as ei:
        decode_jwt(tok)
    assert ei.value.header.get("enc") == "A256GCM"
    assert isinstance(ei.value, JwtError)


def test_decode_header_not_object():
    tok = f"{b64u([1, 2, 3])}.{b64u({'a': 1})}.{b64u(b's')}"
    with pytest.raises(JwtError):
        decode_jwt(tok)


def test_decode_invalid_base64_header():
    with pytest.raises(JwtError):
        decode_jwt("!!!.%%%.$$$")


def test_decode_rejects_standard_base64_padding():
    seg = base64.urlsafe_b64encode(b'{"a":1}').decode()  # 'eyJhIjoxfQ==' contains '='
    assert "=" in seg
    with pytest.raises(JwtError):
        decode_jwt(f"{seg}.{b64u({'a': 1})}.{b64u(b's')}")


def test_decode_header_not_json():
    tok = f"{b64u(b'not-json')}.{b64u({'a': 1})}.{b64u(b's')}"
    with pytest.raises(JwtError):
        decode_jwt(tok)


def test_decode_non_string_input():
    for bad in (None, 123, 4.5, object()):
        with pytest.raises(JwtError):
            decode_jwt(bad)


def test_decode_oversized_token():
    big = "eyJ" + "a" * (200 * 1024)
    with pytest.raises(JwtError):
        decode_jwt(f"{big}.{big}.{big}")


def test_decode_strips_surrounding_whitespace():
    tok = mk({"alg": "none"}, {"a": 1}, b"")
    assert decode_jwt(f"  {tok}\n").payload["a"] == 1


def test_decode_deeply_nested_json_does_not_crash():
    seg = b64u(("[" * 5000 + "]" * 5000))
    tok = f"{seg}.{b64u({'a': 1})}.{b64u(b's')}"
    with pytest.raises(JwtError):
        decode_jwt(tok)


def test_decode_bytes_token():
    tok = mk_hs({"alg": "HS256"}, {"a": 1}, "k").encode("ascii")
    assert decode_jwt(tok).payload["a"] == 1


# --- find_jwts -------------------------------------------------------------

def test_find_single_token():
    tok = mk_hs({"alg": "HS256"}, {"sub": "1"}, "k")
    assert find_jwts(f"Authorization: Bearer {tok}") == [tok]


def test_find_multiple_preserves_order_and_dedupes():
    a = mk({"alg": "none"}, {"n": 1}, b"")
    b = mk_hs({"alg": "HS256"}, {"n": 2}, "k")
    out = find_jwts(f"{a} then {b} and again {a}")
    assert out == [a, b]


def test_find_jwe_five_segments():
    header = b64u({"alg": "dir", "enc": "A128GCM"})
    tok = ".".join([header, b64u(b"k"), b64u(b"iv"), b64u(b"ct"), b64u(b"tag")])
    assert tok in find_jwts(f"cookie={tok};")


def test_find_rejects_non_jwt_eyj():
    # starts with eyJ but header is not a JSON object
    fake = f"{b64u('eyJjunk-not-json')}.{b64u(b'x')}.{b64u(b'y')}"
    assert find_jwts(fake) == []


def test_find_empty_and_plain_text():
    assert find_jwts("") == []
    assert find_jwts("no tokens here at all") == []


def test_find_non_string_input():
    assert find_jwts(None) == []
    assert find_jwts(12345) == []


def test_find_token_in_json_blob():
    tok = mk_hs({"alg": "HS256"}, {"s": 1}, "k")
    blob = json.dumps({"access_token": tok, "note": "x"})
    assert tok in find_jwts(blob)


def test_find_performance_1mb_hostile():
    hostile = ("eyJ" + "A" * 20000 + " ") * 50 + "x" * (900 * 1024)
    start = time.perf_counter()
    out = find_jwts(hostile)
    assert time.perf_counter() - start < 2.0
    assert out == []


# --- analyze_jwt: algorithm ------------------------------------------------

@pytest.mark.parametrize("alg", ["none", "None", "NONE", "nOnE"])
def test_analyze_alg_none_any_case(alg):
    sigs = analyze_jwt(mk({"alg": alg}, {"exp": 9e9, "aud": "a", "iss": "i"}, b""))
    s = by_kind(sigs, "jwt.alg-none")
    assert s and s[0].severity == "high"


def test_analyze_symmetric_alg_notes_without_claiming():
    sigs = analyze_jwt(mk_hs({"alg": "HS256"}, {"exp": 9e9, "aud": "a", "iss": "i"}, "k"))
    s = by_kind(sigs, "jwt.symmetric-alg")
    assert s and s[0].severity == "low"
    blob = json.dumps(s[0].to_dict()).lower()
    assert "vulnerable" not in blob


def test_analyze_alg_missing():
    sigs = analyze_jwt(mk({"typ": "JWT"}, {"exp": 9e9, "aud": "a", "iss": "i"}, b""))
    assert "jwt.alg-missing" in kinds(sigs)


# --- analyze_jwt: header key-source params ---------------------------------

def test_analyze_jku():
    sigs = analyze_jwt(mk({"alg": "RS256", "jku": "https://evil/keys"},
                          {"exp": 9e9, "aud": "a", "iss": "i"}, b"s"))
    assert "jwt.header-jku" in kinds(sigs)


def test_analyze_x5u():
    sigs = analyze_jwt(mk({"alg": "RS256", "x5u": "https://evil/c.pem"},
                          {"exp": 9e9, "aud": "a", "iss": "i"}, b"s"))
    assert "jwt.header-x5u" in kinds(sigs)


def test_analyze_embedded_jwk():
    sigs = analyze_jwt(mk({"alg": "RS256", "jwk": {"kty": "RSA", "n": "x"}},
                          {"exp": 9e9, "aud": "a", "iss": "i"}, b"s"))
    assert "jwt.header-jwk" in kinds(sigs)


@pytest.mark.parametrize("kid", ["../../etc/passwd", "keys/../x", "a' OR '1'='1", 'a";--', "x; DROP"])
def test_analyze_kid_suspicious(kid):
    sigs = analyze_jwt(mk({"alg": "RS256", "kid": kid},
                          {"exp": 9e9, "aud": "a", "iss": "i"}, b"s"))
    assert "jwt.kid-suspicious" in kinds(sigs)


def test_analyze_kid_benign():
    sigs = analyze_jwt(mk({"alg": "RS256", "kid": "key-2024-01"},
                          {"exp": 9e9, "aud": "a", "iss": "i"}, b"s"))
    assert "jwt.kid-suspicious" not in kinds(sigs)


# --- analyze_jwt: temporal -------------------------------------------------

def test_analyze_missing_exp():
    assert "jwt.missing-exp" in kinds(analyze_jwt(mk_hs({"alg": "HS256"}, {"aud": "a", "iss": "i"}, "k")))


def test_analyze_expired_with_injected_now():
    tok = mk_hs({"alg": "HS256"}, {"exp": 1000, "aud": "a", "iss": "i"}, "k")
    assert "jwt.expired" in kinds(analyze_jwt(tok, now=2000))


def test_analyze_not_expired_when_now_before_exp():
    tok = mk_hs({"alg": "HS256"}, {"exp": 5000, "aud": "a", "iss": "i"}, "k")
    assert "jwt.expired" not in kinds(analyze_jwt(tok, now=1000))


def test_analyze_not_yet_valid():
    tok = mk_hs({"alg": "HS256"}, {"nbf": 9000, "exp": 1e9, "aud": "a", "iss": "i"}, "k")
    assert "jwt.not-yet-valid" in kinds(analyze_jwt(tok, now=1000))


def test_analyze_long_lifetime():
    tok = mk_hs({"alg": "HS256"},
                {"iat": 0, "exp": 400 * 24 * 3600, "aud": "a", "iss": "i"}, "k")
    s = by_kind(analyze_jwt(tok, now=10), "jwt.long-lifetime")
    assert s and s[0].severity == "medium"


def test_analyze_short_lifetime_no_signal():
    tok = mk_hs({"alg": "HS256"}, {"iat": 0, "exp": 300, "aud": "a", "iss": "i"}, "k")
    assert "jwt.long-lifetime" not in kinds(analyze_jwt(tok, now=10))


# --- analyze_jwt: aud/iss --------------------------------------------------

def test_analyze_missing_aud_iss():
    sigs = analyze_jwt(mk_hs({"alg": "HS256"}, {"exp": 9e9}, "k"))
    assert {"jwt.missing-aud", "jwt.missing-iss"} <= kinds(sigs)


def test_analyze_present_aud_iss_no_signal():
    sigs = analyze_jwt(mk_hs({"alg": "HS256"}, {"exp": 9e9, "aud": "x", "iss": "y"}, "k"))
    assert "jwt.missing-aud" not in kinds(sigs)
    assert "jwt.missing-iss" not in kinds(sigs)


# --- analyze_jwt: claim content --------------------------------------------

def test_analyze_sensitive_claim_redacted():
    secret_val = "SuperSecretValue1234567890"
    tok = mk_hs({"alg": "HS256"},
                {"password": secret_val, "exp": 9e9, "aud": "a", "iss": "i"}, "k")
    sigs = analyze_jwt(tok)
    s = by_kind(sigs, "jwt.sensitive-claim")
    assert s
    assert secret_val not in json.dumps([x.to_dict() for x in sigs])


def test_analyze_email_is_info_pii():
    tok = mk_hs({"alg": "HS256"},
                {"email": "a@b.com", "exp": 9e9, "aud": "a", "iss": "i"}, "k")
    s = by_kind(analyze_jwt(tok), "jwt.sensitive-claim")
    assert s and s[0].severity == "info"


def test_analyze_authz_claim():
    tok = mk_hs({"alg": "HS256"},
                {"role": "admin", "scope": "read", "exp": 9e9, "aud": "a", "iss": "i"}, "k")
    s = by_kind(analyze_jwt(tok), "jwt.authz-claim")
    assert len(s) >= 2


def test_analyze_nested_claim_walk():
    tok = mk_hs({"alg": "HS256"},
                {"data": {"ssn": "123-45-6789"}, "exp": 9e9, "aud": "a", "iss": "i"}, "k")
    s = by_kind(analyze_jwt(tok), "jwt.sensitive-claim")
    assert s and s[0].location == "payload:data.ssn"


# --- analyze_jwt: weak secret ----------------------------------------------

def test_analyze_weak_placeholder_secret():
    tok = mk_hs({"alg": "HS256"}, {"exp": 9e9, "aud": "a", "iss": "i"}, "secret")
    s = by_kind(analyze_jwt(tok), "jwt.weak-secret")
    assert s and s[0].severity == "high"
    assert "secret" not in s[0].evidence  # fully masked short value


def test_analyze_jwtio_sample_secret():
    tok = mk_hs({"alg": "HS256"}, {"exp": 9e9, "aud": "a", "iss": "i"}, "your-256-bit-secret")
    assert "jwt.weak-secret" in kinds(analyze_jwt(tok))


def test_analyze_strong_secret_no_weak_signal():
    tok = mk_hs({"alg": "HS256"}, {"exp": 9e9, "aud": "a", "iss": "i"},
                "a-very-long-and-unique-production-secret-not-in-any-list")
    assert "jwt.weak-secret" not in kinds(analyze_jwt(tok))


# --- analyze_jwt: non-JWS and malformed ------------------------------------

def test_analyze_jwe_reports_encrypted():
    header = b64u({"alg": "dir", "enc": "A128GCM"})
    tok = ".".join([header, b64u(b"k"), b64u(b"iv"), b64u(b"ct"), b64u(b"tag")])
    sigs = analyze_jwt(tok)
    assert kinds(sigs) == {"jwt.encrypted"}


def test_analyze_malformed_returns_info_signal():
    sigs = analyze_jwt("not.a.jwt!!!")
    assert kinds(sigs) == {"jwt.undecodable"}


# --- analyze_jwt: ordering, determinism, redaction -------------------------

def test_analyze_sorted_highest_priority_first():
    tok = mk({"alg": "none", "jku": "https://x/k"},
             {"password": "p", "role": "admin"}, b"")
    sigs = analyze_jwt(tok)
    ranks = [s.rank for s in sigs]
    assert ranks == sorted(ranks, reverse=True)
    assert sigs[0].kind == "jwt.alg-none"


def test_analyze_deterministic():
    tok = mk_hs({"alg": "HS256", "jku": "https://x"},
                {"role": "admin", "email": "a@b.c", "exp": 1000}, "secret")
    a = [s.to_dict() for s in analyze_jwt(tok, now=5000)]
    b = [s.to_dict() for s in analyze_jwt(tok, now=5000)]
    assert a == b


def test_analyze_never_leaks_token_or_signature():
    secret = "secret"
    tok = mk_hs({"alg": "HS256", "kid": "../etc"},
                {"password": "hunter2hunter2hunter2", "exp": 1, "role": "admin"}, secret)
    sig_seg = tok.rsplit(".", 1)[1]
    blob = json.dumps([s.to_dict() for s in analyze_jwt(tok, now=9999)])
    assert tok not in blob
    assert sig_seg not in blob
    assert "hunter2hunter2hunter2" not in blob


# --- check_hmac_secret -----------------------------------------------------

def test_check_hmac_finds_caller_secret():
    tok = mk_hs({"alg": "HS256"}, {"a": 1}, "my-test-key")
    assert check_hmac_secret(tok, ["wrong", "my-test-key"]) == "my-test-key"


def test_check_hmac_builtin_placeholder():
    tok = mk_hs({"alg": "HS256"}, {"a": 1}, "changeme")
    assert check_hmac_secret(tok, []) == "changeme"


def test_check_hmac_no_match():
    tok = mk_hs({"alg": "HS256"}, {"a": 1}, "unique-production-secret-xyz")
    assert check_hmac_secret(tok, ["a", "b"]) is None


def test_check_hmac_hs384_hs512():
    t384 = mk_hs({"alg": "HS384"}, {"a": 1}, "k384", hashlib.sha384)
    t512 = mk_hs({"alg": "HS512"}, {"a": 1}, "k512", hashlib.sha512)
    assert check_hmac_secret(t384, ["k384"]) == "k384"
    assert check_hmac_secret(t512, ["k512"]) == "k512"


def test_check_hmac_bytes_candidate():
    tok = mk_hs({"alg": "HS256"}, {"a": 1}, b"byteskey")
    assert check_hmac_secret(tok, [b"byteskey"]) == "byteskey"


def test_check_hmac_alg_none_returns_none():
    assert check_hmac_secret(mk({"alg": "none"}, {"a": 1}, b""), ["secret"]) is None


def test_check_hmac_rsa_alg_returns_none():
    assert check_hmac_secret(mk({"alg": "RS256"}, {"a": 1}, b"sig"), ["secret"]) is None


def test_check_hmac_jwe_returns_none():
    header = b64u({"alg": "dir", "enc": "A128GCM"})
    tok = ".".join([header, b64u(b"k"), b64u(b"iv"), b64u(b"ct"), b64u(b"tag")])
    assert check_hmac_secret(tok, ["secret"]) is None


def test_check_hmac_malformed_raises():
    with pytest.raises(JwtError):
        check_hmac_secret("a.b", ["secret"])


def test_check_hmac_candidate_cap_enforced():
    real = "the-real-secret"
    tok = mk_hs({"alg": "HS256"}, {"a": 1}, real)
    # real secret pushed past the 1000 cap -> not reached (and not a placeholder)
    candidates = [f"x{i}" for i in range(1000)] + [real]
    assert check_hmac_secret(tok, candidates) is None
    # within the cap it is found
    assert check_hmac_secret(tok, [real] + [f"x{i}" for i in range(999)]) == real


def test_check_hmac_generator_input():
    tok = mk_hs({"alg": "HS256"}, {"a": 1}, "genkey")
    gen = (s for s in ["no", "genkey", "also-no"])
    assert check_hmac_secret(tok, gen) == "genkey"


def test_check_hmac_candidates_none():
    tok = mk_hs({"alg": "HS256"}, {"a": 1}, "secret")
    assert check_hmac_secret(tok, None) == "secret"


# --- performance guard -----------------------------------------------------

def test_analyze_performance_large_payload():
    payload = {f"k{i}": "v" for i in range(400)}
    payload.update({"exp": 9e9, "aud": "a", "iss": "i"})
    tok = mk_hs({"alg": "HS256"}, payload, "k")
    start = time.perf_counter()
    analyze_jwt(tok, now=1)
    assert time.perf_counter() - start < 2.0
