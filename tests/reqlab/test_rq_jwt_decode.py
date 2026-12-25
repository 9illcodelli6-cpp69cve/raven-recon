"""Tests for raven.reqlab.jwt_decode: the offline decode-only JWT workbench.

Every token here is assembled by the test from pieces (as a researcher's OWN
captured input would be); the module itself never builds or signs a token.
"""
import base64
import json

import pytest

from raven.reqlab import jwt_decode as jd
from raven.reqlab.jwt_decode import (
    ClaimsSummary,
    DecodedToken,
    MAX_INPUT,
    MAX_SEGMENT_CHARS,
    NOTE_KINDS,
    STANDARD_CLAIMS,
    claims_summary,
    decode,
)

# Credential-shaped values are built from pieces so no literal looks real and we
# can assert the whole value never reaches redacted output.
SECRET_TOKEN = "tok" + "en_" + "Z9y8" * 10          # long, token-shaped
SECRET_PASSWORD = "P@ss" + "w0rd" + "9z" * 4         # under a sensitive key
LONG_JTI = "jti_" + "A1b2C3d4" * 6                   # long random-looking id


# --------------------------------------------------------------------------- builders

def _seg(obj) -> str:
    raw = json.dumps(obj).encode("utf-8") if not isinstance(obj, (bytes, bytearray)) else bytes(obj)
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _raw_seg(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _token(header, payload, signature="c2lnbmF0dXJl") -> str:
    return f"{_seg(header)}.{_seg(payload)}.{signature}"


def note_kinds(obj) -> set:
    notes = obj.notes if hasattr(obj, "notes") else obj
    return {item.split(":", 1)[0] for item in notes}


# --------------------------------------------------------------------------- happy path: decode

def test_decode_basic_jws():
    header = {"alg": "HS256", "typ": "JWT"}
    payload = {"iss": "https://issuer.example.com", "sub": "user-123",
               "aud": "api", "exp": 2000000000, "iat": 1700000000, "role": "admin"}
    r = decode(_token(header, payload))
    assert isinstance(r, DecodedToken)
    assert r.kind == "jws"
    assert r.segment_count == 3
    assert r.header == header
    assert r.payload == payload
    assert r.alg == "HS256"
    assert r.typ == "JWT"
    assert r.signature_present is True
    assert r.signature_length > 0
    # claims = the standard registered claims present
    assert set(r.claims) == {"iss", "sub", "aud", "exp", "iat"}
    assert "role" not in r.claims


def test_decode_to_dict_has_exactly_the_contract_keys():
    r = decode(_token({"alg": "HS256", "typ": "JWT"}, {"sub": "x", "exp": 1700000000}))
    out = r.to_dict()
    assert set(out) == {"header", "payload", "signature_present", "alg", "typ", "claims", "notes"}
    assert out["signature_present"] is True
    assert out["alg"] == "HS256"


def test_decode_accepts_bytes_and_bearer_prefix():
    tok = _token({"alg": "none"}, {"sub": "s"}, signature="")
    r1 = decode(tok.encode("ascii"))
    assert r1.alg == "none"
    r2 = decode("Bearer " + tok)
    assert "bearer-prefix-stripped" in note_kinds(r2)
    assert r2.alg == "none"


def test_decode_alg_none_is_neutral_observation_only():
    r = decode(_token({"alg": "none", "typ": "JWT"}, {"sub": "s"}, signature=""))
    assert r.alg == "none"
    assert r.signature_present is False
    assert "alg-none" in note_kinds(r)
    assert "signature-absent" in note_kinds(r)


# --------------------------------------------------------------------------- claims_summary

def test_claims_summary_surfaces_epoch_and_iso_without_clock():
    payload = {"iss": "acme", "sub": "u1", "aud": ["a", "b"],
               "exp": 1700000000, "iat": 1699996400, "nbf": 1699996400, "jti": "abc"}
    s = claims_summary(_token({"alg": "HS256"}, payload))
    assert isinstance(s, ClaimsSummary)
    assert set(s.present) == set(STANDARD_CLAIMS)
    assert s.expires_at["epoch"] == 1700000000
    # ISO rendering of that same value, not a comparison to "now"
    assert s.expires_at["iso"] == "2023-11-14T22:13:20Z"
    assert s.issued_at["iso"].endswith("Z")
    out = s.to_dict()
    # no expiry/validity verdict anywhere
    blob = json.dumps(out).lower()
    assert "expired" not in blob and "valid" not in blob and "now" not in out


def test_claims_summary_non_numeric_temporal_is_noted():
    s = claims_summary(_token({"alg": "HS256"}, {"exp": "not-a-number"}))
    assert s.expires_at == {"epoch": "not-a-number", "iso": None}
    assert "claim-not-number" in note_kinds(s)


def test_claims_summary_no_payload_object():
    s = claims_summary(_token({"alg": "HS256"}, [1, 2, 3]))
    assert s.present == ()
    assert "no-payload-object" in note_kinds(s)


def test_claims_summary_does_not_read_system_clock(monkeypatch):
    import raven.reqlab.jwt_decode as mod

    class _Boom:
        def __getattr__(self, name):
            raise AssertionError("claims_summary must not read the clock")

    # time module is not imported by the bench; guard that none sneaks in.
    assert not hasattr(mod, "time")
    s = claims_summary(_token({"alg": "HS256"}, {"exp": 1700000000}))
    assert s.expires_at["iso"] == "2023-11-14T22:13:20Z"


# --------------------------------------------------------------------------- JWE / encrypted

def test_decode_jwe_five_segments_not_decoded():
    tok = ".".join([_seg({"alg": "RSA-OAEP", "enc": "A256GCM"}), "key", "iv", "ciphertext", "tag"])
    r = decode(tok)
    assert r.kind == "jwe"
    assert r.segment_count == 5
    assert r.payload is None
    assert r.claims == {}
    assert "jwe-encrypted" in note_kinds(r)
    # the protected header is still readable
    assert r.alg == "RSA-OAEP"


# --------------------------------------------------------------------------- redaction

def test_redaction_masks_long_and_sensitive_values_by_default():
    payload = {"sub": "u1", "access_token": SECRET_TOKEN, "jti": LONG_JTI, "password": SECRET_PASSWORD}
    r = decode(_token({"alg": "HS256"}, payload))
    out = r.to_dict()  # redact defaults to True
    blob = json.dumps(out)
    assert SECRET_TOKEN not in blob
    assert SECRET_PASSWORD not in blob
    assert LONG_JTI not in blob
    # short, non-secret value stays readable
    assert out["payload"]["sub"] == "u1"


def test_redaction_can_be_turned_off():
    payload = {"access_token": SECRET_TOKEN}
    r = decode(_token({"alg": "HS256"}, payload))
    out = r.to_dict(redact=False)
    assert SECRET_TOKEN in json.dumps(out)


def test_claims_summary_redacts_long_jti_but_keeps_epoch():
    s = claims_summary(_token({"alg": "HS256"}, {"jti": LONG_JTI, "exp": 1700000000}))
    out = s.to_dict()
    assert LONG_JTI not in json.dumps(out)
    assert out["exp"]["epoch"] == 1700000000


def test_raw_signature_bytes_never_emitted():
    sig = _raw_seg(b"\x01\x02top-secret-signature-bytes\x03")
    r = decode(_token({"alg": "HS256"}, {"sub": "s"}, signature=sig))
    assert r.signature_present is True
    assert r.signature_length == len(b"\x01\x02top-secret-signature-bytes\x03")
    # neither the raw b64 signature nor its decoded bytes leak into to_dict
    assert sig not in json.dumps(r.to_dict())
    assert "signature" not in r.to_dict()  # only signature_present is exposed


# --------------------------------------------------------------------------- malformed / defensive (never raise)

@pytest.mark.parametrize("bad", [
    "",
    "   ",
    "not.a.jwt",                       # three segments but not base64url JSON
    "onlyonesegment",
    "a.b",                             # two segments
    "a.b.c.d",                         # four segments
    "....",                            # all empty
    "eyJ.eyJ.sig",                     # truncated base64url
    "@@@.@@@.@@@",                     # outside the alphabet
    123,
    None,
    [1, 2, 3],
    {"not": "a token"},
    b"\xff\xfe\x00rubbish",
])
def test_decode_never_raises_on_junk(bad):
    r = decode(bad)
    assert isinstance(r, DecodedToken)
    # whatever happened, it was recorded as a note we declared
    assert note_kinds(r) <= NOTE_KINDS


@pytest.mark.parametrize("bad", ["", "x", "a.b.c.d.e.f", 3.14, None, b"\x00\x01"])
def test_claims_summary_never_raises_on_junk(bad):
    s = claims_summary(bad)
    assert isinstance(s, ClaimsSummary)
    assert note_kinds(s) <= NOTE_KINDS


def test_decode_header_not_json_object():
    tok = f"{_seg([1, 2, 3])}.{_seg({'sub': 's'})}.sig"
    r = decode(tok)
    assert r.header == {}
    assert "header-not-object" in note_kinds(r)


def test_decode_payload_not_json_kept_as_text():
    payload_seg = _raw_seg(b"plain body, not json")
    r = decode(f"{_seg({'alg': 'HS256'})}.{payload_seg}.sig")
    assert r.payload is None
    assert r.payload_text == "plain body, not json"
    assert "payload-not-json" in note_kinds(r)
    assert r.claims == {}


def test_decode_payload_valid_json_but_not_object():
    r = decode(f"{_seg({'alg': 'HS256'})}.{_seg([1, 2])}.sig")
    assert r.payload == [1, 2]
    assert "payload-not-object" in note_kinds(r)
    assert r.claims == {}


# --------------------------------------------------------------------------- caps

def test_input_cap_is_noted_not_raised():
    r = decode("x" * (MAX_INPUT + 100))
    assert isinstance(r, DecodedToken)
    assert "input-truncated" in note_kinds(r)


def test_segment_cap_is_noted_not_raised():
    big = "A" * (MAX_SEGMENT_CHARS + 10)
    r = decode(f"{big}.{_seg({'sub': 's'})}.sig")
    assert isinstance(r, DecodedToken)
    assert "input-truncated" in note_kinds(r)


# --------------------------------------------------------------------------- determinism & order-independence

def test_decode_is_deterministic():
    tok = _token({"alg": "HS256", "typ": "JWT"}, {"sub": "s", "exp": 1700000000})
    assert decode(tok) == decode(tok)
    assert decode(tok).to_dict() == decode(tok).to_dict()


def test_claim_order_does_not_change_claims_set():
    a = decode(_token({"alg": "HS256"}, {"iss": "i", "sub": "s", "exp": 1}))
    b = decode(_token({"alg": "HS256"}, {"exp": 1, "sub": "s", "iss": "i"}))
    assert set(a.claims) == set(b.claims)
    assert claims_summary(_token({"alg": "HS256"}, {"iss": "i", "exp": 1})).present \
        == ("iss", "exp")


# --------------------------------------------------------------------------- neutral wording

def test_notes_use_neutral_wording():
    tokens = [
        _token({"alg": "none"}, {"sub": "s"}, signature=""),
        "not.a.jwt",
        ".".join([_seg({"alg": "dir", "enc": "A128GCM"}), "a", "b", "c", "d"]),
    ]
    for tok in tokens:
        for note in decode(tok).notes:
            low = note.lower()
            assert "vulnerable" not in low
            assert "exploitable" not in low


# --------------------------------------------------------------------------- no signing / forging capability

def test_module_exposes_no_signing_or_forging_capability():
    public = {n for n in dir(jd) if not n.startswith("_")}
    for banned in ("encode", "sign", "resign", "re_sign", "forge", "mint",
                   "verify", "check_hmac_secret", "alg_none", "key_confusion"):
        assert banned not in public
    # the only public callables the module declares (non-class entries of __all__)
    # are decode and claims_summary
    exported_callables = {
        n for n in jd.__all__
        if callable(getattr(jd, n)) and not isinstance(getattr(jd, n), type)
    }
    assert exported_callables == {"decode", "claims_summary"}


def test_module_imports_no_crypto_primitives():
    import raven.reqlab.jwt_decode as mod
    assert not hasattr(mod, "hmac")
    assert not hasattr(mod, "hashlib")


def test_every_declared_note_kind_is_a_string_id():
    assert all(isinstance(k, str) and k and " " not in k for k in NOTE_KINDS)
