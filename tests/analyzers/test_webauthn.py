"""Tests for the WebAuthn / FIDO2 credential-options posture review analyzer."""
from __future__ import annotations

import base64
import json

import pytest

import raven.analyzers.webauthn as m
from raven.analyzers.base import Signal
from raven.analyzers.webauthn import CapturedResponse, analyze_webauthn


# --------------------------------------------------------------------------- helpers

def kinds(signals):
    return {s.kind for s in signals}


def by_kind(signals, kind):
    return [s for s in signals if s.kind == kind]


def b64url(raw: bytes) -> str:
    """base64url with no padding, the usual on-the-wire challenge form."""
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


# A strong 32-byte challenge: 32 distinct, non-printable byte values.
STRONG_CHALLENGE = b64url(bytes(range(32)))
# A short 8-byte challenge with high byte diversity (short, not static).
SHORT_CHALLENGE = b64url(bytes([3, 200, 17, 99, 230, 42, 128, 5]))
# A static/low-entropy challenge: 32 zero bytes.
STATIC_CHALLENGE = b64url(b"\x00" * 32)


def registration_options(**over):
    opts = {
        "challenge": STRONG_CHALLENGE,
        "rp": {"id": "example.com", "name": "Example"},
        "user": {"id": b64url(b"user-id-bytes-xx"), "name": "a", "displayName": "A"},
        "pubKeyCredParams": [{"type": "public-key", "alg": -7}],
        "timeout": 60000,
        "attestation": "direct",
        "authenticatorSelection": {"userVerification": "preferred",
                                   "residentKey": "preferred",
                                   "requireResidentKey": False},
    }
    opts.update(over)
    return opts


def assertion_options(**over):
    opts = {
        "challenge": STRONG_CHALLENGE,
        "rpId": "example.com",
        "allowCredentials": [{"type": "public-key", "id": b64url(b"cred-id-bytes")}],
        "timeout": 60000,
        "userVerification": "preferred",
    }
    opts.update(over)
    return opts


def resp(url="https://login.example.com/webauthn/begin", body=None, **kw):
    return CapturedResponse(url=url, status=200, body=json.dumps(body), **kw)


# --------------------------------------------------------------------------- basics

def test_module_surface():
    assert m.ANALYZER == "webauthn"
    assert analyze_webauthn([]) == []
    assert analyze_webauthn(None) == []
    for kind in m.KINDS:
        assert kind.startswith("webauthn.")


def test_single_response_accepted_like_a_list():
    r = resp(body=registration_options(attestation="none"))
    one = analyze_webauthn(r)
    many = analyze_webauthn([r])
    assert kinds(one) == kinds(many)
    for signal in one:
        assert isinstance(signal, Signal)
        assert signal.analyzer == "webauthn"
        assert signal.references


def test_every_emitted_kind_is_declared():
    produced = analyze_webauthn([
        resp(body=registration_options(
            attestation="none", timeout=None, challenge=SHORT_CHALLENGE,
            authenticatorSelection={"userVerification": "discouraged",
                                    "residentKey": "discouraged",
                                    "requireResidentKey": True})),
        resp(url="https://login.example.com/x", body=assertion_options(
            rpId="example.com", challenge=STATIC_CHALLENGE)),
    ])
    assert kinds(produced) <= set(m.KINDS)


# --------------------------------------------------------------------------- happy path

def test_happy_path_user_verification_discouraged():
    r = resp(body=registration_options(
        authenticatorSelection={"userVerification": "discouraged"}))
    produced = analyze_webauthn(r)
    assert "webauthn.user-verification-discouraged" in kinds(produced)
    sig = by_kind(produced, "webauthn.user-verification-discouraged")[0]
    assert sig.severity == "low"
    assert sig.detail["user_verification"] == "discouraged"


def test_user_verification_top_level_on_assertion():
    r = resp(body=assertion_options(userVerification="discouraged"))
    assert "webauthn.user-verification-discouraged" in kinds(analyze_webauthn(r))


# --------------------------------------------------------------------------- challenge

def test_short_challenge_flagged_medium():
    r = resp(body=registration_options(challenge=SHORT_CHALLENGE))
    produced = analyze_webauthn(r)
    short = by_kind(produced, "webauthn.challenge-short")
    assert short
    assert short[0].severity == "medium"
    assert short[0].detail["challenge_bytes"] == 8
    # 8 diverse bytes should be short, not also static
    assert "webauthn.challenge-static" not in kinds(produced)


def test_static_looking_challenge_flagged():
    r = resp(body=registration_options(challenge=STATIC_CHALLENGE))
    produced = analyze_webauthn(r)
    static = by_kind(produced, "webauthn.challenge-static")
    assert static
    assert static[0].severity == "medium"
    assert static[0].detail["challenge_bytes"] == 32


def test_printable_ascii_challenge_is_low_entropy():
    # A challenge that decodes to printable text (base64 of "123456...").
    r = resp(body=assertion_options(challenge=b64url(b"1234567890abcdef")))
    assert "webauthn.challenge-static" in kinds(analyze_webauthn(r))


def test_repeated_challenge_across_responses_is_static():
    body = assertion_options(challenge=STRONG_CHALLENGE)
    produced = analyze_webauthn([
        resp(url="https://login.example.com/a", body=body),
        resp(url="https://login.example.com/b", body=body),
    ])
    static = by_kind(produced, "webauthn.challenge-static")
    assert static
    assert any(s.detail["repeated_across_responses"] for s in static)


def test_strong_challenge_not_flagged():
    r = resp(body=assertion_options(challenge=STRONG_CHALLENGE))
    produced = analyze_webauthn(r)
    assert "webauthn.challenge-short" not in kinds(produced)
    assert "webauthn.challenge-static" not in kinds(produced)


# --------------------------------------------------------------------------- rpId scope

def test_rpid_broader_than_origin_host():
    r = resp(url="https://login.example.com/webauthn/begin",
             body=assertion_options(rpId="example.com"))
    produced = by_kind(analyze_webauthn(r), "webauthn.rpid-broad")
    assert produced
    assert produced[0].severity == "low"
    assert produced[0].detail["rp_id"] == "example.com"


def test_rpid_equal_to_origin_is_not_broad():
    r = resp(url="https://example.com/webauthn/begin",
             body=assertion_options(rpId="example.com"))
    assert "webauthn.rpid-broad" not in kinds(analyze_webauthn(r))


def test_rpid_not_flagged_without_origin():
    r = CapturedResponse(url="", body=json.dumps(assertion_options(rpId="example.com")))
    assert "webauthn.rpid-broad" not in kinds(analyze_webauthn(r))


# --------------------------------------------------------------------------- attestation / timeout / resident key

def test_attestation_none_note_on_registration():
    r = resp(body=registration_options(attestation="none"))
    produced = by_kind(analyze_webauthn(r), "webauthn.attestation-none")
    assert produced
    assert produced[0].severity == "info"


def test_attestation_none_not_noted_on_assertion():
    # assertion options have no attestation concept; "none" must not fire.
    r = resp(body=assertion_options(attestation="none"))
    assert "webauthn.attestation-none" not in kinds(analyze_webauthn(r))


def test_timeout_absent_noted():
    opts = registration_options()
    opts.pop("timeout")
    r = resp(body=opts)
    produced = by_kind(analyze_webauthn(r), "webauthn.timeout-review")
    assert produced
    assert produced[0].detail["timeout_posture"] == "absent"


def test_timeout_very_long_noted():
    r = resp(body=registration_options(timeout=5_400_000))
    produced = by_kind(analyze_webauthn(r), "webauthn.timeout-review")
    assert produced
    assert produced[0].detail["timeout_posture"] == "very-long"


def test_reasonable_timeout_not_noted():
    assert "webauthn.timeout-review" not in kinds(
        analyze_webauthn(resp(body=registration_options(timeout=60000))))


def test_resident_key_inconsistency():
    r = resp(body=registration_options(
        authenticatorSelection={"userVerification": "preferred",
                                "requireResidentKey": True,
                                "residentKey": "discouraged"}))
    produced = by_kind(analyze_webauthn(r), "webauthn.resident-key-inconsistency")
    assert produced
    assert produced[0].severity == "info"


def test_resident_key_consistent_not_flagged():
    r = resp(body=registration_options(
        authenticatorSelection={"userVerification": "preferred",
                                "requireResidentKey": True,
                                "residentKey": "required"}))
    assert "webauthn.resident-key-inconsistency" not in kinds(analyze_webauthn(r))


# --------------------------------------------------------------------------- clean / non-webauthn / junk

def test_well_configured_object_zero_or_info_only():
    r = resp(url="https://example.com/webauthn/begin",
             body=registration_options())  # rpId==host, strong challenge, uv preferred
    produced = analyze_webauthn(r)
    assert all(s.severity == "info" for s in produced)
    # the default well-configured object should be clean
    assert produced == []


def test_non_webauthn_json_body_zero_signals():
    r = resp(body={"foo": "bar", "items": [1, 2, 3], "ok": True})
    assert analyze_webauthn(r) == []


def test_json_with_challenge_but_no_markers_is_not_webauthn():
    r = resp(body={"challenge": STRONG_CHALLENGE, "note": "not webauthn"})
    assert analyze_webauthn(r) == []


def test_non_json_body_zero_signals_no_crash():
    r = CapturedResponse(url="https://a/", body="this is not json at all <<< >>>")
    assert analyze_webauthn(r) == []


def test_empty_list_and_none():
    assert analyze_webauthn([]) == []
    assert analyze_webauthn(None) == []


@pytest.mark.parametrize("junk", [123, 4.5, True, object(), b"\xff\xfe\x00\x01binary"])
def test_junk_or_binary_body_no_crash(junk):
    produced = analyze_webauthn([junk])
    for s in produced:
        assert isinstance(s, Signal)
    # binary / junk bodies that are not WebAuthn JSON yield no detection signals
    assert all(s.kind != "webauthn.user-verification-discouraged" for s in produced)


def test_bare_options_mapping_is_coerced():
    produced = analyze_webauthn(registration_options(attestation="none"))
    assert "webauthn.attestation-none" in kinds(produced)


def test_already_parsed_body_object():
    r = CapturedResponse(url="https://login.example.com/x",
                         body=assertion_options(rpId="example.com"))
    assert "webauthn.rpid-broad" in kinds(analyze_webauthn(r))


def test_publickey_envelope_is_unwrapped():
    r = resp(body={"publicKey": registration_options(attestation="none")})
    assert "webauthn.attestation-none" in kinds(analyze_webauthn(r))


# --------------------------------------------------------------------------- caps

def test_response_count_cap_truncation():
    body = json.dumps(registration_options())
    many = [CapturedResponse(url=f"https://a/{i}", body=body)
            for i in range(m.MAX_RESPONSES + 5)]
    assert "webauthn.input-truncated" in kinds(analyze_webauthn(many))


def test_oversized_body_bounded_via_max_input_chars():
    huge = '{"challenge":"' + "A" * (m.MAX_INPUT_CHARS + 50) + '","rpId":"example.com"}'
    r = CapturedResponse(url="https://a/", body=huge)
    assert "webauthn.input-truncated" in kinds(analyze_webauthn(r))


# --------------------------------------------------------------------------- determinism / neutrality / redaction

def test_determinism_and_order_independence():
    responses = [
        resp(url="https://login.example.com/a",
             body=registration_options(attestation="none", challenge=STATIC_CHALLENGE)),
        resp(url="https://login.example.com/b",
             body=assertion_options(rpId="example.com", userVerification="discouraged")),
        resp(url="https://sub.example.com/c",
             body=registration_options(challenge=SHORT_CHALLENGE)),
    ]
    first = [s.to_dict() for s in analyze_webauthn(responses)]
    second = [s.to_dict() for s in analyze_webauthn(responses)]
    reordered = kinds(analyze_webauthn(list(reversed(responses))))
    assert first == second
    assert kinds(analyze_webauthn(responses)) == reordered


def test_neutral_wording_across_whole_dump():
    responses = [
        resp(body=registration_options(
            attestation="none", challenge=STATIC_CHALLENGE, timeout=None,
            authenticatorSelection={"userVerification": "discouraged",
                                    "requireResidentKey": True,
                                    "residentKey": "preferred"})),
        resp(url="https://login.example.com/x",
             body=assertion_options(rpId="example.com", challenge=SHORT_CHALLENGE)),
    ]
    blob = json.dumps([s.to_dict() for s in analyze_webauthn(responses)]).lower()
    assert "vulnerable" not in blob
    assert "exploit" not in blob
    assert "verdict" not in blob


def test_severity_never_exceeds_medium():
    responses = [
        resp(body=registration_options(
            attestation="none", challenge=STATIC_CHALLENGE,
            authenticatorSelection={"userVerification": "discouraged"})),
    ]
    for signal in analyze_webauthn(responses):
        assert signal.severity in ("info", "low", "medium")


def test_challenge_value_is_redacted():
    secret_challenge = b64url(bytes([7, 7]) * 24)  # 48 bytes, distinct but reused pattern
    r = resp(body=registration_options(challenge=secret_challenge))
    blob = json.dumps([s.to_dict() for s in analyze_webauthn(r)])
    assert secret_challenge not in blob
    # the decoded byte length may be reported, but never the value itself
    for s in analyze_webauthn(r):
        assert secret_challenge not in s.evidence
        assert secret_challenge not in json.dumps(s.detail)


def test_static_challenge_value_not_verbatim():
    r = resp(body=assertion_options(rpId="example.com", challenge=STATIC_CHALLENGE))
    blob = json.dumps([s.to_dict() for s in analyze_webauthn(r)])
    assert STATIC_CHALLENGE not in blob


# --------------------------------------------------------------------------- banned imports

def test_no_banned_imports_in_module_source():
    import inspect
    src = inspect.getsource(m)
    banned = ("urllib.request", "import requests", "import httpx",
              "import subprocess", "subprocess.", "import socket", "socket.",
              "import os", "os.", "eval(", "exec(", "compile(",
              "import pickle", "pickle.", "open(", "import xml", "xml.etree",
              "__import__")
    for token in banned:
        assert token not in src, token
