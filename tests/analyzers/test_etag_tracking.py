"""Tests for the ETag-tracking ("ETag supercookie") posture analyzer.

Every signal is a REVIEW PRIORITY, never a verdict. These tests check that the
analyzer flags the researcher's OWN captured ETag shapes (a long high-diversity
opaque token, an ETag kept despite no-store/private, the same value across
different paths, a weak validator) without ever emitting the raw ETag value,
stays quiet on clean input, bounds hostile input, is deterministic and
order-independent, keeps wording neutral, and never leaks a credential value.
"""
from __future__ import annotations

import pathlib
import re

import pytest

import raven.analyzers.etag_tracking as m
from raven.analyzers.base import Signal
from raven.analyzers.etag_tracking import CapturedResponse, analyze_etag_tracking


def kinds(signals):
    return {s.kind for s in signals}


def by_kind(signals, kind):
    return [s for s in signals if s.kind == kind]


def dump(signals):
    return repr([s.to_dict() for s in signals])


# A long, high-diversity opaque value (a per-user tracking-token shape).
LONG_TOKEN = "aZ09bYx8Wc7Vd6Ue5Tf4Sg3Rh2Qi1Pj0KlMnOpQrStUvWxYz"  # 48 chars, mixed
# A short/normal content hash (hex, below the token-length threshold).
SHORT_HASH = "686897696a7c876b"  # 16 hex chars
# A credential-shaped value so we can assert it is never echoed verbatim.
SECRET = "token=supersecretvalue1234567890abcdef"


# --------------------------------------------------------------------------- basics

def test_module_surface():
    assert m.ANALYZER == "etag_tracking"
    assert analyze_etag_tracking([]) == []
    assert analyze_etag_tracking(None) == []
    for kind in m.KINDS:
        assert kind.startswith("etag_tracking.")


def test_kind_namespace_is_distinct_from_cache_keying():
    # Must NOT collide with cache_deception / cache_poisoning namespaces.
    for kind in m.KINDS:
        assert not kind.startswith("cache_deception.")
        assert not kind.startswith("cache_poisoning.")


def test_response_capture_dataclass_fields():
    # Reused response-capture shape: exactly url, status, headers, body.
    fields = CapturedResponse.__dataclass_fields__
    assert tuple(fields) == ("url", "status", "headers", "body")


def test_single_response_accepted_like_a_list():
    resp = CapturedResponse(url="https://a/x", status=200,
                            headers={"ETag": f'"{LONG_TOKEN}"'})
    one = analyze_etag_tracking(resp)
    many = analyze_etag_tracking([resp])
    assert kinds(one) == kinds(many)
    for signal in one:
        assert isinstance(signal, Signal)
        assert signal.analyzer == "etag_tracking"
        assert signal.references


def test_every_emitted_kind_is_declared():
    responses = [
        CapturedResponse(url="https://a/x", status=200,
                         headers={"ETag": f'"{LONG_TOKEN}"'}),
        CapturedResponse(url="https://a/y", status=200,
                         headers={"ETag": f'"{LONG_TOKEN}"'}),
        CapturedResponse(url="https://b/z", status=200,
                         headers={"ETag": f'W/"{SHORT_HASH}"', "Cache-Control": "no-store"}),
        123,
    ]
    produced = analyze_etag_tracking(responses)
    assert kinds(produced) <= set(m.KINDS)
    assert "etag_tracking.input-ignored" in kinds(produced)


# --------------------------------------------------------------------------- happy path (token)

def test_long_high_entropy_token_is_tracking_hint():
    resp = CapturedResponse(url="https://a/x", status=200,
                            headers={"ETag": f'"{LONG_TOKEN}"'})
    produced = analyze_etag_tracking(resp)
    assert "etag_tracking.high-entropy-token" in kinds(produced)
    sig = by_kind(produced, "etag_tracking.high-entropy-token")[0]
    assert sig.severity == "medium"
    assert sig.detail["etag_shape"]["length"] == len(LONG_TOKEN)


def test_token_value_is_redacted_not_verbatim():
    resp = CapturedResponse(url="https://a/x", status=200,
                            headers={"ETag": f'"{LONG_TOKEN}"'})
    blob = dump(analyze_etag_tracking(resp))
    assert LONG_TOKEN not in blob
    # Only the shape (length + class) is reported, never the raw characters.
    assert "redacted" in blob
    assert str(len(LONG_TOKEN)) in blob


# --------------------------------------------------------------------------- no-store persistence

def test_etag_with_no_store_is_flagged():
    resp = CapturedResponse(url="https://a/x", status=200,
                            headers={"ETag": f'"{SHORT_HASH}"', "Cache-Control": "no-store"})
    produced = analyze_etag_tracking(resp)
    assert "etag_tracking.persists-despite-no-store" in kinds(produced)
    sig = by_kind(produced, "etag_tracking.persists-despite-no-store")[0]
    assert sig.severity == "medium"
    assert sig.detail["cache_control_directive"] == "no-store"


def test_etag_with_private_is_flagged():
    resp = CapturedResponse(url="https://a/x", status=200,
                            headers={"ETag": f'"{SHORT_HASH}"',
                                     "Cache-Control": "private, max-age=0"})
    produced = analyze_etag_tracking(resp)
    assert "etag_tracking.persists-despite-no-store" in kinds(produced)
    assert by_kind(produced, "etag_tracking.persists-despite-no-store")[0] \
        .detail["cache_control_directive"] == "private"


def test_no_store_without_etag_yields_nothing():
    resp = CapturedResponse(url="https://a/x", status=200,
                            headers={"Cache-Control": "no-store"})
    assert analyze_etag_tracking(resp) == []


# --------------------------------------------------------------------------- cross-path

def test_same_etag_across_two_paths_is_flagged():
    responses = [
        CapturedResponse(url="https://a/one", status=200,
                         headers={"ETag": f'"{LONG_TOKEN}"'}),
        CapturedResponse(url="https://a/two", status=200,
                         headers={"ETag": f'"{LONG_TOKEN}"'}),
    ]
    produced = analyze_etag_tracking(responses)
    assert "etag_tracking.cross-path-stable-value" in kinds(produced)
    sig = by_kind(produced, "etag_tracking.cross-path-stable-value")[0]
    assert sig.detail["distinct_paths"] == 2
    assert sig.severity == "medium"  # value looks like a token


def test_same_etag_on_same_path_is_not_cross_path():
    responses = [
        CapturedResponse(url="https://a/one", status=200,
                         headers={"ETag": f'"{LONG_TOKEN}"'}),
        CapturedResponse(url="https://a/one", status=304,
                         headers={"ETag": f'"{LONG_TOKEN}"'}),
    ]
    produced = analyze_etag_tracking(responses)
    assert "etag_tracking.cross-path-stable-value" not in kinds(produced)


def test_different_etags_across_paths_are_not_cross_path():
    responses = [
        CapturedResponse(url="https://a/one", status=200, headers={"ETag": '"aaaa1111"'}),
        CapturedResponse(url="https://a/two", status=200, headers={"ETag": '"bbbb2222"'}),
    ]
    assert "etag_tracking.cross-path-stable-value" not in kinds(analyze_etag_tracking(responses))


def test_cross_path_short_value_is_low_severity():
    responses = [
        CapturedResponse(url="https://a/one", status=200, headers={"ETag": f'"{SHORT_HASH}"'}),
        CapturedResponse(url="https://a/two", status=200, headers={"ETag": f'"{SHORT_HASH}"'}),
    ]
    produced = by_kind(analyze_etag_tracking(responses), "etag_tracking.cross-path-stable-value")
    assert produced
    assert produced[0].severity == "low"


# --------------------------------------------------------------------------- weak validator

def test_weak_validator_is_info():
    resp = CapturedResponse(url="https://a/x", status=200,
                            headers={"ETag": f'W/"{SHORT_HASH}"'})
    produced = analyze_etag_tracking(resp)
    assert "etag_tracking.weak-validator" in kinds(produced)
    sig = by_kind(produced, "etag_tracking.weak-validator")[0]
    assert sig.severity == "info"
    assert sig.detail["etag_shape"]["weak_validator"] is True


# --------------------------------------------------------------------------- clean / quiet input

def test_short_content_hash_etag_is_quiet_or_info_only():
    resp = CapturedResponse(url="https://a/x", status=200,
                            headers={"ETag": f'"{SHORT_HASH}"'})
    produced = analyze_etag_tracking(resp)
    # A short/normal strong-validator content hash is not a token hint.
    assert "etag_tracking.high-entropy-token" not in kinds(produced)
    assert produced == [] or all(s.severity == "info" for s in produced)


def test_response_without_etag_yields_nothing():
    resp = CapturedResponse(url="https://a/x", status=200, headers={"Server": "nginx"})
    assert analyze_etag_tracking(resp) == []


def test_long_but_low_diversity_value_is_not_a_token():
    # 48 identical chars: long but not high-diversity -> not a token hint.
    resp = CapturedResponse(url="https://a/x", status=200,
                            headers={"ETag": '"' + ("a" * 48) + '"'})
    assert "etag_tracking.high-entropy-token" not in kinds(analyze_etag_tracking(resp))


def test_empty_list_yields_nothing():
    assert analyze_etag_tracking([]) == []


# --------------------------------------------------------------------------- input handling

def test_headers_as_pair_iterable_and_repeated():
    resp = CapturedResponse(url="https://a/x", status=200, headers=[
        ("ETag", [f'"{LONG_TOKEN}"']),
    ])
    produced = analyze_etag_tracking(resp)
    assert "etag_tracking.high-entropy-token" in kinds(produced)


def test_mapping_spec_is_coerced():
    produced = analyze_etag_tracking(
        {"url": "https://a/x", "status": 200, "headers": {"ETag": f'"{LONG_TOKEN}"'}, "body": ""}
    )
    assert "etag_tracking.high-entropy-token" in kinds(produced)


def test_bare_headers_mapping_is_coerced():
    produced = analyze_etag_tracking({"ETag": f'"{LONG_TOKEN}"'})
    assert "etag_tracking.high-entropy-token" in kinds(produced)


def test_unreadable_headers_yield_nothing():
    resp = CapturedResponse(url="https://a/x", headers=12345)
    assert analyze_etag_tracking(resp) == []


@pytest.mark.parametrize("junk", [123, 4.5, True, object(), b"raw-bytes", "a string"])
def test_junk_items_are_ignored_not_raised(junk):
    produced = analyze_etag_tracking([junk])
    assert "etag_tracking.input-ignored" in kinds(produced)
    for s in produced:
        assert isinstance(s, Signal)


def test_junk_header_values_do_not_crash():
    resp = CapturedResponse(url="https://a/x", status=200, headers={
        "ETag": b"\xff\xfe junk \x00 value",
        "Cache-Control": b"\xff no-store",
    })
    produced = analyze_etag_tracking(resp)
    assert all(isinstance(s, Signal) for s in produced)


def test_bad_status_and_body_do_not_raise():
    resp = CapturedResponse(url="https://a/x", status="not-a-number",
                            headers={"ETag": f'"{SHORT_HASH}"', "Cache-Control": "no-store"},
                            body=b"\xff\x00binary")
    produced = analyze_etag_tracking(resp)
    assert all(isinstance(s, Signal) for s in produced)


# --------------------------------------------------------------------------- caps / truncation

def test_response_count_cap():
    many = [CapturedResponse(url=f"https://a/{i}", status=200,
                             headers={"ETag": f'"{SHORT_HASH}"'})
            for i in range(m.MAX_RESPONSES + 5)]
    produced = analyze_etag_tracking(many)
    assert "etag_tracking.input-truncated" in kinds(produced)


def test_header_pair_cap_truncation():
    pairs = [("X-Other", "v")] * (m.MAX_HEADER_PAIRS + 3)
    resp = CapturedResponse(url="https://a/x", status=200, headers=pairs)
    produced = analyze_etag_tracking(resp)
    assert "etag_tracking.input-truncated" in kinds(produced)


def test_oversized_etag_value_is_bounded_via_max_input_chars():
    huge = '"' + ("a1B2" * (m.MAX_INPUT_CHARS // 4 + 100)) + '"'
    resp = CapturedResponse(url="https://a/x", status=200, headers={"ETag": huge})
    produced = analyze_etag_tracking(resp)
    assert "etag_tracking.input-truncated" in kinds(produced)
    blob = dump(produced)
    assert len(blob) < m.MAX_INPUT_CHARS
    assert all(isinstance(s, Signal) for s in produced)


# --------------------------------------------------------------------------- determinism / neutrality / redaction

def test_determinism_and_order_independence():
    responses = [
        CapturedResponse(url="https://a/one", status=200, headers={"ETag": f'"{LONG_TOKEN}"'}),
        CapturedResponse(url="https://a/two", status=200, headers={"ETag": f'"{LONG_TOKEN}"'}),
        CapturedResponse(url="https://b/z", status=200,
                         headers={"ETag": f'W/"{SHORT_HASH}"', "Cache-Control": "no-store"}),
    ]
    first = [s.to_dict() for s in analyze_etag_tracking(responses)]
    second = [s.to_dict() for s in analyze_etag_tracking(responses)]
    reordered = kinds(analyze_etag_tracking(list(reversed(responses))))
    assert first == second
    assert kinds(analyze_etag_tracking(responses)) == reordered


def test_neutral_wording_across_whole_dump():
    responses = [
        CapturedResponse(url="https://a/one", status=200, headers={"ETag": f'"{LONG_TOKEN}"'}),
        CapturedResponse(url="https://a/two", status=200, headers={"ETag": f'"{LONG_TOKEN}"'}),
        CapturedResponse(url="https://b/z", status=200,
                         headers={"ETag": f'W/"{SHORT_HASH}"', "Cache-Control": "private"}),
        CapturedResponse(url="https://c/q", status=200, headers={"ETag": f'"{SHORT_HASH}"'}),
    ]
    blob = dump(analyze_etag_tracking(responses)).lower()
    for banned in ("vulnerable", "exploit", "verdict"):
        assert banned not in blob


def test_severity_never_exceeds_medium():
    responses = [
        CapturedResponse(url="https://a/one", status=200,
                         headers={"ETag": f'"{LONG_TOKEN}"', "Cache-Control": "no-store"}),
        CapturedResponse(url="https://a/two", status=200,
                         headers={"ETag": f'"{LONG_TOKEN}"'}),
    ]
    for signal in analyze_etag_tracking(responses):
        assert signal.severity in ("info", "low", "medium")


def test_credential_shaped_values_are_redacted():
    # A junk ETag that echoes a credential-shaped token must not appear verbatim.
    resp = CapturedResponse(url="https://user:pw@a/x", status=200, headers={
        "ETag": f'"{LONG_TOKEN}"',
        "Cache-Control": f"no-store; {SECRET}",
    })
    blob = dump(analyze_etag_tracking(resp))
    assert "supersecretvalue1234567890abcdef" not in blob
    assert "pw@" not in blob


def test_etag_value_never_appears_even_in_cross_path():
    responses = [
        CapturedResponse(url="https://a/one", status=200, headers={"ETag": f'"{LONG_TOKEN}"'}),
        CapturedResponse(url="https://a/two", status=200, headers={"ETag": f'"{LONG_TOKEN}"'}),
    ]
    blob = dump(analyze_etag_tracking(responses))
    assert LONG_TOKEN not in blob


def test_banned_imports_absent_from_source():
    src = pathlib.Path(m.__file__).read_text()
    for banned in ("import os", "import socket", "import subprocess", "urllib.request",
                   "import requests", "import pickle", "eval(", "exec(", "open(",
                   "import xml.", "pickle.loads"):
        assert banned not in src


def test_source_imports_only_allowed_modules():
    src = pathlib.Path(m.__file__).read_text()
    imports = set(re.findall(r"^\s*import\s+([\w.]+)", src, re.MULTILINE))
    imports |= set(re.findall(r"^\s*from\s+([\w.]+)\s+import", src, re.MULTILINE))
    allowed = {"__future__", "json", "re", "dataclasses", "typing",
               "urllib.parse", "raven.analyzers.base"}
    assert imports <= allowed, f"unexpected imports: {imports - allowed}"
