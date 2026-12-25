"""Tests for the HSTS (Strict-Transport-Security) header posture analyzer."""
from __future__ import annotations

import pytest

import raven.analyzers.hsts as m
from raven.analyzers.base import Signal
from raven.analyzers.hsts import CapturedResponse, analyze_hsts


def kinds(signals):
    return {s.kind for s in signals}


def by_kind(signals, kind):
    return [s for s in signals if s.kind == kind]


GOOD_AGE = m.RECOMMENDED_MIN_MAX_AGE  # exactly at the recommended minimum
HARDENED = f"max-age={GOOD_AGE}; includeSubDomains; preload"


# --------------------------------------------------------------------------- basics

def test_module_surface():
    assert m.ANALYZER == "hsts"
    assert analyze_hsts([]) == []
    assert analyze_hsts(None) == []
    for kind in m.KINDS:
        assert kind.startswith("hsts.")


def test_single_response_accepted_like_a_list():
    resp = CapturedResponse(url="https://a/", status=200, headers={})
    one = analyze_hsts(resp)
    many = analyze_hsts([resp])
    assert kinds(one) == kinds(many)
    for signal in one:
        assert isinstance(signal, Signal)
        assert signal.analyzer == "hsts"
        assert signal.references


def test_response_capture_dataclass_fields():
    # Reused response-capture shape: exactly url, status, headers, body.
    fields = CapturedResponse.__dataclass_fields__
    assert tuple(fields) == ("url", "status", "headers", "body")


def test_every_emitted_kind_is_declared():
    responses = [
        CapturedResponse(url="https://a/", status=200, headers={}),
        CapturedResponse(url="https://b/", status=200,
                         headers={"Strict-Transport-Security": "max-age=100"}),
        CapturedResponse(url="https://c/", status=200,
                         headers={"Strict-Transport-Security": "max-age=0"}),
        CapturedResponse(url="https://d/", status=200,
                         headers={"Strict-Transport-Security": "includeSubDomains"}),
        123,
    ]
    produced = analyze_hsts(responses)
    assert kinds(produced) <= set(m.KINDS)
    assert "hsts.input-ignored" in kinds(produced)


# --------------------------------------------------------------------------- happy path (missing)

def test_https_without_hsts_is_missing():
    resp = CapturedResponse(url="https://a/", status=200, headers={"Server": "nginx"})
    produced = analyze_hsts(resp)
    assert "hsts.missing" in kinds(produced)
    sig = by_kind(produced, "hsts.missing")[0]
    assert sig.severity == "medium"
    assert sig.detail["scheme"] == "https"


# --------------------------------------------------------------------------- scheme scope (http out of scope)

@pytest.mark.parametrize("url", [
    "http://a/",
    "http://a/path?q=1",
    "ftp://a/",
    "ws://a/",
])
def test_non_https_response_is_out_of_scope(url):
    # No HSTS header AND a non-https scheme => this analyzer produces nothing.
    resp = CapturedResponse(url=url, status=200, headers={"Server": "nginx"})
    assert analyze_hsts(resp) == []


def test_http_response_even_with_hsts_header_is_out_of_scope():
    resp = CapturedResponse(url="http://a/", status=200,
                            headers={"Strict-Transport-Security": "max-age=1"})
    assert analyze_hsts(resp) == []


def test_missing_only_when_scheme_is_https():
    # A scheme-less / unparsable url is not assumed https -> no "missing".
    resp = CapturedResponse(url="/relative/path", status=200, headers={"Server": "x"})
    assert analyze_hsts(resp) == []


# --------------------------------------------------------------------------- max-age handling

def test_short_max_age_is_low():
    resp = CapturedResponse(url="https://a/", status=200,
                            headers={"Strict-Transport-Security": "max-age=3600; includeSubDomains; preload"})
    produced = by_kind(analyze_hsts(resp), "hsts.short-max-age")
    assert produced
    assert produced[0].severity == "low"
    assert produced[0].detail["max_age"] == 3600


def test_max_age_zero_is_medium_and_disables():
    resp = CapturedResponse(url="https://a/", status=200,
                            headers={"Strict-Transport-Security": "max-age=0; includeSubDomains"})
    produced = analyze_hsts(resp)
    assert "hsts.max-age-zero" in kinds(produced)
    assert by_kind(produced, "hsts.max-age-zero")[0].severity == "medium"
    # While HSTS is being switched off, directive-absence is not also flagged.
    assert "hsts.no-subdomains" not in kinds(produced)
    assert "hsts.no-preload" not in kinds(produced)
    assert "hsts.short-max-age" not in kinds(produced)


def test_max_age_at_threshold_is_not_short():
    resp = CapturedResponse(url="https://a/", status=200,
                            headers={"Strict-Transport-Security": HARDENED})
    assert "hsts.short-max-age" not in kinds(analyze_hsts(resp))


def test_quoted_max_age_is_parsed():
    resp = CapturedResponse(url="https://a/", status=200,
                            headers={"Strict-Transport-Security": 'max-age="100"; includeSubDomains; preload'})
    produced = by_kind(analyze_hsts(resp), "hsts.short-max-age")
    assert produced
    assert produced[0].detail["max_age"] == 100


# --------------------------------------------------------------------------- directives

def test_missing_include_subdomains_is_low():
    resp = CapturedResponse(url="https://a/", status=200,
                            headers={"Strict-Transport-Security": f"max-age={GOOD_AGE}; preload"})
    produced = analyze_hsts(resp)
    assert "hsts.no-subdomains" in kinds(produced)
    assert by_kind(produced, "hsts.no-subdomains")[0].severity == "low"
    assert "hsts.no-preload" not in kinds(produced)


def test_missing_preload_is_info():
    resp = CapturedResponse(url="https://a/", status=200,
                            headers={"Strict-Transport-Security": f"max-age={GOOD_AGE}; includeSubDomains"})
    produced = analyze_hsts(resp)
    assert "hsts.no-preload" in kinds(produced)
    assert by_kind(produced, "hsts.no-preload")[0].severity == "info"
    assert "hsts.no-subdomains" not in kinds(produced)


def test_directives_are_case_insensitive():
    resp = CapturedResponse(url="https://a/", status=200,
                            headers={"Strict-Transport-Security": f"MAX-AGE={GOOD_AGE}; INCLUDESUBDOMAINS; PRELOAD"})
    assert analyze_hsts(resp) == []


# --------------------------------------------------------------------------- fully hardened

def test_fully_hardened_hsts_has_no_or_info_signals_only():
    resp = CapturedResponse(url="https://a/", status=200,
                            headers={"Strict-Transport-Security": HARDENED})
    produced = analyze_hsts(resp)
    assert produced == [] or all(s.severity == "info" for s in produced)


def test_fully_hardened_hsts_is_exactly_empty():
    resp = CapturedResponse(url="https://a/", status=200,
                            headers={"Strict-Transport-Security": HARDENED})
    assert analyze_hsts(resp) == []


# --------------------------------------------------------------------------- malformed

@pytest.mark.parametrize("value", [
    "includeSubDomains; preload",   # required max-age absent
    "max-age=abc",                  # non-numeric
    "max-age=",                     # empty value
    "garbage; nonsense=1",          # no recognisable directive
    "",                             # empty header
])
def test_malformed_header_is_medium(value):
    resp = CapturedResponse(url="https://a/", status=200,
                            headers={"Strict-Transport-Security": value})
    produced = analyze_hsts(resp)
    assert "hsts.malformed" in kinds(produced)
    assert by_kind(produced, "hsts.malformed")[0].severity == "medium"


# --------------------------------------------------------------------------- input handling

def test_headers_as_pair_iterable_and_repeated():
    resp = CapturedResponse(url="https://a/", status=200, headers=[
        ("Strict-Transport-Security", [f"max-age={GOOD_AGE}; includeSubDomains; preload"]),
    ])
    assert analyze_hsts(resp) == []


def test_mapping_spec_is_coerced():
    produced = analyze_hsts({"url": "https://a/", "status": 200, "headers": {}, "body": ""})
    assert "hsts.missing" in kinds(produced)


def test_bare_headers_mapping_is_coerced_but_has_no_scheme():
    # A bare headers mapping has no url, so scheme is not https -> out of scope.
    assert analyze_hsts({"Strict-Transport-Security": "max-age=1"}) == []


def test_unreadable_headers_suppress_missing_signal():
    resp = CapturedResponse(url="https://a/", headers=12345)
    assert analyze_hsts(resp) == []


@pytest.mark.parametrize("junk", [123, 4.5, True, object(), b"raw-bytes", "a string"])
def test_junk_items_are_ignored_not_raised(junk):
    produced = analyze_hsts([junk])
    assert "hsts.input-ignored" in kinds(produced)
    for s in produced:
        assert isinstance(s, Signal)


def test_junk_header_values_do_not_crash():
    resp = CapturedResponse(url="https://a/", status=200, headers={
        "Strict-Transport-Security": b"\xff\xfe max-age=\x00 junk",
    })
    produced = analyze_hsts(resp)
    assert all(isinstance(s, Signal) for s in produced)


def test_bad_status_and_body_do_not_raise():
    resp = CapturedResponse(url="https://a/", status="not-a-number",
                            headers={"Strict-Transport-Security": "max-age=100"},
                            body=b"\xff\x00binary")
    produced = analyze_hsts(resp)
    assert all(isinstance(s, Signal) for s in produced)


def test_empty_list_yields_nothing():
    assert analyze_hsts([]) == []


# --------------------------------------------------------------------------- caps / truncation

def test_response_count_cap():
    many = [CapturedResponse(url=f"https://a/{i}", status=200, headers={})
            for i in range(m.MAX_RESPONSES + 5)]
    produced = analyze_hsts(many)
    assert "hsts.input-truncated" in kinds(produced)


def test_header_pair_cap_truncation():
    pairs = [("X-Other", "v")] * (m.MAX_HEADER_PAIRS + 3)
    resp = CapturedResponse(url="https://a/", status=200, headers=pairs)
    produced = analyze_hsts(resp)
    assert "hsts.input-truncated" in kinds(produced)


def test_oversized_header_value_is_bounded_via_max_input_chars():
    # A value far larger than MAX_INPUT_CHARS must not crash and must be bounded.
    huge = "max-age=1;" + ("x" * (m.MAX_INPUT_CHARS + 100))
    resp = CapturedResponse(url="https://a/", status=200,
                            headers={"Strict-Transport-Security": huge})
    produced = analyze_hsts(resp)
    assert "hsts.input-truncated" in kinds(produced)
    blob = repr([s.to_dict() for s in produced])
    assert len(blob) < m.MAX_INPUT_CHARS
    assert all(isinstance(s, Signal) for s in produced)


# --------------------------------------------------------------------------- determinism / neutrality / redaction

def test_determinism_and_order_independence():
    responses = [
        CapturedResponse(url="https://a/", status=200, headers={}),
        CapturedResponse(url="https://b/", status=200,
                         headers={"Strict-Transport-Security": "max-age=100"}),
        CapturedResponse(url="https://c/", status=200,
                         headers={"Strict-Transport-Security": "max-age=0"}),
        CapturedResponse(url="https://d/", status=200,
                         headers={"Strict-Transport-Security": "junk"}),
    ]
    first = [s.to_dict() for s in analyze_hsts(responses)]
    second = [s.to_dict() for s in analyze_hsts(responses)]
    reordered = [s.kind for s in analyze_hsts(list(reversed(responses)))]
    assert first == second
    assert kinds(analyze_hsts(responses)) == set(reordered)


def test_neutral_wording_across_whole_dump():
    responses = [
        CapturedResponse(url="https://a/", status=200, headers={}),
        CapturedResponse(url="https://b/", status=200,
                         headers={"Strict-Transport-Security": "max-age=100"}),
        CapturedResponse(url="https://c/", status=200,
                         headers={"Strict-Transport-Security": "max-age=0"}),
        CapturedResponse(url="https://d/", status=200,
                         headers={"Strict-Transport-Security": f"max-age={GOOD_AGE}"}),
        CapturedResponse(url="https://e/", status=200,
                         headers={"Strict-Transport-Security": "includeSubDomains"}),
    ]
    blob = repr([s.to_dict() for s in analyze_hsts(responses)]).lower()
    for banned in ("vulnerable", "exploit", "verdict"):
        assert banned not in blob


def test_severity_never_exceeds_medium():
    responses = [
        CapturedResponse(url="https://a/", status=200, headers={}),
        CapturedResponse(url="https://b/", status=200,
                         headers={"Strict-Transport-Security": "max-age=0"}),
        CapturedResponse(url="https://c/", status=200,
                         headers={"Strict-Transport-Security": "junk"}),
    ]
    for signal in analyze_hsts(responses):
        assert signal.severity in ("info", "low", "medium")


def test_credential_shaped_values_are_redacted():
    secret = "token=supersecretvalue1234567890abcdef"
    resp = CapturedResponse(url="https://a/", status=200, headers={
        "Strict-Transport-Security": f"max-age=abc; {secret}",
    })
    produced = analyze_hsts(resp)
    blob = repr([s.to_dict() for s in produced])
    assert "supersecretvalue1234567890abcdef" not in blob


def test_banned_imports_absent_from_source():
    import pathlib
    src = pathlib.Path(m.__file__).read_text()
    for banned in ("import os", "import socket", "import subprocess", "urllib.request",
                   "import requests", "import pickle", "eval(", "exec(", "open(",
                   "import xml.", "pickle.loads"):
        assert banned not in src
