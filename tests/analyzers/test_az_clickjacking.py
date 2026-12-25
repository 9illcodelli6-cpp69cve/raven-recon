"""Tests for the clickjacking (framing posture) analyzer."""
from __future__ import annotations

import pytest

import raven.analyzers.clickjacking as m
from raven.analyzers.base import Signal
from raven.analyzers.clickjacking import CapturedResponse, analyze_clickjacking


def kinds(signals):
    return {s.kind for s in signals}


def by_kind(signals, kind):
    return [s for s in signals if s.kind == kind]


# --------------------------------------------------------------------------- basics

def test_module_surface():
    assert m.ANALYZER == "clickjacking"
    assert analyze_clickjacking([]) == []
    assert analyze_clickjacking(None) == []
    for signal in analyze_clickjacking(CapturedResponse(url="https://a/", headers={})):
        assert isinstance(signal, Signal)
        assert signal.analyzer == "clickjacking"
        assert signal.references  # every signal cites documentation


def test_every_emitted_kind_is_declared():
    responses = [
        CapturedResponse(url="https://a/", status=200, headers={}),
        CapturedResponse(url="https://b/", headers={"X-Frame-Options": "ALLOWALL"}),
        CapturedResponse(url="https://c/", headers={
            "Content-Security-Policy": "frame-ancestors *"}),
        CapturedResponse(url="https://d/", headers={
            "X-Frame-Options": "DENY",
            "Content-Security-Policy": "frame-ancestors https://partner.example"}),
        "junk-not-a-response",
    ]
    produced = analyze_clickjacking(responses)
    assert kinds(produced) <= set(m.KINDS)
    assert "clickjacking.input-ignored" in kinds(produced)


# --------------------------------------------------------------------------- happy paths

def test_no_framing_protection():
    produced = analyze_clickjacking(CapturedResponse(url="https://a/", status=200, headers={}))
    assert kinds(produced) == {"clickjacking.no-framing-protection"}


def test_no_framing_protection_fires_when_csp_lacks_frame_ancestors():
    resp = CapturedResponse(url="https://a/", headers={
        "Content-Security-Policy": "default-src 'self'; script-src 'self'"})
    produced = analyze_clickjacking(resp)
    assert "clickjacking.no-framing-protection" in kinds(produced)
    detail = by_kind(produced, "clickjacking.no-framing-protection")[0].detail
    assert detail["csp_present"] is True


def test_no_framing_protection_lower_priority_on_non_2xx():
    ok = by_kind(analyze_clickjacking(
        CapturedResponse(url="https://a/", status=200, headers={})),
        "clickjacking.no-framing-protection")[0]
    redirect = by_kind(analyze_clickjacking(
        CapturedResponse(url="https://a/", status=302, headers={})),
        "clickjacking.no-framing-protection")[0]
    assert ok.severity == "low"
    assert redirect.severity == "info"


def test_no_framing_protection_suppressed_when_headers_unreadable():
    # A string is not a usable header collection, so "missing" is not guessed.
    produced = analyze_clickjacking(CapturedResponse(url="https://a/", headers=12345))
    assert produced == []


@pytest.mark.parametrize("value,reason", [
    ("ALLOW-FROM https://trusted.example", "allow-from"),
    ("ALLOWALL", "allowall"),
    ("INVALID-TOKEN", "invalid"),
    ("", "invalid"),
])
def test_weak_xfo(value, reason):
    resp = CapturedResponse(url="https://a/", headers={"X-Frame-Options": value})
    produced = analyze_clickjacking(resp)
    assert "clickjacking.weak-xfo" in kinds(produced)
    assert by_kind(produced, "clickjacking.weak-xfo")[0].detail["reason"] == reason


def test_weak_xfo_conflicting_values():
    resp = CapturedResponse(url="https://a/", headers=[
        ("X-Frame-Options", "DENY"),
        ("X-Frame-Options", "SAMEORIGIN"),
    ])
    produced = analyze_clickjacking(resp)
    weak = by_kind(produced, "clickjacking.weak-xfo")
    assert weak and weak[0].detail["reason"] == "conflicting-values"


@pytest.mark.parametrize("value", ["DENY", "SAMEORIGIN", "deny", "sameorigin"])
def test_sound_xfo_is_clean(value):
    produced = analyze_clickjacking(CapturedResponse(url="https://a/", headers={
        "X-Frame-Options": value}))
    assert produced == []


@pytest.mark.parametrize("fa,reason,severity", [
    ("frame-ancestors *", "wildcard", "medium"),
    ("frame-ancestors https:", "scheme", "medium"),
    ("frame-ancestors *.com", "top-level-wildcard", "low"),
])
def test_permissive_frame_ancestors(fa, reason, severity):
    resp = CapturedResponse(url="https://a/", headers={"Content-Security-Policy": fa})
    produced = analyze_clickjacking(resp)
    sig = by_kind(produced, "clickjacking.permissive-frame-ancestors")
    assert sig, kinds(produced)
    assert sig[0].detail["reason"] == reason
    assert sig[0].severity == severity


@pytest.mark.parametrize("fa", [
    "frame-ancestors 'none'",
    "frame-ancestors 'self'",
    "frame-ancestors",
    "frame-ancestors https://partner.example https://other.example",
    "frame-ancestors *.sub.example.com",
])
def test_non_broad_frame_ancestors_is_not_flagged_permissive(fa):
    resp = CapturedResponse(url="https://a/", headers={"Content-Security-Policy": fa})
    produced = analyze_clickjacking(resp)
    assert "clickjacking.permissive-frame-ancestors" not in kinds(produced)


def test_broad_in_one_policy_but_none_in_another_is_not_permissive():
    # Effective policy is the intersection; the 'none' policy blocks framing.
    resp = CapturedResponse(url="https://a/", headers={
        "Content-Security-Policy": "frame-ancestors *, frame-ancestors 'none'"})
    produced = analyze_clickjacking(resp)
    assert "clickjacking.permissive-frame-ancestors" not in kinds(produced)


def test_report_only_csp_frame_ancestors_is_not_read():
    # Report-only enforces nothing; with no enforced control this is "missing".
    resp = CapturedResponse(url="https://a/", headers={
        "Content-Security-Policy-Report-Only": "frame-ancestors *"})
    produced = analyze_clickjacking(resp)
    assert kinds(produced) == {"clickjacking.no-framing-protection"}


# --------------------------------------------------------------------------- conflict

@pytest.mark.parametrize("xfo,fa", [
    ("DENY", "frame-ancestors 'self'"),
    ("DENY", "frame-ancestors *"),
    ("SAMEORIGIN", "frame-ancestors *"),
    ("SAMEORIGIN", "frame-ancestors https://partner.example"),
    ("ALLOWALL", "frame-ancestors 'none'"),
])
def test_xfo_csp_conflict(xfo, fa):
    resp = CapturedResponse(url="https://a/", headers={
        "X-Frame-Options": xfo, "Content-Security-Policy": fa})
    produced = analyze_clickjacking(resp)
    assert "clickjacking.xfo-csp-conflict" in kinds(produced)


@pytest.mark.parametrize("xfo,fa", [
    ("DENY", "frame-ancestors 'none'"),
    ("SAMEORIGIN", "frame-ancestors 'self'"),
])
def test_agreeing_controls_have_no_conflict(xfo, fa):
    resp = CapturedResponse(url="https://a/", headers={
        "X-Frame-Options": xfo, "Content-Security-Policy": fa})
    produced = analyze_clickjacking(resp)
    assert "clickjacking.xfo-csp-conflict" not in kinds(produced)
    assert produced == []  # both sound and in agreement -> nothing to review


# --------------------------------------------------------------------------- input shapes

def test_accepts_single_dict_spec():
    produced = analyze_clickjacking({"url": "https://a/", "status": 200, "headers": {}})
    assert kinds(produced) == {"clickjacking.no-framing-protection"}


def test_accepts_bare_headers_mapping():
    # No url/status/headers keys -> the whole mapping is the headers.
    assert analyze_clickjacking({"X-Frame-Options": "DENY"}) == []
    assert "clickjacking.permissive-frame-ancestors" in kinds(
        analyze_clickjacking({"Content-Security-Policy": "frame-ancestors *"}))


def test_case_insensitive_header_names():
    resp = CapturedResponse(url="https://a/", headers={"x-FRAME-options": "ALLOWALL"})
    assert "clickjacking.weak-xfo" in kinds(analyze_clickjacking(resp))


def test_junk_items_are_ignored_not_raised():
    produced = analyze_clickjacking(["nope", 42, None, 3.14])
    assert "clickjacking.input-ignored" in kinds(produced)
    assert by_kind(produced, "clickjacking.input-ignored")[0].detail["ignored_items"] == 4


def test_single_string_argument_is_ignored():
    produced = analyze_clickjacking("not a response")
    assert kinds(produced) == {"clickjacking.input-ignored"}


# --------------------------------------------------------------------------- bounds

def test_input_truncated_on_too_many_responses():
    clean = {"X-Frame-Options": "DENY"}
    responses = [CapturedResponse(url=f"https://h{i}/", headers=clean)
                 for i in range(m.MAX_RESPONSES + 3)]
    produced = analyze_clickjacking(responses)
    assert "clickjacking.input-truncated" in kinds(produced)


def test_input_truncated_on_oversized_value():
    big = "x" * (m.MAX_VALUE_CHARS + 50)
    resp = CapturedResponse(url="https://a/", headers={"X-Frame-Options": big})
    produced = analyze_clickjacking(resp)
    assert "clickjacking.input-truncated" in kinds(produced)


def test_input_truncated_on_too_many_frame_ancestors_sources():
    hosts = " ".join(f"h{i}.example" for i in range(m.MAX_FA_SOURCES + 5))
    resp = CapturedResponse(url="https://a/", headers={
        "Content-Security-Policy": "frame-ancestors " + hosts})
    produced = analyze_clickjacking(resp)
    assert "clickjacking.input-truncated" in kinds(produced)


def test_too_many_repeated_header_values_truncates():
    resp = CapturedResponse(url="https://a/", headers={
        "X-Frame-Options": ["DENY"] * (m.MAX_VALUES_PER_HEADER + 5)})
    produced = analyze_clickjacking(resp)
    assert "clickjacking.input-truncated" in kinds(produced)


# --------------------------------------------------------------------------- determinism / order

def test_determinism_same_input_same_output():
    resp = CapturedResponse(url="https://a/", status=200, headers={
        "X-Frame-Options": "ALLOW-FROM https://x.example",
        "Content-Security-Policy": "frame-ancestors *"})
    first = [s.to_dict() for s in analyze_clickjacking(resp)]
    second = [s.to_dict() for s in analyze_clickjacking(resp)]
    assert first == second


def test_order_independence():
    responses = [
        CapturedResponse(url="https://a.example/", status=200, headers={}),
        CapturedResponse(url="https://b.example/", status=200, headers={
            "X-Frame-Options": "ALLOWALL"}),
        CapturedResponse(url="https://c.example/", status=200, headers={
            "Content-Security-Policy": "frame-ancestors *"}),
    ]
    forward = [s.to_dict() for s in analyze_clickjacking(responses)]
    backward = [s.to_dict() for s in analyze_clickjacking(list(reversed(responses)))]
    assert forward == backward


# --------------------------------------------------------------------------- wording / redaction

def test_neutral_wording():
    responses = [
        CapturedResponse(url="https://a/", headers={}),
        CapturedResponse(url="https://b/", headers={"X-Frame-Options": "ALLOWALL"}),
        CapturedResponse(url="https://c/", headers={
            "Content-Security-Policy": "frame-ancestors *"}),
        CapturedResponse(url="https://d/", headers={
            "X-Frame-Options": "DENY",
            "Content-Security-Policy": "frame-ancestors *"}),
    ]
    for signal in analyze_clickjacking(responses):
        low = signal.title.lower()
        assert "vulnerable" not in low
        assert "exploitable" not in low


def test_credential_in_allow_from_url_is_redacted():
    secret = "supersecretvalue1234567890"
    userpass = "leakedpassword"
    value = f"ALLOW-FROM https://user:{userpass}@site.example/?token={secret}"
    resp = CapturedResponse(url="https://a/", headers={"X-Frame-Options": value})
    produced = analyze_clickjacking(resp)
    blob = repr([s.to_dict() for s in produced])
    assert secret not in blob
    assert userpass not in blob
    assert "clickjacking.weak-xfo" in kinds(produced)


def test_credential_in_url_field_is_redacted():
    secret = "aVeryLongSessionTokenValue0987654321"
    resp = CapturedResponse(url=f"https://a.example/cb?session={secret}", headers={})
    produced = analyze_clickjacking(resp)
    assert secret not in repr([s.to_dict() for s in produced])
