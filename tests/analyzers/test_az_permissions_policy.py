"""Tests for the Permissions-Policy / Feature-Policy posture analyzer."""
from __future__ import annotations

import pytest

import raven.analyzers.permissions_policy as m
from raven.analyzers.base import Signal
from raven.analyzers.permissions_policy import CapturedResponse, analyze_permissions_policy


def kinds(signals):
    return {s.kind for s in signals}


def by_kind(signals, kind):
    return [s for s in signals if s.kind == kind]


# --------------------------------------------------------------------------- basics

def test_module_surface():
    assert m.ANALYZER == "permissions_policy"
    assert analyze_permissions_policy([]) == []
    assert analyze_permissions_policy(None) == []
    for signal in analyze_permissions_policy(
        CapturedResponse(url="https://a/", headers={"Content-Type": "text/html"})
    ):
        assert isinstance(signal, Signal)
        assert signal.analyzer == "permissions_policy"
        assert signal.references  # every signal cites documentation


def test_every_emitted_kind_is_declared():
    responses = [
        CapturedResponse(url="https://a/", headers={"Content-Type": "text/html"}),
        CapturedResponse(url="https://b/", headers={"Permissions-Policy": "camera=*"}),
        CapturedResponse(url="https://c/", headers={"Feature-Policy": "camera 'self'"}),
        CapturedResponse(url="https://d/", headers={"Permissions-Policy": "camera 'self'"}),
        "junk-not-a-response",
    ]
    produced = analyze_permissions_policy(responses)
    assert kinds(produced) <= set(m.KINDS)
    assert "permissions_policy.input-ignored" in kinds(produced)


# --------------------------------------------------------------------------- powerful-feature-broad

@pytest.mark.parametrize("feature", ["camera", "microphone", "geolocation", "payment",
                                     "usb", "display-capture", "fullscreen", "accelerometer"])
def test_wildcard_powerful_feature_is_broad_medium(feature):
    resp = CapturedResponse(url="https://a/", headers={"Permissions-Policy": f"{feature}=*"})
    produced = analyze_permissions_policy(resp)
    sig = by_kind(produced, "permissions_policy.powerful-feature-broad")
    assert sig, kinds(produced)
    assert sig[0].severity == "medium"
    assert sig[0].detail["reason"] == "wildcard"
    assert sig[0].detail["feature"] == feature


def test_broad_origin_list_is_low():
    value = ('camera=(self "https://a.example" "https://b.example" "https://c.example")')
    resp = CapturedResponse(url="https://a/", headers={"Permissions-Policy": value})
    produced = analyze_permissions_policy(resp)
    sig = by_kind(produced, "permissions_policy.powerful-feature-broad")
    assert sig, kinds(produced)
    assert sig[0].severity == "low"
    assert sig[0].detail["reason"] == "many-origins"
    assert sig[0].detail["origin_count"] == 3


def test_wildcard_on_non_powerful_feature_is_not_flagged():
    # A feature not in the powerful set granted broadly is not a review priority here.
    resp = CapturedResponse(url="https://a/", headers={"Permissions-Policy": "ch-ua=*"})
    produced = analyze_permissions_policy(resp)
    assert "permissions_policy.powerful-feature-broad" not in kinds(produced)


@pytest.mark.parametrize("value", [
    "geolocation=()",            # disabled everywhere -> the restrictive case
    "camera=(self)",
    "camera=self",
    'camera=("https://trusted.example")',   # a single first-party origin
    "camera=*, geolocation=()",             # one broad fires, the disabled one is clean
])
def test_restrictive_or_single_origin_not_flagged_broad(value):
    resp = CapturedResponse(url="https://a/", headers={"Permissions-Policy": value})
    produced = analyze_permissions_policy(resp)
    broad = by_kind(produced, "permissions_policy.powerful-feature-broad")
    # Only the explicit wildcard in the last case should ever fire.
    if "camera=*" in value:
        assert len(broad) == 1 and broad[0].detail["feature"] == "camera"
    else:
        assert broad == []


def test_one_signal_per_broad_feature():
    value = "camera=*, microphone=*"
    produced = analyze_permissions_policy(
        CapturedResponse(url="https://a/", headers={"Permissions-Policy": value}))
    broad = by_kind(produced, "permissions_policy.powerful-feature-broad")
    assert {s.detail["feature"] for s in broad} == {"camera", "microphone"}


# --------------------------------------------------------------------------- malformed-directive

@pytest.mark.parametrize("value,reason", [
    ("camera 'self'", "feature-policy-syntax"),               # Feature-Policy syntax, no '='
    ("camera=(self https://a.example)", "unrecognised-allowlist"),   # unquoted origin
    ("camera=('self')", "unrecognised-allowlist"),            # single-quoted keyword
    ("camera=(self \"https://a.example\"", "unterminated-list"),     # missing ')'
    ("=*", "empty-feature"),
])
def test_malformed_directive(value, reason):
    resp = CapturedResponse(url="https://a/", headers={"Permissions-Policy": value})
    produced = analyze_permissions_policy(resp)
    sig = by_kind(produced, "permissions_policy.malformed-directive")
    assert sig, kinds(produced)
    assert sig[0].detail["reason"] == reason
    assert sig[0].severity == "low"


def test_well_formed_policy_has_no_malformed_signal():
    value = "camera=(self), geolocation=(), fullscreen=*"
    produced = analyze_permissions_policy(
        CapturedResponse(url="https://a/", headers={"Permissions-Policy": value}))
    assert "permissions_policy.malformed-directive" not in kinds(produced)


def test_malformed_directives_are_deduped_per_reason():
    value = "camera=('self'), microphone=('self')"
    produced = analyze_permissions_policy(
        CapturedResponse(url="https://a/", headers={"Permissions-Policy": value}))
    bad = by_kind(produced, "permissions_policy.malformed-directive")
    # distinct features, same reason -> two signals (dedup is per feature+reason)
    assert len(bad) == 2


# --------------------------------------------------------------------------- legacy Feature-Policy

def test_legacy_feature_policy_low_when_alone():
    resp = CapturedResponse(url="https://a/", headers={"Feature-Policy": "geolocation 'self'"})
    produced = analyze_permissions_policy(resp)
    sig = by_kind(produced, "permissions_policy.legacy-feature-policy")
    assert sig, kinds(produced)
    assert sig[0].severity == "low"
    assert sig[0].detail["permissions_policy_present"] is False


def test_legacy_feature_policy_info_when_permissions_policy_also_present():
    resp = CapturedResponse(url="https://a/", headers=[
        ("Feature-Policy", "camera *"),
        ("Permissions-Policy", "camera=(self)"),
    ])
    produced = analyze_permissions_policy(resp)
    sig = by_kind(produced, "permissions_policy.legacy-feature-policy")
    assert sig and sig[0].severity == "info"
    assert sig[0].detail["powerful_broad_grants"] == ["camera"]


def test_feature_policy_present_is_not_missing_policy():
    resp = CapturedResponse(url="https://a/", headers={
        "Content-Type": "text/html", "Feature-Policy": "camera 'none'"})
    produced = analyze_permissions_policy(resp)
    assert "permissions_policy.missing-policy" not in kinds(produced)
    assert "permissions_policy.legacy-feature-policy" in kinds(produced)


# --------------------------------------------------------------------------- missing-policy

def test_missing_policy_on_html():
    resp = CapturedResponse(url="https://a/", status=200, headers={"Content-Type": "text/html"})
    produced = analyze_permissions_policy(resp)
    assert kinds(produced) == {"permissions_policy.missing-policy"}
    sig = by_kind(produced, "permissions_policy.missing-policy")[0]
    assert sig.severity == "info"
    assert sig.detail["is_html"] is True


def test_missing_policy_lower_confidence_on_non_2xx():
    ok = by_kind(analyze_permissions_policy(CapturedResponse(
        url="https://a/", status=200, headers={"Content-Type": "text/html"})),
        "permissions_policy.missing-policy")[0]
    redirect = by_kind(analyze_permissions_policy(CapturedResponse(
        url="https://a/", status=302, headers={"Content-Type": "text/html"})),
        "permissions_policy.missing-policy")[0]
    assert ok.confidence > redirect.confidence


def test_missing_policy_suppressed_on_non_html():
    resp = CapturedResponse(url="https://a/", headers={"Content-Type": "application/json"})
    assert analyze_permissions_policy(resp) == []


def test_missing_policy_lower_confidence_when_content_type_unknown():
    resp = CapturedResponse(url="https://a/", headers={"X-Other": "1"})
    produced = analyze_permissions_policy(resp)
    sig = by_kind(produced, "permissions_policy.missing-policy")
    assert sig and sig[0].detail["is_html"] is None
    assert sig[0].confidence == pytest.approx(0.4)


def test_missing_policy_suppressed_when_headers_unreadable():
    # A bare int is not a usable header collection, so "missing" is not guessed.
    assert analyze_permissions_policy(CapturedResponse(url="https://a/", headers=12345)) == []


def test_present_restrictive_policy_is_clean():
    resp = CapturedResponse(url="https://a/", headers={
        "Content-Type": "text/html", "Permissions-Policy": "camera=(), geolocation=(self)"})
    assert analyze_permissions_policy(resp) == []


# --------------------------------------------------------------------------- input shapes

def test_accepts_single_dict_spec():
    produced = analyze_permissions_policy(
        {"url": "https://a/", "status": 200, "headers": {"Content-Type": "text/html"}})
    assert kinds(produced) == {"permissions_policy.missing-policy"}


def test_accepts_bare_headers_mapping():
    assert "permissions_policy.powerful-feature-broad" in kinds(
        analyze_permissions_policy({"Permissions-Policy": "camera=*"}))


def test_case_insensitive_header_names():
    resp = CapturedResponse(url="https://a/", headers={"permissions-POLICY": "camera=*"})
    assert "permissions_policy.powerful-feature-broad" in kinds(analyze_permissions_policy(resp))


def test_repeated_permissions_policy_headers_are_joined():
    resp = CapturedResponse(url="https://a/", headers=[
        ("Permissions-Policy", "camera=*"),
        ("Permissions-Policy", "microphone=*"),
    ])
    broad = by_kind(analyze_permissions_policy(resp), "permissions_policy.powerful-feature-broad")
    assert {s.detail["feature"] for s in broad} == {"camera", "microphone"}


def test_junk_items_are_ignored_not_raised():
    produced = analyze_permissions_policy(["nope", 42, None, 3.14])
    assert "permissions_policy.input-ignored" in kinds(produced)
    assert by_kind(produced, "permissions_policy.input-ignored")[0].detail["ignored_items"] == 4


def test_single_string_argument_is_ignored():
    produced = analyze_permissions_policy("not a response")
    assert kinds(produced) == {"permissions_policy.input-ignored"}


# --------------------------------------------------------------------------- bounds

def test_input_truncated_on_too_many_responses():
    clean = {"Permissions-Policy": "camera=(self)"}
    responses = [CapturedResponse(url=f"https://h{i}/", headers=clean)
                 for i in range(m.MAX_RESPONSES + 3)]
    assert "permissions_policy.input-truncated" in kinds(analyze_permissions_policy(responses))


def test_input_truncated_on_oversized_value():
    big = "camera=(" + " ".join('"https://h%d.example"' % i for i in range(20)) + ")"
    big = big + "x" * (m.MAX_VALUE_CHARS + 50)
    resp = CapturedResponse(url="https://a/", headers={"Permissions-Policy": big})
    assert "permissions_policy.input-truncated" in kinds(analyze_permissions_policy(resp))


def test_input_truncated_on_too_many_members():
    value = ", ".join(f"feat{i}=(self)" for i in range(m.MAX_MEMBERS + 10))
    resp = CapturedResponse(url="https://a/", headers={"Permissions-Policy": value})
    assert "permissions_policy.input-truncated" in kinds(analyze_permissions_policy(resp))


def test_input_truncated_on_too_many_allowlist_items():
    origins = " ".join('"https://h%d.example"' % i for i in range(m.MAX_ALLOWLIST_ITEMS + 5))
    resp = CapturedResponse(url="https://a/", headers={"Permissions-Policy": f"camera=({origins})"})
    assert "permissions_policy.input-truncated" in kinds(analyze_permissions_policy(resp))


def test_too_many_repeated_header_values_truncates():
    resp = CapturedResponse(url="https://a/", headers={
        "Permissions-Policy": ["camera=(self)"] * (m.MAX_VALUES_PER_HEADER + 5)})
    assert "permissions_policy.input-truncated" in kinds(analyze_permissions_policy(resp))


# --------------------------------------------------------------------------- determinism / order

def test_determinism_same_input_same_output():
    resp = CapturedResponse(url="https://a/", status=200, headers={
        "Content-Type": "text/html",
        "Permissions-Policy": "camera=*, microphone=('self'), geolocation=(self)"})
    first = [s.to_dict() for s in analyze_permissions_policy(resp)]
    second = [s.to_dict() for s in analyze_permissions_policy(resp)]
    assert first == second


def test_order_independence():
    responses = [
        CapturedResponse(url="https://a.example/", headers={"Content-Type": "text/html"}),
        CapturedResponse(url="https://b.example/", headers={"Permissions-Policy": "camera=*"}),
        CapturedResponse(url="https://c.example/", headers={"Feature-Policy": "camera *"}),
    ]
    forward = [s.to_dict() for s in analyze_permissions_policy(responses)]
    backward = [s.to_dict() for s in analyze_permissions_policy(list(reversed(responses)))]
    assert forward == backward


# --------------------------------------------------------------------------- wording / redaction

def test_neutral_wording():
    responses = [
        CapturedResponse(url="https://a/", headers={"Content-Type": "text/html"}),
        CapturedResponse(url="https://b/", headers={"Permissions-Policy": "camera=*"}),
        CapturedResponse(url="https://c/", headers={"Feature-Policy": "camera *"}),
        CapturedResponse(url="https://d/", headers={"Permissions-Policy": "camera 'self'"}),
    ]
    for signal in analyze_permissions_policy(responses):
        low = signal.title.lower()
        assert "vulnerable" not in low
        assert "exploitable" not in low


def test_credential_in_origin_userinfo_is_redacted():
    secret = "leakedpassword1234567890"
    value = f'camera=("https://user:{secret}@evil.example")'
    resp = CapturedResponse(url="https://a/", headers={"Permissions-Policy": value})
    produced = analyze_permissions_policy(resp)
    assert secret not in repr([s.to_dict() for s in produced])


def test_credential_in_url_is_redacted():
    secret = "aVeryLongSessionTokenValue0987654321"
    resp = CapturedResponse(
        url=f"https://a.example/?token={secret}",
        headers={"Permissions-Policy": "camera=*"})
    produced = analyze_permissions_policy(resp)
    assert secret not in repr([s.to_dict() for s in produced])
