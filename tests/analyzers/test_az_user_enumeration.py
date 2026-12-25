"""Tests for the user_enumeration analyzer.

Every captured value in these tests is a plausible researcher-captured response;
no attack payload or crafted probe string is constructed anywhere.
"""
from __future__ import annotations

import pytest

from raven.analyzers import user_enumeration as ue
from raven.analyzers.user_enumeration import (
    ANALYZER,
    CapturedResponse,
    KINDS,
    MAX_BODY_CHARS,
    MAX_GROUP_RESPONSES,
    MAX_PAIRS,
    MAX_RESPONSES,
    MAX_SIGNALS,
    analyze_user_enumeration,
)


# ------------------------------------------------------------------ helpers

def _kinds(signals):
    return {s.kind for s in signals}


def _of_kind(signals, kind):
    return [s for s in signals if s.kind == kind]


def _login(status, body, label=None, url="https://app.example.com/api/login"):
    return CapturedResponse(url=url, method="POST", status=status,
                            body=body, label=label)


# ------------------------------------------------------------------ basics

def test_analyzer_constants():
    assert ANALYZER == "user_enumeration"
    assert "user_enumeration.distinct-response" in KINDS
    assert "user_enumeration.enumeration-message" in KINDS
    assert "user_enumeration.auth-endpoint" in KINDS
    assert "user_enumeration.input-truncated" in KINDS


def test_none_and_empty():
    assert analyze_user_enumeration(None) == []
    assert analyze_user_enumeration([]) == []


def test_function_is_exported():
    assert "analyze_user_enumeration" in ue.__all__
    assert "CapturedResponse" in ue.__all__


# ------------------------------------------------------------- happy path

def test_distinct_response_status_and_message():
    valid = _login(200, '{"error":"incorrect password"}', label="valid-user")
    invalid = _login(404, '{"error":"no such user"}', label="invalid-user")
    out = analyze_user_enumeration([valid, invalid])
    assert "user_enumeration.distinct-response" in _kinds(out)
    dr = _of_kind(out, "user_enumeration.distinct-response")[0]
    assert dr.severity == "medium"
    # both labelled => higher confidence
    assert dr.confidence >= 0.7
    assert dr.detail["both_labelled"] is True
    assert "status" in dr.detail["differs_in"]


def test_single_body_enumeration_message():
    out = analyze_user_enumeration(
        _login(200, "This email is already registered. Please sign in."))
    msgs = _of_kind(out, "user_enumeration.enumeration-message")
    assert msgs, "an 'already registered' body should flag an enumeration message"
    assert msgs[0].detail["message_category"] == "existence"


@pytest.mark.parametrize("body,category", [
    ("No such user with that email.", "nonexistence"),
    ("That username is already taken.", "existence"),
    ("The account does not exist.", "nonexistence"),
    ("Incorrect password for this account.", "credential"),
    ("We couldn't find an account with that email address.", "nonexistence"),
    ("This account is locked.", "existence"),
])
def test_message_categories(body, category):
    out = analyze_user_enumeration(_login(200, body))
    msgs = _of_kind(out, "user_enumeration.enumeration-message")
    assert any(m.detail["message_category"] == category for m in msgs), \
        f"expected category {category} for body {body!r}"


def test_auth_endpoint_detected():
    out = analyze_user_enumeration(
        CapturedResponse(url="https://x.example.com/account/forgot-password",
                         status=200, body="ok"))
    ep = _of_kind(out, "user_enumeration.auth-endpoint")
    assert ep, "forgot-password path should be flagged as an auth endpoint"
    assert "forgot" in ep[0].detail["matched_keywords"]
    assert "password" in ep[0].detail["matched_keywords"]


def test_delivery_phrase_is_low_severity():
    out = analyze_user_enumeration(
        CapturedResponse(url="/account/reset", status=200,
                         body="A reset link has been sent to your email."))
    msgs = _of_kind(out, "user_enumeration.enumeration-message")
    delivery = [m for m in msgs if m.detail["message_category"] == "delivery"]
    assert delivery and delivery[0].severity == "low"


# ----------------------------------------------------------- clean input

def test_generic_message_not_flagged():
    # The safe, non-revealing generic sign-in error reveals nothing.
    body = '{"error":"Invalid username or password."}'
    a = _login(401, body, url="/api/session")
    b = _login(401, body, url="/api/session")
    out = analyze_user_enumeration([a, b])
    assert _of_kind(out, "user_enumeration.enumeration-message") == []
    assert _of_kind(out, "user_enumeration.distinct-response") == []


def test_identical_responses_no_distinct():
    body = '{"status":"ok","message":"If the account exists, an email was sent."}'
    a = CapturedResponse(url="/data/items", status=200, body=body)
    b = CapturedResponse(url="/data/items", status=200, body=body)
    out = analyze_user_enumeration([a, b])
    assert _of_kind(out, "user_enumeration.distinct-response") == []


def test_small_length_delta_not_flagged():
    a = _login(200, "x" * 100, url="/api/login/check")
    b = _login(200, "x" * 105, url="/api/login/check")  # delta 5 < MIN_BODY_DELTA
    out = analyze_user_enumeration([a, b])
    assert _of_kind(out, "user_enumeration.distinct-response") == []


def test_length_delta_flagged():
    a = _login(200, "y" * 100, url="/api/login/check")
    b = _login(200, "y" * 500, url="/api/login/check")
    out = analyze_user_enumeration([a, b])
    dr = _of_kind(out, "user_enumeration.distinct-response")
    assert dr and "body_length" in dr[0].detail["differs_in"]


# -------------------------------------------------------------- grouping

def test_different_paths_not_compared():
    a = _login(200, "incorrect password", url="/api/login")
    b = _login(404, "no such user", url="/api/register")
    out = analyze_user_enumeration([a, b])
    # each is a separate endpoint; no cross-endpoint distinct-response
    assert _of_kind(out, "user_enumeration.distinct-response") == []


def test_same_path_trailing_slash_grouped():
    a = _login(200, "incorrect password", url="/api/login/")
    b = _login(404, "no such user", url="/api/login")
    out = analyze_user_enumeration([a, b])
    assert _of_kind(out, "user_enumeration.distinct-response")


# -------------------------------------------------------------- determinism

def test_order_independence():
    a = _login(200, "incorrect password", label="valid")
    b = _login(404, "no such user", label="invalid")
    out1 = [s.to_dict() for s in analyze_user_enumeration([a, b])]
    out2 = [s.to_dict() for s in analyze_user_enumeration([b, a])]
    assert out1 == out2


def test_determinism_repeat():
    resp = [_login(200, "already registered"), _login(404, "no such user")]
    first = [s.to_dict() for s in analyze_user_enumeration(resp)]
    second = [s.to_dict() for s in analyze_user_enumeration(resp)]
    assert first == second


# ------------------------------------------------------------- redaction

def test_credential_value_redacted():
    # token placed right after the phrase so it lands inside the evidence window
    jwt = "eyJ" + ("a" * 8) + "." + ("b" * 8) + "." + ("c" * 8)
    body = f"no such user {jwt}"
    out = analyze_user_enumeration(_login(404, body))
    blob = repr([s.to_dict() for s in out])
    assert jwt not in blob
    assert "redacted" in blob


def test_secret_prefix_redacted():
    secret = "sk_" + "live_" + ("Z" * 40)
    body = f'{{"message":"already registered","debug":"{secret}"}}'
    out = analyze_user_enumeration(_login(200, body))
    blob = repr([s.to_dict() for s in out])
    assert secret not in blob


def test_bearer_header_value_redacted():
    body = 'already registered Authorization: Bearer ' + ("Q" * 60)
    out = analyze_user_enumeration(_login(200, body))
    blob = repr([s.to_dict() for s in out])
    assert ("Q" * 60) not in blob


# -------------------------------------------------------- neutral wording

def test_no_verdict_language():
    a = _login(200, "incorrect password", label="valid")
    b = _login(404, "no such user", label="invalid")
    for s in analyze_user_enumeration([a, b]):
        lowered = s.title.lower()
        assert "vulnerable" not in lowered
        assert "exploitable" not in lowered


def test_evidence_within_bounds():
    out = analyze_user_enumeration(_login(200, "no such user " * 5000))
    for s in out:
        assert len(s.evidence) <= 300


# -------------------------------------------------------- defensive input

def test_single_response_object():
    out = analyze_user_enumeration(_login(200, "no such user"))
    assert "user_enumeration.enumeration-message" in _kinds(out)


def test_dict_input_coerced():
    out = analyze_user_enumeration([
        {"url": "/api/login", "status": 200, "body": "incorrect password",
         "label": "valid"},
        {"url": "/api/login", "status": 404, "body": "no such user",
         "label": "invalid"},
    ])
    assert "user_enumeration.distinct-response" in _kinds(out)


def test_bare_string_body_coerced():
    out = analyze_user_enumeration("already registered")
    assert "user_enumeration.enumeration-message" in _kinds(out)


def test_bytes_body():
    out = analyze_user_enumeration(
        CapturedResponse(url="/api/login", status=404, body=b"no such user"))
    assert "user_enumeration.enumeration-message" in _kinds(out)


def test_parsed_json_body():
    out = analyze_user_enumeration(
        CapturedResponse(url="/api/register", status=409,
                         body={"error": {"message": "already registered"}}))
    assert "user_enumeration.enumeration-message" in _kinds(out)


@pytest.mark.parametrize("junk", [
    123, 4.5, object(), b"\xff\xfe\x00rubbish", [], {}, True,
])
def test_junk_items_do_not_raise(junk):
    # a list containing junk must never raise; it returns what it can
    out = analyze_user_enumeration([junk, _login(404, "no such user")])
    assert isinstance(out, list)


def test_unreadable_items_counted_as_ignored():
    out = analyze_user_enumeration([123, 4.5, object()])
    trunc = _of_kind(out, "user_enumeration.input-truncated")
    assert trunc and trunc[0].detail["ignored_items"] == 3


def test_malformed_url_does_not_raise():
    out = analyze_user_enumeration(
        CapturedResponse(url="ht!tp://[bad", status=200, body="no such user"))
    assert isinstance(out, list)


def test_status_string_coerced():
    a = _login("200 OK", "incorrect password", url="/api/login")
    b = _login("404 Not Found", "no such user", url="/api/login")
    out = analyze_user_enumeration([a, b])
    dr = _of_kind(out, "user_enumeration.distinct-response")
    assert dr and dr[0].detail["differs_in"]["status"] == [200, 404]


# -------------------------------------------------------------- caps

def test_response_count_cap():
    many = [_login(404, "no such user", url="/api/login")
            for _ in range(MAX_RESPONSES + 25)]
    out = analyze_user_enumeration(many)
    trunc = _of_kind(out, "user_enumeration.input-truncated")
    assert trunc and trunc[0].detail["dropped_responses"] >= 25


def test_per_group_cap():
    # all same endpoint; beyond MAX_GROUP_RESPONSES are not compared
    many = [_login(200 + (i % 3), f"no such user {i}", url="/api/login")
            for i in range(MAX_GROUP_RESPONSES + 10)]
    out = analyze_user_enumeration(many)
    trunc = _of_kind(out, "user_enumeration.input-truncated")
    assert trunc and trunc[0].detail["per_group_capped"] >= 10


def test_body_byte_cap_recorded():
    big = "no such user " + ("z" * (MAX_BODY_CHARS + 500))
    out = analyze_user_enumeration(_login(200, big))
    trunc = _of_kind(out, "user_enumeration.input-truncated")
    assert trunc and trunc[0].detail["bodies_truncated"] == 1


def test_signal_cap_enforced():
    # produce many distinct enumeration messages across many endpoints
    resp = []
    for i in range(MAX_SIGNALS + 50):
        resp.append(_login(200, "already registered", url=f"/register/{i}"))
    out = analyze_user_enumeration(resp)
    assert len(_of_kind(out, "user_enumeration.enumeration-message")) <= MAX_SIGNALS
    assert len(out) <= MAX_SIGNALS + 1  # +1 for the input-truncated signal


# ---------------------------------------------------------- to_dict shape

def test_signal_to_dict_has_references():
    out = analyze_user_enumeration(_login(404, "no such user"))
    assert out
    for s in out:
        d = s.to_dict()
        assert d["analyzer"] == "user_enumeration"
        assert d["kind"].startswith("user_enumeration.")
        if d["kind"] != "user_enumeration.input-truncated":
            assert d["references"], "substantive signals carry references"


def test_sorted_by_priority():
    a = _login(200, "incorrect password", label="valid")
    b = _login(404, "no such user", label="invalid")
    out = analyze_user_enumeration([a, b])
    ranks = [s.rank for s in out]
    assert ranks == sorted(ranks, reverse=True)
