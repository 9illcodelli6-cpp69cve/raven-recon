"""Tests for raven.reqlab.http_poc.

The module reorganises requests a researcher already captured into a minimal,
redacted HTTP reproduction plus a plain-language proof assertion. It sends,
runs and generates nothing. These tests cover each supported class, strict
input validation, redaction of every credential kind, request selection, the
caps and their truncated flag, scope filtering, both render styles,
determinism and a performance guard.
"""
import time

import pytest

from raven.reqlab import http_poc as m
from raven.scope import Scope


# Fake credential values are built from pieces so no literal in this file
# resembles a real key (the repository has push protection).
_BEARER = "eyJ" + "a" * 24 + "." + "b" * 16 + "." + "c" * 16   # JWT-shaped
_COOKIE = "S" + "e" * 40                                        # long opaque value
_PASSWORD = "pw" + "Z" * 20
_QUERY_TOKEN = "qtok" + "7" * 30
_JSON_TOKEN = "jtok" + "9" * 30
_URL_PASSWORD = "urlpw" + "Q" * 20
_AWS = "AK" + "IA" + "1234567890ABCDEF"


def _idor(**over):
    finding = {
        "class": "idor-bola",
        "title": "IDOR on /api/orders/{id}",
        "requests": [
            {
                "method": "POST",
                "url": "https://api.example.com/login",
                "headers": {"Content-Type": "application/json"},
                "body": '{"user":"a","pass":"' + _PASSWORD + '"}',
                "note": "log in as A",
                "identity": "account_A",
            },
            {
                "method": "GET",
                "url": "https://api.example.com/api/orders/777",
                "headers": {
                    "Cookie": "sid=" + _COOKIE,
                    "Authorization": "Bearer " + _BEARER,
                },
                "note": "read B's order while logged in as A",
                "identity": "account_A",
                "essential": True,
                "proving": True,
                "response": {
                    "status": 200,
                    "headers": {"Content-Type": "application/json"},
                    "body": '{"email":"b@example.com","order_total":42}',
                },
            },
        ],
        "evidence_fields": ["email", "order_total"],
        "attacker_identity": "account_A",
        "owner_identity": "account_B",
    }
    finding.update(over)
    return finding


SCOPE = Scope(include=["example.com", "*.example.com"], exclude=[], ports=[443])


# --------------------------------------------------------------------------- constants / shape

def test_supported_classes_count():
    assert len(m.SUPPORTED_CLASSES) == 8


def test_styles():
    assert m.STYLES == ("raw", "curl")


def test_caps_values():
    assert m.MAX_REQUESTS == 100
    assert m.MAX_BODY_CHARS == 20_000
    assert m.MAX_OUTPUT_CHARS == 500_000


# --------------------------------------------------------------------------- input validation

def test_finding_must_be_mapping():
    with pytest.raises(ValueError):
        m.minimal_reproduction("not a mapping")


def test_class_required():
    with pytest.raises(ValueError):
        m.proof_assertion({"requests": []})


def test_unknown_class_raises():
    with pytest.raises(ValueError):
        m.minimal_reproduction({"class": "sqli", "requests": []})


def test_class_must_be_text():
    with pytest.raises(ValueError):
        m.preconditions({"class": 7, "requests": []})


def test_requests_must_be_list():
    with pytest.raises(ValueError):
        m.minimal_reproduction({"class": "idor-bola", "requests": {}})


def test_request_must_be_mapping():
    with pytest.raises(ValueError):
        m.minimal_reproduction({"class": "idor-bola", "requests": ["x"]})


def test_request_url_must_be_text():
    with pytest.raises(ValueError):
        m.minimal_reproduction({"class": "idor-bola", "requests": [{"url": 5}]})


def test_request_method_must_be_text():
    bad = {"class": "idor-bola", "requests": [{"url": "https://a.example.com/", "method": 1}]}
    with pytest.raises(ValueError):
        m.minimal_reproduction(bad)


def test_request_response_must_be_mapping():
    bad = {"class": "idor-bola", "requests": [{"url": "https://a.example.com/", "response": "x"}]}
    with pytest.raises(ValueError):
        m.minimal_reproduction(bad)


def test_finding_response_must_be_mapping():
    with pytest.raises(ValueError):
        m.proof_assertion({"class": "idor-bola", "requests": [], "response": "x"})


def test_evidence_fields_must_be_list():
    with pytest.raises(ValueError):
        m.proof_assertion({"class": "idor-bola", "requests": [], "evidence_fields": "email"})


def test_evidence_fields_items_must_be_text():
    with pytest.raises(ValueError):
        m.proof_assertion({"class": "idor-bola", "requests": [], "evidence_fields": [1, 2]})


def test_unknown_style_raises():
    with pytest.raises(ValueError):
        m.minimal_reproduction(_idor(), style="python")


def test_assemble_unknown_style_raises():
    with pytest.raises(ValueError):
        m.assemble_http_poc(_idor(), style="xml")


def test_too_many_requests_raises():
    huge = {"class": "idor-bola", "requests": [{"url": "https://a.example.com/"}] * 100_001}
    with pytest.raises(ValueError):
        m.minimal_reproduction(huge)


# --------------------------------------------------------------------------- selection

def test_only_essential_and_proving_kept():
    r = m.minimal_reproduction(_idor())
    # request 1 (login) is not marked; request 2 is essential+proving.
    assert r.requests_given == 2
    assert r.requests_kept == 1
    assert r.dropped == 1


def test_essential_request_always_kept():
    f = _idor()
    f["requests"][0]["essential"] = True
    r = m.minimal_reproduction(f)
    assert r.requests_kept == 2
    assert r.dropped == 0


def test_nothing_marked_keeps_all_with_note():
    f = _idor()
    del f["requests"][1]["essential"]
    del f["requests"][1]["proving"]
    r = m.minimal_reproduction(f)
    assert r.requests_kept == 2
    assert any("every captured request was kept" in n for n in r.notes)


def test_dropped_note_present():
    r = m.minimal_reproduction(_idor())
    assert any("were dropped" in n for n in r.notes)


def test_steps_metadata_numbered_and_flagged():
    f = _idor()
    f["requests"][0]["essential"] = True
    r = m.minimal_reproduction(f)
    assert [s["step"] for s in r.steps] == [1, 2]
    assert r.steps[1]["proving"] is True
    assert r.steps[0]["identity"] == "account_A"


def test_proving_step_number_in_proof():
    # Only the proving request is kept, so it is step 1.
    p = m.proof_assertion(_idor())
    assert p.step == 1
    assert "step 1" in p.check


# --------------------------------------------------------------------------- redaction

def _all_text(finding, **kw):
    sec = m.assemble_http_poc(finding, **kw)
    return sec.text + "\n" + repr(sec.to_dict())


def test_no_bearer_token_in_output():
    out = _all_text(_idor(), scope=SCOPE)
    assert _BEARER not in out


def test_no_cookie_value_in_output():
    out = _all_text(_idor(), scope=SCOPE)
    assert _COOKIE not in out


def test_no_password_in_output():
    f = _idor()
    f["requests"][0]["essential"] = True  # keep the login request too
    out = _all_text(f, scope=SCOPE)
    assert _PASSWORD not in out


def test_no_token_in_query_in_output():
    f = _idor()
    f["requests"][1]["url"] = "https://api.example.com/api/orders/777?token=" + _QUERY_TOKEN
    out = _all_text(f, scope=SCOPE)
    assert _QUERY_TOKEN not in out


def test_no_token_in_json_body_in_output():
    f = _idor()
    f["requests"][1]["body"] = '{"token":"' + _JSON_TOKEN + '"}'
    out = _all_text(f, scope=SCOPE)
    assert _JSON_TOKEN not in out


def test_no_basic_auth_url_password_in_output():
    f = _idor()
    f["requests"][1]["url"] = "https://u:" + _URL_PASSWORD + "@api.example.com/api/orders/777"
    out = _all_text(f, scope=SCOPE)
    assert _URL_PASSWORD not in out


def test_shape_matched_key_in_body_redacted():
    f = _idor()
    f["requests"][1]["body"] = "key=" + _AWS
    out = _all_text(f, scope=SCOPE)
    assert _AWS not in out


def test_placeholders_consistent_per_identity():
    f = _idor()
    f["requests"][0]["essential"] = True
    r = m.minimal_reproduction(f)
    names = [e.placeholder for e in r.placeholders]
    assert any("ACCOUNT_A" in n for n in names)
    # Each placeholder appears once in the legend.
    assert len(names) == len(set(names))


def test_evidence_excerpt_redacted_and_clipped():
    f = _idor(evidence_excerpt='{"email":"b@example.com","token":"' + _JSON_TOKEN + '"}')
    p = m.proof_assertion(f)
    assert _JSON_TOKEN not in p.evidence_excerpt
    assert len(p.evidence_excerpt) <= m.MAX_EXCERPT_CHARS


def test_evidence_excerpt_absent_when_not_supplied():
    p = m.proof_assertion(_idor())
    assert p.evidence_excerpt == ""


# --------------------------------------------------------------------------- proof per class

def test_idor_complete_statement_lists_fields():
    p = m.proof_assertion(_idor())
    assert p.complete is True
    assert "account_A" in p.statement and "account_B" in p.statement
    assert "`email`" in p.statement and "`order_total`" in p.statement


def test_idor_incomplete_without_fields():
    p = m.proof_assertion(_idor(evidence_fields=[]))
    assert p.complete is False
    assert any("which response field proves cross-account access" in n for n in p.notes)


def test_access_control_complete_with_status():
    f = {
        "class": "access-control-function",
        "requests": [{
            "url": "https://api.example.com/admin/reset", "method": "POST",
            "identity": "low_priv", "proving": True,
            "response": {"status": 200},
        }],
    }
    p = m.proof_assertion(f)
    assert p.complete is True
    assert "status 200" in p.statement


def test_access_control_incomplete_without_status():
    f = {
        "class": "access-control-function",
        "requests": [{"url": "https://api.example.com/admin", "proving": True}],
    }
    p = m.proof_assertion(f)
    assert p.complete is False
    assert any("privileged action executed" in n for n in p.notes)


def test_mass_assignment_needs_fields():
    f = {"class": "mass-assignment", "requests": [{"url": "https://api.example.com/u", "proving": True}]}
    assert m.proof_assertion(f).complete is False
    f["evidence_fields"] = ["is_admin"]
    p = m.proof_assertion(f)
    assert p.complete is True
    assert "`is_admin`" in p.statement


def test_excessive_data_exposure_needs_fields():
    f = {"class": "excessive-data-exposure",
         "requests": [{"url": "https://api.example.com/me", "proving": True}]}
    assert m.proof_assertion(f).complete is False
    f["evidence_fields"] = ["password_hash"]
    assert m.proof_assertion(f).complete is True


def test_open_redirect_requires_3xx_with_location():
    f = {
        "class": "open-redirect",
        "requests": [{
            "url": "https://example.com/go", "proving": True,
            "response": {"status": 302, "headers": {"Location": "https://evil.test/"}},
        }],
    }
    p = m.proof_assertion(f)
    assert p.complete is True
    assert "302" in p.statement
    # The captured destination is not echoed into the statement.
    assert "evil.test" not in p.statement


def test_open_redirect_incomplete_without_redirect():
    f = {"class": "open-redirect",
         "requests": [{"url": "https://example.com/go", "proving": True,
                       "response": {"status": 200}}]}
    p = m.proof_assertion(f)
    assert p.complete is False
    assert any("3xx" in n for n in p.notes)


def test_ssrf_needs_observation():
    f = {"class": "ssrf-observed",
         "requests": [{"url": "https://api.example.com/fetch", "proving": True}]}
    assert m.proof_assertion(f).complete is False
    f["evidence_excerpt"] = "listener saw a GET from the server"
    assert m.proof_assertion(f).complete is True


def test_auth_bypass_complete_with_status():
    f = {"class": "auth-bypass",
         "requests": [{"url": "https://api.example.com/admin", "identity": "anonymous",
                       "proving": True, "response": {"status": 200}}]}
    p = m.proof_assertion(f)
    assert p.complete is True
    assert "no valid authentication" in p.statement


def test_auth_bypass_incomplete_without_evidence():
    f = {"class": "auth-bypass",
         "requests": [{"url": "https://api.example.com/admin", "proving": True}]}
    assert m.proof_assertion(f).complete is False


def test_csrf_complete_with_status():
    f = {"class": "csrf-state-change",
         "requests": [{"url": "https://example.com/email", "method": "POST",
                       "proving": True, "response": {"status": 200}}]}
    p = m.proof_assertion(f)
    assert p.complete is True
    assert "anti-CSRF token" in p.statement


def test_csrf_incomplete_without_status():
    f = {"class": "csrf-state-change",
         "requests": [{"url": "https://example.com/email", "method": "POST", "proving": True}]}
    assert m.proof_assertion(f).complete is False


def test_proof_check_references_captured_request_when_no_requests():
    f = {"class": "excessive-data-exposure", "requests": [], "evidence_fields": ["ssn"]}
    p = m.proof_assertion(f)
    assert p.step is None
    assert "the captured request" in p.check


def test_auth_bypass_note_when_credential_present():
    f = {"class": "auth-bypass",
         "requests": [{"url": "https://api.example.com/admin", "proving": True,
                       "headers": {"Authorization": "Bearer " + _BEARER},
                       "response": {"status": 200}}]}
    p = m.proof_assertion(f)
    assert any("credential-bearing header" in n for n in p.notes)


# --------------------------------------------------------------------------- preconditions

def test_preconditions_list_identities():
    pre = m.preconditions(_idor())
    assert any("account_A" in a for a in pre.accounts)
    assert any("account_B" in a for a in pre.accounts)
    assert pre.state  # a class-specific state line is present


def test_preconditions_anonymous_phrasing():
    f = {"class": "auth-bypass",
         "requests": [{"url": "https://api.example.com/admin", "identity": "anonymous"}]}
    pre = m.preconditions(f)
    assert any("No authenticated session" in a for a in pre.accounts)


def test_preconditions_default_two_accounts_for_idor():
    f = {"class": "idor-bola", "requests": []}
    pre = m.preconditions(f)
    assert any("Two separate test accounts" in a for a in pre.accounts)


def test_preconditions_notes_are_neutral():
    pre = m.preconditions(_idor())
    assert any("No real account data" in n for n in pre.notes)


# --------------------------------------------------------------------------- scope

def test_out_of_scope_request_omitted():
    f = _idor()
    f["requests"][0]["essential"] = True
    f["requests"][0]["url"] = "https://evil.test/login"
    r = m.minimal_reproduction(f, scope=SCOPE)
    assert len(r.omitted) == 1
    assert r.scope_checked is True


def test_scope_not_checked_note_in_section():
    sec = m.assemble_http_poc(_idor())
    assert sec.scope_checked is False
    assert any("Scope was not checked" in n for n in sec.notes)


def test_scope_mapping_form_accepted():
    r = m.minimal_reproduction(_idor(), scope={"include": ["*.example.com"]})
    assert r.scope_checked is True


# --------------------------------------------------------------------------- styles / rendering

def test_raw_style_default():
    r = m.minimal_reproduction(_idor())
    assert "HTTP/1.1" in r.text


def test_curl_style():
    r = m.minimal_reproduction(_idor(), style="curl")
    assert "curl" in r.text
    assert r.style == "curl"


def test_assemble_section_order():
    sec = m.assemble_http_poc(_idor(), scope=SCOPE)
    t = sec.text
    assert t.startswith("# ")
    i_reminder = t.index("Authorised testing only")
    i_pre = t.index("## Preconditions")
    i_steps = t.index("## Steps to reproduce")
    i_proof = t.index("## What the response proves")
    i_table = t.index("## Expected versus observed behaviour")
    assert i_reminder < i_pre < i_steps < i_proof < i_table


def test_assemble_incomplete_proof_flagged_in_text():
    sec = m.assemble_http_poc(_idor(evidence_fields=[]), scope=SCOPE)
    assert "incomplete" in sec.text.lower()


def test_assemble_generic_expected_note():
    sec = m.assemble_http_poc(_idor(), scope=SCOPE)
    assert any("generic secure behaviour" in n for n in sec.notes)


def test_assemble_uses_supplied_expected_observed():
    sec = m.assemble_http_poc(_idor(expected="refused", observed="returned B data"), scope=SCOPE)
    assert "refused" in sec.text and "returned B data" in sec.text


# --------------------------------------------------------------------------- caps / truncation

def test_request_cap_truncates():
    reqs = [{"url": "https://api.example.com/%d" % i, "essential": True} for i in range(150)]
    r = m.minimal_reproduction({"class": "idor-bola", "requests": reqs})
    assert r.requests_kept == 100
    assert r.truncated is True
    assert any("first 100" in n for n in r.notes)


def test_body_cap_marks_cut():
    f = _idor()
    f["requests"][1]["body"] = "A" * 50_000
    r = m.minimal_reproduction(f)
    assert r.truncated is True
    assert "body cut for display" in r.text


def test_evidence_fields_cap_truncates_proof():
    f = _idor(evidence_fields=["f%d" % i for i in range(60)])
    p = m.proof_assertion(f)
    assert p.truncated is True


def test_section_output_within_cap():
    sec = m.assemble_http_poc(_idor(), scope=SCOPE)
    assert len(sec.text) <= m.MAX_OUTPUT_CHARS


# --------------------------------------------------------------------------- to_dict everywhere

def test_proof_to_dict_keys():
    d = m.proof_assertion(_idor()).to_dict()
    for key in ("vuln_class", "statement", "check", "complete", "step", "notes", "truncated"):
        assert key in d


def test_preconditions_to_dict_keys():
    d = m.preconditions(_idor()).to_dict()
    for key in ("vuln_class", "accounts", "state", "notes", "truncated"):
        assert key in d


def test_repro_to_dict_keys():
    d = m.minimal_reproduction(_idor()).to_dict()
    for key in ("text", "steps", "placeholders", "omitted", "requests_kept", "truncated"):
        assert key in d
    assert isinstance(d["placeholders"], list)


def test_section_to_dict_nests_results():
    d = m.assemble_http_poc(_idor(), scope=SCOPE).to_dict()
    assert d["proof"]["vuln_class"] == "idor-bola"
    assert d["preconditions"]["vuln_class"] == "idor-bola"
    assert d["reproduction"]["vuln_class"] == "idor-bola"


# --------------------------------------------------------------------------- determinism / robustness

def test_deterministic_output():
    a = m.assemble_http_poc(_idor(), scope=SCOPE).to_dict()
    b = m.assemble_http_poc(_idor(), scope=SCOPE).to_dict()
    assert a == b


def test_headers_as_list_of_pairs_accepted():
    f = _idor()
    f["requests"][1]["headers"] = [("Cookie", "sid=" + _COOKIE), ("X-Thing", "1")]
    out = _all_text(f, scope=SCOPE)
    assert _COOKIE not in out


def test_response_from_top_level_field():
    f = _idor()
    del f["requests"][1]["response"]
    f["response"] = {"status": 200, "body": '{"email":"x"}'}
    p = m.proof_assertion(f)
    assert p.complete is True


def test_invalid_status_treated_as_missing():
    f = {"class": "csrf-state-change",
         "requests": [{"url": "https://example.com/x", "method": "POST", "proving": True,
                       "response": {"status": 999}}]}
    p = m.proof_assertion(f)
    assert p.complete is False


def test_empty_requests_reproduction_ok():
    r = m.minimal_reproduction({"class": "idor-bola", "requests": []})
    assert r.requests_kept == 0
    assert isinstance(r.text, str) and r.text


def test_performance_one_megabyte_body():
    f = _idor()
    f["requests"][1]["body"] = '{"blob":"' + "a" * 1_000_000 + '"}'
    start = time.monotonic()
    sec = m.assemble_http_poc(f, scope=SCOPE)
    assert time.monotonic() - start < 2.0
    assert "a" * 1_000_000 not in sec.text


def test_performance_many_small_requests():
    reqs = [{"url": "https://api.example.com/%d" % i, "essential": True,
             "headers": {"Authorization": "Bearer " + _BEARER}} for i in range(300)]
    start = time.monotonic()
    r = m.minimal_reproduction({"class": "idor-bola", "requests": reqs}, scope=SCOPE)
    assert time.monotonic() - start < 2.0
    assert _BEARER not in r.text
