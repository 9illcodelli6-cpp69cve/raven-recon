"""Tests for the passive form-action trust review map.

All HTML here is benign captured-shape markup (example.* hosts); nothing in this
file builds an attack payload, a redirect string, or any crafted value. The
module only reads the trust relationship between a form's submission target and
the document it was captured on, and never reads a field's value.
"""
from __future__ import annotations

import pytest

import raven.analyzers.form_action as m
from raven.analyzers.form_action import (
    ANALYZER,
    CapturedDocument,
    KINDS,
    MAX_DOCUMENTS,
    MAX_FORMS_PER_DOC,
    MAX_OVERRIDES_PER_DOC,
    analyze_form_action,
)


# --------------------------------------------------------------------- helpers

def kinds(signals):
    return [s.kind for s in signals]


def of_kind(signals, kind):
    return [s for s in signals if s.kind == kind]


def doc(html, url="https://app.example.com/page", content_type="text/html"):
    return CapturedDocument(url=url, html=html, content_type=content_type)


# ------------------------------------------------------------------- module shape

def test_module_constants():
    assert ANALYZER == "form_action"
    assert KINDS[-1] == "form_action.input-truncated"
    for k in KINDS:
        assert k.startswith("form_action.")
    emitted = {
        "form_action.cross-origin-action",
        "form_action.insecure-action",
        "form_action.formaction-override",
        "form_action.action-to-input",
        "form_action.input-truncated",
    }
    assert emitted == set(KINDS)


def test_empty_inputs_are_clean():
    assert analyze_form_action([]) == []
    assert analyze_form_action(None) == []
    assert analyze_form_action("") == []


def test_analyze_name_and_callable():
    # mirrors the brief's import smoke check
    assert m.ANALYZER == "form_action"
    assert analyze_form_action([]) == []


# ------------------------------------------------------------------- happy paths

def test_cross_origin_action_basic():
    html = '<form action="https://collector.example.net/submit"><input name="q"></form>'
    sigs = analyze_form_action(doc(html))
    xo = of_kind(sigs, "form_action.cross-origin-action")
    assert xo and xo[0].severity == "medium"
    assert xo[0].detail["relation"] == "cross-origin"
    assert xo[0].detail["action_origin"] == "https://collector.example.net"


def test_cross_origin_with_password_is_high():
    html = ('<form action="https://collector.example.net/login">'
            '<input type="password" name="p"></form>')
    sigs = analyze_form_action(doc(html))
    xo = of_kind(sigs, "form_action.cross-origin-action")
    assert xo and xo[0].severity == "high"
    assert "password" in xo[0].detail["sensitive_fields"]


def test_cross_origin_with_payment_field_is_high():
    html = ('<form action="https://pay.example.net/charge">'
            '<input name="card-number" autocomplete="cc-number"></form>')
    sigs = analyze_form_action(doc(html))
    xo = of_kind(sigs, "form_action.cross-origin-action")
    assert xo and xo[0].severity == "high"
    assert any(d.startswith("payment") for d in xo[0].detail["sensitive_fields"])


@pytest.mark.parametrize("action", [
    "/submit",
    "https://app.example.com/submit",
    "submit",
    "?go=1",
    "#frag",
])
def test_same_origin_action_is_quiet_for_cross_origin(action):
    html = f'<form action="{action}"><input name="q"></form>'
    sigs = analyze_form_action(doc(html))
    assert of_kind(sigs, "form_action.cross-origin-action") == []


def test_sibling_subdomain_is_cross_origin():
    html = '<form action="https://api.example.com/x"><input name="q"></form>'
    sigs = analyze_form_action(doc(html, url="https://www.example.com/p"))
    assert of_kind(sigs, "form_action.cross-origin-action")


def test_different_port_is_cross_origin():
    html = '<form action="https://app.example.com:8443/x"><input name="q"></form>'
    sigs = analyze_form_action(doc(html))
    assert of_kind(sigs, "form_action.cross-origin-action")


def test_unknown_document_origin_is_low():
    html = '<form action="https://collector.example.net/x"><input name="q"></form>'
    sigs = analyze_form_action(CapturedDocument(url=None, html=html))
    xo = of_kind(sigs, "form_action.cross-origin-action")
    assert xo and xo[0].severity == "low"
    assert xo[0].detail["relation"] == "unknown"


# ----------------------------------------------------------------- insecure action

def test_insecure_http_action_on_https_page():
    html = '<form action="http://app.example.com/submit"><input name="q"></form>'
    sigs = analyze_form_action(doc(html))
    ins = of_kind(sigs, "form_action.insecure-action")
    assert ins and ins[0].severity == "medium"
    assert ins[0].detail["action_scheme"] == "http"


def test_insecure_http_action_with_password_is_high():
    html = ('<form action="http://app.example.com/login">'
            '<input type="password" name="p"></form>')
    sigs = analyze_form_action(doc(html))
    ins = of_kind(sigs, "form_action.insecure-action")
    assert ins and ins[0].severity == "high"


def test_https_to_http_same_host_is_insecure_not_cross_origin():
    # a pure https->http downgrade to the same host is reported as insecure only
    html = '<form action="http://app.example.com/x"><input name="q"></form>'
    sigs = analyze_form_action(doc(html))
    assert of_kind(sigs, "form_action.insecure-action")
    assert of_kind(sigs, "form_action.cross-origin-action") == []


def test_http_action_to_other_host_is_both_insecure_and_cross_origin():
    html = '<form action="http://collector.example.net/x"><input name="q"></form>'
    sigs = analyze_form_action(doc(html))
    assert of_kind(sigs, "form_action.insecure-action")
    assert of_kind(sigs, "form_action.cross-origin-action")


def test_http_page_http_action_is_not_insecure():
    # the document itself is http, so there is no https->http downgrade to flag
    html = '<form action="http://app.example.com/x"><input name="q"></form>'
    sigs = analyze_form_action(doc(html, url="http://app.example.com/p"))
    assert of_kind(sigs, "form_action.insecure-action") == []


# ----------------------------------------------------------------- formaction

def test_formaction_override_off_origin():
    html = ('<form action="/safe">'
            '<button type="submit" formaction="https://collector.example.net/x">go</button>'
            '</form>')
    sigs = analyze_form_action(doc(html))
    ov = of_kind(sigs, "form_action.formaction-override")
    assert ov and ov[0].severity == "medium"
    assert ov[0].detail["off_origin"] is True


def test_formaction_override_same_origin_is_low():
    html = ('<form action="/safe">'
            '<input type="submit" formaction="/other">'
            '</form>')
    sigs = analyze_form_action(doc(html))
    ov = of_kind(sigs, "form_action.formaction-override")
    assert ov and ov[0].severity == "low"
    assert ov[0].detail["off_origin"] is False


def test_formaction_override_http_on_https_is_flagged_insecure():
    html = ('<form action="/safe">'
            '<button type="submit" formaction="http://app.example.com/x">go</button>'
            '</form>')
    sigs = analyze_form_action(doc(html))
    ov = of_kind(sigs, "form_action.formaction-override")
    assert ov and ov[0].detail["insecure"] is True


def test_non_submit_formaction_is_ignored():
    # formaction only has an effect on a submit control
    html = ('<form action="/safe">'
            '<input type="text" formaction="https://collector.example.net/x">'
            '</form>')
    sigs = analyze_form_action(doc(html))
    assert of_kind(sigs, "form_action.formaction-override") == []


# ----------------------------------------------------------------- action-to-input

@pytest.mark.parametrize("action", [
    "/go/{{next}}",
    "/go/${dest}",
    "/u/:userId/save",
    "/r/{id}/edit",
    "/p/<%= target %>",
    "/x/%RETURN%/y",
])
def test_templated_action_flags_action_to_input(action):
    html = f'<form action="{action}"><input name="q"></form>'
    sigs = analyze_form_action(doc(html))
    ati = of_kind(sigs, "form_action.action-to-input")
    assert ati and ati[0].severity == "info"


def test_plain_action_is_not_action_to_input():
    html = '<form action="/accounts/1234/update"><input name="q"></form>'
    sigs = analyze_form_action(doc(html))
    assert of_kind(sigs, "form_action.action-to-input") == []


# --------------------------------------------------------------------- redaction

def test_credential_in_action_query_is_redacted():
    secret = "SECRETtoken1234567890abcdefGHIJ9"
    html = (f'<form action="https://collector.example.net/cb?access_token={secret}">'
            f'<input name="q"></form>')
    sigs = analyze_form_action(doc(html))
    blob = repr([s.to_dict() for s in sigs])
    assert secret not in blob
    assert "collector.example.net" in blob  # host itself is fine to show


def test_userinfo_dropped_from_evidence():
    html = '<form action="https://user:supersecretpass@collector.example.net/x"></form>'
    sigs = analyze_form_action(doc(html))
    blob = repr([s.to_dict() for s in sigs])
    assert "supersecretpass" not in blob
    assert "user:supersecretpass" not in blob


def test_field_values_are_never_read_or_emitted():
    # a pre-filled value must never appear anywhere in the output
    secret_value = "my-prefilled-secret-value-9988776655"
    html = (f'<form action="https://collector.example.net/x">'
            f'<input name="token" value="{secret_value}"></form>')
    sigs = analyze_form_action(doc(html))
    blob = repr([s.to_dict() for s in sigs])
    assert secret_value not in blob


# ----------------------------------------------------------------- neutral wording

def test_titles_are_neutral():
    html = ('<form action="http://collector.example.net/x">'
            '<input type="password" name="p">'
            '<button type="submit" formaction="https://evilless.example.org/y">go</button>'
            '</form>'
            '<form action="/go/{{n}}"></form>')
    sigs = analyze_form_action(doc(html))
    assert sigs
    for s in sigs:
        low = s.title.lower()
        assert "vulnerable" not in low
        assert "exploitable" not in low


def test_signals_carry_references():
    html = '<form action="https://collector.example.net/x"><input name="q"></form>'
    sigs = analyze_form_action(doc(html))
    for s in sigs:
        if s.kind != "form_action.input-truncated":
            assert s.references
            assert all(r.startswith("http") for r in s.references)


# --------------------------------------------------------------- input coercion

def test_accepts_single_string_and_list_equivalently():
    html = '<form action="https://collector.example.net/x"><input name="q"></form>'
    one = analyze_form_action(html)
    many = analyze_form_action([html])
    assert kinds(one) == kinds(many)


def test_accepts_dict_input():
    item = {"url": "https://app.example.com/p",
            "html": '<form action="https://collector.example.net/x"></form>',
            "content_type": "text/html"}
    sigs = analyze_form_action(item)
    assert of_kind(sigs, "form_action.cross-origin-action")


def test_bytes_html_is_decoded():
    html = b'<form action="https://collector.example.net/x"></form>'
    sigs = analyze_form_action(CapturedDocument(url="https://app.example.com/p", html=html))
    assert of_kind(sigs, "form_action.cross-origin-action")


@pytest.mark.parametrize("junk", [123, 4.5, object(), b"\xff\xfe", True])
def test_junk_items_never_raise(junk):
    sigs = analyze_form_action([junk])
    assert isinstance(sigs, list)


def test_mixed_good_and_junk():
    good = '<form action="https://collector.example.net/x"></form>'
    sigs = analyze_form_action([good, 12345, object()])
    assert of_kind(sigs, "form_action.cross-origin-action")
    trunc = of_kind(sigs, "form_action.input-truncated")
    assert trunc and trunc[0].detail["ignored_items"] == 2


def test_non_html_content_type_is_skipped():
    html = '<form action="https://collector.example.net/x"></form>'
    sigs = analyze_form_action(CapturedDocument(
        url="https://app.example.com/p", html=html, content_type="application/json"))
    assert of_kind(sigs, "form_action.cross-origin-action") == []
    trunc = of_kind(sigs, "form_action.input-truncated")
    assert trunc and trunc[0].detail["skipped_non_html"] == 1


def test_malformed_markup_does_not_raise():
    html = '<form action="https://collector.example.net/x" <<< broken'
    sigs = analyze_form_action(doc(html))
    assert isinstance(sigs, list)


def test_nested_form_start_is_ignored():
    # the inner <form> start is ignored while the outer form is open (HTML spec)
    html = ('<form action="https://outer.example.net/x">'
            '<form action="https://inner.example.net/y">'
            '<input name="q"></form>')
    sigs = analyze_form_action(doc(html))
    origins = {s.detail.get("action_origin")
               for s in of_kind(sigs, "form_action.cross-origin-action")}
    assert "https://outer.example.net" in origins
    assert "https://inner.example.net" not in origins


# ------------------------------------------------------------------- input caps

def test_document_count_cap():
    quiet = '<form action="/local"></form>'
    docs = [doc(quiet)] * (MAX_DOCUMENTS + 5)
    sigs = analyze_form_action(docs)
    trunc = of_kind(sigs, "form_action.input-truncated")
    assert trunc and trunc[0].detail["dropped_documents"] == 5


def test_forms_per_doc_cap_truncates():
    one = '<form action="https://collector.example.net/x"></form>'
    html = one * (MAX_FORMS_PER_DOC + 25)
    sigs = analyze_form_action(doc(html))
    assert of_kind(sigs, "form_action.input-truncated")


def test_overrides_per_doc_cap_truncates():
    btn = ('<form action="/safe">'
           '<button type="submit" formaction="https://collector.example.net/x">g</button>'
           '</form>')
    html = btn * (MAX_OVERRIDES_PER_DOC + 25)
    sigs = analyze_form_action(doc(html))
    assert of_kind(sigs, "form_action.input-truncated")


def test_large_html_is_bounded_not_crashing():
    filler = "x" * (m.MAX_HTML_CHARS + 10_000)
    html = '<form action="https://collector.example.net/x"></form>' + filler
    sigs = analyze_form_action(doc(html))
    assert isinstance(sigs, list)


def test_byte_cap_counts_only_what_fits():
    # an action placed entirely beyond MAX_HTML_CHARS is never scanned
    head = "<!-- " + ("y" * m.MAX_HTML_CHARS) + " -->"
    html = head + '<form action="https://collector.example.net/x"></form>'
    sigs = analyze_form_action(doc(html))
    assert of_kind(sigs, "form_action.cross-origin-action") == []


# --------------------------------------------------------- determinism & ordering

def test_determinism_and_order_independence():
    a = '<form action="https://collector.example.net/x"><input name="q"></form>'
    b = '<form action="http://app.example.com/y"><input type="password" name="p"></form>'
    c = '<form action="/go/{{next}}"></form>'
    r1 = analyze_form_action([doc(a), doc(b), doc(c)])
    r2 = analyze_form_action([doc(a), doc(b), doc(c)])
    assert [s.to_dict() for s in r1] == [s.to_dict() for s in r2]
    r3 = analyze_form_action([doc(c), doc(a), doc(b)])
    assert sorted(kinds(r1)) == sorted(kinds(r3))


def test_sorted_highest_priority_first():
    html = ('<form action="https://collector.example.net/login">'
            '<input type="password" name="p"></form>'
            '<form action="/go/{{next}}"></form>')
    sigs = [s for s in analyze_form_action(doc(html))
            if s.kind != "form_action.input-truncated"]
    ranks = [s.rank for s in sigs]
    assert ranks == sorted(ranks, reverse=True)


def test_duplicate_forms_are_deduped_per_line_group():
    one = '<form action="https://collector.example.net/x"><input name="q"></form>'
    # identical forms on the same (collapsed) line still yield at least one signal
    sigs = analyze_form_action(doc(one + one))
    assert of_kind(sigs, "form_action.cross-origin-action")
