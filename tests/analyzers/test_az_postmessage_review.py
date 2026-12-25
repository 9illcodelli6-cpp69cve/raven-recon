"""Tests for the passive postMessage review map.

All code here is benign captured-shape HTML/JS (example.* hosts); nothing in this
file builds an attack payload, a message, an origin string, or any JavaScript the
module is meant to rewrite. The module only reads shape.
"""
from __future__ import annotations

import pytest

import raven.analyzers.postmessage_review as m
from raven.analyzers.postmessage_review import (
    ANALYZER,
    CapturedDocument,
    KINDS,
    MAX_DOCUMENTS,
    MAX_LISTENERS_PER_DOC,
    MAX_SENDS_PER_DOC,
    analyze_postmessage_review,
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
    assert ANALYZER == "postmessage_review"
    assert KINDS[-1] == "postmessage_review.input-truncated"
    for k in KINDS:
        assert k.startswith("postmessage_review.")
    emitted = {
        "postmessage_review.listener-no-origin-check",
        "postmessage_review.wildcard-target-origin",
        "postmessage_review.listener-present",
        "postmessage_review.input-truncated",
    }
    assert emitted == set(KINDS)


def test_analyze_name_and_empty_count():
    # the verify line checks len(analyze_postmessage_review([])) == 0
    assert analyze_postmessage_review([]) == []
    assert analyze_postmessage_review(None) == []
    assert analyze_postmessage_review("") == []


# ------------------------------------------------------------------- listeners

def test_listener_no_origin_check_inline_function():
    html = ('<script>window.addEventListener("message", '
            'function(e){ render(e.data); });</script>')
    sigs = analyze_postmessage_review(doc(html))
    hit = of_kind(sigs, "postmessage_review.listener-no-origin-check")
    assert hit
    assert hit[0].severity == "medium"
    assert hit[0].detail["handler_form"] == "function"
    assert hit[0].detail["handler_resolved"] is True
    assert hit[0].detail["origin_check_seen"] is False


def test_listener_arrow_no_origin_check():
    html = '<script>addEventListener("message", (e) => { use(e.data); });</script>'
    sigs = analyze_postmessage_review(doc(html))
    hit = of_kind(sigs, "postmessage_review.listener-no-origin-check")
    assert hit and hit[0].detail["handler_form"] == "arrow"


def test_onmessage_assignment_no_origin_check():
    html = "<script>window.onmessage = function(e){ handle(e.data); };</script>"
    sigs = analyze_postmessage_review(doc(html))
    hit = of_kind(sigs, "postmessage_review.listener-no-origin-check")
    assert hit and hit[0].detail["handler_form"] == "function"


@pytest.mark.parametrize("body", [
    'if (e.origin !== "https://app.example.com") return; use(e.data);',
    'if (event.origin === self.location.origin) { use(event.data); }',
    'if (ALLOWED.includes(e.origin)) { use(e.data); }',
    'if (e.origin.indexOf("example.com") !== -1) { use(e.data); }',
])
def test_listener_with_origin_check_is_info(body):
    html = f'<script>window.addEventListener("message", function(e){{ {body} }});</script>'
    sigs = analyze_postmessage_review(doc(html))
    assert of_kind(sigs, "postmessage_review.listener-no-origin-check") == []
    present = of_kind(sigs, "postmessage_review.listener-present")
    assert present and present[0].severity == "info"
    assert present[0].detail["origin_check_seen"] is True


def test_bare_reference_handler_is_unresolved_info():
    html = '<script>window.addEventListener("message", onMsg);</script>'
    sigs = analyze_postmessage_review(doc(html))
    assert of_kind(sigs, "postmessage_review.listener-no-origin-check") == []
    present = of_kind(sigs, "postmessage_review.listener-present")
    assert present
    assert present[0].detail["handler_resolved"] is False
    assert present[0].severity == "info"


def test_onmessage_attribute_string_handler():
    html = '<body onmessage="doThing(event.data)"></body>'
    sigs = analyze_postmessage_review(doc(html))
    hit = of_kind(sigs, "postmessage_review.listener-no-origin-check")
    assert hit and hit[0].detail["handler_form"] == "string"


def test_attach_event_ie_form():
    html = '<script>window.attachEvent("onmessage", function(e){ use(e.data); });</script>'
    sigs = analyze_postmessage_review(doc(html))
    assert of_kind(sigs, "postmessage_review.listener-no-origin-check")


def test_remove_event_listener_is_not_a_listener():
    html = '<script>window.removeEventListener("message", onMsg);</script>'
    sigs = analyze_postmessage_review(doc(html))
    assert sigs == []


def test_onmessage_comparison_is_not_a_listener():
    html = "<script>if (handler.onmessage === other.onmessage) {}</script>"
    sigs = analyze_postmessage_review(doc(html))
    assert of_kind(sigs, "postmessage_review.listener-no-origin-check") == []
    assert of_kind(sigs, "postmessage_review.listener-present") == []


def test_non_message_listener_is_quiet():
    html = '<script>window.addEventListener("click", function(e){ use(e); });</script>'
    sigs = analyze_postmessage_review(doc(html))
    assert sigs == []


# ------------------------------------------------------------------- wildcard sends

def test_wildcard_target_origin_send():
    html = '<script>frame.contentWindow.postMessage(payload, "*");</script>'
    sigs = analyze_postmessage_review(doc(html))
    hit = of_kind(sigs, "postmessage_review.wildcard-target-origin")
    assert hit and hit[0].severity == "low"
    assert hit[0].detail["target_origin"] == "*"


def test_wildcard_with_nested_call_in_first_arg():
    html = '<script>w.postMessage(JSON.stringify(payload), "*");</script>'
    sigs = analyze_postmessage_review(doc(html))
    assert of_kind(sigs, "postmessage_review.wildcard-target-origin")


@pytest.mark.parametrize("call", [
    'w.postMessage(data, "https://app.example.com")',
    "w.postMessage(data, origin)",
    "worker.postMessage(data)",
])
def test_non_wildcard_send_is_quiet(call):
    html = f"<script>{call};</script>"
    sigs = analyze_postmessage_review(doc(html))
    assert of_kind(sigs, "postmessage_review.wildcard-target-origin") == []


def test_clean_input_has_no_signals():
    html = "<script>var x = 1; doStuff(); function f(){ return 2; }</script>"
    sigs = analyze_postmessage_review(doc(html))
    assert sigs == []


# ------------------------------------------------------------------- content type

def test_javascript_content_type_is_scanned():
    js = 'window.addEventListener("message", function(e){ use(e.data); });'
    sigs = analyze_postmessage_review(
        CapturedDocument(url="https://app.example.com/app.js", html=js,
                         content_type="application/javascript"))
    assert of_kind(sigs, "postmessage_review.listener-no-origin-check")


def test_binary_content_type_is_skipped():
    html = '<script>window.addEventListener("message", function(e){ use(e.data); });</script>'
    sigs = analyze_postmessage_review(
        CapturedDocument(url="https://app.example.com/i.png", html=html,
                         content_type="image/png"))
    assert of_kind(sigs, "postmessage_review.listener-no-origin-check") == []
    trunc = of_kind(sigs, "postmessage_review.input-truncated")
    assert trunc and trunc[0].detail["skipped_non_scannable"] == 1


# ------------------------------------------------------------------- neutral wording

def test_titles_are_neutral():
    html = ('<script>window.addEventListener("message", function(e){ use(e.data); });'
            'w.postMessage(data, "*");</script>')
    sigs = analyze_postmessage_review(doc(html))
    assert sigs
    for s in sigs:
        low = s.title.lower()
        assert "vulnerable" not in low
        assert "exploitable" not in low


def test_signals_carry_references():
    html = '<script>window.addEventListener("message", function(e){ use(e.data); });</script>'
    sigs = analyze_postmessage_review(doc(html))
    for s in sigs:
        if s.kind != "postmessage_review.input-truncated":
            assert s.references
            assert all(r.startswith("http") for r in s.references)


# --------------------------------------------------------------------- redaction

def test_credential_in_wildcard_send_is_redacted():
    secret = "SECRETtoken1234567890abcdefGHIJ9"
    html = f'<script>w.postMessage({{access_token:"{secret}"}}, "*");</script>'
    sigs = analyze_postmessage_review(doc(html))
    blob = repr([s.to_dict() for s in sigs])
    assert secret not in blob


def test_credential_in_handler_is_redacted():
    secret = "SECRETtoken1234567890abcdefGHIJ"
    html = (f'<script>window.addEventListener("message", function(e){{ '
            f'var k = "{secret}"; use(e.data); }});</script>')
    sigs = analyze_postmessage_review(doc(html))
    blob = repr([s.to_dict() for s in sigs])
    assert secret not in blob


# --------------------------------------------------------------- input coercion

def test_single_string_and_list_equivalent():
    html = '<script>window.addEventListener("message", function(e){ use(e.data); });</script>'
    one = analyze_postmessage_review(html)
    many = analyze_postmessage_review([html])
    assert kinds(one) == kinds(many)


def test_accepts_dict_input():
    item = {"url": "https://app.example.com/p",
            "html": '<script>window.addEventListener("message", '
                    'function(e){ use(e.data); });</script>',
            "content_type": "text/html"}
    sigs = analyze_postmessage_review(item)
    assert of_kind(sigs, "postmessage_review.listener-no-origin-check")


def test_bytes_html_is_decoded():
    html = b'<script>window.addEventListener("message", function(e){ use(e.data); });</script>'
    sigs = analyze_postmessage_review(CapturedDocument(url="https://app.example.com/p", html=html))
    assert of_kind(sigs, "postmessage_review.listener-no-origin-check")


@pytest.mark.parametrize("junk", [123, 4.5, object(), b"\xff\xfe", True])
def test_junk_items_never_raise(junk):
    sigs = analyze_postmessage_review([junk])
    assert isinstance(sigs, list)


def test_mixed_good_and_junk():
    good = '<script>window.addEventListener("message", function(e){ use(e.data); });</script>'
    sigs = analyze_postmessage_review([good, 12345, object()])
    assert of_kind(sigs, "postmessage_review.listener-no-origin-check")
    trunc = of_kind(sigs, "postmessage_review.input-truncated")
    assert trunc and trunc[0].detail["ignored_items"] == 2


def test_malformed_markup_does_not_raise():
    html = '<script>window.addEventListener("message", function(e){ <<< broken'
    sigs = analyze_postmessage_review(doc(html))
    assert isinstance(sigs, list)


# ------------------------------------------------------------------- input caps

def test_document_count_cap():
    quiet = "<script>var x = 1;</script>"
    docs = [doc(quiet)] * (MAX_DOCUMENTS + 5)
    sigs = analyze_postmessage_review(docs)
    trunc = of_kind(sigs, "postmessage_review.input-truncated")
    assert trunc and trunc[0].detail["dropped_documents"] == 5


def test_listeners_per_doc_cap_truncates():
    one = 'window.addEventListener("message", function(e){ use(e.data); });'
    html = "<script>" + (one * (MAX_LISTENERS_PER_DOC + 30)) + "</script>"
    sigs = analyze_postmessage_review(doc(html))
    assert of_kind(sigs, "postmessage_review.input-truncated")


def test_sends_per_doc_cap_truncates():
    one = 'w.postMessage(d, "*");'
    html = "<script>" + (one * (MAX_SENDS_PER_DOC + 30)) + "</script>"
    sigs = analyze_postmessage_review(doc(html))
    assert of_kind(sigs, "postmessage_review.input-truncated")


def test_large_html_is_bounded_not_crashing():
    filler = "x" * (m.MAX_HTML_CHARS + 5_000)
    html = ('<script>window.addEventListener("message", function(e){ use(e.data); });'
            '</script>' + filler)
    sigs = analyze_postmessage_review(doc(html))
    assert isinstance(sigs, list)


# --------------------------------------------------------- determinism & ordering

def test_determinism_and_order_independence():
    a = '<script>window.addEventListener("message", function(e){ use(e.data); });</script>'
    b = '<script>w.postMessage(payload, "*");</script>'
    c = ('<script>window.addEventListener("message", '
         'function(e){ if (e.origin === x) use(e.data); });</script>')
    r1 = analyze_postmessage_review([doc(a), doc(b), doc(c)])
    r2 = analyze_postmessage_review([doc(a), doc(b), doc(c)])
    assert [s.to_dict() for s in r1] == [s.to_dict() for s in r2]
    r3 = analyze_postmessage_review([doc(c), doc(b), doc(a)])
    assert sorted(kinds(r1)) == sorted(kinds(r3))


def test_sorted_highest_priority_first():
    html = ('<script>window.addEventListener("message", function(e){ use(e.data); });'
            'w.postMessage(payload, "*");'
            'window.addEventListener("message", onMsg);</script>')
    sigs = [s for s in analyze_postmessage_review(doc(html))
            if s.kind != "postmessage_review.input-truncated"]
    ranks = [s.rank for s in sigs]
    assert ranks == sorted(ranks, reverse=True)
    # all three non-truncation kinds present
    present = set(kinds(sigs))
    assert "postmessage_review.listener-no-origin-check" in present
    assert "postmessage_review.wildcard-target-origin" in present
    assert "postmessage_review.listener-present" in present
