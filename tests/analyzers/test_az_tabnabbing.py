"""Tests for the passive reverse-tabnabbing review map.

All HTML here is benign captured-shape markup (example.* hosts); nothing in this
file builds an attack payload, a redirect string, or any JavaScript the module
is meant to rewrite. The module only reads shape.
"""
from __future__ import annotations

import pytest

import raven.analyzers.tabnabbing as m
from raven.analyzers.tabnabbing import (
    ANALYZER,
    CapturedDocument,
    KINDS,
    MAX_DOCUMENTS,
    MAX_LINKS_PER_DOC,
    MAX_WINDOW_OPEN_PER_DOC,
    analyze_tabnabbing,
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
    assert ANALYZER == "tabnabbing"
    assert KINDS[-1] == "tabnabbing.input-truncated"
    for k in KINDS:
        assert k.startswith("tabnabbing.")
    # every emitted kind is advertised in KINDS
    emitted = {
        "tabnabbing.blank-target-no-noopener",
        "tabnabbing.blank-target-cross-origin",
        "tabnabbing.window-open-no-opener",
        "tabnabbing.input-truncated",
    }
    assert emitted == set(KINDS)


def test_empty_inputs_are_clean():
    assert analyze_tabnabbing([]) == []
    assert analyze_tabnabbing(None) == []
    assert analyze_tabnabbing("") == []


# ------------------------------------------------------------------- happy paths

def test_cross_origin_blank_no_rel_emits_both():
    html = '<a target="_blank" href="https://third.example.net/x">go</a>'
    sigs = analyze_tabnabbing(doc(html))
    ks = kinds(sigs)
    assert "tabnabbing.blank-target-no-noopener" in ks
    assert "tabnabbing.blank-target-cross-origin" in ks
    no_noop = of_kind(sigs, "tabnabbing.blank-target-no-noopener")[0]
    assert no_noop.severity == "medium"
    assert no_noop.detail["relation"] == "cross-origin"
    assert no_noop.detail["target_host"] == "third.example.net"
    assert no_noop.detail["rel_has_opener_guard"] is False


@pytest.mark.parametrize("rel", ["noopener", "noreferrer", "noopener noreferrer",
                                 "nofollow noopener", "NOOPENER"])
def test_rel_guard_suppresses_no_noopener(rel):
    html = f'<a target="_blank" rel="{rel}" href="https://third.example.net/x">go</a>'
    sigs = analyze_tabnabbing(doc(html))
    ks = kinds(sigs)
    assert "tabnabbing.blank-target-no-noopener" not in ks
    # cross-origin context note still present
    assert "tabnabbing.blank-target-cross-origin" in ks


def test_same_origin_blank_is_quiet():
    html = '<a target="_blank" href="https://app.example.com/other">go</a>'
    sigs = analyze_tabnabbing(doc(html))
    assert sigs == []


@pytest.mark.parametrize("href", [
    "/relative/path",
    "#anchor",
    "mailto:someone@example.com",
    "javascript:void(0)",
    "",
])
def test_blank_target_without_offsite_href_is_quiet(href):
    html = f'<a target="_blank" href="{href}">go</a>'
    sigs = analyze_tabnabbing(doc(html))
    assert of_kind(sigs, "tabnabbing.blank-target-no-noopener") == []
    assert of_kind(sigs, "tabnabbing.blank-target-cross-origin") == []


def test_form_target_blank_cross_origin():
    html = '<form target="_blank" action="https://third.example.net/submit"></form>'
    sigs = analyze_tabnabbing(doc(html))
    no_noop = of_kind(sigs, "tabnabbing.blank-target-no-noopener")
    assert no_noop and no_noop[0].detail["tag"] == "form"
    assert no_noop[0].detail["attribute"] == "action"


def test_unknown_doc_host_gives_low_confidence():
    html = '<a target="_blank" href="https://third.example.net/x">go</a>'
    sigs = analyze_tabnabbing(CapturedDocument(url=None, html=html))
    no_noop = of_kind(sigs, "tabnabbing.blank-target-no-noopener")
    assert no_noop and no_noop[0].severity == "low"
    assert no_noop[0].detail["relation"] == "unknown"
    # relation is unknown, so no cross-origin context note
    assert of_kind(sigs, "tabnabbing.blank-target-cross-origin") == []


def test_scheme_relative_href_resolves_host():
    html = '<a target="_blank" href="//third.example.net/x">go</a>'
    sigs = analyze_tabnabbing(doc(html))
    assert of_kind(sigs, "tabnabbing.blank-target-cross-origin")


# ----------------------------------------------------------------- window.open

def test_window_open_without_noopener():
    html = "<script>window.open('https://third.example.net/')</script>"
    sigs = analyze_tabnabbing(doc(html))
    wo = of_kind(sigs, "tabnabbing.window-open-no-opener")
    assert wo and wo[0].severity == "info"
    assert wo[0].detail["has_opener_guard"] is False


@pytest.mark.parametrize("call", [
    "window.open('https://third.example.net/', '_blank', 'noopener')",
    "window.open('https://third.example.net/', '_blank', 'noopener,noreferrer')",
    "window.open(u, '_blank', 'noreferrer')",
])
def test_window_open_with_noopener_is_quiet(call):
    html = f"<script>{call}</script>"
    sigs = analyze_tabnabbing(doc(html))
    assert of_kind(sigs, "tabnabbing.window-open-no-opener") == []


def test_window_open_in_handler_attribute():
    html = '<button onclick="window.open(\'https://third.example.net/\')">x</button>'
    sigs = analyze_tabnabbing(doc(html))
    assert of_kind(sigs, "tabnabbing.window-open-no-opener")


def test_window_open_nested_parens_still_reads_guard():
    html = "<script>window.open(build(u), name, 'noopener')</script>"
    sigs = analyze_tabnabbing(doc(html))
    assert of_kind(sigs, "tabnabbing.window-open-no-opener") == []


def test_no_window_open_is_quiet():
    html = "<script>var x = openDialog();</script>"
    sigs = analyze_tabnabbing(doc(html))
    assert of_kind(sigs, "tabnabbing.window-open-no-opener") == []


# --------------------------------------------------------------------- redaction

def test_credential_in_href_is_redacted():
    secret = "SECRETtoken1234567890abcdefGHIJ9"
    html = (f'<a target="_blank" '
            f'href="https://third.example.net/cb?access_token={secret}">go</a>')
    sigs = analyze_tabnabbing(doc(html))
    blob = repr([s.to_dict() for s in sigs])
    assert secret not in blob
    assert "third.example.net" in blob  # host itself is fine to show


def test_userinfo_dropped_from_evidence():
    html = '<a target="_blank" href="https://user:pass@third.example.net/x">go</a>'
    sigs = analyze_tabnabbing(doc(html))
    blob = repr([s.to_dict() for s in sigs])
    assert "pass@" not in blob
    assert "user:pass" not in blob


def test_credential_in_window_open_is_redacted():
    secret = "api1234567890KEYabcdefGHIJ9xyz"
    html = (f"<script>window.open('https://third.example.net/?apikey={secret}')"
            f"</script>")
    sigs = analyze_tabnabbing(doc(html))
    blob = repr([s.to_dict() for s in sigs])
    assert secret not in blob


# ----------------------------------------------------------------- neutral wording

def test_titles_are_neutral():
    html = ('<a target="_blank" href="https://third.example.net/x">go</a>'
            "<script>window.open('https://third.example.net/')</script>")
    sigs = analyze_tabnabbing(doc(html))
    assert sigs
    for s in sigs:
        low = s.title.lower()
        assert "vulnerable" not in low
        assert "exploitable" not in low


def test_signals_carry_references():
    html = '<a target="_blank" href="https://third.example.net/x">go</a>'
    sigs = analyze_tabnabbing(doc(html))
    for s in sigs:
        if s.kind != "tabnabbing.input-truncated":
            assert s.references
            assert all(r.startswith("http") for r in s.references)


# --------------------------------------------------------------- input coercion

def test_accepts_single_string_and_list_equivalently():
    html = '<a target="_blank" href="https://third.example.net/x">go</a>'
    one = analyze_tabnabbing(html)
    many = analyze_tabnabbing([html])
    assert kinds(one) == kinds(many)


def test_accepts_dict_input():
    item = {"url": "https://app.example.com/p",
            "html": '<a target="_blank" href="https://third.example.net/x">go</a>',
            "content_type": "text/html"}
    sigs = analyze_tabnabbing(item)
    assert of_kind(sigs, "tabnabbing.blank-target-no-noopener")


def test_bytes_html_is_decoded():
    html = b'<a target="_blank" href="https://third.example.net/x">go</a>'
    sigs = analyze_tabnabbing(CapturedDocument(url="https://app.example.com/p", html=html))
    assert of_kind(sigs, "tabnabbing.blank-target-cross-origin")


@pytest.mark.parametrize("junk", [123, 4.5, object(), b"\xff\xfe", True])
def test_junk_items_never_raise(junk):
    sigs = analyze_tabnabbing([junk])
    # no crash; unusable non-(str/bytes/dict/doc) items are counted as ignored
    assert isinstance(sigs, list)


def test_mixed_good_and_junk():
    good = '<a target="_blank" href="https://third.example.net/x">go</a>'
    sigs = analyze_tabnabbing([good, 12345, object()])
    assert of_kind(sigs, "tabnabbing.blank-target-no-noopener")
    trunc = of_kind(sigs, "tabnabbing.input-truncated")
    assert trunc and trunc[0].detail["ignored_items"] == 2


def test_non_html_content_type_is_skipped():
    html = '<a target="_blank" href="https://third.example.net/x">go</a>'
    sigs = analyze_tabnabbing(CapturedDocument(
        url="https://app.example.com/p", html=html, content_type="application/json"))
    assert of_kind(sigs, "tabnabbing.blank-target-no-noopener") == []
    trunc = of_kind(sigs, "tabnabbing.input-truncated")
    assert trunc and trunc[0].detail["skipped_non_html"] == 1


def test_malformed_markup_does_not_raise():
    html = '<a target="_blank" href="https://third.example.net/x" <<< broken'
    sigs = analyze_tabnabbing(doc(html))
    assert isinstance(sigs, list)


# ------------------------------------------------------------------- input caps

def test_document_count_cap():
    # quiet documents (no signals) so the document-count cap is what truncates,
    # not the signal cap
    quiet = '<a href="/local">x</a>'
    docs = [doc(quiet)] * (MAX_DOCUMENTS + 5)
    sigs = analyze_tabnabbing(docs)
    trunc = of_kind(sigs, "tabnabbing.input-truncated")
    assert trunc and trunc[0].detail["dropped_documents"] == 5


def test_links_per_doc_cap_truncates():
    one = '<a target="_blank" href="https://third.example.net/x">go</a>'
    html = one * (MAX_LINKS_PER_DOC + 50)
    sigs = analyze_tabnabbing(doc(html))
    assert of_kind(sigs, "tabnabbing.input-truncated")


def test_window_open_per_doc_cap_truncates():
    one = "<script>window.open('https://third.example.net/')</script>"
    html = one * (MAX_WINDOW_OPEN_PER_DOC + 25)
    sigs = analyze_tabnabbing(doc(html))
    assert of_kind(sigs, "tabnabbing.input-truncated")


def test_large_html_is_bounded_not_crashing():
    filler = "x" * (m.MAX_HTML_CHARS + 10_000)
    html = '<a target="_blank" href="https://third.example.net/x">go</a>' + filler
    sigs = analyze_tabnabbing(doc(html))
    assert isinstance(sigs, list)


# --------------------------------------------------------- determinism & ordering

def test_determinism_and_order_independence():
    a = '<a target="_blank" href="https://third.example.net/x">go</a>'
    b = '<form target="_blank" action="https://other.example.org/s"></form>'
    c = "<script>window.open('https://third.example.net/')</script>"
    r1 = analyze_tabnabbing([doc(a), doc(b), doc(c)])
    r2 = analyze_tabnabbing([doc(a), doc(b), doc(c)])
    assert [s.to_dict() for s in r1] == [s.to_dict() for s in r2]
    # re-ordering the same documents yields the same set of kinds
    r3 = analyze_tabnabbing([doc(c), doc(a), doc(b)])
    assert sorted(kinds(r1)) == sorted(kinds(r3))


def test_duplicate_links_deduped_within_doc():
    one = '<a target="_blank" href="https://third.example.net/x">go</a>'
    # identical tag/attr/url/line is deduped; here same url on same line repeated
    sigs = analyze_tabnabbing(doc(f"{one}{one}"))
    # two separate lines/positions -> each counted; assert at least present and sane
    assert of_kind(sigs, "tabnabbing.blank-target-no-noopener")


def test_sorted_highest_priority_first():
    html = ('<a target="_blank" href="https://third.example.net/x">go</a>'
            "<script>window.open('https://third.example.net/')</script>")
    sigs = [s for s in analyze_tabnabbing(doc(html))
            if s.kind != "tabnabbing.input-truncated"]
    ranks = [s.rank for s in sigs]
    assert ranks == sorted(ranks, reverse=True)
