"""Subresource-trust review map: SRI gaps, mixed content, offsite hosts, caps.

Every signal is a REVIEW PRIORITY, never a verdict: these tests check that the
analyzer flags the researcher's own captured HTML (cross-origin scripts without
SRI, http subresources on https pages, third-party hosts) without inventing any
payload, that it stays quiet on clean same-origin input, bounds hostile input,
survives junk, is order-independent, and never leaks a credential.
"""
import json

import pytest

from raven.analyzers import resource_integrity
from raven.analyzers.base import Signal
from raven.analyzers.resource_integrity import (
    ANALYZER,
    KINDS,
    MAX_DOCUMENTS,
    MAX_RESOURCES_PER_DOC,
    MAX_SIGNALS,
    CapturedDocument,
    analyze_resource_integrity,
)

PAGE = "https://app.example.com/dashboard"
CDN = "https://cdn.partner.io"
# Fake secrets assembled from pieces so no credential-shaped literal exists here.
SECRET = "S3cr" + "etTokenValue" + "9" * 12
FAKE_JWT = "ey" + "J" + "a" * 20 + "." + "b" * 24 + "." + "c" * 24


def doc(html, url=PAGE, content_type="text/html"):
    return CapturedDocument(url=url, html=html, content_type=content_type)


def kinds(signals):
    return [s.kind for s in signals]


def by_kind(signals, kind):
    full = kind if kind.startswith(ANALYZER) else f"{ANALYZER}.{kind}"
    found = [s for s in signals if s.kind == full]
    assert found, f"{full} not in {kinds(signals)}"
    return found


def one(signals, kind):
    return by_kind(signals, kind)[0]


def dump(signals):
    return json.dumps([s.to_dict() for s in signals], sort_keys=True)


def strings(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for key, item in value.items():
            yield from strings(key)
            yield from strings(item)
    elif isinstance(value, (list, tuple)):
        for item in value:
            yield from strings(item)


# ------------------------------------------------------------ module contract

def test_module_constants():
    assert resource_integrity.ANALYZER == "resource_integrity"
    assert KINDS[0].startswith("resource_integrity.")
    assert "resource_integrity.input-truncated" in KINDS
    # Every kind the function can emit is declared.
    assert f"{ANALYZER}.sri-missing" in KINDS
    assert f"{ANALYZER}.mixed-content" in KINDS
    assert f"{ANALYZER}.offsite-resource" in KINDS
    assert f"{ANALYZER}.sri-no-crossorigin" in KINDS


def test_empty_and_none_input():
    assert analyze_resource_integrity(None) == []
    assert analyze_resource_integrity([]) == []
    assert analyze_resource_integrity(doc("")) == []


def test_captured_document_is_frozen():
    d = CapturedDocument(url=PAGE, html="<html></html>", content_type="text/html")
    with pytest.raises(Exception):
        d.url = "x"  # type: ignore[misc]


# --------------------------------------------------------------- SRI missing

def test_cross_origin_script_without_sri_is_flagged():
    sig = one(analyze_resource_integrity(
        doc(f'<script src="{CDN}/lib.js"></script>')), "sri-missing")
    assert sig.severity == "medium"
    assert sig.detail["kind"] == "script"
    assert sig.detail["relation"] == "cross-origin"
    assert sig.detail["resource_host"] == "cdn.partner.io"
    assert sig.detail["has_integrity"] is False
    assert "cdn.partner.io" in sig.evidence
    assert sig.references  # carries an SRI reference


def test_cross_origin_stylesheet_without_sri_is_flagged():
    sig = one(analyze_resource_integrity(
        doc(f'<link rel="stylesheet" href="{CDN}/app.css">')), "sri-missing")
    assert sig.detail["kind"] == "stylesheet"
    assert sig.detail["relation"] == "cross-origin"


def test_same_origin_script_without_sri_is_quiet():
    signals = analyze_resource_integrity(doc(f'<script src="{PAGE}/static/app.js"></script>'))
    assert signals == []


def test_relative_script_is_same_origin_and_quiet():
    signals = analyze_resource_integrity(doc('<script src="/static/app.js"></script>'))
    assert signals == []


def test_cross_origin_script_with_strong_sri_is_quiet():
    html = (f'<script src="{CDN}/lib.js" integrity="sha384-abc123" '
            f'crossorigin="anonymous"></script>')
    assert analyze_resource_integrity(doc(html)) == []


def test_unknown_document_host_downgrades_sri_missing():
    # No document URL -> cross-origin cannot be established; still a (low) review item.
    sig = one(analyze_resource_integrity(
        CapturedDocument(url=None, html=f'<script src="{CDN}/lib.js"></script>')),
        "sri-missing")
    assert sig.severity == "low"
    assert sig.detail["relation"] == "unknown"


# ------------------------------------------------------------ sri-no-crossorigin

def test_integrity_without_crossorigin_is_flagged():
    html = f'<script src="{CDN}/lib.js" integrity="sha384-abc123"></script>'
    signals = analyze_resource_integrity(doc(html))
    sig = one(signals, "sri-no-crossorigin")
    assert sig.detail["has_integrity"] is True
    assert sig.detail["has_crossorigin"] is False
    # integrity present -> no sri-missing for this element
    assert not [s for s in signals if s.kind == f"{ANALYZER}.sri-missing"]


# --------------------------------------------------------------- mixed content

def test_http_script_on_https_page_is_mixed_content():
    sig = one(analyze_resource_integrity(
        doc('<script src="http://cdn.partner.io/x.js"></script>')), "mixed-content")
    assert sig.severity == "medium"
    assert sig.detail["resource_scheme"] == "http"
    assert sig.detail["document_scheme"] == "https"


def test_http_image_on_https_page_is_lower_priority_mixed_content():
    sig = one(analyze_resource_integrity(
        doc('<img src="http://img.partner.io/p.png">')), "mixed-content")
    assert sig.severity == "low"
    assert sig.detail["kind"] == "image"


def test_http_form_action_on_https_page_is_mixed_content():
    sig = one(analyze_resource_integrity(
        doc('<form action="http://api.partner.io/submit"></form>')), "mixed-content")
    assert sig.detail["kind"] == "form-action"
    assert sig.detail["attribute"] == "action"


def test_https_subresource_is_not_mixed_content():
    signals = analyze_resource_integrity(doc(f'<img src="{CDN}/p.png">'))
    assert not [s for s in signals if s.kind == f"{ANALYZER}.mixed-content"]


def test_http_document_does_not_report_mixed_content():
    signals = analyze_resource_integrity(
        doc('<script src="http://cdn.partner.io/x.js"></script>',
            url="http://app.example.com/"))
    assert not [s for s in signals if s.kind == f"{ANALYZER}.mixed-content"]


# --------------------------------------------------------------- offsite info

def test_cross_origin_image_is_offsite_info():
    sig = one(analyze_resource_integrity(doc(f'<img src="{CDN}/p.png">')), "offsite-resource")
    assert sig.severity == "info"
    assert sig.detail["kind"] == "image"
    assert sig.detail["resource_host"] == "cdn.partner.io"


def test_cross_origin_iframe_is_offsite_info():
    sig = one(analyze_resource_integrity(
        doc(f'<iframe src="{CDN}/embed"></iframe>')), "offsite-resource")
    assert sig.detail["kind"] == "iframe"


def test_same_site_image_is_quiet():
    signals = analyze_resource_integrity(doc(f'<img src="{PAGE.rsplit("/", 1)[0]}/p.png">'))
    assert signals == []


def test_scriptable_offsite_uses_sri_not_offsite():
    # A cross-origin script is reported under sri-missing, not duplicated as offsite.
    signals = analyze_resource_integrity(doc(f'<script src="{CDN}/lib.js"></script>'))
    assert [s.kind for s in signals] == [f"{ANALYZER}.sri-missing"]


# ------------------------------------------------------------ several at once

def test_mixed_and_offsite_coexist_for_an_image():
    signals = analyze_resource_integrity(
        doc('<img src="http://cdn.partner.io/p.png">'))
    found = {s.kind for s in signals}
    assert f"{ANALYZER}.mixed-content" in found
    assert f"{ANALYZER}.offsite-resource" in found


# ----------------------------------------------------------- neutral wording

def test_titles_and_output_are_neutral():
    html = (f'<script src="http://cdn.partner.io/x.js"></script>'
            f'<img src="{CDN}/p.png">'
            f'<script src="{CDN}/y.js" integrity="sha384-z"></script>')
    signals = analyze_resource_integrity(doc(html))
    assert signals
    blob = dump(signals).lower()
    for word in ("vulnerable", "exploitable", "payload", "confirmed"):
        assert word not in blob
    for sig in signals:
        assert sig.analyzer == ANALYZER
        assert sig.kind in KINDS
        assert "review" in sig.title.lower()


# ----------------------------------------------------------------- redaction

def test_credentials_in_urls_are_redacted():
    html = (
        f'<script src="https://u:{SECRET}@cdn.partner.io/a.js"></script>'
        f'<script src="https://cdn.partner.io/b.js?access_token={SECRET}"></script>'
        f'<img src="http://img.partner.io/p.png?jwt={FAKE_JWT}">'
    )
    signals = analyze_resource_integrity(doc(html))
    assert signals
    blob = dump(signals)
    assert SECRET not in blob
    assert FAKE_JWT not in blob
    # a host is still visible so the signal is useful
    assert "cdn.partner.io" in blob


def test_userinfo_password_never_appears():
    sig = one(analyze_resource_integrity(
        doc(f'<link rel="stylesheet" href="https://admin:{SECRET}@cdn.partner.io/x.css">')),
        "sri-missing")
    assert SECRET not in dump([sig])
    assert "cdn.partner.io" in sig.evidence


# --------------------------------------------------------------- input caps

def test_resource_cap_is_reported():
    html = "".join(f'<script src="{CDN}/{i}.js"></script>'
                   for i in range(MAX_RESOURCES_PER_DOC + 50))
    signals = analyze_resource_integrity(doc(html))
    trunc = one(signals, "input-truncated")
    assert trunc.severity == "info"
    assert trunc.detail["cap_reached"] is True


def test_document_cap_is_reported():
    docs = [doc(f'<script src="{CDN}/a.js"></script>')
            for _ in range(MAX_DOCUMENTS + 5)]
    signals = analyze_resource_integrity(docs)
    trunc = one(signals, "input-truncated")
    assert trunc.detail["dropped_documents"] == 5


def test_signal_cap_bounds_output():
    # Many documents, each a distinct cross-origin script -> cap on total signals.
    docs = [doc(f'<script src="https://h{i}.partner.io/a.js"></script>')
            for i in range(MAX_DOCUMENTS)]
    signals = analyze_resource_integrity(docs)
    real = [s for s in signals if s.kind != f"{ANALYZER}.input-truncated"]
    assert len(real) <= MAX_SIGNALS


def test_byte_cap_does_not_raise_on_large_input():
    html = "<!-- " + "a" * 2_500_000 + " -->" + f'<script src="{CDN}/a.js"></script>'
    signals = analyze_resource_integrity(doc(html))
    assert isinstance(signals, list)  # bounded input, no error


# ------------------------------------------------------------ junk / defensive

@pytest.mark.parametrize("junk", [
    123, 3.14, object(), b"\xff\xfe\x00bad", ["not", "a", "doc"],
])
def test_junk_items_do_not_raise(junk):
    signals = analyze_resource_integrity([junk])
    assert isinstance(signals, list)


def test_junk_item_is_counted_as_ignored():
    signals = analyze_resource_integrity([object()])
    trunc = one(signals, "input-truncated")
    assert trunc.detail["ignored_items"] == 1


def test_raw_html_string_is_accepted_as_a_document():
    sig = one(analyze_resource_integrity(f'<script src="{CDN}/a.js"></script>'), "sri-missing")
    assert sig.detail["document_url"] == "(no url)"
    assert sig.detail["relation"] == "unknown"


def test_dict_item_is_coerced():
    sig = one(analyze_resource_integrity(
        {"url": PAGE, "html": f'<script src="{CDN}/a.js"></script>',
         "content_type": "text/html"}), "sri-missing")
    assert sig.detail["relation"] == "cross-origin"


def test_bytes_html_is_decoded():
    sig = one(analyze_resource_integrity(
        doc(f'<script src="{CDN}/a.js"></script>'.encode())), "sri-missing")
    assert sig.detail["kind"] == "script"


def test_malformed_markup_does_not_raise():
    html = f'<script src="{CDN}/a.js" <<< ><iframe src=http://x.io/e '
    signals = analyze_resource_integrity(doc(html))
    assert isinstance(signals, list)


def test_non_html_content_type_is_skipped():
    signals = analyze_resource_integrity(
        CapturedDocument(url=PAGE, html=f'<script src="{CDN}/a.js"></script>',
                         content_type="application/json"))
    trunc = one(signals, "input-truncated")
    assert trunc.detail["skipped_non_html"] == 1
    assert not [s for s in signals if s.kind == f"{ANALYZER}.sri-missing"]


# --------------------------------------------------------- determinism / order

def _sample():
    return [
        doc(f'<script src="{CDN}/a.js"></script>'),
        doc('<img src="http://img.partner.io/p.png">'),
        doc(f'<iframe src="{CDN}/e"></iframe>'),
        doc(f'<script src="{CDN}/b.js" integrity="sha384-z"></script>'),
    ]


def test_determinism_repeated_runs_match():
    a = dump(analyze_resource_integrity(_sample()))
    b = dump(analyze_resource_integrity(_sample()))
    assert a == b


def test_order_independence_per_document():
    # Reordering the resources inside one document must not change the signal set.
    forward = doc(f'<script src="{CDN}/a.js"></script>'
                  '<img src="http://img.partner.io/p.png">'
                  f'<iframe src="{CDN}/e"></iframe>')
    backward = doc(f'<iframe src="{CDN}/e"></iframe>'
                   '<img src="http://img.partner.io/p.png">'
                   f'<script src="{CDN}/a.js"></script>')
    fk = sorted(kinds(analyze_resource_integrity(forward)))
    bk = sorted(kinds(analyze_resource_integrity(backward)))
    assert fk == bk


def test_signals_sorted_by_priority():
    signals = [s for s in analyze_resource_integrity(_sample())
               if s.kind != f"{ANALYZER}.input-truncated"]
    ranks = [s.rank for s in signals]
    assert ranks == sorted(ranks, reverse=True)


def test_all_signals_are_signal_instances():
    for s in analyze_resource_integrity(_sample()):
        assert isinstance(s, Signal)
        assert 0.0 <= s.confidence <= 1.0
