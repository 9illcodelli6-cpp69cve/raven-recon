"""Mixed-content review map: http subresources on https pages, caps, neutrality.

Every signal is a REVIEW PRIORITY, never a verdict: these tests check that the
analyzer flags the researcher's own captured HTML (http:// scripts/styles/
iframes/forms treated as active, http:// media treated as passive, and
protocol-relative references) ONLY when the document itself is https, without
inventing any payload, that it stays quiet on clean https-only input and on
non-https documents, bounds hostile input, survives junk, is deterministic and
order-independent, never uses charged wording, and never leaks a credential.
"""
import json
import pathlib

import pytest

from raven.analyzers import mixed_content
from raven.analyzers.base import Signal
from raven.analyzers.mixed_content import (
    ANALYZER,
    KINDS,
    MAX_DOCUMENTS,
    MAX_HTML_CHARS,
    MAX_RESOURCES_PER_DOC,
    MAX_SIGNALS,
    CapturedDocument,
    analyze_mixed_content,
)

HTTPS_PAGE = "https://app.example.com/dashboard"
HTTP_PAGE = "http://app.example.com/dashboard"


def doc(html, url=HTTPS_PAGE, content_type="text/html"):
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
    assert mixed_content.ANALYZER == "mixed_content"
    assert ANALYZER == "mixed_content"
    # Every emitted kind is namespaced and declared, and distinct from the two
    # sibling analyzers it must not duplicate.
    assert all(k.startswith("mixed_content.") for k in KINDS)
    assert KINDS == (
        "mixed_content.active",
        "mixed_content.passive",
        "mixed_content.protocol-relative",
        "mixed_content.input-truncated",
    )
    assert "CapturedDocument" in mixed_content.__all__
    assert "analyze_mixed_content" in mixed_content.__all__


def test_captured_document_fields_reused():
    # The exact dataclass shape shared with resource_integrity / iframe_embed.
    import dataclasses

    fields = [f.name for f in dataclasses.fields(CapturedDocument)]
    assert fields == ["url", "html", "content_type"]
    d = CapturedDocument(url="u", html="h", content_type="c")
    assert (d.url, d.html, d.content_type) == ("u", "h", "c")
    with pytest.raises(dataclasses.FrozenInstanceError):
        d.url = "x"  # type: ignore[misc]


def test_golden_rule_docstring():
    assert "signals are review priorities, never verdicts" in \
        mixed_content.__doc__.lower()


# ------------------------------------------------------------ happy paths

def test_active_http_script_on_https_page():
    sigs = analyze_mixed_content(
        doc('<script src="http://cdn.insecure.test/a.js"></script>'))
    s = one(sigs, "active")
    assert s.severity == "medium"
    assert s.detail["kind"] == "script"
    assert s.detail["priority"] == "active"
    assert s.detail["resource_scheme"] == "http"
    assert s.detail["protocol_relative"] is False
    # Evidence quotes the clipped offending tag AND the document url.
    assert '<script src="http://cdn.insecure.test/a.js">' in s.evidence
    assert "app.example.com" in s.evidence
    assert "app.example.com" in s.location


@pytest.mark.parametrize("html,word", [
    ('<link rel="stylesheet" href="http://cdn.insecure.test/x.css">', "stylesheet"),
    ('<iframe src="http://widgets.insecure.test/w"></iframe>', "iframe"),
    ('<form action="http://api.insecure.test/submit"></form>', "form action"),
])
def test_active_kinds_are_medium(html, word):
    s = one(analyze_mixed_content(doc(html)), "active")
    assert s.severity == "medium"
    assert word in s.title


def test_link_without_stylesheet_rel_is_not_flagged():
    # A non-stylesheet link http href is out of this module's narrow scope.
    sigs = analyze_mixed_content(
        doc('<link rel="preconnect" href="http://cdn.insecure.test">'))
    assert sigs == []


def test_passive_http_img_on_https_page():
    s = one(analyze_mixed_content(
        doc('<img src="http://images.insecure.test/p.png">')), "passive")
    assert s.severity == "low"
    assert s.detail["kind"] == "img"
    assert s.detail["priority"] == "passive"
    assert s.detail["resource_scheme"] == "http"


@pytest.mark.parametrize("tag", ["audio", "video", "source"])
def test_passive_media_elements(tag):
    s = one(analyze_mixed_content(
        doc(f'<{tag} src="http://media.insecure.test/m">')), "passive")
    assert s.severity == "low"
    assert s.detail["tag"] == tag


def test_protocol_relative_subresource_note():
    s = one(analyze_mixed_content(
        doc('<script src="//cdn.ambiguous.test/a.js"></script>')),
        "protocol-relative")
    assert s.severity == "info"
    assert s.detail["protocol_relative"] is True
    assert s.detail["resource_scheme"] == ""


def test_mixed_scheme_document_full_sweep():
    html = (
        '<script src="http://a.test/a.js"></script>'
        '<img src="http://a.test/p.png">'
        '<script src="//a.test/pr.js"></script>'
        '<script src="https://a.test/safe.js"></script>'
        '<img src="/local/rel.png">'
        '<img src="data:image/png;base64,AAAA">'
    )
    sigs = analyze_mixed_content(doc(html))
    ks = kinds(sigs)
    assert "mixed_content.active" in ks
    assert "mixed_content.passive" in ks
    assert "mixed_content.protocol-relative" in ks
    # https, relative and data: references are not mixed content.
    assert len(sigs) == 3


# ------------------------------------------------------------ not applicable / clean

def test_https_page_all_https_yields_nothing():
    html = (
        '<script src="https://cdn.ok.test/a.js"></script>'
        '<link rel="stylesheet" href="https://cdn.ok.test/x.css">'
        '<img src="https://img.ok.test/p.png">'
        '<img src="/relative/p.png">'
    )
    assert analyze_mixed_content(doc(html)) == []


def test_http_document_is_not_applicable():
    # An http page is not mixed content at all -> zero signals, no input notice.
    html = '<script src="http://cdn.insecure.test/a.js"></script>'
    assert analyze_mixed_content(doc(html, url=HTTP_PAGE)) == []


def test_document_without_url_yields_nothing():
    html = '<script src="http://cdn.insecure.test/a.js"></script>'
    assert analyze_mixed_content(CapturedDocument(url=None, html=html)) == []


def test_empty_list():
    assert analyze_mixed_content([]) == []


def test_none_input():
    assert analyze_mixed_content(None) == []


# ------------------------------------------------------------ input coercion / junk

def test_raw_string_defaults_to_no_url_so_nothing():
    # A bare string has no URL, so it is not an https document -> nothing.
    assert analyze_mixed_content('<script src="http://x.test/a.js"></script>') == []


def test_dict_input_coerced():
    s = one(analyze_mixed_content(
        {"url": HTTPS_PAGE, "html": '<script src="http://x.test/a.js"></script>',
         "content_type": "text/html"}), "active")
    assert s.detail["kind"] == "script"


def test_non_html_content_type_skipped():
    sigs = analyze_mixed_content(
        doc('<script src="http://x.test/a.js"></script>', content_type="application/json"))
    assert kinds(sigs) == ["mixed_content.input-truncated"]


def test_unusable_item_ignored_with_notice():
    sigs = analyze_mixed_content([12345, 67.8])
    assert kinds(sigs) == ["mixed_content.input-truncated"]
    s = one(sigs, "input-truncated")
    assert s.detail["ignored_items"] == 2


@pytest.mark.parametrize("junk", [
    "<<<<>>>>",
    '<script src=',
    '<iframe src="http://x.test/a" ',
    '<img src="http://x.test/a.png" onerror=',
    '<!-- <script src="http://x.test/a.js"> -->',  # scanned as written, never executed
    "<script\x00src='http://x.test/a.js'>",
    "plain text with no tags at all",
    "<script src='http://x.test/a.js'><",
])
def test_junk_markup_never_crashes(junk):
    out = analyze_mixed_content(doc(junk))
    assert isinstance(out, list)
    for s in out:
        assert isinstance(s, Signal)


def test_bytes_html_is_handled():
    html = b'<script src="http://x.test/a.js"></script>'
    s = one(analyze_mixed_content(doc(html)), "active")
    assert s.detail["kind"] == "script"


# ------------------------------------------------------------ caps / bounding

def test_oversized_html_is_bounded():
    # A tag before the byte cap is scanned; one pushed past the cap is dropped.
    html = ('<script src="http://early.test/a.js"></script>'
            + "p" * (MAX_HTML_CHARS)
            + '<script src="http://late.test/b.js"></script>')
    sigs = analyze_mixed_content(doc(html))
    dumped = dump(sigs)
    assert "early.test" in dumped
    assert "late.test" not in dumped


def test_resources_per_document_cap():
    html = '<img src="http://x.test/p.png">' * (MAX_RESOURCES_PER_DOC + 50)
    sigs = analyze_mixed_content(doc(html))
    passive = by_kind(sigs, "passive")
    assert len(passive) <= MAX_RESOURCES_PER_DOC
    s = one(sigs, "input-truncated")
    assert s.detail["cap_reached"] is True


def test_documents_cap():
    good = doc('<script src="http://x.test/a.js"></script>')
    docs = [good] * (MAX_DOCUMENTS + 5)
    sigs = analyze_mixed_content(docs)
    s = one(sigs, "input-truncated")
    assert s.detail["dropped_documents"] == 5


# ------------------------------------------------------------ determinism / order

def test_determinism_repeated_runs():
    html = (
        '<script src="http://a.test/a.js"></script>'
        '<img src="http://b.test/p.png">'
        '<iframe src="//c.test/w"></iframe>'
    )
    first = dump(analyze_mixed_content(doc(html)))
    second = dump(analyze_mixed_content(doc(html)))
    assert first == second


def test_order_independent_across_documents():
    d1 = doc('<script src="http://a.test/a.js"></script>', url="https://one.test/")
    d2 = doc('<img src="http://b.test/p.png">', url="https://two.test/")
    forward = dump(analyze_mixed_content([d1, d2]))
    backward = dump(analyze_mixed_content([d2, d1]))
    assert forward == backward


def test_sorted_highest_priority_first():
    html = (
        '<img src="http://b.test/p.png">'            # passive / low
        '<script src="http://a.test/a.js"></script>'  # active / medium
    )
    sigs = analyze_mixed_content(doc(html))
    assert sigs[0].kind == "mixed_content.active"


# ------------------------------------------------------------ neutral wording

def test_no_charged_wording_anywhere():
    html = (
        '<script src="http://a.test/a.js"></script>'
        '<img src="http://b.test/p.png">'
        '<iframe src="//c.test/w"></iframe>'
        '<form action="http://d.test/submit"></form>'
    )
    sigs = analyze_mixed_content([doc(html)] * (MAX_DOCUMENTS + 2))
    blob = dump(sigs).lower()
    for banned in ("vulnerable", "exploit", "verdict"):
        assert banned not in blob
    for s in sigs:
        assert "vulnerable" not in s.title.lower()
        assert "exploitable" not in s.title.lower()
        assert "review" in s.title.lower()


def test_review_only_language_in_detail():
    s = one(analyze_mixed_content(
        doc('<script src="http://a.test/a.js"></script>')), "active")
    joined = " ".join(strings(s.detail)).lower()
    assert "review" in joined
    assert "not an established finding" in joined


# ------------------------------------------------------------ redaction

def test_credential_in_query_is_redacted():
    token = "ab" + "9" * 30 + "Zced"
    html = f'<script src="http://cdn.test/a.js?access_token={token}"></script>'
    sigs = analyze_mixed_content(doc(html))
    blob = dump(sigs)
    assert token not in blob
    assert "cdn.test" in blob  # the shape is still reviewable


def test_userinfo_stripped_from_evidence():
    html = '<img src="http://user:s3cr3tpasswordvalue@img.test/p.png">'
    sigs = analyze_mixed_content(doc(html))
    blob = dump(sigs)
    assert "s3cr3tpasswordvalue" not in blob


# ------------------------------------------------------------ offline / banned imports

def test_no_banned_imports_or_sinks():
    src = pathlib.Path(mixed_content.__file__).read_text(encoding="utf-8")
    # re.compile is the only legitimate "compile(" use; strip it before checking.
    scrubbed = src.replace("re.compile", "")
    banned = [
        "import os", "import sys", "subprocess", "import socket", "socket.",
        "urllib.request", "import requests", "httpx", "import pickle", "pickle.",
        "import marshal", "import xml", "xml.", "ElementTree", "etree",
        "eval(", "exec(", "compile(", "__import__", "open(", "Popen", "os.system",
    ]
    for token in banned:
        assert token not in scrubbed, f"banned token present: {token!r}"
    # Only the permitted dependencies are imported.
    assert "from raven.analyzers.base import" in src
    assert "from urllib.parse import" in src
    assert "html.parser" not in src  # regex-only, no HTML/XML parser


def test_signals_are_signal_objects_with_references():
    sigs = analyze_mixed_content(
        doc('<script src="http://a.test/a.js"></script>'))
    for s in sigs:
        assert isinstance(s, Signal)
        assert s.references
        assert s.to_dict()["analyzer"] == "mixed_content"
