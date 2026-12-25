"""Embedded-frame trust review map: sandbox gaps, broad grants, off-origin src.

Every signal is a REVIEW PRIORITY, never a verdict: these tests check that the
analyzer flags the researcher's own captured HTML (off-origin iframes with no
sandbox, un-sandboxing sandbox combos, powerful capability grants, third-party
frame hosts, srcdoc with inline <script>) without inventing any payload, that it
stays quiet on clean same-origin input, bounds hostile input, survives junk, is
order-independent, and never leaks a credential.
"""
import json

import pytest

from raven.analyzers import iframe_embed
from raven.analyzers.base import Signal
from raven.analyzers.iframe_embed import (
    ANALYZER,
    KINDS,
    MAX_DOCUMENTS,
    MAX_IFRAMES_PER_DOC,
    MAX_SIGNALS,
    CapturedDocument,
    analyze_iframe_embed,
)

PAGE = "https://app.example.com/dashboard"
OTHER = "https://widgets.partner.io"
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


def none(signals, kind):
    full = kind if kind.startswith(ANALYZER) else f"{ANALYZER}.{kind}"
    assert full not in kinds(signals), f"did not expect {full} in {kinds(signals)}"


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


# --------------------------------------------------------------------- module shape

def test_module_constants():
    assert ANALYZER == "iframe_embed"
    assert analyze_iframe_embed.__name__ == "analyze_iframe_embed"
    # Every emitted kind is declared, and every declared kind is namespaced.
    for k in KINDS:
        assert k.startswith("iframe_embed.")
    assert "iframe_embed.input-truncated" in KINDS


def test_empty_and_none_and_clean():
    assert analyze_iframe_embed(None) == []
    assert analyze_iframe_embed([]) == []
    # No iframes at all -> nothing.
    assert analyze_iframe_embed(doc("<html><body><p>hi</p></body></html>")) == []


def test_all_signals_are_signal_instances_with_analyzer():
    html = f'<iframe src="{OTHER}/w"></iframe>'
    signals = analyze_iframe_embed(doc(html))
    assert signals
    for s in signals:
        assert isinstance(s, Signal)
        assert s.analyzer == ANALYZER
        assert s.kind in KINDS
        assert 0.0 <= s.confidence <= 1.0
        assert s.severity in ("info", "low", "medium", "high")


# --------------------------------------------------------------------- happy paths

def test_offorigin_no_sandbox_and_untrusted_src():
    signals = analyze_iframe_embed(doc(f'<iframe src="{OTHER}/widget"></iframe>'))
    ks = kinds(signals)
    assert "iframe_embed.no-sandbox" in ks
    assert "iframe_embed.untrusted-src" in ks
    ns = one(signals, "no-sandbox")
    assert ns.detail["relation"] == "cross-origin"
    assert ns.detail["sandbox_present"] is False
    assert ns.detail["resource_host"] == "widgets.partner.io"
    assert ns.detail["document_host"] == "app.example.com"


def test_same_origin_frame_is_quiet():
    # Same-origin src: no off-origin signals at all.
    signals = analyze_iframe_embed(doc(f'<iframe src="{PAGE}/inner"></iframe>'))
    assert signals == []


def test_relative_and_hostless_src_not_offorigin():
    for src in ("/inner", "inner.html", "about:blank", "#frag"):
        signals = analyze_iframe_embed(doc(f'<iframe src="{src}"></iframe>'))
        none(signals, "no-sandbox")
        none(signals, "untrusted-src")


def test_offorigin_with_sandbox_present_is_not_no_sandbox():
    html = f'<iframe src="{OTHER}/w" sandbox></iframe>'
    signals = analyze_iframe_embed(doc(html))
    none(signals, "no-sandbox")
    # still flagged as an off-origin embed for review
    assert "iframe_embed.untrusted-src" in kinds(signals)


def test_broad_sandbox_combo():
    html = (f'<iframe src="{OTHER}/w" '
            f'sandbox="allow-scripts allow-same-origin allow-forms"></iframe>')
    signals = analyze_iframe_embed(doc(html))
    sig = one(signals, "broad-sandbox")
    assert sig.severity == "medium"
    assert "allow-scripts" in sig.detail["sandbox_tokens"]
    assert "allow-same-origin" in sig.detail["sandbox_tokens"]
    # has a sandbox, so no-sandbox must not fire
    none(signals, "no-sandbox")


def test_sandbox_without_dangerous_combo_is_quiet_on_that_kind():
    html = f'<iframe src="{OTHER}/w" sandbox="allow-scripts allow-forms"></iframe>'
    signals = analyze_iframe_embed(doc(html))
    none(signals, "broad-sandbox")
    none(signals, "no-sandbox")


@pytest.mark.parametrize("allow_attr,expect_sev", [
    ("camera; microphone", "medium"),
    ("geolocation 'self'", "medium"),
    ("payment", "medium"),
    ("fullscreen *", "medium"),          # wildcard allowlist bumps severity
    ("autoplay", "low"),
    ("fullscreen", "low"),
])
def test_broad_allow_from_allow_attribute(allow_attr, expect_sev):
    html = f'<iframe src="{OTHER}/w" sandbox allow="{allow_attr}"></iframe>'
    signals = analyze_iframe_embed(doc(html))
    sig = one(signals, "broad-allow")
    assert sig.severity == expect_sev
    assert sig.detail["granted_features"]


def test_broad_allow_legacy_attributes():
    html = f'<iframe src="{OTHER}/w" sandbox allowpaymentrequest allowfullscreen></iframe>'
    signals = analyze_iframe_embed(doc(html))
    sig = one(signals, "broad-allow")
    assert sig.severity == "medium"       # allowpaymentrequest -> medium
    assert "allowpaymentrequest" in sig.detail["legacy_attributes"]
    assert "allowfullscreen" in sig.detail["legacy_attributes"]


def test_allowfullscreen_only_is_low():
    html = f'<iframe src="{OTHER}/w" sandbox allowfullscreen></iframe>'
    sig = one(analyze_iframe_embed(doc(html)), "broad-allow")
    assert sig.severity == "low"


def test_allow_on_same_origin_frame_not_reported():
    html = f'<iframe src="{PAGE}/inner" allow="camera; microphone"></iframe>'
    signals = analyze_iframe_embed(doc(html))
    none(signals, "broad-allow")


def test_srcdoc_with_script():
    # srcdoc markup is the researcher's own capture; an inline <script> is a review priority.
    html = '<iframe srcdoc="&lt;script&gt;doThing()&lt;/script&gt;hello"></iframe>'
    sig = one(analyze_iframe_embed(doc(html)), "srcdoc-script")
    assert sig.severity == "low"
    assert sig.detail["relation"] == "same-origin"   # no off-origin host


def test_srcdoc_without_script_quiet():
    html = '<iframe srcdoc="&lt;p&gt;just text&lt;/p&gt;"></iframe>'
    signals = analyze_iframe_embed(doc(html))
    none(signals, "srcdoc-script")


def test_unknown_document_origin_marks_unknown():
    # No document URL -> cannot establish origin; off-origin host -> "unknown".
    signals = analyze_iframe_embed(CapturedDocument(url=None, html=f'<iframe src="{OTHER}/w"></iframe>'))
    ns = one(signals, "no-sandbox")
    assert ns.detail["relation"] == "unknown"
    assert ns.confidence == pytest.approx(0.4)


def test_scheme_difference_is_cross_origin():
    # same host, http vs https -> cross-origin.
    html = '<iframe src="http://app.example.com/inner"></iframe>'
    signals = analyze_iframe_embed(doc(html, url="https://app.example.com/x"))
    assert "iframe_embed.untrusted-src" in kinds(signals)
    assert one(signals, "untrusted-src").detail["relation"] == "cross-origin"


def test_startendtag_self_closing_iframe():
    html = f'<iframe src="{OTHER}/w" />'
    signals = analyze_iframe_embed(doc(html))
    assert "iframe_embed.no-sandbox" in kinds(signals)


def test_list_input_and_order_independence():
    a = doc(f'<iframe src="{OTHER}/a"></iframe>', url=PAGE)
    b = doc(f'<iframe src="https://cdn.other.net/b" sandbox="allow-scripts allow-same-origin"></iframe>',
            url=PAGE)
    forward = dump(analyze_iframe_embed([a, b]))
    backward = dump(analyze_iframe_embed([b, a]))
    assert forward == backward


def test_determinism_repeated_calls():
    html = (f'<iframe src="{OTHER}/w" allow="camera"></iframe>'
            f'<iframe src="https://third.example/z"></iframe>')
    first = dump(analyze_iframe_embed(doc(html)))
    second = dump(analyze_iframe_embed(doc(html)))
    assert first == second


# --------------------------------------------------------------------- neutral wording

def test_no_verdict_language_anywhere():
    html = (f'<iframe src="{OTHER}/w" allow="camera; microphone *" '
            f'sandbox="allow-scripts allow-same-origin"></iframe>'
            '<iframe srcdoc="&lt;script&gt;x&lt;/script&gt;"></iframe>')
    signals = analyze_iframe_embed(doc(html))
    assert signals
    blob = dump(signals).lower()
    for banned in ("vulnerable", "exploitable", "exploit"):
        assert banned not in blob
    for s in signals:
        assert "vulnerable" not in s.title.lower()
        assert "exploitable" not in s.title.lower()


# --------------------------------------------------------------------- redaction

def test_credentials_redacted_in_src_query():
    html = f'<iframe src="{OTHER}/w?access_token={SECRET}&jwt={FAKE_JWT}"></iframe>'
    signals = analyze_iframe_embed(doc(html))
    assert signals
    blob = dump(signals)
    assert SECRET not in blob
    assert FAKE_JWT not in blob


def test_userinfo_redacted_in_src():
    html = f'<iframe src="https://user:{SECRET}@evil.host.example/w"></iframe>'
    signals = analyze_iframe_embed(doc(html))
    blob = dump(signals)
    assert SECRET not in blob


def test_credential_in_document_url_redacted():
    d = doc(f'<iframe src="{OTHER}/w"></iframe>',
            url=f"https://app.example.com/x?session={SECRET}")
    signals = analyze_iframe_embed(d)
    assert signals
    assert SECRET not in dump(signals)


# --------------------------------------------------------------------- bounds

def test_input_truncated_on_too_many_documents():
    # Clean docs produce no signals, so the document cap is what truncates.
    many = [doc("<p>x</p>")] * (MAX_DOCUMENTS + 5)
    signals = analyze_iframe_embed(many)
    trunc = one(signals, "input-truncated")
    assert trunc.detail["dropped_documents"] == 5


def test_iframe_cap_per_document():
    html = f'<iframe src="{OTHER}/w"></iframe>' * (MAX_IFRAMES_PER_DOC + 10)
    signals = analyze_iframe_embed(doc(html))
    assert "iframe_embed.input-truncated" in kinds(signals)
    trunc = one(signals, "input-truncated")
    assert trunc.detail["cap_reached"] is True


def test_signal_cap_bounds_output():
    # Each off-origin iframe emits several signals; a big batch hits MAX_SIGNALS.
    html = "".join(f'<iframe src="https://h{i}.example.net/w"></iframe>' for i in range(600))
    signals = analyze_iframe_embed(doc(html))
    produced = [s for s in signals if s.kind != "iframe_embed.input-truncated"]
    assert len(produced) <= MAX_SIGNALS
    assert "iframe_embed.input-truncated" in kinds(signals)


def test_byte_bound_large_html_does_not_raise():
    big = "x" * (iframe_embed.MAX_HTML_CHARS + 5000) + f'<iframe src="{OTHER}/w"></iframe>'
    # Past the byte cap the trailing iframe is dropped; must not raise.
    signals = analyze_iframe_embed(doc(big))
    assert isinstance(signals, list)


# --------------------------------------------------------------------- junk input

@pytest.mark.parametrize("junk", [
    123, 4.5, True, object(), b"\xff\xfe not html bytes",
    {"nope": "no html key"},
])
def test_junk_items_do_not_raise(junk):
    signals = analyze_iframe_embed(junk)
    assert isinstance(signals, list)


def test_unusable_items_counted_as_ignored():
    signals = analyze_iframe_embed([123, object(), 4.5])
    trunc = one(signals, "input-truncated")
    assert trunc.detail["ignored_items"] == 3


def test_non_html_content_type_skipped():
    d = CapturedDocument(url=PAGE, html=f'<iframe src="{OTHER}/w"></iframe>',
                         content_type="application/json")
    signals = analyze_iframe_embed(d)
    none(signals, "no-sandbox")
    trunc = one(signals, "input-truncated")
    assert trunc.detail["skipped_non_html"] == 1


def test_dict_and_raw_string_inputs():
    as_dict = analyze_iframe_embed({"url": PAGE, "html": f'<iframe src="{OTHER}/w"></iframe>'})
    assert "iframe_embed.no-sandbox" in kinds(as_dict)
    # bare markup string, no url -> relation unknown
    as_str = analyze_iframe_embed(f'<iframe src="{OTHER}/w"></iframe>')
    assert one(as_str, "no-sandbox").detail["relation"] == "unknown"


def test_malformed_markup_does_not_raise():
    html = f'<iframe src="{OTHER}/w" <<<< sandbox= allow=><iframe src='
    signals = analyze_iframe_embed(doc(html))
    assert isinstance(signals, list)


def test_bytes_html_input():
    html = f'<iframe src="{OTHER}/w"></iframe>'.encode()
    signals = analyze_iframe_embed(CapturedDocument(url=PAGE, html=html))
    assert "iframe_embed.no-sandbox" in kinds(signals)


def test_to_dict_is_json_serialisable():
    html = f'<iframe src="{OTHER}/w" allow="camera"></iframe>'
    signals = analyze_iframe_embed(doc(html))
    # round-trips through json without error
    assert json.loads(dump(signals))


def test_references_present_on_signals():
    html = f'<iframe src="{OTHER}/w"></iframe>'
    for s in analyze_iframe_embed(doc(html)):
        if s.kind != "iframe_embed.input-truncated":
            assert s.references, f"{s.kind} missing references"
