"""Legacy browser-plugin embed review map: Flash / Silverlight / Java / ActiveX.

Every signal is a REVIEW PRIORITY, never a verdict: these tests check that the
analyzer flags the researcher's own captured HTML (Flash <object>/<embed>/.swf/
classid, Silverlight .xap, Java <applet>/.jar, generic ActiveX classid) without
inventing any payload, stays quiet on markup with no plugin embeds and on
non-HTML / bodyless documents, bounds hostile input, survives junk and truncated
tags, is deterministic and order-independent, never uses charged wording, and
never leaks a credential.
"""
import json
import pathlib

import pytest

from raven.analyzers import legacy_plugin
from raven.analyzers.base import Signal
from raven.analyzers.legacy_plugin import (
    ANALYZER,
    FLASH_CLSID,
    KINDS,
    MAX_DOCUMENTS,
    MAX_EMBEDS_PER_DOC,
    MAX_HTML_CHARS,
    MAX_SIGNALS,
    CapturedDocument,
    analyze_legacy_plugin,
)

PAGE = "https://app.example.com/legacy"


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
    assert legacy_plugin.ANALYZER == "legacy_plugin"
    assert ANALYZER == "legacy_plugin"
    assert all(k.startswith("legacy_plugin.") for k in KINDS)
    assert KINDS == (
        "legacy_plugin.flash",
        "legacy_plugin.silverlight",
        "legacy_plugin.java-applet",
        "legacy_plugin.activex",
        "legacy_plugin.input-truncated",
    )
    assert "CapturedDocument" in legacy_plugin.__all__
    assert "analyze_legacy_plugin" in legacy_plugin.__all__


def test_captured_document_fields_reused():
    # The exact dataclass shape shared with iframe_embed / mixed_content.
    import dataclasses

    fields = [f.name for f in dataclasses.fields(CapturedDocument)]
    assert fields == ["url", "html", "content_type"]
    d = CapturedDocument(url="u", html="h", content_type="c")
    assert (d.url, d.html, d.content_type) == ("u", "h", "c")
    with pytest.raises(dataclasses.FrozenInstanceError):
        d.url = "x"  # type: ignore[misc]


def test_golden_rule_docstring():
    assert "signals are review priorities, never verdicts" in \
        legacy_plugin.__doc__.lower()


# ------------------------------------------------------------ happy paths

def test_flash_embed_swf():
    sigs = analyze_legacy_plugin(
        doc('<embed src="https://cdn.example.com/intro.swf" '
            'type="application/x-shockwave-flash">'))
    s = one(sigs, "flash")
    assert s.severity == "low"
    assert s.detail["embed_kind"] == "flash"
    assert s.detail["tag"] == "embed"
    assert "Flash" in s.title
    assert "intro.swf" in s.evidence
    assert "app.example.com" in s.location


def test_flash_embed_swf_without_type():
    # The .swf source alone is enough to flag Flash.
    s = one(analyze_legacy_plugin(
        doc('<embed src="movie.swf">')), "flash")
    assert s.detail["embed_kind"] == "flash"


def test_flash_object_by_classid():
    html = (
        f'<object classid="clsid:{FLASH_CLSID.upper()}" width="400" height="300">'
        '</object>'
    )
    s = one(analyze_legacy_plugin(doc(html)), "flash")
    assert s.detail["embed_kind"] == "flash"
    assert s.detail["tag"] == "object"
    # The classid constant is shown in full for review (it is not a credential).
    assert FLASH_CLSID.upper() in s.evidence or FLASH_CLSID in s.evidence.lower()


def test_flash_object_by_type_and_param_free():
    s = one(analyze_legacy_plugin(
        doc('<object type="application/x-shockwave-flash" '
            'data="http://cdn.old.test/banner.swf"></object>')), "flash")
    assert s.detail["embed_kind"] == "flash"
    assert "banner.swf" in s.evidence


def test_silverlight_object_by_type():
    s = one(analyze_legacy_plugin(
        doc('<object type="application/x-silverlight-2" '
            'data="data:application/x-silverlight-2,"></object>')), "silverlight")
    assert s.detail["embed_kind"] == "silverlight"
    assert "Silverlight" in s.title


def test_silverlight_xap_source():
    s = one(analyze_legacy_plugin(
        doc('<object data="/ClientBin/app.xap"></object>')), "silverlight")
    assert s.detail["embed_kind"] == "silverlight"
    assert "app.xap" in s.evidence


def test_java_applet_tag():
    s = one(analyze_legacy_plugin(
        doc('<applet code="Calc.class" archive="calc.jar" '
            'width="200" height="200"></applet>')), "java-applet")
    assert s.severity == "low"
    assert s.detail["embed_kind"] == "java-applet"
    assert s.detail["tag"] == "applet"
    assert "applet" in s.title.lower()


def test_java_object_by_jar_archive():
    s = one(analyze_legacy_plugin(
        doc('<object type="application/java-archive" '
            'archive="https://files.test/widget.jar"></object>')), "java-applet")
    assert s.detail["embed_kind"] == "java-applet"
    assert "widget.jar" in s.evidence


def test_generic_activex_classid():
    html = '<object classid="clsid:11111111-2222-3333-4444-555555555555"></object>'
    s = one(analyze_legacy_plugin(doc(html)), "activex")
    assert s.detail["embed_kind"] == "activex"
    assert "ActiveX" in s.title
    # The non-Flash classid is reported for review.
    assert "11111111-2222-3333-4444-555555555555" in s.evidence


def test_full_sweep_one_signal_per_embed():
    html = (
        '<embed src="a.swf" type="application/x-shockwave-flash">'
        '<object data="b.xap"></object>'
        '<applet code="C.class"></applet>'
        '<object classid="clsid:99999999-0000-0000-0000-000000000000"></object>'
    )
    sigs = analyze_legacy_plugin(doc(html))
    ks = set(kinds(sigs))
    assert "legacy_plugin.flash" in ks
    assert "legacy_plugin.silverlight" in ks
    assert "legacy_plugin.java-applet" in ks
    assert "legacy_plugin.activex" in ks
    assert len(sigs) == 4


# ------------------------------------------------------------ clean / not applicable

def test_page_with_no_plugin_embeds_is_quiet():
    html = (
        '<div><object type="text/html" data="/fragment"></object>'
        '<embed src="/video.webm" type="video/webm">'
        '<p>ordinary content, no plugins here</p></div>'
    )
    assert analyze_legacy_plugin(doc(html)) == []


def test_non_html_content_type_yields_nothing():
    html = '<embed src="x.swf" type="application/x-shockwave-flash">'
    assert analyze_legacy_plugin(doc(html, content_type="application/json")) == []


def test_document_with_no_body_yields_nothing():
    assert analyze_legacy_plugin(CapturedDocument(url=PAGE, html=None)) == []
    assert analyze_legacy_plugin(doc("")) == []


def test_empty_list():
    assert analyze_legacy_plugin([]) == []


def test_none_input():
    assert analyze_legacy_plugin(None) == []


# ------------------------------------------------------------ input coercion / junk

def test_raw_string_coerced():
    s = one(analyze_legacy_plugin('<embed src="x.swf">'), "flash")
    assert s.detail["embed_kind"] == "flash"


def test_dict_input_coerced():
    s = one(analyze_legacy_plugin(
        {"url": PAGE, "html": '<applet code="A.class"></applet>',
         "content_type": "text/html"}), "java-applet")
    assert s.detail["tag"] == "applet"


def test_bytes_html_is_handled():
    s = one(analyze_legacy_plugin(
        doc(b'<embed src="x.swf" type="application/x-shockwave-flash">')), "flash")
    assert s.detail["embed_kind"] == "flash"


def test_unusable_items_ignored_with_notice():
    sigs = analyze_legacy_plugin([12345, 67.8])
    assert kinds(sigs) == ["legacy_plugin.input-truncated"]
    assert one(sigs, "input-truncated").detail["ignored_items"] == 2


@pytest.mark.parametrize("junk", [
    "<<<<>>>>",
    "<object",
    '<embed src="x.swf" ',                     # truncated, never closed
    '<applet code=',
    "<object classid='clsid:",                 # truncated classid
    '<!-- <embed src="x.swf"> -->',            # scanned as written, never executed
    "<embed\x00src='x.swf'>",
    "plain text, no tags at all",
    "<object data='a.xap'><",
])
def test_junk_markup_never_crashes(junk):
    out = analyze_legacy_plugin(doc(junk))
    assert isinstance(out, list)
    for s in out:
        assert isinstance(s, Signal)


# ------------------------------------------------------------ caps / bounding

def test_oversized_html_is_bounded():
    html = ('<embed src="http://early.test/a.swf">'
            + "p" * MAX_HTML_CHARS
            + '<embed src="http://late.test/b.swf">')
    sigs = analyze_legacy_plugin(doc(html))
    dumped = dump(sigs)
    assert "early.test" in dumped
    assert "late.test" not in dumped


def test_embeds_per_document_cap():
    html = '<embed src="x.swf">' * (MAX_EMBEDS_PER_DOC + 50)
    sigs = analyze_legacy_plugin(doc(html))
    flash = by_kind(sigs, "flash")
    assert len(flash) <= MAX_EMBEDS_PER_DOC
    assert one(sigs, "input-truncated").detail["cap_reached"] is True


def test_documents_cap():
    good = doc('<embed src="x.swf">')
    sigs = analyze_legacy_plugin([good] * (MAX_DOCUMENTS + 5))
    assert one(sigs, "input-truncated").detail["dropped_documents"] == 5


# ------------------------------------------------------------ determinism / order

def test_determinism_repeated_runs():
    html = (
        '<embed src="a.swf">'
        '<object data="b.xap"></object>'
        '<applet code="C.class"></applet>'
    )
    first = dump(analyze_legacy_plugin(doc(html)))
    second = dump(analyze_legacy_plugin(doc(html)))
    assert first == second


def test_order_independent_across_documents():
    d1 = doc('<embed src="a.swf">', url="https://one.test/")
    d2 = doc('<applet code="A.class"></applet>', url="https://two.test/")
    forward = dump(analyze_legacy_plugin([d1, d2]))
    backward = dump(analyze_legacy_plugin([d2, d1]))
    assert forward == backward


# ------------------------------------------------------------ neutral wording

def test_no_charged_wording_anywhere():
    html = (
        '<embed src="a.swf" type="application/x-shockwave-flash">'
        '<object data="b.xap"></object>'
        '<applet code="C.class" archive="c.jar"></applet>'
        '<object classid="clsid:11111111-2222-3333-4444-555555555555"></object>'
    )
    sigs = analyze_legacy_plugin([doc(html)] * (MAX_DOCUMENTS + 2))
    blob = dump(sigs).lower()
    for banned in ("vulnerable", "exploit", "verdict"):
        assert banned not in blob
    for s in sigs:
        assert "review" in s.title.lower()


def test_review_only_language_in_detail():
    s = one(analyze_legacy_plugin(doc('<embed src="a.swf">')), "flash")
    joined = " ".join(strings(s.detail)).lower()
    assert "review" in joined
    assert "not an established finding" in joined


# ------------------------------------------------------------ redaction

def test_userinfo_stripped_from_evidence():
    html = '<embed src="http://user:s3cr3tpasswordvalue@cdn.test/a.swf">'
    blob = dump(analyze_legacy_plugin(doc(html)))
    assert "s3cr3tpasswordvalue" not in blob
    assert "cdn.test" in blob  # the shape is still reviewable


def test_credential_query_param_redacted():
    token = "ab" + "9" * 30 + "Zced"
    html = f'<embed src="http://cdn.test/a.swf?access_token={token}">'
    blob = dump(analyze_legacy_plugin(doc(html)))
    assert token not in blob
    assert "cdn.test" in blob


def test_classid_not_mistaken_for_credential():
    # The Flash classid must survive redaction so a reviewer can read it.
    html = f'<object classid="clsid:{FLASH_CLSID}"></object>'
    s = one(analyze_legacy_plugin(doc(html)), "flash")
    assert FLASH_CLSID in s.detail["classid"].lower()


# ------------------------------------------------------------ offline / banned imports

def test_no_banned_imports_or_sinks():
    src = pathlib.Path(legacy_plugin.__file__).read_text(encoding="utf-8")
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
    assert "from raven.analyzers.base import" in src
    assert "from urllib.parse import" in src
    assert "html.parser" not in src  # regex-only, no HTML/XML parser


def test_signals_are_signal_objects_with_references():
    sigs = analyze_legacy_plugin(doc('<embed src="a.swf">'))
    for s in sigs:
        assert isinstance(s, Signal)
        assert s.references
        assert s.to_dict()["analyzer"] == "legacy_plugin"
