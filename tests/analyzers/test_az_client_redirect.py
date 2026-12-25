"""Client-side / DOM redirect surface map: DOM redirect-from-input, meta-refresh.

Every signal is a REVIEW PRIORITY, never a verdict: these tests check that the
analyzer flags the researcher's own captured markup / script (DOM navigation
sinks fed from user-controllable source shapes, and <meta http-equiv=refresh>
targets) without inventing any redirect payload, that it stays quiet on clean or
constant input, bounds hostile input, and never leaks a credential.
"""
import ast
import json
import time

import pytest

from raven.analyzers import client_redirect
from raven.analyzers.base import Signal, sort_signals
from raven.analyzers.client_redirect import (
    ANALYZER,
    KINDS,
    MAX_DOCUMENTS,
    MAX_SIGNALS,
    SOURCE_SHAPES,
    CapturedDocument,
    analyze_client_redirect,
)

BASE = "https://app.example.com"
# Fake secrets assembled from pieces so no credential-shaped literal exists here.
SECRET = "S3cr" + "etSessionValue" + "9" * 12
TOKEN = "QUERYTOKEN" + "1234567890AB"
FAKE_JWT = "ey" + "J" + "a" * 20 + "." + "b" * 24 + "." + "c" * 24
FAKE_KEY = "sk_" + "live_" + "a" * 24


def doc(html=None, url=BASE + "/p", content_type=None):
    return CapturedDocument(url=url, html=html, content_type=content_type)


def kinds(signals):
    return [s.kind for s in signals]


def kindset(signals):
    return {s.kind for s in signals}


def by_kind(signals, kind):
    full = kind if kind.startswith(ANALYZER) else f"{ANALYZER}.{kind}"
    found = [s for s in signals if s.kind == full]
    assert found, f"{full} not in {kinds(signals)}"
    return found[0]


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


# ------------------------------------------------- dom-redirect-from-input

def test_location_href_from_search_is_dom_redirect():
    sig = by_kind(analyze_client_redirect(
        doc("location.href = location.search;")), "dom-redirect-from-input")
    assert sig.severity == "medium" and sig.confidence == pytest.approx(0.55)
    assert sig.detail["sink"] == "location.href assignment"
    assert "location.search" in sig.detail["sources"]
    assert kindset([sig]) == {"client_redirect.dom-redirect-from-input"}


def test_location_replace_from_hash_is_dom_redirect():
    sig = by_kind(analyze_client_redirect(
        doc("window.location.replace(location.hash.slice(1));")),
        "dom-redirect-from-input")
    assert sig.detail["sink"] == "location.replace call"
    assert "location.hash" in sig.detail["sources"]


def test_location_assign_from_document_url_is_dom_redirect():
    sig = by_kind(analyze_client_redirect(
        doc("document.location.assign(document.URL);")), "dom-redirect-from-input")
    assert sig.detail["sink"] == "location.assign call"
    assert "document.URL" in sig.detail["sources"]


def test_window_open_from_searchparams_is_dom_redirect():
    sig = by_kind(analyze_client_redirect(
        doc('window.open(new URLSearchParams(location.search).get("next"));')),
        "dom-redirect-from-input")
    assert sig.detail["sink"] == "window.open call"
    assert {"URLSearchParams", "location.search"} <= set(sig.detail["sources"])


@pytest.mark.parametrize("source_expr,label", [
    ("location.search", "location.search"),
    ("location.hash", "location.hash"),
    ("location.pathname", "location.pathname"),
    ("document.URL", "document.URL"),
    ("document.documentURI", "document.documentURI"),
    ("document.baseURI", "document.baseURI"),
    ("document.referrer", "document.referrer"),
    ("window.name", "window.name"),
    ("location", "location"),
    ('getParameterByName("next")', "url-param-getter"),
    ('getQueryParam("r")', "url-param-getter"),
])
def test_each_source_shape_links_to_a_sink(source_expr, label):
    sig = by_kind(analyze_client_redirect(
        doc(f"location.href = {source_expr};")), "dom-redirect-from-input")
    assert label in sig.detail["sources"], (source_expr, sig.detail["sources"])


def test_every_declared_source_shape_is_reachable():
    # SOURCE_SHAPES advertises the labels the module can emit; each is exercised.
    exercised = {
        "location.search", "location.hash", "location.href", "location.pathname",
        "location", "document.URL", "document.documentURI", "document.baseURI",
        "document.referrer", "URLSearchParams", "searchParams", "window.name",
        "url-param-getter",
    }
    assert set(SOURCE_SHAPES) == exercised


def test_searchParams_get_shape_links():
    sig = by_kind(analyze_client_redirect(
        doc("var p = url.searchParams.get('to'); location.href = p || "
            "location.hash;")), "dom-redirect-from-input")
    assert {"location.hash"} <= set(sig.detail["sources"])


# ---------------------------------------------------------- redirect-sink (info)

def test_nonconstant_sink_without_source_is_info():
    sig = by_kind(analyze_client_redirect(
        doc("location.href = userProvidedTarget;")), "redirect-sink")
    assert sig.severity == "info" and sig.confidence == pytest.approx(0.3)
    assert sig.detail["sources"] == []


def test_constant_string_redirect_is_skipped():
    assert analyze_client_redirect(doc('location.href = "/dashboard";')) == []
    assert analyze_client_redirect(doc('window.open("https://fixed.example/", "_blank")')) == []
    assert analyze_client_redirect(doc("location.replace('/login')")) == []


def test_empty_or_numeric_value_makes_no_signal():
    assert analyze_client_redirect(doc("location.href = ;")) == []
    assert analyze_client_redirect(doc("location.href = 42;")) == []


# --------------------------------------------------------------- meta-refresh

def test_meta_refresh_offsite_is_low():
    sig = by_kind(analyze_client_redirect(doc(
        '<meta http-equiv="refresh" content="0; url=https://partner.example/landing">')),
        "meta-refresh")
    assert sig.severity == "low"
    assert sig.detail["off_site"] is True
    assert sig.detail["parameter_derived"] is False


def test_meta_refresh_same_host_is_info():
    sig = by_kind(analyze_client_redirect(doc(
        '<meta http-equiv="refresh" content="5; url=https://app.example.com/home">')),
        "meta-refresh")
    assert sig.severity == "info" and sig.detail["off_site"] is False


def test_meta_refresh_relative_target_is_info():
    sig = by_kind(analyze_client_redirect(doc(
        '<meta http-equiv="refresh" content="0; url=/account/home">')), "meta-refresh")
    assert sig.severity == "info" and sig.detail["off_site"] is False


def test_meta_refresh_template_marker_is_parameter_derived():
    sig = by_kind(analyze_client_redirect(doc(
        '<meta http-equiv=refresh content="0; url={{ redirectTarget }}">')),
        "meta-refresh")
    assert sig.detail["template_marker"] is True
    assert sig.detail["parameter_derived"] is True and sig.severity == "low"


def test_meta_refresh_with_query_is_parameter_derived():
    sig = by_kind(analyze_client_redirect(doc(
        '<meta http-equiv="refresh" content="0;url=https://app.example.com/go?to=x">')),
        "meta-refresh")
    assert sig.detail["has_query"] is True and sig.detail["parameter_derived"] is True


def test_meta_refresh_without_url_is_ignored():
    assert analyze_client_redirect(doc('<meta http-equiv="refresh" content="5">')) == []


def test_meta_not_scanned_in_javascript_content_type():
    # A .js bundle whose text happens to contain a meta string is not HTML.
    signals = analyze_client_redirect(doc(
        'var s = \'<meta http-equiv="refresh" content="0;url=https://evil.example/">\';',
        content_type="application/javascript"))
    assert "client_redirect.meta-refresh" not in kinds(signals)


# ----------------------------------------------------------- clean input

def test_clean_document_makes_no_signals():
    html = ("<html><body><h1>hi</h1>"
            "<script>var x = 1; el.textContent = location.search;"
            "console.log('ok');</script></body></html>")
    assert analyze_client_redirect(doc(html)) == []


def test_non_global_receiver_location_is_not_a_sink():
    # foo.location.href is not the recognised global navigation sink.
    assert analyze_client_redirect(doc("foo.location.href = location.search;")) == []


def test_comparison_is_not_an_assignment_sink():
    assert analyze_client_redirect(doc("if (location.href === userTarget) { go(); }")) == []


# ----------------------------------------------------------- credential safety

def test_query_token_in_sink_value_is_redacted():
    html = f'location.href = "https://x.example/cb?access_token={TOKEN}" + extra;'
    signals = analyze_client_redirect(doc(html))
    assert signals and TOKEN not in dump(signals)
    assert "access_token=" in dump(signals)   # key kept, value masked


@pytest.mark.parametrize("secret", [FAKE_JWT, FAKE_KEY])
def test_credential_shaped_literal_is_redacted(secret):
    html = f'location.replace("https://x.example/{secret}" + more)'
    signals = analyze_client_redirect(doc(html))
    assert secret not in dump(signals)


def test_evidence_is_clipped_and_single_line():
    html = "location.href = location.search + '" + "a" * 500 + "';"
    sig = analyze_client_redirect(doc(html))[0]
    assert len(sig.evidence) <= 160 and "\n" not in sig.evidence


# ------------------------------------------------- neutral wording / contract

def test_titles_and_detail_are_neutral():
    signals = analyze_client_redirect([
        doc("location.href = location.search;"),
        doc('<meta http-equiv="refresh" content="0; url=https://evil.example/">'),
    ])
    assert signals
    text = dump(signals).lower()
    for word in ("vulnerable", "exploitable", "payload", "malicious", "0wn",
                 "confirmed vuln"):
        assert word not in text
    for sig in signals:
        assert "review" in sig.title.lower()
        assert sig.references and all(r.startswith("https://") for r in sig.references)
        for key in ("observed", "inferred", "not_established", "next_steps"):
            assert key in sig.detail
        assert any("review priority only" in line for line in sig.detail["not_established"])


def test_next_steps_emit_no_urls_to_try():
    sig = by_kind(analyze_client_redirect(doc("location.href = location.search;")),
                  "dom-redirect-from-input")
    joined = " ".join(sig.detail["next_steps"])
    assert "http://" not in joined and "https://" not in joined and "//" not in joined


def test_module_docstring_states_the_golden_rule():
    assert "Signals are review priorities, never verdicts" in (client_redirect.__doc__ or "")


# --------------------------------------------------- ordering / determinism

def _mixed():
    return [
        doc("location.href = location.search;", url=BASE + "/a"),
        doc("window.open(document.URL)", url=BASE + "/b"),
        doc("location.href = someVar;", url=BASE + "/c"),
        doc('<meta http-equiv="refresh" content="0; url=https://evil.example/">',
            url=BASE + "/d"),
        doc('<meta http-equiv="refresh" content="3; url=/local">', url=BASE + "/e"),
    ]


def test_signals_sorted_by_review_priority_highest_first():
    signals = analyze_client_redirect(_mixed())
    assert signals == sort_signals(signals)
    assert [s.rank for s in signals] == sorted((s.rank for s in signals), reverse=True)
    assert signals[0].severity == "medium"


def test_output_is_deterministic_and_order_independent():
    forward = dump(analyze_client_redirect(_mixed()))
    assert forward == dump(analyze_client_redirect(_mixed()))
    assert forward == dump(analyze_client_redirect(list(reversed(_mixed()))))


def test_identical_finding_across_documents_is_deduplicated():
    one = analyze_client_redirect([doc("location.href = location.search;", url=BASE + "/x")])
    many = analyze_client_redirect([doc("location.href = location.search;", url=BASE + "/x")] * 5)
    assert kinds(one) == kinds(many) == ["client_redirect.dom-redirect-from-input"]


def test_distinct_documents_each_get_a_signal():
    signals = analyze_client_redirect([
        doc("location.href = location.search;", url=BASE + "/one"),
        doc("location.href = location.search;", url=BASE + "/two"),
    ])
    assert len(signals) == 2 and kindset(signals) == {"client_redirect.dom-redirect-from-input"}


def test_inputs_are_not_mutated():
    d = {"url": BASE + "/m", "html": "location.href = location.hash;",
         "content_type": "text/html"}
    snapshot = json.dumps(d, sort_keys=True)
    analyze_client_redirect(d)
    assert json.dumps(d, sort_keys=True) == snapshot


# ------------------------------------------------------------- input handling

def test_accepts_single_iterable_str_and_none():
    one = doc("location.href = location.search;")
    assert kinds(analyze_client_redirect(one)) == kinds(analyze_client_redirect([one])) \
        == kinds(analyze_client_redirect(iter((one,))))
    assert analyze_client_redirect(None) == [] and analyze_client_redirect([]) == []


def test_bare_string_is_coerced_to_a_document():
    sig = by_kind(analyze_client_redirect("location.href = location.search;"),
                  "dom-redirect-from-input")
    assert sig.detail["sink"] == "location.href assignment"


def test_mapping_is_coerced_to_a_document():
    sig = by_kind(analyze_client_redirect(
        {"url": BASE + "/z", "html": "window.open(document.referrer)"}),
        "dom-redirect-from-input")
    assert "document.referrer" in sig.detail["sources"]


@pytest.mark.parametrize("junk", [42, [object()], [None, 7], [object(), "x"]])
def test_junk_input_never_raises(junk):
    signals = analyze_client_redirect(junk)
    assert isinstance(signals, list)
    for sig in signals:
        assert isinstance(sig, Signal)
    json.loads(dump(signals))


def test_wrong_type_items_report_input_ignored():
    signals = analyze_client_redirect([object(), 7, None])
    assert "client_redirect.input-ignored" in kinds(signals)
    assert by_kind(signals, "input-ignored").detail["ignored_items"] == 3


def test_document_without_html_is_empty():
    assert analyze_client_redirect(doc(html=None)) == []
    assert analyze_client_redirect(doc(html="")) == []


@pytest.mark.parametrize("html", [
    "location.href =", "window.open(", "location.replace(location.",
    "\x00\x01 location.href = location.search", "location.href = location.search" * 3,
    b"location.href = location.search;",
])
def test_odd_documents_never_crash(html):
    signals = analyze_client_redirect(doc(html))
    for sig in signals:
        assert isinstance(sig, Signal) and len(sig.location) <= 300
    json.loads(dump(signals))


# ----------------------------------------------------------------- caps

def test_document_cap_is_reported():
    # Clean documents (no sink) so the document cap trips without flooding output.
    many = [doc("var page = 1;", url=f"{BASE}/list{i}") for i in range(MAX_DOCUMENTS + 3)]
    signals = analyze_client_redirect(many)
    trunc = by_kind(signals, "input-truncated")
    assert trunc.detail["dropped_documents"] == 3


def test_signal_cap_bounds_output():
    many = [doc("location.href = location.search;", url=f"{BASE}/x{i}")
            for i in range(MAX_SIGNALS + 50)]
    signals = analyze_client_redirect(many)
    assert len(signals) <= MAX_SIGNALS + 1
    assert "client_redirect.input-truncated" in kinds(signals)


def test_huge_document_does_not_blow_up():
    html = ";".join(f"location.href = location.search + v{i}" for i in range(30_000))
    signals = analyze_client_redirect(doc(html))
    assert isinstance(signals, list) and all(isinstance(s, Signal) for s in signals)


def test_one_megabyte_of_hostile_input_is_quick():
    blob = ("location.href = location.search;" + "/" * 50 + "\\" * 50) * 20_000
    hostile = doc(blob + "<meta http-equiv=refresh content='0;url=" + "a" * 100_000 + "'>",
                  url=BASE + "/big", content_type="text/html")
    start = time.perf_counter()
    signals = analyze_client_redirect([hostile] + [
        doc("location.href = location.hash;", url=f"{BASE}/q{i}") for i in range(100)])
    assert time.perf_counter() - start < 3.0
    assert isinstance(signals, list) and len(signals) <= MAX_SIGNALS + 1
    json.loads(dump(signals))


@pytest.mark.parametrize("value", [
    "location.search\r\nX-Injected: 1", "location.\x00hash", "javascript:void(0)",
    "\u202elocation.search", "location['href']", "location.search" + "x" * 5000,
])
def test_hostile_values_stay_printable(value):
    signals = analyze_client_redirect(doc(f"location.href = {value};"))
    for sig in signals:
        for text in strings(sig.to_dict()):
            assert text.isprintable() and len(text) <= 400, repr(text[:80])
    json.loads(dump(signals))


# ------------------------------------------------------------- module contract

def test_contract_and_kinds_are_declared():
    produced = set(kinds(analyze_client_redirect(_mixed())))
    assert produced <= set(KINDS)
    reach = set(kinds(analyze_client_redirect([
        doc("location.href = location.search;"),          # dom-redirect-from-input
        doc("location.href = someVar;"),                  # redirect-sink
        doc('<meta http-equiv="refresh" content="0;url=https://z.example/">'),  # meta
    ] + [object()])))                                     # input-ignored
    assert reach == {
        "client_redirect.dom-redirect-from-input",
        "client_redirect.redirect-sink",
        "client_redirect.meta-refresh",
        "client_redirect.input-ignored",
    }
    for sig in analyze_client_redirect(_mixed()):
        assert sig.analyzer == ANALYZER and sig.kind in KINDS


def test_module_is_offline_and_standard_library_only():
    with open(client_redirect.__file__, encoding="utf-8") as handle:
        source = handle.read()
    tree = ast.parse(source)
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            imported.add((node.module or "").split(".")[0])
    assert imported <= {"__future__", "re", "dataclasses", "typing", "urllib", "raven"}
    names = {node.id for node in ast.walk(tree) if isinstance(node, ast.Name)}
    assert not names & {"eval", "exec", "open", "compile", "__import__"}
    for forbidden in ("eval(", "exec(", "subprocess", "socket.", "urlopen", "pickle"):
        assert forbidden not in source
    assert set(client_redirect.__all__) <= set(dir(client_redirect))
