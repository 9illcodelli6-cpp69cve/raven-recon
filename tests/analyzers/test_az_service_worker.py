"""Service worker surface map: broad-scope, registration-from-input, offsite-importscripts.

Every signal is a REVIEW PRIORITY, never a verdict: these tests check that the
analyzer flags the researcher's own captured markup / script (root-scoped and
source-derived serviceWorker.register() calls, and importScripts() from another
host) without inventing any script, scope value or off-origin URL, that it stays
quiet on clean or benign input, bounds hostile input, and never leaks a credential.
"""
import ast
import json
import time

import pytest

from raven.analyzers import service_worker
from raven.analyzers.base import Signal, sort_signals
from raven.analyzers.service_worker import (
    ANALYZER,
    KINDS,
    MAX_DOCUMENTS,
    MAX_SIGNALS,
    SOURCE_SHAPES,
    CapturedDocument,
    analyze_service_worker,
)

BASE = "https://app.example.com"
# Fake secrets assembled from pieces so no credential-shaped literal exists here.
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


# --------------------------------------------------------------- broad-scope

def test_explicit_root_scope_is_broad_scope():
    sig = by_kind(analyze_service_worker(
        doc("navigator.serviceWorker.register('/sw.js', {scope: '/'});")),
        "broad-scope")
    assert sig.severity == "medium" and sig.confidence == pytest.approx(0.5)
    assert sig.detail["via"] == "explicit-scope" and sig.detail["scope"] == "/"
    assert kindset([sig]) == {"service_worker.broad-scope"}


def test_navigator_optional_still_matches_register():
    sig = by_kind(analyze_service_worker(
        doc("serviceWorker.register('/sw.js', {scope: \"/\"})")), "broad-scope")
    assert sig.detail["via"] == "explicit-scope"


def test_root_level_script_without_scope_is_default_root_scope():
    sig = by_kind(analyze_service_worker(
        doc("navigator.serviceWorker.register('/sw.js');")), "broad-scope")
    assert sig.detail["via"] == "default-scope" and sig.confidence == pytest.approx(0.35)
    assert sig.detail["script"] == "/sw.js"


def test_nested_script_path_without_scope_is_not_broad_scope():
    signals = analyze_service_worker(
        doc("navigator.serviceWorker.register('/assets/js/sw.js');"))
    assert "service_worker.broad-scope" not in kinds(signals)
    assert "service_worker.registration-present" in kinds(signals)


def test_explicit_subpath_scope_is_not_broad_scope():
    signals = analyze_service_worker(
        doc("navigator.serviceWorker.register('/sw.js', {scope: '/app/'});"))
    assert "service_worker.broad-scope" not in kinds(signals)
    assert "service_worker.registration-present" in kinds(signals)


def test_absolute_offhost_script_is_not_default_root_scope():
    # A cross-host script URL cannot establish a default origin-root scope here.
    signals = analyze_service_worker(
        doc("navigator.serviceWorker.register('https://cdn.other.test/sw.js');"))
    assert "service_worker.broad-scope" not in kinds(signals)


# ----------------------------------------------- registration-from-input

@pytest.mark.parametrize("source_expr,label", [
    ("location.search", "location.search"),
    ("location.hash", "location.hash"),
    ("location.pathname", "location.pathname"),
    ("document.URL", "document.URL"),
    ("document.documentURI", "document.documentURI"),
    ("document.baseURI", "document.baseURI"),
    ("document.referrer", "document.referrer"),
    ("window.name", "window.name"),
    ('getParameterByName("sw")', "url-param-getter"),
    ('getQueryParam("sw")', "url-param-getter"),
])
def test_script_url_from_each_source_shape(source_expr, label):
    sig = by_kind(analyze_service_worker(
        doc(f"navigator.serviceWorker.register({source_expr});")),
        "registration-from-input")
    assert sig.detail["via"] == "script-url"
    assert label in sig.detail["sources"], (source_expr, sig.detail["sources"])


def test_scope_from_source_shape_is_from_input():
    sig = by_kind(analyze_service_worker(
        doc("navigator.serviceWorker.register('/sw.js', "
            "{scope: new URLSearchParams(location.search).get('s')});")),
        "registration-from-input")
    assert sig.detail["via"] == "scope"
    assert {"URLSearchParams", "location.search"} <= set(sig.detail["sources"])


def test_script_url_concat_with_source_is_from_input():
    sig = by_kind(analyze_service_worker(
        doc("navigator.serviceWorker.register('/sw.js?v=' + location.hash);")),
        "registration-from-input")
    assert "location.hash" in sig.detail["sources"]


def test_every_declared_source_shape_is_declared_once():
    exercised = {
        "location.search", "location.hash", "location.href", "location.pathname",
        "location", "document.URL", "document.documentURI", "document.baseURI",
        "document.referrer", "URLSearchParams", "searchParams", "window.name",
        "url-param-getter",
    }
    assert set(SOURCE_SHAPES) == exercised


# --------------------------------------------------- registration-present (info)

def test_constant_nested_script_is_registration_present():
    sig = by_kind(analyze_service_worker(
        doc("navigator.serviceWorker.register('/static/service-worker.js');")),
        "registration-present")
    assert sig.severity == "info" and sig.confidence == pytest.approx(0.3)
    assert sig.detail["sources"] == []


def test_registration_present_notes_offhost_script():
    sig = by_kind(analyze_service_worker(
        doc("navigator.serviceWorker.register('https://cdn.other.test/a/sw.js');")),
        "registration-present")
    assert sig.detail["script_off_host"] == "cdn.other.test"


# --------------------------------------------------- offsite-importscripts

def test_importscripts_offsite_absolute_url():
    sig = by_kind(analyze_service_worker(
        doc("importScripts('https://cdn.other.test/lib.js');")),
        "offsite-importscripts")
    assert sig.severity == "medium"
    assert "cdn.other.test" in sig.detail["off_hosts"]
    assert sig.detail["document_host_known"] is True


def test_importscripts_protocol_relative_offsite():
    sig = by_kind(analyze_service_worker(
        doc("importScripts('//evil.other.test/x.js', '/local.js');")),
        "offsite-importscripts")
    assert "evil.other.test" in sig.detail["off_hosts"]


def test_importscripts_same_host_makes_no_signal():
    assert analyze_service_worker(
        doc(f"importScripts('{BASE}/sw/helper.js');")) == []


def test_importscripts_relative_makes_no_signal():
    assert analyze_service_worker(doc("importScripts('/sw/helper.js');")) == []


def test_importscripts_unknown_document_host_is_lower_confidence():
    sig = by_kind(analyze_service_worker(
        CapturedDocument(url=None, html="importScripts('https://cdn.other.test/x.js');")),
        "offsite-importscripts")
    assert sig.confidence == pytest.approx(0.4)
    assert sig.detail["document_host_known"] is False


# ----------------------------------------------------------- clean input

def test_clean_document_makes_no_signals():
    html = ("<html><body><script>var x = 1;"
            "console.log('no service worker here');"
            "fetch('/api/data');</script></body></html>")
    assert analyze_service_worker(doc(html)) == []


def test_non_serviceworker_register_is_not_a_sink():
    # A `register(` on an unrelated receiver is not the recognised sink.
    assert analyze_service_worker(doc("myForm.register('/sw.js', {scope: '/'});")) == []


# ----------------------------------------------------------- credential safety

def test_query_token_in_script_url_is_redacted():
    html = (f"navigator.serviceWorker.register('/sw.js?access_token={TOKEN}'"
            " + location.hash);")
    signals = analyze_service_worker(doc(html))
    assert signals and TOKEN not in dump(signals)
    assert "access_token=" in dump(signals)   # key kept, value masked


@pytest.mark.parametrize("secret", [FAKE_JWT, FAKE_KEY])
def test_credential_shaped_literal_is_redacted(secret):
    html = f"importScripts('https://cdn.other.test/{secret}/x.js');"
    signals = analyze_service_worker(doc(html))
    assert secret not in dump(signals)


def test_evidence_is_clipped_and_single_line():
    html = ("navigator.serviceWorker.register('/sw.js?x=' + location.search + '"
            + "a" * 500 + "');")
    sig = analyze_service_worker(doc(html))[0]
    assert len(sig.evidence) <= 160 and "\n" not in sig.evidence


# ------------------------------------------------- neutral wording / contract

def test_titles_and_detail_are_neutral():
    signals = analyze_service_worker([
        doc("navigator.serviceWorker.register(location.search, {scope: '/'});"),
        doc("importScripts('https://cdn.other.test/x.js');"),
        doc("navigator.serviceWorker.register('/static/sw.js');"),
    ])
    assert signals
    text = dump(signals).lower()
    for word in ("vulnerable", "exploitable", "payload", "malicious", "0wn",
                 "confirmed vuln"):
        assert word not in text
    for sig in signals:
        if sig.kind.endswith((".input-truncated", ".input-ignored")):
            continue
        assert "review" in sig.title.lower()
        assert sig.references and all(r.startswith("https://") for r in sig.references)
        for key in ("observed", "inferred", "not_established", "next_steps"):
            assert key in sig.detail
        assert any("review priority only" in line for line in sig.detail["not_established"])


def test_next_steps_emit_no_urls_to_try():
    sig = by_kind(analyze_service_worker(
        doc("navigator.serviceWorker.register(location.search);")),
        "registration-from-input")
    joined = " ".join(sig.detail["next_steps"])
    assert "http://" not in joined and "https://" not in joined and "//" not in joined


def test_module_docstring_states_the_golden_rule():
    assert "Signals are review priorities, never verdicts" in (service_worker.__doc__ or "")


# --------------------------------------------------- ordering / determinism

def _mixed():
    return [
        doc("navigator.serviceWorker.register(location.search, {scope:'/'});",
            url=BASE + "/a"),
        doc("importScripts('https://cdn.other.test/x.js');", url=BASE + "/b"),
        doc("navigator.serviceWorker.register('/static/sw.js');", url=BASE + "/c"),
        doc("navigator.serviceWorker.register('/sw.js', {scope: '/'});",
            url=BASE + "/d"),
        doc("navigator.serviceWorker.register('/sw.js');", url=BASE + "/e"),
    ]


def test_signals_sorted_by_review_priority_highest_first():
    signals = analyze_service_worker(_mixed())
    assert signals == sort_signals(signals)
    assert [s.rank for s in signals] == sorted((s.rank for s in signals), reverse=True)
    assert signals[0].severity == "medium"


def test_output_is_deterministic_and_order_independent():
    forward = dump(analyze_service_worker(_mixed()))
    assert forward == dump(analyze_service_worker(_mixed()))
    assert forward == dump(analyze_service_worker(list(reversed(_mixed()))))


def test_identical_finding_across_documents_is_deduplicated():
    one = analyze_service_worker(
        [doc("navigator.serviceWorker.register('/sw.js', {scope:'/'});", url=BASE + "/x")])
    many = analyze_service_worker(
        [doc("navigator.serviceWorker.register('/sw.js', {scope:'/'});", url=BASE + "/x")] * 5)
    assert kinds(one) == kinds(many) == ["service_worker.broad-scope"]


def test_distinct_documents_each_get_a_signal():
    signals = analyze_service_worker([
        doc("navigator.serviceWorker.register('/sw.js', {scope:'/'});", url=BASE + "/one"),
        doc("navigator.serviceWorker.register('/sw.js', {scope:'/'});", url=BASE + "/two"),
    ])
    assert len(signals) == 2 and kindset(signals) == {"service_worker.broad-scope"}


def test_inputs_are_not_mutated():
    d = {"url": BASE + "/m",
         "html": "navigator.serviceWorker.register(location.hash);",
         "content_type": "text/html"}
    snapshot = json.dumps(d, sort_keys=True)
    analyze_service_worker(d)
    assert json.dumps(d, sort_keys=True) == snapshot


# ------------------------------------------------------------- input handling

def test_accepts_single_iterable_str_and_none():
    one = doc("navigator.serviceWorker.register('/sw.js', {scope:'/'});")
    assert kinds(analyze_service_worker(one)) == kinds(analyze_service_worker([one])) \
        == kinds(analyze_service_worker(iter((one,))))
    assert analyze_service_worker(None) == [] and analyze_service_worker([]) == []


def test_bare_string_is_coerced_to_a_document():
    sig = by_kind(analyze_service_worker(
        "navigator.serviceWorker.register('/sw.js', {scope:'/'});"), "broad-scope")
    assert sig.detail["via"] == "explicit-scope"


def test_mapping_is_coerced_to_a_document():
    sig = by_kind(analyze_service_worker(
        {"url": BASE + "/z", "html": "navigator.serviceWorker.register(window.name);"}),
        "registration-from-input")
    assert "window.name" in sig.detail["sources"]


@pytest.mark.parametrize("junk", [42, [object()], [None, 7], [object(), "x"]])
def test_junk_input_never_raises(junk):
    signals = analyze_service_worker(junk)
    assert isinstance(signals, list)
    for sig in signals:
        assert isinstance(sig, Signal)
    json.loads(dump(signals))


def test_wrong_type_items_report_input_ignored():
    signals = analyze_service_worker([object(), 7, None])
    assert "service_worker.input-ignored" in kinds(signals)
    assert by_kind(signals, "input-ignored").detail["ignored_items"] == 3


def test_document_without_html_is_empty():
    assert analyze_service_worker(doc(html=None)) == []
    assert analyze_service_worker(doc(html="")) == []


@pytest.mark.parametrize("html", [
    "navigator.serviceWorker.register(", "importScripts(",
    "navigator.serviceWorker.register('/sw.js'",
    "\x00\x01 navigator.serviceWorker.register('/sw.js', {scope:'/'})",
    "navigator.serviceWorker.register('/sw.js', {scope:'/'});" * 3,
    b"navigator.serviceWorker.register('/sw.js', {scope:'/'});",
])
def test_odd_documents_never_crash(html):
    signals = analyze_service_worker(doc(html))
    for sig in signals:
        assert isinstance(sig, Signal) and len(sig.location) <= 300
    json.loads(dump(signals))


# ----------------------------------------------------------------- caps

def test_document_cap_is_reported():
    many = [doc("var page = 1;", url=f"{BASE}/list{i}") for i in range(MAX_DOCUMENTS + 3)]
    signals = analyze_service_worker(many)
    trunc = by_kind(signals, "input-truncated")
    assert trunc.detail["dropped_documents"] == 3


def test_signal_cap_bounds_output():
    many = [doc("navigator.serviceWorker.register('/sw.js', {scope:'/'});",
                url=f"{BASE}/x{i}")
            for i in range(MAX_SIGNALS + 50)]
    signals = analyze_service_worker(many)
    assert len(signals) <= MAX_SIGNALS + 1
    assert "service_worker.input-truncated" in kinds(signals)


def test_match_cap_is_reported():
    html = "navigator.serviceWorker.register(location.search, {scope:'/'});" * 3000
    signals = analyze_service_worker(doc(html))
    assert "service_worker.input-truncated" in kinds(signals)
    assert by_kind(signals, "input-truncated").detail["match_cap_reached"] is True


def test_huge_document_does_not_blow_up():
    html = ";".join(
        f"navigator.serviceWorker.register('/sw{i}.js', {{scope:'/'}})"
        for i in range(20_000))
    signals = analyze_service_worker(doc(html))
    assert isinstance(signals, list) and all(isinstance(s, Signal) for s in signals)


def test_one_megabyte_of_hostile_input_is_quick():
    blob = ("navigator.serviceWorker.register(location.search, {scope:'/'});"
            + "(" * 50 + ")" * 50) * 12_000
    hostile = doc(blob, url=BASE + "/big", content_type="text/html")
    start = time.perf_counter()
    signals = analyze_service_worker([hostile] + [
        doc("importScripts('//cdn.other.test/a.js');", url=f"{BASE}/q{i}")
        for i in range(100)])
    assert time.perf_counter() - start < 3.0
    assert isinstance(signals, list) and len(signals) <= MAX_SIGNALS + 1
    json.loads(dump(signals))


@pytest.mark.parametrize("value", [
    "location.search\r\nX-Injected: 1", "location.\x00hash",
    "\u202elocation.search", "location.search" + "x" * 5000,
])
def test_hostile_values_stay_printable(value):
    signals = analyze_service_worker(doc(f"navigator.serviceWorker.register({value});"))
    for sig in signals:
        for text in strings(sig.to_dict()):
            assert text.isprintable() and len(text) <= 400, repr(text[:80])
    json.loads(dump(signals))


# ------------------------------------------------------------- module contract

def test_contract_and_kinds_are_declared():
    produced = set(kinds(analyze_service_worker(_mixed())))
    assert produced <= set(KINDS)
    reach = set(kinds(analyze_service_worker([
        doc("navigator.serviceWorker.register('/sw.js', {scope:'/'});"),   # broad-scope
        doc("navigator.serviceWorker.register(location.search);"),         # from-input
        doc("importScripts('https://cdn.other.test/x.js');"),              # offsite
        doc("navigator.serviceWorker.register('/static/sw.js');"),         # present
    ] + [object()])))                                                      # input-ignored
    assert reach == {
        "service_worker.broad-scope",
        "service_worker.registration-from-input",
        "service_worker.offsite-importscripts",
        "service_worker.registration-present",
        "service_worker.input-ignored",
    }
    for sig in analyze_service_worker(_mixed()):
        assert sig.analyzer == ANALYZER and sig.kind in KINDS


def test_module_is_offline_and_standard_library_only():
    with open(service_worker.__file__, encoding="utf-8") as handle:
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
    assert set(service_worker.__all__) <= set(dir(service_worker))
