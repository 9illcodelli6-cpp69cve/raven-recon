"""<meta http-equiv="refresh"> redirect review surface: off-origin, param-sourced,
protocol-relative / non-http(s) scheme, and immediate off-origin bounce targets.

Every signal is a REVIEW PRIORITY, never a verdict: these tests check that the
analyzer flags the researcher's own captured <meta refresh> markup without
inventing any redirect payload, stays quiet on same-origin / absent refreshes,
bounds hostile input, is deterministic, never leaks a credential, and keeps its
kinds in the distinct meta_refresh.* namespace.
"""
import ast
import json
import time

import pytest

from raven.analyzers import client_redirect, meta_refresh
from raven.analyzers.base import Signal, sort_signals
from raven.analyzers.meta_refresh import (
    ANALYZER,
    KINDS,
    MAX_DOCUMENTS,
    MAX_SIGNALS,
    MAX_TAGS_PER_DOC,
    CapturedDocument,
    analyze_meta_refresh,
)

BASE = "https://app.example.com"
# Fake secrets assembled from pieces so no credential-shaped literal exists here.
TOKEN = "QUERYTOKEN" + "1234567890AB"
FAKE_JWT = "ey" + "J" + "a" * 20 + "." + "b" * 24 + "." + "c" * 24
FAKE_KEY = "sk_" + "live_" + "a" * 24


def doc(html=None, url=BASE + "/p", content_type=None):
    return CapturedDocument(url=url, html=html, content_type=content_type)


def meta(content, http_equiv="refresh", quote='"'):
    return f'<meta http-equiv={quote}{http_equiv}{quote} content="{content}">'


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


# ------------------------------------------------- happy path: off-origin

def test_off_origin_refresh_is_flagged():
    sig = by_kind(analyze_meta_refresh(doc(
        meta("3; url=https://partner.example/landing"))), "off-origin")
    assert sig.severity == "low" and sig.confidence == pytest.approx(0.5)
    assert sig.detail["off_origin"] is True
    assert sig.detail["target_host"] == "partner.example"
    assert sig.detail["delay"] == 3
    assert kindset(analyze_meta_refresh(doc(
        meta("3; url=https://partner.example/landing")))) == {"meta_refresh.off-origin"}


def test_cross_scheme_same_host_is_off_origin():
    # http:// target captured on an https:// document is a different origin.
    sig = by_kind(analyze_meta_refresh(doc(
        meta("0; url=http://app.example.com/home"), url=BASE + "/x")), "off-origin")
    assert sig.detail["off_origin"] is True


def test_off_origin_without_document_url_still_flags():
    sig = by_kind(analyze_meta_refresh(
        CapturedDocument(url=None, html=meta("1; url=https://elsewhere.example/"))),
        "off-origin")
    assert sig.detail["off_origin"] is True


# ----------------------------------------------- param-sourced target

def test_query_string_target_is_param_target():
    sig = by_kind(analyze_meta_refresh(doc(
        meta("0; url=/welcome?next=/account"))), "param-target")
    assert sig.severity == "low" and sig.detail["has_query"] is True
    assert sig.detail["parameter_derived"] is True


def test_template_marker_target_is_param_target():
    sig = by_kind(analyze_meta_refresh(doc(
        meta("0; url=/go/${ redirectTarget }"))), "param-target")
    assert sig.detail["template_marker"] is True and sig.detail["parameter_derived"] is True


# --------------------------------------------- protocol-relative / scheme

def test_protocol_relative_target_is_scheme_target():
    signals = analyze_meta_refresh(doc(meta("0; url=//cdn.other.example/go")))
    sig = by_kind(signals, "scheme-target")
    assert sig.severity == "medium" and sig.detail["protocol_relative"] is True
    # a protocol-relative host that differs is also off-origin
    assert "meta_refresh.off-origin" in kinds(signals)


@pytest.mark.parametrize("prefix", ["//", "/\\", "\\/", "\\\\"])
def test_backslash_protocol_relative_shapes_flag(prefix):
    sig = by_kind(analyze_meta_refresh(doc(
        meta(f"0; url={prefix}evil.example/"))), "scheme-target")
    assert sig.detail["protocol_relative"] is True


@pytest.mark.parametrize("scheme", ["ftp", "data", "mailto"])
def test_non_http_scheme_target_is_scheme_target(scheme):
    sig = by_kind(analyze_meta_refresh(doc(
        meta(f"0; url={scheme}:something-captured"))), "scheme-target")
    assert sig.detail["non_http_scheme"] is True and sig.detail["scheme"] == scheme


# ----------------------------------------------- immediate off-origin bounce

def test_zero_second_off_origin_is_immediate_offsite():
    signals = analyze_meta_refresh(doc(meta("0;url=https://partner.example/landing")))
    sig = by_kind(signals, "immediate-offsite")
    assert sig.severity == "medium" and sig.confidence == pytest.approx(0.6)
    assert sig.detail["delay"] == 0 and sig.detail["off_origin"] is True
    # the off-origin signal is emitted alongside it
    assert "meta_refresh.off-origin" in kinds(signals)


def test_nonzero_delay_off_origin_is_not_immediate():
    signals = analyze_meta_refresh(doc(meta("5; url=https://partner.example/")))
    assert "meta_refresh.immediate-offsite" not in kinds(signals)
    assert "meta_refresh.off-origin" in kinds(signals)


def test_immediate_offsite_is_highest_priority_in_a_tag():
    signals = analyze_meta_refresh(doc(meta("0;url=//evil.example/go")))
    assert signals[0].severity == "medium"
    assert "meta_refresh.immediate-offsite" in kinds(signals)


# ----------------------------------------------------------- clean input

def test_same_origin_refresh_makes_no_signal():
    assert analyze_meta_refresh(doc(meta("5; url=https://app.example.com/home"))) == []


def test_same_origin_relative_refresh_makes_no_signal():
    assert analyze_meta_refresh(doc(meta("0; url=/account/home"))) == []


def test_same_origin_explicit_default_port_is_not_off_origin():
    assert analyze_meta_refresh(doc(
        meta("0; url=https://app.example.com:443/home"), url=BASE + "/p")) == []


def test_no_meta_refresh_makes_no_signal():
    html = ("<html><head><title>hi</title>"
            "<meta charset='utf-8'><meta name='refresh' content='0;url=//x.example/'>"
            "</head><body>ok</body></html>")
    assert analyze_meta_refresh(doc(html)) == []


def test_refresh_without_url_is_ignored():
    assert analyze_meta_refresh(doc(meta("5"))) == []
    assert analyze_meta_refresh(doc(meta("30"))) == []


def test_empty_list_and_none_make_no_signals():
    assert analyze_meta_refresh([]) == []
    assert analyze_meta_refresh(None) == []


def test_document_without_html_is_empty():
    assert analyze_meta_refresh(doc(html=None)) == []
    assert analyze_meta_refresh(doc(html="")) == []


def test_meta_not_scanned_in_javascript_content_type():
    signals = analyze_meta_refresh(doc(
        "var s = '" + meta("0;url=https://evil.example/") + "';",
        content_type="application/javascript"))
    assert signals == []


# ----------------------------------------------------------- credential safety

def test_query_token_in_target_is_redacted():
    signals = analyze_meta_refresh(doc(
        meta(f"0; url=https://x.example/cb?access_token={TOKEN}")))
    assert signals and TOKEN not in dump(signals)
    assert "access_token=" in dump(signals)       # key kept, value masked


@pytest.mark.parametrize("secret", [FAKE_JWT, FAKE_KEY])
def test_credential_shaped_value_is_redacted(secret):
    signals = analyze_meta_refresh(doc(
        meta(f"0; url=https://x.example/{secret}")))
    assert secret not in dump(signals)


def test_evidence_is_clipped_and_single_line():
    html = meta("0; url=https://x.example/" + "a" * 500)
    sig = analyze_meta_refresh(doc(html))[0]
    assert len(sig.evidence) <= 160 and "\n" not in sig.evidence


# ------------------------------------------------- neutral wording / contract

def test_titles_and_detail_are_neutral():
    signals = analyze_meta_refresh([
        doc(meta("0; url=https://evil.example/")),
        doc(meta("0; url=//cdn.other.example/go")),
        doc(meta("0; url=/go?next=x")),
    ])
    assert signals
    text = dump(signals).lower()
    for word in ("vulnerable", "exploit", "verdict", "payload", "malicious", "0wn"):
        assert word not in text
    for sig in signals:
        assert "review" in sig.title.lower()
        assert sig.references and all(r.startswith("https://") for r in sig.references)
        for key in ("observed", "inferred", "not_established", "next_steps"):
            assert key in sig.detail
        assert any("review priority only" in line for line in sig.detail["not_established"])


def test_next_steps_emit_no_urls_to_try():
    sig = by_kind(analyze_meta_refresh(doc(meta("0; url=https://evil.example/"))),
                  "off-origin")
    joined = " ".join(sig.detail["next_steps"])
    assert "http://" not in joined and "https://" not in joined and "//" not in joined


def test_module_docstring_states_the_golden_rule():
    assert "Signals are review priorities, never verdicts" in (meta_refresh.__doc__ or "")


# --------------------------------------------------- ordering / determinism

def _mixed():
    return [
        doc(meta("0; url=https://evil.example/"), url=BASE + "/a"),
        doc(meta("0; url=//cdn.other.example/go"), url=BASE + "/b"),
        doc(meta("0; url=/go?next=x"), url=BASE + "/c"),
        doc(meta("5; url=https://partner.example/"), url=BASE + "/d"),
        doc(meta("3; url=/local/home"), url=BASE + "/e"),   # same-origin -> quiet
    ]


def test_signals_sorted_by_review_priority_highest_first():
    signals = analyze_meta_refresh(_mixed())
    assert signals == sort_signals(signals)
    assert [s.rank for s in signals] == sorted((s.rank for s in signals), reverse=True)
    assert signals[0].severity == "medium"


def test_output_is_deterministic_and_order_independent():
    forward = dump(analyze_meta_refresh(_mixed()))
    assert forward == dump(analyze_meta_refresh(_mixed()))
    assert forward == dump(analyze_meta_refresh(list(reversed(_mixed()))))


def test_identical_finding_across_documents_is_deduplicated():
    one = analyze_meta_refresh([doc(meta("3; url=https://p.example/"), url=BASE + "/x")])
    many = analyze_meta_refresh([doc(meta("3; url=https://p.example/"), url=BASE + "/x")] * 5)
    assert kinds(one) == kinds(many) == ["meta_refresh.off-origin"]


def test_distinct_documents_each_get_a_signal():
    signals = analyze_meta_refresh([
        doc(meta("3; url=https://p.example/"), url=BASE + "/one"),
        doc(meta("3; url=https://p.example/"), url=BASE + "/two"),
    ])
    assert len(signals) == 2 and kindset(signals) == {"meta_refresh.off-origin"}


def test_inputs_are_not_mutated():
    d = {"url": BASE + "/m", "html": meta("0; url=https://evil.example/"),
         "content_type": "text/html"}
    snapshot = json.dumps(d, sort_keys=True)
    analyze_meta_refresh(d)
    assert json.dumps(d, sort_keys=True) == snapshot


# ------------------------------------------------------------- input handling

def test_accepts_single_iterable_str_and_none():
    one = doc(meta("0; url=https://evil.example/"))
    assert kinds(analyze_meta_refresh(one)) == kinds(analyze_meta_refresh([one])) \
        == kinds(analyze_meta_refresh(iter((one,))))
    assert analyze_meta_refresh(None) == [] and analyze_meta_refresh([]) == []


def test_bare_string_is_coerced_to_a_document():
    sig = by_kind(analyze_meta_refresh(meta("0; url=//evil.example/")), "scheme-target")
    assert sig.detail["protocol_relative"] is True


def test_mapping_is_coerced_to_a_document():
    sig = by_kind(analyze_meta_refresh(
        {"url": BASE + "/z", "html": meta("0; url=https://evil.example/")}),
        "off-origin")
    assert sig.detail["target_host"] == "evil.example"


@pytest.mark.parametrize("junk", [42, [object()], [None, 7], [object(), "x"]])
def test_junk_input_never_raises(junk):
    signals = analyze_meta_refresh(junk)
    assert isinstance(signals, list)
    for sig in signals:
        assert isinstance(sig, Signal)
    json.loads(dump(signals))


def test_wrong_type_items_report_input_ignored():
    signals = analyze_meta_refresh([object(), 7, None])
    assert "meta_refresh.input-ignored" in kinds(signals)
    assert by_kind(signals, "input-ignored").detail["ignored_items"] == 3


@pytest.mark.parametrize("html", [
    "<meta http-equiv=refresh content=", "<meta http-equiv='refresh'>",
    "<meta http-equiv=\"refresh\" content=\"0;url=\">",
    "<meta http-equiv=refresh content='0;url=" + "/" * 50 + "\\" * 50 + "'>",
    "\x00\x01<meta http-equiv=refresh content='0;url=//evil.example/'>",
    b"<meta http-equiv=refresh content='0;url=https://evil.example/'>",
    "<meta http-equiv=refresh content='0;url=//evil.example/'" * 3,
])
def test_odd_documents_never_crash(html):
    signals = analyze_meta_refresh(doc(html))
    for sig in signals:
        assert isinstance(sig, Signal) and len(sig.location) <= 300
    json.loads(dump(signals))


# ----------------------------------------------------------------- caps

def test_document_cap_is_reported():
    many = [doc("<p>page</p>", url=f"{BASE}/list{i}") for i in range(MAX_DOCUMENTS + 3)]
    signals = analyze_meta_refresh(many)
    trunc = by_kind(signals, "input-truncated")
    assert trunc.detail["dropped_documents"] == 3


def test_tag_cap_per_document_is_reported():
    html = "<html>" + meta("0; url=https://evil.example/") * (MAX_TAGS_PER_DOC + 5) + "</html>"
    signals = analyze_meta_refresh(doc(html))
    assert by_kind(signals, "input-truncated").detail["tag_cap_reached"] is True


def test_signal_cap_bounds_output():
    many = [doc(meta(f"0; url=https://h{i}.example/"), url=f"{BASE}/x{i}")
            for i in range(MAX_SIGNALS + 50)]
    signals = analyze_meta_refresh(many)
    assert len(signals) <= MAX_SIGNALS + 1
    assert "meta_refresh.input-truncated" in kinds(signals)


def test_oversized_html_is_bounded_via_max_input_chars():
    # A reviewable tag placed past the MAX_INPUT_CHARS cap is never scanned.
    filler = "x" * meta_refresh.MAX_HTML_CHARS
    html = filler + meta("0; url=https://beyond-the-cap.example/")
    assert meta_refresh.MAX_HTML_CHARS == meta_refresh.MAX_INPUT_CHARS
    signals = analyze_meta_refresh(doc(html, content_type="text/html"))
    assert signals == []


def test_one_megabyte_of_hostile_input_is_quick():
    blob = ("<div>" + "/" * 40 + "\\" * 40 + "</div>") * 15_000
    hostile = doc(blob + meta("0; url=https://evil.example/" + "a" * 100_000),
                  url=BASE + "/big", content_type="text/html")
    start = time.perf_counter()
    signals = analyze_meta_refresh([hostile] + [
        doc(meta("0; url=//h.example/"), url=f"{BASE}/q{i}") for i in range(100)])
    assert time.perf_counter() - start < 3.0
    assert isinstance(signals, list) and len(signals) <= MAX_SIGNALS + 1
    json.loads(dump(signals))


@pytest.mark.parametrize("target", [
    "https://evil.example/\r\nX-Injected: 1", "//evil.\x00example/",
    "\u202ehttps://evil.example/", "https://evil.example/" + "x" * 5000,
])
def test_hostile_targets_stay_printable(target):
    signals = analyze_meta_refresh(doc(meta(f"0; url={target}")))
    for sig in signals:
        for text in strings(sig.to_dict()):
            assert text.isprintable() and len(text) <= 400, repr(text[:80])
    json.loads(dump(signals))


# ------------------------------------------------------------- module contract

def test_captured_document_is_reused_from_client_redirect():
    # Same dataclass object, same fields (url, html, content_type) — not reinvented.
    assert CapturedDocument is client_redirect.CapturedDocument
    assert [f for f in CapturedDocument.__dataclass_fields__] == ["url", "html", "content_type"]


def test_kinds_are_distinct_from_neighbour_namespaces():
    assert all(k.startswith("meta_refresh.") for k in KINDS)
    assert not (set(KINDS) & set(client_redirect.KINDS))


def test_contract_and_kinds_are_declared():
    produced = set(kinds(analyze_meta_refresh(_mixed())))
    assert produced <= set(KINDS)
    reach = set(kinds(analyze_meta_refresh([
        doc(meta("3; url=https://z.example/")),            # off-origin
        doc(meta("0; url=/go?next=x")),                    # param-target
        doc(meta("0; url=//cdn.other.example/")),          # scheme-target (+ off-origin)
        doc(meta("0; url=https://z.example/")),            # immediate-offsite (+ off-origin)
    ] + [object()])))                                      # input-ignored
    assert reach == {
        "meta_refresh.off-origin",
        "meta_refresh.param-target",
        "meta_refresh.scheme-target",
        "meta_refresh.immediate-offsite",
        "meta_refresh.input-ignored",
    }
    for sig in analyze_meta_refresh(_mixed()):
        assert sig.analyzer == ANALYZER and sig.kind in KINDS


def test_module_is_offline_and_standard_library_only():
    with open(meta_refresh.__file__, encoding="utf-8") as handle:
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
    assert set(meta_refresh.__all__) <= set(dir(meta_refresh))
