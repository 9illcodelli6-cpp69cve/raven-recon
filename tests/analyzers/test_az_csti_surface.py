"""CSTI surface map: client-side template-injection review markers in captured
HTML — framework contexts paired with interpolation shapes, raw-HTML bindings,
other client delimiters, redaction and caps.

Every signal is a REVIEW PRIORITY, never a verdict. These tests check that the
analyzer flags the researcher's OWN captured HTML that runs a client template
framework and carries interpolation/binding shapes, without inventing or
evaluating any payload, that it stays quiet on framework-free input, bounds
hostile input, and never leaks a credential.

The delimiter pairs and markers used as fixtures are assembled from individual
characters / benign names so that no crafted template payload is written out;
they stand for the markup a researcher would already have captured.
"""
import ast
import json
import time

import pytest

from raven.analyzers import csti_surface
from raven.analyzers.base import Signal, sort_signals
from raven.analyzers.csti_surface import (
    ANALYZER,
    KINDS,
    MAX_DOCUMENTS,
    MAX_HTML_CHARS,
    MAX_SIGNALS,
    CapturedDocument,
    analyze_csti_surface,
)

BASE = "https://app.example.com"

# Delimiter pairs assembled from characters (never a crafted literal in source).
OB, CB = "{" + "{", "}" + "}"            # {{ }}
BO, BC = "[" + "[", "]" + "]"            # [[ ]]
DL, BR = "$" + "{", "}"                  # ${ }

# Fake secrets assembled from pieces so no credential-shaped literal exists here.
SECRET = "S3cr" + "etSessionValue" + "9" * 10
TOKEN = "QUERYTOKEN" + "1234567890"
FAKE_JWT = "ey" + "J" + "a" * 20 + "." + "b" * 24 + "." + "c" * 24
FAKE_KEY = "sk_" + "live_" + "a" * 24


def doc(html=None, url=None, content_type=None):
    return CapturedDocument(url=url, html=html, content_type=content_type)


def interp(inner="user.name"):
    """A benign double-brace interpolation as a researcher would capture it."""
    return OB + " " + inner + " " + CB


def brackets(inner="user.name"):
    return BO + " " + inner + " " + BC


def dollar(inner="user.name"):
    return DL + inner + BR


ANGULAR_CTX = '<html ng-app="shop"><body ng-controller="Main">'
VUE_CTX = '<div id="app"><span v-if="ok"></span><a :href="u">x</a>'


def kinds(signals):
    return [s.kind for s in signals]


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


# ------------------------------------------------ angular / vue interpolation

def test_angular_context_with_interpolation_is_flagged():
    html = ANGULAR_CTX + "<p>" + interp() + "</p></body></html>"
    sig = by_kind(analyze_csti_surface(doc(html, url=f"{BASE}/p")),
                  "angular-interpolation")
    assert sig.severity == "low" and sig.confidence == pytest.approx(0.5)
    assert sig.detail["framework"] == "AngularJS"
    assert sig.detail["shape"] == "{" + "{ }" + "}"
    assert "ng-app" in sig.detail["markers"]
    assert interp() in sig.evidence


def test_vue_context_with_interpolation_is_flagged():
    html = VUE_CTX + "<p>" + interp() + "</p></div>"
    sig = by_kind(analyze_csti_surface(doc(html, url=f"{BASE}/v")),
                  "vue-template")
    assert sig.severity == "low" and sig.detail["framework"] == "Vue"
    assert any(m.startswith("v-") or m.startswith(":") for m in sig.detail["markers"])


def test_both_frameworks_present_emit_both_kinds():
    html = ANGULAR_CTX + VUE_CTX + interp() + "</div></body></html>"
    produced = set(kinds(analyze_csti_surface(doc(html, url=f"{BASE}/x"))))
    assert "csti_surface.angular-interpolation" in produced
    assert "csti_surface.vue-template" in produced


def test_interpolation_without_a_framework_is_not_flagged():
    # Generic mustache with no client-framework marker is distinct from CSTI.
    assert analyze_csti_surface(doc("<div><p>" + interp() + "</p></div>")) == []


def test_framework_without_interpolation_emits_no_interpolation_signal():
    html = VUE_CTX + "<p>static text</p></div>"
    signals = analyze_csti_surface(doc(html))
    assert "csti_surface.vue-template" not in kinds(signals)
    assert "csti_surface.angular-interpolation" not in kinds(signals)


def test_occurrences_are_counted():
    html = ANGULAR_CTX + interp("a") + interp("b") + interp("c") + "</body></html>"
    sig = by_kind(analyze_csti_surface(doc(html)), "angular-interpolation")
    assert sig.detail["occurrences"] == 3


# ------------------------------------------------------- unescaped bindings

@pytest.mark.parametrize("attr, framework", [
    ("v-html", "Vue"),
    ("ng-bind-html", "AngularJS"),
    ("[innerHTML]", "Angular"),
])
def test_raw_html_binding_is_flagged(attr, framework):
    html = f'<div {attr}="msg">x</div>'
    sig = by_kind(analyze_csti_surface(doc(html, url=f"{BASE}/b")),
                  "unescaped-binding")
    assert sig.severity == "medium" and sig.confidence == pytest.approx(0.55)
    assert sig.detail["directive"] == attr and sig.detail["framework"] == framework


def test_ng_bind_html_unsafe_variant_is_flagged():
    sig = by_kind(analyze_csti_surface(doc('<p ng-bind-html-unsafe="m">x</p>')),
                  "unescaped-binding")
    assert sig.detail["directive"] == "ng-bind-html"


def test_binding_has_higher_review_priority_than_interpolation():
    html = ANGULAR_CTX + '<p ng-bind-html="m">' + interp() + "</p></body></html>"
    signals = analyze_csti_surface(doc(html))
    assert signals[0].kind == "csti_surface.unescaped-binding"
    assert signals[0].severity == "medium"


# ----------------------------------------------------- client-template-marker

def test_double_bracket_delimiter_in_context_is_flagged():
    html = ANGULAR_CTX + "<p>" + brackets() + "</p></body></html>"
    sig = by_kind(analyze_csti_surface(doc(html)), "client-template-marker")
    assert sig.detail["delimiter"] == "[" + "[ ]" + "]"
    assert sig.severity == "low"


def test_dollar_brace_in_attribute_in_context_is_flagged():
    html = ANGULAR_CTX + '<a data-url="' + dollar() + '">t</a></body></html>'
    sig = by_kind(analyze_csti_surface(doc(html)), "client-template-marker")
    assert sig.detail["delimiter"] == "$" + "{ }"


def test_dollar_brace_outside_an_attribute_is_not_flagged():
    html = ANGULAR_CTX + "<script>var t = " + dollar() + ";</script></body></html>"
    signals = analyze_csti_surface(doc(html))
    assert "csti_surface.client-template-marker" not in kinds(signals)


def test_delimiters_without_a_framework_are_not_flagged():
    assert analyze_csti_surface(doc("<div>" + brackets() + "</div>")) == []
    assert analyze_csti_surface(
        doc('<div><a data-u="' + dollar() + '">x</a></div>')) == []


# --------------------------------------------------------------- neutrality

def test_title_and_contract_are_neutral():
    html = ANGULAR_CTX + '<p ng-bind-html="m">' + interp() + "</p></body></html>"
    signals = analyze_csti_surface(doc(html))
    text = dump(signals).lower()
    for word in ("vulnerable", "exploitable", "payload", "confirmed", "0wn"):
        assert word not in text
    for sig in signals:
        assert sig.analyzer == ANALYZER and sig.kind in KINDS
        assert "review candidate" in sig.title.lower()
        for key in ("observed", "inferred", "not_established", "next_steps"):
            assert key in sig.detail
        assert any("review priority only" in line
                   for line in sig.detail["not_established"])


def test_next_steps_do_not_invent_or_evaluate_a_payload():
    html = ANGULAR_CTX + "<p>" + interp() + "</p></body></html>"
    sig = by_kind(analyze_csti_surface(doc(html)), "angular-interpolation")
    joined = " ".join(sig.detail["next_steps"]).lower()
    for token in (OB, DL, BO, "49", "7*7", "7 * 7", "constructor"):
        assert token not in joined


# ----------------------------------------------------------- credential safety

def test_token_in_a_binding_value_is_redacted():
    html = '<b v-html="/cb?access_token=' + TOKEN + '">x</b>'
    signals = analyze_csti_surface(doc(html))
    assert signals and TOKEN not in dump(signals)


def test_userinfo_in_a_binding_value_is_redacted():
    html = '<b v-html="https://u:' + SECRET + '@host.example/x">y</b>'
    signals = analyze_csti_surface(doc(html))
    assert signals and SECRET not in dump(signals)


@pytest.mark.parametrize("secret", [FAKE_JWT, FAKE_KEY])
def test_credential_shaped_token_in_markup_is_redacted(secret):
    html = '<b v-html="' + secret + '">z</b>'
    signals = analyze_csti_surface(doc(html))
    assert signals and secret not in dump(signals)


def test_evidence_is_clipped_and_single_line():
    html = ANGULAR_CTX + "<p>" + OB + " " + "a" * 250 + " " + CB + "</p></body></html>"
    sig = by_kind(analyze_csti_surface(doc(html)), "angular-interpolation")
    assert len(sig.evidence) <= 160 and "\n" not in sig.evidence


# ----------------------------------------------------- ordering / determinism

def _mixed():
    return [
        doc(ANGULAR_CTX + '<p ng-bind-html="m">x</p></body></html>', url=f"{BASE}/a"),
        doc(ANGULAR_CTX + "<p>" + interp() + "</p></body></html>", url=f"{BASE}/b"),
        doc(VUE_CTX + "<p>" + interp() + "</p></div>", url=f"{BASE}/c"),
        doc(ANGULAR_CTX + "<p>" + brackets() + "</p></body></html>", url=f"{BASE}/d"),
    ]


def test_signals_sorted_by_review_priority_highest_first():
    signals = analyze_csti_surface(_mixed())
    assert signals == sort_signals(signals)
    assert [s.rank for s in signals] == sorted((s.rank for s in signals), reverse=True)
    assert signals[0].kind == "csti_surface.unescaped-binding"
    assert signals[0].severity == "medium"


def test_output_is_deterministic_and_order_independent():
    forward = dump(analyze_csti_surface(_mixed()))
    assert forward == dump(analyze_csti_surface(_mixed()))
    assert forward == dump(analyze_csti_surface(list(reversed(_mixed()))))


def test_identical_document_is_deduplicated():
    html = ANGULAR_CTX + "<p>" + interp() + "</p></body></html>"
    one = analyze_csti_surface([doc(html, url=f"{BASE}/x")])
    many = analyze_csti_surface([doc(html, url=f"{BASE}/x")] * 5)
    assert kinds(one) == kinds(many) == ["csti_surface.angular-interpolation"]


# ------------------------------------------------------------- input handling

def test_accepts_single_iterable_and_none():
    one = doc(ANGULAR_CTX + "<p>" + interp() + "</p></body></html>")
    assert kinds(analyze_csti_surface(one)) == kinds(analyze_csti_surface([one])) \
        == kinds(analyze_csti_surface(iter((one,))))
    assert analyze_csti_surface(None) == [] and analyze_csti_surface([]) == []


def test_dict_str_and_bytes_inputs_are_coerced_not_raised():
    html = ANGULAR_CTX + "<p>" + interp() + "</p></body></html>"
    from_dict = analyze_csti_surface({"url": f"{BASE}/x", "html": html})
    from_str = analyze_csti_surface(html)
    from_bytes = analyze_csti_surface(html.encode("utf-8"))
    assert kinds(from_dict) == kinds(from_str) == kinds(from_bytes) \
        == ["csti_surface.angular-interpolation"]


def test_dict_body_alias_is_read():
    html = ANGULAR_CTX + "<p>" + interp() + "</p></body></html>"
    assert kinds(analyze_csti_surface({"body": html})) \
        == ["csti_surface.angular-interpolation"]


@pytest.mark.parametrize("bad", [42, object(), 3.14])
def test_uncoercible_items_are_reported_not_raised(bad):
    signals = analyze_csti_surface([bad])
    assert kinds(signals) == ["csti_surface.input-ignored"]
    assert signals[0].detail["ignored_items"] == 1


def test_document_without_html_is_empty():
    assert analyze_csti_surface(doc()) == []
    assert analyze_csti_surface(doc(html="")) == []


def test_inputs_are_not_mutated():
    html = ANGULAR_CTX + "<p>" + interp() + "</p></body></html>"
    payload = {"url": f"{BASE}/x", "html": html}
    snapshot = json.dumps(payload, sort_keys=True)
    analyze_csti_surface(payload)
    assert json.dumps(payload, sort_keys=True) == snapshot


@pytest.mark.parametrize("url", [
    "not a url", "ftp://[::1", "//evil.example/x", "/relative/path",
    "https://" + "a" * 20000 + "/x",
])
def test_odd_urls_never_crash(url):
    html = ANGULAR_CTX + "<p>" + interp() + "</p></body></html>"
    signals = analyze_csti_surface(doc(html, url=url))
    for sig in signals:
        assert isinstance(sig, Signal) and len(sig.location) <= 300
    json.loads(dump(signals))


# ------------------------------------------------------------------- caps

def test_document_cap_is_reported():
    # Framework-free fillers produce no signals, so the document cap (not the
    # signal cap) is the limit being exercised here.
    many = [doc("<p>nothing to see</p>", url=f"{BASE}/p{i}")
            for i in range(MAX_DOCUMENTS + 3)]
    trunc = by_kind(analyze_csti_surface(many), "input-truncated")
    assert trunc.detail["dropped_documents"] == 3


def test_html_truncation_is_reported():
    big = ANGULAR_CTX + "<p>" + interp() + "</p>" + ("x" * (MAX_HTML_CHARS + 10))
    trunc = by_kind(analyze_csti_surface(doc(big)), "input-truncated")
    assert trunc.detail["truncated_documents"] == 1


def test_signal_cap_bounds_output():
    html = ANGULAR_CTX + "<p>" + interp() + "</p></body></html>"
    many = [doc(html, url=f"{BASE}/p{i}") for i in range(MAX_SIGNALS + 50)]
    signals = analyze_csti_surface(many)
    assert len(signals) <= MAX_SIGNALS + 1
    assert "csti_surface.input-truncated" in kinds(signals)


def test_many_shapes_in_one_document_are_bounded():
    html = ANGULAR_CTX + interp("x") * 50_000 + "</body></html>"
    signals = analyze_csti_surface(doc(html))
    assert isinstance(signals, list) and all(isinstance(s, Signal) for s in signals)
    sig = by_kind(signals, "angular-interpolation")
    assert sig.detail["occurrences"] <= 10_000


def test_one_megabyte_of_hostile_input_is_quick():
    blob = ("<" * 300_000) + ("[" * 300_000) + (OB + "a" * 20 + CB) * 10_000
    hostile = doc(ANGULAR_CTX + blob + "</body></html>", url=f"{BASE}/big")
    clean = doc(ANGULAR_CTX + "<p>" + interp() + "</p></body></html>")
    start = time.perf_counter()
    signals = analyze_csti_surface([hostile] + [clean] * 50)
    assert time.perf_counter() - start < 3.0
    assert isinstance(signals, list) and len(dump(signals)) < 400_000


@pytest.mark.parametrize("snippet", [
    "a\r\nX-Injected: 1", "a\x00b", "\u202e evil", "x" * 5000, "例え.テスト",
])
def test_hostile_markup_stays_printable(snippet):
    html = ANGULAR_CTX + "<p>" + OB + " " + snippet + " " + CB + "</p></body></html>"
    signals = analyze_csti_surface(doc(html))
    for sig in signals:
        for text in strings(sig.to_dict()):
            assert text.isprintable() and len(text) <= 400, repr(text[:80])
    json.loads(dump(signals))


# ------------------------------------------------------------- module contract

def test_module_docstring_states_the_golden_rule():
    assert "Signals are review priorities, never verdicts" in (csti_surface.__doc__ or "")


def test_module_is_offline_and_standard_library_only():
    with open(csti_surface.__file__, encoding="utf-8") as handle:
        source = handle.read()
    tree = ast.parse(source)
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            imported.add((node.module or "").split(".")[0])
    assert imported <= {"__future__", "re", "dataclasses", "typing", "urllib", "raven"}
    for banned in ("socket", "subprocess", "os", "requests", "http", "pickle",
                   "ctypes", "json"):
        assert banned not in imported
    names = {node.id for node in ast.walk(tree) if isinstance(node, ast.Name)}
    assert not names & {"eval", "exec", "open", "compile", "__import__"}
    for forbidden in ("eval(", "exec(", "open(", "subprocess", "socket.",
                      "urlopen", "pickle", "marshal"):
        assert forbidden not in source
    assert set(csti_surface.__all__) <= set(dir(csti_surface))


def test_all_emitted_kinds_are_declared():
    produced = set(kinds(analyze_csti_surface(_mixed())))
    produced |= {"csti_surface.input-truncated", "csti_surface.input-ignored"}
    assert produced <= set(KINDS)


def test_kinds_are_unique_and_prefixed():
    assert len(KINDS) == len(set(KINDS))
    assert all(k.startswith(ANALYZER + ".") for k in KINDS)
