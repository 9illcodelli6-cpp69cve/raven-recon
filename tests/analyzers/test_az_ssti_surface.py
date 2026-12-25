"""SSTI surface map: template-expression shapes in captured inputs, reflection,
templating-context markers, redaction and caps.

Every signal is a REVIEW PRIORITY, never a verdict. These tests check that the
analyzer flags the researcher's OWN captured inputs whose values carry a
template-expression shape (and those reflected in a captured response), without
inventing or evaluating any payload, that it stays quiet on clean input, bounds
hostile input, and never leaks a credential.

The delimiter pairs used as fixtures are assembled from individual characters so
that no crafted template literal is written out; they stand for the shape a
researcher would already have captured, with benign variable-name content only.
"""
import ast
import json
import time

import pytest

from raven.analyzers import ssti_surface
from raven.analyzers.base import Signal, sort_signals
from raven.analyzers.ssti_surface import (
    ANALYZER,
    KINDS,
    MAX_REQUESTS,
    MAX_SIGNALS,
    SHAPES,
    CapturedRequest,
    analyze_ssti_surface,
)

BASE = "https://app.example.com"

# Delimiter pairs assembled from characters (never a crafted literal in source).
OB, CB = "{" + "{", "}" + "}"            # {{ }}
DL, BR = "$" + "{", "}"                  # ${ }
HS = "#" + "{"                           # #{ }
AT = "@" + "{"                           # @{ }
PO, PC = "<" + "%", "%" + ">"            # <% %>
SO, SC = "{" + "%", "%" + "}"            # {% %}
BO, BC = "[" + "[", "]" + "]"            # [[ ]]

# Fake secrets assembled from pieces so no credential-shaped literal exists here.
SECRET = "S3cr" + "etSessionValue" + "9" * 10
TOKEN = "QUERYTOKEN" + "1234567890"
FAKE_JWT = "ey" + "J" + "a" * 20 + "." + "b" * 24 + "." + "c" * 24
FAKE_KEY = "sk_" + "live_" + "a" * 24


def req(url=None, **kw):
    return CapturedRequest(url=url, **kw)


def shape(open_d, close_d, inner="name"):
    """A benign template-expression shape as the researcher would capture it."""
    return open_d + inner + close_d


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


# -------------------------------------------------- template-expression inputs

@pytest.mark.parametrize("open_d, close_d, shape_id", [
    (OB, CB, "double-brace"),
    (DL, BR, "dollar-brace"),
    (HS, BR, "hash-brace"),
    (AT, BR, "at-brace"),
    (PO, PC, "angle-percent"),
    (SO, SC, "brace-percent"),
    (BO, BC, "double-bracket"),
])
def test_each_delimiter_pair_in_a_query_value_is_flagged(open_d, close_d, shape_id):
    from urllib.parse import quote
    value = shape(open_d, close_d)
    # Encode so delimiter characters (#, etc.) survive URL parsing as a value.
    sig = by_kind(analyze_ssti_surface(req(f"{BASE}/p?greeting=" + quote(value, safe=""))),
                  "template-expression-input")
    assert sig.severity == "low" and sig.confidence == pytest.approx(0.5)
    assert sig.detail["shape_id"] == shape_id
    assert sig.detail["source"] == "query" and sig.detail["field"] == "greeting"
    assert value in sig.evidence


def test_plain_value_without_a_shape_makes_no_signal():
    assert analyze_ssti_surface(req(f"{BASE}/p?greeting=hello_world")) == []


def test_title_and_contract_are_neutral():
    sig = analyze_ssti_surface(req(f"{BASE}/p?q={shape(OB, CB)}"))[0]
    assert sig.analyzer == ANALYZER and sig.kind in KINDS
    assert "review candidate" in sig.title.lower()
    for word in ("vulnerable", "exploitable", "payload", "confirmed"):
        assert word not in dump([sig]).lower()


def test_shape_stops_at_first_closing_delimiter():
    # ${name} ... trailing text must not be swallowed into the match.
    value = shape(DL, BR, "cfg.locale") + "-and-more-trailing-text"
    sig = by_kind(analyze_ssti_surface(req(f"{BASE}/p?x={value}")),
                  "template-expression-input")
    assert "and-more-trailing-text" not in sig.evidence
    assert sig.detail["shape"] == "${ }"


# ----------------------------------------------------------------- reflection

def test_shape_reflected_in_response_is_medium():
    value = shape(OB, CB, "user.name")
    sig = by_kind(analyze_ssti_surface(req(
        f"{BASE}/p?greeting={value}",
        response_body="<html><body>Hi " + value + "</body></html>")),
        "expression-reflected")
    assert sig.severity == "medium" and sig.confidence == pytest.approx(0.6)
    assert sig.detail["reflected"] is True and sig.detail["where"] == "response_body"


def test_shape_not_reflected_stays_input_only():
    value = shape(OB, CB, "user.name")
    signals = analyze_ssti_surface(req(f"{BASE}/p?greeting={value}",
                                       response_body="<html>nothing echoed here</html>"))
    assert kinds(signals) == ["ssti_surface.template-expression-input"]
    assert signals[0].detail["reflected"] is False


def test_reflected_shape_is_not_also_reported_as_plain_input():
    value = shape(OB, CB, "x")
    signals = analyze_ssti_surface(req(f"{BASE}/p?a={value}", response_body="see " + value))
    assert kinds(signals) == ["ssti_surface.expression-reflected"]


# ---------------------------------------------------------- input sources

def test_form_body_fields_are_read():
    value = shape(DL, BR, "firstName")
    from urllib.parse import quote
    sig = by_kind(analyze_ssti_surface(req(f"{BASE}/submit", method="POST",
                  body="greeting=" + quote(value) + "&name=ok",
                  content_type="application/x-www-form-urlencoded")),
                  "template-expression-input")
    assert sig.detail["source"] == "form" and sig.detail["shape_id"] == "dollar-brace"


def test_json_body_is_flattened_with_paths():
    body = {"greeting": shape(OB, CB, "user"), "cfg": {"title": shape(DL, BR, "siteName")},
            "name": "fine", "items": [shape(HS, BR, "label")]}
    signals = analyze_ssti_surface(req(f"{BASE}/w", method="POST", body=body,
                                       content_type="application/json"))
    fields = {s.detail["field"] for s in signals}
    assert {"greeting", "cfg.title", "items[0]"} <= fields
    assert all(s.detail["source"] == "json" for s in signals)


def test_sniffed_json_body_without_content_type():
    body = '{"greeting": "' + shape(OB, CB, "name") + '"}'
    sig = by_kind(analyze_ssti_surface(req(f"{BASE}/w", method="POST", body=body)),
                  "template-expression-input")
    assert sig.detail["source"] == "json"


def test_path_segments_are_read():
    sig = by_kind(analyze_ssti_surface(req(f"{BASE}/render/" + shape(OB, CB, "slug"))),
                  "template-expression-input")
    assert sig.detail["source"] == "path"


def test_query_values_are_url_decoded():
    from urllib.parse import quote
    value = shape(OB, CB, "user.name")
    sig = by_kind(analyze_ssti_surface(req(f"{BASE}/p?greeting=" + quote(value))),
                  "template-expression-input")
    assert value in sig.evidence


def test_multipart_body_is_not_parsed():
    assert analyze_ssti_surface(req(f"{BASE}/u", method="POST",
            body="--x\r\ngreeting=" + shape(OB, CB) + "\r\n--x--",
            content_type="multipart/form-data; boundary=x")) == []


# ---------------------------------------------------------- templating context

@pytest.mark.parametrize("ctype", [
    "text/x-handlebars-template", "application/x-jinja2", "text/x.twig",
    "application/vnd.tmpl", "text/x-velocity", "text/x-freemarker",
])
def test_template_content_type_is_flagged(ctype):
    sig = by_kind(analyze_ssti_surface(req(f"{BASE}/r", content_type=ctype)),
                  "template-content-type")
    assert sig.severity == "info" and sig.detail["where"] == "content_type"


def test_ordinary_content_type_is_not_flagged():
    assert analyze_ssti_surface(req(f"{BASE}/r", content_type="application/json")) == []
    assert analyze_ssti_surface(req(f"{BASE}/r", content_type="text/html")) == []


def test_content_type_read_from_request_headers():
    sig = by_kind(analyze_ssti_surface(req(f"{BASE}/r",
                  headers={"Content-Type": "text/x-handlebars-template"})),
                  "template-content-type")
    assert sig.detail["where"] == "content_type"


@pytest.mark.parametrize("artifact, aid", [
    ("{" + "# a comment #" + "}", "jinja-comment"),
    (OB + "! a comment " + CB, "handlebars-comment"),
    ("<" + "%-- a comment --%" + ">", "jsp-comment"),
    ("<" + "%@ page import " + "%>", "jsp-directive"),
    (SO + " if user " + SC, "template-statement"),
])
def test_response_template_artifacts_are_flagged(artifact, aid):
    sig = by_kind(analyze_ssti_surface(req(f"{BASE}/r",
                  response_body="<html>" + artifact + "</html>")),
                  "template-content-type")
    assert sig.detail["where"] == "response_body" and sig.detail["artifact"] == aid


def test_clean_response_body_has_no_context_marker():
    signals = analyze_ssti_surface(req(f"{BASE}/r", response_body="<html>all good</html>"))
    assert "ssti_surface.template-content-type" not in kinds(signals)


# ----------------------------------------------------------- credential safety

@pytest.mark.parametrize("name", ["token", "access_token", "password", "api_key",
                                  "sessionid", "client_secret", "csrfToken"])
def test_credential_named_fields_are_never_emitted(name):
    signals = analyze_ssti_surface(req(f"{BASE}/x?{name}=" + shape(OB, CB, "x")))
    assert signals == []


@pytest.mark.parametrize("value", [FAKE_JWT, FAKE_KEY, "Bearer " + SECRET])
def test_credential_shaped_values_are_skipped(value):
    from urllib.parse import quote
    signals = analyze_ssti_surface(req(f"{BASE}/x?greeting=" + quote(value)))
    assert signals == []
    assert value not in dump(signals)


def test_token_inside_a_shape_value_is_redacted():
    from urllib.parse import quote
    value = DL + "redirect?access_token=" + TOKEN + BR
    signals = analyze_ssti_surface(req(f"{BASE}/p?greeting=" + quote(value, safe="")))
    assert signals and TOKEN not in dump(signals)


def test_userinfo_in_a_shape_value_is_redacted():
    from urllib.parse import quote
    value = DL + "https://user:" + SECRET + "@host.example/x" + BR
    signals = analyze_ssti_surface(req(f"{BASE}/p?greeting=" + quote(value, safe="")))
    assert signals and SECRET not in dump(signals)


def test_evidence_is_clipped_and_single_line():
    value = OB + "a" * 200 + CB
    sig = analyze_ssti_surface(req(f"{BASE}/p?greeting={value}"))[0]
    assert len(sig.evidence) <= 160 and "\n" not in sig.evidence


# ----------------------------------------------------- ordering / determinism

def _mixed():
    v = shape(OB, CB, "user")
    return [
        req(f"{BASE}/a?greeting={v}", response_body="echo " + v),   # reflected -> medium
        req(f"{BASE}/b?msg={shape(DL, BR, 'name')}"),               # input -> low
        req(f"{BASE}/c", content_type="text/x-handlebars-template"),  # context -> info
    ]


def test_signals_sorted_by_review_priority_highest_first():
    signals = analyze_ssti_surface(_mixed())
    assert signals == sort_signals(signals)
    assert [s.rank for s in signals] == sorted((s.rank for s in signals), reverse=True)
    assert signals[0].kind == "ssti_surface.expression-reflected"
    assert signals[0].severity == "medium"


def test_output_is_deterministic_and_order_independent():
    forward = dump(analyze_ssti_surface(_mixed()))
    assert forward == dump(analyze_ssti_surface(_mixed()))
    assert forward == dump(analyze_ssti_surface(list(reversed(_mixed()))))


def test_identical_field_across_requests_is_deduplicated():
    v = shape(OB, CB, "x")
    one = analyze_ssti_surface([req(f"{BASE}/x?greeting={v}")])
    many = analyze_ssti_surface([req(f"{BASE}/x?greeting={v}")] * 5)
    assert kinds(one) == kinds(many) == ["ssti_surface.template-expression-input"]


def test_inputs_are_not_mutated():
    body = {"greeting": shape(OB, CB, "x")}
    snapshot = json.dumps(body, sort_keys=True)
    analyze_ssti_surface(req(f"{BASE}/w", method="POST", body=body,
                             content_type="application/json"))
    assert json.dumps(body, sort_keys=True) == snapshot


# ------------------------------------------------------------- input handling

def test_accepts_single_request_iterable_and_none():
    one = req(f"{BASE}/x?greeting={shape(OB, CB, 'x')}")
    assert kinds(analyze_ssti_surface(one)) == kinds(analyze_ssti_surface([one])) \
        == kinds(analyze_ssti_surface(iter((one,))))
    assert analyze_ssti_surface(None) == [] and analyze_ssti_surface([]) == []


def test_dict_and_str_inputs_are_coerced_not_raised():
    v = shape(OB, CB, "x")
    from_dict = analyze_ssti_surface({"url": f"{BASE}/x?greeting={v}"})
    from_str = analyze_ssti_surface(f"{BASE}/x?greeting={v}")
    assert kinds(from_dict) == kinds(from_str) == ["ssti_surface.template-expression-input"]


@pytest.mark.parametrize("bad", [42, object(), 3.14])
def test_uncoercible_items_are_reported_not_raised(bad):
    signals = analyze_ssti_surface([bad])
    assert kinds(signals) == ["ssti_surface.input-ignored"]
    assert signals[0].detail["ignored_items"] == 1


def test_request_without_fields_is_empty():
    assert analyze_ssti_surface(req()) == []
    assert analyze_ssti_surface(req(url="")) == []


@pytest.mark.parametrize("url", [
    "not a url", "ftp://[::1", "//evil.example/x",
    "/relative/path?greeting=" + "{" + "{x}" + "}",
    "https://" + "a" * 20000 + "/x",
])
def test_odd_urls_never_crash(url):
    signals = analyze_ssti_surface(req(url))
    for sig in signals:
        assert isinstance(sig, Signal) and len(sig.location) <= 300
    json.loads(dump(signals))


# ------------------------------------------------------------------- caps

def test_request_cap_is_reported():
    many = [req(f"{BASE}/list?page={i}") for i in range(MAX_REQUESTS + 3)]
    signals = analyze_ssti_surface(many)
    trunc = by_kind(signals, "input-truncated")
    assert trunc.detail["dropped_requests"] == 3


def test_signal_cap_bounds_output():
    v = shape(OB, CB, "x")
    many = [req(f"{BASE}/x{i}?greeting={v}") for i in range(MAX_SIGNALS + 50)]
    signals = analyze_ssti_surface(many)
    assert len(signals) <= MAX_SIGNALS + 1
    assert "ssti_surface.input-truncated" in kinds(signals)


def test_many_shapes_in_one_value_are_bounded():
    value = (OB + "x" + CB) * 10_000
    sig = analyze_ssti_surface(req(f"{BASE}/p?greeting={value}"))
    assert isinstance(sig, list) and all(isinstance(s, Signal) for s in sig)


def test_one_megabyte_of_hostile_input_is_quick():
    v = shape(OB, CB, "x")
    blob = (OB + "a" * 50 + CB) * 20_000
    hostile = req("https://app.example.com/" + "p" * 500_000 + f"?greeting={blob}",
                  body="x=" + "<" * 500_000,
                  content_type="application/x-www-form-urlencoded",
                  response_body="echo " + v + "y" * 500_000)
    start = time.perf_counter()
    signals = analyze_ssti_surface([hostile] + [req(f"{BASE}/q{i}?greeting={v}")
                                                for i in range(100)])
    assert time.perf_counter() - start < 3.0
    assert isinstance(signals, list) and len(dump(signals)) < 400_000


# ------------------------------------------------------------- hostile content

@pytest.mark.parametrize("value", [
    OB + "a\r\nX-Injected: 1" + CB, OB + "a\x00b" + CB, OB + "\u202e evil" + CB,
    OB + "x" * 5000 + CB, OB + "例え.テスト" + CB,
])
def test_hostile_values_never_crash_and_stay_printable(value):
    from urllib.parse import quote
    signals = analyze_ssti_surface(req(f"{BASE}/p?greeting=" + quote(value, safe="")))
    for sig in signals:
        for text in strings(sig.to_dict()):
            assert text.isprintable() and len(text) <= 400, repr(text[:80])
    json.loads(dump(signals))


def test_no_signal_output_claims_a_verdict():
    signals = analyze_ssti_surface(_mixed())
    text = dump(signals).lower()
    for word in ("vulnerable", "exploitable", "payload", "0wn", "confirmed vuln"):
        assert word not in text
    for sig in signals:
        for key in ("observed", "inferred", "not_established", "next_steps"):
            assert key in sig.detail
        assert any("review priority only" in line for line in sig.detail["not_established"])


def test_next_steps_do_not_invent_or_evaluate_a_payload():
    value = shape(OB, CB, "x")
    sig = by_kind(analyze_ssti_surface(req(f"{BASE}/p?greeting={value}",
                  response_body="echo " + value)), "expression-reflected")
    joined = " ".join(sig.detail["next_steps"]).lower()
    # The next-step guidance names no delimiters and suggests no computed result.
    for token in (OB, DL, HS, "49", "7*7", "7 * 7"):
        assert token not in joined


# ------------------------------------------------------------- module contract

def test_module_docstring_states_the_golden_rule():
    assert "Signals are review priorities, never verdicts" in (ssti_surface.__doc__ or "")


def test_module_is_offline_and_standard_library_only():
    with open(ssti_surface.__file__, encoding="utf-8") as handle:
        source = handle.read()
    tree = ast.parse(source)
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            imported.add((node.module or "").split(".")[0])
    assert imported <= {"__future__", "json", "re", "dataclasses", "typing",
                        "urllib", "raven"}
    for banned in ("socket", "subprocess", "os", "requests", "http", "pickle",
                   "ctypes"):
        assert banned not in imported
    names = {node.id for node in ast.walk(tree) if isinstance(node, ast.Name)}
    assert not names & {"eval", "exec", "open", "compile", "__import__"}
    for forbidden in ("eval(", "exec(", "open(", "subprocess", "socket.",
                      "urlopen", "pickle", "marshal"):
        assert forbidden not in source
    assert set(ssti_surface.__all__) <= set(dir(ssti_surface))


def test_shapes_table_is_well_formed():
    ids = [sid for sid, _, _ in SHAPES]
    assert len(ids) == len(set(ids))
    for sid, label, pattern in SHAPES:
        assert sid and label and hasattr(pattern, "finditer")


def test_all_emitted_kinds_are_declared():
    produced = set(kinds(analyze_ssti_surface(_mixed())))
    produced |= {"ssti_surface.input-truncated", "ssti_surface.input-ignored"}
    assert produced <= set(KINDS)
