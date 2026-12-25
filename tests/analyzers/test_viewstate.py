"""Tests for the ASP.NET ViewState shape-review analyzer."""
from __future__ import annotations

import ast

import pytest

import raven.analyzers.viewstate as m
from raven.analyzers.base import Signal
from raven.analyzers.viewstate import CapturedResponse, analyze_viewstate


def kinds(signals):
    return {s.kind for s in signals}


def by_kind(signals, kind):
    return [s for s in signals if s.kind == kind]


# A short, realistic-looking (but captured, not crafted) base64-shaped value. It
# stands in for the researcher's OWN captured __VIEWSTATE and must be redacted.
VS_VALUE = "wEPDwUKLTEyMzQ1Njc4OWRkZEVhR2xhbmNlVG9rZW5WYWx1ZQ=="
GEN_VALUE = "CA0B0334"


def page(*, viewstate=True, eventvalidation=False, generator=False,
         encrypted=False, vs_value=VS_VALUE):
    parts = ["<!doctype html><html><body><form method='post'>"]
    if viewstate:
        parts.append(
            f'<input type="hidden" name="__VIEWSTATE" id="__VIEWSTATE" '
            f'value="{vs_value}" />')
    if generator:
        parts.append(
            f'<input type="hidden" name="__VIEWSTATEGENERATOR" '
            f'id="__VIEWSTATEGENERATOR" value="{GEN_VALUE}" />')
    if eventvalidation:
        parts.append(
            '<input type="hidden" name="__EVENTVALIDATION" '
            'id="__EVENTVALIDATION" value="wEdAAAAtoken" />')
    if encrypted:
        parts.append(
            '<input type="hidden" name="__VIEWSTATEENCRYPTED" '
            'id="__VIEWSTATEENCRYPTED" value="" />')
    parts.append("<input type='text' name='q' value='hello' /></form></body></html>")
    return "".join(parts)


def html_resp(body, url="https://a/Default.aspx", status=200):
    return CapturedResponse(url=url, status=status,
                            headers={"Content-Type": "text/html; charset=utf-8"},
                            body=body)


# --------------------------------------------------------------------------- basics

def test_module_surface():
    assert m.ANALYZER == "viewstate"
    assert analyze_viewstate([]) == []
    assert analyze_viewstate(None) == []
    for kind in m.KINDS:
        assert kind.startswith("viewstate.")


def test_single_response_accepted_like_a_list():
    resp = html_resp(page())
    one = analyze_viewstate(resp)
    many = analyze_viewstate([resp])
    assert kinds(one) == kinds(many)
    for signal in one:
        assert isinstance(signal, Signal)
        assert signal.analyzer == "viewstate"
        assert signal.references


def test_every_emitted_kind_is_declared():
    produced = analyze_viewstate([
        html_resp(page(generator=True)),
        html_resp(page(eventvalidation=True)),
        "junk-not-a-response-but-a-string-body",
        12345,
    ])
    assert kinds(produced) <= set(m.KINDS)


# --------------------------------------------------------------------------- happy path

def test_happy_path_present_is_info_with_review_hint_and_redacted():
    produced = analyze_viewstate(html_resp(page()))
    present = by_kind(produced, "viewstate.present")
    assert present, "expected a viewstate.present signal"
    sig = present[0]
    assert sig.severity == "info"
    # Review hint: MAC/encryption cannot be determined from the client.
    assert "cannot be determined from the client" in sig.detail["note"].lower()
    assert sig.detail["viewstate_value_length"] == len(VS_VALUE)
    # The raw __VIEWSTATE value is never present verbatim.
    blob = repr([s.to_dict() for s in produced])
    assert VS_VALUE not in blob


def test_present_reports_sibling_field_context():
    produced = analyze_viewstate(html_resp(page(eventvalidation=True,
                                                 generator=True, encrypted=True)))
    sig = by_kind(produced, "viewstate.present")[0]
    assert sig.detail["eventvalidation_present"] is True
    assert sig.detail["viewstategenerator_present"] is True
    assert sig.detail["viewstateencrypted_field_present"] is True


# --------------------------------------------------------------------------- no-eventvalidation

def test_viewstate_without_eventvalidation_is_flagged():
    produced = analyze_viewstate(html_resp(page(eventvalidation=False)))
    assert "viewstate.no-eventvalidation" in kinds(produced)
    sig = by_kind(produced, "viewstate.no-eventvalidation")[0]
    assert sig.severity in ("info", "low")


def test_eventvalidation_present_suppresses_the_signal():
    produced = analyze_viewstate(html_resp(page(eventvalidation=True)))
    assert "viewstate.no-eventvalidation" not in kinds(produced)


# --------------------------------------------------------------------------- large

def test_very_large_viewstate_is_flagged():
    big = "A" * (m.MAX_VIEWSTATE_SIZE + 100)
    produced = analyze_viewstate(html_resp(page(vs_value=big)))
    large = by_kind(produced, "viewstate.large")
    assert large
    assert large[0].severity == "info"
    assert large[0].detail["viewstate_value_length"] == len(big)
    # Even a large value is never emitted verbatim.
    blob = repr([s.to_dict() for s in produced])
    assert big not in blob


def test_small_viewstate_is_not_large():
    produced = analyze_viewstate(html_resp(page()))
    assert "viewstate.large" not in kinds(produced)


# --------------------------------------------------------------------------- generator-exposed

def test_viewstategenerator_present_is_flagged():
    produced = analyze_viewstate(html_resp(page(generator=True)))
    assert "viewstate.generator-exposed" in kinds(produced)
    # The generator value is not echoed verbatim.
    blob = repr([s.to_dict() for s in produced])
    assert GEN_VALUE not in blob


def test_no_generator_no_signal():
    produced = analyze_viewstate(html_resp(page(generator=False)))
    assert "viewstate.generator-exposed" not in kinds(produced)


# --------------------------------------------------------------------------- no viewstate / non-html / empty

def test_page_without_any_viewstate_yields_no_signals():
    body = "<!doctype html><html><body><form><input name='q' value='x'></form></body></html>"
    assert analyze_viewstate(html_resp(body)) == []


def test_non_html_content_type_is_not_scanned():
    # A JSON response that happens to mention __VIEWSTATE is not an HTML page.
    resp = CapturedResponse(url="https://a/api", status=200,
                            headers={"Content-Type": "application/json"},
                            body='{"note": "__VIEWSTATE is an ASP.NET field"}')
    assert analyze_viewstate(resp) == []


def test_no_body_yields_no_signals():
    resp = CapturedResponse(url="https://a/", status=200,
                            headers={"Content-Type": "text/html"}, body=None)
    assert analyze_viewstate(resp) == []


def test_empty_list_yields_no_signals():
    assert analyze_viewstate([]) == []


def test_raw_html_string_body_is_accepted():
    produced = analyze_viewstate(page())
    assert "viewstate.present" in kinds(produced)


def test_mapping_spec_is_coerced():
    produced = analyze_viewstate({"url": "https://a/x.aspx", "status": 200,
                                  "headers": {"Content-Type": "text/html"},
                                  "body": page(generator=True)})
    assert "viewstate.present" in kinds(produced)
    assert "viewstate.generator-exposed" in kinds(produced)


# --------------------------------------------------------------------------- caps / truncation

def test_oversized_body_is_bounded_via_max_input_chars():
    # __VIEWSTATE at the start survives the body cap; the overflow is reported.
    body = page() + ("x" * (m.MAX_BODY_CHARS + 10))
    produced = analyze_viewstate(html_resp(body))
    assert "viewstate.input-truncated" in kinds(produced)
    assert "viewstate.present" in kinds(produced)


def test_response_count_cap():
    many = [html_resp(page(), url=f"https://a/{i}.aspx")
            for i in range(m.MAX_RESPONSES + 5)]
    produced = analyze_viewstate(many)
    assert "viewstate.input-truncated" in kinds(produced)


def test_junk_items_are_ignored_not_raised():
    produced = analyze_viewstate([123, 4.5, True, object(), None])
    assert "viewstate.input-ignored" in kinds(produced)
    for s in produced:
        assert isinstance(s, Signal)


def test_binary_junk_body_does_not_crash():
    resp = CapturedResponse(url="https://a/", status=200,
                            headers={"Content-Type": "text/html"},
                            body=b"\xff\xfe\x00<input name=\xff>garbage")
    produced = analyze_viewstate(resp)
    assert all(isinstance(s, Signal) for s in produced)


def test_malformed_input_tags_do_not_crash():
    body = "<html><input name=__VIEWSTATE value=" + "<" * 500 + "</html>"
    produced = analyze_viewstate(html_resp(body))
    assert all(isinstance(s, Signal) for s in produced)


def test_bad_status_does_not_raise():
    resp = CapturedResponse(url="https://a/", status="not-a-number",
                            headers={"Content-Type": "text/html"}, body=page())
    produced = analyze_viewstate(resp)
    assert all(isinstance(s, Signal) for s in produced)
    assert "viewstate.present" in kinds(produced)


# --------------------------------------------------------------------------- determinism / neutrality / redaction

def test_determinism_and_order_independence():
    responses = [
        html_resp(page(), url="https://a/1.aspx"),
        html_resp(page(generator=True, eventvalidation=True), url="https://a/2.aspx"),
        html_resp(page(vs_value="Z" * (m.MAX_VIEWSTATE_SIZE + 50)), url="https://a/3.aspx"),
    ]
    first = [s.to_dict() for s in analyze_viewstate(responses)]
    second = [s.to_dict() for s in analyze_viewstate(responses)]
    reordered = [s.kind for s in analyze_viewstate(list(reversed(responses)))]
    assert first == second
    assert kinds(analyze_viewstate(responses)) == set(reordered)


def test_neutral_wording_no_verdict_language():
    responses = [
        html_resp(page()),
        html_resp(page(generator=True)),
        html_resp(page(vs_value="Q" * (m.MAX_VIEWSTATE_SIZE + 10))),
    ]
    blob = repr([s.to_dict() for s in analyze_viewstate(responses)]).lower()
    for banned in ("vulnerable", "exploit", "verdict"):
        assert banned not in blob


def test_severity_never_exceeds_low():
    responses = [
        html_resp(page()),
        html_resp(page(generator=True)),
        html_resp(page(vs_value="Q" * (m.MAX_VIEWSTATE_SIZE + 10))),
    ]
    for signal in analyze_viewstate(responses):
        assert signal.severity in ("info", "low")


def test_viewstate_value_never_appears_verbatim():
    secret = "sEcReTvIeWsTaTeVaLuE1234567890AbCdEf=="
    produced = analyze_viewstate(html_resp(page(vs_value=secret)))
    blob = repr([s.to_dict() for s in produced])
    assert secret not in blob
    # Only the length is reported.
    assert by_kind(produced, "viewstate.present")[0].detail["viewstate_value_length"] == len(secret)


# --------------------------------------------------------------- offline / no-decode proof

def _module_source_and_tree():
    with open(m.__file__, encoding="utf-8") as handle:
        source = handle.read()
    return source, ast.parse(source)


def test_module_imports_only_stdlib_and_raven():
    _, tree = _module_source_and_tree()
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            imported.add((node.module or "").split(".")[0])
    assert imported <= {"__future__", "re", "json", "dataclasses", "typing", "raven"}
    for banned in ("base64", "pickle", "marshal", "socket", "subprocess", "os",
                   "sys", "urllib", "requests", "http", "ctypes", "yaml"):
        assert banned not in imported


def test_module_does_no_base64_or_deserialization():
    source, tree = _module_source_and_tree()
    lowered = source.lower()
    # No base64 / pickle / deserialization API is referenced anywhere.
    for token in ("base64", "b64decode", "b64encode", "pickle", "marshal.load",
                  "pickle.load"):
        assert token not in lowered
    forbidden_calls = {"eval", "exec", "compile", "open", "__import__", "input"}
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            assert node.func.id not in forbidden_calls, node.func.id
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            assert node.func.attr not in {"loads", "load", "system", "popen"}, node.func.attr


def test_module_states_the_review_priority_rule():
    source, _ = _module_source_and_tree()
    assert "Signals are review priorities, never verdicts." in source
