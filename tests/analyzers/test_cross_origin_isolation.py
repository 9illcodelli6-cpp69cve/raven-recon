"""Tests for the cross-origin isolation (COOP/COEP/CORP) header posture analyzer."""
from __future__ import annotations

import pytest

import raven.analyzers.cross_origin_isolation as m
from raven.analyzers.base import Signal
from raven.analyzers.cross_origin_isolation import (
    CapturedResponse,
    analyze_cross_origin_isolation,
)

HTML = {"Content-Type": "text/html; charset=utf-8"}


def analyze(responses):
    return analyze_cross_origin_isolation(responses)


def kinds(signals):
    return {s.kind for s in signals}


def by_kind(signals, kind):
    return [s for s in signals if s.kind == kind]


def doc(headers_extra=None, url="https://a/", status=200, body="<!doctype html><html></html>"):
    headers = dict(HTML)
    if headers_extra:
        headers.update(headers_extra)
    return CapturedResponse(url=url, status=status, headers=headers, body=body)


# --------------------------------------------------------------------------- basics

def test_module_surface():
    assert m.ANALYZER == "cross_origin_isolation"
    assert analyze([]) == []
    assert analyze(None) == []
    for kind in m.KINDS:
        assert kind.startswith("cross_origin_isolation.")


def test_response_capture_dataclass_fields():
    # Reused response-capture shape: exactly url, status, headers, body.
    fields = CapturedResponse.__dataclass_fields__
    assert tuple(fields) == ("url", "status", "headers", "body")


def test_single_response_accepted_like_a_list():
    resp = doc()
    one = analyze(resp)
    many = analyze([resp])
    assert kinds(one) == kinds(many)
    for signal in one:
        assert isinstance(signal, Signal)
        assert signal.analyzer == "cross_origin_isolation"
        assert signal.references


def test_every_emitted_kind_is_declared():
    responses = [
        doc(),
        doc({"Cross-Origin-Opener-Policy": "unsafe-none"}),
        doc({"Cross-Origin-Resource-Policy": "cross-origin"}),
        doc({"Cross-Origin-Opener-Policy": "nonsense-token"}),
        doc({"Cross-Origin-Opener-Policy": "same-origin"}),
        123,
    ]
    produced = analyze(responses)
    assert kinds(produced) <= set(m.KINDS)
    assert "cross_origin_isolation.input-ignored" in kinds(produced)


# --------------------------------------------------------------------------- happy path

def test_plain_document_without_coop_flags_coop_absent():
    produced = analyze(doc())  # no COOP/COEP/CORP at all
    assert "cross_origin_isolation.coop-absent" in kinds(produced)
    sig = by_kind(produced, "cross_origin_isolation.coop-absent")[0]
    assert sig.severity == "low"
    assert sig.detail["state"] == "absent"
    assert sig.detail["scheme"] == "https"


def test_unsafe_none_coop_is_low_and_marked():
    produced = analyze(doc({"Cross-Origin-Opener-Policy": "unsafe-none"}))
    sig = by_kind(produced, "cross_origin_isolation.coop-absent")
    assert sig
    assert sig[0].severity == "low"
    assert sig[0].detail["state"] == "unsafe-none"


def test_missing_coep_is_info():
    # A valid non-isolating COOP (no coop-absent), but COEP absent -> coep-absent info.
    produced = analyze(doc({"Cross-Origin-Opener-Policy": "same-origin-allow-popups"}))
    assert "cross_origin_isolation.coop-absent" not in kinds(produced)
    assert "cross_origin_isolation.coep-absent" in kinds(produced)
    assert by_kind(produced, "cross_origin_isolation.coep-absent")[0].severity == "info"


def test_corp_cross_origin_is_info():
    produced = analyze(doc({
        "Cross-Origin-Opener-Policy": "same-origin",
        "Cross-Origin-Embedder-Policy": "require-corp",
        "Cross-Origin-Resource-Policy": "cross-origin",
    }))
    assert "cross_origin_isolation.corp-permissive" in kinds(produced)
    sig = by_kind(produced, "cross_origin_isolation.corp-permissive")[0]
    assert sig.severity == "info"
    assert sig.detail["state"] == "cross-origin"


def test_corp_absent_is_info():
    produced = analyze(doc({
        "Cross-Origin-Opener-Policy": "same-origin",
        "Cross-Origin-Embedder-Policy": "require-corp",
    }))
    sig = by_kind(produced, "cross_origin_isolation.corp-permissive")
    assert sig
    assert sig[0].detail["state"] == "absent"


# --------------------------------------------------------------------------- fully isolated

def test_fully_isolated_response_is_exactly_empty():
    produced = analyze(doc({
        "Cross-Origin-Opener-Policy": "same-origin",
        "Cross-Origin-Embedder-Policy": "require-corp",
        "Cross-Origin-Resource-Policy": "same-origin",
    }))
    assert produced == []


def test_isolation_intent_popups_variant_is_info_only():
    # same-origin-allow-popups + require-corp: isolation intended but not crossOriginIsolated.
    produced = analyze(doc({
        "Cross-Origin-Opener-Policy": "same-origin-allow-popups",
        "Cross-Origin-Embedder-Policy": "require-corp",
        "Cross-Origin-Resource-Policy": "same-site",
    }))
    assert produced == [] or all(s.severity == "info" for s in produced)
    assert "cross_origin_isolation.inconsistent-isolation" in kinds(produced)
    assert "cross_origin_isolation.coop-absent" not in kinds(produced)


def test_inconsistent_when_coep_set_but_coop_unsafe():
    produced = analyze(doc({
        "Cross-Origin-Opener-Policy": "unsafe-none",
        "Cross-Origin-Embedder-Policy": "require-corp",
        "Cross-Origin-Resource-Policy": "same-origin",
    }))
    assert "cross_origin_isolation.inconsistent-isolation" in kinds(produced)
    assert by_kind(produced, "cross_origin_isolation.inconsistent-isolation")[0].severity == "info"
    # The pair is reported as a unit, not also as coop-absent.
    assert "cross_origin_isolation.coop-absent" not in kinds(produced)


# --------------------------------------------------------------------------- malformed

@pytest.mark.parametrize("header,value", [
    ("Cross-Origin-Opener-Policy", "same_origin"),
    ("Cross-Origin-Opener-Policy", "garbage"),
    ("Cross-Origin-Embedder-Policy", "require_corp"),
    ("Cross-Origin-Embedder-Policy", "nonsense"),
    ("Cross-Origin-Resource-Policy", "crossorigin"),
    ("Cross-Origin-Resource-Policy", ""),
])
def test_malformed_value_is_low(header, value):
    produced = analyze(doc({header: value}))
    assert "cross_origin_isolation.malformed" in kinds(produced)
    sig = by_kind(produced, "cross_origin_isolation.malformed")[0]
    assert sig.severity == "low"


def test_case_insensitive_tokens_are_valid():
    produced = analyze(doc({
        "Cross-Origin-Opener-Policy": "SAME-ORIGIN",
        "Cross-Origin-Embedder-Policy": "REQUIRE-CORP",
        "Cross-Origin-Resource-Policy": "SAME-ORIGIN",
    }))
    assert produced == []


def test_report_to_parameter_is_ignored_in_token():
    produced = analyze(doc({
        "Cross-Origin-Opener-Policy": 'same-origin; report-to="coop"',
        "Cross-Origin-Embedder-Policy": 'require-corp; report-to="coep"',
        "Cross-Origin-Resource-Policy": "same-origin",
    }))
    assert produced == []


# --------------------------------------------------------------------------- scope

@pytest.mark.parametrize("url", ["http://a/", "ftp://a/", "ws://a/", "/relative"])
def test_non_https_is_out_of_scope(url):
    resp = CapturedResponse(url=url, status=200, headers=dict(HTML),
                            body="<!doctype html><html></html>")
    assert analyze(resp) == []


def test_non_html_irrelevant_response_yields_no_signals():
    resp = CapturedResponse(url="https://a/data.json", status=200,
                            headers={"Content-Type": "application/json",
                                     "Cross-Origin-Resource-Policy": "cross-origin"},
                            body='{"ok": true}')
    assert analyze(resp) == []


def test_html_detected_by_body_when_content_type_absent():
    resp = CapturedResponse(url="https://a/", status=200, headers={},
                            body="<!DOCTYPE html><html><head></head></html>")
    produced = analyze(resp)
    assert "cross_origin_isolation.coop-absent" in kinds(produced)


# --------------------------------------------------------------------------- input handling

def test_mapping_spec_is_coerced():
    produced = analyze({"url": "https://a/", "status": 200,
                        "headers": dict(HTML), "body": "<html></html>"})
    assert "cross_origin_isolation.coop-absent" in kinds(produced)


def test_headers_as_pair_iterable_and_repeated():
    resp = CapturedResponse(url="https://a/", status=200, headers=[
        ("Content-Type", ["text/html"]),
        ("Cross-Origin-Opener-Policy", ["same-origin"]),
        ("Cross-Origin-Embedder-Policy", ["require-corp"]),
        ("Cross-Origin-Resource-Policy", ["same-origin"]),
    ], body="<html></html>")
    assert analyze(resp) == []


def test_bare_headers_mapping_has_no_scheme():
    # A bare headers mapping has no url, so scheme is not https -> out of scope.
    assert analyze({"Cross-Origin-Opener-Policy": "unsafe-none"}) == []


def test_unreadable_headers_without_html_body_yield_nothing():
    resp = CapturedResponse(url="https://a/", headers=12345, body=None)
    assert analyze(resp) == []


@pytest.mark.parametrize("junk", [123, 4.5, True, object(), b"raw-bytes", "a string"])
def test_junk_items_are_ignored_not_raised(junk):
    produced = analyze([junk])
    assert "cross_origin_isolation.input-ignored" in kinds(produced)
    for s in produced:
        assert isinstance(s, Signal)


def test_junk_header_values_do_not_crash():
    resp = CapturedResponse(url="https://a/", status=200, headers={
        "Content-Type": "text/html",
        "Cross-Origin-Opener-Policy": b"\xff\xfe same-origin \x00",
        "Cross-Origin-Embedder-Policy": ["require-corp", object()],
        "Cross-Origin-Resource-Policy": None,
    }, body="<html></html>")
    produced = analyze(resp)
    assert all(isinstance(s, Signal) for s in produced)


def test_bad_status_and_binary_body_do_not_raise():
    resp = CapturedResponse(url="https://a/", status="not-a-number",
                            headers=dict(HTML), body=b"\xff\x00binary")
    produced = analyze(resp)
    assert all(isinstance(s, Signal) for s in produced)


def test_empty_list_yields_nothing():
    assert analyze([]) == []


# --------------------------------------------------------------------------- caps / truncation

def test_response_count_cap():
    many = [doc(url=f"https://a/{i}") for i in range(m.MAX_RESPONSES + 5)]
    produced = analyze(many)
    assert "cross_origin_isolation.input-truncated" in kinds(produced)


def test_header_pair_cap_truncation():
    pairs = [("X-Other", "v")] * (m.MAX_HEADER_PAIRS + 3)
    pairs.append(("Content-Type", "text/html"))
    resp = CapturedResponse(url="https://a/", status=200, headers=pairs,
                            body="<html></html>")
    produced = analyze(resp)
    assert "cross_origin_isolation.input-truncated" in kinds(produced)


def test_oversized_header_value_is_bounded_via_max_input_chars():
    huge = "same-origin " + ("x" * (m.MAX_INPUT_CHARS + 100))
    resp = doc({"Cross-Origin-Opener-Policy": huge})
    produced = analyze(resp)
    assert "cross_origin_isolation.input-truncated" in kinds(produced)
    blob = repr([s.to_dict() for s in produced])
    assert len(blob) < m.MAX_INPUT_CHARS
    assert all(isinstance(s, Signal) for s in produced)


# --------------------------------------------------------------------------- determinism / neutrality / redaction

def _mixed_corpus():
    return [
        doc(),
        doc({"Cross-Origin-Opener-Policy": "unsafe-none"}),
        doc({"Cross-Origin-Resource-Policy": "cross-origin"}),
        doc({"Cross-Origin-Opener-Policy": "same-origin",
             "Cross-Origin-Embedder-Policy": "require-corp"}),
        doc({"Cross-Origin-Opener-Policy": "bogus"}),
    ]


def test_determinism_and_order_independence():
    responses = _mixed_corpus()
    first = [s.to_dict() for s in analyze(responses)]
    second = [s.to_dict() for s in analyze(responses)]
    reordered = [s.kind for s in analyze(list(reversed(responses)))]
    assert first == second
    assert kinds(analyze(responses)) == set(reordered)


def test_neutral_wording_across_whole_dump():
    blob = repr([s.to_dict() for s in analyze(_mixed_corpus())]).lower()
    for banned in ("vulnerable", "exploit", "verdict"):
        assert banned not in blob


def test_severity_never_exceeds_low():
    for signal in analyze(_mixed_corpus()):
        assert signal.severity in ("info", "low")


def test_credential_shaped_values_are_redacted():
    secret = "token=supersecretvalue1234567890abcdef"
    resp = doc({"Cross-Origin-Opener-Policy": f"bogus; {secret}"})
    produced = analyze(resp)
    blob = repr([s.to_dict() for s in produced])
    assert "supersecretvalue1234567890abcdef" not in blob


def test_banned_imports_absent_from_source():
    import pathlib
    src = pathlib.Path(m.__file__).read_text()
    for banned in ("import os", "import socket", "import subprocess", "urllib.request",
                   "import requests", "import pickle", "eval(", "exec(", "open(",
                   "import xml.", "pickle.loads"):
        assert banned not in src
