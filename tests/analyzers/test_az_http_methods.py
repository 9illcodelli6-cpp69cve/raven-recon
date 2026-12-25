"""Tests for the http_methods passive analyzer."""
from __future__ import annotations

import pytest

import raven.analyzers.http_methods as m
from raven.analyzers.base import Signal
from raven.analyzers.http_methods import CapturedResponse, analyze_http_methods


# --------------------------------------------------------------- helpers

def _kinds(signals):
    return {s.kind for s in signals}


def _by_kind(signals, kind):
    return [s for s in signals if s.kind == kind]


# --------------------------------------------------------------- basics

def test_module_constants():
    assert m.ANALYZER == "http_methods"
    assert analyze_http_methods([]) == []
    assert analyze_http_methods(None) == []
    # every advertised KIND is namespaced under the analyzer id
    assert all(k.startswith("http_methods.") for k in m.KINDS)


def test_signals_are_signal_objects_and_well_formed():
    resp = CapturedResponse(url="https://ex.test/x", status=405,
                            headers={"Allow": "GET, PUT, DELETE"})
    out = analyze_http_methods(resp)
    assert out, "expected at least one signal"
    for sig in out:
        assert isinstance(sig, Signal)
        assert sig.analyzer == "http_methods"
        assert sig.kind in m.KINDS
        assert sig.severity in ("info", "low", "medium", "high")
        assert sig.references  # OWASP/MDN/RFC links attached


# --------------------------------------------------------------- happy paths

def test_dangerous_method_advertised_in_allow():
    resp = CapturedResponse(url="https://ex.test/api", status=405,
                            headers={"Allow": "GET, HEAD, PUT, DELETE, PATCH"})
    out = analyze_http_methods(resp)
    assert "http_methods.dangerous-method-advertised" in _kinds(out)
    sig = _by_kind(out, "http_methods.dangerous-method-advertised")[0]
    assert set(sig.detail["dangerous_methods"]) == {"PUT", "DELETE", "PATCH"}
    assert sig.location == "header:Allow"
    assert "Allow:" in sig.evidence


def test_trace_enabled_from_access_control_header():
    resp = CapturedResponse(
        url="https://ex.test/", status=200,
        method="OPTIONS",
        headers={"Access-Control-Allow-Methods": "GET, POST, TRACE"},
    )
    out = analyze_http_methods(resp)
    assert "http_methods.trace-enabled" in _kinds(out)
    sig = _by_kind(out, "http_methods.trace-enabled")[0]
    assert sig.severity == "medium"
    assert sig.location == "header:Access-Control-Allow-Methods"


def test_track_counts_as_trace_but_not_as_dangerous_advertised():
    resp = CapturedResponse(headers={"Allow": "GET, TRACK"})
    out = analyze_http_methods(resp)
    kinds = _kinds(out)
    assert "http_methods.trace-enabled" in kinds
    # TRACK is not one of the brief's dangerous-advertised methods
    assert "http_methods.dangerous-method-advertised" not in kinds


def test_method_override_header_present():
    for name, value in (
        ("X-HTTP-Method-Override", "DELETE"),
        ("X-HTTP-Method", "PUT"),
        ("X-Method-Override", "PATCH"),
    ):
        out = analyze_http_methods(CapturedResponse(headers={name: value}))
        sigs = _by_kind(out, "http_methods.method-override-header")
        assert sigs, name
        assert sigs[0].detail["header"] == name


def test_broad_allow_by_count():
    resp = CapturedResponse(headers={
        "Allow": "GET, HEAD, POST, PUT, DELETE, OPTIONS, PATCH"
    })
    out = analyze_http_methods(resp)
    sig = _by_kind(out, "http_methods.broad-allow")
    assert sig, "expected broad-allow for 7 methods"
    assert sig[0].detail["wildcard"] is False
    assert sig[0].detail["known_method_count"] >= m.BROAD_ALLOW_MIN


def test_broad_allow_by_wildcard():
    resp = CapturedResponse(headers={"Access-Control-Allow-Methods": "*"})
    out = analyze_http_methods(resp)
    sig = _by_kind(out, "http_methods.broad-allow")
    assert sig and sig[0].detail["wildcard"] is True


def test_observed_dangerous_method_with_success_status():
    resp = CapturedResponse(url="https://ex.test/file.txt", status=204, method="DELETE")
    out = analyze_http_methods(resp)
    sig = _by_kind(out, "http_methods.dangerous-method-observed")
    assert sig
    assert sig[0].detail["observed_method"] == "DELETE"
    assert sig[0].location == "method:DELETE"


def test_observed_trace_method_success_status():
    resp = CapturedResponse(status=200, method="TRACE")
    out = analyze_http_methods(resp)
    assert "http_methods.trace-enabled" in _kinds(out)
    # observed trace is not also a dangerous-method-observed signal
    assert "http_methods.dangerous-method-observed" not in _kinds(out)


def test_observed_dangerous_method_with_error_status_is_quiet():
    # a 405 to a PUT means the server rejected the verb: nothing to review
    resp = CapturedResponse(status=405, method="PUT", headers={"Allow": "GET, POST"})
    out = analyze_http_methods(resp)
    assert "http_methods.dangerous-method-observed" not in _kinds(out)


# --------------------------------------------------------------- clean input

def test_clean_allow_produces_no_signals():
    resp = CapturedResponse(url="https://ex.test/", status=200,
                            headers={"Allow": "GET, HEAD, POST, OPTIONS"})
    assert analyze_http_methods(resp) == []


def test_plain_get_response_no_signals():
    resp = CapturedResponse(url="https://ex.test/", status=200, method="GET",
                            headers={"Content-Type": "text/html"})
    assert analyze_http_methods(resp) == []


# --------------------------------------------------------------- coercion

@pytest.mark.parametrize("headers", [
    {"Allow": "GET, PUT"},
    [("Allow", "GET, PUT")],
    [{"name": "Allow", "value": "GET, PUT"}],
    "Allow: GET, PUT",
    {"Allow": ["GET", "PUT"]},
])
def test_header_shapes_all_detect_put(headers):
    out = analyze_http_methods(CapturedResponse(headers=headers))
    assert "http_methods.dangerous-method-advertised" in _kinds(out)


def test_dict_spec_coerced_to_response():
    out = analyze_http_methods({"url": "https://ex.test/", "status": 405,
                                "headers": {"Allow": "GET, DELETE"}})
    assert "http_methods.dangerous-method-advertised" in _kinds(out)


def test_plain_header_mapping_coerced():
    # a bare mapping with no response keys is treated as a header set
    out = analyze_http_methods({"Allow": "GET, PATCH"})
    assert "http_methods.dangerous-method-advertised" in _kinds(out)


def test_bare_header_block_string_coerced():
    out = analyze_http_methods("Allow: GET, PUT\nX-HTTP-Method-Override: DELETE")
    kinds = _kinds(out)
    assert "http_methods.dangerous-method-advertised" in kinds
    assert "http_methods.method-override-header" in kinds


# --------------------------------------------------------------- junk input

@pytest.mark.parametrize("junk", [123, 45.6, object()])
def test_single_junk_item_is_ignored_not_raised(junk):
    out = analyze_http_methods(junk)
    assert "http_methods.input-ignored" in _kinds(out)


def test_junk_inside_iterable_is_counted():
    out = analyze_http_methods([123, 45.6, CapturedResponse(headers={"Allow": "GET, PUT"})])
    kinds = _kinds(out)
    assert "http_methods.input-ignored" in kinds
    assert "http_methods.dangerous-method-advertised" in kinds
    sig = _by_kind(out, "http_methods.input-ignored")[0]
    assert sig.detail["ignored_items"] == 2


def test_hostile_header_values_do_not_raise():
    weird = {
        "Allow": b"\x00\x01GET, PUT",
        "X-HTTP-Method": 12345,
        "Nonsense": object(),
        "Empty": None,
        "Bool": True,
    }
    out = analyze_http_methods(CapturedResponse(status="notastatus", headers=weird))
    assert isinstance(out, list)
    assert "http_methods.dangerous-method-advertised" in _kinds(out)


# --------------------------------------------------------------- caps

def test_response_count_cap():
    # identical responses dedupe to one review signal, so the loop reaches the
    # response cap rather than the signal cap: the overflow is dropped-counted.
    one = CapturedResponse(url="https://ex.test/", status=405, headers={"Allow": "GET, PUT"})
    out = analyze_http_methods([one] * (m.MAX_RESPONSES + 5))
    assert "http_methods.input-truncated" in _kinds(out)
    sig = _by_kind(out, "http_methods.input-truncated")[0]
    assert sig.detail["dropped_responses"] == 5


def test_signal_cap_reached():
    # many distinct targets each emit a signal, so the signal cap trips
    many = [CapturedResponse(url=f"https://ex.test/{i}", status=405,
                             headers={"Allow": "GET, PUT"})
            for i in range(m.MAX_SIGNALS + 50)]
    out = analyze_http_methods(many)
    assert "http_methods.input-truncated" in _kinds(out)
    assert _by_kind(out, "http_methods.input-truncated")[0].detail["signal_cap_reached"] is True


def test_method_count_cap_flags_truncation():
    tokens = ", ".join(f"M{i}" for i in range(m.MAX_METHODS_PER_HEADER + 10))
    out = analyze_http_methods(CapturedResponse(headers={"Allow": tokens}))
    assert "http_methods.input-truncated" in _kinds(out)


def test_header_count_cap_flags_truncation():
    headers = [("X-Pad-%d" % i, "v") for i in range(m.MAX_HEADERS + 20)]
    headers.append(("Allow", "GET, PUT"))  # beyond the cap, so dropped
    out = analyze_http_methods(CapturedResponse(headers=headers))
    assert "http_methods.input-truncated" in _kinds(out)


def test_large_header_value_is_bounded_no_crash():
    out = analyze_http_methods(CapturedResponse(headers={"Allow": "PUT," * 200000}))
    assert isinstance(out, list)


# --------------------------------------------------------------- determinism

def test_order_independence():
    a = CapturedResponse(url="https://a.test/", status=405, headers={"Allow": "GET, PUT"})
    b = CapturedResponse(url="https://b.test/", status=200, method="DELETE")
    forward = [s.to_dict() for s in analyze_http_methods([a, b])]
    backward = [s.to_dict() for s in analyze_http_methods([b, a])]
    assert forward == backward


def test_determinism_repeated_runs():
    resp = CapturedResponse(url="https://ex.test/", status=405,
                            headers={"Allow": "GET, HEAD, POST, PUT, DELETE, OPTIONS, PATCH, TRACE"})
    first = [s.to_dict() for s in analyze_http_methods(resp)]
    second = [s.to_dict() for s in analyze_http_methods(resp)]
    assert first == second


def test_identical_responses_dedupe():
    resp = CapturedResponse(url="https://ex.test/", status=405, headers={"Allow": "GET, PUT"})
    out = analyze_http_methods([resp, resp, resp])
    assert len(_by_kind(out, "http_methods.dangerous-method-advertised")) == 1


# --------------------------------------------------------------- wording & redaction

def test_neutral_wording_no_verdicts():
    resp = CapturedResponse(url="https://ex.test/", status=200, method="DELETE",
                            headers={"Allow": "GET, HEAD, POST, PUT, DELETE, OPTIONS, PATCH, TRACE",
                                     "X-HTTP-Method-Override": "DELETE",
                                     "Access-Control-Allow-Methods": "*"})
    out = analyze_http_methods(resp)
    assert out
    for sig in out:
        low = sig.title.lower()
        assert "vulnerable" not in low
        assert "exploitable" not in low


def test_credential_shaped_value_is_redacted():
    secret = "AKIAIOSFODNN7EXAMPLEKEY123456"
    resp = CapturedResponse(headers={"X-HTTP-Method-Override": f"token={secret}"})
    out = analyze_http_methods(resp)
    blob = repr([s.to_dict() for s in out])
    assert secret not in blob
    assert out  # the override header is still flagged


def test_combined_scenario_kinds_are_declared():
    resp = CapturedResponse(
        url="https://ex.test/x", status=200, method="PUT",
        headers={
            "Allow": "GET, HEAD, POST, PUT, DELETE, OPTIONS, PATCH, TRACE",
            "X-Method-Override": "DELETE",
        },
    )
    out = analyze_http_methods(resp)
    assert _kinds(out) <= set(m.KINDS)
    # the major review kinds all surface in one rich response
    assert {
        "http_methods.dangerous-method-advertised",
        "http_methods.trace-enabled",
        "http_methods.broad-allow",
        "http_methods.method-override-header",
        "http_methods.dangerous-method-observed",
    } <= _kinds(out)
