"""Tests for the browser reporting-configuration (Report-To / Reporting-Endpoints /
NEL / CSP report-uri) posture analyzer."""
from __future__ import annotations

import json

import pytest

import raven.analyzers.reporting_endpoints as m
from raven.analyzers.base import Signal
from raven.analyzers.reporting_endpoints import CapturedResponse, analyze_reporting_endpoints


def kinds(signals):
    return {s.kind for s in signals}


def by_kind(signals, kind):
    return [s for s in signals if s.kind == kind]


def _report_to(group, url):
    return json.dumps({"group": group, "max_age": 10886400,
                       "endpoints": [{"url": url}]})


def _nel(success_fraction, report_to="network-errors"):
    return json.dumps({"report_to": report_to, "max_age": 2592000,
                       "success_fraction": success_fraction, "failure_fraction": 1.0})


# --------------------------------------------------------------------------- basics

def test_module_surface():
    assert m.ANALYZER == "reporting_endpoints"
    assert analyze_reporting_endpoints([]) == []
    assert analyze_reporting_endpoints(None) == []
    for kind in m.KINDS:
        assert kind.startswith("reporting_endpoints.")


def test_response_capture_dataclass_fields():
    # Reused response-capture shape: exactly url, status, headers, body.
    fields = CapturedResponse.__dataclass_fields__
    assert tuple(fields) == ("url", "status", "headers", "body")


def test_single_response_accepted_like_a_list():
    resp = CapturedResponse(url="https://site.example/", status=200,
                            headers={"Report-To": _report_to("g", "https://collector.other/r")})
    one = analyze_reporting_endpoints(resp)
    many = analyze_reporting_endpoints([resp])
    assert kinds(one) == kinds(many)
    for signal in one:
        assert isinstance(signal, Signal)
        assert signal.analyzer == "reporting_endpoints"
        assert signal.references


def test_every_emitted_kind_is_declared():
    responses = [
        CapturedResponse(url="https://a.example/", status=200,
                         headers={"Report-To": _report_to("g", "https://third.party/r")}),
        CapturedResponse(url="https://b.example/", status=200,
                         headers={"Report-To": _report_to("g", "http://b.example/r")}),
        CapturedResponse(url="https://c.example/", status=200,
                         headers={"NEL": _nel(0.5)}),
        CapturedResponse(url="https://d.example/", status=200,
                         headers={"Report-To": "{not json"}),
        123,
    ]
    produced = analyze_reporting_endpoints(responses)
    assert kinds(produced) <= set(m.KINDS)
    assert "reporting_endpoints.input-ignored" in kinds(produced)


def test_kinds_do_not_overlap_other_namespaces():
    for kind in m.KINDS:
        assert not kind.startswith("csp.")
        assert not kind.startswith("referrer_leak.")
        assert kind.split(".", 1)[0] == "reporting_endpoints"


# --------------------------------------------------------------------------- happy path: off-origin

def test_off_origin_report_to_collector_is_flagged():
    resp = CapturedResponse(
        url="https://shop.example/checkout", status=200,
        headers={"Report-To": _report_to("csp-endpoint", "https://reports.thirdparty.net/collect")})
    produced = analyze_reporting_endpoints(resp)
    assert "reporting_endpoints.off-origin-collector" in kinds(produced)
    sig = by_kind(produced, "reporting_endpoints.off-origin-collector")[0]
    assert sig.severity == "medium"
    assert sig.detail["collector_host"] == "reports.thirdparty.net"
    assert sig.detail["response_host"] == "shop.example"
    assert sig.detail["source_header"] == "Report-To"


def test_reporting_endpoints_structured_off_origin():
    resp = CapturedResponse(
        url="https://app.example/", status=200,
        headers={"Reporting-Endpoints": 'default="https://collector.vendor.io/r", backup="https://app.example/r"'})
    produced = analyze_reporting_endpoints(resp)
    offs = by_kind(produced, "reporting_endpoints.off-origin-collector")
    hosts = {s.detail["collector_host"] for s in offs}
    assert "collector.vendor.io" in hosts
    # the same-origin backup collector is not an off-origin signal
    assert "app.example" not in hosts


# --------------------------------------------------------------------------- cleartext collector

def test_http_collector_is_cleartext():
    resp = CapturedResponse(
        url="https://a.example/", status=200,
        headers={"Report-To": _report_to("g", "http://a.example/reports")})
    produced = analyze_reporting_endpoints(resp)
    assert "reporting_endpoints.cleartext-collector" in kinds(produced)
    sig = by_kind(produced, "reporting_endpoints.cleartext-collector")[0]
    assert sig.severity == "medium"
    assert sig.detail["scheme"] == "http"


def test_http_off_origin_collector_flags_both():
    resp = CapturedResponse(
        url="https://a.example/", status=200,
        headers={"Report-To": _report_to("g", "http://third.party/reports")})
    produced = analyze_reporting_endpoints(resp)
    assert "reporting_endpoints.cleartext-collector" in kinds(produced)
    assert "reporting_endpoints.off-origin-collector" in kinds(produced)


# --------------------------------------------------------------------------- NEL success_fraction

def test_high_success_fraction_nel_is_medium():
    resp = CapturedResponse(url="https://a.example/", status=200, headers={"NEL": _nel(1.0)})
    produced = analyze_reporting_endpoints(resp)
    assert "reporting_endpoints.nel-success-sampling" in kinds(produced)
    sig = by_kind(produced, "reporting_endpoints.nel-success-sampling")[0]
    assert sig.severity == "medium"
    assert sig.detail["success_fraction"] == 1.0


def test_low_success_fraction_nel_is_low():
    resp = CapturedResponse(url="https://a.example/", status=200, headers={"NEL": _nel(0.01)})
    produced = by_kind(analyze_reporting_endpoints(resp), "reporting_endpoints.nel-success-sampling")
    assert produced
    assert produced[0].severity == "low"


def test_zero_success_fraction_nel_is_not_flagged():
    resp = CapturedResponse(url="https://a.example/", status=200, headers={"NEL": _nel(0.0)})
    assert "reporting_endpoints.nel-success-sampling" not in kinds(analyze_reporting_endpoints(resp))


def test_nel_string_fraction_is_coerced():
    resp = CapturedResponse(url="https://a.example/", status=200,
                            headers={"NEL": '{"report_to":"ne","max_age":1,"success_fraction":"0.7"}'})
    produced = by_kind(analyze_reporting_endpoints(resp), "reporting_endpoints.nel-success-sampling")
    assert produced
    assert produced[0].detail["success_fraction"] == 0.7


# --------------------------------------------------------------------------- CSP report-uri / report-to

def test_report_uri_in_csp_to_third_party():
    resp = CapturedResponse(
        url="https://a.example/", status=200,
        headers={"Content-Security-Policy":
                 "default-src 'self'; report-uri https://csp.thirdparty.com/collect; report-to grp"})
    produced = analyze_reporting_endpoints(resp)
    offs = by_kind(produced, "reporting_endpoints.off-origin-collector")
    assert offs
    assert offs[0].detail["collector_host"] == "csp.thirdparty.com"
    assert offs[0].detail["source_header"] == "Content-Security-Policy"


def test_csp_report_only_report_uri_is_read():
    resp = CapturedResponse(
        url="https://a.example/", status=200,
        headers={"Content-Security-Policy-Report-Only":
                 "default-src 'self'; report-uri http://a.example/csp"})
    produced = analyze_reporting_endpoints(resp)
    assert "reporting_endpoints.cleartext-collector" in kinds(produced)
    sig = by_kind(produced, "reporting_endpoints.cleartext-collector")[0]
    assert sig.detail["source_header"] == "Content-Security-Policy-Report-Only"


def test_csp_same_origin_report_uri_is_clean():
    resp = CapturedResponse(
        url="https://a.example/", status=200,
        headers={"Content-Security-Policy":
                 "default-src 'self'; report-uri https://a.example/csp-reports"})
    assert analyze_reporting_endpoints(resp) == []


# --------------------------------------------------------------------------- same-origin / clean

def test_same_origin_https_collector_yields_nothing():
    resp = CapturedResponse(
        url="https://a.example/", status=200,
        headers={"Report-To": _report_to("g", "https://a.example/reports")})
    assert analyze_reporting_endpoints(resp) == []


def test_response_with_no_reporting_headers_is_clean():
    resp = CapturedResponse(url="https://a.example/", status=200,
                            headers={"Server": "nginx", "Content-Type": "text/html"})
    assert analyze_reporting_endpoints(resp) == []


def test_empty_list_yields_nothing():
    assert analyze_reporting_endpoints([]) == []


def test_multiple_report_to_groups_are_all_parsed():
    # Two comma-separated JSON objects, each with its own off-origin endpoint.
    value = (_report_to("a", "https://one.vendor.net/r") + ", "
             + _report_to("b", "https://two.vendor.net/r"))
    resp = CapturedResponse(url="https://a.example/", status=200, headers={"Report-To": value})
    produced = by_kind(analyze_reporting_endpoints(resp), "reporting_endpoints.off-origin-collector")
    hosts = {s.detail["collector_host"] for s in produced}
    assert hosts == {"one.vendor.net", "two.vendor.net"}


# --------------------------------------------------------------------------- malformed

@pytest.mark.parametrize("value", [
    "{not valid json",
    "][",
    "max-age=100; endpoints",
    '{"group":"g"} trailing-garbage {',
])
def test_malformed_report_to_is_flagged(value):
    resp = CapturedResponse(url="https://a.example/", status=200, headers={"Report-To": value})
    produced = analyze_reporting_endpoints(resp)
    assert "reporting_endpoints.malformed" in kinds(produced)
    assert by_kind(produced, "reporting_endpoints.malformed")[0].severity == "low"


def test_malformed_nel_is_flagged():
    resp = CapturedResponse(url="https://a.example/", status=200, headers={"NEL": "{broken"})
    produced = analyze_reporting_endpoints(resp)
    assert "reporting_endpoints.malformed" in kinds(produced)


def test_malformed_reporting_endpoints_is_flagged():
    resp = CapturedResponse(url="https://a.example/", status=200,
                            headers={"Reporting-Endpoints": "just-a-name-no-equals"})
    produced = analyze_reporting_endpoints(resp)
    assert "reporting_endpoints.malformed" in kinds(produced)


def test_report_to_json_array_is_malformed_not_crash():
    # A top-level JSON array is not a Report-To object.
    resp = CapturedResponse(url="https://a.example/", status=200,
                            headers={"Report-To": "[1, 2, 3]"})
    produced = analyze_reporting_endpoints(resp)
    assert all(isinstance(s, Signal) for s in produced)
    assert "reporting_endpoints.malformed" in kinds(produced)


# --------------------------------------------------------------------------- input handling

def test_headers_as_pair_iterable():
    resp = CapturedResponse(url="https://a.example/", status=200, headers=[
        ("Report-To", [_report_to("g", "https://third.party/r")]),
    ])
    assert "reporting_endpoints.off-origin-collector" in kinds(analyze_reporting_endpoints(resp))


def test_mapping_spec_is_coerced():
    produced = analyze_reporting_endpoints(
        {"url": "https://a.example/", "status": 200,
         "headers": {"NEL": _nel(0.5)}, "body": ""})
    assert "reporting_endpoints.nel-success-sampling" in kinds(produced)


def test_no_base_url_skips_off_origin_but_not_cleartext():
    # Without a response url, host comparison is impossible, but an absolute http
    # collector is still cleartext.
    resp = CapturedResponse(url="", status=200,
                            headers={"Report-To": _report_to("g", "http://collector.net/r")})
    produced = analyze_reporting_endpoints(resp)
    assert "reporting_endpoints.cleartext-collector" in kinds(produced)
    assert "reporting_endpoints.off-origin-collector" not in kinds(produced)


@pytest.mark.parametrize("junk", [123, 4.5, True, object(), b"raw-bytes", "a string"])
def test_junk_items_are_ignored_not_raised(junk):
    produced = analyze_reporting_endpoints([junk])
    assert "reporting_endpoints.input-ignored" in kinds(produced)
    for s in produced:
        assert isinstance(s, Signal)


def test_junk_header_values_do_not_crash():
    resp = CapturedResponse(url="https://a.example/", status=200, headers={
        "Report-To": b"\xff\xfe {broken \x00 json",
        "NEL": 12345,
        "Reporting-Endpoints": ["a", b"\x00"],
        "Content-Security-Policy": None,
    })
    produced = analyze_reporting_endpoints(resp)
    assert all(isinstance(s, Signal) for s in produced)


def test_unreadable_headers_do_not_crash():
    resp = CapturedResponse(url="https://a.example/", headers=12345)
    assert analyze_reporting_endpoints(resp) == []


def test_bad_status_and_body_do_not_raise():
    resp = CapturedResponse(url="https://a.example/", status="not-a-number",
                            headers={"NEL": _nel(0.5)}, body=b"\xff\x00binary")
    produced = analyze_reporting_endpoints(resp)
    assert all(isinstance(s, Signal) for s in produced)


# --------------------------------------------------------------------------- caps / truncation

def test_response_count_cap():
    many = [CapturedResponse(url=f"https://a.example/{i}", status=200,
                             headers={"NEL": _nel(0.5)})
            for i in range(m.MAX_RESPONSES + 5)]
    produced = analyze_reporting_endpoints(many)
    assert "reporting_endpoints.input-truncated" in kinds(produced)


def test_header_pair_cap_truncation():
    pairs = [("X-Other", "v")] * (m.MAX_HEADER_PAIRS + 3)
    resp = CapturedResponse(url="https://a.example/", status=200, headers=pairs)
    produced = analyze_reporting_endpoints(resp)
    assert "reporting_endpoints.input-truncated" in kinds(produced)


def test_oversized_header_value_is_bounded_via_max_input_chars():
    # A value far larger than MAX_INPUT_CHARS must not crash and must be bounded.
    huge = _report_to("g", "https://third.party/r") + (" " * (m.MAX_INPUT_CHARS + 100))
    resp = CapturedResponse(url="https://a.example/", status=200, headers={"Report-To": huge})
    produced = analyze_reporting_endpoints(resp)
    blob = repr([s.to_dict() for s in produced])
    assert len(blob) < m.MAX_INPUT_CHARS
    assert all(isinstance(s, Signal) for s in produced)


# --------------------------------------------------------------------------- determinism / neutrality / redaction

def _mixed_responses():
    return [
        CapturedResponse(url="https://a.example/", status=200,
                         headers={"Report-To": _report_to("g", "https://third.party/r")}),
        CapturedResponse(url="https://b.example/", status=200,
                         headers={"Report-To": _report_to("g", "http://b.example/r")}),
        CapturedResponse(url="https://c.example/", status=200, headers={"NEL": _nel(0.9)}),
        CapturedResponse(url="https://d.example/", status=200, headers={"NEL": "{broken"}),
        CapturedResponse(url="https://e.example/", status=200,
                         headers={"Content-Security-Policy":
                                  "default-src 'self'; report-uri https://csp.vendor.net/c"}),
    ]


def test_determinism_and_order_independence():
    responses = _mixed_responses()
    first = [s.to_dict() for s in analyze_reporting_endpoints(responses)]
    second = [s.to_dict() for s in analyze_reporting_endpoints(responses)]
    reordered = analyze_reporting_endpoints(list(reversed(responses)))
    assert first == second
    assert kinds(analyze_reporting_endpoints(responses)) == kinds(reordered)


def test_neutral_wording_across_whole_dump():
    blob = repr([s.to_dict() for s in analyze_reporting_endpoints(_mixed_responses())]).lower()
    for banned in ("vulnerable", "exploit", "verdict"):
        assert banned not in blob


def test_severity_never_exceeds_medium():
    for signal in analyze_reporting_endpoints(_mixed_responses()):
        assert signal.severity in ("info", "low", "medium")


def test_credential_shaped_values_are_redacted():
    secret = "supersecretvalue1234567890abcdef"
    url = f"https://collector.thirdparty.net/collect?token={secret}"
    resp = CapturedResponse(url="https://a.example/", status=200,
                            headers={"Report-To": _report_to("g", url)})
    produced = analyze_reporting_endpoints(resp)
    blob = repr([s.to_dict() for s in produced])
    assert secret not in blob
    # the collector is still flagged off-origin
    assert "reporting_endpoints.off-origin-collector" in kinds(produced)


def test_userinfo_in_collector_is_redacted():
    url = "https://user:pa55word_secret_long@collector.thirdparty.net/r"
    resp = CapturedResponse(url="https://a.example/", status=200,
                            headers={"Report-To": _report_to("g", url)})
    blob = repr([s.to_dict() for s in analyze_reporting_endpoints(resp)])
    assert "pa55word_secret_long" not in blob


def test_banned_imports_absent_from_source():
    import pathlib
    src = pathlib.Path(m.__file__).read_text()
    for banned in ("import os", "import socket", "import subprocess", "urllib.request",
                   "import requests", "import pickle", "eval(", "exec(", "open(",
                   "import xml.", "pickle.loads"):
        assert banned not in src
