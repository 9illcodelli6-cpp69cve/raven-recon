"""Tests for the verbose-error / information-disclosure review analyzer.

Every example error string is assembled from pieces at runtime, so no literal
error, path or banner is written out in the source.
"""
from __future__ import annotations

import dataclasses
from pathlib import Path

import pytest

import raven.analyzers.error_verbosity as m
from raven.analyzers.base import MAX_INPUT_CHARS, Signal
from raven.analyzers.error_verbosity import CapturedResponse, analyze_error_verbosity


def kinds(signals):
    return {s.kind for s in signals}


def by_kind(signals, kind):
    return [s for s in signals if s.kind == kind]


def dump(signals):
    return repr([s.to_dict() for s in signals])


# Assembled fragments (never a whole error string written out literally).
def _py_traceback():
    return "Traceback " + "(most recent call last)" + "\n  " + \
        "File " + '"' + "/tmp/handler.py" + '"' + ", line 42, in handle\n    raise\n"


def _sqlstate():
    return "error: " + "SQLSTATE[" + "42000" + "]: Syntax error"


def _ora():
    return "ORA-" + "00933" + " command not properly ended"


def _mysql_syntax():
    return "You have an error " + "in your SQL syntax" + " near the token"


def _unix_path():
    return "/var/www" + "/html/app/" + "db" + "_conf.php"


def _werkzeug_banner():
    return "Werkzeug" + "/" + "2.3.7"


def _whitelabel():
    return "<body><h1>" + "Whitelabel " + "Error Page" + "</h1></body>"


def _django_debug():
    return "You are seeing this because " + "DEBUG" + " = " + "True"


# --------------------------------------------------------------------------- basics

def test_module_surface():
    assert m.ANALYZER == "error_verbosity"
    assert analyze_error_verbosity([]) == []
    assert analyze_error_verbosity(None) == []
    for kind in m.KINDS:
        assert kind.startswith("error_verbosity.")


def test_captured_response_fields_reused():
    fields = tuple(f.name for f in dataclasses.fields(CapturedResponse))
    assert fields == ("url", "status", "headers", "body")


def test_single_response_accepted_like_a_list():
    resp = CapturedResponse(url="https://a/x", status=500, body=_py_traceback())
    one = analyze_error_verbosity(resp)
    many = analyze_error_verbosity([resp])
    assert kinds(one) == kinds(many)
    assert one
    for signal in one:
        assert isinstance(signal, Signal)
        assert signal.analyzer == "error_verbosity"
        assert signal.references


def test_every_emitted_kind_is_declared():
    responses = [
        CapturedResponse(url="https://a/x", status=500, body=_py_traceback()),
        CapturedResponse(url="https://b/y", status=500, body=_sqlstate()),
        CapturedResponse(url="https://c/z", status=500, body=_unix_path()),
        CapturedResponse(url="https://d/w", status=500, body=_whitelabel()),
        object(),  # junk -> input-ignored
    ]
    produced = analyze_error_verbosity(responses)
    assert kinds(produced) <= set(m.KINDS)
    assert "error_verbosity.input-ignored" in kinds(produced)


# --------------------------------------------------------------------------- happy path

def test_python_traceback_in_500():
    produced = analyze_error_verbosity(
        CapturedResponse(url="https://a/x", status=500, body=_py_traceback()))
    sig = by_kind(produced, "error_verbosity.stack-trace")
    assert sig
    # 500 bumps the base "medium" one step to "high".
    assert any(s.severity == "high" for s in sig)


def test_traceback_in_200_still_reported_at_base():
    sig = by_kind(analyze_error_verbosity(
        CapturedResponse(url="https://a/x", status=200, body=_py_traceback())),
        "error_verbosity.stack-trace")
    assert sig
    assert all(s.severity == "medium" for s in sig)  # no error-status bump


@pytest.mark.parametrize("builder", [_sqlstate, _ora, _mysql_syntax])
def test_database_error_strings(builder):
    produced = analyze_error_verbosity(
        CapturedResponse(url="https://a/db", status=500, body=builder()))
    assert "error_verbosity.database-error" in kinds(produced)


def test_absolute_path_redacted():
    path = _unix_path()
    produced = analyze_error_verbosity(
        CapturedResponse(url="https://a/x", status=500, body="Fatal in " + path))
    assert "error_verbosity.path-disclosure" in kinds(produced)
    # the disclosed path never appears verbatim anywhere in the output
    assert path not in dump(produced)


def test_version_banner_from_header():
    produced = analyze_error_verbosity(CapturedResponse(
        url="https://a/x", status=200,
        headers={"X-Powered-By": "PHP" + "/" + "8.1.2"}))
    sig = by_kind(produced, "error_verbosity.version-banner")
    assert sig
    assert sig[0].detail["header"] == "x-powered-by"


def test_version_banner_from_body():
    produced = analyze_error_verbosity(
        CapturedResponse(url="https://a/x", status=500, body="served by " + _werkzeug_banner()))
    assert "error_verbosity.version-banner" in kinds(produced)


def test_server_header_without_version_is_not_flagged():
    produced = analyze_error_verbosity(CapturedResponse(
        url="https://a/x", status=200, headers={"Server": "cloudfront"}))
    assert "error_verbosity.version-banner" not in kinds(produced)


@pytest.mark.parametrize("builder", [_whitelabel, _django_debug])
def test_debug_page_markers(builder):
    produced = analyze_error_verbosity(
        CapturedResponse(url="https://a/x", status=500, body=builder()))
    assert "error_verbosity.debug-page" in kinds(produced)


# --------------------------------------------------------------------------- clean input

def test_clean_200_yields_no_signals():
    resp = CapturedResponse(
        url="https://a/api", status=200,
        headers={"Content-Type": "application/json"},
        body='{"ok": true, "items": [1, 2, 3]}')
    assert analyze_error_verbosity(resp) == []


def test_clean_error_body_yields_no_signals():
    resp = CapturedResponse(
        url="https://a/api", status=404,
        headers={"Content-Type": "application/json"},
        body='{"error": "not found", "code": 404}')
    assert analyze_error_verbosity(resp) == []


def test_empty_list():
    assert analyze_error_verbosity([]) == []


# --------------------------------------------------------------------------- input handling

def test_mapping_spec_is_coerced():
    produced = analyze_error_verbosity(
        {"url": "https://a/x", "status": 500, "body": _sqlstate()})
    assert "error_verbosity.database-error" in kinds(produced)


def test_bare_string_treated_as_body():
    produced = analyze_error_verbosity(_whitelabel())
    assert "error_verbosity.debug-page" in kinds(produced)


@pytest.mark.parametrize("junk", [123, 4.5, True, object(), None])
def test_junk_items_are_ignored_not_raised(junk):
    produced = analyze_error_verbosity([junk])
    for s in produced:
        assert isinstance(s, Signal)
    if junk is None:
        assert "error_verbosity.input-ignored" in kinds(produced)


def test_binary_body_and_bad_status_and_headers_do_not_raise():
    resp = CapturedResponse(
        url="https://a/x", status="not-a-number",
        headers=12345, body=b"\xff\xfe\x00\x01binary\x80junk")
    produced = analyze_error_verbosity(resp)
    assert all(isinstance(s, Signal) for s in produced)


def test_weird_headers_do_not_raise():
    resp = CapturedResponse(
        url="https://a/x", status=500, body=_sqlstate(),
        headers=[("x",), "notapair", 7, ("X-Powered-By", "Express")])
    produced = analyze_error_verbosity(resp)
    assert "error_verbosity.database-error" in kinds(produced)


# --------------------------------------------------------------------------- caps / truncation

def test_response_count_cap():
    many = [CapturedResponse(url=f"https://a/{i}", status=200) for i in range(m.MAX_RESPONSES + 5)]
    produced = analyze_error_verbosity(many)
    assert "error_verbosity.input-truncated" in kinds(produced)


def test_oversized_body_bounded_via_max_input_chars():
    # A marker placed past MAX_INPUT_CHARS is dropped, and truncation is recorded.
    big = ("x" * (MAX_INPUT_CHARS + 100)) + _whitelabel()
    produced = analyze_error_verbosity(
        CapturedResponse(url="https://a/x", status=500, body=big))
    assert "error_verbosity.input-truncated" in kinds(produced)
    assert "error_verbosity.debug-page" not in kinds(produced)


# --------------------------------------------------------------------------- determinism

def _sample():
    return [
        CapturedResponse(url="https://a/x", status=500, body=_py_traceback()),
        CapturedResponse(url="https://b/db", status=500, body=_ora()),
        CapturedResponse(url="https://c/p", status=500, body="in " + _unix_path()),
        CapturedResponse(url="https://d/v", status=200,
                         headers={"X-Powered-By": "Express"}),
        CapturedResponse(url="https://e/d", status=500, body=_whitelabel()),
    ]


def test_determinism_and_order_independence():
    responses = _sample()
    first = [s.to_dict() for s in analyze_error_verbosity(responses)]
    second = [s.to_dict() for s in analyze_error_verbosity(responses)]
    reordered = kinds(analyze_error_verbosity(list(reversed(responses))))
    assert first == second
    assert kinds(analyze_error_verbosity(responses)) == reordered


# --------------------------------------------------------------------------- neutrality / severity

def test_neutral_wording_across_whole_dump():
    blob = dump(analyze_error_verbosity(_sample())).lower()
    assert "vulnerable" not in blob
    assert "exploit" not in blob
    assert "verdict" not in blob


def test_severity_within_bounds():
    for signal in analyze_error_verbosity(_sample()):
        assert signal.severity in ("info", "low", "medium", "high")


# --------------------------------------------------------------------------- redaction

def test_credential_in_body_excerpt_is_redacted():
    secret = "token=supersecretvalue1234567890abcdef"
    body = _py_traceback() + "\nContext: " + secret
    produced = analyze_error_verbosity(
        CapturedResponse(url="https://a/x", status=500, body=body))
    assert "supersecretvalue1234567890abcdef" not in dump(produced)


def test_disclosed_path_not_verbatim():
    path = _unix_path()
    produced = analyze_error_verbosity(
        CapturedResponse(url="https://a/x", status=500, body="Error at " + path + " now"))
    assert path not in dump(produced)


# --------------------------------------------------------------------------- hard-rule (offline/pure) assertions

def test_module_has_no_banned_imports_or_sinks():
    source = Path(m.__file__).read_text(encoding="utf-8")
    banned = (
        "import socket", "import os", "import sys", "subprocess",
        "urllib.request", "import requests", "import httpx",
        "pickle", "__import__", " eval(", " exec(", "open(",
        "xml.etree", "lxml", "socketserver",
    )
    for token in banned:
        assert token not in source, f"banned token present: {token!r}"
    assert "from raven.analyzers.base import" in source
    # only re + json from the stdlib
    assert "import re" in source
    assert "import json" in source
