"""Tests for raven.reportkit.sarif_export (offline SARIF 2.1.0 exporter)."""
from __future__ import annotations

import ast
import json
import pathlib

import pytest

from raven.reportkit import sarif_export as se
from raven.reportkit.sarif_export import (
    DEFAULT_RULE_ID,
    DEFAULT_TOOL_NAME,
    MAX_RESULTS,
    MAX_RULES,
    SARIF_VERSION,
    SCHEMA_URI,
    SEVERITY_TO_LEVEL,
    SarifExport,
    sarif_export,
)

# Wording the formatter must never add of its own.
_BANNED = ("vulnerable", "exploitable", "exploit", "verdict")


def _finding(kind, title, severity="info", **extra):
    """A Signal.to_dict()-shaped finding dict (neutral titles only)."""
    base = {
        "analyzer": kind.split(".")[0] if "." in kind else kind,
        "kind": kind,
        "title": title,
        "severity": severity,
        "confidence": 0.5,
        "evidence": "",
        "location": "",
        "detail": {},
        "references": [],
    }
    base.update(extra)
    return base


SAMPLE = [
    _finding("csp.unsafe-inline", "Content-Security-Policy allows inline script", "medium",
             evidence="script-src 'unsafe-inline'", location="header:Content-Security-Policy"),
    _finding("cookie.insecure", "Session cookie set without the Secure attribute", "low",
             location="header:Set-Cookie"),
    _finding("csp.unsafe-inline", "Second page with the same directive to review", "medium",
             location="header:Content-Security-Policy"),
    _finding("tls.weak-protocol", "Connection negotiated an older protocol to review", "high",
             location="https://app.example-test.com/login"),
]


def _runs(export):
    return export.sarif["runs"]


def _results(export):
    return export.sarif["runs"][0]["results"]


def _driver(export):
    return export.sarif["runs"][0]["tool"]["driver"]


# --------------------------------------------------------------- module surface

def test_exports_and_constants():
    for name in ("SOURCE", "SARIF_VERSION", "SCHEMA_URI", "DEFAULT_TOOL_NAME",
                 "MAX_RESULTS", "SarifExport", "sarif_export"):
        assert name in se.__all__
        assert hasattr(se, name)
    assert se.SOURCE == "sarif_export"
    assert SARIF_VERSION == "2.1.0"
    assert SEVERITY_TO_LEVEL == {
        "high": "error", "medium": "warning", "low": "note", "info": "note"}


def test_public_function_signature():
    import inspect

    sig = inspect.signature(sarif_export)
    assert list(sig.parameters) == ["findings", "tool_name"]
    assert sig.parameters["tool_name"].kind is inspect.Parameter.KEYWORD_ONLY
    assert sig.parameters["tool_name"].default == DEFAULT_TOOL_NAME


def test_golden_rule_line_in_docstring():
    assert "signals are review priorities, never verdicts" in se.__doc__


# --------------------------------------------------------------- happy path / valid SARIF

def test_valid_minimal_sarif_structure():
    export = sarif_export(SAMPLE)
    s = export.sarif
    assert s["version"] == "2.1.0"
    assert s["$schema"] == SCHEMA_URI
    assert isinstance(s["runs"], list) and len(s["runs"]) == 1
    driver = _driver(export)
    assert driver["name"] == DEFAULT_TOOL_NAME
    assert isinstance(driver["rules"], list)
    results = _results(export)
    assert isinstance(results, list) and len(results) == len(SAMPLE)
    for result in results:
        assert "ruleId" in result
        assert result["level"] in ("none", "note", "warning", "error")
        assert isinstance(result["message"]["text"], str) and result["message"]["text"]


def test_json_round_trips_to_sarif():
    export = sarif_export(SAMPLE)
    assert json.loads(export.json) == export.sarif
    assert str(export) == export.json


def test_custom_tool_name_carried():
    export = sarif_export(SAMPLE, tool_name="My Recon Tool")
    assert _driver(export)["name"] == "My Recon Tool"
    assert export.tool_name == "My Recon Tool"


def test_blank_tool_name_falls_back_to_default():
    export = sarif_export(SAMPLE, tool_name="   ")
    assert _driver(export)["name"] == DEFAULT_TOOL_NAME


# --------------------------------------------------------------- severity -> level

@pytest.mark.parametrize("severity,level", [
    ("high", "error"),
    ("medium", "warning"),
    ("low", "note"),
    ("info", "note"),
    ("HIGH", "error"),
    (" Medium ", "warning"),
])
def test_severity_maps_to_level(severity, level):
    export = sarif_export([_finding("k.one", "a finding to review", severity)])
    assert _results(export)[0]["level"] == level


@pytest.mark.parametrize("severity", ["", "critical", "bogus", None, 7])
def test_unknown_severity_maps_to_none(severity):
    export = sarif_export([_finding("k.one", "a finding to review", severity)])
    assert _results(export)[0]["level"] == "none"


# --------------------------------------------------------------- rules derived & deduped

def test_rules_derived_and_deduped_from_kinds():
    export = sarif_export(SAMPLE)
    rules = _driver(export)["rules"]
    rule_ids = [r["id"] for r in rules]
    # three distinct kinds among four findings
    assert rule_ids == ["csp.unsafe-inline", "cookie.insecure", "tls.weak-protocol"]
    assert len(rule_ids) == len(set(rule_ids)) == 3
    assert export.rule_count == 3
    for rule in rules:
        assert isinstance(rule["id"], str) and rule["id"]
        assert isinstance(rule["shortDescription"]["text"], str)


def test_ruleid_matches_kind_and_ruleindex_resolves():
    export = sarif_export(SAMPLE)
    rules = _driver(export)["rules"]
    for result in _results(export):
        # every result's ruleId is a kind that has a rule entry
        assert result["ruleId"] in {r["id"] for r in rules}
        if "ruleIndex" in result:
            assert rules[result["ruleIndex"]]["id"] == result["ruleId"]


def test_missing_kind_uses_default_rule_id():
    export = sarif_export([{"title": "a finding with no kind field", "severity": "low"}])
    results = _results(export)
    assert results[0]["ruleId"] == DEFAULT_RULE_ID
    assert DEFAULT_RULE_ID in {r["id"] for r in _driver(export)["rules"]}


# --------------------------------------------------------------- locations

def test_location_carried_when_present():
    export = sarif_export([_finding("k.one", "a finding to review", "low",
                                     location="header:X-Frame-Options")])
    result = _results(export)[0]
    loc = result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
    assert loc == "header:X-Frame-Options"


def test_location_omitted_cleanly_when_absent():
    export = sarif_export([_finding("k.one", "a finding to review", "low", location="")])
    assert "locations" not in _results(export)[0]


def test_url_userinfo_stripped_from_location():
    export = sarif_export([_finding(
        "k.one", "a finding to review", "low",
        location="https://user:s3cr3t@app.example-test.com/path?x=1")])
    loc = _results(export)[0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
    assert "s3cr3t" not in loc
    assert "user:" not in loc
    assert "app.example-test.com/path" in loc


def test_message_text_from_title_and_evidence():
    export = sarif_export([_finding("k.one", "the title", "low", evidence="the evidence")])
    text = _results(export)[0]["message"]["text"]
    assert "the title" in text and "the evidence" in text


# --------------------------------------------------------------- empty / single

def test_empty_findings_list_is_valid_empty_sarif():
    export = sarif_export([])
    assert export.sarif["version"] == "2.1.0"
    assert _results(export) == []
    assert _driver(export)["rules"] == []
    assert export.result_count == 0 and export.rule_count == 0
    assert json.loads(export.json) == export.sarif


def test_single_mapping_is_wrapped():
    export = sarif_export(_finding("k.one", "a single finding to review", "low"))
    assert len(_results(export)) == 1


def test_signal_like_object_accepted():
    class _Sig:
        def to_dict(self):
            return _finding("obj.kind", "a finding from an object", "medium")

    export = sarif_export([_Sig()])
    assert _results(export)[0]["ruleId"] == "obj.kind"
    assert _results(export)[0]["level"] == "warning"


def test_bare_string_finding_becomes_title():
    export = sarif_export(["just a free-text note to review"])
    result = _results(export)[0]
    assert result["ruleId"] == DEFAULT_RULE_ID
    assert "free-text note" in result["message"]["text"]


# --------------------------------------------------------------- malformed / junk

def test_partial_and_malformed_dicts_tolerated():
    findings = [
        {},                                   # empty dict
        {"kind": "k.one"},                    # no title
        {"title": "no kind here"},            # no kind
        {"kind": "k.two", "severity": 123},   # odd severity type
        {"kind": "k.three", "location": 999}, # odd location type
    ]
    export = sarif_export(findings)
    assert len(_results(export)) == 5
    assert json.loads(export.json) == export.sarif


@pytest.mark.parametrize("junk", [
    None, 123, 4.5, True, object(), {}, "", b"raw bytes",
    [None, 7, object()],
    {"kind": None, "title": None, "severity": None, "location": None},
])
def test_junk_input_never_raises(junk):
    export = sarif_export(junk)
    assert isinstance(export, SarifExport)
    assert isinstance(export.to_dict(), dict)
    assert isinstance(export.json, str)
    data = export.to_dict()
    json.dumps(data)
    assert json.loads(export.json) == export.sarif


def test_items_that_cannot_be_read_are_skipped_and_noted():
    export = sarif_export([None, 123, _finding("k.one", "a real finding", "low"), object()])
    assert len(_results(export)) == 1
    assert export.truncated is True
    assert any("could not be read" in note for note in export.notes)
    assert export.measured["skipped"] == 3


def test_control_chars_do_not_appear_in_output():
    export = sarif_export([_finding(
        "k.one", "title with \x00 \x1b[31m \u202e control", "low",
        evidence="ev \u200b zero", location="header:\x07Weird")])
    dump = export.json + json.dumps(export.to_dict())
    for ch in ("\x00", "\x1b", "\u202e", "\u200b", "\x07"):
        assert ch not in dump


# --------------------------------------------------------------- caps / bounds

def test_result_list_is_bounded():
    many = [_finding(f"k.{i % 7}", "a finding to review", "low") for i in range(MAX_RESULTS + 200)]
    export = sarif_export(many)
    assert len(_results(export)) <= MAX_RESULTS
    assert export.truncated is True
    assert any("were dropped" in note for note in export.notes)


def test_rules_are_bounded():
    many = [_finding(f"kind.{i}", "a finding to review", "low") for i in range(MAX_RULES + 50)]
    export = sarif_export(many)
    assert len(_driver(export)["rules"]) <= MAX_RULES
    assert export.truncated is True


def test_long_field_text_is_clipped():
    export = sarif_export([_finding("k.one", "T" * 50_000, "low", location="L" * 50_000)])
    result = _results(export)[0]
    assert len(result["message"]["text"]) <= se.MAX_MESSAGE_CHARS
    loc = result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
    assert len(loc) <= se.MAX_LOCATION_CHARS + 1   # clip may add an ellipsis char
    assert export.truncated is True


# --------------------------------------------------------------- determinism

def test_deterministic_json():
    first = sarif_export(SAMPLE).json
    for _ in range(3):
        assert sarif_export(SAMPLE).json == first


def test_order_preserved_in_results_and_rules():
    export = sarif_export(SAMPLE)
    rule_ids = [r["id"] for r in _driver(export)["rules"]]
    # first-appearance order of distinct kinds
    assert rule_ids == ["csp.unsafe-inline", "cookie.insecure", "tls.weak-protocol"]
    result_kinds = [r["ruleId"] for r in _results(export)]
    assert result_kinds == [f["kind"] for f in SAMPLE]


# --------------------------------------------------------------- neutral wording

def test_no_verdict_wording_added_by_formatter():
    export = sarif_export(SAMPLE, tool_name="RAVEN Recon")
    text = export.json.lower() + json.dumps(export.to_dict()).lower()
    for word in _BANNED:
        assert word not in text


def test_formatter_echoes_fields_without_changing_severity():
    # a finding field is echoed verbatim; the formatter invents nothing
    export = sarif_export([_finding("k.one", "a plainly worded finding title", "high")])
    result = _results(export)[0]
    assert result["message"]["text"] == "a plainly worded finding title"
    assert result["level"] == "error"           # mapped, not relabelled
    assert result["properties"]["severity"] == "high"   # original echoed


# --------------------------------------------------------------- to_dict shape

def test_to_dict_shape_and_json_round_trip():
    export = sarif_export(SAMPLE)
    data = export.to_dict()
    for key in ("tool_name", "version", "total", "result_count", "rule_count",
                "truncated", "notes", "measured", "sarif", "json"):
        assert key in data
    assert json.loads(json.dumps(data)) == data
    assert data["sarif"] == export.sarif
    assert data["json"] == export.json


# --------------------------------------------------------------- offline / banned imports

def test_module_is_offline_and_uses_no_forbidden_calls():
    source = pathlib.Path(se.__file__).read_text(encoding="utf-8")
    tree = ast.parse(source)
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module.split(".")[0])
    assert imported <= {"__future__", "json", "dataclasses", "typing", "raven"}
    forbidden = {"eval", "exec", "open", "compile", "__import__"}
    called = {
        node.func.id for node in ast.walk(tree)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
    }
    assert not called & forbidden
    for banned in ("subprocess", "socket", "urllib", "requests", "pickle", "httpx"):
        assert banned not in source
