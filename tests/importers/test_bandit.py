"""Bandit ``-f json`` output importer (:mod:`raven.importers.bandit`)."""
import copy
import json

import pytest

from raven.importers import ImportError_
from raven.importers import bandit as bd
from raven.importers.scanner_reports import MAX_EVIDENCE_CHARS, MAX_ISSUES
from raven.importers.bandit import (
    DEFAULT_CONFIDENCE,
    MAX_RESULTS,
    STATUS_UNVERIFIED,
    VERIFY_NOTE,
    ScannerImport,
    import_bandit,
)

MODULE_PATH = bd.__file__

# A credential-shaped value is assembled from pieces so no literal is a real key.
PASSWORD = "hunter2-" + "very-secret-pass-value"

CANDIDATE_KEYS = {
    "title", "severity", "tool_severity", "confidence", "tool_confidence", "url",
    "location", "host", "parameter", "description", "solution", "evidence", "cwe",
    "references", "tool", "tool_rule_id", "status", "note", "instances", "extra",
}


# --------------------------------------------------------------------------- #
# Builders (inline sample reports, nothing fetched or run)
# --------------------------------------------------------------------------- #

def result(**overrides):
    base = {
        "code": "103 def login(user):\n104     verify_token(user)\n",
        "col_offset": 15,
        "filename": "app/users.py",
        "issue_confidence": "MEDIUM",
        "issue_cwe": {
            "id": 259,
            "link": "https://cwe.mitre.org/data/definitions/259.html",
        },
        "issue_severity": "LOW",
        "issue_text": "Possible hardcoded password assigned to 'password'.",
        "line_number": 104,
        "line_range": [104],
        "more_info": "https://bandit.readthedocs.io/en/latest/plugins/b105.html",
        "test_id": "B105",
        "test_name": "hardcoded_password_string",
    }
    base.update(overrides)
    return base


def report(results=None, **overrides):
    doc = {
        "errors": [],
        "generated_at": "2026-01-02T00:00:00Z",
        "metrics": {"_totals": {"loc": 1200, "nosec": 0}},
        "results": results if results is not None else [result()],
    }
    doc.update(overrides)
    return doc


def three_results():
    return [
        result(),
        result(
            code="  41     subprocess.call(cmd, shell=True)\n",
            col_offset=4,
            filename="app/exec.py",
            issue_confidence="HIGH",
            issue_cwe={"id": 78, "link": "https://cwe.mitre.org/data/definitions/78.html"},
            issue_severity="HIGH",
            issue_text="subprocess call with shell=True identified.",
            line_number=41,
            line_range=[41],
            more_info="https://bandit.readthedocs.io/en/latest/plugins/b602.html",
            test_id="B602",
            test_name="subprocess_popen_with_shell_equals_true",
        ),
        result(
            code="  12     h = hashlib.md5(data)\n",
            col_offset=8,
            filename="app/crypto.py",
            issue_confidence="LOW",
            issue_cwe={"id": 327, "link": "https://cwe.mitre.org/data/definitions/327.html"},
            issue_severity="MEDIUM",
            issue_text="Use of weak MD5 hash for security.",
            line_number=12,
            line_range=[12],
            more_info="https://bandit.readthedocs.io/en/latest/plugins/b303.html",
            test_id="B303",
            test_name="md5",
        ),
    ]


# --------------------------------------------------------------------------- #
# Happy path
# --------------------------------------------------------------------------- #

def test_realistic_import_three_results():
    res = import_bandit(json.dumps(report(three_results())))
    assert isinstance(res, ScannerImport)
    assert res.tool == "bandit"
    assert res.format == "bandit-json"
    assert len(res.issues) == 3
    for issue in res.issues:
        assert set(issue) == CANDIDATE_KEYS
        assert issue["status"] == STATUS_UNVERIFIED
        assert issue["note"] == VERIFY_NOTE
        assert issue["tool"] == "bandit"
        assert issue["url"] == ""           # a source-code finding has no URL

    first = res.issues[0]
    assert "B105" in first["tool_rule_id"]
    assert "hardcoded_password_string" in first["tool_rule_id"]
    assert first["tool_rule_id"] in first["title"]
    assert first["title"].startswith("Bandit reported:")
    assert first["location"] == "app/users.py:104"
    assert first["severity"] == "low"
    assert first["confidence"] == 0.5
    assert first["cwe"] == ["CWE-259"]
    assert any("b105" in ref for ref in first["references"])
    assert "hardcoded password" in first["description"]
    assert "verify_token(user)" in first["evidence"]
    assert res.meta["results"] == 3


def test_second_and_third_results_mapped():
    issues = import_bandit(report(three_results())).issues
    second, third = issues[1], issues[2]
    assert second["location"] == "app/exec.py:41"
    assert second["severity"] == "high"
    assert second["confidence"] == 0.7
    assert second["cwe"] == ["CWE-78"]
    assert third["location"] == "app/crypto.py:12"
    assert third["severity"] == "medium"
    assert third["confidence"] == 0.3
    assert third["cwe"] == ["CWE-327"]


def test_as_import_result_has_no_requests():
    # Source-code findings are file locations, not captured requests.
    res = import_bandit(report(three_results()))
    assert res.requests == []
    assert res.as_import_result().requests == []


def test_more_info_and_cwe_link_are_references():
    refs = import_bandit(report(three_results())).issues[0]["references"]
    assert any("b105" in ref for ref in refs)
    assert any("cwe.mitre.org" in ref for ref in refs)
    assert all(ref.startswith("http") for ref in refs)


def test_location_without_line():
    issue = import_bandit(report([result(line_number=None)])).issues[0]
    assert issue["location"] == "app/users.py"


def test_accepts_parsed_object_and_bytes():
    from_obj = import_bandit(report(three_results()))
    from_bytes = import_bandit(json.dumps(report(three_results())).encode("utf-8"))
    assert len(from_obj.issues) == len(from_bytes.issues) == 3
    assert from_obj.to_dict() == from_bytes.to_dict()


def test_top_level_metrics_tolerated():
    # A "metrics" object alongside "results" is read and simply ignored.
    res = import_bandit(report(three_results(), metrics={"_totals": {"loc": 999}}))
    assert len(res.issues) == 3


# --------------------------------------------------------------------------- #
# Severity / confidence mapping (review priority, not a verdict)
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("level,expected", [
    ("HIGH", "high"),
    ("MEDIUM", "medium"),
    ("LOW", "low"),
    ("high", "high"),
    ("medium", "medium"),
    ("low", "low"),
    ("UNDEFINED", "info"),
    ("WHATEVER", "info"),
    ("", "info"),
])
def test_severity_mapping(level, expected):
    issue = import_bandit(report([result(issue_severity=level)])).issues[0]
    assert issue["severity"] == expected
    # The tool's own label is preserved (upper-cased, the native form).
    assert issue["tool_severity"] == level.strip().upper()


@pytest.mark.parametrize("label,expected", [
    ("HIGH", 0.7),
    ("MEDIUM", 0.5),
    ("LOW", 0.3),
    ("UNSTATED", DEFAULT_CONFIDENCE),
    ("", DEFAULT_CONFIDENCE),
])
def test_confidence_mapping(label, expected):
    issue = import_bandit(report([result(issue_confidence=label)])).issues[0]
    assert issue["confidence"] == expected


# --------------------------------------------------------------------------- #
# CWE handling (object, bare number, string, or absent)
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("value,expected", [
    ({"id": 89, "link": "https://cwe.mitre.org/data/definitions/89.html"}, ["CWE-89"]),
    (89, ["CWE-89"]),
    ("89", ["CWE-89"]),
    ("CWE-89", ["CWE-89"]),
    ({"id": 0}, []),            # Bandit's "no CWE" placeholder
    (None, []),
    ({}, []),
])
def test_cwe_variants(value, expected):
    issue = import_bandit(report([result(issue_cwe=value)])).issues[0]
    assert issue["cwe"] == expected


# --------------------------------------------------------------------------- #
# Malformed / empty / junk input
# --------------------------------------------------------------------------- #

def test_malformed_json_raises_clean_error():
    with pytest.raises(ImportError_):
        import_bandit('{"results": [')


@pytest.mark.parametrize("payload", [
    '{"metrics": {}}',             # object without a results array
    '{"results": {}}',             # results is not an array
    "[]",                          # a bare array is not the native object
    "123",                         # a scalar JSON value
    "null",
])
def test_not_bandit_raises(payload):
    with pytest.raises(ImportError_):
        import_bandit(payload)


@pytest.mark.parametrize("payload", [123, None, 4.5, object()])
def test_non_text_object_raises(payload):
    with pytest.raises(ImportError_):
        import_bandit(payload)


def test_empty_report_string_raises():
    with pytest.raises(ImportError_):
        import_bandit("   ")


def test_empty_results_zero_leads():
    res = import_bandit(report([]))
    assert res.issues == []
    assert res.truncated is False
    assert res.to_dict()["counts"] == {"high": 0, "medium": 0, "low": 0, "info": 0}


def test_junk_results_handled_not_crashed():
    res = import_bandit(report(["not-a-dict", 7, None, {"filename": "x.py"}, result()]))
    # Only the one well-formed result survives; the rest are skipped, not raised.
    assert len(res.issues) == 1
    assert res.skipped_total == 4
    reasons = {entry["reason"] for entry in res.skipped}
    assert "result is not an object" in reasons
    assert "no test_id" in reasons


def test_filename_not_text_is_dropped_without_crash():
    issue = import_bandit(report([result(filename=12345)])).issues[0]
    assert issue["location"] == ""          # a numeric filename is not a location


# --------------------------------------------------------------------------- #
# Bounds (count + bytes per field)
# --------------------------------------------------------------------------- #

def test_result_count_is_bounded():
    many = report([result() for _ in range(MAX_ISSUES + 50)])
    res = import_bandit(many)
    assert len(res.issues) == MAX_ISSUES
    assert res.truncated is True
    assert res.to_dict()["truncated"] is True


def test_long_issue_text_is_clipped():
    issue = import_bandit(report([result(issue_text="A" * 20_000)])).issues[0]
    assert 0 < len(issue["description"]) <= 2_000


def test_long_code_evidence_is_clipped():
    issue = import_bandit(report([result(code="x" * 5_000)])).issues[0]
    assert len(issue["evidence"]) <= MAX_EVIDENCE_CHARS


# --------------------------------------------------------------------------- #
# Scope (file locations cannot be scope-filtered)
# --------------------------------------------------------------------------- #

def test_scope_is_not_applied_to_code_locations():
    res = import_bandit(report(three_results()), scope=object())
    assert len(res.issues) == 3            # nothing dropped by scope
    assert any("scope was not applied" in w for w in res.warnings)


def test_no_scope_has_no_scope_warning():
    res = import_bandit(report(three_results()))
    assert not any("scope was not applied" in w for w in res.warnings)


# --------------------------------------------------------------------------- #
# Determinism and order
# --------------------------------------------------------------------------- #

def test_determinism():
    doc = report(three_results())
    first = import_bandit(copy.deepcopy(doc)).to_dict()
    second = import_bandit(copy.deepcopy(doc)).to_dict()
    assert first == second


def test_document_order_preserved():
    forward = [i["tool_rule_id"] for i in import_bandit(report(three_results())).issues]
    reversed_doc = import_bandit(report(list(reversed(three_results())))).issues
    assert [i["tool_rule_id"] for i in reversed_doc] == list(reversed(forward))


def test_errors_recorded_as_warning():
    res = import_bandit(report(three_results(), errors=[{"filename": "x.py"}]))
    assert any("recorded 1 errors" in w for w in res.warnings)


# --------------------------------------------------------------------------- #
# Neutral wording and redaction
# --------------------------------------------------------------------------- #

def test_neutral_wording_in_serialized_output():
    dump = json.dumps(import_bandit(report(three_results())).to_dict(), ensure_ascii=False).lower()
    for banned in ("vulnerable", "exploit", "verdict"):
        assert banned not in dump


def test_titles_are_neutral():
    for issue in import_bandit(report(three_results())).issues:
        lowered = issue["title"].lower()
        assert "vulnerable" not in lowered
        assert "exploitable" not in lowered


def test_credential_shaped_evidence_is_redacted():
    code = f'  7     password = "{PASSWORD}"\n'
    dump = json.dumps(import_bandit(report([result(code=code)])).to_dict(), ensure_ascii=False)
    assert PASSWORD not in dump


def test_credential_shaped_issue_text_is_redacted():
    text = f'Hardcoded password: "{PASSWORD}" found in source.'
    dump = json.dumps(import_bandit(report([result(issue_text=text)])).to_dict(), ensure_ascii=False)
    assert PASSWORD not in dump


# --------------------------------------------------------------------------- #
# Offline guarantee: banned imports / calls never appear in the module source
# --------------------------------------------------------------------------- #

def test_module_has_no_banned_imports():
    with open(MODULE_PATH, "r", encoding="utf-8") as handle:
        source = handle.read()
    banned = (
        "subprocess", "import socket", "urllib.request", "import requests",
        "httpx", "import pickle", "import os", "import xml", "socketserver",
        "eval(", "exec(", "compile(", "os.system", ".popen(",
    )
    for token in banned:
        assert token not in source, token
    # file I/O belongs to the test, never to the offline importer module.
    assert "open(" not in source
