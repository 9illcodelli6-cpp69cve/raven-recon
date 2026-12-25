"""Checkmarx SAST JSON results importer (:mod:`raven.importers.checkmarx`)."""
import copy
import json

import pytest

from raven.importers import ImportError_
from raven.importers import checkmarx as cx
from raven.importers.scanner_reports import MAX_EVIDENCE_CHARS, MAX_ISSUES
from raven.importers.checkmarx import (
    DEFAULT_CONFIDENCE,
    MAX_RESULTS,
    STATUS_UNVERIFIED,
    VERIFY_NOTE,
    ScannerImport,
    import_checkmarx,
)

MODULE_PATH = cx.__file__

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
        "queryName": "Reflected_XSS_All_Clients",
        "severity": "High",
        "fileName": "src/web/UserController.cs",
        "line": 88,
        "column": 13,
        "cweId": 79,
        "group": "CSharp_High_Risk",
        "state": "To Verify",
        "description": "User input reaches the HTTP response without encoding.",
        "nodes": [
            {"fileName": "src/web/UserController.cs", "line": 88, "column": 13,
             "snippet": "return Content(Request.Query[\"q\"]);"},
            {"fileName": "src/web/UserController.cs", "line": 90, "column": 1},
        ],
    }
    base.update(overrides)
    return base


def field_variant_result():
    # Uses the alternate field names: name / sourceFileName / sourceLine / comment.
    return {
        "name": "SQL_Injection",
        "severity": "Medium",
        "sourceFileName": "app/dao/AccountDao.java",
        "sourceLine": 211,
        "cweId": "CWE-89",
        "comment": "A query is built from request data via string concatenation.",
    }


def nodes_location_result():
    # No top-level file/line; the location comes from the first node.
    return {
        "queryName": "Stored_Path_Traversal",
        "severity": "Low",
        "cweId": 22,
        "description": "A file path is derived from external data.",
        "nodes": [
            {"fileName": "src/io/FileStore.java", "line": 142, "column": 9},
            {"fileName": "src/io/FileStore.java", "line": 150, "column": 3},
        ],
    }


def three_results():
    return [result(), field_variant_result(), nodes_location_result()]


def report(results=None, key="results", **overrides):
    doc = {
        "scanId": "1000042",
        key: results if results is not None else [result()],
    }
    doc.update(overrides)
    return doc


# --------------------------------------------------------------------------- #
# Happy path
# --------------------------------------------------------------------------- #

def test_realistic_import_three_results():
    res = import_checkmarx(json.dumps(report(three_results())))
    assert isinstance(res, ScannerImport)
    assert res.tool == "checkmarx"
    assert res.format == "checkmarx-json"
    assert len(res.issues) == 3
    for issue in res.issues:
        assert set(issue) == CANDIDATE_KEYS
        assert issue["status"] == STATUS_UNVERIFIED
        assert issue["note"] == VERIFY_NOTE
        assert issue["tool"] == "checkmarx"
        assert issue["url"] == ""           # a source-code finding has no URL
        assert issue["host"] == ""
        assert issue["confidence"] == DEFAULT_CONFIDENCE

    first = res.issues[0]
    assert first["tool_rule_id"] == "Reflected_XSS_All_Clients"
    assert first["tool_rule_id"] in first["title"]
    assert first["title"].startswith("Checkmarx reported:")
    assert first["severity"] == "high"
    assert first["tool_severity"] == "High"
    assert first["location"] == "src/web/UserController.cs:88:13"
    assert first["cwe"] == ["CWE-79"]
    assert "without encoding" in first["description"]
    assert "Request.Query" in first["evidence"]   # the first node's captured snippet
    assert first["extra"]["category"] == "CSharp_High_Risk"
    assert res.meta["results"] == 3
    assert res.meta["checkmarx_version"] == "1000042"


def test_field_name_variants_handled():
    issue = import_checkmarx(report([field_variant_result()])).issues[0]
    assert issue["tool_rule_id"] == "SQL_Injection"            # "name" variant
    assert issue["location"] == "app/dao/AccountDao.java:211"  # sourceFileName/sourceLine
    assert issue["severity"] == "medium"
    assert issue["cwe"] == ["CWE-89"]
    assert "string concatenation" in issue["description"]      # "comment" variant


def test_location_from_nodes_array():
    issue = import_checkmarx(report([nodes_location_result()])).issues[0]
    assert issue["location"] == "src/io/FileStore.java:142:9"
    assert issue["cwe"] == ["CWE-22"]
    assert issue["extra"]["end_line"] == 150                   # last node's line


def test_alternate_container_keys():
    for key in ("scanResults", "vulnerabilities"):
        res = import_checkmarx(report(three_results(), key=key))
        assert len(res.issues) == 3


def test_nested_container_tolerated():
    doc = {"scanResults": {"results": three_results()}}
    assert len(import_checkmarx(doc).issues) == 3


def test_as_import_result_has_no_requests():
    # Source-code findings are file locations, not captured requests.
    res = import_checkmarx(report(three_results()))
    assert res.requests == []
    assert res.as_import_result().requests == []


def test_accepts_parsed_object_and_bytes():
    from_obj = import_checkmarx(report(three_results()))
    from_bytes = import_checkmarx(json.dumps(report(three_results())).encode("utf-8"))
    assert len(from_obj.issues) == len(from_bytes.issues) == 3
    assert from_obj.to_dict() == from_bytes.to_dict()


def test_location_without_column_and_without_line():
    no_col = import_checkmarx(report([result(column=None, nodes=[])])).issues[0]
    assert no_col["location"] == "src/web/UserController.cs:88"
    no_line = import_checkmarx(report([result(line=None, column=None, nodes=[])])).issues[0]
    assert no_line["location"] == "src/web/UserController.cs"


# --------------------------------------------------------------------------- #
# Severity mapping (review priority, not a verdict)
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("value,expected", [
    ("High", "high"),
    ("Medium", "medium"),
    ("Low", "low"),
    ("Info", "info"),
    ("Information", "info"),
    ("Critical", "high"),
    (3, "high"),            # numeric CxSAST code
    (2, "medium"),
    (1, "low"),
    (0, "info"),
    ("whatever", "info"),   # unknown -> info
    ("", "info"),
])
def test_severity_mapping(value, expected):
    issue = import_checkmarx(report([result(severity=value)])).issues[0]
    assert issue["severity"] == expected


# --------------------------------------------------------------------------- #
# CWE carried through
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("value,expected", [
    (79, ["CWE-79"]),
    ("89", ["CWE-89"]),
    ("CWE-22", ["CWE-22"]),
    (0, []),                # 0 means none
    ("", []),
    (None, []),
])
def test_cwe_values(value, expected):
    issue = import_checkmarx(report([result(cweId=value)])).issues[0]
    assert issue["cwe"] == expected


# --------------------------------------------------------------------------- #
# Malformed / empty / junk input
# --------------------------------------------------------------------------- #

def test_malformed_json_raises_clean_error():
    with pytest.raises(ImportError_):
        import_checkmarx('{"results": [')


@pytest.mark.parametrize("payload", [
    '{"scanId": "1"}',             # object without any results array
    '{"results": {}}',             # results is not an array (and not a nested one)
    "[]",                          # a bare array is not the top-level object
    "123",                         # a scalar JSON value
    "null",
])
def test_not_checkmarx_raises(payload):
    with pytest.raises(ImportError_):
        import_checkmarx(payload)


@pytest.mark.parametrize("payload", [123, None, 4.5, object()])
def test_non_text_object_raises(payload):
    with pytest.raises(ImportError_):
        import_checkmarx(payload)


def test_empty_report_string_raises():
    with pytest.raises(ImportError_):
        import_checkmarx("   ")


def test_empty_results_zero_leads():
    res = import_checkmarx(report([]))
    assert res.issues == []
    assert res.truncated is False
    assert res.to_dict()["counts"] == {"high": 0, "medium": 0, "low": 0, "info": 0}


def test_junk_results_handled_not_crashed():
    res = import_checkmarx(report(["not-a-dict", 7, None, {"fileName": "x.cs"}, result()]))
    # Only the one well-formed result survives; the rest are skipped, not raised.
    assert len(res.issues) == 1
    assert res.skipped_total == 4
    reasons = {entry["reason"] for entry in res.skipped}
    assert "result is not an object" in reasons
    assert "no query/rule name" in reasons


def test_file_not_text_is_dropped_without_crash():
    issue = import_checkmarx(report([result(fileName=12345, nodes=[])])).issues[0]
    assert issue["location"] == ""          # a numeric file name is not a location


# --------------------------------------------------------------------------- #
# Bounds
# --------------------------------------------------------------------------- #

def test_result_count_is_bounded():
    many = report([result() for _ in range(MAX_ISSUES + 50)])
    res = import_checkmarx(many)
    assert len(res.issues) == MAX_ISSUES
    assert res.truncated is True
    assert res.to_dict()["truncated"] is True


def test_long_description_is_clipped():
    issue = import_checkmarx(report([result(description="A" * 20_000)])).issues[0]
    assert 0 < len(issue["description"]) <= 2_000


def test_long_snippet_evidence_is_clipped():
    node = {"fileName": "a.cs", "line": 1, "snippet": "x" * 5_000}
    issue = import_checkmarx(report([result(nodes=[node])])).issues[0]
    assert len(issue["evidence"]) <= MAX_EVIDENCE_CHARS


# --------------------------------------------------------------------------- #
# Scope (file locations cannot be scope-filtered)
# --------------------------------------------------------------------------- #

def test_scope_is_not_applied_to_code_locations():
    res = import_checkmarx(report(three_results()), scope=object())
    assert len(res.issues) == 3            # nothing dropped by scope
    assert any("scope was not applied" in w for w in res.warnings)


def test_no_scope_has_no_scope_warning():
    res = import_checkmarx(report(three_results()))
    assert not any("scope was not applied" in w for w in res.warnings)


# --------------------------------------------------------------------------- #
# Determinism and order
# --------------------------------------------------------------------------- #

def test_determinism():
    doc = report(three_results())
    first = import_checkmarx(copy.deepcopy(doc)).to_dict()
    second = import_checkmarx(copy.deepcopy(doc)).to_dict()
    assert first == second


def test_document_order_preserved():
    forward = [i["tool_rule_id"] for i in import_checkmarx(report(three_results())).issues]
    reversed_doc = import_checkmarx(report(list(reversed(three_results())))).issues
    assert [i["tool_rule_id"] for i in reversed_doc] == list(reversed(forward))


# --------------------------------------------------------------------------- #
# Neutral wording and redaction
# --------------------------------------------------------------------------- #

def test_neutral_wording_in_serialized_output():
    dump = json.dumps(import_checkmarx(report(three_results())).to_dict(), ensure_ascii=False).lower()
    for banned in ("vulnerable", "exploit", "verdict"):
        assert banned not in dump


def test_titles_and_note_are_neutral():
    res = import_checkmarx(report(three_results()))
    assert "vulnerable" not in VERIFY_NOTE.lower()
    for issue in res.issues:
        lowered = issue["title"].lower()
        assert lowered.startswith("checkmarx reported:")
        assert "vulnerable" not in lowered
        assert "exploitable" not in lowered


def test_credential_shaped_evidence_is_redacted():
    node = {"fileName": "a.cs", "line": 1, "snippet": f'password = "{PASSWORD}";'}
    dump = json.dumps(
        import_checkmarx(report([result(nodes=[node], description=f'password = "{PASSWORD}"')])).to_dict(),
        ensure_ascii=False,
    )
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
