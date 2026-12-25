"""Semgrep native ``--json`` output importer (:mod:`raven.importers.semgrep`)."""
import copy
import json

import pytest

from raven.importers import ImportError_
from raven.importers import semgrep as sg
from raven.importers.scanner_reports import MAX_EVIDENCE_CHARS, MAX_ISSUES
from raven.importers.semgrep import (
    DEFAULT_CONFIDENCE,
    MAX_RESULTS,
    STATUS_UNVERIFIED,
    VERIFY_NOTE,
    ScannerImport,
    import_semgrep,
)

MODULE_PATH = sg.__file__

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
        "check_id": "javascript.express.security.audit.xss.direct-response-write",
        "path": "src/server/handlers.js",
        "start": {"line": 42, "col": 5},
        "end": {"line": 42, "col": 61},
        "extra": {
            "message": "Detected directly writing user input into the response.",
            "severity": "ERROR",
            "lines": "  res.send(req.query.name)",
            "metadata": {
                "cwe": ["CWE-79: Improper Neutralization of Input During Web Page Generation"],
                "owasp": ["A03:2021 - Injection"],
                "references": ["https://example.com/docs/xss-rule"],
                "category": "security",
                "confidence": "HIGH",
                "source": "https://example.com/r/js.xss",
            },
        },
    }
    base.update(overrides)
    return base


def report(results=None, **overrides):
    doc = {
        "version": "1.50.0",
        "results": results if results is not None else [result()],
        "errors": [],
        "paths": {"scanned": ["src/server/handlers.js"]},
    }
    doc.update(overrides)
    return doc


def three_results():
    return [
        result(),
        result(
            check_id="python.lang.security.audit.weak-hash.weak-hash-usage",
            path="app/crypto.py",
            start={"line": 10, "col": 1},
            extra={
                "message": "Use of a weak hashing function.",
                "severity": "WARNING",
                "lines": "  h = md5(data)",
                "metadata": {
                    "cwe": ["CWE-327: Use of a Broken or Risky Cryptographic Algorithm"],
                    "owasp": ["A02:2021 - Cryptographic Failures"],
                    "references": ["https://example.com/docs/weak-hash"],
                    "category": "security",
                    "confidence": "MEDIUM",
                },
            },
        ),
        result(
            check_id="generic.secrets.security.detected-generic-api-key",
            path="config/settings.ini",
            start={"line": 3, "col": 1},
            extra={
                "message": "A generic API key was detected in source.",
                "severity": "INFO",
                "lines": "  token = placeholder",
                "metadata": {
                    "cwe": "CWE-798",
                    "owasp": "A07:2021 - Identification and Authentication Failures",
                    "confidence": "LOW",
                },
            },
        ),
    ]


# --------------------------------------------------------------------------- #
# Happy path
# --------------------------------------------------------------------------- #

def test_realistic_import_three_results():
    res = import_semgrep(json.dumps(report(three_results())))
    assert isinstance(res, ScannerImport)
    assert res.tool == "semgrep"
    assert res.format == "semgrep-json"
    assert len(res.issues) == 3
    for issue in res.issues:
        assert set(issue) == CANDIDATE_KEYS
        assert issue["status"] == STATUS_UNVERIFIED
        assert issue["note"] == VERIFY_NOTE
        assert issue["tool"] == "semgrep"
        assert issue["url"] == ""           # a source-code finding has no URL

    first = res.issues[0]
    assert "javascript.express.security.audit.xss.direct-response-write" in first["tool_rule_id"]
    assert first["tool_rule_id"] in first["title"]
    assert first["title"].startswith("Semgrep reported:")
    assert first["location"] == "src/server/handlers.js:42:5"
    assert "directly writing user input" in first["description"]
    assert "res.send" in first["evidence"]
    assert res.meta["results"] == 3
    assert res.meta["semgrep_version"] == "1.50.0"


def test_as_import_result_has_no_requests():
    # Source-code findings are file locations, not captured requests.
    res = import_semgrep(report(three_results()))
    assert res.requests == []
    assert res.as_import_result().requests == []


def test_location_without_column_and_without_line():
    no_col = import_semgrep(report([result(start={"line": 7})])).issues[0]
    assert no_col["location"] == "src/server/handlers.js:7"
    no_line = import_semgrep(report([result(start={})])).issues[0]
    assert no_line["location"] == "src/server/handlers.js"


def test_accepts_parsed_object_and_bytes():
    from_obj = import_semgrep(report(three_results()))
    from_bytes = import_semgrep(json.dumps(report(three_results())).encode("utf-8"))
    assert len(from_obj.issues) == len(from_bytes.issues) == 3
    assert from_obj.to_dict() == from_bytes.to_dict()


# --------------------------------------------------------------------------- #
# Severity mapping (review priority, not a verdict)
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("level,expected", [
    ("ERROR", "high"),
    ("WARNING", "medium"),
    ("INFO", "low"),
    ("error", "high"),
    ("warning", "medium"),
    ("info", "low"),
    ("WHATEVER", "info"),
    ("", "info"),
])
def test_severity_mapping(level, expected):
    extra = dict(result()["extra"])
    extra["severity"] = level
    res = import_semgrep(report([result(extra=extra)]))
    issue = res.issues[0]
    assert issue["severity"] == expected
    # The tool's own label is preserved (upper-cased, the native form).
    assert issue["tool_severity"] == level.strip().upper()


@pytest.mark.parametrize("label,expected", [
    ("HIGH", 0.7),
    ("MEDIUM", 0.5),
    ("LOW", 0.3),
    ("UNSTATED", DEFAULT_CONFIDENCE),
])
def test_confidence_mapping(label, expected):
    extra = copy.deepcopy(result()["extra"])
    extra["metadata"]["confidence"] = label
    issue = import_semgrep(report([result(extra=extra)])).issues[0]
    assert issue["confidence"] == expected


# --------------------------------------------------------------------------- #
# CWE / OWASP / references carried through
# --------------------------------------------------------------------------- #

def test_cwe_owasp_and_references_carried():
    issues = import_semgrep(report(three_results())).issues
    first = issues[0]
    assert first["cwe"] == ["CWE-79"]
    assert first["extra"]["owasp"] == ["A03:2021 - Injection"]
    assert "https://example.com/docs/xss-rule" in first["references"]
    assert first["extra"]["category"] == "security"
    # A scalar cwe/owasp (not a list) is carried just the same.
    third = issues[2]
    assert third["cwe"] == ["CWE-798"]
    assert third["extra"]["owasp"] == ["A07:2021 - Identification and Authentication Failures"]


def test_references_are_links_only():
    # OWASP labels are not URLs, so they never leak into the link references.
    refs = import_semgrep(report(three_results())).issues[0]["references"]
    assert all(ref.startswith("http") for ref in refs)


# --------------------------------------------------------------------------- #
# Malformed / empty / junk input
# --------------------------------------------------------------------------- #

def test_malformed_json_raises_clean_error():
    with pytest.raises(ImportError_):
        import_semgrep('{"results": [')


@pytest.mark.parametrize("payload", [
    '{"version": "1.0"}',          # object without a results array
    '{"results": {}}',             # results is not an array
    "[]",                          # a bare array is not the native object
    "123",                         # a scalar JSON value
    "null",
])
def test_not_semgrep_raises(payload):
    with pytest.raises(ImportError_):
        import_semgrep(payload)


@pytest.mark.parametrize("payload", [123, None, 4.5, object()])
def test_non_text_object_raises(payload):
    with pytest.raises(ImportError_):
        import_semgrep(payload)


def test_empty_report_string_raises():
    with pytest.raises(ImportError_):
        import_semgrep("   ")


def test_empty_results_zero_leads():
    res = import_semgrep(report([]))
    assert res.issues == []
    assert res.truncated is False
    assert res.to_dict()["counts"] == {"high": 0, "medium": 0, "low": 0, "info": 0}


def test_junk_results_handled_not_crashed():
    res = import_semgrep(report(["not-a-dict", 7, None, {"path": "x.py"}, result()]))
    # Only the one well-formed result survives; the rest are skipped, not raised.
    assert len(res.issues) == 1
    assert res.skipped_total == 4
    reasons = {entry["reason"] for entry in res.skipped}
    assert "result is not an object" in reasons
    assert "no check_id" in reasons


def test_path_not_text_is_dropped_without_crash():
    issue = import_semgrep(report([result(path=12345)])).issues[0]
    assert issue["location"] == ""          # a numeric path is not a location


def test_requires_login_lines_dropped():
    extra = dict(result()["extra"])
    extra["lines"] = "requires login"
    issue = import_semgrep(report([result(extra=extra)])).issues[0]
    assert issue["evidence"] == ""


# --------------------------------------------------------------------------- #
# Bounds
# --------------------------------------------------------------------------- #

def test_result_count_is_bounded():
    many = report([result() for _ in range(MAX_ISSUES + 50)])
    res = import_semgrep(many)
    assert len(res.issues) == MAX_ISSUES
    assert res.truncated is True
    assert res.to_dict()["truncated"] is True


def test_long_message_is_clipped():
    extra = dict(result()["extra"])
    extra["message"] = "A" * 20_000
    issue = import_semgrep(report([result(extra=extra)])).issues[0]
    assert 0 < len(issue["description"]) <= 2_000


def test_long_lines_evidence_is_clipped():
    extra = dict(result()["extra"])
    extra["lines"] = "x" * 5_000
    issue = import_semgrep(report([result(extra=extra)])).issues[0]
    assert len(issue["evidence"]) <= MAX_EVIDENCE_CHARS


# --------------------------------------------------------------------------- #
# Scope (file locations cannot be scope-filtered)
# --------------------------------------------------------------------------- #

def test_scope_is_not_applied_to_code_locations():
    res = import_semgrep(report(three_results()), scope=object())
    assert len(res.issues) == 3            # nothing dropped by scope
    assert any("scope was not applied" in w for w in res.warnings)


def test_no_scope_has_no_scope_warning():
    res = import_semgrep(report(three_results()))
    assert not any("scope was not applied" in w for w in res.warnings)


# --------------------------------------------------------------------------- #
# Determinism and order
# --------------------------------------------------------------------------- #

def test_determinism():
    doc = report(three_results())
    first = import_semgrep(copy.deepcopy(doc)).to_dict()
    second = import_semgrep(copy.deepcopy(doc)).to_dict()
    assert first == second


def test_document_order_preserved():
    forward = [i["tool_rule_id"] for i in import_semgrep(report(three_results())).issues]
    reversed_doc = import_semgrep(report(list(reversed(three_results())))).issues
    assert [i["tool_rule_id"] for i in reversed_doc] == list(reversed(forward))


def test_errors_recorded_as_warning():
    res = import_semgrep(report(three_results(), errors=[{"message": "a rule failed"}]))
    assert any("recorded 1 errors" in w for w in res.warnings)


# --------------------------------------------------------------------------- #
# Neutral wording and redaction
# --------------------------------------------------------------------------- #

def test_neutral_wording_in_serialized_output():
    dump = json.dumps(import_semgrep(report(three_results())).to_dict(), ensure_ascii=False).lower()
    for banned in ("vulnerable", "exploit", "verdict"):
        assert banned not in dump


def test_titles_are_neutral():
    for issue in import_semgrep(report(three_results())).issues:
        lowered = issue["title"].lower()
        assert "vulnerable" not in lowered
        assert "exploitable" not in lowered


def test_credential_shaped_evidence_is_redacted():
    extra = dict(result()["extra"])
    extra["lines"] = f'  password = "{PASSWORD}"'
    dump = json.dumps(import_semgrep(report([result(extra=extra)])).to_dict(), ensure_ascii=False)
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
