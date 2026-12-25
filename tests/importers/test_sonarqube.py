"""SonarQube / SonarCloud ``api/issues/search`` importer
(:mod:`raven.importers.sonarqube`)."""
import copy
import json

import pytest

from raven.importers import ImportError_
from raven.importers import sonarqube as sq
from raven.importers.scanner_reports import MAX_ISSUES
from raven.importers.sonarqube import (
    DEFAULT_CONFIDENCE,
    IMPORTED_TYPES,
    MAX_RESULTS,
    STATUS_UNVERIFIED,
    VERIFY_NOTE,
    ScannerImport,
    import_sonarqube,
)

MODULE_PATH = sq.__file__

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

def issue(**overrides):
    base = {
        "key": "AX9f-0001",
        "rule": "java:S2076",
        "severity": "CRITICAL",
        "component": "my_project:src/main/java/App.java",
        "project": "my_project",
        "line": 42,
        "message": "Change this code to not pass user-controlled data to this command.",
        "type": "VULNERABILITY",
        "effort": "30min",
        "tags": ["cwe", "owasp-a1", "injection"],
    }
    base.update(overrides)
    return base


def report(issues=None, **overrides):
    doc = {
        "total": 3,
        "p": 1,
        "ps": 100,
        "paging": {"pageIndex": 1, "pageSize": 100, "total": 3},
        "issues": issues if issues is not None else [issue()],
        "components": [{"key": "my_project:src/main/java/App.java"}],
    }
    doc.update(overrides)
    return doc


def security_mix():
    """A realistic mix: two security issues plus a BUG and a CODE_SMELL."""
    return [
        issue(),
        issue(
            key="AX9f-0002",
            rule="java:S5146",
            severity="BLOCKER",
            component="my_project:src/main/java/Redirect.java",
            line=10,
            message="Make sure this redirect target is validated.",
            type="SECURITY_HOTSPOT",
            effort="15min",
            tags=["cwe", "owasp-a1"],
        ),
        issue(
            key="AX9f-0003",
            rule="java:S2259",
            severity="MAJOR",
            component="my_project:src/main/java/Npe.java",
            line=5,
            message="A null check is missing on this reference.",
            type="BUG",
            tags=["cert"],
        ),
        issue(
            key="AX9f-0004",
            rule="java:S1118",
            severity="MINOR",
            component="my_project:src/main/java/Util.java",
            line=1,
            message="Add a private constructor to hide the implicit public one.",
            type="CODE_SMELL",
            tags=["design"],
        ),
    ]


# --------------------------------------------------------------------------- #
# Happy path -- only security types become leads
# --------------------------------------------------------------------------- #

def test_realistic_import_only_security_types():
    res = import_sonarqube(json.dumps(report(security_mix())))
    assert isinstance(res, ScannerImport)
    assert res.tool == "sonarqube"
    assert res.format == "sonarqube-issues-json"
    # Two security issues imported; BUG and CODE_SMELL ignored but counted.
    assert len(res.issues) == 2
    assert res.meta["ignored_types"] == {"BUG": 1, "CODE_SMELL": 1}
    assert res.meta["issues_read"] == 4

    for cand in res.issues:
        assert set(cand) == CANDIDATE_KEYS
        assert cand["status"] == STATUS_UNVERIFIED
        assert cand["note"] == VERIFY_NOTE
        assert cand["tool"] == "sonarqube"
        assert cand["url"] == ""             # a source-code finding has no URL
        assert cand["confidence"] == DEFAULT_CONFIDENCE

    first = res.issues[0]
    assert first["tool_rule_id"] == "java:S2076"
    assert "java:S2076" in first["title"]            # rule in the title
    assert "user-controlled data" in first["title"]  # message in the title
    assert first["title"].startswith("SonarQube reported:")
    assert first["location"] == "src/main/java/App.java:42"   # projectKey stripped
    assert first["severity"] == "high"
    assert "user-controlled data" in first["description"]
    assert first["extra"]["type"] == "VULNERABILITY"
    assert first["extra"]["tags"] == ["cwe", "owasp-a1", "injection"]
    assert first["extra"]["effort"] == "30min"
    assert first["extra"]["issue_key"] == "AX9f-0001"

    second = res.issues[1]
    assert second["extra"]["type"] == "SECURITY_HOTSPOT"
    assert second["severity"] == "high"               # BLOCKER -> high
    assert second["location"] == "src/main/java/Redirect.java:10"


def test_as_import_result_has_no_requests():
    # Source-code findings are file locations, not captured requests.
    res = import_sonarqube(report(security_mix()))
    assert res.requests == []
    assert res.as_import_result().requests == []


def test_accepts_parsed_object_and_bytes():
    from_obj = import_sonarqube(report(security_mix()))
    from_bytes = import_sonarqube(json.dumps(report(security_mix())).encode("utf-8"))
    assert len(from_obj.issues) == len(from_bytes.issues) == 2
    assert from_obj.to_dict() == from_bytes.to_dict()


def test_top_level_extras_tolerated():
    # paging / components / total alongside issues are read and simply ignored.
    res = import_sonarqube(report(security_mix(), paging={"total": 999}, extra_key=[1, 2]))
    assert len(res.issues) == 2


# --------------------------------------------------------------------------- #
# Component -> file path (projectKey prefix stripped)
# --------------------------------------------------------------------------- #

def test_project_prefix_stripped_using_project_field():
    # A Maven-style project key with its own colon is stripped exactly.
    cand = import_sonarqube(report([issue(
        project="com.example:app",
        component="com.example:app:src/main/java/App.java",
    )])).issues[0]
    assert cand["location"] == "src/main/java/App.java:42"


def test_project_prefix_stripped_by_first_colon_fallback():
    # With no project field, the text up to the first colon is dropped.
    cand = import_sonarqube(report([issue(project=None,
                                          component="proj:src/main/File.java")])).issues[0]
    assert cand["location"] == "src/main/File.java:42"


def test_component_without_colon_has_no_file_path():
    cand = import_sonarqube(report([issue(component="my_project", project="my_project")])).issues[0]
    assert cand["location"] == ""        # a bare project key is not a file


def test_location_without_line():
    cand = import_sonarqube(report([issue(line=None)])).issues[0]
    assert cand["location"] == "src/main/java/App.java"


def test_component_not_text_is_dropped_without_crash():
    cand = import_sonarqube(report([issue(component=12345, project=None)])).issues[0]
    assert cand["location"] == ""        # a numeric component is not a location


# --------------------------------------------------------------------------- #
# Severity mapping (review priority, not a verdict)
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("sonar,expected", [
    ("BLOCKER", "high"),
    ("CRITICAL", "high"),
    ("MAJOR", "medium"),
    ("MINOR", "low"),
    ("INFO", "info"),
    ("blocker", "high"),
    ("major", "medium"),
    ("WHATEVER", "info"),
    ("", "info"),
])
def test_severity_mapping(sonar, expected):
    cand = import_sonarqube(report([issue(severity=sonar)])).issues[0]
    assert cand["severity"] == expected
    # The tool's own label is preserved (upper-cased, the native form).
    assert cand["tool_severity"] == sonar.strip().upper()


# --------------------------------------------------------------------------- #
# Type filtering (only security issues become leads; rest counted in meta)
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("type_value", sorted(IMPORTED_TYPES))
def test_security_types_are_imported(type_value):
    res = import_sonarqube(report([issue(type=type_value)]))
    assert len(res.issues) == 1
    assert res.issues[0]["extra"]["type"] == type_value
    assert res.meta["ignored_types"] == {}


@pytest.mark.parametrize("type_value,counted", [
    ("BUG", "BUG"),
    ("CODE_SMELL", "CODE_SMELL"),
    ("bug", "BUG"),             # normalised to upper
    ("", "UNKNOWN"),
    ("SOMETHING_NEW", "SOMETHING_NEW"),
])
def test_non_security_types_ignored_but_counted(type_value, counted):
    res = import_sonarqube(report([issue(type=type_value)]))
    assert res.issues == []
    assert res.meta["ignored_types"] == {counted: 1}


def test_only_non_security_issues_zero_leads():
    res = import_sonarqube(report([
        issue(type="BUG"),
        issue(type="CODE_SMELL"),
        issue(type="BUG"),
    ]))
    assert res.issues == []
    assert res.truncated is False
    assert res.meta["ignored_types"] == {"BUG": 2, "CODE_SMELL": 1}
    assert res.to_dict()["counts"] == {"high": 0, "medium": 0, "low": 0, "info": 0}


# --------------------------------------------------------------------------- #
# Tags / type carried as neutral notes
# --------------------------------------------------------------------------- #

def test_tags_carried_and_deduped_and_bounded():
    cand = import_sonarqube(report([issue(tags=["a", "a", "b"])])).issues[0]
    assert cand["extra"]["tags"] == ["a", "b"]
    many = import_sonarqube(report([issue(tags=[f"t{n}" for n in range(60)])])).issues[0]
    assert len(many["extra"]["tags"]) == sq.MAX_TAGS


@pytest.mark.parametrize("value", [None, True, {"x": 1}])
def test_tags_non_scalar_handled(value):
    cand = import_sonarqube(report([issue(tags=value)])).issues[0]
    # A None / bool / dict tags value yields no tags, never a crash
    # (empty lists are dropped from extra by the candidate builder).
    assert "tags" not in cand["extra"]


# --------------------------------------------------------------------------- #
# Malformed / empty / junk input
# --------------------------------------------------------------------------- #

def test_malformed_json_raises_clean_error():
    with pytest.raises(ImportError_):
        import_sonarqube('{"issues": [')


@pytest.mark.parametrize("payload", [
    '{"paging": {}}',              # object without an issues array
    '{"issues": {}}',              # issues is not an array
    "[]",                          # a bare array is not the issues-search object
    "123",                         # a scalar JSON value
    "null",
])
def test_not_sonarqube_raises(payload):
    with pytest.raises(ImportError_):
        import_sonarqube(payload)


@pytest.mark.parametrize("payload", [123, None, 4.5, object()])
def test_non_text_object_raises(payload):
    with pytest.raises(ImportError_):
        import_sonarqube(payload)


def test_empty_report_string_raises():
    with pytest.raises(ImportError_):
        import_sonarqube("   ")


def test_empty_issues_zero_leads():
    res = import_sonarqube(report([]))
    assert res.issues == []
    assert res.truncated is False
    assert res.meta["ignored_types"] == {}
    assert res.to_dict()["counts"] == {"high": 0, "medium": 0, "low": 0, "info": 0}


def test_junk_issues_handled_not_crashed():
    res = import_sonarqube(report([
        "not-a-dict", 7, None,
        issue(rule=None),                       # security type but no rule
        issue(),                                # the one well-formed issue
    ]))
    assert len(res.issues) == 1
    assert res.skipped_total == 4
    reasons = {entry["reason"] for entry in res.skipped}
    assert "issue is not an object" in reasons
    assert "no rule" in reasons


# --------------------------------------------------------------------------- #
# Bounds (count + bytes per field)
# --------------------------------------------------------------------------- #

def test_issue_count_is_bounded():
    many = report([issue() for _ in range(MAX_ISSUES + 50)])
    res = import_sonarqube(many)
    assert len(res.issues) == MAX_ISSUES
    assert res.truncated is True
    assert res.to_dict()["truncated"] is True


def test_long_message_is_clipped():
    cand = import_sonarqube(report([issue(message="A" * 20_000)])).issues[0]
    assert 0 < len(cand["description"]) <= 2_000
    assert len(cand["title"]) <= 300


# --------------------------------------------------------------------------- #
# Scope (file locations cannot be scope-filtered)
# --------------------------------------------------------------------------- #

def test_scope_is_not_applied_to_code_locations():
    res = import_sonarqube(report(security_mix()), scope=object())
    assert len(res.issues) == 2            # nothing dropped by scope
    assert any("scope was not applied" in w for w in res.warnings)


def test_no_scope_has_no_scope_warning():
    res = import_sonarqube(report(security_mix()))
    assert not any("scope was not applied" in w for w in res.warnings)


# --------------------------------------------------------------------------- #
# Determinism and order-independence
# --------------------------------------------------------------------------- #

def test_determinism():
    doc = report(security_mix())
    first = import_sonarqube(copy.deepcopy(doc)).to_dict()
    second = import_sonarqube(copy.deepcopy(doc)).to_dict()
    assert first == second


def test_document_order_preserved():
    forward = [i["tool_rule_id"] for i in import_sonarqube(report(security_mix())).issues]
    reversed_doc = import_sonarqube(report(list(reversed(security_mix())))).issues
    assert [i["tool_rule_id"] for i in reversed_doc] == list(reversed(forward))


# --------------------------------------------------------------------------- #
# Neutral wording and redaction
# --------------------------------------------------------------------------- #

def test_added_text_is_neutral():
    # The type value "VULNERABILITY" is echoed data; assert over added/structural
    # text (title, note, status) that RAVEN writes, never the echoed value.
    res = import_sonarqube(report(security_mix()))
    for cand in res.issues:
        for field in (cand["title"], cand["note"], cand["status"], cand["tool"]):
            low = field.lower()
            assert "vulnerable" not in low
            assert "exploit" not in low
            assert "verdict" not in low
        assert cand["note"] == VERIFY_NOTE


def test_echoed_type_value_preserved_as_data():
    # The importer neither softens nor drops Sonar's own type value.
    vuln = import_sonarqube(report([issue(type="VULNERABILITY")])).issues[0]
    hotspot = import_sonarqube(report([issue(type="SECURITY_HOTSPOT")])).issues[0]
    assert vuln["extra"]["type"] == "VULNERABILITY"
    assert hotspot["extra"]["type"] == "SECURITY_HOTSPOT"


def test_no_banned_words_in_structural_dump():
    # With clean echoed values, no banned word appears anywhere in the output.
    dump = json.dumps(import_sonarqube(report(security_mix())).to_dict(),
                      ensure_ascii=False).lower()
    assert "exploit" not in dump
    assert "verdict" not in dump
    assert "vulnerable" not in dump      # distinct from the echoed "vulnerability"


def test_credential_shaped_message_is_redacted():
    text = f'Hardcoded password: "{PASSWORD}" passed to this call.'
    dump = json.dumps(import_sonarqube(report([issue(message=text)])).to_dict(),
                      ensure_ascii=False)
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
