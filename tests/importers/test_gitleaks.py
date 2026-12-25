"""gitleaks ``--report-format json`` importer (:mod:`raven.importers.gitleaks`)."""
import copy
import json

import pytest

from raven.importers import ImportError_
from raven.importers import gitleaks as gl
from raven.importers.scanner_reports import MAX_EVIDENCE_CHARS, MAX_ISSUES
from raven.importers.gitleaks import (
    DEFAULT_CONFIDENCE,
    MAX_FINDINGS,
    REVIEW_PRIORITY,
    REVIEW_SEVERITY,
    STATUS_UNVERIFIED,
    VERIFY_NOTE,
    ScannerImport,
    import_gitleaks,
)

MODULE_PATH = gl.__file__

# Credential-shaped values are assembled from pieces so no literal is a real key.
# Each is unique so the redaction tests can search the whole dump for it.
SECRET_ONE = "glpat-" + "FAKEaaaa1111bbbb2222cccc"
SECRET_TWO = "AKIA" + "FAKEDJUSTFORTESTS9Z"
SECRET_THREE = "sk-" + "FAKEopenaistyletoken0000deadbeef"
AUTHOR_NAME = "Jane The Committer"
AUTHOR_EMAIL = "jane.committer@example.test"

CANDIDATE_KEYS = {
    "title", "severity", "tool_severity", "confidence", "tool_confidence", "url",
    "location", "host", "parameter", "description", "solution", "evidence", "cwe",
    "references", "tool", "tool_rule_id", "status", "note", "instances", "extra",
}


# --------------------------------------------------------------------------- #
# Builders (inline sample reports; the secrets are fake and assembled, and the
# redaction tests prove they never leak into the output)
# --------------------------------------------------------------------------- #

def finding(**overrides):
    base = {
        "RuleID": "generic-api-key",
        "Description": "Detected a Generic API Key, possibly exposing access to a service.",
        "File": "config/settings.py",
        "StartLine": 12,
        "EndLine": 12,
        "StartColumn": 5,
        "EndColumn": 48,
        "Secret": SECRET_ONE,
        "Match": f'api_key = "{SECRET_ONE}"',
        "Commit": "a1b2c3d4e5f60718293a4b5c6d7e8f9012345678",
        "Author": AUTHOR_NAME,
        "Email": AUTHOR_EMAIL,
        "Date": "2026-01-15T09:30:00Z",
        "Tags": ["key", "generic"],
        "Entropy": 4.8,
    }
    base.update(overrides)
    return base


def three_findings():
    return [
        finding(),
        finding(
            RuleID="aws-access-token",
            Description="Detected an AWS Access Key ID in source.",
            File="deploy/terraform/main.tf",
            StartLine=40,
            EndLine=40,
            Secret=SECRET_TWO,
            Match=f'access_key = "{SECRET_TWO}"',
            Tags=["aws", "cloud"],
            Entropy=3.9,
        ),
        finding(
            RuleID="openai-api-key",
            Description="Detected an OpenAI style API key.",
            File="notebooks/run.py",
            StartLine=3,
            EndLine=3,
            Secret=SECRET_THREE,
            Match=f'OPENAI_KEY = "{SECRET_THREE}"',
            Tags="single-tag-string",
            Entropy=5.1,
        ),
    ]


def report(findings=None):
    return findings if findings is not None else [finding()]


# --------------------------------------------------------------------------- #
# Happy path
# --------------------------------------------------------------------------- #

def test_realistic_import_three_findings():
    res = import_gitleaks(json.dumps(three_findings()))
    assert isinstance(res, ScannerImport)
    assert res.tool == "gitleaks"
    assert res.format == "gitleaks-json"
    assert len(res.issues) == 3
    for issue in res.issues:
        assert set(issue) == CANDIDATE_KEYS
        assert issue["status"] == STATUS_UNVERIFIED
        assert issue["note"] == VERIFY_NOTE
        assert issue["tool"] == "gitleaks"
        assert issue["url"] == ""                 # a source-code finding has no URL

    first = res.issues[0]
    assert "generic-api-key" in first["tool_rule_id"]
    assert first["tool_rule_id"] in first["title"]
    assert first["title"].startswith("Gitleaks reported:")
    assert first["location"] == "config/settings.py:12"
    assert "Generic API Key" in first["description"]
    assert res.meta["findings"] == 3


def test_as_import_result_has_no_requests():
    # Secret-scan findings are file locations, not captured requests.
    res = import_gitleaks(three_findings())
    assert res.requests == []
    assert res.as_import_result().requests == []


def test_accepts_parsed_object_and_bytes():
    from_obj = import_gitleaks(three_findings())
    from_bytes = import_gitleaks(json.dumps(three_findings()).encode("utf-8"))
    assert len(from_obj.issues) == len(from_bytes.issues) == 3
    assert from_obj.to_dict() == from_bytes.to_dict()


def test_location_without_line_and_non_text_file():
    no_line = import_gitleaks([finding(StartLine=0)]).issues[0]
    assert no_line["location"] == "config/settings.py"
    numeric_file = import_gitleaks([finding(File=12345)]).issues[0]
    assert numeric_file["location"] == ""         # a numeric File is not a location


# --------------------------------------------------------------------------- #
# Neutral, fixed review priority (gitleaks rates nothing)
# --------------------------------------------------------------------------- #

def test_all_findings_get_the_neutral_review_priority():
    for issue in import_gitleaks(three_findings()).issues:
        assert issue["severity"] == REVIEW_SEVERITY == "medium"
        assert issue["confidence"] == DEFAULT_CONFIDENCE
        assert issue["extra"]["review_priority"] == REVIEW_PRIORITY == "review"
        assert issue["tool_severity"] == ""


def test_entropy_carried_as_neutral_note():
    issue = import_gitleaks([finding(Entropy=4.8)]).issues[0]
    assert issue["extra"]["entropy"] == 4.8
    # A missing / non-numeric entropy simply drops out, never crashes.
    assert "entropy" not in import_gitleaks([finding(Entropy="n/a")]).issues[0]["extra"]
    assert "entropy" not in import_gitleaks([finding(Entropy=None)]).issues[0]["extra"]


def test_tags_commit_and_date_carried():
    issues = import_gitleaks(three_findings()).issues
    assert issues[0]["extra"]["tags"] == ["key", "generic"]
    assert issues[0]["extra"]["commit"].startswith("a1b2c3d4")
    assert issues[0]["extra"]["date"] == "2026-01-15T09:30:00Z"
    # A scalar Tags string is carried just the same.
    assert issues[2]["extra"]["tags"] == ["single-tag-string"]


# --------------------------------------------------------------------------- #
# CRUCIAL SAFETY: Secret / Match redaction and Author / Email as personal data
# --------------------------------------------------------------------------- #

def test_secret_and_match_are_never_emitted():
    dump = json.dumps(import_gitleaks(three_findings()).to_dict(), ensure_ascii=False)
    # Not one of the assembled secret values appears verbatim anywhere.
    for secret in (SECRET_ONE, SECRET_TWO, SECRET_THREE):
        assert secret not in dump
    # Nor the raw Match lines that embed them.
    assert 'api_key = "' + SECRET_ONE + '"' not in dump
    assert 'access_key = "' + SECRET_TWO + '"' not in dump


def test_secret_present_is_recorded_but_only_masked():
    issue = import_gitleaks([finding()]).issues[0]
    assert issue["extra"]["secret_redacted"] is True
    assert "secret-shaped match redacted" in issue["evidence"]
    assert "[redacted" in issue["evidence"]        # length-only masked preview
    assert SECRET_ONE not in issue["evidence"]


def test_author_and_email_redacted_to_presence():
    issue = import_gitleaks([finding()]).issues[0]
    assert issue["extra"]["author_present"] is True
    assert issue["extra"]["email_present"] is True
    dump = json.dumps(import_gitleaks([finding()]).to_dict(), ensure_ascii=False)
    assert AUTHOR_NAME not in dump
    assert AUTHOR_EMAIL not in dump


def test_missing_author_email_report_no_presence():
    issue = import_gitleaks([finding(Author="", Email="")]).issues[0]
    assert "author_present" not in issue["extra"]
    assert "email_present" not in issue["extra"]


# --------------------------------------------------------------------------- #
# Malformed / empty / junk input
# --------------------------------------------------------------------------- #

def test_malformed_json_raises_clean_error():
    with pytest.raises(ImportError_):
        import_gitleaks('[{"RuleID": "x"')


@pytest.mark.parametrize("payload", [
    "{}",                          # an object is not the gitleaks array
    '{"findings": []}',
    "123",                         # a scalar JSON value
    '"a string"',
    "null",
])
def test_not_gitleaks_array_raises(payload):
    with pytest.raises(ImportError_):
        import_gitleaks(payload)


@pytest.mark.parametrize("payload", [123, None, 4.5, object()])
def test_non_text_object_raises(payload):
    with pytest.raises(ImportError_):
        import_gitleaks(payload)


def test_empty_report_string_raises():
    with pytest.raises(ImportError_):
        import_gitleaks("   ")


def test_empty_array_zero_leads():
    res = import_gitleaks("[]")
    assert res.issues == []
    assert res.truncated is False
    assert res.to_dict()["counts"] == {"high": 0, "medium": 0, "low": 0, "info": 0}


def test_junk_findings_handled_not_crashed():
    res = import_gitleaks(["not-a-dict", 7, None, {"File": "x.py"}, finding()])
    # Only the one well-formed finding survives; the rest are skipped, not raised.
    assert len(res.issues) == 1
    assert res.skipped_total == 4
    reasons = {entry["reason"] for entry in res.skipped}
    assert "finding is not an object" in reasons
    assert "no RuleID" in reasons


# --------------------------------------------------------------------------- #
# Bounds
# --------------------------------------------------------------------------- #

def test_finding_count_is_bounded():
    many = [finding() for _ in range(MAX_ISSUES + 50)]
    res = import_gitleaks(many)
    assert len(res.issues) == MAX_ISSUES
    assert res.truncated is True
    assert res.to_dict()["truncated"] is True


def test_long_description_is_clipped():
    issue = import_gitleaks([finding(Description="A" * 20_000)]).issues[0]
    assert 0 < len(issue["description"]) <= 2_000


def test_long_secret_evidence_stays_bounded_and_clean():
    issue = import_gitleaks([finding(Secret="Z" * 5_000)]).issues[0]
    assert len(issue["evidence"]) <= MAX_EVIDENCE_CHARS
    assert "Z" * 5_000 not in issue["evidence"]
    assert "Z" * 50 not in issue["evidence"]        # no raw run of the secret


# --------------------------------------------------------------------------- #
# Scope (file locations cannot be scope-filtered)
# --------------------------------------------------------------------------- #

def test_scope_is_not_applied_to_code_locations():
    res = import_gitleaks(three_findings(), scope=object())
    assert len(res.issues) == 3                     # nothing dropped by scope
    assert any("scope was not applied" in w for w in res.warnings)


def test_no_scope_has_no_scope_warning():
    res = import_gitleaks(three_findings())
    assert not any("scope was not applied" in w for w in res.warnings)


# --------------------------------------------------------------------------- #
# Determinism and order
# --------------------------------------------------------------------------- #

def test_determinism():
    doc = three_findings()
    first = import_gitleaks(copy.deepcopy(doc)).to_dict()
    second = import_gitleaks(copy.deepcopy(doc)).to_dict()
    assert first == second


def test_document_order_preserved():
    forward = [i["tool_rule_id"] for i in import_gitleaks(three_findings()).issues]
    reversed_doc = import_gitleaks(list(reversed(three_findings()))).issues
    assert [i["tool_rule_id"] for i in reversed_doc] == list(reversed(forward))


# --------------------------------------------------------------------------- #
# Neutral wording
# --------------------------------------------------------------------------- #

def test_neutral_wording_in_serialized_output():
    dump = json.dumps(import_gitleaks(three_findings()).to_dict(), ensure_ascii=False).lower()
    for banned in ("vulnerable", "exploit", "verdict"):
        assert banned not in dump


def test_titles_are_neutral():
    for issue in import_gitleaks(three_findings()).issues:
        lowered = issue["title"].lower()
        assert "vulnerable" not in lowered
        assert "exploitable" not in lowered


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
