"""TruffleHog (v3) JSON / JSONL importer (:mod:`raven.importers.trufflehog`)."""
import copy
import json

import pytest

from raven.importers import ImportError_
from raven.importers import trufflehog as th
from raven.importers.scanner_reports import MAX_EVIDENCE_CHARS, MAX_ISSUES
from raven.importers.trufflehog import (
    DEFAULT_CONFIDENCE,
    EVIDENCE_NOTE,
    FORMAT_ARRAY,
    FORMAT_JSONL,
    MAX_FINDINGS,
    REVIEW_PRIORITY,
    REVIEW_SEVERITY,
    STATUS_UNVERIFIED,
    UNVERIFIED_NOTE,
    VERIFIED_NOTE,
    VERIFY_NOTE,
    ScannerImport,
    import_trufflehog,
)

MODULE_PATH = th.__file__

# Credential-shaped values are assembled from pieces so no literal is a real key.
# Each is unique so the redaction tests can search the whole dump for it.
SECRET_ONE = "AKIA" + "FAKEEXAMPLE1234567Z"
SECRET_TWO = "ghp_" + "FAKEgithubtoken0000deadbeefcafe11"
SECRET_THREE = "xoxb-" + "FAKE0000slackwebhooktoken9999"
# A RawV2 embeds the secret in a longer captured string; it must never leak either.
RAWV2_ONE = "AKIAIOSFODNN7EXAMPLE:" + SECRET_ONE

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
        "DetectorName": "AWS",
        "DetectorType": 2,
        "DecoderName": "PLAIN",
        "Verified": True,
        "Raw": SECRET_ONE,
        "RawV2": RAWV2_ONE,
        "SourceMetadata": {
            "Data": {
                "Git": {
                    "file": "config/settings.py",
                    "line": 12,
                    "commit": "a1b2c3d4e5f60718293a4b5c6d7e8f9012345678",
                    "repository": "https://github.com/acme/app.git",
                    "email": "jane.committer@example.test",
                    "timestamp": "2026-01-15 09:30:00 +0000",
                }
            }
        },
    }
    base.update(overrides)
    return base


def three_findings():
    return [
        finding(),
        finding(
            DetectorName="Github",
            DecoderName="BASE64",
            Verified=False,
            Raw=SECRET_TWO,
            RawV2=SECRET_TWO,
            SourceMetadata={"Data": {"Filesystem": {"file": "scripts/deploy.sh", "line": 7}}},
        ),
        finding(
            DetectorName="SlackWebhook",
            Verified=False,
            Raw=SECRET_THREE,
            RawV2=SECRET_THREE,
            SourceMetadata={"Data": {"Github": {
                "link": "https://github.com/acme/app/blob/main/.env#L3",
                "repository": "acme/app",
            }}},
        ),
    ]


def jsonl(findings):
    return "\n".join(json.dumps(item) for item in findings)


# --------------------------------------------------------------------------- #
# Happy path — JSON array
# --------------------------------------------------------------------------- #

def test_realistic_import_three_findings():
    res = import_trufflehog(json.dumps(three_findings()))
    assert isinstance(res, ScannerImport)
    assert res.tool == "trufflehog"
    assert res.format == FORMAT_ARRAY
    assert len(res.issues) == 3
    for issue in res.issues:
        assert set(issue) == CANDIDATE_KEYS
        assert issue["status"] == STATUS_UNVERIFIED
        assert issue["note"] == VERIFY_NOTE
        assert issue["tool"] == "trufflehog"
        assert issue["url"] == ""                 # a secret-scan finding has no scoped URL

    first, second, third = res.issues
    assert "AWS" in first["tool_rule_id"]
    assert first["tool_rule_id"] in first["title"]
    assert first["title"].startswith("TruffleHog reported:")
    assert first["location"] == "config/settings.py:12"
    assert second["location"] == "scripts/deploy.sh:7"
    assert third["location"].startswith("https://github.com/acme/app")
    assert res.meta["findings"] == 3


def test_detector_decoder_and_source_carried():
    issues = import_trufflehog(three_findings()).issues
    assert issues[0]["extra"]["decoder"] == "PLAIN"
    assert issues[1]["extra"]["decoder"] == "BASE64"
    assert issues[0]["extra"]["source_type"] == "Git"
    assert issues[1]["extra"]["source_type"] == "Filesystem"
    assert issues[2]["extra"]["source_type"] == "Github"
    assert issues[0]["extra"]["commit"].startswith("a1b2c3d4")
    assert issues[0]["extra"]["repository"].startswith("https://github.com/acme/app")


def test_as_import_result_has_no_requests():
    # Secret-scan findings are source locations, not captured requests.
    res = import_trufflehog(three_findings())
    assert res.requests == []
    assert res.as_import_result().requests == []


def test_accepts_parsed_object_and_bytes():
    from_obj = import_trufflehog(three_findings())
    from_bytes = import_trufflehog(json.dumps(three_findings()).encode("utf-8"))
    assert len(from_obj.issues) == len(from_bytes.issues) == 3
    assert from_obj.to_dict() == from_bytes.to_dict()


def test_single_parsed_object_is_one_finding():
    res = import_trufflehog(finding())
    assert len(res.issues) == 1
    assert res.format == FORMAT_ARRAY


def test_location_without_line_and_url_only():
    no_line = import_trufflehog([finding(SourceMetadata={"Data": {"Git": {
        "file": "a/b.py", "line": 0, "repository": "r"}}})]).issues[0]
    assert no_line["location"] == "a/b.py"
    url_only = import_trufflehog([finding(SourceMetadata={"Data": {"Github": {
        "link": "https://example.test/x/y"}}})]).issues[0]
    assert url_only["location"] == "https://example.test/x/y"
    none = import_trufflehog([finding(SourceMetadata={})]).issues[0]
    assert none["location"] == ""


# --------------------------------------------------------------------------- #
# JSONL variant (one JSON object per line)
# --------------------------------------------------------------------------- #

def test_jsonl_variant_same_leads():
    res = import_trufflehog(jsonl(three_findings()))
    assert res.format == FORMAT_JSONL
    assert len(res.issues) == 3
    assert [i["tool_rule_id"] for i in res.issues] == ["AWS", "Github", "SlackWebhook"]


def test_jsonl_blank_lines_skipped():
    text = "\n\n" + jsonl(three_findings()) + "\n   \n"
    res = import_trufflehog(text)
    assert res.format == FORMAT_JSONL
    assert len(res.issues) == 3


def test_jsonl_matches_array_leads():
    as_array = import_trufflehog(json.dumps(three_findings()))
    as_jsonl = import_trufflehog(jsonl(three_findings()))
    # Same leads; only the recorded source format differs.
    for a, b in zip(as_array.issues, as_jsonl.issues):
        assert a["location"] == b["location"]
        assert a["tool_rule_id"] == b["tool_rule_id"]
        assert a["evidence"] == b["evidence"]


def test_jsonl_malformed_line_raises():
    with pytest.raises(ImportError_):
        import_trufflehog(json.dumps(finding()) + "\n{not valid json")


# --------------------------------------------------------------------------- #
# Neutral, fixed review priority (TruffleHog's own rating is not a verdict)
# --------------------------------------------------------------------------- #

def test_all_findings_get_the_neutral_review_priority():
    for issue in import_trufflehog(three_findings()).issues:
        assert issue["severity"] == REVIEW_SEVERITY == "medium"
        assert issue["confidence"] == DEFAULT_CONFIDENCE
        assert issue["extra"]["review_priority"] == REVIEW_PRIORITY == "review"
        assert issue["tool_severity"] == ""


def test_verified_true_and_false_handling():
    verified = import_trufflehog([finding(Verified=True)]).issues[0]
    assert verified["extra"]["verified"] is True
    assert verified["extra"]["detector_verified_note"] == VERIFIED_NOTE == "detector reported this as verified"

    unverified = import_trufflehog([finding(Verified=False)]).issues[0]
    assert unverified["extra"]["verified"] is False
    assert unverified["extra"]["detector_verified_note"] == UNVERIFIED_NOTE == "unverified by detector"
    # Verified stays a neutral note, never a bump in review priority.
    assert unverified["severity"] == verified["severity"] == REVIEW_SEVERITY


def test_missing_verified_flag_has_no_note():
    issue = import_trufflehog([finding(Verified=None)]).issues[0]
    assert "verified" not in issue["extra"]
    assert "detector_verified_note" not in issue["extra"]


# --------------------------------------------------------------------------- #
# CRUCIAL SAFETY: Raw / RawV2 are the captured secret and are NEVER emitted
# --------------------------------------------------------------------------- #

def test_raw_and_rawv2_are_never_emitted():
    dump = json.dumps(import_trufflehog(three_findings()).to_dict(), ensure_ascii=False)
    # Not one assembled secret value appears verbatim anywhere in the dump.
    for secret in (SECRET_ONE, SECRET_TWO, SECRET_THREE):
        assert secret not in dump
    # Nor the fuller RawV2 string that embeds the first secret.
    assert RAWV2_ONE not in dump


def test_secret_present_is_recorded_but_only_masked():
    issue = import_trufflehog([finding()]).issues[0]
    assert issue["extra"]["secret_redacted"] is True
    assert EVIDENCE_NOTE in issue["evidence"]
    assert "[redacted" in issue["evidence"]        # length-only masked preview
    assert SECRET_ONE not in issue["evidence"]
    assert RAWV2_ONE not in issue["evidence"]


def test_no_secret_leaves_a_plain_note():
    issue = import_trufflehog([finding(Raw="", RawV2="")]).issues[0]
    assert issue["evidence"] == EVIDENCE_NOTE
    assert issue["extra"]["secret_redacted"] is True


# --------------------------------------------------------------------------- #
# Malformed / empty / junk input
# --------------------------------------------------------------------------- #

def test_malformed_json_array_raises_clean_error():
    with pytest.raises(ImportError_):
        import_trufflehog('[{"DetectorName": "x"')


@pytest.mark.parametrize("payload", [
    "123",                          # a scalar JSON value
    '"a string"',
    "null",
    "true",
])
def test_non_object_json_raises(payload):
    with pytest.raises(ImportError_):
        import_trufflehog(payload)


@pytest.mark.parametrize("payload", [123, None, 4.5, object()])
def test_non_text_object_raises(payload):
    with pytest.raises(ImportError_):
        import_trufflehog(payload)


def test_empty_report_string_raises():
    with pytest.raises(ImportError_):
        import_trufflehog("   ")


def test_empty_array_zero_leads():
    res = import_trufflehog("[]")
    assert res.issues == []
    assert res.truncated is False
    assert res.to_dict()["counts"] == {"high": 0, "medium": 0, "low": 0, "info": 0}


def test_junk_findings_handled_not_crashed():
    res = import_trufflehog([123, None, "x", {"SourceMetadata": {}}, finding()])
    # Only the one well-formed finding survives; the rest are skipped, not raised.
    assert len(res.issues) == 1
    assert res.skipped_total == 4
    reasons = {entry["reason"] for entry in res.skipped}
    assert "finding is not an object" in reasons
    assert "no DetectorName" in reasons


# --------------------------------------------------------------------------- #
# Bounds
# --------------------------------------------------------------------------- #

def test_finding_count_is_bounded():
    many = [finding() for _ in range(MAX_ISSUES + 50)]
    res = import_trufflehog(many)
    assert len(res.issues) == MAX_ISSUES
    assert res.truncated is True
    assert res.to_dict()["truncated"] is True


def test_long_secret_evidence_stays_bounded_and_clean():
    big = "Z" * 5_000
    issue = import_trufflehog([finding(Raw=big, RawV2=big)]).issues[0]
    assert len(issue["evidence"]) <= MAX_EVIDENCE_CHARS
    assert "Z" * 5_000 not in issue["evidence"]
    assert "Z" * 50 not in issue["evidence"]        # no raw run of the secret


def test_long_description_is_clipped():
    issue = import_trufflehog([finding(DetectorDescription="A" * 20_000)]).issues[0]
    assert 0 < len(issue["description"]) <= 2_000


# --------------------------------------------------------------------------- #
# Scope (source locations cannot be scope-filtered)
# --------------------------------------------------------------------------- #

def test_scope_is_not_applied_to_source_locations():
    res = import_trufflehog(three_findings(), scope=object())
    assert len(res.issues) == 3                     # nothing dropped by scope
    assert any("scope was not applied" in w for w in res.warnings)


def test_no_scope_has_no_scope_warning():
    res = import_trufflehog(three_findings())
    assert not any("scope was not applied" in w for w in res.warnings)


# --------------------------------------------------------------------------- #
# Determinism and order
# --------------------------------------------------------------------------- #

def test_determinism():
    doc = three_findings()
    first = import_trufflehog(copy.deepcopy(doc)).to_dict()
    second = import_trufflehog(copy.deepcopy(doc)).to_dict()
    assert first == second


def test_document_order_preserved():
    forward = [i["tool_rule_id"] for i in import_trufflehog(three_findings()).issues]
    reversed_doc = import_trufflehog(list(reversed(three_findings()))).issues
    assert [i["tool_rule_id"] for i in reversed_doc] == list(reversed(forward))


# --------------------------------------------------------------------------- #
# Neutral wording
# --------------------------------------------------------------------------- #

def test_neutral_wording_in_serialized_output():
    dump = json.dumps(import_trufflehog(three_findings()).to_dict(), ensure_ascii=False).lower()
    for banned in ("vulnerable", "exploit", "verdict"):
        assert banned not in dump


def test_titles_are_neutral():
    for issue in import_trufflehog(three_findings()).issues:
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
