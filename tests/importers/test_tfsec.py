"""Tests for the offline tfsec JSON importer (:mod:`raven.importers.tfsec`).

Every sample report is built inline. No crafted attack string is used anywhere;
the sample free text is deliberately neutral so the serialized output can be
asserted free of attack/verdict wording.
"""
from __future__ import annotations

import json
import pathlib

import pytest

from raven.importers.base import ImportError_
from raven.importers import tfsec as mod
from raven.importers.tfsec import DEFAULT_CONFIDENCE, import_tfsec


# --------------------------------------------------------------------------- #
# Sample reports (built inline, neutral wording only)
# --------------------------------------------------------------------------- #

def _result(rule_id, description, severity, start=2, resource="aws_s3_bucket.data",
            filename="/main.tf", links=None, resolution="Set the attribute in the resource block."):
    return {
        "rule_id": rule_id,
        "long_id": f"aws-s3-{rule_id}",
        "rule_description": description,
        "rule_provider": "aws",
        "severity": severity,
        "location": {"filename": filename, "start_line": start, "end_line": start + 3},
        "resource": resource,
        "links": links if links is not None else [f"https://docs.example.test/{rule_id}"],
        "resolution": resolution,
    }


def _report() -> dict:
    """A report with two results at different severities."""
    return {
        "results": [
            _result("enable-bucket-logging",
                    "S3 Bucket does not have logging enabled.", "LOW", start=2),
            _result("enable-bucket-encryption",
                    "S3 Bucket does not have server-side encryption enabled.", "HIGH", start=8),
        ],
    }


def _leads(obj, **kw):
    """Import from a JSON string (exercises the stdlib json path) and return leads."""
    text = obj if isinstance(obj, str) else json.dumps(obj)
    return import_tfsec(text, **kw).issues


def _by_rule(leads, rule_id):
    return next(lead for lead in leads if lead["tool_rule_id"] == rule_id)


# --------------------------------------------------------------------------- #
# Happy path
# --------------------------------------------------------------------------- #

def test_results_become_leads():
    leads = _leads(_report())
    assert len(leads) == 2
    assert {lead["tool_rule_id"] for lead in leads} == {
        "enable-bucket-logging", "enable-bucket-encryption"
    }
    for lead in leads:
        assert lead["tool"] == "tfsec"
        assert lead["status"] == "unverified"
        assert lead["confidence"] == DEFAULT_CONFIDENCE
        assert lead["title"].startswith("tfsec reported")


def test_lead_has_rule_id_filename_line_resource_and_links():
    lead = _by_rule(_leads(_report()), "enable-bucket-logging")
    assert lead["tool_rule_id"] == "enable-bucket-logging"
    # filename:start_line (resource); the line is location.start_line.
    assert lead["location"] == "/main.tf:2 (aws_s3_bucket.data)"
    assert "S3 Bucket does not have logging enabled" in lead["title"]
    assert "https://docs.example.test/enable-bucket-logging" in lead["references"]
    assert lead["extra"]["rule_provider"] == "aws"
    assert lead["extra"]["long_id"] == "aws-s3-enable-bucket-logging"
    assert lead["extra"]["resource"] == "aws_s3_bucket.data"
    assert lead["extra"]["file_path"] == "/main.tf"


def test_resolution_is_carried_as_neutral_note():
    lead = _by_rule(_leads(_report()), "enable-bucket-logging")
    assert lead["solution"] == "Set the attribute in the resource block."


def test_multiple_links_are_all_kept():
    report = {"results": [_result(
        "r", "a reported config check", "MEDIUM",
        links=["https://docs.example.test/a", "https://docs.example.test/b"],
    )]}
    assert _leads(report)[0]["references"] == [
        "https://docs.example.test/a", "https://docs.example.test/b",
    ]


# --------------------------------------------------------------------------- #
# Severity mapping (present vs missing)
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize(
    "value,expected",
    [
        ("CRITICAL", "high"),
        ("HIGH", "high"),
        ("MEDIUM", "medium"),
        ("LOW", "low"),
        ("INFO", "info"),
        (None, "info"),          # severity missing -> info
        ("", "info"),
        ("totally-made-up", "info"),
    ],
)
def test_severity_mapping(value, expected):
    report = {"results": [_result("r", "a reported config check", value)]}
    lead = _leads(report)[0]
    assert lead["severity"] == expected
    # A recognised value is carried verbatim in tool_severity; else empty.
    if value in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
        assert lead["tool_severity"] == value
    else:
        assert lead["tool_severity"] == ""


def test_severity_mapping_across_report():
    leads = _leads(_report())
    assert _by_rule(leads, "enable-bucket-logging")["severity"] == "low"
    assert _by_rule(leads, "enable-bucket-encryption")["severity"] == "high"


def test_missing_severity_lead_is_info():
    report = {"results": [{
        "rule_id": "r",
        "rule_description": "a reported config check",
        "location": {"filename": "/x.tf", "start_line": 1},
        "resource": "aws_x.y",
    }]}
    lead = _leads(report)[0]
    assert lead["severity"] == "info"
    assert lead["tool_severity"] == ""
    assert lead["location"] == "/x.tf:1 (aws_x.y)"


# --------------------------------------------------------------------------- #
# Empty / clean input -> zero leads
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("payload", [
    '{"results": []}',
    '{"results": null}',          # tfsec writes null when there are no results
])
def test_empty_yields_zero_leads(payload):
    result = import_tfsec(payload)
    assert result.issues == []
    assert result.counts == {"high": 0, "medium": 0, "low": 0, "info": 0}


def test_empty_results_meta():
    result = import_tfsec('{"results": []}')
    assert result.meta["results"] == 0


# --------------------------------------------------------------------------- #
# Malformed / non-tfsec input -> clean error, never a crash
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("payload", [
    "{not json",
    "",
    "   ",
    "123",
    '"a string"',
    "true",
    "null",
    "[]",                         # a bare list is not tfsec output
    '{"foo": "bar"}',             # dict without results
    '{"results": "nope"}',        # results present but not an array
    '{"results": 42}',
])
def test_malformed_or_non_tfsec_raises_import_error(payload):
    with pytest.raises(ImportError_):
        import_tfsec(payload)


def test_bad_argument_type_raises():
    with pytest.raises(ImportError_):
        import_tfsec(12345)               # not str/bytes/dict/list


# --------------------------------------------------------------------------- #
# Junk / non-dict records -> skipped, not raised
# --------------------------------------------------------------------------- #

def test_junk_records_are_skipped_not_raised():
    report = {"results": [
        1, "x", None,
        _result("r7", "a reported config check", "MEDIUM"),
    ]}
    result = import_tfsec(json.dumps(report))
    assert len(result.issues) == 1
    assert result.skip_counts["result is not an object"] == 3


def test_result_without_id_or_description_is_skipped():
    report = {"results": [{"location": {"filename": "/m.tf"}, "severity": "HIGH"}]}
    result = import_tfsec(json.dumps(report))
    assert result.issues == []
    assert result.skip_counts["no rule_id or rule_description"] == 1


def test_missing_location_object_is_tolerated():
    report = {"results": [{
        "rule_id": "r", "rule_description": "a reported config check",
        "resource": "aws_x.y", "severity": "LOW",
    }]}
    lead = _leads(report)[0]
    # No filename and no line: location falls back to the resource alone.
    assert lead["location"] == "aws_x.y"


# --------------------------------------------------------------------------- #
# Bounding
# --------------------------------------------------------------------------- #

def test_oversized_fields_are_bounded():
    report = {"results": [{
        "rule_id": "C" * 5000,
        "rule_description": "N" * 100_000,
        "location": {"filename": "/" + "p" * 5000, "start_line": 3},
        "resource": "r" * 5000,
        "resolution": "S" * 100_000,
        "links": ["https://docs.example.test/x"],
        "severity": "HIGH",
    }]}
    lead = import_tfsec(json.dumps(report)).issues[0]
    assert len(lead["title"]) < 1000
    assert len(lead["location"]) <= 501
    assert len(lead["tool_rule_id"]) <= 100
    assert len(lead["solution"]) <= 1001


def test_too_many_links_are_bounded():
    links = [f"https://docs.example.test/l{i}" for i in range(500)]
    report = {"results": [_result("r", "a reported config check", "LOW", links=links)]}
    lead = _leads(report)[0]
    # _refs caps references; the list input is bounded by MAX_LINKS first.
    assert len(lead["references"]) <= 20


def test_result_cap_marks_truncated(monkeypatch):
    monkeypatch.setattr(mod, "MAX_RESULTS", 3)
    report = {"results": [
        _result(f"r{i}", "a reported config check", "LOW") for i in range(10)
    ]}
    result = import_tfsec(json.dumps(report))
    assert result.truncated is True
    assert len(result.issues) == 3
    assert any("result limit" in w for w in result.warnings)


# --------------------------------------------------------------------------- #
# Scope is not applied to file/resource locations
# --------------------------------------------------------------------------- #

class _Scope:
    def allows_url(self, url):
        return True

    def allows_host(self, host):
        return True


def test_scope_kept_but_warned():
    result = import_tfsec(json.dumps(_report()), scope=_Scope())
    assert len(result.issues) == 2
    assert any("code or package locations" in w for w in result.warnings)


# --------------------------------------------------------------------------- #
# Determinism
# --------------------------------------------------------------------------- #

def test_deterministic():
    text = json.dumps(_report())
    assert import_tfsec(text).to_dict() == import_tfsec(text).to_dict()


def test_order_independent_link_dedup():
    # A link repeated within one result must not duplicate in references.
    report = {"results": [_result(
        "r", "a reported config check", "LOW",
        links=["https://docs.example.test/g", "https://docs.example.test/g"],
    )]}
    assert _leads(report)[0]["references"] == ["https://docs.example.test/g"]


# --------------------------------------------------------------------------- #
# Credential-shaped values are redacted
# --------------------------------------------------------------------------- #

def test_credential_shaped_value_is_redacted():
    secret = "ghp_" + "A" * 36
    report = {"results": [_result(
        "r", "a reported config check", "LOW",
        resolution=f"Do not hardcode token={secret} in the resource.",
    )]}
    dump = json.dumps(import_tfsec(json.dumps(report)).to_dict())
    assert secret not in dump


# --------------------------------------------------------------------------- #
# Neutral wording (added/structural text and the full serialized dump)
# --------------------------------------------------------------------------- #

_BANNED = ("vulnerable", "exploit", "verdict")


def test_neutral_added_wording():
    for lead in _leads(_report()):
        for field in ("title", "solution", "status", "note"):
            text = str(lead[field]).lower()
            for banned in _BANNED:
                assert banned not in text


def test_serialized_dump_is_neutral():
    dump = json.dumps(import_tfsec(json.dumps(_report())).to_dict()).lower()
    for banned in _BANNED:
        assert banned not in dump
    assert "not a finding" in dump          # the verify note travels with the output


# --------------------------------------------------------------------------- #
# Offline / purity: no banned imports or I/O in the module source
# --------------------------------------------------------------------------- #

def test_no_banned_imports_or_io():
    src = pathlib.Path(mod.__file__).read_text(encoding="utf-8")
    banned = [
        "subprocess", "urllib", "socket", "requests", "httpx", "pickle",
        "eval(", "exec(", "compile(", "os.system", "os.popen", "open(",
        " open ", "xml.", "pyyaml", "yaml",
    ]
    for token in banned:
        assert token not in src, f"banned token present in module: {token!r}"
    # The module may only reach for stdlib json plus the two allowed raven modules.
    assert "import json" in src
    assert "from .base import" in src
    assert "from .scanner_reports import" in src
