"""Tests for the offline Checkov JSON importer (:mod:`raven.importers.checkov`).

Every sample report is built inline. No crafted attack string is used anywhere;
the sample free text is deliberately neutral so the serialized output can be
asserted free of attack/verdict wording.
"""
from __future__ import annotations

import json
import pathlib

import pytest

from raven.importers.base import ImportError_
from raven.importers import checkov as mod
from raven.importers.checkov import DEFAULT_CONFIDENCE, import_checkov


# --------------------------------------------------------------------------- #
# Sample reports (built inline, neutral wording only)
# --------------------------------------------------------------------------- #

def _terraform() -> dict:
    return {
        "check_type": "terraform",
        "results": {
            "passed_checks": [
                {
                    "check_id": "CKV_AWS_21",
                    "check_name": "Ensure all data stored in the bucket is versioned",
                    "file_path": "/main.tf",
                    "file_line_range": [1, 3],
                    "resource": "aws_s3_bucket.data",
                    "severity": "LOW",
                },
            ],
            "failed_checks": [
                {
                    "check_id": "CKV_AWS_18",
                    "bc_check_id": "BC_AWS_S3_13",
                    "check_name": "Ensure the S3 bucket has access logging enabled",
                    "file_path": "/main.tf",
                    "file_line_range": [1, 7],
                    "resource": "aws_s3_bucket.data",
                    "guideline": "https://docs.example.test/ckv-aws-18",
                    "severity": "LOW",
                },
                {
                    "check_id": "CKV_AWS_19",
                    "bc_check_id": "BC_AWS_S3_14",
                    "check_name": "Ensure the S3 bucket has server-side encryption enabled",
                    "file_path": "/main.tf",
                    "file_line_range": [1, 7],
                    "resource": "aws_s3_bucket.data",
                    "guideline": "https://docs.example.test/ckv-aws-19",
                    "severity": "HIGH",
                },
            ],
        },
    }


def _dockerfile() -> dict:
    return {
        "check_type": "dockerfile",
        "results": {
            "passed_checks": [],
            "failed_checks": [
                {
                    "check_id": "CKV_DOCKER_3",
                    "check_name": "Ensure that a user for the container has been created",
                    "file_path": "/Dockerfile",
                    "file_line_range": [1, 5],
                    "resource": "/Dockerfile.",
                    "guideline": "https://docs.example.test/ckv-docker-3",
                    # Checkov frequently leaves severity unset.
                    "severity": None,
                },
            ],
        },
    }


def _report() -> dict:
    """A single-framework (object) report with two failed checks and a passed one."""
    return _terraform()


def _leads(obj, **kw):
    """Import from a JSON string (exercises the stdlib json path) and return leads."""
    text = obj if isinstance(obj, str) else json.dumps(obj)
    return import_checkov(text, **kw).issues


def _by_rule(leads, rule_id):
    return next(lead for lead in leads if lead["tool_rule_id"] == rule_id)


# --------------------------------------------------------------------------- #
# Happy path
# --------------------------------------------------------------------------- #

def test_failed_checks_become_leads():
    leads = _leads(_report())
    assert len(leads) == 2
    assert {lead["tool_rule_id"] for lead in leads} == {"CKV_AWS_18", "CKV_AWS_19"}
    for lead in leads:
        assert lead["tool"] == "checkov"
        assert lead["status"] == "unverified"
        assert lead["confidence"] == DEFAULT_CONFIDENCE
        assert lead["title"].startswith("Checkov reported")


def test_lead_has_check_id_file_line_resource_and_guideline():
    lead = _by_rule(_leads(_report()), "CKV_AWS_18")
    assert lead["tool_rule_id"] == "CKV_AWS_18"
    # file_path:line (resource); the line is the first of file_line_range.
    assert lead["location"] == "/main.tf:1 (aws_s3_bucket.data)"
    assert "Ensure the S3 bucket has access logging enabled" in lead["title"]
    assert "https://docs.example.test/ckv-aws-18" in lead["references"]
    assert lead["extra"]["check_type"] == "terraform"
    assert lead["extra"]["resource"] == "aws_s3_bucket.data"
    assert lead["extra"]["file_path"] == "/main.tf"
    assert lead["extra"]["bc_check_id"] == "BC_AWS_S3_13"


def test_passed_checks_are_ignored():
    result = import_checkov(json.dumps(_report()))
    assert len(result.issues) == 2                       # only failed_checks
    assert result.meta["passed_checks"] == 1
    assert result.meta["failed_checks"] == 2
    # The passed check's rule id never appears among the leads.
    assert "CKV_AWS_21" not in {lead["tool_rule_id"] for lead in result.issues}


# --------------------------------------------------------------------------- #
# Severity mapping (present vs null/missing)
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize(
    "value,expected",
    [
        ("CRITICAL", "high"),
        ("HIGH", "high"),
        ("MEDIUM", "medium"),
        ("LOW", "low"),
        ("INFO", "info"),
        (None, "info"),          # severity null -> info
        ("", "info"),
        ("totally-made-up", "info"),
    ],
)
def test_severity_mapping(value, expected):
    report = {
        "check_type": "terraform",
        "results": {"failed_checks": [{
            "check_id": "CKV_AWS_1",
            "check_name": "a reported policy check",
            "file_path": "/m.tf",
            "file_line_range": [2, 4],
            "resource": "aws_x.y",
            "severity": value,
        }]},
    }
    lead = _leads(report)[0]
    assert lead["severity"] == expected
    # A present value is carried verbatim in tool_severity; a missing one is empty.
    if value in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
        assert lead["tool_severity"] == value
    else:
        assert lead["tool_severity"] == ""


def test_severity_mapping_across_report():
    leads = _leads(_report())
    assert _by_rule(leads, "CKV_AWS_18")["severity"] == "low"
    assert _by_rule(leads, "CKV_AWS_19")["severity"] == "high"


def test_null_severity_lead_is_info():
    lead = _leads(_dockerfile())[0]
    assert lead["severity"] == "info"
    assert lead["tool_severity"] == ""
    assert lead["location"] == "/Dockerfile:1 (/Dockerfile.)"


# --------------------------------------------------------------------------- #
# Top-level shape variants: object vs array of frameworks
# --------------------------------------------------------------------------- #

def test_array_of_frameworks_variant():
    leads = _leads([_terraform(), _dockerfile()])
    assert len(leads) == 3
    assert {lead["tool_rule_id"] for lead in leads} == {
        "CKV_AWS_18", "CKV_AWS_19", "CKV_DOCKER_3"
    }


def test_single_item_array_matches_object():
    obj_dump = import_checkov(json.dumps(_terraform())).to_dict()["issues"]
    list_dump = import_checkov(json.dumps([_terraform()])).to_dict()["issues"]
    assert obj_dump == list_dump


# --------------------------------------------------------------------------- #
# Empty / clean input -> zero leads
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("payload", [
    '{"check_type": "terraform", "results": {"failed_checks": []}}',
    '{"check_type": "terraform", "results": {"failed_checks": [], "passed_checks": []}}',
    '{"check_type": "terraform", "results": {}}',
    "[]",
])
def test_empty_yields_zero_leads(payload):
    result = import_checkov(payload)
    assert result.issues == []
    assert result.counts == {"high": 0, "medium": 0, "low": 0, "info": 0}


def test_only_passed_checks_yields_zero_leads():
    report = {
        "check_type": "terraform",
        "results": {"passed_checks": [
            {"check_id": "CKV_AWS_21", "check_name": "x", "file_path": "/m.tf"},
        ], "failed_checks": []},
    }
    result = import_checkov(json.dumps(report))
    assert result.issues == []
    assert result.meta["passed_checks"] == 1


# --------------------------------------------------------------------------- #
# Malformed / non-Checkov input -> clean error, never a crash
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("payload", [
    "{not json",
    "",
    "   ",
    "123",
    '"a string"',
    "true",
    "null",
    '{"foo": "bar"}',          # dict without results/check_type
    '[{"foo": "bar"}]',        # list of non-Checkov dicts
])
def test_malformed_or_non_checkov_raises_import_error(payload):
    with pytest.raises(ImportError_):
        import_checkov(payload)


def test_bad_argument_type_raises():
    with pytest.raises(ImportError_):
        import_checkov(12345)              # not str/bytes/dict/list


# --------------------------------------------------------------------------- #
# Junk / non-dict records -> skipped, not raised
# --------------------------------------------------------------------------- #

def test_junk_records_are_skipped_not_raised():
    report = {
        "check_type": "terraform",
        "results": {"failed_checks": [
            1, "x", None,
            {
                "check_id": "CKV_AWS_7",
                "check_name": "a reported policy check",
                "file_path": "/m.tf",
                "file_line_range": [9, 11],
                "resource": "aws_x.y",
                "severity": "MEDIUM",
            },
        ]},
    }
    result = import_checkov(json.dumps(report))
    assert len(result.issues) == 1
    assert result.skip_counts["failed check is not an object"] == 3


def test_check_without_id_or_name_is_skipped():
    report = {
        "check_type": "terraform",
        "results": {"failed_checks": [{"file_path": "/m.tf", "severity": "HIGH"}]},
    }
    result = import_checkov(json.dumps(report))
    assert result.issues == []
    assert result.skip_counts["no check_id or check_name"] == 1


def test_non_dict_framework_in_list_is_skipped():
    leads = import_checkov(json.dumps([_terraform(), 42, "nope"]))
    assert len(leads.issues) == 2
    assert leads.skip_counts["framework entry is not an object"] == 2


# --------------------------------------------------------------------------- #
# Bounding
# --------------------------------------------------------------------------- #

def test_oversized_fields_are_bounded():
    report = {
        "check_type": "terraform",
        "results": {"failed_checks": [{
            "check_id": "C" * 5000,
            "check_name": "N" * 100_000,
            "file_path": "/" + "p" * 5000,
            "file_line_range": [3, 5],
            "resource": "r" * 5000,
            "severity": "HIGH",
        }]},
    }
    lead = import_checkov(json.dumps(report)).issues[0]
    assert len(lead["title"]) < 1000
    assert len(lead["location"]) <= 501
    assert len(lead["tool_rule_id"]) <= 100


def test_framework_cap_marks_truncated(monkeypatch):
    monkeypatch.setattr(mod, "MAX_FRAMEWORKS", 3)
    frameworks = [
        {"check_type": f"fw{i}", "results": {"failed_checks": [{
            "check_id": f"CKV_X_{i}", "check_name": "a reported policy check",
            "file_path": "/m.tf", "file_line_range": [1, 2], "resource": "x.y",
            "severity": "LOW",
        }]}}
        for i in range(10)
    ]
    result = import_checkov(json.dumps(frameworks))
    assert result.truncated is True
    assert len(result.issues) == 3
    assert any("framework limit" in w for w in result.warnings)


# --------------------------------------------------------------------------- #
# Scope is not applied to file/resource locations
# --------------------------------------------------------------------------- #

class _Scope:
    def allows_url(self, url):
        return True

    def allows_host(self, host):
        return True


def test_scope_kept_but_warned():
    result = import_checkov(json.dumps(_report()), scope=_Scope())
    assert len(result.issues) == 2
    assert any("code or package locations" in w for w in result.warnings)


# --------------------------------------------------------------------------- #
# Determinism
# --------------------------------------------------------------------------- #

def test_deterministic():
    text = json.dumps(_report())
    assert import_checkov(text).to_dict() == import_checkov(text).to_dict()


def test_order_independent_guideline_dedup():
    # A guideline URL repeated across checks must not change a lead's references.
    report = {
        "check_type": "terraform",
        "results": {"failed_checks": [{
            "check_id": "CKV_AWS_5",
            "check_name": "a reported policy check",
            "file_path": "/m.tf",
            "file_line_range": [1, 2],
            "resource": "aws_x.y",
            "guideline": "https://docs.example.test/g https://docs.example.test/g",
            "severity": "LOW",
        }]},
    }
    assert _leads(report)[0]["references"] == ["https://docs.example.test/g"]


# --------------------------------------------------------------------------- #
# Neutral wording (added/structural text and the full serialized dump)
# --------------------------------------------------------------------------- #

_BANNED = ("vulnerable", "exploit", "verdict")


def test_neutral_added_wording():
    for lead in _leads([_terraform(), _dockerfile()]):
        for field in ("title", "solution", "status", "note"):
            text = str(lead[field]).lower()
            for banned in _BANNED:
                assert banned not in text


def test_serialized_dump_is_neutral():
    dump = json.dumps(import_checkov(json.dumps(_terraform())).to_dict()).lower()
    for banned in _BANNED:
        assert banned not in dump
    assert "not a finding" in dump          # the verify note travels with the output


# --------------------------------------------------------------------------- #
# Offline / banned-imports guarantee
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
