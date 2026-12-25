"""Tests for the offline Snyk JSON importer (:mod:`raven.importers.snyk`).

Every sample report is built inline. No crafted attack string is used anywhere;
the sample free text is deliberately neutral so the serialized output can be
asserted free of attack/verdict wording. Snyk uses ``vulnerabilities`` as a
field name, so neutrality is asserted over the added/structural text and the
clipped echoed values, never over the raw input field names.
"""
from __future__ import annotations

import json
import pathlib

import pytest

from raven.importers.base import ImportError_
from raven.importers import snyk as mod
from raven.importers.snyk import DEFAULT_CONFIDENCE, import_snyk


# --------------------------------------------------------------------------- #
# Sample reports (built inline, neutral wording only)
# --------------------------------------------------------------------------- #

def _report() -> dict:
    return {
        "projectName": "my-app",
        "packageManager": "npm",
        "uniqueCount": 3,
        "vulnerabilities": [
            {
                "id": "SNYK-JS-LODASH-1040724",
                "title": "Prototype pollution in lodash",
                "severity": "high",
                "packageName": "lodash",
                "version": "4.17.11",
                "from": ["my-app@1.0.0", "express@4.17.1", "lodash@4.17.11"],
                "identifiers": {
                    "CVE": ["CVE-2020-8203"],
                    "CWE": ["CWE-400"],
                },
                "fixedIn": ["4.17.12"],
                "references": [
                    {"url": "https://example.test/advisory/lodash", "title": "advisory"},
                    "https://example.test/commit/abc",
                ],
            },
            {
                "id": "SNYK-JS-MINIMIST-559764",
                "title": "Argument injection in minimist",
                "severity": "medium",
                "packageName": "minimist",
                "version": "1.2.0",
                "from": ["my-app@1.0.0", "minimist@1.2.0"],
                "identifiers": {
                    "CVE": ["CVE-2020-7598"],
                    "CWE": ["CWE-88"],
                },
                "fixedIn": ["1.2.3", "0.2.1"],
            },
            {
                "id": "SNYK-JS-ACORN-559469",
                "title": "Regular-expression handling issue in acorn",
                "severity": "low",
                "packageName": "acorn",
                "version": "5.7.3",
                "from": ["my-app@1.0.0", "acorn@5.7.3"],
                "identifiers": {"CWE": ["CWE-697"]},
                "fixedIn": [],
            },
        ],
    }


def _leads(obj, **kw):
    """Import from a JSON string (exercises the stdlib json path) and return leads."""
    text = obj if isinstance(obj, str) else json.dumps(obj)
    return import_snyk(text, **kw).issues


def _by_rule(leads, rule_id):
    return next(lead for lead in leads if lead["tool_rule_id"] == rule_id)


# --------------------------------------------------------------------------- #
# Happy path
# --------------------------------------------------------------------------- #

def test_vulnerabilities_become_leads():
    leads = _leads(_report())
    assert len(leads) == 3
    rules = {lead["tool_rule_id"] for lead in leads}
    assert rules == {
        "SNYK-JS-LODASH-1040724",
        "SNYK-JS-MINIMIST-559764",
        "SNYK-JS-ACORN-559469",
    }
    for lead in leads:
        assert lead["tool"] == "snyk"
        assert lead["status"] == "unverified"
        assert lead["confidence"] == DEFAULT_CONFIDENCE
        assert lead["title"].startswith("Snyk reported")


def test_location_has_package_version_and_dep_path():
    lead = _by_rule(_leads(_report()), "SNYK-JS-LODASH-1040724")
    assert lead["location"].startswith("lodash@4.17.11")
    assert "my-app@1.0.0 > express@4.17.1 > lodash@4.17.11" in lead["location"]
    assert lead["extra"]["package_name"] == "lodash"
    assert lead["extra"]["version"] == "4.17.11"
    assert lead["extra"]["kind"] == "dependency"
    assert lead["extra"]["from"] == ["my-app@1.0.0", "express@4.17.1", "lodash@4.17.11"]
    assert lead["extra"]["package_manager"] == "npm"


def test_location_without_dep_path_is_just_component():
    report = {
        "vulnerabilities": [{
            "id": "SNYK-X",
            "title": "an issue",
            "severity": "high",
            "packageName": "pkg",
            "version": "1.0.0",
        }]
    }
    assert _leads(report)[0]["location"] == "pkg@1.0.0"


def test_cve_and_cwe_carried_as_references():
    lead = _by_rule(_leads(_report()), "SNYK-JS-LODASH-1040724")
    assert lead["cwe"] == ["CWE-400"]
    assert lead["extra"]["cve"] == ["CVE-2020-8203"]
    assert "https://example.test/advisory/lodash" in lead["references"]
    assert "https://example.test/commit/abc" in lead["references"]


def test_fixed_in_becomes_remediation_note():
    lead = _by_rule(_leads(_report()), "SNYK-JS-LODASH-1040724")
    assert "4.17.12" in lead["solution"]
    assert "4.17.11" in lead["solution"]            # installed version named
    # Several fixed versions are all named.
    minimist = _by_rule(_leads(_report()), "SNYK-JS-MINIMIST-559764")
    assert "1.2.3" in minimist["solution"] and "0.2.1" in minimist["solution"]
    # An empty fixedIn carries no remediation note.
    assert _by_rule(_leads(_report()), "SNYK-JS-ACORN-559469")["solution"] == ""


# --------------------------------------------------------------------------- #
# Severity mapping
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize(
    "tool_severity,expected",
    [
        ("critical", "high"),
        ("high", "high"),
        ("medium", "medium"),
        ("low", "low"),
        ("HIGH", "high"),              # case-insensitive
        ("Critical", "high"),
        ("unknown", "info"),
        ("totally-made-up", "info"),
        ("", "info"),
    ],
)
def test_severity_mapping(tool_severity, expected):
    report = {
        "vulnerabilities": [{
            "id": "SNYK-SEV-1",
            "title": "a reported issue",
            "severity": tool_severity,
            "packageName": "pkg",
            "version": "1.0",
        }]
    }
    assert _leads(report)[0]["severity"] == expected


def test_severity_mapping_across_report():
    leads = _leads(_report())
    assert _by_rule(leads, "SNYK-JS-LODASH-1040724")["severity"] == "high"
    assert _by_rule(leads, "SNYK-JS-MINIMIST-559764")["severity"] == "medium"
    assert _by_rule(leads, "SNYK-JS-ACORN-559469")["severity"] == "low"


# --------------------------------------------------------------------------- #
# Top-level shape variants (multi-project array)
# --------------------------------------------------------------------------- #

def test_array_of_results_multi_project():
    project_a = {
        "projectName": "service-a",
        "packageManager": "npm",
        "vulnerabilities": [{
            "id": "SNYK-A-1",
            "title": "issue in a",
            "severity": "high",
            "packageName": "liba",
            "version": "1.0.0",
            "identifiers": {"CWE": ["CWE-79"]},
        }],
    }
    project_b = {
        "projectName": "service-b",
        "packageManager": "pip",
        "vulnerabilities": [{
            "id": "SNYK-B-1",
            "title": "issue in b",
            "severity": "medium",
            "packageName": "libb",
            "version": "2.0.0",
        }],
    }
    leads = _leads([project_a, project_b])
    assert len(leads) == 2
    assert {lead["tool_rule_id"] for lead in leads} == {"SNYK-A-1", "SNYK-B-1"}
    assert _by_rule(leads, "SNYK-A-1")["extra"]["project"] == "service-a"
    assert _by_rule(leads, "SNYK-B-1")["extra"]["package_manager"] == "pip"


def test_single_object_and_wrapped_list_agree():
    report = _report()
    obj_dump = import_snyk(json.dumps(report)).to_dict()["issues"]
    list_dump = import_snyk(json.dumps([report])).to_dict()["issues"]
    assert obj_dump == list_dump


# --------------------------------------------------------------------------- #
# Deduplication of repeated id+package
# --------------------------------------------------------------------------- #

def test_repeated_id_and_package_collapse():
    report = {
        "vulnerabilities": [
            {
                "id": "SNYK-DUP-1",
                "title": "an issue",
                "severity": "high",
                "packageName": "dup",
                "version": "1.0.0",
                "from": ["app@1", "dup@1.0.0"],
            },
            {
                # same id + package, reached by a different dependency path
                "id": "SNYK-DUP-1",
                "title": "an issue",
                "severity": "high",
                "packageName": "dup",
                "version": "1.0.0",
                "from": ["app@1", "mid@2", "dup@1.0.0"],
            },
            {
                "id": "SNYK-OTHER-2",
                "title": "another issue",
                "severity": "low",
                "packageName": "other",
                "version": "3.0.0",
            },
        ]
    }
    leads = _leads(report)
    assert len(leads) == 2
    dup = _by_rule(leads, "SNYK-DUP-1")
    assert dup["instances"] == 2
    # The first occurrence's dependency path is the one kept.
    assert dup["extra"]["from"] == ["app@1", "dup@1.0.0"]


# --------------------------------------------------------------------------- #
# Empty / clean input
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("payload", ['{"vulnerabilities": []}', "[]"])
def test_empty_yields_zero_leads(payload):
    result = import_snyk(payload)
    assert result.issues == []
    assert result.counts == {"high": 0, "medium": 0, "low": 0, "info": 0}


# --------------------------------------------------------------------------- #
# Malformed / junk input -> clean handling, never a crash
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("payload", [
    "{not json",
    "",
    "   ",
    "123",
    '"a string"',
    "true",
    "null",
    '{"foo": "bar"}',                 # dict without a vulnerabilities array
    '{"vulnerabilities": "nope"}',    # vulnerabilities is not a list
])
def test_malformed_or_non_snyk_raises_import_error(payload):
    with pytest.raises(ImportError_):
        import_snyk(payload)


def test_junk_records_are_skipped_not_raised():
    # list of non-dicts, and non-dict entries inside the vulnerabilities array
    assert import_snyk("[1, 2, null]").issues == []
    report = {
        "vulnerabilities": [
            1, "x", None,
            {"id": "SNYK-OK", "title": "ok", "severity": "low",
             "packageName": "p", "version": "1"},
        ]
    }
    result = import_snyk(json.dumps(report))
    assert len(result.issues) == 1
    assert result.skip_counts["vulnerability is not an object"] == 3


def test_non_dict_and_missing_identity_handled():
    with pytest.raises(ImportError_):
        import_snyk(12345)               # not str/bytes/dict/list
    # an entry missing both id and package is skipped, not raised
    report = {"vulnerabilities": [{"severity": "high", "version": "1.0"}]}
    result = import_snyk(json.dumps(report))
    assert result.issues == []
    assert result.skip_counts["no id or packageName"] == 1


def test_bad_project_in_array_is_skipped():
    leads = _leads([1, "x", None, {"vulnerabilities": [
        {"id": "SNYK-Z", "title": "z", "severity": "low",
         "packageName": "p", "version": "1"}]}])
    assert len(leads) == 1
    assert leads[0]["tool_rule_id"] == "SNYK-Z"


# --------------------------------------------------------------------------- #
# Bounding
# --------------------------------------------------------------------------- #

def test_oversized_fields_are_bounded():
    report = {
        "vulnerabilities": [{
            "id": "SNYK-BIG",
            "title": "A" * 100_000,
            "severity": "high",
            "packageName": "p" * 5_000,
            "version": "1",
            "from": ["x@1" for _ in range(500)],
            "description": "B" * 100_000,
        }]
    }
    lead = import_snyk(json.dumps(report)).issues[0]
    assert len(lead["title"]) < 1_000
    assert len(lead["description"]) <= 2_001
    assert len(lead["location"]) <= 501
    assert len(lead["extra"]["from"]) <= mod.MAX_DEP_PATH


def test_project_cap_marks_truncated(monkeypatch):
    # Use a tiny cap so the count-bounding path is exercised cheaply.
    monkeypatch.setattr(mod, "MAX_PROJECTS", 3)
    projects = [
        {"vulnerabilities": [{
            "id": f"SNYK-{i}", "title": "t", "severity": "low",
            "packageName": "p", "version": "1",
        }]}
        for i in range(10)
    ]
    result = import_snyk(json.dumps(projects))
    assert result.truncated is True
    assert len(result.issues) == 3
    assert any("project limit" in w for w in result.warnings)


# --------------------------------------------------------------------------- #
# Scope is not applied to package/dependency locations
# --------------------------------------------------------------------------- #

class _Scope:
    def allows_url(self, url):
        return True

    def allows_host(self, host):
        return True


def test_scope_kept_but_warned():
    result = import_snyk(json.dumps(_report()), scope=_Scope())
    assert len(result.issues) == 3
    assert any("code or package locations" in w for w in result.warnings)


# --------------------------------------------------------------------------- #
# Determinism / order-independence
# --------------------------------------------------------------------------- #

def test_deterministic():
    text = json.dumps(_report())
    assert import_snyk(text).to_dict() == import_snyk(text).to_dict()


def test_order_independent_dedup_of_references():
    # A url repeated across reference shapes must not change the output.
    report = {
        "vulnerabilities": [{
            "id": "SNYK-REF",
            "title": "an issue",
            "severity": "high",
            "packageName": "p",
            "version": "1",
            "references": [
                "https://example.test/x",
                {"url": "https://example.test/x", "title": "same"},
            ],
        }]
    }
    assert _leads(report)[0]["references"] == ["https://example.test/x"]


# --------------------------------------------------------------------------- #
# Redaction (a credential-shaped value never appears in output)
# --------------------------------------------------------------------------- #

def test_credential_shaped_value_is_redacted():
    report = {
        "vulnerabilities": [{
            "id": "SNYK-SECRET",
            "title": "an issue",
            "severity": "low",
            "packageName": "p",
            "version": "1",
            "description": "token=abcdef0123456789abcdef0123456789 in the lockfile",
        }]
    }
    dump = json.dumps(import_snyk(json.dumps(report)).to_dict())
    assert "abcdef0123456789abcdef0123456789" not in dump
    assert "redacted" in dump.lower()


# --------------------------------------------------------------------------- #
# Neutral wording (added/structural text and clipped echoed values)
# --------------------------------------------------------------------------- #

_BANNED = ("vulnerable", "exploit", "verdict")


def test_neutral_added_wording():
    for lead in _leads(_report()):
        for field in ("title", "solution", "status", "note"):
            text = str(lead[field]).lower()
            for banned in _BANNED:
                assert banned not in text


def test_serialized_dump_is_neutral():
    # The inline sample text is neutral by construction; assert the whole dump.
    dump = json.dumps(import_snyk(json.dumps(_report())).to_dict()).lower()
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
