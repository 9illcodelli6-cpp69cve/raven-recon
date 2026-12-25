"""Tests for the offline OWASP Dependency-Check JSON importer
(:mod:`raven.importers.dependency_check`).

Every sample report is built inline. No crafted attack string is used anywhere;
the sample free text is deliberately neutral so the serialized output can be
asserted free of attack/verdict wording.
"""
from __future__ import annotations

import json
import pathlib

import pytest

from raven.importers.base import ImportError_
from raven.importers import dependency_check as mod
from raven.importers.dependency_check import DEFAULT_CONFIDENCE, import_dependency_check


# --------------------------------------------------------------------------- #
# Sample report (built inline, neutral wording only)
# --------------------------------------------------------------------------- #

def _report() -> dict:
    return {
        "reportSchema": "1.1",
        "scanInfo": {"engineVersion": "9.0.0"},
        "projectInfo": {"name": "demo-project"},
        "dependencies": [
            {
                "fileName": "spring-core-5.3.10.jar",
                "filePath": "/app/libs/spring-core-5.3.10.jar",
                "vulnerabilities": [
                    {
                        "name": "CVE-2021-0001",
                        "severity": "CRITICAL",
                        "description": "A reported issue in the parsing routine.",
                        "cvssv3": {"baseScore": 9.8},
                        "cwes": ["CWE-502"],
                        "references": [
                            {"source": "NVD",
                             "url": "https://example.test/cve/CVE-2021-0001",
                             "name": "advisory"},
                            {"source": "NVD", "url": "https://example.test/patch/1"},
                        ],
                        "vulnerableSoftware": ["cpe:/a:spring:core:5.3.10"],
                    },
                    {
                        "name": "CVE-2021-0002",
                        "severity": "MEDIUM",
                        "description": "An out-of-bounds read was reported.",
                        "cvssv2": {"score": 5.0},
                    },
                ],
            },
            {
                "fileName": "guava-30.0.jar",
                "filePath": "/app/libs/guava-30.0.jar",
                "vulnerabilities": [
                    {
                        "name": "CVE-2020-8908",
                        "severity": "LOW",
                        "description": "A temp-directory handling issue was reported.",
                        "cvssv3": {"baseScore": 3.3},
                        "references": [{"url": "https://example.test/cve/CVE-2020-8908"}],
                    }
                ],
            },
            {
                "fileName": "no-vulns.jar",
                "filePath": "/app/libs/no-vulns.jar",
                "vulnerabilities": [],
            },
        ],
    }


def _leads(obj, **kw):
    """Import from a JSON string (exercises the stdlib json path) and return leads."""
    text = obj if isinstance(obj, str) else json.dumps(obj)
    return import_dependency_check(text, **kw).issues


def _by_rule(leads, rule_id):
    return next(lead for lead in leads if lead["tool_rule_id"] == rule_id)


# --------------------------------------------------------------------------- #
# Happy path
# --------------------------------------------------------------------------- #

def test_vulns_become_leads():
    leads = _leads(_report())
    assert len(leads) == 3
    rules = {lead["tool_rule_id"] for lead in leads}
    assert rules == {"CVE-2021-0001", "CVE-2021-0002", "CVE-2020-8908"}
    for lead in leads:
        assert lead["tool"] == "dependency_check"
        assert lead["status"] == "unverified"
        assert lead["confidence"] == DEFAULT_CONFIDENCE
        assert lead["title"].startswith("Dependency-Check reported")
        assert lead["extra"]["kind"] == "dependency"


def test_location_has_filename_and_path():
    lead = _by_rule(_leads(_report()), "CVE-2021-0001")
    assert lead["location"] == "spring-core-5.3.10.jar (/app/libs/spring-core-5.3.10.jar)"
    assert lead["extra"]["file_name"] == "spring-core-5.3.10.jar"
    assert lead["extra"]["file_path"] == "/app/libs/spring-core-5.3.10.jar"


def test_cvss_score_becomes_neutral_note():
    leads = _leads(_report())
    v3 = _by_rule(leads, "CVE-2021-0001")
    assert "9.8" in v3["solution"]
    assert "CVSSv3" in v3["solution"]
    assert v3["extra"]["cvss_score"] == 9.8
    assert v3["extra"]["cvss_version"] == "CVSSv3"
    v2 = _by_rule(leads, "CVE-2021-0002")
    assert "5" in v2["solution"]
    assert "CVSSv2" in v2["solution"]
    assert v2["extra"]["cvss_version"] == "CVSSv2"


def test_vuln_without_cvss_has_no_note():
    report = {
        "dependencies": [{
            "fileName": "a.jar",
            "filePath": "/a.jar",
            "vulnerabilities": [{"name": "CVE-2019-1", "severity": "LOW"}],
        }]
    }
    lead = _leads(report)[0]
    assert lead["solution"] == ""
    assert "cvss_score" not in lead["extra"]       # empty values are dropped


def test_references_and_cwes_carried():
    lead = _by_rule(_leads(_report()), "CVE-2021-0001")
    assert "https://example.test/cve/CVE-2021-0001" in lead["references"]
    assert "https://example.test/patch/1" in lead["references"]
    assert lead["cwe"] == ["CWE-502"]
    assert lead["extra"]["software"] == ["cpe:/a:spring:core:5.3.10"]


def test_dependency_without_vulns_yields_no_lead():
    leads = _leads(_report())
    file_names = {lead["extra"]["file_name"] for lead in leads}
    assert "no-vulns.jar" not in file_names
    # It is not recorded as skipped either: a clean dependency is simply quiet.
    result = import_dependency_check(json.dumps(_report()))
    assert result.skipped_total == 0


# --------------------------------------------------------------------------- #
# Severity mapping
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize(
    "tool_severity,expected",
    [
        ("CRITICAL", "high"),
        ("HIGH", "high"),
        ("MEDIUM", "medium"),
        ("LOW", "low"),
        ("UNKNOWN", "info"),
        ("totally-made-up", "info"),
        ("", "info"),
    ],
)
def test_severity_mapping(tool_severity, expected):
    report = {
        "dependencies": [{
            "fileName": "a.jar",
            "filePath": "/a.jar",
            "vulnerabilities": [{"name": "CVE-2020-9999", "severity": tool_severity}],
        }]
    }
    assert _leads(report)[0]["severity"] == expected


def test_severity_mapping_across_report():
    leads = _leads(_report())
    assert _by_rule(leads, "CVE-2021-0001")["severity"] == "high"
    assert _by_rule(leads, "CVE-2021-0002")["severity"] == "medium"
    assert _by_rule(leads, "CVE-2020-8908")["severity"] == "low"


# --------------------------------------------------------------------------- #
# Empty / clean input
# --------------------------------------------------------------------------- #

def test_empty_yields_zero_leads():
    result = import_dependency_check('{"dependencies": []}')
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
    "[]",                             # a bare list is not a Dependency-Check report
    '{"foo": "bar"}',                 # dict without a dependencies array
    '{"dependencies": "nope"}',       # dependencies is not a list
])
def test_malformed_or_non_dc_raises_import_error(payload):
    with pytest.raises(ImportError_):
        import_dependency_check(payload)


def test_non_dict_bad_type_raises():
    with pytest.raises(ImportError_):
        import_dependency_check(12345)               # not str/bytes/dict/list


def test_junk_records_are_skipped_not_raised():
    # dependencies that are non-dicts
    assert import_dependency_check('{"dependencies": [1, 2, "x"]}').issues == []
    report = {
        "dependencies": [{
            "fileName": "a.jar",
            "filePath": "/a.jar",
            "vulnerabilities": [1, "x", None, {"name": "CVE-2020-1", "severity": "LOW"}],
        }]
    }
    result = import_dependency_check(json.dumps(report))
    assert len(result.issues) == 1
    assert result.skip_counts["vulnerability is not an object"] == 3


def test_vuln_missing_name_is_skipped():
    report = {
        "dependencies": [{
            "fileName": "a.jar",
            "filePath": "/a.jar",
            "vulnerabilities": [{"severity": "HIGH"}],
        }]
    }
    result = import_dependency_check(json.dumps(report))
    assert result.issues == []
    assert result.skip_counts["no vulnerability name"] == 1


# --------------------------------------------------------------------------- #
# Bounding
# --------------------------------------------------------------------------- #

def test_oversized_fields_are_bounded():
    report = {
        "dependencies": [{
            "fileName": "F" * 5000,
            "filePath": "P" * 5000,
            "vulnerabilities": [{
                "name": "CVE-2020-1",
                "severity": "HIGH",
                "description": "B" * 100_000,
            }],
        }]
    }
    lead = import_dependency_check(json.dumps(report)).issues[0]
    assert len(lead["location"]) <= 501
    assert len(lead["description"]) <= 2001


def test_dependency_cap_marks_truncated(monkeypatch):
    # Use a tiny cap so the count-bounding path is exercised cheaply.
    monkeypatch.setattr(mod, "MAX_DEPENDENCIES", 3)
    deps = [
        {"fileName": f"d{i}.jar", "filePath": f"/d{i}.jar",
         "vulnerabilities": [{"name": f"CVE-2020-{i}", "severity": "LOW"}]}
        for i in range(10)
    ]
    result = import_dependency_check(json.dumps({"dependencies": deps}))
    assert result.truncated is True
    assert len(result.issues) == 3
    assert any("dependency limit" in w for w in result.warnings)


# --------------------------------------------------------------------------- #
# Scope is not applied to dependency-file locations
# --------------------------------------------------------------------------- #

class _Scope:
    def allows_url(self, url):
        return True

    def allows_host(self, host):
        return True


def test_scope_kept_but_warned():
    result = import_dependency_check(json.dumps(_report()), scope=_Scope())
    assert len(result.issues) == 3
    assert any("code or package locations" in w for w in result.warnings)


# --------------------------------------------------------------------------- #
# Determinism / order-independence
# --------------------------------------------------------------------------- #

def test_deterministic():
    text = json.dumps(_report())
    assert import_dependency_check(text).to_dict() == import_dependency_check(text).to_dict()


def test_order_independent_dedup_of_references():
    report = {
        "dependencies": [{
            "fileName": "a.jar",
            "filePath": "/a.jar",
            "vulnerabilities": [{
                "name": "CVE-2020-7",
                "severity": "HIGH",
                "references": [
                    {"url": "https://example.test/x"},
                    {"url": "https://example.test/x"},   # duplicate, must collapse
                ],
            }],
        }]
    }
    assert _leads(report)[0]["references"] == ["https://example.test/x"]


# --------------------------------------------------------------------------- #
# Redaction
# --------------------------------------------------------------------------- #

def test_credential_shaped_value_is_redacted():
    # A credential-shaped name=value pair in echoed free text must be masked.
    report = {
        "dependencies": [{
            "fileName": "a.jar",
            "filePath": "/a.jar",
            "vulnerabilities": [{
                "name": "CVE-2020-3",
                "severity": "LOW",
                "description": "config token=abcd1234efgh5678ijkl here",
            }],
        }]
    }
    dump = json.dumps(import_dependency_check(json.dumps(report)).to_dict())
    assert "abcd1234efgh5678ijkl" not in dump
    assert "[redacted" in dump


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
    dump = json.dumps(import_dependency_check(json.dumps(_report())).to_dict()).lower()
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
