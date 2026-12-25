"""Tests for the offline Trivy JSON importer (:mod:`raven.importers.trivy`).

Every sample report is built inline. No crafted attack string is used anywhere;
the sample free text is deliberately neutral so the serialized output can be
asserted free of attack/verdict wording.
"""
from __future__ import annotations

import json
import pathlib

import pytest

from raven.importers.base import ImportError_
from raven.importers import trivy as mod
from raven.importers.trivy import DEFAULT_CONFIDENCE, import_trivy


# --------------------------------------------------------------------------- #
# Sample reports (built inline, neutral wording only)
# --------------------------------------------------------------------------- #

def _report() -> dict:
    return {
        "SchemaVersion": 2,
        "ArtifactName": "myimage:latest",
        "ArtifactType": "container_image",
        "Results": [
            {
                "Target": "myimage (debian 11)",
                "Class": "os-pkgs",
                "Type": "debian",
                "Vulnerabilities": [
                    {
                        "VulnerabilityID": "CVE-2021-0001",
                        "PkgName": "openssl",
                        "InstalledVersion": "1.1.1k-1",
                        "FixedVersion": "1.1.1n-0+deb11u1",
                        "Severity": "CRITICAL",
                        "Title": "openssl: infinite loop in parsing routine",
                        "Description": "A flaw was reported in the parsing routine.",
                        "CweIDs": ["CWE-835"],
                        "References": [
                            "https://example.test/advisory/1",
                            "https://example.test/patch/1",
                        ],
                        "PrimaryURL": "https://example.test/cve/CVE-2021-0001",
                    },
                    {
                        "VulnerabilityID": "CVE-2021-0002",
                        "PkgName": "zlib",
                        "InstalledVersion": "1.2.11",
                        "FixedVersion": "",
                        "Severity": "MEDIUM",
                        "Title": "zlib: memory handling issue",
                        "Description": "An out-of-bounds read was reported.",
                    },
                ],
            },
            {
                "Target": "Dockerfile",
                "Class": "config",
                "Type": "dockerfile",
                "Misconfigurations": [
                    {
                        "ID": "DS002",
                        "Title": "Image user should not be root",
                        "Severity": "HIGH",
                        "Message": "Specify at least one non-root user.",
                        "Resolution": "Add a USER directive to the Dockerfile.",
                        "Status": "FAIL",
                        "References": ["https://example.test/misconf/DS002"],
                        "PrimaryURL": "https://example.test/ds002",
                    },
                    {
                        "ID": "DS026",
                        "Title": "No HEALTHCHECK defined",
                        "Severity": "LOW",
                        "Message": "Add a HEALTHCHECK instruction.",
                    },
                ],
            },
        ],
    }


def _leads(obj, **kw):
    """Import from a JSON string (exercises the stdlib json path) and return leads."""
    text = obj if isinstance(obj, str) else json.dumps(obj)
    return import_trivy(text, **kw).issues


def _by_rule(leads, rule_id):
    return next(lead for lead in leads if lead["tool_rule_id"] == rule_id)


# --------------------------------------------------------------------------- #
# Happy path
# --------------------------------------------------------------------------- #

def test_vulns_and_misconfigs_become_leads():
    leads = _leads(_report())
    assert len(leads) == 4
    rules = {lead["tool_rule_id"] for lead in leads}
    assert rules == {"CVE-2021-0001", "CVE-2021-0002", "DS002", "DS026"}
    for lead in leads:
        assert lead["tool"] == "trivy"
        assert lead["status"] == "unverified"
        assert lead["confidence"] == DEFAULT_CONFIDENCE
        assert lead["title"].startswith("Trivy reported")


def test_vuln_location_has_target_and_pkg():
    lead = _by_rule(_leads(_report()), "CVE-2021-0001")
    assert lead["location"] == "myimage (debian 11): openssl@1.1.1k-1"
    assert lead["extra"]["pkg_name"] == "openssl"
    assert lead["extra"]["installed_version"] == "1.1.1k-1"
    assert lead["extra"]["kind"] == "vulnerability"


def test_misconfig_location_is_target():
    lead = _by_rule(_leads(_report()), "DS002")
    assert lead["location"] == "Dockerfile"
    assert lead["extra"]["kind"] == "misconfiguration"
    assert lead["extra"]["status"] == "FAIL"


def test_fixed_version_becomes_remediation_note():
    lead = _by_rule(_leads(_report()), "CVE-2021-0001")
    assert "1.1.1n-0+deb11u1" in lead["solution"]
    # A vuln without a FixedVersion carries no remediation note.
    assert _by_rule(_leads(_report()), "CVE-2021-0002")["solution"] == ""


def test_references_carried():
    lead = _by_rule(_leads(_report()), "CVE-2021-0001")
    assert "https://example.test/cve/CVE-2021-0001" in lead["references"]
    assert "https://example.test/advisory/1" in lead["references"]
    assert "https://example.test/patch/1" in lead["references"]
    assert lead["cwe"] == ["CWE-835"]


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
        "Results": [{
            "Target": "t",
            "Vulnerabilities": [{
                "VulnerabilityID": "CVE-2020-9999",
                "PkgName": "pkg",
                "InstalledVersion": "1.0",
                "Severity": tool_severity,
                "Title": "a reported issue",
            }],
        }]
    }
    assert _leads(report)[0]["severity"] == expected


def test_severity_mapping_across_report():
    leads = _leads(_report())
    assert _by_rule(leads, "CVE-2021-0001")["severity"] == "high"
    assert _by_rule(leads, "CVE-2021-0002")["severity"] == "medium"
    assert _by_rule(leads, "DS002")["severity"] == "high"
    assert _by_rule(leads, "DS026")["severity"] == "low"


# --------------------------------------------------------------------------- #
# Top-level shape variants
# --------------------------------------------------------------------------- #

def test_list_shaped_top_level():
    results = _report()["Results"]
    leads = _leads(results)              # top level is a bare list of Results
    assert len(leads) == 4
    assert {lead["tool_rule_id"] for lead in leads} == {
        "CVE-2021-0001", "CVE-2021-0002", "DS002", "DS026"
    }


def test_list_and_object_agree():
    report = _report()
    obj_dump = import_trivy(json.dumps(report)).to_dict()["issues"]
    list_dump = import_trivy(json.dumps(report["Results"])).to_dict()["issues"]
    assert obj_dump == list_dump


# --------------------------------------------------------------------------- #
# Empty / clean input
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("payload", ['{"Results": []}', "[]"])
def test_empty_yields_zero_leads(payload):
    result = import_trivy(payload)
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
    '{"foo": "bar"}',          # dict without a Results array
    '{"Results": "nope"}',     # Results is not a list
])
def test_malformed_or_non_trivy_raises_import_error(payload):
    with pytest.raises(ImportError_):
        import_trivy(payload)


def test_junk_records_are_skipped_not_raised():
    # list of non-dicts, result non-dict, and non-dict entries inside arrays
    assert import_trivy("[1, 2, null]").issues == []
    assert import_trivy('{"Results": [1, 2, "x"]}').issues == []
    report = {
        "Results": [{
            "Target": "t",
            "Vulnerabilities": [1, "x", None, {
                "VulnerabilityID": "CVE-2020-1",
                "PkgName": "p",
                "InstalledVersion": "1",
                "Severity": "LOW",
            }],
            "Misconfigurations": [42, {"ID": "DS001", "Title": "x", "Severity": "LOW"}],
        }]
    }
    result = import_trivy(json.dumps(report))
    assert len(result.issues) == 2
    assert result.skipped_total == 4       # 3 bad vulns + 1 bad misconfiguration
    assert result.skip_counts["vulnerability is not an object"] == 3


def test_non_dict_and_bad_type_handled():
    with pytest.raises(ImportError_):
        import_trivy(12345)              # not str/bytes/dict/list
    # an entry missing both id and name is skipped, not raised
    report = {"Results": [{"Target": "t", "Vulnerabilities": [{"Severity": "HIGH"}]}]}
    assert import_trivy(json.dumps(report)).issues == []


# --------------------------------------------------------------------------- #
# Bounding
# --------------------------------------------------------------------------- #

def test_oversized_fields_are_bounded():
    report = {
        "Results": [{
            "Target": "T" * 5000,
            "Vulnerabilities": [{
                "VulnerabilityID": "CVE-2020-1",
                "PkgName": "p" * 5000,
                "InstalledVersion": "1",
                "Severity": "HIGH",
                "Title": "A" * 100_000,
                "Description": "B" * 100_000,
            }],
        }]
    }
    lead = import_trivy(json.dumps(report)).issues[0]
    assert len(lead["title"]) < 1000
    assert len(lead["description"]) <= 2001
    assert len(lead["location"]) <= 501


def test_result_cap_marks_truncated(monkeypatch):
    # Use a tiny cap so the count-bounding path is exercised cheaply.
    monkeypatch.setattr(mod, "MAX_RESULTS", 3)
    results = [
        {"Target": f"t{i}", "Vulnerabilities": [{
            "VulnerabilityID": f"CVE-2020-{i}", "PkgName": "p",
            "InstalledVersion": "1", "Severity": "LOW",
        }]}
        for i in range(10)
    ]
    result = import_trivy(json.dumps({"Results": results}))
    assert result.truncated is True
    assert len(result.issues) == 3
    assert any("result limit" in w for w in result.warnings)


# --------------------------------------------------------------------------- #
# Scope is not applied to package/config locations
# --------------------------------------------------------------------------- #

class _Scope:
    def allows_url(self, url):
        return True

    def allows_host(self, host):
        return True


def test_scope_kept_but_warned():
    result = import_trivy(json.dumps(_report()), scope=_Scope())
    assert len(result.issues) == 4
    assert any("code or package locations" in w for w in result.warnings)


# --------------------------------------------------------------------------- #
# Determinism
# --------------------------------------------------------------------------- #

def test_deterministic():
    text = json.dumps(_report())
    assert import_trivy(text).to_dict() == import_trivy(text).to_dict()


def test_order_independent_dedup_of_references():
    # PrimaryURL repeating a References entry must not change the output.
    report = {
        "Results": [{
            "Target": "t",
            "Vulnerabilities": [{
                "VulnerabilityID": "CVE-2020-7",
                "PkgName": "p",
                "InstalledVersion": "1",
                "Severity": "HIGH",
                "References": ["https://example.test/x"],
                "PrimaryURL": "https://example.test/x",
            }],
        }]
    }
    assert _leads(report)[0]["references"] == ["https://example.test/x"]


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
    dump = json.dumps(import_trivy(json.dumps(_report())).to_dict()).lower()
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
