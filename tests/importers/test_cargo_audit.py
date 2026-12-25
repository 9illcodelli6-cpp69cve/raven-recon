"""Tests for the offline cargo-audit JSON importer (:mod:`raven.importers.cargo_audit`).

Every sample report is built inline. No crafted attack string is used anywhere;
the sample free text is deliberately neutral so the serialized output can be
asserted free of attack/verdict wording. cargo-audit uses ``vulnerabilities`` as
a field name, so neutrality is asserted over the added/structural text and the
clipped echoed values, never over the raw input field names.
"""
from __future__ import annotations

import json
import pathlib

import pytest

from raven.importers.base import ImportError_
from raven.importers import cargo_audit as mod
from raven.importers.cargo_audit import (
    DEFAULT_CONFIDENCE,
    MISSING_SCORE_PRIORITY,
    SEVERITY_NOTE,
    import_cargo_audit,
)


# --------------------------------------------------------------------------- #
# Sample reports (built inline, neutral wording only)
# --------------------------------------------------------------------------- #

def _report() -> dict:
    return {
        "vulnerabilities": {
            "count": 2,
            "list": [
                {
                    "advisory": {
                        "id": "RUSTSEC-2021-0079",
                        "title": "A reported issue in the hyper crate",
                        "description": "A reported issue in the hyper package.",
                        "url": "https://rustsec.org/advisories/RUSTSEC-2021-0079",
                        "aliases": ["CVE-2021-32715", "GHSA-5wv5-4vpf-pj6m"],
                        "categories": ["denial-of-service"],
                        "cvss": 7.5,
                    },
                    "versions": {"patched": [">=0.14.10"], "unaffected": []},
                    "package": {"name": "hyper", "version": "0.14.7"},
                },
                {
                    "advisory": {
                        "id": "RUSTSEC-2020-0071",
                        "title": "A reported issue in the time crate",
                        "description": "Another reported issue in the time package.",
                        "url": "https://rustsec.org/advisories/RUSTSEC-2020-0071",
                        "aliases": ["CVE-2020-26235"],
                        "categories": [],
                        "cvss": 4.2,
                    },
                    "versions": {"patched": ["0.2.23", ">=0.3.0"], "unaffected": []},
                    "package": {"name": "time", "version": "0.2.22"},
                },
            ],
        },
        "warnings": {
            "unmaintained": [
                {
                    "kind": "unmaintained",
                    "package": {"name": "dotenv", "version": "0.15.0"},
                    "advisory": {
                        "id": "RUSTSEC-2021-0141",
                        "title": "dotenv is unmaintained",
                        "url": "https://rustsec.org/advisories/RUSTSEC-2021-0141",
                        "aliases": [],
                    },
                },
            ],
            "yanked": [
                {
                    "kind": "yanked",
                    "package": {"name": "left-pad", "version": "1.0.1"},
                    "advisory": None,
                },
            ],
        },
    }


def _leads(obj, **kw):
    """Import from a JSON string (exercises the stdlib json path) and return leads."""
    text = obj if isinstance(obj, str) else json.dumps(obj)
    return import_cargo_audit(text, **kw).issues


def _by_rule(leads, rule_id):
    return next(lead for lead in leads if lead["tool_rule_id"] == rule_id)


# --------------------------------------------------------------------------- #
# Happy path
# --------------------------------------------------------------------------- #

def test_vulns_and_warnings_become_leads():
    leads = _leads(_report())
    assert len(leads) == 4                      # 2 vulnerabilities + 2 warnings
    rules = {lead["tool_rule_id"] for lead in leads}
    assert "RUSTSEC-2021-0079" in rules
    assert "RUSTSEC-2020-0071" in rules
    for lead in leads:
        assert lead["tool"] == "cargo-audit"
        assert lead["status"] == "unverified"
        assert lead["confidence"] == DEFAULT_CONFIDENCE
        assert lead["title"].startswith("cargo-audit reported")


def test_location_is_name_at_version():
    lead = _by_rule(_leads(_report()), "RUSTSEC-2021-0079")
    assert lead["location"] == "hyper@0.14.7"
    assert lead["extra"]["package_name"] == "hyper"
    assert lead["extra"]["version"] == "0.14.7"
    assert lead["extra"]["kind"] == "dependency"
    assert lead["extra"]["ecosystem"] == "crates.io"


def test_rustsec_id_is_the_rule():
    lead = _by_rule(_leads(_report()), "RUSTSEC-2021-0079")
    assert lead["tool_rule_id"] == "RUSTSEC-2021-0079"


def test_description_and_title_carried():
    lead = _by_rule(_leads(_report()), "RUSTSEC-2020-0071")
    assert lead["description"] == "Another reported issue in the time package."
    assert "time crate" in lead["title"]


def test_aliases_url_and_cve_are_references():
    lead = _by_rule(_leads(_report()), "RUSTSEC-2021-0079")
    refs = lead["references"]
    assert "CVE-2021-32715" in refs
    assert "GHSA-5wv5-4vpf-pj6m" in refs
    assert "https://rustsec.org/advisories/RUSTSEC-2021-0079" in refs
    assert lead["extra"]["cve"] == ["CVE-2021-32715"]


def test_cve_id_used_as_rule_when_no_rustsec_id():
    report = {"vulnerabilities": {"count": 1, "list": [{
        "advisory": {"id": "", "title": "an issue", "description": "an issue",
                     "url": "", "aliases": ["CVE-2021-23336"], "cvss": 5.0},
        "versions": {"patched": []},
        "package": {"name": "pkg", "version": "1.0"},
    }]}}
    lead = _leads(report)[0]
    assert lead["tool_rule_id"] == "CVE-2021-23336"
    assert lead["extra"]["cve"] == ["CVE-2021-23336"]


def test_patched_versions_become_remediation_note():
    lead = _by_rule(_leads(_report()), "RUSTSEC-2021-0079")
    assert ">=0.14.10" in lead["solution"]
    assert "0.14.7" in lead["solution"]          # installed version named
    multi = _by_rule(_leads(_report()), "RUSTSEC-2020-0071")
    assert "0.2.23" in multi["solution"] and ">=0.3.0" in multi["solution"]


def test_empty_patched_carries_no_note():
    report = {"vulnerabilities": {"count": 1, "list": [{
        "advisory": {"id": "RUSTSEC-X", "title": "t", "description": "an issue",
                     "url": "", "aliases": [], "cvss": 5.0},
        "versions": {"patched": []},
        "package": {"name": "pkg", "version": "1.0"},
    }]}}
    assert _leads(report)[0]["solution"] == ""


# --------------------------------------------------------------------------- #
# cvss -> review priority mapping
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("cvss,expected", [
    (9.8, "high"),
    (9.0, "high"),
    (7.5, "high"),
    (7.0, "high"),
    (5.0, "medium"),
    (4.0, "medium"),
    (3.9, "low"),
    (0.1, "low"),
    ("7.5", "high"),        # numeric string accepted
    ("4.0", "medium"),
])
def test_cvss_priority_mapping(cvss, expected):
    report = {"vulnerabilities": {"count": 1, "list": [{
        "advisory": {"id": "RUSTSEC-MAP", "title": "t", "description": "d",
                     "url": "", "aliases": [], "cvss": cvss},
        "versions": {"patched": []},
        "package": {"name": "p", "version": "1"},
    }]}}
    lead = _leads(report)[0]
    assert lead["severity"] == expected
    assert "severity_note" not in lead["extra"]     # a scored entry needs no note


@pytest.mark.parametrize("cvss", [None, "", "CVSS:3.1/AV:N/AC:L", 11.0, -1.0])
def test_missing_or_unparseable_cvss_is_neutral_medium(cvss):
    advisory = {"id": "RUSTSEC-NONE", "title": "t", "description": "d",
                "url": "", "aliases": []}
    if cvss is not None:
        advisory["cvss"] = cvss
    report = {"vulnerabilities": {"count": 1, "list": [{
        "advisory": advisory,
        "versions": {"patched": []},
        "package": {"name": "p", "version": "1"},
    }]}}
    lead = _leads(report)[0]
    assert lead["severity"] == MISSING_SCORE_PRIORITY == "medium"
    assert lead["extra"]["severity_note"] == SEVERITY_NOTE


# --------------------------------------------------------------------------- #
# Warnings imported at low / info
# --------------------------------------------------------------------------- #

def test_warnings_priority_and_shape():
    leads = _leads(_report())
    unmaintained = next(l for l in leads if l["extra"].get("warning_kind") == "unmaintained")
    yanked = next(l for l in leads if l["extra"].get("warning_kind") == "yanked")
    assert unmaintained["severity"] == "info"
    assert yanked["severity"] == "low"
    assert unmaintained["location"] == "dotenv@0.15.0"
    assert yanked["location"] == "left-pad@1.0.1"
    assert unmaintained["extra"]["kind"] == "warning"
    # kind is used as a rule prefix on the warning's rule id
    assert unmaintained["tool_rule_id"].startswith("unmaintained")
    assert yanked["tool_rule_id"].startswith("yanked")


def test_warning_with_null_advisory_is_kept():
    leads = _leads(_report())
    yanked = next(l for l in leads if l["extra"].get("warning_kind") == "yanked")
    assert yanked["description"] == ""
    assert yanked["references"] == []


# --------------------------------------------------------------------------- #
# Empty / clean input -> zero leads
# --------------------------------------------------------------------------- #

def test_empty_yields_zero_leads():
    result = import_cargo_audit(json.dumps({"vulnerabilities": {"count": 0, "list": []}}))
    assert result.issues == []
    assert result.counts == {"high": 0, "medium": 0, "low": 0, "info": 0}


def test_empty_with_empty_warnings_object():
    result = import_cargo_audit(json.dumps(
        {"vulnerabilities": {"count": 0, "list": []}, "warnings": {}}))
    assert result.issues == []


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
    "[]",                                 # a bare array is not a cargo-audit report
    '{"foo": "bar"}',                     # object without vulnerabilities/warnings
    '{"vulnerabilities": "nope"}',        # vulnerabilities is not an object
])
def test_malformed_or_non_cargo_audit_raises_import_error(payload):
    with pytest.raises(ImportError_):
        import_cargo_audit(payload)


def test_non_dict_input_raises():
    with pytest.raises(ImportError_):
        import_cargo_audit(12345)             # not str/bytes/dict/list


def test_junk_vuln_records_are_skipped_not_raised():
    report = {"vulnerabilities": {"count": 3, "list": [
        1, "x", None,
        {"advisory": {"id": "RUSTSEC-OK", "title": "t", "description": "ok",
                      "url": "", "aliases": [], "cvss": 5.0},
         "versions": {"patched": []},
         "package": {"name": "p", "version": "1"}},
    ]}}
    result = import_cargo_audit(json.dumps(report))
    assert len(result.issues) == 1
    assert result.skip_counts["vulnerability entry is not an object"] == 3


def test_junk_warning_records_are_skipped_not_raised():
    report = {"vulnerabilities": {"count": 0, "list": []},
              "warnings": {"yanked": [1, None, "x"]}}
    result = import_cargo_audit(json.dumps(report))
    assert result.issues == []
    assert result.skip_counts["warning entry is not an object"] == 3


def test_missing_identity_is_skipped():
    report = {"vulnerabilities": {"count": 1, "list": [
        {"advisory": {"description": "an issue"}, "versions": {}, "package": {}},
    ]}}
    result = import_cargo_audit(json.dumps(report))
    assert result.issues == []
    assert result.skip_counts["no advisory id or package name"] == 1


def test_warnings_only_report_is_valid():
    report = {"warnings": {"unmaintained": [
        {"kind": "unmaintained", "package": {"name": "p", "version": "1"},
         "advisory": None},
    ]}}
    result = import_cargo_audit(json.dumps(report))
    assert len(result.issues) == 1
    assert result.issues[0]["severity"] == "info"


# --------------------------------------------------------------------------- #
# Deduplication of repeated id + package
# --------------------------------------------------------------------------- #

def test_repeated_id_and_package_collapse():
    report = {"vulnerabilities": {"count": 3, "list": [
        {"advisory": {"id": "RUSTSEC-DUP", "title": "t", "description": "d",
                      "url": "", "aliases": [], "cvss": 5.0},
         "versions": {"patched": []}, "package": {"name": "dup", "version": "1.0.0"}},
        {"advisory": {"id": "RUSTSEC-DUP", "title": "t", "description": "d",
                      "url": "", "aliases": [], "cvss": 5.0},
         "versions": {"patched": []}, "package": {"name": "dup", "version": "1.0.0"}},
        {"advisory": {"id": "RUSTSEC-OTHER", "title": "t", "description": "d",
                      "url": "", "aliases": [], "cvss": 5.0},
         "versions": {"patched": []}, "package": {"name": "other", "version": "3.0.0"}},
    ]}}
    leads = _leads(report)
    assert len(leads) == 2
    assert _by_rule(leads, "RUSTSEC-DUP")["instances"] == 2


# --------------------------------------------------------------------------- #
# Bounding
# --------------------------------------------------------------------------- #

def test_oversized_fields_are_bounded():
    report = {"vulnerabilities": {"count": 1, "list": [{
        "advisory": {
            "id": "RUSTSEC-BIG",
            "title": "T" * 5_000,
            "description": "B" * 100_000,
            "url": "",
            "aliases": [f"CVE-2020-{i:04d}" for i in range(500)],
            "categories": [f"cat{i}" for i in range(500)],
            "cvss": 5.0,
        },
        "versions": {"patched": [f"{i}.0" for i in range(500)]},
        "package": {"name": "p" * 5_000, "version": "1"},
    }]}}
    lead = import_cargo_audit(json.dumps(report)).issues[0]
    assert len(lead["title"]) < 1_000
    assert len(lead["description"]) <= 2_001
    assert len(lead["location"]) <= 501
    assert len(lead["extra"]["aliases"]) <= mod.MAX_ALIASES
    assert len(lead["extra"]["patched"]) <= mod.MAX_VERSIONS
    assert len(lead["extra"]["categories"]) <= mod.MAX_CATEGORIES


def test_entry_cap_marks_truncated(monkeypatch):
    monkeypatch.setattr(mod, "MAX_ENTRIES", 3)
    entries = [
        {"advisory": {"id": f"RUSTSEC-{i}", "title": "t", "description": "d",
                      "url": "", "aliases": [], "cvss": 5.0},
         "versions": {"patched": []}, "package": {"name": f"p{i}", "version": "1"}}
        for i in range(10)
    ]
    result = import_cargo_audit(json.dumps({"vulnerabilities": {"count": 10, "list": entries}}))
    assert result.truncated is True
    assert len(result.issues) == 3
    assert any("vulnerability limit" in w for w in result.warnings)


# --------------------------------------------------------------------------- #
# Scope is not applied to package locations
# --------------------------------------------------------------------------- #

class _Scope:
    def allows_url(self, url):
        return True

    def allows_host(self, host):
        return True


def test_scope_kept_but_warned():
    result = import_cargo_audit(json.dumps(_report()), scope=_Scope())
    assert len(result.issues) == 4
    assert any("code or package locations" in w for w in result.warnings)


# --------------------------------------------------------------------------- #
# Determinism / order-independence
# --------------------------------------------------------------------------- #

def test_deterministic():
    text = json.dumps(_report())
    assert import_cargo_audit(text).to_dict() == import_cargo_audit(text).to_dict()


def test_order_independent_dedup_of_aliases():
    report = {"vulnerabilities": {"count": 1, "list": [{
        "advisory": {"id": "RUSTSEC-REF", "title": "t", "description": "d", "url": "",
                     "aliases": ["CVE-2020-1111", "CVE-2020-1111", "GHSA-aaaa-bbbb-cccc"],
                     "cvss": 5.0},
        "versions": {"patched": []}, "package": {"name": "p", "version": "1"},
    }]}}
    lead = _leads(report)[0]
    assert lead["extra"]["aliases"] == ["CVE-2020-1111", "GHSA-aaaa-bbbb-cccc"]


# --------------------------------------------------------------------------- #
# Redaction (a credential-shaped value never appears in output)
# --------------------------------------------------------------------------- #

def test_credential_shaped_value_is_redacted():
    report = {"vulnerabilities": {"count": 1, "list": [{
        "advisory": {
            "id": "RUSTSEC-SECRET", "title": "t",
            "description": "token=abcdef0123456789abcdef0123456789 seen in a lockfile",
            "url": "", "aliases": [], "cvss": 5.0,
        },
        "versions": {"patched": []}, "package": {"name": "p", "version": "1"},
    }]}}
    dump = json.dumps(import_cargo_audit(json.dumps(report)).to_dict())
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
        assert all(banned not in lead["extra"].get("severity_note", "").lower()
                   for banned in _BANNED)


def test_serialized_dump_is_neutral():
    # The inline sample text is neutral by construction; assert the whole dump.
    dump = json.dumps(import_cargo_audit(json.dumps(_report())).to_dict()).lower()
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
