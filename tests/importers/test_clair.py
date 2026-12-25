"""Tests for the offline Clair JSON importer (:mod:`raven.importers.clair`).

Every sample report is built inline. No crafted attack string is used anywhere;
the sample free text is deliberately neutral so the added/structural output can
be asserted free of attack/verdict wording. Clair's own field names (such as
``vulnerabilities`` and ``normalized_severity``) are data from the tool, so the
neutral-wording assertions are made over the module's *added* text and over the
clipped echoes of neutral sample input, never by forbidding the tool's schema.
"""
from __future__ import annotations

import json
import pathlib

import pytest

from raven.importers.base import ImportError_
from raven.importers import clair as mod
from raven.importers.clair import DEFAULT_CONFIDENCE, import_clair


# --------------------------------------------------------------------------- #
# Sample reports (built inline, neutral wording only)
# --------------------------------------------------------------------------- #

def _report() -> dict:
    return {
        "vulnerabilities": {
            "v-0001": {
                "name": "CVE-2021-0001",
                "description": "A flaw was reported in the parsing routine.",
                "links": "https://example.test/cve/CVE-2021-0001 https://example.test/advisory/1",
                "normalized_severity": "Critical",
                "package": {"name": "openssl", "version": "1.1.1k-1"},
                "fixed_in_version": "1.1.1n-1",
                "repository": {"name": "ubuntu:20.04"},
            },
            "v-0002": {
                "name": "GHSA-xxxx-yyyy-zzzz",
                "description": "An out-of-bounds read was reported.",
                "links": "",
                "normalized_severity": "Medium",
                "package": {"name": "left-pad", "version": "1.0.0"},
                "fixed_in_version": "",
                "repository": {"name": "npm"},
            },
            "v-0003": {
                "name": "CVE-2022-0003",
                "description": "A minor reported issue.",
                "links": ["https://example.test/cve/CVE-2022-0003"],
                "normalized_severity": "Negligible",
                "package": {"name": "zlib", "version": "1.2.11"},
                "repository": {"name": "alpine:3.15"},
            },
        }
    }


def _leads(obj, **kw):
    """Import from a JSON string (exercises the stdlib json path) and return leads."""
    text = obj if isinstance(obj, str) else json.dumps(obj)
    return import_clair(text, **kw).issues


def _by_rule(leads, rule_id):
    return next(lead for lead in leads if lead["tool_rule_id"] == rule_id)


# --------------------------------------------------------------------------- #
# Happy path
# --------------------------------------------------------------------------- #

def test_vulnerabilities_become_leads():
    leads = _leads(_report())
    assert len(leads) == 3
    rules = {lead["tool_rule_id"] for lead in leads}
    assert rules == {"CVE-2021-0001", "GHSA-xxxx-yyyy-zzzz", "CVE-2022-0003"}
    for lead in leads:
        assert lead["tool"] == "clair"
        assert lead["status"] == "unverified"
        assert lead["confidence"] == DEFAULT_CONFIDENCE
        assert lead["note"] == mod.VERIFY_NOTE
        assert lead["title"].startswith("Clair reported")


def test_location_has_package_and_repository():
    lead = _by_rule(_leads(_report()), "CVE-2021-0001")
    assert lead["location"] == "openssl@1.1.1k-1 (ubuntu:20.04)"
    assert lead["extra"]["package_name"] == "openssl"
    assert lead["extra"]["package_version"] == "1.1.1k-1"
    assert lead["extra"]["repository"] == "ubuntu:20.04"
    assert lead["extra"]["kind"] == "vulnerability"


def test_rule_is_cve_name():
    lead = _by_rule(_leads(_report()), "GHSA-xxxx-yyyy-zzzz")
    assert lead["tool_rule_id"] == "GHSA-xxxx-yyyy-zzzz"
    assert "GHSA-xxxx-yyyy-zzzz" in lead["title"]
    assert lead["location"] == "left-pad@1.0.0 (npm)"


def test_description_carried_and_clipped():
    lead = _by_rule(_leads(_report()), "CVE-2021-0001")
    assert lead["description"] == "A flaw was reported in the parsing routine."


def test_links_become_references():
    lead = _by_rule(_leads(_report()), "CVE-2021-0001")
    # space-separated string of URLs is split into distinct references
    assert "https://example.test/cve/CVE-2021-0001" in lead["references"]
    assert "https://example.test/advisory/1" in lead["references"]
    # list form is also accepted
    assert _by_rule(_leads(_report()), "CVE-2022-0003")["references"] == [
        "https://example.test/cve/CVE-2022-0003"
    ]


def test_fixed_in_version_is_neutral_note():
    lead = _by_rule(_leads(_report()), "CVE-2021-0001")
    assert lead["solution"] == "Clair reports a fixed version 1.1.1n-1 (installed 1.1.1k-1)."
    assert lead["extra"]["fixed_in_version"] == "1.1.1n-1"
    # No fixed version -> no solution note and the empty key is dropped from extra.
    other = _by_rule(_leads(_report()), "GHSA-xxxx-yyyy-zzzz")
    assert other["solution"] == ""
    assert "fixed_in_version" not in other["extra"]


# --------------------------------------------------------------------------- #
# Severity mapping
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize(
    "normalized_severity,expected",
    [
        ("Critical", "high"),
        ("High", "high"),
        ("Medium", "medium"),
        ("Low", "low"),
        ("Negligible", "info"),
        ("Unknown", "info"),
        ("totally-made-up", "info"),
        ("", "info"),
    ],
)
def test_severity_mapping(normalized_severity, expected):
    report = {
        "vulnerabilities": {
            "v-1": {
                "name": "CVE-2020-9999",
                "description": "a reported issue",
                "normalized_severity": normalized_severity,
                "package": {"name": "pkg", "version": "1.0"},
                "repository": {"name": "deb"},
            }
        }
    }
    lead = _leads(report)[0]
    assert lead["severity"] == expected
    assert lead["tool_severity"] == normalized_severity


def test_missing_severity_defaults_to_info():
    report = {"vulnerabilities": {"v-1": {
        "name": "CVE-2020-1", "package": {"name": "p", "version": "1"},
    }}}
    lead = _leads(report)[0]
    assert lead["severity"] == "info"
    assert lead["tool_severity"] == ""


def test_severity_mapping_across_report():
    leads = _leads(_report())
    assert _by_rule(leads, "CVE-2021-0001")["severity"] == "high"
    assert _by_rule(leads, "GHSA-xxxx-yyyy-zzzz")["severity"] == "medium"
    assert _by_rule(leads, "CVE-2022-0003")["severity"] == "info"


def test_case_insensitive_severity():
    report = {"vulnerabilities": {"v-1": {
        "name": "CVE-2020-1", "normalized_severity": "hIgH",
        "package": {"name": "p", "version": "1"},
    }}}
    assert _leads(report)[0]["severity"] == "high"


# --------------------------------------------------------------------------- #
# Empty / clean input
# --------------------------------------------------------------------------- #

def test_empty_vulnerabilities_yields_zero_leads():
    result = import_clair('{"vulnerabilities": {}}')
    assert result.issues == []
    assert result.counts == {"high": 0, "medium": 0, "low": 0, "info": 0}
    assert result.meta["vulnerabilities"] == 0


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
    "[]",                            # bare list is not a Clair report
    '{"foo": "bar"}',                # dict without a vulnerabilities object
    '{"vulnerabilities": "nope"}',   # vulnerabilities is not an object
    '{"vulnerabilities": []}',       # vulnerabilities is a list, not an object
])
def test_malformed_or_non_clair_raises_import_error(payload):
    with pytest.raises(ImportError_):
        import_clair(payload)


def test_non_dict_type_raises():
    with pytest.raises(ImportError_):
        import_clair(12345)             # not str/bytes/dict/list


def test_junk_records_are_skipped_not_raised():
    report = {
        "vulnerabilities": {
            "a": 1,
            "b": "x",
            "c": None,
            "d": {},                         # no name and no package name
            "e": {
                "name": "CVE-2020-1", "normalized_severity": "Low",
                "package": {"name": "p", "version": "1"},
            },
        }
    }
    result = import_clair(json.dumps(report))
    assert len(result.issues) == 1
    assert result.skip_counts["vulnerability is not an object"] == 3
    assert result.skip_counts["no name or package name"] == 1


def test_missing_package_or_name_tolerated():
    # name present, package missing: name alone still makes a lead.
    report = {"vulnerabilities": {"x": {"name": "CVE-2020-2", "normalized_severity": "High"}}}
    leads = import_clair(json.dumps(report)).issues
    assert len(leads) == 1
    assert leads[0]["tool_rule_id"] == "CVE-2020-2"
    # package present, name missing: package alone still makes a lead, keyed id as fallback.
    report = {"vulnerabilities": {"only-key": {"package": {"name": "only-pkg", "version": "2"}}}}
    leads = import_clair(json.dumps(report)).issues
    assert len(leads) == 1
    assert leads[0]["location"] == "only-pkg@2"
    assert "only-key" in leads[0]["title"]      # keyed id used as the fallback name


def test_non_dict_package_tolerated():
    report = {"vulnerabilities": {"x": {
        "name": "CVE-2020-3", "normalized_severity": "High", "package": "notadict",
    }}}
    lead = import_clair(json.dumps(report)).issues[0]
    assert lead["location"] == ""           # no usable package coordinates
    assert lead["tool_rule_id"] == "CVE-2020-3"


# --------------------------------------------------------------------------- #
# Bounding
# --------------------------------------------------------------------------- #

def test_oversized_fields_are_bounded():
    report = {"vulnerabilities": {"x": {
        "name": "CVE-2020-1",
        "normalized_severity": "High",
        "description": "B" * 100_000,
        "package": {"name": "p" * 5000, "version": "1"},
        "repository": {"name": "r" * 5000},
    }}}
    lead = import_clair(json.dumps(report)).issues[0]
    assert len(lead["title"]) < 1000
    assert len(lead["description"]) <= 2001
    assert len(lead["location"]) <= 501


def test_vuln_cap_marks_truncated(monkeypatch):
    # Use a tiny cap so the count-bounding path is exercised cheaply.
    monkeypatch.setattr(mod, "MAX_VULNS", 3)
    vulns = {
        f"v-{i:03d}": {
            "name": f"CVE-2020-{i}", "normalized_severity": "Low",
            "package": {"name": "p", "version": str(i)},
        }
        for i in range(10)
    }
    result = import_clair(json.dumps({"vulnerabilities": vulns}))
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
    result = import_clair(json.dumps(_report()), scope=_Scope())
    assert len(result.issues) == 3
    assert any("code or package locations" in w for w in result.warnings)


# --------------------------------------------------------------------------- #
# Determinism (object iteration is sorted for a stable order)
# --------------------------------------------------------------------------- #

def test_deterministic():
    text = json.dumps(_report())
    assert import_clair(text).to_dict() == import_clair(text).to_dict()


def test_output_order_is_sorted_by_key_not_insertion():
    # Two reports with the same entries inserted in different object orders must
    # produce the same lead order (keys are walked sorted).
    a = {"vulnerabilities": {
        "z-key": {"name": "CVE-2020-9", "package": {"name": "p", "version": "9"}},
        "a-key": {"name": "CVE-2020-1", "package": {"name": "p", "version": "1"}},
        "m-key": {"name": "CVE-2020-5", "package": {"name": "p", "version": "5"}},
    }}
    b = {"vulnerabilities": {
        "a-key": a["vulnerabilities"]["a-key"],
        "m-key": a["vulnerabilities"]["m-key"],
        "z-key": a["vulnerabilities"]["z-key"],
    }}
    order_a = [lead["tool_rule_id"] for lead in import_clair(json.dumps(a)).issues]
    order_b = [lead["tool_rule_id"] for lead in import_clair(json.dumps(b)).issues]
    assert order_a == order_b == ["CVE-2020-1", "CVE-2020-5", "CVE-2020-9"]


def test_order_independent_dedup_of_references():
    # A link repeating another must not be carried twice.
    report = {"vulnerabilities": {"x": {
        "name": "CVE-2020-7",
        "normalized_severity": "High",
        "links": "https://example.test/x https://example.test/x",
        "package": {"name": "p", "version": "1"},
    }}}
    assert _leads(report)[0]["references"] == ["https://example.test/x"]


# --------------------------------------------------------------------------- #
# Neutral wording (added/structural text and the full serialized dump)
# --------------------------------------------------------------------------- #

_BANNED = ("vulnerable", "exploit", "verdict")


def test_neutral_added_wording():
    # The module's own added/structural fields carry no attack/verdict wording.
    for lead in _leads(_report()):
        for field in ("title", "solution", "status", "note", "location"):
            text = str(lead[field]).lower()
            for banned in _BANNED:
                assert banned not in text


def test_serialized_dump_is_neutral():
    # With neutral sample input, the whole serialized output stays neutral too.
    dump = json.dumps(import_clair(json.dumps(_report())).to_dict()).lower()
    for banned in _BANNED:
        assert banned not in dump
    assert "not a finding" in dump          # the verify note travels with the output


# --------------------------------------------------------------------------- #
# Redaction (a credential-shaped value never surfaces in output)
# --------------------------------------------------------------------------- #

def test_credential_shaped_description_is_redacted():
    report = {"vulnerabilities": {"x": {
        "name": "CVE-2020-5",
        "normalized_severity": "High",
        "description": 'config loaded with password: "hunter2secretvalue"',
        "package": {"name": "p", "version": "1"},
    }}}
    dump = json.dumps(import_clair(json.dumps(report)).to_dict())
    assert "hunter2secretvalue" not in dump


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
