"""Tests for the offline ``npm audit --json`` importer
(:mod:`raven.importers.npm_audit`).

Every sample report is built inline. No crafted attack string is used anywhere;
the sample free text is deliberately neutral so the serialized output can be
asserted free of attack/verdict wording. npm uses ``vulnerabilities`` and
``vulnerable_versions`` as *input* field names, so neutrality is asserted over
the added/structural text and the clipped echoed values of the *output*, never
over the raw input field names (which the importer never copies into output).
"""
from __future__ import annotations

import json
import pathlib

import pytest

from raven.importers.base import ImportError_
from raven.importers import npm_audit as mod
from raven.importers.npm_audit import DEFAULT_CONFIDENCE, import_npm_audit


# --------------------------------------------------------------------------- #
# Sample reports (built inline, neutral wording only)
# --------------------------------------------------------------------------- #

def _v2_report() -> dict:
    """A realistic npm v7+ (audit schema 2) report: vulnerabilities object."""
    return {
        "auditReportVersion": 2,
        "vulnerabilities": {
            "lodash": {
                "name": "lodash",
                "severity": "high",
                "isDirect": False,
                "via": [
                    {
                        "source": 1065,
                        "name": "lodash",
                        "dependency": "lodash",
                        "title": "Prototype pollution in lodash",
                        "url": "https://example.test/advisories/GHSA-lodash",
                        "severity": "high",
                        "cwe": ["CWE-1321"],
                        "range": "<4.17.12",
                    }
                ],
                "effects": ["express"],
                "range": "<=4.17.11",
                "nodes": ["node_modules/lodash"],
                "fixAvailable": {"name": "lodash", "version": "4.17.21",
                                 "isSemVerMajor": False},
            },
            "minimist": {
                "name": "minimist",
                "severity": "moderate",
                "isDirect": True,
                "via": [
                    {
                        "source": 1179,
                        "name": "minimist",
                        "title": "Argument handling issue in minimist",
                        "url": "https://example.test/advisories/GHSA-minimist",
                        "cwe": ["CWE-88"],
                        "range": "<1.2.3",
                    }
                ],
                "range": "<1.2.3",
                "fixAvailable": True,
            },
            "acorn": {
                "name": "acorn",
                "severity": "low",
                "via": [
                    {
                        "source": 1488,
                        "name": "acorn",
                        "title": "Regular-expression handling issue in acorn",
                        "url": "https://example.test/advisories/GHSA-acorn",
                        "cwe": ["CWE-697"],
                        "range": "<5.7.4",
                    }
                ],
                "range": "<5.7.4",
                "fixAvailable": False,
            },
        },
        "metadata": {"dependencies": {"total": 42}},
    }


def _v1_report() -> dict:
    """A realistic npm v6 (audit schema 1) report: advisories object."""
    return {
        "advisories": {
            "1065": {
                "id": 1065,
                "module_name": "lodash",
                "title": "Prototype pollution in lodash",
                "severity": "high",
                "cwe": "CWE-1321",
                "url": "https://example.test/advisories/1065",
                "vulnerable_versions": "<4.17.12",
                "patched_versions": ">=4.17.12",
                "recommendation": "Upgrade to version 4.17.12 or later",
                "overview": "A prototype pollution issue was reported in lodash.",
                "cves": ["CVE-2020-8203"],
                "findings": [{"version": "4.17.11", "paths": ["lodash", "express>lodash"]}],
            },
            "1179": {
                "id": 1179,
                "module_name": "minimist",
                "title": "Argument handling issue in minimist",
                "severity": "moderate",
                "cwe": ["CWE-88"],
                "url": "https://example.test/advisories/1179",
                "vulnerable_versions": "<1.2.3",
                "patched_versions": ">=1.2.3",
                "recommendation": "Upgrade to version 1.2.3 or later",
                "findings": [{"version": "1.2.0", "paths": ["minimist"]}],
            },
        },
        "metadata": {"totalDependencies": 42},
    }


def _leads(obj, **kw):
    """Import from a JSON string (exercises the stdlib json path) and return leads."""
    text = obj if isinstance(obj, str) else json.dumps(obj)
    return import_npm_audit(text, **kw).issues


def _by_rule(leads, rule_id):
    return next(lead for lead in leads if lead["tool_rule_id"] == rule_id)


# --------------------------------------------------------------------------- #
# Happy path: schema 2 (npm v7+)
# --------------------------------------------------------------------------- #

def test_v2_packages_become_leads():
    leads = _leads(_v2_report())
    assert len(leads) == 3
    assert {lead["tool_rule_id"] for lead in leads} == {"lodash", "minimist", "acorn"}
    for lead in leads:
        assert lead["tool"] == "npm_audit"
        assert lead["status"] == "unverified"
        assert lead["confidence"] == DEFAULT_CONFIDENCE
        assert lead["title"].startswith("npm audit reported")
        assert lead["extra"]["kind"] == "dependency"


def test_v2_via_title_severity_location_and_refs():
    lead = _by_rule(_leads(_v2_report()), "lodash")
    assert "Prototype pollution in lodash" in lead["title"]
    assert lead["severity"] == "high"
    assert lead["tool_severity"] == "high"
    assert lead["location"].startswith("lodash@")
    assert "<=4.17.11" in lead["location"]
    assert lead["cwe"] == ["CWE-1321"]
    assert "https://example.test/advisories/GHSA-lodash" in lead["references"]
    assert lead["extra"]["package"] == "lodash"
    assert lead["extra"]["range"] == "<=4.17.11"
    assert lead["extra"]["advisory_sources"] == [1065]


def test_v2_severity_across_report():
    leads = _leads(_v2_report())
    assert _by_rule(leads, "lodash")["severity"] == "high"
    assert _by_rule(leads, "minimist")["severity"] == "medium"      # moderate -> medium
    assert _by_rule(leads, "acorn")["severity"] == "low"


def test_v2_fix_available_becomes_note():
    leads = _leads(_v2_report())
    # object form: the fixed name@version is named
    lodash = _by_rule(leads, "lodash")["solution"]
    assert "lodash@4.17.21" in lodash
    # boolean true / false forms
    assert "fix is available" in _by_rule(leads, "minimist")["solution"]
    assert "no automatic fix is available" in _by_rule(leads, "acorn")["solution"]


def test_v2_via_strings_only_fall_back_to_package_name():
    report = {
        "vulnerabilities": {
            "pkg": {
                "name": "pkg",
                "severity": "high",
                "via": ["dep-a", "dep-b"],
                "range": "*",
                "fixAvailable": True,
            }
        }
    }
    lead = _leads(report)[0]
    assert lead["title"] == "npm audit reported: pkg"
    assert lead["extra"]["via"] == ["dep-a", "dep-b"]


# --------------------------------------------------------------------------- #
# Happy path: schema 1 (npm v6)
# --------------------------------------------------------------------------- #

def test_v1_advisories_become_leads():
    leads = _leads(_v1_report())
    assert len(leads) == 2
    assert {lead["tool_rule_id"] for lead in leads} == {"lodash", "minimist"}
    lodash = _by_rule(leads, "lodash")
    assert lodash["tool"] == "npm_audit"
    assert lodash["severity"] == "high"
    assert lodash["location"].startswith("lodash@")
    assert "<4.17.12" in lodash["location"]
    assert lodash["cwe"] == ["CWE-1321"]
    assert lodash["extra"]["cve"] == ["CVE-2020-8203"]
    assert lodash["extra"]["installed_versions"] == ["4.17.11"]
    assert "lodash" in lodash["extra"]["paths"]
    assert "https://example.test/advisories/1065" in lodash["references"]


def test_v1_cwe_string_and_list_both_parsed():
    leads = _leads(_v1_report())
    assert _by_rule(leads, "lodash")["cwe"] == ["CWE-1321"]     # from a string
    assert _by_rule(leads, "minimist")["cwe"] == ["CWE-88"]     # from a list


def test_v1_patched_and_recommendation_become_note():
    lead = _by_rule(_leads(_v1_report()), "lodash")
    assert ">=4.17.12" in lead["solution"]
    assert "Upgrade to version 4.17.12 or later" in lead["solution"]


def test_v1_severity_moderate_maps_medium():
    assert _by_rule(_leads(_v1_report()), "minimist")["severity"] == "medium"


# --------------------------------------------------------------------------- #
# Severity mapping (explicit, both ends, incl. moderate -> medium)
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize(
    "tool_severity,expected",
    [
        ("critical", "high"),
        ("high", "high"),
        ("moderate", "medium"),
        ("low", "low"),
        ("info", "info"),
        ("Moderate", "medium"),         # case-insensitive
        ("CRITICAL", "high"),
        ("unknown", "info"),
        ("totally-made-up", "info"),
        ("", "info"),
    ],
)
def test_severity_mapping(tool_severity, expected):
    report = {
        "vulnerabilities": {
            "pkg": {
                "name": "pkg",
                "severity": tool_severity,
                "via": [{"source": 1, "title": "a reported issue",
                         "url": "https://example.test/a", "cwe": ["CWE-79"]}],
                "range": "<1.0.0",
                "fixAvailable": True,
            }
        }
    }
    assert _leads(report)[0]["severity"] == expected


# --------------------------------------------------------------------------- #
# Empty / clean input -> zero leads
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("payload", ['{"vulnerabilities": {}}', '{"advisories": {}}'])
def test_empty_yields_zero_leads(payload):
    result = import_npm_audit(payload)
    assert result.issues == []
    assert result.counts == {"high": 0, "medium": 0, "low": 0, "info": 0}


# --------------------------------------------------------------------------- #
# Malformed / non-npm input -> clean ImportError_, never a crash
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("payload", [
    "{not json",
    "",
    "   ",
    "123",
    '"a string"',
    "true",
    "null",
    "[]",                                 # a list is never npm audit output
    '{"foo": "bar"}',                     # no vulnerabilities/advisories object
    '{"vulnerabilities": []}',            # snyk-shaped (a list), not npm v7+
    '{"vulnerabilities": "nope"}',        # not an object
    '{"advisories": []}',                 # advisories must be an object
])
def test_malformed_or_non_npm_raises_import_error(payload):
    with pytest.raises(ImportError_):
        import_npm_audit(payload)


def test_non_dict_input_raises():
    with pytest.raises(ImportError_):
        import_npm_audit(12345)           # not str/bytes/dict/list


def test_junk_records_are_skipped_not_raised():
    report = {
        "vulnerabilities": {
            "bad1": 1,
            "bad2": "x",
            "bad3": None,
            "ok": {"name": "ok", "severity": "low",
                   "via": [{"source": 9, "title": "ok", "url": "https://example.test/ok"}],
                   "range": "<1", "fixAvailable": True},
        }
    }
    result = import_npm_audit(json.dumps(report))
    assert len(result.issues) == 1
    assert result.skip_counts["package is not an object"] == 3


def test_junk_records_skipped_schema1():
    report = {
        "advisories": {
            "1": 1,
            "2": None,
            "3": {"id": 3, "module_name": "p", "title": "t", "severity": "low",
                  "vulnerable_versions": "<1"},
        }
    }
    result = import_npm_audit(json.dumps(report))
    assert len(result.issues) == 1
    assert result.skip_counts["advisory is not an object"] == 2


# --------------------------------------------------------------------------- #
# Bounding
# --------------------------------------------------------------------------- #

def test_oversized_fields_are_bounded():
    report = {
        "vulnerabilities": {
            "big": {
                "name": "p" * 5_000,
                "severity": "high",
                "via": [{"source": 1, "title": "A" * 100_000,
                         "url": "https://example.test/x"}]
                + [f"dep-{i}" for i in range(2_000)],
                "range": "r" * 5_000,
                "fixAvailable": True,
            }
        }
    }
    lead = import_npm_audit(json.dumps(report)).issues[0]
    assert len(lead["title"]) < 1_000
    assert len(lead["location"]) <= 501
    assert len(lead["extra"]["via"]) <= mod.MAX_VIA


def test_entry_cap_marks_truncated(monkeypatch):
    monkeypatch.setattr(mod, "MAX_ENTRIES", 3)
    report = {
        "vulnerabilities": {
            f"pkg{i}": {"name": f"pkg{i}", "severity": "low",
                        "via": [{"source": i, "title": "t",
                                 "url": "https://example.test/t"}],
                        "range": "<1", "fixAvailable": True}
            for i in range(10)
        }
    }
    result = import_npm_audit(json.dumps(report))
    assert result.truncated is True
    assert len(result.issues) == 3
    assert any("package limit" in w for w in result.warnings)


# --------------------------------------------------------------------------- #
# Deduplication (same module + title collapses, instances counts)
# --------------------------------------------------------------------------- #

def test_same_module_and_title_collapse_schema1():
    report = {
        "advisories": {
            "1065": {
                "id": 1065, "module_name": "lodash",
                "title": "Prototype pollution in lodash", "severity": "high",
                "vulnerable_versions": "<4.17.12",
            },
            "9999": {
                # a duplicate advisory for the same module + title, different id
                "id": 9999, "module_name": "lodash",
                "title": "Prototype pollution in lodash", "severity": "high",
                "vulnerable_versions": "<4.17.12",
            },
            "1179": {
                "id": 1179, "module_name": "minimist",
                "title": "Argument handling issue in minimist", "severity": "moderate",
                "vulnerable_versions": "<1.2.3",
            },
        }
    }
    leads = _leads(report)
    assert len(leads) == 2
    assert _by_rule(leads, "lodash")["instances"] == 2
    assert _by_rule(leads, "minimist")["instances"] == 1


def test_distinct_titles_are_not_collapsed():
    report = {
        "advisories": {
            "1": {"id": 1, "module_name": "lodash", "title": "first issue",
                  "severity": "high", "vulnerable_versions": "<1"},
            "2": {"id": 2, "module_name": "lodash", "title": "second issue",
                  "severity": "low", "vulnerable_versions": "<2"},
        }
    }
    assert len(_leads(report)) == 2


def test_duplicate_via_urls_deduped():
    report = {
        "vulnerabilities": {
            "pkg": {
                "name": "pkg", "severity": "high", "range": "<1", "fixAvailable": True,
                "via": [
                    {"source": 1, "title": "an issue", "url": "https://example.test/x",
                     "cwe": ["CWE-79"]},
                    {"source": 1, "title": "an issue", "url": "https://example.test/x",
                     "cwe": ["CWE-79"]},
                ],
            }
        }
    }
    lead = _leads(report)[0]
    assert lead["references"] == ["https://example.test/x"]
    assert lead["cwe"] == ["CWE-79"]


# --------------------------------------------------------------------------- #
# Scope is not applied to package/dependency locations
# --------------------------------------------------------------------------- #

class _Scope:
    def allows_url(self, url):
        return True

    def allows_host(self, host):
        return True


def test_scope_kept_but_warned():
    result = import_npm_audit(json.dumps(_v2_report()), scope=_Scope())
    assert len(result.issues) == 3
    assert any("code or package locations" in w for w in result.warnings)


# --------------------------------------------------------------------------- #
# Determinism / order-independence
# --------------------------------------------------------------------------- #

def test_deterministic_v2():
    text = json.dumps(_v2_report())
    assert import_npm_audit(text).to_dict() == import_npm_audit(text).to_dict()


def test_deterministic_v1():
    text = json.dumps(_v1_report())
    assert import_npm_audit(text).to_dict() == import_npm_audit(text).to_dict()


# --------------------------------------------------------------------------- #
# Redaction (a credential-shaped value never appears in output)
# --------------------------------------------------------------------------- #

def test_credential_shaped_value_is_redacted():
    report = {
        "advisories": {
            "1": {
                "id": 1, "module_name": "p", "title": "an issue", "severity": "low",
                "vulnerable_versions": "<1",
                "overview": "token=abcdef0123456789abcdef0123456789 in the lockfile",
            }
        }
    }
    dump = json.dumps(import_npm_audit(json.dumps(report)).to_dict())
    assert "abcdef0123456789abcdef0123456789" not in dump
    assert "redacted" in dump.lower()


# --------------------------------------------------------------------------- #
# Neutral wording (added/structural text and clipped echoed values)
# --------------------------------------------------------------------------- #

_BANNED = ("vulnerable", "exploit", "verdict")


def test_neutral_added_wording():
    for report in (_v2_report(), _v1_report()):
        for lead in _leads(report):
            for field in ("title", "solution", "status", "note"):
                text = str(lead[field]).lower()
                for banned in _BANNED:
                    assert banned not in text


@pytest.mark.parametrize("report_fn", [_v2_report, _v1_report])
def test_serialized_dump_is_neutral(report_fn):
    # The inline sample text is neutral by construction; assert the whole dump,
    # which proves no input field name (vulnerabilities/vulnerable_versions) is
    # echoed into the output as added or structural text.
    dump = json.dumps(import_npm_audit(json.dumps(report_fn())).to_dict()).lower()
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
