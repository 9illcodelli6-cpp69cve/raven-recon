"""Tests for the offline pip-audit JSON importer (:mod:`raven.importers.pip_audit`).

Every sample report is built inline. No crafted attack string is used anywhere;
the sample free text is deliberately neutral so the serialized output can be
asserted free of attack/verdict wording. pip-audit uses ``vulns`` as a field
name, so neutrality is asserted over the added/structural text and the clipped
echoed values, never over the raw input field names.
"""
from __future__ import annotations

import json
import pathlib

import pytest

from raven.importers.base import ImportError_
from raven.importers import pip_audit as mod
from raven.importers.pip_audit import (
    DEFAULT_CONFIDENCE,
    REVIEW_PRIORITY,
    SEVERITY_NOTE,
    import_pip_audit,
)


# --------------------------------------------------------------------------- #
# Sample reports (built inline, neutral wording only)
# --------------------------------------------------------------------------- #

def _report() -> dict:
    return {
        "dependencies": [
            {
                "name": "flask",
                "version": "0.12.2",
                "vulns": [
                    {
                        "id": "PYSEC-2019-179",
                        "fix_versions": ["1.0"],
                        "description": "A reported issue in the Flask package.",
                        "aliases": ["CVE-2019-1010083", "GHSA-5wv5-4vpf-pj6m"],
                    },
                    {
                        "id": "PYSEC-2018-66",
                        "fix_versions": ["0.12.3", "1.0"],
                        "description": "Another reported issue in the Flask package.",
                        "aliases": ["CVE-2018-1000656"],
                    },
                ],
            },
            {
                "name": "jinja2",
                "version": "2.10",
                "vulns": [
                    {
                        "id": "GHSA-462w-v97r-4m45",
                        "fix_versions": ["2.10.1"],
                        "description": "A reported issue in the Jinja2 package.",
                        "aliases": ["CVE-2019-10906"],
                    },
                ],
            },
            {
                # A clean dependency: empty vulns, so it contributes no lead.
                "name": "requests",
                "version": "2.25.1",
                "vulns": [],
            },
        ],
    }


def _bare_report() -> list:
    """The same data as the bare-array top-level shape."""
    return _report()["dependencies"]


def _leads(obj, **kw):
    """Import from a JSON string (exercises the stdlib json path) and return leads."""
    text = obj if isinstance(obj, str) else json.dumps(obj)
    return import_pip_audit(text, **kw).issues


def _by_rule(leads, rule_id):
    return next(lead for lead in leads if lead["tool_rule_id"] == rule_id)


# --------------------------------------------------------------------------- #
# Happy path (wrapped object shape)
# --------------------------------------------------------------------------- #

def test_vulns_become_leads():
    leads = _leads(_report())
    assert len(leads) == 3                      # the empty-vulns dependency is skipped
    rules = {lead["tool_rule_id"] for lead in leads}
    assert rules == {"PYSEC-2019-179", "PYSEC-2018-66", "GHSA-462w-v97r-4m45"}
    for lead in leads:
        assert lead["tool"] == "pip-audit"
        assert lead["status"] == "unverified"
        assert lead["confidence"] == DEFAULT_CONFIDENCE
        assert lead["title"].startswith("pip-audit reported")


def test_location_is_name_at_version():
    lead = _by_rule(_leads(_report()), "PYSEC-2019-179")
    assert lead["location"] == "flask@0.12.2"
    assert lead["extra"]["package_name"] == "flask"
    assert lead["extra"]["version"] == "0.12.2"
    assert lead["extra"]["kind"] == "dependency"
    assert lead["extra"]["ecosystem"] == "PyPI"


def test_description_carried_and_clipped():
    lead = _by_rule(_leads(_report()), "GHSA-462w-v97r-4m45")
    assert lead["description"] == "A reported issue in the Jinja2 package."


def test_aliases_and_cve_carried_as_references():
    lead = _by_rule(_leads(_report()), "PYSEC-2019-179")
    assert lead["extra"]["aliases"] == ["CVE-2019-1010083", "GHSA-5wv5-4vpf-pj6m"]
    assert lead["extra"]["cve"] == ["CVE-2019-1010083"]


def test_cve_id_itself_is_extracted():
    report = {"dependencies": [{
        "name": "pkg", "version": "1.0",
        "vulns": [{"id": "CVE-2021-23336", "description": "an issue",
                   "fix_versions": ["1.1"], "aliases": []}],
    }]}
    lead = _leads(report)[0]
    assert lead["extra"]["cve"] == ["CVE-2021-23336"]


def test_fix_versions_become_remediation_note():
    lead = _by_rule(_leads(_report()), "PYSEC-2019-179")
    assert "1.0" in lead["solution"]
    assert "0.12.2" in lead["solution"]          # installed version named
    # Several fixed versions are all named.
    multi = _by_rule(_leads(_report()), "PYSEC-2018-66")
    assert "0.12.3" in multi["solution"] and "1.0" in multi["solution"]


def test_empty_fix_versions_carries_no_note():
    report = {"dependencies": [{
        "name": "pkg", "version": "1.0",
        "vulns": [{"id": "PYSEC-X", "description": "an issue",
                   "fix_versions": [], "aliases": []}],
    }]}
    assert _leads(report)[0]["solution"] == ""


# --------------------------------------------------------------------------- #
# Neutral review priority (pip-audit does not rate)
# --------------------------------------------------------------------------- #

def test_review_priority_is_neutral_medium_with_note():
    for lead in _leads(_report()):
        assert lead["severity"] == REVIEW_PRIORITY == "medium"
        assert lead["tool_severity"] == ""
        assert lead["extra"]["severity_note"] == SEVERITY_NOTE


# --------------------------------------------------------------------------- #
# Top-level shape variants (bare array vs wrapped object)
# --------------------------------------------------------------------------- #

def test_bare_array_shape():
    leads = _leads(_bare_report())
    assert len(leads) == 3
    assert {lead["tool_rule_id"] for lead in leads} == {
        "PYSEC-2019-179", "PYSEC-2018-66", "GHSA-462w-v97r-4m45"}


def test_wrapped_and_bare_agree():
    wrapped = import_pip_audit(json.dumps(_report())).to_dict()["issues"]
    bare = import_pip_audit(json.dumps(_bare_report())).to_dict()["issues"]
    assert wrapped == bare


# --------------------------------------------------------------------------- #
# Deduplication of repeated id+package
# --------------------------------------------------------------------------- #

def test_repeated_id_and_package_collapse():
    report = {"dependencies": [
        {"name": "dup", "version": "1.0.0",
         "vulns": [{"id": "PYSEC-DUP", "description": "an issue",
                    "fix_versions": ["1.1"], "aliases": []}]},
        {"name": "dup", "version": "1.0.0",
         "vulns": [{"id": "PYSEC-DUP", "description": "an issue",
                    "fix_versions": ["1.1"], "aliases": []}]},
        {"name": "other", "version": "3.0.0",
         "vulns": [{"id": "PYSEC-OTHER", "description": "another issue",
                    "fix_versions": [], "aliases": []}]},
    ]}
    leads = _leads(report)
    assert len(leads) == 2
    assert _by_rule(leads, "PYSEC-DUP")["instances"] == 2


# --------------------------------------------------------------------------- #
# Empty / clean input -> zero leads
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("payload", ['{"dependencies": []}', "[]"])
def test_empty_yields_zero_leads(payload):
    result = import_pip_audit(payload)
    assert result.issues == []
    assert result.counts == {"high": 0, "medium": 0, "low": 0, "info": 0}


def test_dependency_with_empty_vulns_is_skipped():
    report = {"dependencies": [{"name": "clean", "version": "1.0", "vulns": []}]}
    assert import_pip_audit(json.dumps(report)).issues == []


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
    '{"foo": "bar"}',                 # dict without a dependencies array
    '{"dependencies": "nope"}',       # dependencies is not a list
])
def test_malformed_or_non_pip_audit_raises_import_error(payload):
    with pytest.raises(ImportError_):
        import_pip_audit(payload)


def test_non_dict_input_raises():
    with pytest.raises(ImportError_):
        import_pip_audit(12345)               # not str/bytes/dict/list


def test_junk_records_are_skipped_not_raised():
    # bare array of non-dicts -> zero leads, each counted as skipped
    result = import_pip_audit("[1, 2, null]")
    assert result.issues == []
    assert result.skip_counts["dependency is not an object"] == 3
    # non-dict entries inside the vulns array are skipped, valid ones kept
    report = {"dependencies": [{
        "name": "p", "version": "1",
        "vulns": [1, "x", None,
                  {"id": "PYSEC-OK", "description": "ok",
                   "fix_versions": [], "aliases": []}],
    }]}
    result = import_pip_audit(json.dumps(report))
    assert len(result.issues) == 1
    assert result.skip_counts["vuln is not an object"] == 3


def test_missing_identity_is_skipped():
    # a vuln with neither id nor a package name is skipped, not raised
    report = {"dependencies": [{"vulns": [{"description": "an issue"}]}]}
    result = import_pip_audit(json.dumps(report))
    assert result.issues == []
    assert result.skip_counts["no id or package name"] == 1


# --------------------------------------------------------------------------- #
# Bounding
# --------------------------------------------------------------------------- #

def test_oversized_fields_are_bounded():
    report = {"dependencies": [{
        "name": "p" * 5_000,
        "version": "1",
        "vulns": [{
            "id": "PYSEC-BIG",
            "description": "B" * 100_000,
            "fix_versions": [f"{i}.0" for i in range(500)],
            "aliases": [f"CVE-2020-{i:04d}" for i in range(500)],
        }],
    }]}
    lead = import_pip_audit(json.dumps(report)).issues[0]
    assert len(lead["title"]) < 1_000
    assert len(lead["description"]) <= 2_001
    assert len(lead["location"]) <= 501
    assert len(lead["extra"]["aliases"]) <= mod.MAX_ALIASES
    assert len(lead["extra"]["fix_versions"]) <= mod.MAX_FIXED


def test_dependency_cap_marks_truncated(monkeypatch):
    monkeypatch.setattr(mod, "MAX_DEPENDENCIES", 3)
    deps = [
        {"name": f"p{i}", "version": "1",
         "vulns": [{"id": f"PYSEC-{i}", "description": "t",
                    "fix_versions": [], "aliases": []}]}
        for i in range(10)
    ]
    result = import_pip_audit(json.dumps(deps))
    assert result.truncated is True
    assert len(result.issues) == 3
    assert any("dependency limit" in w for w in result.warnings)


# --------------------------------------------------------------------------- #
# Scope is not applied to package locations
# --------------------------------------------------------------------------- #

class _Scope:
    def allows_url(self, url):
        return True

    def allows_host(self, host):
        return True


def test_scope_kept_but_warned():
    result = import_pip_audit(json.dumps(_report()), scope=_Scope())
    assert len(result.issues) == 3
    assert any("code or package locations" in w for w in result.warnings)


# --------------------------------------------------------------------------- #
# Determinism / order-independence
# --------------------------------------------------------------------------- #

def test_deterministic():
    text = json.dumps(_report())
    assert import_pip_audit(text).to_dict() == import_pip_audit(text).to_dict()


def test_order_independent_dedup_of_aliases():
    report = {"dependencies": [{
        "name": "p", "version": "1",
        "vulns": [{"id": "PYSEC-REF", "description": "an issue",
                   "fix_versions": [],
                   "aliases": ["CVE-2020-1111", "CVE-2020-1111", "GHSA-aaaa-bbbb-cccc"]}],
    }]}
    lead = _leads(report)[0]
    assert lead["extra"]["aliases"] == ["CVE-2020-1111", "GHSA-aaaa-bbbb-cccc"]


# --------------------------------------------------------------------------- #
# Redaction (a credential-shaped value never appears in output)
# --------------------------------------------------------------------------- #

def test_credential_shaped_value_is_redacted():
    report = {"dependencies": [{
        "name": "p", "version": "1",
        "vulns": [{
            "id": "PYSEC-SECRET",
            "description": "token=abcdef0123456789abcdef0123456789 seen in a lockfile",
            "fix_versions": [], "aliases": [],
        }],
    }]}
    dump = json.dumps(import_pip_audit(json.dumps(report)).to_dict())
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
        assert all(banned not in lead["extra"]["severity_note"].lower()
                   for banned in _BANNED)


def test_serialized_dump_is_neutral():
    # The inline sample text is neutral by construction; assert the whole dump.
    dump = json.dumps(import_pip_audit(json.dumps(_report())).to_dict()).lower()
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
