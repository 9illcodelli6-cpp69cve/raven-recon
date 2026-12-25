"""Tests for the offline safety JSON importer (:mod:`raven.importers.safety`).

Every sample report is built inline. No crafted attack string is used anywhere;
the sample free text is deliberately neutral so the serialized output can be
asserted free of attack/verdict wording. safety uses ``vulnerabilities`` and
``vulnerable_spec`` as field names, so neutrality is asserted over the
added/structural text and the clipped echoed values, never over the raw input
field names.
"""
from __future__ import annotations

import json
import pathlib

import pytest

from raven.importers.base import ImportError_
from raven.importers import safety as mod
from raven.importers.safety import (
    DEFAULT_CONFIDENCE,
    REVIEW_PRIORITY,
    SEVERITY_NOTE,
    import_safety,
)


# --------------------------------------------------------------------------- #
# Sample reports (built inline, neutral wording only)
# --------------------------------------------------------------------------- #

def _object_report() -> dict:
    """The modern top-level object shape, with a ``vulnerabilities`` array."""
    return {
        "vulnerabilities": [
            {
                "package_name": "flask",
                "analyzed_version": "0.12.2",
                "vulnerability_id": "25853",
                "advisory": "A reported issue in the Flask package.",
                "vulnerable_spec": "<0.12.3",
                "CVE": "CVE-2018-1000656",
                "severity": "high",
                "more_info_url": "https://pyup.io/v/25853/f17",
            },
            {
                "package_name": "jinja2",
                "analyzed_version": "2.10",
                "vulnerability_id": "CVE-2019-10906",
                "advisory": "A reported issue in the Jinja2 package.",
                "vulnerable_spec": "<2.10.1",
                "CVE": "CVE-2019-10906",
                "severity": None,
                "more_info_url": "https://pyup.io/v/37521/f17",
            },
            {
                "package_name": "requests",
                "analyzed_version": "2.19.1",
                "vulnerability_id": "38414",
                "advisory": "A reported issue in the Requests package.",
                "vulnerable_spec": ">=2.3.0,<2.20.0",
                "CVE": None,
                "severity": "medium",
                "more_info_url": "https://pyup.io/v/38414/f17",
            },
        ],
    }


def _array_report() -> list:
    """The very old bare-array shape: 5-element lists."""
    return [
        ["flask", "<0.12.3", "0.12.2",
         "A reported issue in the Flask package.", "25853"],
        ["jinja2", "<2.10.1", "2.10",
         "A reported issue in the Jinja2 package.", "CVE-2019-10906"],
    ]


def _leads(obj, **kw):
    """Import from a JSON string (exercises the stdlib json path) and return leads."""
    text = obj if isinstance(obj, str) else json.dumps(obj)
    return import_safety(text, **kw).issues


def _by_rule(leads, rule_id):
    return next(lead for lead in leads if lead["tool_rule_id"] == rule_id)


# --------------------------------------------------------------------------- #
# Happy path (object shape)
# --------------------------------------------------------------------------- #

def test_vulns_become_leads():
    leads = _leads(_object_report())
    assert len(leads) == 3
    rules = {lead["tool_rule_id"] for lead in leads}
    assert rules == {"25853", "CVE-2019-10906", "38414"}
    for lead in leads:
        assert lead["tool"] == "safety"
        assert lead["status"] == "unverified"
        assert lead["confidence"] == DEFAULT_CONFIDENCE
        assert lead["title"].startswith("safety reported")


def test_location_is_name_at_version():
    lead = _by_rule(_leads(_object_report()), "25853")
    assert lead["location"] == "flask@0.12.2"
    assert lead["extra"]["package_name"] == "flask"
    assert lead["extra"]["version"] == "0.12.2"
    assert lead["extra"]["kind"] == "dependency"
    assert lead["extra"]["ecosystem"] == "PyPI"


def test_advisory_carried_as_description():
    lead = _by_rule(_leads(_object_report()), "25853")
    assert lead["description"] == "A reported issue in the Flask package."


def test_cve_and_more_info_url_as_references():
    lead = _by_rule(_leads(_object_report()), "25853")
    assert lead["extra"]["cve"] == ["CVE-2018-1000656"]
    assert any("pyup.io/v/25853" in ref for ref in lead["references"])


def test_cve_id_itself_is_extracted():
    # when the vulnerability_id is itself a CVE, it lands in extra.cve too
    lead = _by_rule(_leads(_object_report()), "CVE-2019-10906")
    assert lead["extra"]["cve"] == ["CVE-2019-10906"]


def test_vulnerable_spec_becomes_affected_range_note():
    lead = _by_rule(_leads(_object_report()), "25853")
    assert lead["extra"]["affected_spec"] == "<0.12.3"
    assert "<0.12.3" in lead["solution"]
    assert "0.12.2" in lead["solution"]          # installed version named


def test_empty_spec_carries_no_note():
    report = {"vulnerabilities": [{
        "package_name": "pkg", "analyzed_version": "1.0",
        "vulnerability_id": "X", "advisory": "an issue",
        "vulnerable_spec": "", "severity": None,
    }]}
    lead = _leads(report)[0]
    assert lead["solution"] == ""
    assert lead["extra"].get("affected_spec", "") == ""


# --------------------------------------------------------------------------- #
# Severity: present (mapped) vs null (neutral + unrated note)
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("word,expected", [
    ("critical", "high"), ("high", "high"),
    ("medium", "medium"), ("moderate", "medium"),
    ("low", "low"),
])
def test_present_severity_maps(word, expected):
    report = {"vulnerabilities": [{
        "package_name": "p", "analyzed_version": "1", "vulnerability_id": "ID",
        "advisory": "an issue", "vulnerable_spec": "<1", "severity": word,
    }]}
    lead = _leads(report)[0]
    assert lead["severity"] == expected
    assert lead["tool_severity"] == word
    # a rated entry carries no unrated placeholder note
    assert "severity_note" not in lead["extra"]


def test_null_severity_is_neutral_medium_with_note():
    lead = _by_rule(_leads(_object_report()), "CVE-2019-10906")   # severity null
    assert lead["severity"] == REVIEW_PRIORITY == "medium"
    assert lead["tool_severity"] == ""
    assert lead["extra"]["severity_note"] == SEVERITY_NOTE


def test_unrecognised_severity_falls_back_to_neutral():
    report = {"vulnerabilities": [{
        "package_name": "p", "analyzed_version": "1", "vulnerability_id": "ID",
        "advisory": "an issue", "vulnerable_spec": "<1", "severity": "unknown",
    }]}
    lead = _leads(report)[0]
    assert lead["severity"] == "medium"
    assert lead["tool_severity"] == ""
    assert lead["extra"]["severity_note"] == SEVERITY_NOTE


# --------------------------------------------------------------------------- #
# Bare-array (very old) shape
# --------------------------------------------------------------------------- #

def test_bare_array_shape():
    leads = _leads(_array_report())
    assert len(leads) == 2
    assert {lead["tool_rule_id"] for lead in leads} == {"25853", "CVE-2019-10906"}
    lead = _by_rule(leads, "25853")
    assert lead["location"] == "flask@0.12.2"
    assert lead["description"] == "A reported issue in the Flask package."
    assert "<0.12.3" in lead["solution"]
    # no severity in the old shape -> neutral medium with unrated note
    assert lead["severity"] == "medium"
    assert lead["extra"]["severity_note"] == SEVERITY_NOTE


def test_bare_array_cve_id_extracted():
    lead = _by_rule(_leads(_array_report()), "CVE-2019-10906")
    assert lead["extra"]["cve"] == ["CVE-2019-10906"]


def test_short_array_row_handled():
    # fewer than five elements: parse what is present, no crash
    result = import_safety(json.dumps([["pkg", "<1.0", "0.9"]]))
    assert len(result.issues) == 1
    lead = result.issues[0]
    assert lead["location"] == "pkg@0.9"
    assert lead["description"] == ""


# --------------------------------------------------------------------------- #
# Deduplication of repeated identifier + package
# --------------------------------------------------------------------------- #

def test_repeated_id_and_package_collapse():
    report = {"vulnerabilities": [
        {"package_name": "dup", "analyzed_version": "1.0.0",
         "vulnerability_id": "ID-DUP", "advisory": "an issue",
         "vulnerable_spec": "<1.1", "severity": None},
        {"package_name": "dup", "analyzed_version": "1.0.0",
         "vulnerability_id": "ID-DUP", "advisory": "an issue",
         "vulnerable_spec": "<1.1", "severity": None},
        {"package_name": "other", "analyzed_version": "3.0.0",
         "vulnerability_id": "ID-OTHER", "advisory": "another issue",
         "vulnerable_spec": "<3.1", "severity": None},
    ]}
    leads = _leads(report)
    assert len(leads) == 2
    assert _by_rule(leads, "ID-DUP")["instances"] == 2


# --------------------------------------------------------------------------- #
# Empty / clean input -> zero leads
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("payload", ['{"vulnerabilities": []}', "[]"])
def test_empty_yields_zero_leads(payload):
    result = import_safety(payload)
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
    '{"foo": "bar"}',                     # dict without a vulnerabilities array
    '{"vulnerabilities": "nope"}',        # vulnerabilities is not a list
])
def test_malformed_or_non_safety_raises_import_error(payload):
    with pytest.raises(ImportError_):
        import_safety(payload)


def test_non_dict_input_raises():
    with pytest.raises(ImportError_):
        import_safety(12345)              # not str/bytes/dict/list


def test_junk_records_are_skipped_not_raised():
    # bare array of non-lists -> zero leads, each counted as skipped
    result = import_safety("[1, 2, null]")
    assert result.issues == []
    assert result.skip_counts["entry is not a list"] == 3
    # non-dict entries inside the object vulnerabilities array are skipped
    report = {"vulnerabilities": [
        1, "x", None,
        {"package_name": "p", "analyzed_version": "1",
         "vulnerability_id": "OK", "advisory": "ok",
         "vulnerable_spec": "<1", "severity": None},
    ]}
    result = import_safety(json.dumps(report))
    assert len(result.issues) == 1
    assert result.skip_counts["entry is not an object"] == 3


def test_missing_identity_is_skipped():
    # an object entry with neither id nor package name is skipped, not raised
    report = {"vulnerabilities": [{"advisory": "an issue", "vulnerable_spec": "<1"}]}
    result = import_safety(json.dumps(report))
    assert result.issues == []
    assert result.skip_counts["no identifier or package name"] == 1


# --------------------------------------------------------------------------- #
# Bounding
# --------------------------------------------------------------------------- #

def test_oversized_fields_are_bounded():
    report = {"vulnerabilities": [{
        "package_name": "p" * 5_000,
        "analyzed_version": "1",
        "vulnerability_id": "BIG",
        "advisory": "B" * 100_000,
        "vulnerable_spec": "<" + "9" * 5_000,
        "severity": None,
    }]}
    lead = import_safety(json.dumps(report)).issues[0]
    assert len(lead["title"]) < 1_000
    assert len(lead["description"]) <= 2_001
    assert len(lead["location"]) <= 501
    assert len(lead["extra"]["affected_spec"]) <= mod.MAX_SPEC_CHARS


def test_entry_cap_marks_truncated(monkeypatch):
    monkeypatch.setattr(mod, "MAX_ENTRIES", 3)
    vulns = [
        {"package_name": f"p{i}", "analyzed_version": "1",
         "vulnerability_id": f"ID-{i}", "advisory": "t",
         "vulnerable_spec": "<1", "severity": None}
        for i in range(10)
    ]
    result = import_safety(json.dumps({"vulnerabilities": vulns}))
    assert result.truncated is True
    assert len(result.issues) == 3
    assert any("entry limit" in w for w in result.warnings)


# --------------------------------------------------------------------------- #
# Scope is not applied to package locations
# --------------------------------------------------------------------------- #

class _Scope:
    def allows_url(self, url):
        return True

    def allows_host(self, host):
        return True


def test_scope_kept_but_warned():
    result = import_safety(json.dumps(_object_report()), scope=_Scope())
    assert len(result.issues) == 3
    assert any("code or package locations" in w for w in result.warnings)


# --------------------------------------------------------------------------- #
# Determinism / order-independence
# --------------------------------------------------------------------------- #

def test_deterministic():
    text = json.dumps(_object_report())
    assert import_safety(text).to_dict() == import_safety(text).to_dict()


def test_both_shapes_agree_on_shared_entries():
    obj = _by_rule(_leads(_object_report()), "25853")
    arr = _by_rule(_leads(_array_report()), "25853")
    # location, description and the affected-range note match across shapes
    assert obj["location"] == arr["location"]
    assert obj["description"] == arr["description"]
    assert obj["solution"] == arr["solution"]


# --------------------------------------------------------------------------- #
# Redaction (a credential-shaped value never appears in output)
# --------------------------------------------------------------------------- #

def test_credential_shaped_value_is_redacted():
    report = {"vulnerabilities": [{
        "package_name": "p", "analyzed_version": "1",
        "vulnerability_id": "SECRET",
        "advisory": "token=abcdef0123456789abcdef0123456789 seen in a lockfile",
        "vulnerable_spec": "<1", "severity": None,
    }]}
    dump = json.dumps(import_safety(json.dumps(report)).to_dict())
    assert "abcdef0123456789abcdef0123456789" not in dump
    assert "redacted" in dump.lower()


# --------------------------------------------------------------------------- #
# Neutral wording (added/structural text and clipped echoed values)
# --------------------------------------------------------------------------- #

_BANNED = ("vulnerable", "exploit", "verdict")


def test_neutral_added_wording():
    for lead in _leads(_object_report()):
        for field in ("title", "solution", "status", "note"):
            text = str(lead[field]).lower()
            for banned in _BANNED:
                assert banned not in text
        assert all(banned not in mod.SEVERITY_NOTE.lower() for banned in _BANNED)


def test_serialized_dump_is_neutral():
    # the inline sample text is neutral by construction; assert the whole dump
    dump = json.dumps(import_safety(json.dumps(_object_report())).to_dict()).lower()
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
    # the module may only reach for stdlib json plus the two allowed raven modules
    assert "import json" in src
    assert "from .base import" in src
    assert "from .scanner_reports import" in src
