"""Tests for the offline Retire.js JSON importer (:mod:`raven.importers.retirejs`).

Every sample report is built inline. No crafted attack string is used anywhere;
the sample free text is deliberately neutral so the serialized output can be
asserted free of attack/verdict wording even though Retire.js names its own array
``vulnerabilities``.
"""
from __future__ import annotations

import json
import pathlib

import pytest

from raven.importers.base import ImportError_
from raven.importers import retirejs as mod
from raven.importers.retirejs import DEFAULT_CONFIDENCE, import_retirejs


# --------------------------------------------------------------------------- #
# Sample reports (built inline, neutral wording only)
# --------------------------------------------------------------------------- #

def _entries() -> list:
    """Two scanned files, each flagging one known-advisory library version."""
    return [
        {
            "file": "/home/researcher/app/static/jquery-1.8.2.min.js",
            "results": [
                {
                    "component": "jquery",
                    "version": "1.8.2",
                    "detection": "filecontent",
                    "vulnerabilities": [
                        {
                            "atOrAbove": "1.4.0",
                            "below": "1.9.0",
                            "severity": "medium",
                            "identifiers": {
                                "summary": "Cross-frame data handling reported for older jquery.",
                                "CVE": ["CVE-2012-6708"],
                                "issue": "11290",
                            },
                            "info": [
                                "https://example.test/advisory/jquery-11290",
                                "https://example.test/release-notes/1.9.0",
                            ],
                        }
                    ],
                }
            ],
        },
        {
            "file": "https://assets.example.test/vendor/bundle.js",
            "results": [
                {
                    "component": "angular",
                    "version": "1.5.0",
                    "detection": "uri",
                    "vulnerabilities": [
                        {
                            "atOrAbove": "1.0.0",
                            "below": "1.6.0",
                            "severity": "high",
                            "identifiers": {
                                "summary": "Template handling issue reported for this release.",
                                "CVE": ["CVE-2016-0001"],
                            },
                            "info": ["https://example.test/advisory/angular-1"],
                        }
                    ],
                }
            ],
        },
    ]


def _object_report() -> dict:
    return {"version": "3.2.4", "data": _entries()}


def _leads(obj, **kw):
    """Import from a JSON string (exercises the stdlib json path) and return leads."""
    text = obj if isinstance(obj, str) else json.dumps(obj)
    return import_retirejs(text, **kw).issues


def _by_rule_contains(leads, needle):
    return next(lead for lead in leads if needle in lead["tool_rule_id"])


# --------------------------------------------------------------------------- #
# Happy path — both top-level shapes
# --------------------------------------------------------------------------- #

def test_object_shape_data_array():
    leads = _leads(_object_report())
    assert len(leads) == 2
    for lead in leads:
        assert lead["tool"] == "retirejs"
        assert lead["status"] == "unverified"
        assert lead["confidence"] == DEFAULT_CONFIDENCE
        assert lead["title"].startswith("Retire.js reported")


def test_bare_array_shape():
    leads = _leads(_entries())           # top level is a bare array of file entries
    assert len(leads) == 2
    rules = " ".join(lead["tool_rule_id"] for lead in leads)
    assert "jquery@1.8.2" in rules
    assert "angular@1.5.0" in rules


def test_object_and_bare_array_agree():
    obj_dump = import_retirejs(json.dumps(_object_report())).to_dict()["issues"]
    list_dump = import_retirejs(json.dumps(_entries())).to_dict()["issues"]
    assert obj_dump == list_dump


def test_component_version_and_file_location():
    lead = _by_rule_contains(_leads(_object_report()), "jquery@1.8.2")
    assert lead["location"] == "/home/researcher/app/static/jquery-1.8.2.min.js"
    assert lead["extra"]["component"] == "jquery"
    assert lead["extra"]["installed_version"] == "1.8.2"
    assert lead["extra"]["detection"] == "filecontent"
    assert lead["extra"]["at_or_above"] == "1.4.0"
    assert lead["extra"]["below"] == "1.9.0"


def test_url_file_is_a_location_not_a_scoped_url():
    lead = _by_rule_contains(_leads(_object_report()), "angular@1.5.0")
    # The bundle URL is kept verbatim as the location; it is not treated as a URL.
    assert lead["location"] == "https://assets.example.test/vendor/bundle.js"
    assert lead["url"] == ""


# --------------------------------------------------------------------------- #
# Summary / identifier handling
# --------------------------------------------------------------------------- #

def test_summary_becomes_description():
    lead = _by_rule_contains(_leads(_object_report()), "jquery@1.8.2")
    assert lead["description"] == "Cross-frame data handling reported for older jquery."


def test_cve_and_info_urls_are_references():
    lead = _by_rule_contains(_leads(_object_report()), "jquery@1.8.2")
    assert "CVE-2012-6708" in lead["references"]
    assert "https://example.test/advisory/jquery-11290" in lead["references"]
    assert "https://example.test/release-notes/1.9.0" in lead["references"]
    assert lead["extra"]["cve"] == ["CVE-2012-6708"]


def test_rule_and_title_carry_first_identifier():
    lead = _by_rule_contains(_leads(_object_report()), "jquery@1.8.2")
    assert lead["tool_rule_id"] == "jquery@1.8.2 CVE-2012-6708"
    assert "jquery 1.8.2" in lead["title"]
    assert "CVE-2012-6708" in lead["title"]


def test_issue_identifier_used_when_no_cve():
    report = {
        "data": [{
            "file": "/app/lib.js",
            "results": [{
                "component": "libx",
                "version": "2.0.0",
                "vulnerabilities": [{
                    "severity": "low",
                    "identifiers": {"summary": "An advisory was recorded.", "issue": "42"},
                }],
            }],
        }]
    }
    lead = _leads(report)[0]
    assert lead["tool_rule_id"] == "libx@2.0.0 42"
    assert lead["references"] == []          # no CVE and no info URLs
    assert lead["severity"] == "low"


def test_cve_as_bare_string_is_handled():
    report = {
        "data": [{
            "file": "/app/lib.js",
            "results": [{
                "component": "libx", "version": "1.0.0",
                "vulnerabilities": [{
                    "severity": "medium",
                    "identifiers": {"CVE": "CVE-2019-1234", "summary": "noted"},
                }],
            }],
        }]
    }
    lead = _leads(report)[0]
    assert "CVE-2019-1234" in lead["references"]
    assert lead["extra"]["cve"] == ["CVE-2019-1234"]


# --------------------------------------------------------------------------- #
# Severity mapping
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize(
    "tool_severity,expected",
    [
        ("critical", "high"),
        ("high", "high"),
        ("medium", "medium"),
        ("moderate", "medium"),
        ("low", "low"),
        ("none", "info"),
        ("totally-made-up", "info"),
        ("", "info"),
    ],
)
def test_severity_mapping(tool_severity, expected):
    report = {
        "data": [{
            "file": "/a.js",
            "results": [{
                "component": "c", "version": "1",
                "vulnerabilities": [{
                    "severity": tool_severity,
                    "identifiers": {"summary": "noted"},
                }],
            }],
        }]
    }
    assert _leads(report)[0]["severity"] == expected


def test_severity_mapping_across_report():
    leads = _leads(_object_report())
    assert _by_rule_contains(leads, "jquery@1.8.2")["severity"] == "medium"
    assert _by_rule_contains(leads, "angular@1.5.0")["severity"] == "high"


# --------------------------------------------------------------------------- #
# Empty / no-results input
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("payload", ['{"data": []}', "[]"])
def test_empty_yields_zero_leads(payload):
    result = import_retirejs(payload)
    assert result.issues == []
    assert result.counts == {"high": 0, "medium": 0, "low": 0, "info": 0}


def test_files_with_no_results_or_no_vulns_yield_zero_leads():
    report = {
        "data": [
            {"file": "/clean-a.js", "results": []},
            {"file": "/clean-b.js", "results": [
                {"component": "ok", "version": "9.9.9", "vulnerabilities": []},
            ]},
        ]
    }
    result = import_retirejs(json.dumps(report))
    assert result.issues == []
    assert result.skipped_total == 0


# --------------------------------------------------------------------------- #
# Malformed / non-Retire.js input -> clean ImportError_, never a crash
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("payload", [
    "{not json",
    "",
    "   ",
    "123",
    '"a string"',
    "true",
    "null",
    '{"foo": "bar"}',          # dict without a data array
    '{"data": "nope"}',        # data is not a list
])
def test_malformed_or_non_retire_raises_import_error(payload):
    with pytest.raises(ImportError_):
        import_retirejs(payload)


def test_non_str_type_raises():
    with pytest.raises(ImportError_):
        import_retirejs(12345)             # not str/bytes/dict/list


def test_junk_records_are_skipped_not_raised():
    # bare array of non-dicts, and non-dict results / advisory entries inside.
    assert import_retirejs("[1, 2, null]").issues == []
    report = {
        "data": [
            7,
            {"file": "/a.js", "results": [1, "x", None, {
                "component": "jquery", "version": "1.0.0",
                "vulnerabilities": [1, "y", None, {
                    "severity": "low", "identifiers": {"summary": "noted"},
                }],
            }]},
        ]
    }
    result = import_retirejs(json.dumps(report))
    assert len(result.issues) == 1
    assert result.skip_counts["file entry is not an object"] == 1
    assert result.skip_counts["result is not an object"] == 3
    assert result.skip_counts["advisory entry is not an object"] == 3


def test_entry_without_identity_is_skipped():
    report = {
        "data": [{
            "file": "/a.js",
            "results": [{
                "vulnerabilities": [{"severity": "high"}],   # no component/version/id/summary
            }],
        }]
    }
    result = import_retirejs(json.dumps(report))
    assert result.issues == []
    assert result.skipped_total == 1


# --------------------------------------------------------------------------- #
# Bounding
# --------------------------------------------------------------------------- #

def test_oversized_fields_are_bounded():
    report = {
        "data": [{
            "file": "F" * 5000,
            "results": [{
                "component": "c" * 5000,
                "version": "1",
                "vulnerabilities": [{
                    "severity": "high",
                    "identifiers": {"summary": "S" * 100_000, "CVE": ["CVE-2020-0001"]},
                }],
            }],
        }]
    }
    lead = import_retirejs(json.dumps(report)).issues[0]
    assert len(lead["title"]) < 1000
    assert len(lead["description"]) <= 2001
    assert len(lead["location"]) <= 501
    assert len(lead["tool_rule_id"]) <= 160


def test_file_cap_marks_truncated(monkeypatch):
    # Use a tiny cap so the count-bounding path is exercised cheaply.
    monkeypatch.setattr(mod, "MAX_FILES", 3)
    data = [
        {"file": f"/f{i}.js", "results": [{
            "component": "c", "version": f"{i}.0.0",
            "vulnerabilities": [{"severity": "low", "identifiers": {"summary": "noted"}}],
        }]}
        for i in range(10)
    ]
    result = import_retirejs(json.dumps({"data": data}))
    assert result.truncated is True
    assert len(result.issues) == 3
    assert any("file limit" in w for w in result.warnings)


# --------------------------------------------------------------------------- #
# Scope is not applied to the (code) file location
# --------------------------------------------------------------------------- #

class _Scope:
    def allows_url(self, url):
        return True

    def allows_host(self, host):
        return True


def test_scope_kept_but_warned():
    result = import_retirejs(json.dumps(_object_report()), scope=_Scope())
    assert len(result.issues) == 2
    assert any("code or package locations" in w for w in result.warnings)


# --------------------------------------------------------------------------- #
# Determinism / order-independence
# --------------------------------------------------------------------------- #

def test_deterministic():
    text = json.dumps(_object_report())
    assert import_retirejs(text).to_dict() == import_retirejs(text).to_dict()


def test_order_independent_dedup_of_references():
    # An info URL repeating a value must not change the output, and order is stable.
    report = {
        "data": [{
            "file": "/a.js",
            "results": [{
                "component": "c", "version": "1",
                "vulnerabilities": [{
                    "severity": "high",
                    "identifiers": {"CVE": ["CVE-2020-0007"], "summary": "noted"},
                    "info": ["https://example.test/x", "https://example.test/x"],
                }],
            }],
        }]
    }
    refs = _leads(report)[0]["references"]
    assert refs == ["CVE-2020-0007", "https://example.test/x"]


# --------------------------------------------------------------------------- #
# Redaction — a credential-shaped value in captured text never appears in output
# --------------------------------------------------------------------------- #

def test_credential_shaped_values_are_redacted():
    report = {
        "data": [{
            "file": "https://u:s3cr3tpassw0rd@assets.example.test/app.js",
            "results": [{
                "component": "c", "version": "1",
                "vulnerabilities": [{
                    "severity": "low",
                    "identifiers": {"summary": "token=abcd1234secretvalue noted"},
                }],
            }],
        }]
    }
    dump = json.dumps(import_retirejs(json.dumps(report)).to_dict())
    assert "s3cr3tpassw0rd" not in dump
    assert "abcd1234secretvalue" not in dump


# --------------------------------------------------------------------------- #
# Neutral wording — over added/structural text and the full serialized dump
# --------------------------------------------------------------------------- #

_BANNED = ("vulnerable", "exploit", "verdict")


def test_neutral_added_and_structural_wording():
    for lead in _leads(_object_report()):
        for field in ("title", "solution", "status", "note", "tool", "location"):
            text = str(lead[field]).lower()
            for banned in _BANNED:
                assert banned not in text


def test_serialized_dump_is_neutral():
    dump = json.dumps(import_retirejs(json.dumps(_object_report())).to_dict()).lower()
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
