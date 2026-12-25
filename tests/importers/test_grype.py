"""Tests for the offline Grype JSON importer (:mod:`raven.importers.grype`).

Every sample report is built inline. No crafted attack string is used anywhere;
the sample free text is deliberately neutral so the serialized output can be
asserted free of attack/verdict wording.
"""
from __future__ import annotations

import json
import pathlib

import pytest

from raven.importers.base import ImportError_
from raven.importers import grype as mod
from raven.importers.grype import DEFAULT_CONFIDENCE, import_grype


# --------------------------------------------------------------------------- #
# Sample reports (built inline, neutral wording only)
# --------------------------------------------------------------------------- #

def _report() -> dict:
    return {
        "matches": [
            {
                "vulnerability": {
                    "id": "CVE-2021-0001",
                    "severity": "Critical",
                    "dataSource": "https://example.test/cve/CVE-2021-0001",
                    "urls": [
                        "https://example.test/advisory/1",
                        "https://example.test/patch/1",
                    ],
                    "description": "A flaw was reported in the parsing routine.",
                },
                "artifact": {
                    "name": "openssl",
                    "version": "1.1.1k-1",
                    "type": "deb",
                    "locations": [{"path": "/usr/lib/libssl.so"}],
                },
                "relatedVulnerabilities": [
                    {"id": "GHSA-aaaa-bbbb-cccc"},
                    {"id": "CVE-2021-9999"},
                ],
            },
            {
                "vulnerability": {
                    "id": "GHSA-xxxx-yyyy-zzzz",
                    "severity": "Medium",
                    "dataSource": "https://example.test/ghsa/xxxx",
                    "urls": [],
                    "description": "An out-of-bounds read was reported.",
                },
                "artifact": {
                    "name": "left-pad",
                    "version": "1.0.0",
                    "type": "npm",
                    "locations": [{"path": "/app/node_modules/left-pad/package.json"}],
                },
                "relatedVulnerabilities": [],
            },
            {
                "vulnerability": {
                    "id": "CVE-2022-0003",
                    "severity": "Negligible",
                    "dataSource": "https://example.test/cve/CVE-2022-0003",
                    "description": "A minor reported issue.",
                },
                "artifact": {
                    "name": "zlib",
                    "version": "1.2.11",
                    "type": "apk",
                    "locations": [{"path": "/lib/libz.so.1"}],
                },
            },
        ],
        "source": {
            "type": "image",
            "target": {"userInput": "myimage:latest"},
        },
    }


def _leads(obj, **kw):
    """Import from a JSON string (exercises the stdlib json path) and return leads."""
    text = obj if isinstance(obj, str) else json.dumps(obj)
    return import_grype(text, **kw).issues


def _by_rule(leads, rule_id):
    return next(lead for lead in leads if lead["tool_rule_id"] == rule_id)


# --------------------------------------------------------------------------- #
# Happy path
# --------------------------------------------------------------------------- #

def test_matches_become_leads():
    leads = _leads(_report())
    assert len(leads) == 3
    rules = {lead["tool_rule_id"] for lead in leads}
    assert rules == {"CVE-2021-0001", "GHSA-xxxx-yyyy-zzzz", "CVE-2022-0003"}
    for lead in leads:
        assert lead["tool"] == "grype"
        assert lead["status"] == "unverified"
        assert lead["confidence"] == DEFAULT_CONFIDENCE
        assert lead["note"] == mod.VERIFY_NOTE
        assert lead["title"].startswith("Grype reported")


def test_location_has_artifact_and_path():
    lead = _by_rule(_leads(_report()), "CVE-2021-0001")
    assert lead["location"] == "openssl@1.1.1k-1 (deb) at /usr/lib/libssl.so"
    assert lead["extra"]["artifact_name"] == "openssl"
    assert lead["extra"]["artifact_version"] == "1.1.1k-1"
    assert lead["extra"]["artifact_type"] == "deb"
    assert lead["extra"]["artifact_path"] == "/usr/lib/libssl.so"
    assert lead["extra"]["kind"] == "match"


def test_rule_is_vulnerability_id():
    lead = _by_rule(_leads(_report()), "GHSA-xxxx-yyyy-zzzz")
    assert lead["tool_rule_id"] == "GHSA-xxxx-yyyy-zzzz"
    assert "GHSA-xxxx-yyyy-zzzz" in lead["title"]
    assert lead["location"] == "left-pad@1.0.0 (npm) at /app/node_modules/left-pad/package.json"


def test_description_carried_and_clipped():
    lead = _by_rule(_leads(_report()), "CVE-2021-0001")
    assert lead["description"] == "A flaw was reported in the parsing routine."


def test_references_from_datasource_and_urls():
    lead = _by_rule(_leads(_report()), "CVE-2021-0001")
    assert "https://example.test/cve/CVE-2021-0001" in lead["references"]
    assert "https://example.test/advisory/1" in lead["references"]
    assert "https://example.test/patch/1" in lead["references"]


def test_related_vulnerabilities_carried():
    lead = _by_rule(_leads(_report()), "CVE-2021-0001")
    assert lead["extra"]["related"] == ["GHSA-aaaa-bbbb-cccc", "CVE-2021-9999"]
    assert lead["extra"]["data_source"] == "https://example.test/cve/CVE-2021-0001"
    # A match without related entries carries no "related" key (empty dropped).
    assert "related" not in _by_rule(_leads(_report()), "GHSA-xxxx-yyyy-zzzz")["extra"]


# --------------------------------------------------------------------------- #
# Severity mapping
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize(
    "tool_severity,expected",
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
def test_severity_mapping(tool_severity, expected):
    report = {
        "matches": [{
            "vulnerability": {
                "id": "CVE-2020-9999",
                "severity": tool_severity,
                "description": "a reported issue",
            },
            "artifact": {"name": "pkg", "version": "1.0", "type": "deb",
                         "locations": [{"path": "/x"}]},
        }]
    }
    lead = _leads(report)[0]
    assert lead["severity"] == expected
    assert lead["tool_severity"] == tool_severity


def test_severity_mapping_across_report():
    leads = _leads(_report())
    assert _by_rule(leads, "CVE-2021-0001")["severity"] == "high"
    assert _by_rule(leads, "GHSA-xxxx-yyyy-zzzz")["severity"] == "medium"
    assert _by_rule(leads, "CVE-2022-0003")["severity"] == "info"


def test_case_insensitive_severity():
    report = {
        "matches": [{
            "vulnerability": {"id": "CVE-2020-1", "severity": "hIgH"},
            "artifact": {"name": "p", "version": "1"},
        }]
    }
    assert _leads(report)[0]["severity"] == "high"


# --------------------------------------------------------------------------- #
# Dedup of repeated id + artifact
# --------------------------------------------------------------------------- #

def test_repeated_match_collapses_with_instance_count():
    report = {
        "matches": [
            {
                "vulnerability": {"id": "CVE-2020-7", "severity": "High"},
                "artifact": {"name": "p", "version": "1", "locations": [{"path": "/a"}]},
            },
            {
                "vulnerability": {"id": "CVE-2020-7", "severity": "High"},
                "artifact": {"name": "p", "version": "1", "locations": [{"path": "/a"}]},
            },
        ]
    }
    leads = _leads(report)
    assert len(leads) == 1
    assert leads[0]["instances"] == 2


# --------------------------------------------------------------------------- #
# Empty / clean input
# --------------------------------------------------------------------------- #

def test_empty_matches_yields_zero_leads():
    result = import_grype('{"matches": []}')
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
    "[]",                       # bare list is not a Grype report
    '{"foo": "bar"}',           # dict without a matches array
    '{"matches": "nope"}',      # matches is not a list
])
def test_malformed_or_non_grype_raises_import_error(payload):
    with pytest.raises(ImportError_):
        import_grype(payload)


def test_non_dict_type_raises():
    with pytest.raises(ImportError_):
        import_grype(12345)             # not str/bytes/dict/list


def test_junk_records_are_skipped_not_raised():
    report = {
        "matches": [
            1, "x", None,
            {"vulnerability": {}, "artifact": {}},       # no id and no name
            {
                "vulnerability": {"id": "CVE-2020-1", "severity": "Low"},
                "artifact": {"name": "p", "version": "1", "locations": [{"path": "/a"}]},
            },
        ]
    }
    result = import_grype(json.dumps(report))
    assert len(result.issues) == 1
    assert result.skip_counts["match is not an object"] == 3
    assert result.skip_counts["no vulnerability id or artifact name"] == 1


def test_missing_vulnerability_or_artifact_tolerated():
    # vulnerability present, artifact missing: id alone still makes a lead.
    report = {"matches": [{"vulnerability": {"id": "CVE-2020-2", "severity": "High"}}]}
    leads = import_grype(json.dumps(report)).issues
    assert len(leads) == 1
    assert leads[0]["tool_rule_id"] == "CVE-2020-2"
    # artifact present, vulnerability missing: name alone still makes a lead.
    report = {"matches": [{"artifact": {"name": "only-pkg", "version": "2"}}]}
    leads = import_grype(json.dumps(report)).issues
    assert len(leads) == 1
    assert leads[0]["location"] == "only-pkg@2"


def test_non_dict_locations_tolerated():
    report = {
        "matches": [{
            "vulnerability": {"id": "CVE-2020-3", "severity": "High"},
            "artifact": {"name": "p", "version": "1", "locations": ["notadict", 7]},
        }]
    }
    lead = import_grype(json.dumps(report)).issues[0]
    assert lead["location"] == "p@1"       # no usable path, component only


# --------------------------------------------------------------------------- #
# Bounding
# --------------------------------------------------------------------------- #

def test_oversized_fields_are_bounded():
    report = {
        "matches": [{
            "vulnerability": {
                "id": "CVE-2020-1",
                "severity": "High",
                "description": "B" * 100_000,
            },
            "artifact": {
                "name": "p" * 5000,
                "version": "1",
                "type": "deb",
                "locations": [{"path": "/" + "d" * 5000}],
            },
        }]
    }
    lead = import_grype(json.dumps(report)).issues[0]
    assert len(lead["title"]) < 1000
    assert len(lead["description"]) <= 2001
    assert len(lead["location"]) <= 501


def test_match_cap_marks_truncated(monkeypatch):
    # Use a tiny cap so the count-bounding path is exercised cheaply.
    monkeypatch.setattr(mod, "MAX_MATCHES", 3)
    matches = [
        {
            "vulnerability": {"id": f"CVE-2020-{i}", "severity": "Low"},
            "artifact": {"name": "p", "version": str(i), "locations": [{"path": f"/a{i}"}]},
        }
        for i in range(10)
    ]
    result = import_grype(json.dumps({"matches": matches}))
    assert result.truncated is True
    assert len(result.issues) == 3
    assert any("match limit" in w for w in result.warnings)


# --------------------------------------------------------------------------- #
# Scope is not applied to package/path locations
# --------------------------------------------------------------------------- #

class _Scope:
    def allows_url(self, url):
        return True

    def allows_host(self, host):
        return True


def test_scope_kept_but_warned():
    result = import_grype(json.dumps(_report()), scope=_Scope())
    assert len(result.issues) == 3
    assert any("code or package locations" in w for w in result.warnings)


# --------------------------------------------------------------------------- #
# Determinism
# --------------------------------------------------------------------------- #

def test_deterministic():
    text = json.dumps(_report())
    assert import_grype(text).to_dict() == import_grype(text).to_dict()


def test_order_independent_dedup_of_references():
    # A url repeating the dataSource must not change the output.
    report = {
        "matches": [{
            "vulnerability": {
                "id": "CVE-2020-7",
                "severity": "High",
                "dataSource": "https://example.test/x",
                "urls": ["https://example.test/x"],
            },
            "artifact": {"name": "p", "version": "1", "locations": [{"path": "/a"}]},
        }]
    }
    assert _leads(report)[0]["references"] == ["https://example.test/x"]


# --------------------------------------------------------------------------- #
# Neutral wording (added/structural text and the full serialized dump)
# --------------------------------------------------------------------------- #

_BANNED = ("vulnerable", "exploit", "verdict")


def test_neutral_added_wording():
    for lead in _leads(_report()):
        for field in ("title", "solution", "status", "note", "location"):
            text = str(lead[field]).lower()
            for banned in _BANNED:
                assert banned not in text


def test_serialized_dump_is_neutral():
    dump = json.dumps(import_grype(json.dumps(_report())).to_dict()).lower()
    for banned in _BANNED:
        assert banned not in dump
    assert "not a finding" in dump          # the verify note travels with the output


# --------------------------------------------------------------------------- #
# Redaction (a credential-shaped value never surfaces in output)
# --------------------------------------------------------------------------- #

def test_credential_shaped_description_is_redacted():
    report = {
        "matches": [{
            "vulnerability": {
                "id": "CVE-2020-5",
                "severity": "High",
                "description": 'config loaded with password: "hunter2secretvalue"',
            },
            "artifact": {"name": "p", "version": "1", "locations": [{"path": "/a"}]},
        }]
    }
    dump = json.dumps(import_grype(json.dumps(report)).to_dict())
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
