"""Tests for the offline OSV-Scanner JSON importer (:mod:`raven.importers.osv`).

Every sample report is built inline. No crafted attack string is used anywhere;
the sample free text is deliberately neutral so the serialized output can be
asserted free of attack/verdict wording (OSV naturally uses "vulnerabilities",
so banned-word assertions run over the module's own added/structural text).
"""
from __future__ import annotations

import json
import pathlib

import pytest

from raven.importers.base import ImportError_
from raven.importers import osv as mod
from raven.importers.osv import DEFAULT_CONFIDENCE, import_osv


# --------------------------------------------------------------------------- #
# Sample report (built inline, neutral wording only)
# --------------------------------------------------------------------------- #

# A CVSS:3.1 base vector scoring 9.8 (every base metric at its maximum).
_V_CRITICAL = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
# A CVSS:3.1 base vector in the medium band.
_V_MEDIUM = "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N"


def _report() -> dict:
    return {
        "SchemaVersion": 1,
        "results": [
            {
                "source": {"path": "/app/package-lock.json", "type": "lockfile"},
                "packages": [
                    {
                        "package": {
                            "name": "left-pad",
                            "version": "1.1.0",
                            "ecosystem": "npm",
                        },
                        "vulnerabilities": [
                            {
                                "id": "GHSA-aaaa-bbbb-cccc",
                                "summary": "Prototype pollution in left-pad",
                                "details": "A report describes modification of object prototypes.",
                                "aliases": ["CVE-2019-0001"],
                                "severity": [
                                    {"type": "CVSS_V3", "score": _V_CRITICAL},
                                ],
                                "references": [
                                    {"type": "ADVISORY", "url": "https://example.test/advisory/1"},
                                    {"type": "WEB", "url": "https://example.test/issue/1"},
                                ],
                                "database_specific": {"cwe_ids": ["CWE-1321"]},
                            },
                        ],
                        "groups": [
                            {
                                "ids": ["GHSA-aaaa-bbbb-cccc"],
                                "aliases": ["CVE-2019-0001"],
                                "max_severity": "9.8",
                            },
                        ],
                    },
                    {
                        "package": {
                            "name": "tiny-args",
                            "version": "1.2.0",
                            "ecosystem": "npm",
                        },
                        "vulnerabilities": [
                            {
                                "id": "GHSA-dddd-eeee-ffff",
                                "summary": "Prototype pollution in tiny-args",
                                "aliases": ["CVE-2020-0002"],
                                "severity": [
                                    {"type": "CVSS_V3", "score": _V_MEDIUM},
                                ],
                                "references": [
                                    {"type": "ADVISORY", "url": "https://example.test/advisory/2"},
                                ],
                            },
                        ],
                        "groups": [
                            {"ids": ["GHSA-dddd-eeee-ffff"], "max_severity": "5.6"},
                        ],
                    },
                ],
            },
            {
                "source": {"path": "/app/go.mod", "type": "lockfile"},
                "packages": [
                    {
                        "package": {
                            "name": "example.test/x/text",
                            "version": "0.3.0",
                            "ecosystem": "Go",
                        },
                        "vulnerabilities": [
                            {
                                "id": "GO-2020-0015",
                                "summary": "Infinite loop in text normalization",
                                "aliases": ["CVE-2020-0003", "GHSA-gggg-hhhh-iiii"],
                                "references": [
                                    {"type": "FIX", "url": "https://example.test/fix/3"},
                                ],
                                "database_specific": {"severity": "MEDIUM"},
                            },
                        ],
                    },
                ],
            },
        ],
    }


def _leads(obj, **kw):
    """Import from a JSON string (exercises the stdlib json path) and return leads."""
    text = obj if isinstance(obj, str) else json.dumps(obj)
    return import_osv(text, **kw).issues


def _by_rule(leads, rule_id):
    return next(lead for lead in leads if lead["tool_rule_id"] == rule_id)


# --------------------------------------------------------------------------- #
# Happy path
# --------------------------------------------------------------------------- #

def test_records_become_leads():
    leads = _leads(_report())
    assert len(leads) == 3
    rules = {lead["tool_rule_id"] for lead in leads}
    assert rules == {"GHSA-aaaa-bbbb-cccc", "GHSA-dddd-eeee-ffff", "GO-2020-0015"}
    for lead in leads:
        assert lead["tool"] == "osv"
        assert lead["status"] == "unverified"
        assert lead["confidence"] == DEFAULT_CONFIDENCE
        assert lead["title"].startswith("OSV-Scanner reported")


def test_location_has_source_path_pkg_version_ecosystem():
    lead = _by_rule(_leads(_report()), "GHSA-aaaa-bbbb-cccc")
    assert lead["location"] == "/app/package-lock.json: left-pad@1.1.0 (npm)"
    assert lead["extra"]["package_name"] == "left-pad"
    assert lead["extra"]["version"] == "1.1.0"
    assert lead["extra"]["ecosystem"] == "npm"
    assert lead["extra"]["source_path"] == "/app/package-lock.json"
    assert lead["extra"]["source_type"] == "lockfile"
    assert lead["extra"]["kind"] == "dependency"


def test_osv_id_is_rule_and_summary_is_title():
    lead = _by_rule(_leads(_report()), "GO-2020-0015")
    assert lead["tool_rule_id"] == "GO-2020-0015"
    assert "Infinite loop in text normalization" in lead["title"]


def test_aliases_and_references_carried():
    lead = _by_rule(_leads(_report()), "GHSA-aaaa-bbbb-cccc")
    assert lead["extra"]["aliases"] == ["CVE-2019-0001"]
    assert lead["extra"]["cve"] == ["CVE-2019-0001"]
    assert "https://example.test/advisory/1" in lead["references"]
    assert "https://example.test/issue/1" in lead["references"]
    assert lead["cwe"] == ["CWE-1321"]
    go = _by_rule(_leads(_report()), "GO-2020-0015")
    assert go["extra"]["aliases"] == ["CVE-2020-0003", "GHSA-gggg-hhhh-iiii"]
    assert go["extra"]["cve"] == ["CVE-2020-0003"]


# --------------------------------------------------------------------------- #
# Severity: CVSS vector score vs numeric max_severity vs unknown
# --------------------------------------------------------------------------- #

def test_severity_from_vector_and_group_across_report():
    leads = _leads(_report())
    # CVSS:3.1 9.8 (and group 9.8) -> high.
    assert _by_rule(leads, "GHSA-aaaa-bbbb-cccc")["severity"] == "high"
    assert _by_rule(leads, "GHSA-aaaa-bbbb-cccc")["tool_severity"] == "CVSS 9.8"
    # Medium-band vector (and group 5.6) -> medium.
    assert _by_rule(leads, "GHSA-dddd-eeee-ffff")["severity"] == "medium"
    # No CVSS score and no max_severity -> info (a textual database_specific
    # severity is not used to derive the priority).
    assert _by_rule(leads, "GO-2020-0015")["severity"] == "info"
    assert _by_rule(leads, "GO-2020-0015")["tool_severity"] == ""


def _one_record(*, severity=None, groups=None):
    record = {"id": "OSV-TEST-1", "summary": "a reported issue"}
    if severity is not None:
        record["severity"] = severity
    package = {
        "package": {"name": "pkg", "version": "1.0", "ecosystem": "npm"},
        "vulnerabilities": [record],
    }
    if groups is not None:
        package["groups"] = groups
    return {"results": [{"source": {"path": "lock"}, "packages": [package]}]}


@pytest.mark.parametrize(
    "vector,expected",
    [
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "high"),    # 9.8
        ("CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "high"),    # 9.8 (v3.0)
        ("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N", "medium"),  # ~4.8
        ("CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N", "low"),     # low band
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", "info"),    # 0.0 -> no impact
    ],
)
def test_cvss_vector_parsing(vector, expected):
    report = _one_record(severity=[{"type": "CVSS_V3", "score": vector}])
    assert _leads(report)[0]["severity"] == expected


def test_numeric_max_severity_drives_priority_when_no_vector():
    # No severity vectors at all; the group's numeric max_severity is used.
    report = _one_record(groups=[{"ids": ["OSV-TEST-1"], "max_severity": "7.1"}])
    assert _leads(report)[0]["severity"] == "high"


def test_numeric_score_string_is_tolerated():
    # A plain numeric score string (not a CVSS vector) is accepted as a fallback.
    report = _one_record(severity=[{"type": "CVSS_V3", "score": "7.5"}])
    assert _leads(report)[0]["severity"] == "high"


def test_unparseable_vector_is_unknown():
    report = _one_record(severity=[{"type": "CVSS_V2", "score": "AV:N/AC:L/Au:N/C:P"}])
    lead = _leads(report)[0]
    assert lead["severity"] == "info"


def test_max_of_vector_and_group_is_used():
    # Vector scores low, group says high: the higher review priority wins.
    report = _one_record(
        severity=[{"type": "CVSS_V3", "score": "CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N"}],
        groups=[{"ids": ["OSV-TEST-1"], "max_severity": "9.1"}],
    )
    assert _leads(report)[0]["severity"] == "high"


# --------------------------------------------------------------------------- #
# Empty / clean input
# --------------------------------------------------------------------------- #

def test_empty_yields_zero_leads():
    result = import_osv('{"results": []}')
    assert result.issues == []
    assert result.counts == {"high": 0, "medium": 0, "low": 0, "info": 0}


def test_packages_without_vulnerabilities_yield_zero_leads():
    report = {"results": [{"source": {"path": "lock"}, "packages": [
        {"package": {"name": "pkg", "version": "1.0"}, "vulnerabilities": []},
    ]}]}
    assert import_osv(json.dumps(report)).issues == []


# --------------------------------------------------------------------------- #
# Malformed / non-OSV input -> clean handling, never a crash
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("payload", [
    "{not json",
    "",
    "   ",
    "123",
    '"a string"',
    "true",
    "null",
    "[]",                      # bare list is not OSV-Scanner output
    '{"foo": "bar"}',          # dict without a results array
    '{"results": "nope"}',     # results is not a list
])
def test_malformed_or_non_osv_raises_import_error(payload):
    with pytest.raises(ImportError_):
        import_osv(payload)


def test_non_dict_and_bad_type_handled():
    with pytest.raises(ImportError_):
        import_osv(12345)              # not str/bytes/dict/list
    # A record missing both id and package name is skipped, not raised.
    report = {"results": [{"source": {"path": "lock"}, "packages": [
        {"package": {}, "vulnerabilities": [{"summary": "x"}]},
    ]}]}
    assert import_osv(json.dumps(report)).issues == []


def test_junk_records_are_skipped_not_raised():
    report = {
        "results": [
            1, "x", None,                      # non-dict results
            {
                "source": {"path": "lock"},
                "packages": [
                    42, "y", None,             # non-dict packages
                    {
                        "package": {"name": "pkg", "version": "1.0", "ecosystem": "npm"},
                        "vulnerabilities": [
                            1, "z", None,      # non-dict records
                            {"id": "OSV-OK", "summary": "a reported issue"},
                        ],
                    },
                ],
            },
        ],
    }
    result = import_osv(json.dumps(report))
    assert len(result.issues) == 1
    assert result.issues[0]["tool_rule_id"] == "OSV-OK"
    assert result.skip_counts["result is not an object"] == 3
    assert result.skip_counts["package is not an object"] == 3
    assert result.skip_counts["record is not an object"] == 3


# --------------------------------------------------------------------------- #
# Bounding
# --------------------------------------------------------------------------- #

def test_oversized_fields_are_bounded():
    report = {
        "results": [{
            "source": {"path": "S" * 5000, "type": "lockfile"},
            "packages": [{
                "package": {"name": "p" * 5000, "version": "1", "ecosystem": "npm"},
                "vulnerabilities": [{
                    "id": "OSV-BIG",
                    "summary": "A" * 100_000,
                    "details": "B" * 100_000,
                }],
            }],
        }],
    }
    lead = import_osv(json.dumps(report)).issues[0]
    assert len(lead["title"]) < 1000
    assert len(lead["description"]) <= 2001
    assert len(lead["location"]) <= 501


def test_result_cap_marks_truncated(monkeypatch):
    # Use a tiny cap so the count-bounding path is exercised cheaply.
    monkeypatch.setattr(mod, "MAX_RESULTS", 3)
    results = [
        {"source": {"path": f"lock{i}"}, "packages": [{
            "package": {"name": "p", "version": "1", "ecosystem": "npm"},
            "vulnerabilities": [{"id": f"OSV-{i}", "summary": "a reported issue"}],
        }]}
        for i in range(10)
    ]
    result = import_osv(json.dumps({"results": results}))
    assert result.truncated is True
    assert len(result.issues) == 3
    assert any("result limit" in w for w in result.warnings)


# --------------------------------------------------------------------------- #
# Scope is not applied to package locations
# --------------------------------------------------------------------------- #

class _Scope:
    def allows_url(self, url):
        return True

    def allows_host(self, host):
        return True


def test_scope_kept_but_warned():
    result = import_osv(json.dumps(_report()), scope=_Scope())
    assert len(result.issues) == 3
    assert any("code or package locations" in w for w in result.warnings)


# --------------------------------------------------------------------------- #
# Determinism / order-independence
# --------------------------------------------------------------------------- #

def test_deterministic():
    text = json.dumps(_report())
    assert import_osv(text).to_dict() == import_osv(text).to_dict()


def test_reference_dedup_is_order_independent():
    report = _one_record()
    report["results"][0]["packages"][0]["vulnerabilities"][0]["references"] = [
        {"type": "WEB", "url": "https://example.test/x"},
        {"type": "ADVISORY", "url": "https://example.test/x"},
    ]
    assert _leads(report)[0]["references"] == ["https://example.test/x"]


# --------------------------------------------------------------------------- #
# Neutral wording (added/structural text) + redaction of echoed values
# --------------------------------------------------------------------------- #

_BANNED = ("vulnerable", "exploit", "verdict")


def test_neutral_added_wording():
    for lead in _leads(_report()):
        for field in ("title", "solution", "status", "note", "location", "tool_severity"):
            text = str(lead[field]).lower()
            for banned in _BANNED:
                assert banned not in text


def test_verify_note_travels_with_output():
    dump = json.dumps(import_osv(json.dumps(_report())).to_dict()).lower()
    assert "not a finding" in dump


def test_credential_shaped_value_is_redacted():
    # A credential-shaped token echoed in a reference URL must be masked, never
    # emitted verbatim. The echoed value is the researcher's own captured data.
    token = "ghp_" + "A" * 36
    report = _one_record()
    record = report["results"][0]["packages"][0]["vulnerabilities"][0]
    record["references"] = [{"type": "WEB", "url": "https://example.test/?t=" + token}]
    dump = json.dumps(import_osv(json.dumps(report)).to_dict())
    assert token not in dump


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
