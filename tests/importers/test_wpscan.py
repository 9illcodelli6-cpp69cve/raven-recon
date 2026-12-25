"""WPScan native JSON output importer (:mod:`raven.importers.wpscan`)."""
import copy
import json

import pytest

from raven.importers import ImportError_
from raven.importers import wpscan as wp
from raven.importers.scanner_reports import MAX_EVIDENCE_CHARS, MAX_ISSUES
from raven.importers.wpscan import (
    FINDING_PRIORITY,
    FORMATS,
    STATUS_UNVERIFIED,
    TOOL,
    VERIFY_NOTE,
    VERSION_MATCH_CONFIDENCE,
    VERSION_UNKNOWN_CONFIDENCE,
    VULN_PRIORITY,
    ScannerImport,
    import_wpscan,
)
from raven.scope import Scope

MODULE_PATH = wp.__file__

# Credential-shaped values assembled from pieces so no literal is a real key.
API_KEY = "sk_" "live_" + "9aB8cD7eF6" * 3
PASSWORD = "hunter2-very-secret-pass"
SECRETS = (API_KEY, PASSWORD)

CANDIDATE_KEYS = {
    "title", "severity", "tool_severity", "confidence", "tool_confidence", "url",
    "location", "host", "parameter", "description", "solution", "evidence", "cwe",
    "references", "tool", "tool_rule_id", "status", "note", "instances", "extra",
}

SCOPE = Scope(["wp.example.com"], [], [80, 443])


def assert_no_secret(value):
    text = value if isinstance(value, str) else json.dumps(value, ensure_ascii=False)
    for secret in SECRETS:
        assert secret not in text


# --------------------------------------------------------------------------- #
# Builders
# --------------------------------------------------------------------------- #

def vuln(**overrides):
    base = {
        "title": "Contact Form 7 Arbitrary File Upload",
        "fixed_in": "5.3.2",
        "references": {
            "cve": ["2020-35489"],
            "url": ["https://example.org/advisory/cf7-upload"],
            "wpvulndb": ["10352"],
        },
    }
    base.update(overrides)
    return base


def plugin(**overrides):
    base = {
        "slug": "contact-form-7",
        "version": {"number": "5.3.1", "found_by": "Query Parameter"},
        "vulnerabilities": [vuln()],
    }
    base.update(overrides)
    return base


def theme(**overrides):
    base = {
        "slug": "twentytwenty",
        "version": {"number": "1.4"},
        "vulnerabilities": [vuln(
            title="Twenty Twenty Stored Cross-Site Scripting",
            fixed_in="1.5",
            references={"cve": ["2021-29447"], "url": ["https://example.org/theme-advisory"]},
        )],
    }
    base.update(overrides)
    return base


def interesting(**overrides):
    base = {
        "url": "https://wp.example.com/readme.html",
        "to_s": "Readme file found: https://wp.example.com/readme.html",
        "type": "readme",
        "found_by": "Direct Access (Aggressive Detection)",
        "confidence": 100,
        "interesting_entries": ["readme.html"],
        "references": {},
    }
    base.update(overrides)
    return base


def report(**overrides):
    base = {
        "target_url": "https://wp.example.com/",
        "effective_url": "https://wp.example.com/",
        "interesting_findings": [interesting()],
        "version": {
            "number": "5.6",
            "status": "insecure",
            "found_by": "Rss Generator",
            "vulnerabilities": [vuln(
                title="WordPress Core Authenticated XSS",
                fixed_in="5.6.1",
                references={"cve": ["2021-29450"], "url": ["https://example.org/core"]},
            )],
        },
        "main_theme": theme(),
        "plugins": {"contact-form-7": plugin()},
        "themes": {},
    }
    base.update(overrides)
    return base


def as_json(obj):
    return json.dumps(obj, ensure_ascii=False)


# --------------------------------------------------------------------------- #
# Happy path
# --------------------------------------------------------------------------- #

def test_realistic_report_yields_every_lead():
    result = import_wpscan(as_json(report()))
    assert isinstance(result, ScannerImport)
    assert result.tool == TOOL
    assert result.format == FORMATS[0]
    # one interesting finding + core vuln + main_theme vuln + plugin vuln = 4
    assert len(result.issues) == 4
    for issue in result.issues:
        assert set(issue) == CANDIDATE_KEYS
        assert issue["tool"] == TOOL
        assert issue["status"] == STATUS_UNVERIFIED
        assert issue["note"] == VERIFY_NOTE


def test_result_accepts_parsed_object_and_text_equally():
    from_text = import_wpscan(as_json(report())).to_dict()
    from_obj = import_wpscan(report()).to_dict()
    assert from_text == from_obj


def test_plugin_vuln_has_title_component_references_and_fixed_in():
    result = import_wpscan(report())
    leads = [i for i in result.issues if i["extra"].get("component") == "contact-form-7"]
    assert leads, "expected a plugin lead"
    lead = leads[0]
    assert lead["severity"] == VULN_PRIORITY == "medium"
    assert "Contact Form 7 Arbitrary File Upload" in lead["title"]
    assert lead["extra"]["component"] == "contact-form-7"
    assert lead["extra"]["component_type"] == "plugin"
    assert lead["extra"]["installed_version"] == "5.3.1"
    assert lead["extra"]["fixed_in"] == "5.3.2"
    # references carry the CVE id and the advisory link
    assert "CVE-2020-35489" in lead["references"]
    assert any("example.org/advisory" in r for r in lead["references"])
    # fixed_in becomes a neutral remediation note
    assert "5.3.2" in lead["solution"]
    assert lead["tool_rule_id"] == "plugin:contact-form-7"
    assert lead["url"]  # target_url carried as the location


def test_version_and_theme_vulns_present():
    result = import_wpscan(report())
    kinds = {i["extra"].get("component_type") for i in result.issues}
    assert {"wordpress", "theme", "plugin"} <= kinds
    core = [i for i in result.issues if i["extra"].get("component") == "core"][0]
    assert core["extra"]["installed_version"] == "5.6"
    assert "CVE-2021-29450" in core["references"]


def test_references_cve_carried_into_references_and_extra():
    result = import_wpscan(report())
    for issue in result.issues:
        for cve in issue["extra"].get("cve", []):
            assert cve in issue["references"], cve


def test_interesting_finding_is_info_priority():
    result = import_wpscan(report())
    finds = [i for i in result.issues if i["extra"].get("component") is None]
    assert len(finds) == 1
    find = finds[0]
    assert find["severity"] == FINDING_PRIORITY == "info"
    assert "readme" in find["title"].lower()
    assert find["evidence"] == "readme.html"
    assert find["tool_rule_id"] == "readme"


def test_confidence_reflects_version_match():
    with_version = import_wpscan(report())
    plugin_lead = [i for i in with_version.issues
                   if i["extra"].get("component") == "contact-form-7"][0]
    assert plugin_lead["confidence"] == VERSION_MATCH_CONFIDENCE

    no_version = report(plugins={"contact-form-7": plugin(version=None)})
    weak = [i for i in import_wpscan(no_version).issues
            if i["extra"].get("component") == "contact-form-7"][0]
    assert weak["confidence"] == VERSION_UNKNOWN_CONFIDENCE
    # an empty installed version is stripped from extra by the candidate builder
    assert weak["extra"].get("installed_version", "") == ""


# --------------------------------------------------------------------------- #
# Empty / minimal
# --------------------------------------------------------------------------- #

def test_minimal_report_yields_zero_leads():
    result = import_wpscan({"target_url": "https://wp.example.com/"})
    assert result.issues == []
    assert result.summary()["issues"] == 0


def test_component_without_vulns_yields_nothing():
    doc = report(
        interesting_findings=[],
        version={"number": "6.0", "vulnerabilities": []},
        main_theme={"slug": "x", "version": {"number": "1"}, "vulnerabilities": []},
        plugins={"akismet": {"slug": "akismet", "version": {"number": "5.0"},
                             "vulnerabilities": []}},
        themes={},
    )
    assert import_wpscan(doc).issues == []


# --------------------------------------------------------------------------- #
# Malformed / junk
# --------------------------------------------------------------------------- #

def test_malformed_json_raises_clean_error():
    with pytest.raises(ImportError_):
        import_wpscan("{not valid json")


def test_empty_document_raises():
    with pytest.raises(ImportError_):
        import_wpscan("   ")


@pytest.mark.parametrize("payload", [42, None, [], "[]", '"a string"', "123", True])
def test_non_wpscan_document_raises(payload):
    with pytest.raises(ImportError_):
        import_wpscan(payload)


def test_malformed_records_inside_valid_document_are_skipped_not_raised():
    doc = report(
        interesting_findings=[interesting(), "not an object", 7],
        plugins={"contact-form-7": plugin(), "b": "junk",
                 "c": {"slug": "c", "vulnerabilities": ["bad", 3]}},
    )
    result = import_wpscan(doc)
    # the good leads survive (slug is the dict key); bad records are skipped
    assert any(i["extra"].get("component") == "contact-form-7" for i in result.issues)
    assert result.skipped_total >= 1
    assert all(isinstance(entry, dict) for entry in result.skipped)


def test_vuln_without_title_is_skipped():
    doc = report(
        interesting_findings=[],
        version=None, main_theme=None, themes={},
        plugins={"p": {"slug": "p", "version": {"number": "1"},
                       "vulnerabilities": [{"fixed_in": "2"}]}},
    )
    result = import_wpscan(doc)
    assert result.issues == []
    assert result.skipped_total >= 1


def test_junk_types_in_sections_are_tolerated():
    doc = {"target_url": "https://wp.example.com/", "plugins": "nonsense",
           "themes": 5, "version": "a string", "interesting_findings": "x"}
    result = import_wpscan(doc)  # must not raise
    assert isinstance(result, ScannerImport)
    assert result.issues == []


# --------------------------------------------------------------------------- #
# Scope
# --------------------------------------------------------------------------- #

def test_scope_keeps_in_scope_target():
    result = import_wpscan(report(), scope=SCOPE)
    assert len(result.issues) == 4


def test_scope_drops_out_of_scope_target():
    # target and every lead location out of scope (the finding has no in-scope url)
    doc = report(target_url="https://other.example.net/",
                 effective_url="https://other.example.net/",
                 interesting_findings=[])
    result = import_wpscan(doc, scope=SCOPE)
    assert result.issues == []
    assert result.skipped_total >= 1


def test_component_location_used_for_scope_when_present():
    doc = report(
        target_url="https://other.example.net/", effective_url="https://other.example.net/",
        interesting_findings=[], version=None, main_theme=None, themes={},
        plugins={"cf7": {"slug": "cf7", "location": "https://wp.example.com/wp-content/plugins/cf7/",
                         "version": {"number": "1"}, "vulnerabilities": [vuln()]}},
    )
    result = import_wpscan(doc, scope=SCOPE)
    assert len(result.issues) == 1
    assert "wp.example.com" in result.issues[0]["url"]


# --------------------------------------------------------------------------- #
# Caps / bounding
# --------------------------------------------------------------------------- #

def test_issue_cap_truncates():
    many = {f"p{i}": {"slug": f"p{i}", "version": {"number": "1"},
                      "vulnerabilities": [vuln(title=f"Advisory {i}")]}
            for i in range(MAX_ISSUES + 50)}
    result = import_wpscan({"target_url": "https://wp.example.com/", "plugins": many})
    assert len(result.issues) == MAX_ISSUES
    assert result.truncated is True
    assert result.warnings


def test_oversized_input_is_bounded():
    huge = "{" + '"target_url":"https://wp.example.com/",' + '"pad":"' + ("A" * (40 * 1024 * 1024)) + '"}'
    with pytest.raises(ImportError_):
        import_wpscan(huge)


def test_long_evidence_is_clipped():
    doc = report(
        interesting_findings=[interesting(interesting_entries=["x" * 5000])],
        version=None, main_theme=None, plugins={}, themes={},
    )
    result = import_wpscan(doc)
    assert len(result.issues[0]["evidence"]) <= MAX_EVIDENCE_CHARS


# --------------------------------------------------------------------------- #
# Determinism / order independence
# --------------------------------------------------------------------------- #

def test_determinism():
    doc = report()
    first = import_wpscan(doc).to_dict()
    second = import_wpscan(copy.deepcopy(doc)).to_dict()
    assert first == second


def test_document_order_preserved_for_plugins():
    doc = report(
        interesting_findings=[], version=None, main_theme=None, themes={},
        plugins={
            "zeta": {"slug": "zeta", "version": {"number": "1"}, "vulnerabilities": [vuln(title="Z")]},
            "alpha": {"slug": "alpha", "version": {"number": "1"}, "vulnerabilities": [vuln(title="A")]},
        },
    )
    comps = [i["extra"]["component"] for i in import_wpscan(doc).issues]
    assert comps == ["zeta", "alpha"]


# --------------------------------------------------------------------------- #
# Neutral wording
# --------------------------------------------------------------------------- #

def test_added_text_is_neutral():
    # titles/evidence come from captured data; assert on the text the importer adds.
    result = import_wpscan(report())
    for issue in result.issues:
        for field in ("description", "solution", "note"):
            lowered = issue[field].lower()
            for banned in ("vulnerable", "exploit", "verdict"):
                assert banned not in lowered, (field, banned)


def test_no_verdict_language_in_serialized_meta():
    dump = json.dumps(import_wpscan(report()).to_dict(), ensure_ascii=False).lower()
    assert "verdict" not in dump


# --------------------------------------------------------------------------- #
# Redaction
# --------------------------------------------------------------------------- #

def test_credential_shaped_evidence_is_redacted():
    doc = report(
        interesting_findings=[interesting(interesting_entries=[f'api_key = "{API_KEY}"'])],
        version=None, main_theme=None, plugins={}, themes={},
    )
    result = import_wpscan(doc)
    assert_no_secret(result.to_dict())


def test_credential_in_reference_url_is_redacted():
    v = vuln(references={"cve": ["2020-1"],
                         "url": [f"https://attacker@wp.example.com/?token={PASSWORD}"]})
    doc = report(
        interesting_findings=[], version=None, main_theme=None, themes={},
        plugins={"p": {"slug": "p", "version": {"number": "1"}, "vulnerabilities": [v]}},
    )
    assert_no_secret(import_wpscan(doc).to_dict())


# --------------------------------------------------------------------------- #
# Offline guarantee: banned imports / calls never appear in the module source
# --------------------------------------------------------------------------- #

def test_module_has_no_banned_imports():
    with open(MODULE_PATH, "r", encoding="utf-8") as handle:
        source = handle.read()
    banned = (
        "subprocess", "import socket", "urllib.request", "import requests",
        "httpx", "import pickle", "import os", "import xml", "socketserver",
        "eval(", "exec(", "compile(", "os.system", ".popen(",
    )
    for token in banned:
        assert token not in source, token
    # file I/O belongs to the test, never to the offline importer module.
    assert "open(" not in source
