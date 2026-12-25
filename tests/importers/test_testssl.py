"""testssl.sh ``--jsonfile`` output importer (:mod:`raven.importers.testssl`)."""
import copy
import json

import pytest

from raven.importers import ImportError_
from raven.importers import testssl as ts
from raven.importers.scanner_reports import MAX_EVIDENCE_CHARS, MAX_ISSUES
from raven.importers.testssl import (
    DEFAULT_CONFIDENCE,
    MAX_FINDINGS,
    STATUS_UNVERIFIED,
    VERIFY_NOTE,
    ScannerImport,
    import_testssl,
)
from raven.scope import Scope

MODULE_PATH = ts.__file__

# A credential-shaped value assembled from pieces so no literal is a real token.
JWT = "eyJ" + "hbGciOiJIUzI1NiJ9." + "eyJzdWIiOiIxMjM0NSJ9." + "abcdef0123456789ABCDEF"

CANDIDATE_KEYS = {
    "title", "severity", "tool_severity", "confidence", "tool_confidence", "url",
    "location", "host", "parameter", "description", "solution", "evidence", "cwe",
    "references", "tool", "tool_rule_id", "status", "note", "instances", "extra",
}


# --------------------------------------------------------------------------- #
# Builders (inline sample reports, nothing fetched or run)
# --------------------------------------------------------------------------- #

def finding(**overrides):
    base = {
        "id": "BREACH",
        "fqdn": "secure.example.com",
        "ip": "secure.example.com/93.184.216.34",
        "port": "443",
        "severity": "LOW",
        "finding": "no gzip/deflate/compress HTTP compression - OK",
    }
    base.update(overrides)
    return base


def mixed():
    return [
        finding(id="SSLv3", severity="HIGH", finding="offered (NOT ok)"),
        finding(id="cert_expiration", severity="MEDIUM",
                finding="expires in 20 days (2027-01-14 08:00)"),
        finding(id="BREACH", severity="LOW", finding="no HTTP compression - OK"),
        finding(id="cipherlist_STRONG", severity="OK", finding="offered"),
        finding(id="scanTime", severity="INFO", finding="42 seconds"),
        finding(id="cipher_order", severity="CRITICAL",
                finding="downgrade observed in the captured handshake"),
        finding(id="client_auth", severity="WARN", finding="scan note for review"),
    ]


# --------------------------------------------------------------------------- #
# Happy path
# --------------------------------------------------------------------------- #

def test_realistic_import_mixed_severities():
    res = import_testssl(json.dumps(mixed()))
    assert isinstance(res, ScannerImport)
    assert res.tool == "testssl"
    assert res.format == "testssl-json"
    # 5 review-worthy (HIGH, MEDIUM, LOW, CRITICAL, WARN); OK + INFO are not leads.
    assert len(res.issues) == 5
    for issue in res.issues:
        assert set(issue) == CANDIDATE_KEYS
        assert issue["status"] == STATUS_UNVERIFIED
        assert issue["note"] == VERIFY_NOTE
        assert issue["tool"] == "testssl"
        assert issue["url"] == ""               # a TLS hint is not a captured URL
        assert issue["location"] == "secure.example.com:443"
        assert issue["host"] == "secure.example.com"
        assert issue["confidence"] == DEFAULT_CONFIDENCE

    first = res.issues[0]
    assert first["tool_rule_id"] == "SSLv3"
    assert "SSLv3" in first["title"]
    assert first["title"].startswith("testssl reported:")
    assert "offered (NOT ok)" in first["description"]
    assert res.meta["findings"] == 7
    assert res.meta["not_imported"] == {"INFO": 1, "OK": 1}


def test_ids_and_targets_preserved():
    ids = [i["tool_rule_id"] for i in import_testssl(mixed()).issues]
    assert ids == ["SSLv3", "cert_expiration", "BREACH", "cipher_order", "client_auth"]


def test_as_import_result_has_no_requests():
    res = import_testssl(mixed())
    assert res.requests == []
    assert res.as_import_result().requests == []


def test_accepts_parsed_object_and_bytes():
    from_obj = import_testssl(mixed())
    from_bytes = import_testssl(json.dumps(mixed()).encode("utf-8"))
    assert len(from_obj.issues) == len(from_bytes.issues) == 5
    assert from_obj.to_dict() == from_bytes.to_dict()


def test_ip_only_entry_locates_by_address():
    # No fqdn: the host is taken from the ip field (``name/address`` or bare).
    issue = import_testssl([finding(fqdn="", ip="93.184.216.34", port="443",
                                    severity="HIGH", finding="offered (NOT ok)")]).issues[0]
    assert issue["location"] == "93.184.216.34:443"
    assert issue["host"] == "93.184.216.34"


# --------------------------------------------------------------------------- #
# Severity mapping (review priority, not a verdict)
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("level,expected", [
    ("CRITICAL", "high"),
    ("HIGH", "high"),
    ("MEDIUM", "medium"),
    ("LOW", "low"),
    ("WARN", "low"),
    ("critical", "high"),
    ("medium", "medium"),
    ("warn", "low"),
])
def test_severity_mapping(level, expected):
    issue = import_testssl([finding(severity=level)]).issues[0]
    assert issue["severity"] == expected
    assert issue["tool_severity"] == level.strip().upper()


def test_unknown_severity_is_skipped_not_crashed():
    res = import_testssl([finding(severity="WHATEVER")])
    assert res.issues == []
    assert res.skipped_total == 1
    assert res.skipped[0]["reason"] == "unknown severity value"


def test_fatal_becomes_a_warning_not_a_lead():
    res = import_testssl([finding(id="service", severity="FATAL",
                                  finding="could not connect")])
    assert res.issues == []
    assert any("fatal" in w.lower() and "service" in w for w in res.warnings)


# --------------------------------------------------------------------------- #
# OK / INFO handling (counted, not flooded in)
# --------------------------------------------------------------------------- #

def test_ok_and_info_not_imported_by_default():
    report = [finding(id=f"ok_{n}", severity="OK", finding="offered") for n in range(5)]
    report += [finding(id=f"info_{n}", severity="INFO", finding="note") for n in range(3)]
    res = import_testssl(report)
    assert res.issues == []
    assert res.meta["not_imported"] == {"INFO": 3, "OK": 5}
    assert res.to_dict()["counts"] == {"high": 0, "medium": 0, "low": 0, "info": 0}


def test_include_info_carries_info_as_info_priority():
    res = import_testssl([finding(id="scanTime", severity="INFO", finding="42 seconds")],
                         include_info=True)
    assert len(res.issues) == 1
    issue = res.issues[0]
    assert issue["severity"] == "info"
    assert issue["tool_severity"] == "INFO"
    # OK is still a passed check, never a lead, even with include_info.
    only_ok = import_testssl([finding(severity="OK", finding="offered")], include_info=True)
    assert only_ok.issues == []
    assert only_ok.meta["not_imported"] == {"OK": 1}


# --------------------------------------------------------------------------- #
# Malformed / empty / junk input
# --------------------------------------------------------------------------- #

def test_malformed_json_raises_clean_error():
    with pytest.raises(ImportError_):
        import_testssl('[{"id": "BREACH",')


@pytest.mark.parametrize("payload", [
    '{"scanResult": []}',       # the pretty object form is not this flat importer
    '{"id": "x"}',              # a single object, not an array
    "123",                      # a scalar JSON value
    "null",
    '"a string"',
])
def test_non_array_top_level_raises(payload):
    with pytest.raises(ImportError_):
        import_testssl(payload)


@pytest.mark.parametrize("payload", [123, None, 4.5, object()])
def test_non_text_object_raises(payload):
    with pytest.raises(ImportError_):
        import_testssl(payload)


def test_empty_report_string_raises():
    with pytest.raises(ImportError_):
        import_testssl("   ")


def test_empty_array_zero_leads():
    res = import_testssl("[]")
    assert res.issues == []
    assert res.truncated is False
    assert res.meta["findings"] == 0
    assert res.to_dict()["counts"] == {"high": 0, "medium": 0, "low": 0, "info": 0}


def test_junk_entries_handled_not_crashed():
    res = import_testssl(["not-a-dict", 7, None, {"severity": "HIGH"},
                          {"id": "x", "finding": "no sev"}, finding(severity="HIGH")])
    # Only the one well-formed, review-worthy entry survives; the rest are skipped.
    assert len(res.issues) == 1
    assert res.skipped_total == 5
    reasons = {entry["reason"] for entry in res.skipped}
    assert "finding is not an object" in reasons
    assert "no id" in reasons
    assert "no severity" in reasons


# --------------------------------------------------------------------------- #
# Bounds
# --------------------------------------------------------------------------- #

def test_finding_count_is_bounded():
    many = [finding(severity="HIGH", finding="offered (NOT ok)")
            for _ in range(MAX_ISSUES + 50)]
    res = import_testssl(many)
    assert len(res.issues) == MAX_ISSUES
    assert res.truncated is True
    assert res.to_dict()["truncated"] is True


def test_long_finding_text_is_clipped():
    issue = import_testssl([finding(severity="HIGH", finding="A" * 20_000)]).issues[0]
    assert 0 < len(issue["description"]) <= MAX_EVIDENCE_CHARS


def test_max_findings_constant_is_a_cap():
    assert MAX_FINDINGS >= MAX_ISSUES


# --------------------------------------------------------------------------- #
# Scope (TLS hints carry a host, so the scope is applied)
# --------------------------------------------------------------------------- #

def test_scope_keeps_in_scope_host():
    scope = Scope(include=["*.example.com"], exclude=[], ports=[443])
    res = import_testssl(mixed(), scope=scope)
    assert len(res.issues) == 5                 # every host is secure.example.com
    assert all(i["host"] == "secure.example.com" for i in res.issues)


def test_scope_drops_out_of_scope_host():
    scope = Scope(include=["*.example.com"], exclude=[], ports=[443])
    report = [finding(fqdn="attacker.test", ip="attacker.test/10.0.0.1", severity="HIGH",
                      finding="offered (NOT ok)")]
    res = import_testssl(report, scope=scope)
    assert res.issues == []
    assert res.skipped_total == 1
    assert res.skipped[0]["reason"] == "out of scope"


def test_scope_drops_entry_with_no_host():
    scope = Scope(include=["*.example.com"], exclude=[], ports=[443])
    res = import_testssl([{"id": "scanProblem", "severity": "HIGH", "finding": "x"}],
                         scope=scope)
    assert res.issues == []
    assert res.skipped[0]["reason"] == "no URL or host to check against the scope"


# --------------------------------------------------------------------------- #
# Determinism and order
# --------------------------------------------------------------------------- #

def test_determinism():
    doc = mixed()
    first = import_testssl(copy.deepcopy(doc)).to_dict()
    second = import_testssl(copy.deepcopy(doc)).to_dict()
    assert first == second


def test_document_order_preserved():
    forward = [i["tool_rule_id"] for i in import_testssl(mixed()).issues]
    reversed_doc = import_testssl(list(reversed(mixed()))).issues
    assert [i["tool_rule_id"] for i in reversed_doc] == list(reversed(forward))


# --------------------------------------------------------------------------- #
# Neutral wording and redaction
# --------------------------------------------------------------------------- #

def test_neutral_wording_in_serialized_output():
    dump = json.dumps(import_testssl(mixed()).to_dict(), ensure_ascii=False).lower()
    for banned in ("vulnerable", "exploit", "verdict"):
        assert banned not in dump


def test_titles_are_neutral():
    for issue in import_testssl(mixed()).issues:
        lowered = issue["title"].lower()
        assert "vulnerable" not in lowered
        assert "exploitable" not in lowered


def test_credential_shaped_finding_is_redacted():
    report = [finding(severity="HIGH", finding=f"Authorization: Bearer {JWT}")]
    dump = json.dumps(import_testssl(report).to_dict(), ensure_ascii=False)
    assert JWT not in dump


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
