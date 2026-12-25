"""Nikto native JSON output importer (:mod:`raven.importers.nikto`)."""
import copy
import json

import pytest

from raven.analyzers.base import Signal
from raven.importers import ImportError_, ImportedRequest, ImportResult
from raven.importers import nikto as nk
from raven.importers import scanner_reports as sr
from raven.importers.nikto import (
    FINDING_CONFIDENCE,
    MAX_HOSTS,
    REVIEW_PRIORITY,
    STATUS_UNVERIFIED,
    UNRATED,
    VERIFY_NOTE,
    ScannerImport,
    import_nikto,
)
from raven.scope import Scope

MODULE_PATH = nk.__file__

# Credential-shaped values are assembled from pieces so no literal is a real key.
API_KEY = "sk_" "live_" + "9aB8cD7eF6" * 3
PASSWORD = "hunter2-very-secret-pass"
JWT = "eyJ" + "hbGciOiJIUzI1NiJ9" + "." + "eyJ" + "zdWIiOiIxMjM0NTYIn0" + "." + "sig" + "A1b2C3" * 5
SECRETS = (API_KEY, PASSWORD, JWT)

CANDIDATE_KEYS = {
    "title", "severity", "tool_severity", "confidence", "tool_confidence", "url",
    "location", "host", "parameter", "description", "solution", "evidence", "cwe",
    "references", "tool", "tool_rule_id", "status", "note", "instances", "extra",
}

SCOPE = Scope(["app.example.com"], [], [80, 443])


def assert_no_secret(value):
    text = value if isinstance(value, str) else json.dumps(value, ensure_ascii=False)
    for secret in SECRETS:
        assert secret not in text


# --------------------------------------------------------------------------- #
# Builders
# --------------------------------------------------------------------------- #

def vuln(**overrides):
    base = {
        "id": "999986",
        "method": "GET",
        "url": "/",
        "msg": "The anti-clickjacking X-Frame-Options header is not present.",
        "OSVDB": "0",
        "references": "https://owasp.org/www-community/clickjacking",
    }
    base.update(overrides)
    return base


def host(**overrides):
    base = {
        "host": "app.example.com",
        "ip": "93.184.216.34",
        "port": "80",
        "banner": "Apache/2.4.1 (Unix)",
        "vulnerabilities": [
            vuln(),
            vuln(id="999103", url="/admin/", msg="Admin login page/section found.",
                 OSVDB="3092", references=""),
            vuln(id="999972", method="GET", url="/robots.txt",
                 msg="The robots.txt file contains 3 entries which should be reviewed.",
                 OSVDB="0", references=""),
        ],
    }
    base.update(overrides)
    return base


# --------------------------------------------------------------------------- #
# Happy path: a realistic report with several entries
# --------------------------------------------------------------------------- #

def test_realistic_single_host_several_vulns():
    result = import_nikto(json.dumps(host()), scope=SCOPE)
    assert isinstance(result, ScannerImport)
    assert result.tool == "nikto"
    assert result.format == "nikto-json"
    assert len(result.issues) == 3

    first = result.issues[0]
    assert set(first) >= CANDIDATE_KEYS
    assert first["tool"] == "nikto"
    # id -> rule, reconstructed URL, method and msg are all carried.
    assert first["tool_rule_id"] == "999986"
    assert first["url"] == "http://app.example.com/"
    assert first["extra"]["method"] == "GET"
    assert "X-Frame-Options" in first["description"]
    assert first["title"].startswith("Nikto reported:")
    assert first["host"] == "app.example.com"
    assert first["status"] == STATUS_UNVERIFIED
    assert first["note"] == VERIFY_NOTE

    admin = result.issues[1]
    assert admin["url"] == "http://app.example.com/admin/"
    assert admin["tool_rule_id"] == "999103"
    assert admin["extra"]["osvdb"] == 3092
    assert admin["extra"]["banner"] == "Apache/2.4.1 (Unix)"
    assert admin["extra"]["ip"] == "93.184.216.34"


def test_each_http_entry_yields_one_imported_request():
    result = import_nikto(json.dumps(host()), scope=SCOPE)
    assert len(result.requests) == 3
    req = result.requests[0]
    assert isinstance(req, ImportedRequest)
    assert req.method == "GET"
    assert req.url == "http://app.example.com/"
    assert req.source == "nikto"


# --------------------------------------------------------------------------- #
# Array-of-hosts variant
# --------------------------------------------------------------------------- #

def test_array_of_hosts_variant():
    second = host(host="app.example.com", port="443",
                  vulnerabilities=[vuln(id="200", url="/secure", msg="TLS endpoint present.")])
    result = import_nikto(json.dumps([host(), second]), scope=SCOPE)
    assert result.format == "nikto-json-array"
    assert len(result.issues) == 4
    assert result.meta["hosts"] == 2
    # Port 443 reconstructs as https.
    https_urls = [i["url"] for i in result.issues if i["url"].startswith("https://")]
    assert https_urls == ["https://app.example.com/secure"]


def test_list_passed_directly():
    result = import_nikto([host()])
    assert result.format == "nikto-json-array"
    assert len(result.issues) == 3


def test_single_object_passed_directly():
    result = import_nikto(host())
    assert result.format == "nikto-json"
    assert len(result.issues) == 3


# --------------------------------------------------------------------------- #
# References carried
# --------------------------------------------------------------------------- #

def test_references_are_carried():
    result = import_nikto(json.dumps(host()))
    issue = result.issues[0]
    assert any("owasp.org" in ref for ref in issue["references"])


def test_entry_without_references_has_empty_list():
    result = import_nikto(json.dumps(host()))
    assert result.issues[1]["references"] == []


# --------------------------------------------------------------------------- #
# Scheme inference / scope filtering of reconstructed URLs
# --------------------------------------------------------------------------- #

def test_nonstandard_port_warns_and_keeps_port():
    doc = host(port="8080", vulnerabilities=[vuln(url="/y", msg="A header is present.")])
    result = import_nikto(json.dumps(doc))
    assert result.issues[0]["url"] == "http://app.example.com:8080/y"
    assert any("does not record the scheme" in w for w in result.warnings)


def test_out_of_scope_url_is_dropped():
    inside = host()
    outside = host(host="other.test", ip="",
                   vulnerabilities=[vuln(id="x", url="/leak", msg="A path is reachable.")])
    result = import_nikto(json.dumps([inside, outside]), scope=SCOPE)
    assert len(result.issues) == 3
    assert result.skip_counts.get("out of scope") == 1
    assert all(i["host"] == "app.example.com" for i in result.issues)


def test_no_scope_keeps_every_host():
    inside = host()
    outside = host(host="other.test",
                   vulnerabilities=[vuln(id="x", url="/leak", msg="A path is reachable.")])
    result = import_nikto(json.dumps([inside, outside]))
    assert len(result.issues) == 4


def test_empty_path_reconstructs_to_origin_root():
    # An empty path still reconstructs the host root URL, which is scope-checked.
    doc = host(vulnerabilities=[vuln(id="p", method="", url="", msg="Server fingerprint noted.")])
    result = import_nikto(json.dumps(doc), scope=SCOPE)
    assert len(result.issues) == 1
    assert result.issues[0]["url"] == "http://app.example.com/"
    assert result.issues[0]["host"] == "app.example.com"
    # No method -> no imported request even though a URL was reconstructed.
    assert result.requests == []


# --------------------------------------------------------------------------- #
# Malformed / empty / junk handling
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("bad", ["", "   \n\t ", "   "])
def test_empty_document_raises(bad):
    with pytest.raises(ImportError_):
        import_nikto(bad)


@pytest.mark.parametrize("bad", ["{not json", "{'bad': 1}", "<niktoscan></niktoscan>", "][",
                                 "truncat"])
def test_malformed_json_raises_clean_error(bad):
    with pytest.raises(ImportError_):
        import_nikto(bad)


@pytest.mark.parametrize("not_nikto", [
    '{"foo": 1, "bar": 2}',
    '[{"foo": 1}, {"bar": 2}]',
    '"just a string"',
    "42",
    '{"host": "x", "port": 80}',          # no vulnerabilities array
])
def test_non_nikto_document_raises(not_nikto):
    with pytest.raises(ImportError_):
        import_nikto(not_nikto)


def test_empty_array_yields_zero_leads():
    result = import_nikto("[]")
    assert result.issues == []
    assert result.format == "nikto-json-array"


def test_host_with_no_vulns_yields_zero_leads():
    result = import_nikto(json.dumps(host(vulnerabilities=[])))
    assert result.issues == []
    assert result.format == "nikto-json"


def test_entry_without_message_is_skipped():
    doc = host(vulnerabilities=[vuln(msg=""), vuln(id="ok", msg="A header is present.")])
    result = import_nikto(json.dumps(doc))
    assert len(result.issues) == 1
    assert result.skip_counts.get("no message") == 1


def test_non_dict_entries_skipped_with_reason():
    doc = host(vulnerabilities=[1, "x", None, [1, 2], vuln(id="ok", msg="A header is present.")])
    result = import_nikto(json.dumps(doc))
    assert len(result.issues) == 1
    assert result.skip_counts.get("item is not an object") == 4


def test_non_dict_host_entries_skipped():
    result = import_nikto([1, "x", None, host()])
    assert len(result.issues) == 3
    assert result.skip_counts.get("no vulnerabilities array") == 3


def test_odd_field_types_do_not_crash():
    doc = {
        "host": 55, "ip": ["not", "a", "string"], "port": "not-a-port", "banner": {"x": 1},
        "vulnerabilities": [
            {"id": 12345, "method": 7, "url": 9, "msg": "A header is present.",
             "OSVDB": {"k": 1}, "references": 3},
        ],
    }
    result = import_nikto([doc])
    assert len(result.issues) == 1
    assert result.issues[0]["severity"] == REVIEW_PRIORITY


# --------------------------------------------------------------------------- #
# Unrated / neutral review priority
# --------------------------------------------------------------------------- #

def test_review_priority_is_fixed_and_marked_unrated():
    for issue in import_nikto(json.dumps(host())).issues:
        assert issue["severity"] == REVIEW_PRIORITY
        assert issue["tool_severity"] == UNRATED
        assert issue["confidence"] == FINDING_CONFIDENCE


# --------------------------------------------------------------------------- #
# Caps / bounding
# --------------------------------------------------------------------------- #

def test_host_cap_marks_truncated(monkeypatch):
    monkeypatch.setattr(nk, "MAX_HOSTS", 2)
    docs = [host(host="app.example.com", vulnerabilities=[vuln(id=f"t{i}", url=f"/{i}",
            msg="A header is present.")]) for i in range(5)]
    result = import_nikto(docs)
    assert result.truncated is True
    assert len(result.issues) == 2
    assert any("host limit" in w for w in result.warnings)


def test_issue_cap_marks_truncated(monkeypatch):
    monkeypatch.setattr(sr, "MAX_ISSUES", 3)
    doc = host(vulnerabilities=[vuln(id=f"t{i}", url=f"/{i}", msg="A header is present.")
                                for i in range(10)])
    result = import_nikto(doc)
    assert len(result.issues) == 3
    assert result.truncated is True


def test_oversized_document_raises(monkeypatch):
    monkeypatch.setattr(sr, "MAX_REPORT_CHARS", 128)
    with pytest.raises(ImportError_):
        import_nikto(json.dumps([host(), host(), host(), host()]))


def test_message_is_length_bounded():
    doc = host(vulnerabilities=[vuln(msg="A" * 9000)])
    issue = import_nikto(json.dumps(doc)).issues[0]
    assert len(issue["description"]) <= sr.MAX_DESCRIPTION_CHARS
    assert len(issue["evidence"]) <= sr.MAX_EVIDENCE_CHARS


# --------------------------------------------------------------------------- #
# Determinism and order independence
# --------------------------------------------------------------------------- #

def test_determinism():
    first = import_nikto(json.dumps(host()), scope=SCOPE).to_dict()
    second = import_nikto(json.dumps(host()), scope=SCOPE).to_dict()
    assert first == second


def test_order_independence():
    forward = import_nikto([host(), host(host="app.example.com", port="443",
                            vulnerabilities=[vuln(id="z", url="/z", msg="A path is present.")])],
                           scope=SCOPE)
    backward = import_nikto([host(host="app.example.com", port="443",
                             vulnerabilities=[vuln(id="z", url="/z", msg="A path is present.")]),
                             host()], scope=SCOPE)

    def ident(result):
        return {(i["tool_rule_id"], i["url"]) for i in result.issues}

    assert ident(forward) == ident(backward)


def test_input_not_mutated():
    docs = [host(), host()]
    snapshot = copy.deepcopy(docs)
    import_nikto(docs, scope=SCOPE)
    assert docs == snapshot


# --------------------------------------------------------------------------- #
# Neutral wording
# --------------------------------------------------------------------------- #

def test_neutral_wording_in_serialized_output():
    dump = json.dumps(import_nikto(json.dumps(host())).to_dict(), ensure_ascii=False).lower()
    for banned in ("vulnerable", "exploit", "verdict"):
        assert banned not in dump


def test_titles_are_neutral():
    for issue in import_nikto(json.dumps(host())).issues:
        lowered = issue["title"].lower()
        assert "vulnerable" not in lowered
        assert "exploitable" not in lowered
        assert issue["title"].startswith("Nikto reported")


# --------------------------------------------------------------------------- #
# Redaction
# --------------------------------------------------------------------------- #

def test_credential_shaped_text_is_redacted():
    doc = host(vulnerabilities=[
        vuln(id="leak", url="/", msg=f"A configuration file exposes api_key={API_KEY} value.",
             references=f"https://user:{PASSWORD}@example.com/doc token={JWT}"),
    ])
    result = import_nikto(json.dumps(doc))
    assert_no_secret(result.to_dict())
    assert_no_secret([s.to_dict() for s in sr.to_signals(result)])


# --------------------------------------------------------------------------- #
# Integration with scanner_reports signals / result shape
# --------------------------------------------------------------------------- #

def test_as_import_result_shape():
    imported = import_nikto(json.dumps(host()), scope=SCOPE).as_import_result()
    assert isinstance(imported, ImportResult)
    assert imported.source == "nikto"
    assert all(isinstance(r, ImportedRequest) for r in imported.requests)


def test_to_signals_are_review_priorities():
    result = import_nikto(json.dumps(host()))
    signals = sr.to_signals(result)
    assert signals and all(isinstance(s, Signal) for s in signals)
    kinds = {s.kind for s in signals}
    assert "scanner.nikto.999986" in kinds
    assert all(s.kind.startswith("scanner.nikto.") for s in signals)
    signal = signals[0]
    assert signal.analyzer == "scanner_reports"
    assert signal.detail["status"] == STATUS_UNVERIFIED
    assert signal.detail["note"] == VERIFY_NOTE


# --------------------------------------------------------------------------- #
# Offline guarantee: banned imports / calls never appear in the module source
# --------------------------------------------------------------------------- #

def test_module_has_no_banned_imports():
    with open(MODULE_PATH, "r", encoding="utf-8") as handle:
        source = handle.read()
    banned = (
        "subprocess", "import socket", "urllib.request", "import requests",
        "httpx", "import pickle", "import os", "import xml", "socketserver",
        "eval(", "exec(", "compile(", "os.system", ".popen(", "open(",
    )
    for token in banned:
        assert token not in source, token
