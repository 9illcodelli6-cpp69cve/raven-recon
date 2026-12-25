"""nuclei native JSON/JSONL output importer (:mod:`raven.importers.nuclei_output`)."""
import copy
import json

import pytest

from raven.analyzers.base import Signal
from raven.importers import ImportError_, ImportedRequest, ImportResult
from raven.importers import nuclei_output as nu
from raven.importers import scanner_reports as sr
from raven.importers.nuclei_output import (
    MATCH_CONFIDENCE,
    MAX_RECORDS,
    STATUS_UNVERIFIED,
    VERIFY_NOTE,
    ScannerImport,
    import_nuclei_output,
)
from raven.scope import Scope

# Credential-shaped values are assembled from pieces so no literal is a real key.
API_KEY = "sk_" "live_" + "9aB8cD7eF6" * 3
BEARER = "tok-" + "Q7w8E9r0T1y2" * 3
SESSION = "s3ss10n" + "Zx9Kq4" * 4
PASSWORD = "hunter2-very-secret-pass"
JWT = "eyJ" + "hbGciOiJIUzI1NiJ9" + "." + "eyJ" + "zdWIiOiIxMjM0NTY3ODkwIn0" + "." + "sig" + "A1b2C3" * 5
SECRETS = (API_KEY, BEARER, SESSION, PASSWORD, JWT)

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

def info(**overrides):
    base = {
        "name": "Example Server Banner Detection",
        "author": ["pdteam", "researcher"],
        "tags": ["tech", "apache", "detect"],
        "description": "The template matched a server banner in the response.",
        "reference": ["https://example.com/doc", "https://example.com/doc2"],
        "severity": "high",
        "classification": {
            "cve-id": ["CVE-2026-0001"],
            "cwe-id": ["CWE-200"],
            "cvss-score": 7.5,
            "cvss-metrics": "CVSS:3.1/AV:N/AC:L",
        },
        "remediation": "Upgrade the affected component to a current release.",
    }
    base.update(overrides)
    return base


def record(**overrides):
    base = {
        "template-id": "example-server-banner",
        "template-path": "/home/r/nuclei-templates/http/example.yaml",
        "template-url": "https://templates.example.com/http/example.yaml",
        "info": info(),
        "type": "http",
        "host": "https://app.example.com",
        "matched-at": "https://app.example.com/status",
        "matcher-name": "apache",
        "extracted-results": ["Apache/2.4.1"],
        "matcher-status": True,
    }
    base.update(overrides)
    return base


def jsonl(*records):
    return "\n".join(json.dumps(rec) for rec in records)


def as_array(*records):
    return json.dumps(list(records))


# --------------------------------------------------------------------------- #
# Happy path across the three encodings
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("fmt,build", [
    # One object on one line is an ordinary JSON object, however it was written.
    ("nuclei-json", lambda: jsonl(record())),
    ("nuclei-json-array", lambda: as_array(record())),
    ("nuclei-json", lambda: json.dumps(record())),
])
def test_happy_path_encodings(fmt, build):
    result = import_nuclei_output(build(), scope=SCOPE)
    assert isinstance(result, ScannerImport)
    assert result.tool == "nuclei"
    assert result.format == fmt
    assert len(result.issues) == 1
    issue = result.issues[0]
    assert set(issue) >= CANDIDATE_KEYS
    assert issue["tool"] == "nuclei"
    assert issue["severity"] == "high"
    assert issue["tool_severity"] == "high"
    assert issue["confidence"] == MATCH_CONFIDENCE
    assert issue["status"] == STATUS_UNVERIFIED
    assert issue["note"] == VERIFY_NOTE
    assert issue["url"] == "https://app.example.com/status"
    assert issue["host"] == "app.example.com"
    assert issue["cwe"] == ["CWE-200"]
    assert "CVE-2026-0001" in issue["extra"]["cve"]
    assert issue["tool_rule_id"] == "example-server-banner"
    assert "example.com/doc" in " ".join(issue["references"])
    assert "Apache/2.4.1" in issue["evidence"]
    assert issue["extra"]["type"] == "http"
    assert issue["extra"]["tags"] == ["tech", "apache", "detect"]


def test_multiline_jsonl_detected():
    recs = [record(), record(**{"template-id": "b",
                                "matched-at": "https://app.example.com/b"})]
    result = import_nuclei_output(jsonl(*recs), scope=SCOPE)
    assert result.format == "nuclei-jsonl"
    assert len(result.issues) == 2


def test_single_object_passed_directly():
    result = import_nuclei_output(record())
    assert result.format == "nuclei-json"
    assert len(result.issues) == 1


def test_list_passed_directly():
    result = import_nuclei_output([record(), record()])
    assert result.format == "nuclei-json-array"
    assert len(result.issues) == 2


def test_jsonl_multiple_records_and_array_agree():
    recs = [record(), record(**{"template-id": "second", "matched-at":
                                "https://app.example.com/other"})]
    from_jsonl = import_nuclei_output(jsonl(*recs), scope=SCOPE).to_dict()
    from_array = import_nuclei_output(as_array(*recs), scope=SCOPE).to_dict()
    assert [i["tool_rule_id"] for i in from_jsonl["issues"]] == \
           [i["tool_rule_id"] for i in from_array["issues"]]


# --------------------------------------------------------------------------- #
# Severity mapping
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("raw,expected", [
    ("critical", "high"), ("high", "high"), ("medium", "medium"), ("low", "low"),
    ("info", "info"), ("informational", "info"), ("unknown", "info"),
    ("CRITICAL", "high"),
])
def test_severity_mapping(raw, expected):
    rec = record(info=info(severity=raw))
    issue = import_nuclei_output(json.dumps(rec)).issues[0]
    assert issue["severity"] == expected
    assert issue["tool_severity"].lower() == raw.lower()


def test_severity_from_cvss_when_label_unknown():
    cls = {"cvss-score": 9.1}
    rec = record(info=info(severity="weird-value", classification=cls))
    assert import_nuclei_output(json.dumps(rec)).issues[0]["severity"] == "high"


def test_severity_defaults_to_info_without_label_or_score():
    rec = record(info=info(severity="", classification={}))
    assert import_nuclei_output(json.dumps(rec)).issues[0]["severity"] == "info"


# --------------------------------------------------------------------------- #
# Clean / empty / not-nuclei input
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("bad", ["", "   \n\t ", "   "])
def test_empty_document_raises(bad):
    with pytest.raises(ImportError_):
        import_nuclei_output(bad)


@pytest.mark.parametrize("empty", ["[]", " [ ] "])
def test_empty_findings_yield_no_candidates(empty):
    result = import_nuclei_output(empty, scope=SCOPE)
    assert result.issues == []
    assert result.format == "nuclei-json-array"


@pytest.mark.parametrize("not_nuclei", [
    '{"foo": 1, "bar": 2}',
    '[{"foo": 1}, {"bar": 2}]',
    '"just a string"',
    "not json at all",
    "42",
])
def test_non_nuclei_raises(not_nuclei):
    with pytest.raises(ImportError_):
        import_nuclei_output(not_nuclei)


def test_oversized_document_raises(monkeypatch):
    monkeypatch.setattr(sr, "MAX_REPORT_CHARS", 128)
    with pytest.raises(ImportError_):
        import_nuclei_output(jsonl(record(), record(), record(), record()))


# --------------------------------------------------------------------------- #
# Defensive handling of junk
# --------------------------------------------------------------------------- #

def test_malformed_jsonl_lines_are_skipped_not_raised():
    text = "\n".join([json.dumps(record()), "{ this is not json", "",
                       json.dumps(record(**{"template-id": "ok2",
                                            "matched-at": "https://app.example.com/x"}))])
    result = import_nuclei_output(text, scope=SCOPE)
    assert len(result.issues) == 2
    reasons = {entry["reason"] for entry in result.skipped}
    assert "malformed JSON line" in reasons
    assert result.meta["malformed_lines"] == 1


def test_all_lines_malformed_raises():
    with pytest.raises(ImportError_):
        import_nuclei_output("{bad\n{also bad\n}")


def test_non_dict_records_skipped_with_reason():
    result = import_nuclei_output([1, "x", None, [1, 2], record()])
    assert len(result.issues) == 1
    assert result.skip_counts.get("record is not an object") == 4


def test_odd_field_types_do_not_crash():
    rec = {
        "template-id": 12345, "info": {"name": "Odd Types Case", "severity": None,
                                       "tags": 7, "reference": 9, "classification": "nope",
                                       "author": {"x": 1}},
        "type": "http", "host": 55, "matched-at": ["not", "a", "string"],
        "extracted-results": {"a": 1}, "request": 3, "response": object(),
    }
    result = import_nuclei_output([rec])
    assert len(result.issues) == 1
    assert result.issues[0]["severity"] == "info"


# --------------------------------------------------------------------------- #
# Determinism and order independence
# --------------------------------------------------------------------------- #

def test_determinism():
    recs = [record(), record(**{"template-id": "b", "matched-at": "https://app.example.com/b"})]
    first = import_nuclei_output(jsonl(*recs), scope=SCOPE).to_dict()
    second = import_nuclei_output(jsonl(*recs), scope=SCOPE).to_dict()
    assert first == second


def test_order_independence():
    recs = [
        record(**{"template-id": "a", "matched-at": "https://app.example.com/a"}),
        record(**{"template-id": "b", "matched-at": "https://app.example.com/b"}),
        record(**{"template-id": "c", "matched-at": "https://app.example.com/c"}),
    ]
    forward = import_nuclei_output(jsonl(*recs), scope=SCOPE)
    backward = import_nuclei_output(jsonl(*reversed(recs)), scope=SCOPE)

    def ident(result):
        return {(i["tool_rule_id"], i["url"]) for i in result.issues}

    assert ident(forward) == ident(backward)


def test_input_not_mutated():
    recs = [record(), record()]
    snapshot = copy.deepcopy(recs)
    import_nuclei_output(recs, scope=SCOPE)
    assert recs == snapshot


# --------------------------------------------------------------------------- #
# Neutral wording
# --------------------------------------------------------------------------- #

def test_neutral_wording():
    result = import_nuclei_output(jsonl(record(), record(info=info(severity="info"))),
                                  scope=SCOPE)
    for issue in result.issues:
        lowered = (issue["title"] + issue["note"] + issue["description"]).lower()
        assert "vulnerable" not in lowered
        assert "exploitable" not in lowered
        assert issue["title"].startswith("nuclei reported")
    for signal in sr.to_signals(result):
        assert "vulnerable" not in signal.title.lower()
        assert "exploitable" not in signal.title.lower()


# --------------------------------------------------------------------------- #
# Redaction
# --------------------------------------------------------------------------- #

def test_credentials_are_redacted_everywhere():
    rec = record(
        info=info(reference=[f"https://user:{PASSWORD}@example.com/doc"]),
        **{
            "extracted-results": [API_KEY, "Apache/2.4.1"],
            "request": ("GET /status HTTP/1.1\r\n"
                        f"Host: app.example.com\r\nAuthorization: Bearer {BEARER}\r\n"
                        f"Cookie: session={SESSION}\r\n\r\nbody-with-{JWT}"),
            "response": ("HTTP/1.1 200 OK\r\n"
                         f"Set-Cookie: id={SESSION}\r\nX-Api-Key: {API_KEY}\r\n\r\n"
                         f"token={JWT}"),
        },
    )
    result = import_nuclei_output(json.dumps(rec), scope=SCOPE)
    assert_no_secret(result.to_dict())
    assert_no_secret([s.to_dict() for s in sr.to_signals(result)])
    issue = result.issues[0]
    # The request is still represented, just without the secret material.
    assert "Authorization" in issue["extra"]["request_headers"]
    assert "Apache/2.4.1" in issue["evidence"]


def test_request_block_yields_a_redacted_imported_request():
    rec = record(**{"request": f"POST /login HTTP/1.1\r\nHost: app.example.com\r\n"
                               f"Authorization: Bearer {BEARER}\r\n\r\n"})
    result = import_nuclei_output(json.dumps(rec), scope=SCOPE)
    assert len(result.requests) == 1
    req = result.requests[0]
    assert isinstance(req, ImportedRequest)
    assert req.method == "POST"
    assert req.url == "https://app.example.com/status"
    assert req.source == "nuclei"
    assert_no_secret(json.dumps(result.as_import_result().__dict__, default=str))


def test_http_record_without_request_adds_no_imported_request():
    result = import_nuclei_output(json.dumps(record()), scope=SCOPE)
    assert result.requests == []


# --------------------------------------------------------------------------- #
# Scope
# --------------------------------------------------------------------------- #

def test_out_of_scope_url_skipped():
    recs = [record(),
            record(**{"template-id": "x", "matched-at": "https://other.test/x",
                      "host": "https://other.test"})]
    result = import_nuclei_output(jsonl(*recs), scope=SCOPE)
    assert len(result.issues) == 1
    assert result.skip_counts.get("out of scope") == 1


def test_no_scope_keeps_everything():
    recs = [record(), record(**{"matched-at": "https://other.test/x"})]
    assert len(import_nuclei_output(jsonl(*recs)).issues) == 2


def test_host_based_protocols_scoped_by_host():
    in_scope = record(**{"template-id": "net", "type": "network",
                         "host": "app.example.com:443", "matched-at": "app.example.com:443"})
    out = record(**{"template-id": "net2", "type": "network",
                    "host": "other.test:443", "matched-at": "other.test:443"})
    result = import_nuclei_output(jsonl(in_scope, out), scope=SCOPE)
    assert len(result.issues) == 1
    issue = result.issues[0]
    assert issue["host"] == "app.example.com"
    assert issue["location"] == "app.example.com:443"
    assert issue["extra"]["port"] == 443
    assert issue["url"] == ""


def test_dns_record_scoped_by_host():
    rec = record(**{"template-id": "dns", "type": "dns", "host": "app.example.com",
                    "matched-at": "app.example.com"})
    result = import_nuclei_output(json.dumps(rec), scope=SCOPE)
    assert len(result.issues) == 1
    assert result.issues[0]["host"] == "app.example.com"


def test_file_location_kept_and_scope_warned():
    rec = record(**{"template-id": "file-check", "type": "file",
                    "host": "config/app.yaml", "matched-at": "config/app.yaml"})
    result = import_nuclei_output(json.dumps(rec), scope=SCOPE)
    assert len(result.issues) == 1
    issue = result.issues[0]
    assert issue["url"] == ""
    assert issue["host"] == ""
    assert issue["location"] == "config/app.yaml"
    assert any("code or package" in w for w in result.warnings)


# --------------------------------------------------------------------------- #
# Caps
# --------------------------------------------------------------------------- #

def test_record_cap_marks_truncated(monkeypatch):
    monkeypatch.setattr(nu, "MAX_RECORDS", 3)
    recs = [record(**{"template-id": f"t{i}", "matched-at": f"https://app.example.com/{i}"})
            for i in range(6)]
    result = import_nuclei_output(jsonl(*recs), scope=SCOPE)
    assert result.truncated is True
    assert len(result.issues) == 3
    assert any("record limit" in w for w in result.warnings)


def test_evidence_is_length_bounded():
    rec = record(**{"extracted-results": ["A" * 5000]})
    issue = import_nuclei_output(json.dumps(rec)).issues[0]
    assert len(issue["evidence"]) <= sr.MAX_EVIDENCE_CHARS


def test_http_preview_is_length_bounded():
    big = "GET / HTTP/1.1\r\n" + "\r\n".join(f"X-Head-{i}: value{i}" for i in range(2000))
    rec = record(**{"request": big + "\r\n\r\n"})
    issue = import_nuclei_output(json.dumps(rec)).issues[0]
    assert len(issue["extra"]["request_headers"]) <= nu.MAX_HTTP_PREVIEW_CHARS


# --------------------------------------------------------------------------- #
# Result shape / integration with scanner_reports signals
# --------------------------------------------------------------------------- #

def test_as_import_result_shape():
    result = import_nuclei_output(json.dumps(record()), scope=SCOPE)
    imported = result.as_import_result()
    assert isinstance(imported, ImportResult)
    assert imported.source == "nuclei"
    assert all(isinstance(r, ImportedRequest) for r in imported.requests)


def test_to_signals_are_review_priorities():
    result = import_nuclei_output(json.dumps(record()))
    signals = sr.to_signals(result)
    assert signals and all(isinstance(s, Signal) for s in signals)
    signal = signals[0]
    assert signal.analyzer == "scanner_reports"
    assert signal.kind == "scanner.nuclei.example-server-banner"
    assert signal.detail["status"] == STATUS_UNVERIFIED
    assert signal.detail["note"] == VERIFY_NOTE
