"""OWASP ZAP native JSON report importer (:mod:`raven.importers.zap_report`)."""
import ast
import copy
import json
from pathlib import Path

import pytest

from raven.analyzers.base import Signal
from raven.importers import ImportError_, ImportedRequest, ImportResult
from raven.importers import scanner_reports as sr
from raven.importers import zap_report as zp
from raven.importers.zap_report import (
    FORMATS,
    MAX_ALERTS,
    MAX_HEADER_PREVIEW_CHARS,
    STATUS_UNVERIFIED,
    VERIFY_NOTE,
    ScannerImport,
    import_zap_report,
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

_FORBIDDEN_MODULES = {
    "socket", "subprocess", "requests", "httpx", "http", "urllib", "pickle",
    "ctypes", "os", "ssl", "asyncio", "multiprocessing", "xml",
}
_FORBIDDEN_CALLS = {"eval", "exec", "open", "compile", "__import__", "input"}


def assert_no_secret(value):
    text = value if isinstance(value, str) else json.dumps(value, ensure_ascii=False)
    for secret in SECRETS:
        assert secret not in text


# --------------------------------------------------------------------------- #
# Builders
# --------------------------------------------------------------------------- #

def instance(**overrides):
    base = {
        "uri": "https://app.example.com/search?q=1",
        "method": "GET",
        "param": "q",
        "attack": "",
        "evidence": "reflected input marker",
        "otherinfo": "Observed in the response body.",
    }
    base.update(overrides)
    return base


def alert(**overrides):
    base = {
        "pluginid": "40018",
        "alertRef": "40018-1",
        "alert": "Reflected Parameter Review",
        "name": "Reflected Parameter Review",
        "riskcode": "3",
        "confidence": "2",
        "riskdesc": "High (Medium)",
        "desc": "<p>The parameter value appeared in the response.</p>",
        "solution": "<p>Encode the value on output and validate on input.</p>",
        "otherinfo": "<p>Review by hand.</p>",
        "reference": "https://owasp.org/www-community/ref1\nhttps://owasp.org/ref2",
        "cweid": "79",
        "wascid": "8",
        "instances": [instance()],
    }
    base.update(overrides)
    return base


def site(name="https://app.example.com", alerts=None):
    return {"@name": name, "alerts": alerts if alerts is not None else [alert()]}


def report(*sites, version="2.14.0", generated="Thu, 25 Dec 2026"):
    return {"@version": version, "@generated": generated, "site": list(sites)}


# --------------------------------------------------------------------------- #
# Happy path: two sites, several alerts
# --------------------------------------------------------------------------- #

def test_happy_path_two_sites_several_alerts():
    doc = report(
        site("https://app.example.com", [
            alert(),
            alert(pluginid="10021", alert="X-Content-Type-Options Review", riskcode="1",
                  confidence="3", cweid="693",
                  instances=[instance(uri="https://app.example.com/a", method="GET"),
                             instance(uri="https://app.example.com/b", method="POST")]),
        ]),
        site("https://app.example.com", [
            alert(pluginid="90022", alert="Application Error Review", riskcode="2",
                  confidence="1", instances=[instance(uri="https://app.example.com/err")]),
        ]),
    )
    result = import_zap_report(json.dumps(doc), scope=SCOPE)
    assert isinstance(result, ScannerImport)
    assert result.tool == "zap"
    assert result.format == "zap-json"
    assert result.format in FORMATS
    # 1 + 2 + 1 instances across the alerts.
    assert len(result.issues) == 4
    first = result.issues[0]
    assert set(first) >= CANDIDATE_KEYS
    assert first["tool"] == "zap"
    assert first["severity"] == "high"
    assert first["tool_severity"] == "High"
    assert first["confidence"] == 0.5
    assert first["status"] == STATUS_UNVERIFIED
    assert first["note"] == VERIFY_NOTE
    assert first["url"] == "https://app.example.com/search?q=1"
    assert first["host"] == "app.example.com"
    assert first["cwe"] == ["CWE-79"]
    assert first["tool_rule_id"] == "40018"
    assert first["parameter"] == "q"
    assert "owasp.org" in " ".join(first["references"])
    assert "reflected input marker" in first["evidence"]
    assert result.meta["alerts"] == 3
    assert result.meta["instances"] == 4


@pytest.mark.parametrize("passed", [
    lambda d: json.dumps(d),          # JSON text
    lambda d: json.dumps(d).encode(),  # JSON bytes
    lambda d: d,                       # already-parsed object
])
def test_accepts_text_bytes_and_object(passed):
    result = import_zap_report(passed(report(site())), scope=SCOPE)
    assert result.format == "zap-json"
    assert len(result.issues) == 1


# --------------------------------------------------------------------------- #
# Flat alerts variant
# --------------------------------------------------------------------------- #

def test_flat_alerts_variant():
    doc = {"alerts": [alert(), alert(pluginid="2", instances=[
        instance(uri="https://app.example.com/two")])]}
    result = import_zap_report(doc, scope=SCOPE)
    assert result.format == "zap-json-alerts"
    assert result.format in FORMATS
    assert len(result.issues) == 2
    assert {i["tool_rule_id"] for i in result.issues} == {"40018", "2"}


def test_flat_alerts_without_uri_falls_back_to_site_then_kept_when_no_scope():
    # An alert with no instance URL and no site keeps a single candidate with no URL.
    doc = {"alerts": [alert(instances=[{"method": "GET", "evidence": "x"}])]}
    result = import_zap_report(doc)
    assert len(result.issues) == 1
    assert result.issues[0]["url"] == ""


# --------------------------------------------------------------------------- #
# Credential masking (request header)
# --------------------------------------------------------------------------- #

def test_credential_request_header_is_masked():
    req = ("GET /search?q=1 HTTP/1.1\r\n"
           f"Host: app.example.com\r\nAuthorization: Bearer {BEARER}\r\n"
           f"Cookie: session={SESSION}\r\n\r\nbody-with-{JWT}")
    resp = ("HTTP/1.1 200 OK\r\n"
            f"Set-Cookie: id={SESSION}\r\nX-Api-Key: {API_KEY}\r\n\r\ntoken={JWT}")
    doc = report(site("https://app.example.com", [alert(instances=[instance(
        **{"request-header": req, "response-header": resp})])]))
    result = import_zap_report(json.dumps(doc), scope=SCOPE)
    assert_no_secret(result.to_dict())
    assert_no_secret([s.to_dict() for s in sr.to_signals(result)])
    extra = result.issues[0]["extra"]
    # The header block is still represented, just without the secret material.
    assert "Authorization" in extra["request_headers"]
    assert "X-Api-Key" in extra["response_headers"]


def test_credentials_in_fields_are_redacted():
    doc = report(site("https://app.example.com", [alert(
        reference=f"https://user:{PASSWORD}@example.com/doc",
        instances=[instance(evidence=API_KEY, attack=f"token={BEARER}")])]))
    result = import_zap_report(json.dumps(doc), scope=SCOPE)
    assert_no_secret(result.to_dict())


# --------------------------------------------------------------------------- #
# Severity / confidence mapping
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("riskcode,expected,label", [
    ("3", "high", "High"), ("2", "medium", "Medium"),
    ("1", "low", "Low"), ("0", "info", "Informational"),
])
def test_riskcode_mapping(riskcode, expected, label):
    doc = report(site("https://app.example.com", [alert(riskcode=riskcode)]))
    issue = import_zap_report(json.dumps(doc)).issues[0]
    assert issue["severity"] == expected
    assert issue["tool_severity"] == label


def test_unknown_riskcode_defaults_to_info():
    doc = report(site("https://app.example.com", [alert(riskcode="", riskdesc="")]))
    assert import_zap_report(json.dumps(doc)).issues[0]["severity"] == "info"


@pytest.mark.parametrize("code,score", [("4", 0.9), ("3", 0.7), ("2", 0.5), ("1", 0.3), ("0", 0.05)])
def test_confidence_code_mapping(code, score):
    doc = report(site("https://app.example.com", [alert(confidence=code)]))
    assert import_zap_report(json.dumps(doc)).issues[0]["confidence"] == score


# --------------------------------------------------------------------------- #
# Empty / malformed / non-ZAP input
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("bad", ["", "   \n\t ", "   "])
def test_empty_document_raises(bad):
    with pytest.raises(ImportError_):
        import_zap_report(bad)


def test_malformed_json_raises_cleanly():
    with pytest.raises(ImportError_):
        import_zap_report("{ not valid json ")


@pytest.mark.parametrize("empty", [{}, {"site": []}, {"alerts": []}])
def test_empty_yields_zero_leads(empty):
    if empty == {}:
        with pytest.raises(ImportError_):
            import_zap_report(empty)
    else:
        result = import_zap_report(empty)
        assert result.issues == []


@pytest.mark.parametrize("not_zap", [
    '{"foo": 1, "bar": 2}',
    '[{"foo": 1}]',
    '"just a string"',
    "not json at all",
    "42",
])
def test_non_zap_raises(not_zap):
    with pytest.raises(ImportError_):
        import_zap_report(not_zap)


@pytest.mark.parametrize("junk", [42, 3.14, True, [1, 2, 3], None, object()])
def test_junk_non_dict_handled_cleanly(junk):
    with pytest.raises(ImportError_):
        import_zap_report(junk)


# --------------------------------------------------------------------------- #
# Defensive handling inside a valid document
# --------------------------------------------------------------------------- #

def test_non_dict_site_and_alert_skipped_with_reason():
    doc = {"site": [1, "x", None, site("https://app.example.com", [2, None, alert()])]}
    result = import_zap_report(doc)
    assert len(result.issues) == 1
    assert result.skip_counts.get("site is not an object") == 3
    assert result.skip_counts.get("alert is not an object") == 2


def test_odd_field_types_do_not_crash():
    doc = {"site": [{"@name": 55, "alerts": [{
        "pluginid": 40018, "alert": None, "name": ["not", "a", "string"],
        "riskcode": {"x": 1}, "confidence": 9, "cweid": "nope", "wascid": "x",
        "desc": 7, "reference": 9, "instances": {"uri": "https://app.example.com/z"}}]}]}
    result = import_zap_report(doc)
    assert len(result.issues) == 1
    assert result.issues[0]["severity"] == "info"


def test_instance_without_usable_url_is_skipped():
    doc = report(site("https://app.example.com", [alert(instances=[
        instance(uri="javascript:void(0)")])]))
    result = import_zap_report(json.dumps(doc), scope=SCOPE)
    assert result.issues == []
    assert result.skip_counts.get("no usable URL") == 1


# --------------------------------------------------------------------------- #
# Scope
# --------------------------------------------------------------------------- #

def test_out_of_scope_url_skipped():
    doc = report(site("https://app.example.com", [
        alert(),
        alert(pluginid="x", instances=[instance(uri="https://other.test/x")]),
    ]))
    result = import_zap_report(json.dumps(doc), scope=SCOPE)
    assert len(result.issues) == 1
    assert result.skip_counts.get("out of scope") == 1


def test_no_scope_keeps_everything():
    doc = report(site("https://app.example.com", [
        alert(), alert(pluginid="x", instances=[instance(uri="https://other.test/x")])]))
    assert len(import_zap_report(json.dumps(doc)).issues) == 2


# --------------------------------------------------------------------------- #
# Determinism and order independence
# --------------------------------------------------------------------------- #

def test_determinism():
    doc = report(site("https://app.example.com", [alert(), alert(pluginid="b")]))
    first = import_zap_report(json.dumps(doc), scope=SCOPE).to_dict()
    second = import_zap_report(json.dumps(doc), scope=SCOPE).to_dict()
    assert first == second


def test_order_independence():
    alerts = [
        alert(pluginid="a", instances=[instance(uri="https://app.example.com/a")]),
        alert(pluginid="b", instances=[instance(uri="https://app.example.com/b")]),
        alert(pluginid="c", instances=[instance(uri="https://app.example.com/c")]),
    ]
    forward = import_zap_report(report(site("https://app.example.com", alerts)), scope=SCOPE)
    backward = import_zap_report(
        report(site("https://app.example.com", list(reversed(alerts)))), scope=SCOPE)

    def ident(result):
        return {(i["tool_rule_id"], i["url"]) for i in result.issues}

    assert ident(forward) == ident(backward)


def test_input_not_mutated():
    doc = report(site(), site("https://app.example.com", [alert(pluginid="2")]))
    snapshot = copy.deepcopy(doc)
    import_zap_report(doc, scope=SCOPE)
    assert doc == snapshot


# --------------------------------------------------------------------------- #
# Neutral wording (asserted over the serialized dump)
# --------------------------------------------------------------------------- #

def test_neutral_wording_over_the_dump():
    doc = report(site("https://app.example.com", [alert(), alert(riskcode="0")]))
    result = import_zap_report(json.dumps(doc), scope=SCOPE)
    dump = json.dumps(result.to_dict(), ensure_ascii=False).lower()
    for banned in ("vulnerable", "exploit", "verdict"):
        assert banned not in dump
    for issue in result.issues:
        assert issue["title"].startswith("ZAP reported")
    for signal in sr.to_signals(result):
        lowered = signal.title.lower()
        assert "vulnerable" not in lowered and "exploit" not in lowered


# --------------------------------------------------------------------------- #
# Caps / bounding
# --------------------------------------------------------------------------- #

def test_alert_cap_marks_truncated(monkeypatch):
    monkeypatch.setattr(zp, "MAX_ALERTS", 3)
    alerts = [alert(pluginid=f"t{i}",
                    instances=[instance(uri=f"https://app.example.com/{i}")])
              for i in range(6)]
    result = import_zap_report(report(site("https://app.example.com", alerts)), scope=SCOPE)
    assert result.truncated is True
    assert len(result.issues) == 3
    assert any("alert limit" in w for w in result.warnings)


def test_oversized_document_raises(monkeypatch):
    monkeypatch.setattr(sr, "MAX_REPORT_CHARS", 128)
    with pytest.raises(ImportError_):
        import_zap_report(json.dumps(report(site(), site(), site())))


def test_evidence_is_length_bounded():
    doc = report(site("https://app.example.com", [alert(instances=[
        instance(evidence="A" * 5000)])]))
    issue = import_zap_report(json.dumps(doc)).issues[0]
    assert len(issue["evidence"]) <= sr.MAX_EVIDENCE_CHARS


def test_header_preview_is_length_bounded():
    big = "GET / HTTP/1.1\r\n" + "\r\n".join(f"X-Head-{i}: value{i}" for i in range(2000))
    doc = report(site("https://app.example.com", [alert(instances=[
        instance(**{"request-header": big + "\r\n\r\n"})])]))
    issue = import_zap_report(json.dumps(doc)).issues[0]
    assert len(issue["extra"]["request_headers"]) <= MAX_HEADER_PREVIEW_CHARS


# --------------------------------------------------------------------------- #
# Imported requests / result shape / signal integration
# --------------------------------------------------------------------------- #

def test_instance_yields_a_redacted_imported_request():
    req = f"GET /search?q=1 HTTP/1.1\r\nHost: app.example.com\r\nCookie: s={SESSION}\r\n\r\n"
    doc = report(site("https://app.example.com", [alert(instances=[instance(
        method="GET", **{"request-header": req})])]))
    result = import_zap_report(json.dumps(doc), scope=SCOPE)
    assert len(result.requests) == 1
    r = result.requests[0]
    assert isinstance(r, ImportedRequest)
    assert r.method == "GET"
    assert r.url == "https://app.example.com/search?q=1"
    assert r.source == "zap"
    assert "scanner:zap" in r.tags
    assert_no_secret(json.dumps(result.as_import_result().__dict__, default=str))


def test_as_import_result_shape():
    result = import_zap_report(json.dumps(report(site())), scope=SCOPE)
    imported = result.as_import_result()
    assert isinstance(imported, ImportResult)
    assert imported.source == "zap"
    assert all(isinstance(r, ImportedRequest) for r in imported.requests)


def test_to_signals_are_review_priorities():
    result = import_zap_report(json.dumps(report(site())))
    signals = sr.to_signals(result)
    assert signals and all(isinstance(s, Signal) for s in signals)
    signal = signals[0]
    assert signal.analyzer == "scanner_reports"
    assert signal.kind == "scanner.zap.40018"
    assert signal.detail["status"] == STATUS_UNVERIFIED
    assert signal.detail["note"] == VERIFY_NOTE


# --------------------------------------------------------------------------- #
# Offline / purity of the module source
# --------------------------------------------------------------------------- #

def _module_source():
    return Path(zp.__file__).read_text(encoding="utf-8")


def test_source_is_ascii():
    assert _module_source().isascii()


def test_source_imports_only_stdlib_and_raven():
    tree = ast.parse(_module_source())
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for name in node.names:
                assert name.name.split(".")[0] not in _FORBIDDEN_MODULES, name.name
        elif isinstance(node, ast.ImportFrom):
            top = (node.module or "").split(".")[0]
            assert top not in _FORBIDDEN_MODULES, node.module


def test_source_has_no_dangerous_calls():
    tree = ast.parse(_module_source())
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            assert node.func.id not in _FORBIDDEN_CALLS, node.func.id


def test_source_states_the_golden_rule():
    assert "Signals are review priorities, never verdicts." in _module_source()
