"""Export of signals and candidate findings: shape, escaping, redaction, round trips, bounds."""
import csv
import io
import json
import re
import time
import xml.etree.ElementTree as ET
from html.parser import HTMLParser

import pytest

from raven.analyzers.base import Signal
from raven.reportkit import export as mod
from raven.reportkit.export import (
    CSV_COLUMNS,
    DEFAULT_CSV_COLUMNS,
    FORMATS,
    REVIEW_NOTICE,
    SARIF_SCHEMA_URI,
    ExportError,
    ExportItem,
    ExportResult,
    csv_safe_cell,
    export,
    normalise_items,
    redact_text,
    safe_filename,
    to_csv,
    to_defectdojo_generic,
    to_html,
    to_json,
    to_jsonl,
    to_junit_xml,
    to_markdown,
    to_sarif,
)

# Every secret is assembled from pieces so the file never holds a credential-shaped literal.
BEARER = "tok" + "9aB7" * 6
COOKIE_VALUE = "c00kie" + "V4lue" * 4
JWT = "ey" + "J" + "hbGciOiJIUzI1NiJ9" + "." + "ey" + "J" + "zdWIiOiIxMjM0In0" + "." + "s1gNaTure" + "_-x9" * 3
API_KEY = "Zz9Qq7" * 5
PASSWORD = "hunter2" + "Passw0rd"
URL_PASSWORD = "p4ss" + "W0rd99"
BASIC = "dXNlcjpw" + "YXNzd29yZA=="
PREFIXED = "sk_" "live_" + "a1B2c3D4" * 3
AWS_ID = "AK" + "IA" + "1234567890ABCDEF"
PEM = ("-----BEGIN" + " RSA PRIVATE KEY-----\n" + "MIIEow" + "Qk9x" * 12 + "\n"
       + "-----END" + " RSA PRIVATE KEY-----")
SECRETS = (BEARER, COOKIE_VALUE, JWT, API_KEY, PASSWORD, URL_PASSWORD, BASIC, PREFIXED, AWS_ID)


def make_signal(**overrides):
    data = dict(
        analyzer="cookies",
        kind="cookies.no-httponly",
        title="Cookie 'sid' is set without HttpOnly",
        severity="medium",
        confidence=0.8,
        evidence="Set-Cookie: sid=" + COOKIE_VALUE + "; Path=/",
        location="header:Set-Cookie",
        detail={"url": "https://app.example.com/login", "cwe": 1004},
        references=("https://owasp.org/www-community/HttpOnly",),
    )
    data.update(overrides)
    return Signal(**data)


def make_finding(**overrides):
    data = {
        "id": "F-12",
        "title": "Search term is reflected without encoding",
        "severity": "High",
        "asset": "https://shop.example.com/search?q=test",
        "description": "The q parameter is echoed into the page.\n\nSecond paragraph.",
        "evidence": "GET /search?q=test HTTP/1.1\nAuthorization: Bearer " + BEARER,
        "mitigation": "Encode output for the HTML context.",
        "cwe": "CWE-79",
        "cvss": {"score": 6.1, "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"},
        "status": "confirmed",
        "references": ["https://cwe.mitre.org/data/definitions/79.html"],
    }
    data.update(overrides)
    return data


def secret_laden_items():
    signal = make_signal(
        evidence="Authorization: Bearer " + BEARER + " Cookie: sid=" + COOKIE_VALUE + " Accept: */*",
        detail={"url": "https://user:" + URL_PASSWORD + "@app.example.com/cb?api_key=" + API_KEY,
                "password": PASSWORD, "nested": {"access_token": JWT}},
        references=("https://docs.example.com/?token=" + API_KEY,),
    )
    finding = make_finding(
        title="Token " + JWT + " observed in response",
        asset="https://shop.example.com/cb?access_token=" + API_KEY + "&page=2",
        description="Login used password=" + PASSWORD + " and key " + PREFIXED + " with id " + AWS_ID + ".",
        evidence=[
            {"kind": "http", "request_method": "GET", "request_url": "https://shop.example.com/",
             "request_headers": {"Authorization": "Basic " + BASIC, "Cookie": "sid=" + COOKIE_VALUE,
                                 "Accept": "*/*"},
             "response_status": 200, "session_token": BEARER},
            "Raw line: Authorization: Basic " + BASIC,
        ],
        mitigation="Rotate the key " + PREFIXED + ".",
    )
    return [signal, finding]


HOSTILE = '<script>alert(1)</script><img src=x onerror=alert(2)>"\'><svg/onload=alert(3)>'


class TagCollector(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.tags = []
        self.attrs = []

    def handle_starttag(self, tag, attrs):
        self.tags.append(tag)
        self.attrs.extend((tag, name, value) for name, value in attrs)


# --------------------------------------------------------------------------- normalisation

def test_signal_becomes_candidate_item():
    item, = normalise_items([make_signal()])
    assert isinstance(item, ExportItem)
    assert item.rule_id == "cookies.no-httponly"
    assert item.status == "candidate" and item.source == "signal"
    assert item.severity == "medium" and item.confidence == 0.8
    assert item.url == "https://app.example.com/login"
    assert item.location == "header:Set-Cookie"
    assert item.cwe == (1004,)
    assert item.analyzer == "cookies"
    assert item.references == ("https://owasp.org/www-community/HttpOnly",)


def test_finding_dict_fields_and_aliases():
    item, = normalise_items([make_finding()])
    assert item.source == "finding" and item.ref == "F-12"
    assert item.severity == "high" and item.status == "confirmed"
    assert item.cwe == (79,) and item.rule_id == "finding/cwe-79"
    assert item.cvss_score == 6.1 and item.cvss_vector.startswith("CVSS:3.1/")
    assert item.mitigation == "Encode output for the HTML context."
    alias, = normalise_items([{"name": "Thing observed", "url": "https://a.example/x",
                               "summary": "s", "remediation": "r", "verification_status": "verified"}])
    assert (alias.title, alias.url, alias.description, alias.mitigation) == (
        "Thing observed", "https://a.example/x", "s", "r")
    assert alias.status == "confirmed"
    assert alias.rule_id == "finding/thing-observed"


def test_signal_location_that_is_a_url_becomes_the_asset():
    item, = normalise_items([make_signal(location="https://app.example.com/a?x=1", detail={})])
    assert item.url == "https://app.example.com/a?x=1"
    assert item.location == ""


@pytest.mark.parametrize("raw, expected", [
    ("HIGH", "high"), ("Critical", "critical"), ("informational", "info"), ("moderate", "medium"),
    ("", "info"), (None, "info"), ("<b>high</b>", "info"), (7, "info"), ("low", "low"),
])
def test_severity_normalisation(raw, expected):
    item, = normalise_items([make_finding(severity=raw)])
    assert item.severity == expected


@pytest.mark.parametrize("raw, expected", [
    ("confirmed", "confirmed"), ("Verified", "confirmed"), ("true-positive", "confirmed"),
    ("false_positive", "dismissed"), ("Dismissed", "dismissed"), ("open", "candidate"),
    ("draft", "candidate"), (None, "candidate"), ("confirmed<script>", "candidate"), (1, "candidate"),
])
def test_status_normalisation(raw, expected):
    item, = normalise_items([make_finding(status=raw)])
    assert item.status == expected


def test_signal_dict_with_status_key_cannot_confirm_a_signal():
    signal = make_signal(detail={"status": "confirmed", "url": "https://app.example.com/"})
    item, = normalise_items([signal])
    assert item.status == "candidate"


@pytest.mark.parametrize("raw, expected", [
    (79, (79,)), ("79", (79,)), ("CWE-79", (79,)), ("cwe:89", (89,)), (["CWE-79", 352, "79"], (79, 352)),
    ("CWE-79, CWE-80", (79, 80)), (True, ()), (None, ()), (-5, ()), ("not a cwe", ()), (10 ** 12, ()),
])
def test_cwe_parsing(raw, expected):
    item, = normalise_items([make_finding(cwe=raw)])
    assert item.cwe == expected


@pytest.mark.parametrize("raw, score, vector", [
    (7.5, 7.5, ""), ("9.8", 9.8, ""), ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", None,
                                      "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
    ({"score": 5, "vector": "AV:N/AC:L/Au:N/C:P/I:P/A:P"}, 5.0, "AV:N/AC:L/Au:N/C:P/I:P/A:P"),
    (11, None, ""), (float("nan"), None, ""), ("CVSS:3.1/<script>", None, ""), (True, None, ""),
])
def test_cvss_forms(raw, score, vector):
    item, = normalise_items([make_finding(cvss=raw)])
    assert item.cvss_score == score
    assert item.cvss_vector == vector


def test_empty_none_and_single_item_inputs():
    assert normalise_items(None) == []
    assert normalise_items([]) == []
    assert len(normalise_items(make_signal())) == 1
    assert len(normalise_items(make_finding())) == 1
    assert len(normalise_items(iter([make_signal(), make_finding()]))) == 2


@pytest.mark.parametrize("bad", ["text", b"bytes", 5, [1], ["x"], [None], [object()]])
def test_wrong_input_types_raise_export_error(bad):
    with pytest.raises(ExportError):
        normalise_items(bad)


def test_item_limit_is_enforced(monkeypatch):
    monkeypatch.setattr(mod, "MAX_ITEMS", 3)
    assert len(normalise_items([make_finding()] * 3)) == 3
    with pytest.raises(ExportError):
        normalise_items([make_finding()] * 4)


def test_order_is_deterministic_and_independent_of_input_order():
    rows = [make_finding(title=f"Finding {n}", severity=sev, asset=f"https://h{n}.example/")
            for n, sev in enumerate(["low", "critical", "info", "high", "medium", "high"])]
    rows.append(make_signal())
    forward = normalise_items(rows)
    backward = normalise_items(list(reversed(rows)))
    assert forward == backward
    ranks = [item.rank for item in forward]
    assert ranks == sorted(ranks, reverse=True)
    assert forward[0].severity == "critical"


def test_export_items_pass_through_unchanged():
    first = normalise_items([make_signal(), make_finding()])
    assert normalise_items(first) == first
    assert normalise_items(first[0]) == [first[0]]


def test_control_bidi_and_surrogate_characters_are_removed():
    title = "Bad\x00 title\x1b[31m \u202egnp.exe\u202c \ud800 end\r\nnext"
    item, = normalise_items([make_finding(title=title, description="a\x00b\x0bc\u2028d\r\ne")])
    assert "\x00" not in item.title and "\x1b" not in item.title
    assert "\u202e" not in item.title and "\ud800" not in item.title
    assert "\n" not in item.title and "\r" not in item.title
    assert item.description == "ab\nc\nd\ne"
    # Everything still encodes, which a lone surrogate would prevent.
    for fmt in FORMATS:
        export([make_finding(title=title)], fmt).to_bytes()


def test_long_fields_are_bounded():
    item, = normalise_items([make_finding(title="T" * 5000, description="d" * 500_000,
                                          evidence="e" * 500_000, asset="https://a.example/" + "p" * 9000,
                                          references=["https://r.example/%d" % n for n in range(500)])])
    assert len(item.title) <= 300 and item.title.endswith("\u2026")
    assert len(item.description) <= 20_000 and len(item.evidence) <= 20_000
    assert len(item.url) <= 2048
    assert len(item.references) == 20


def test_fingerprint_is_stable_and_distinguishes_assets():
    one, = normalise_items([make_finding()])
    again, = normalise_items([make_finding(description="changed", evidence="changed")])
    other, = normalise_items([make_finding(asset="https://other.example/search")])
    assert re.fullmatch(r"[0-9a-f]{32}", one.id)
    assert one.id == again.id
    assert one.id != other.id


def test_item_to_dict_has_stable_keys_and_is_json_serialisable():
    item, = normalise_items([make_signal()])
    data = item.to_dict()
    assert list(data)[:6] == ["id", "ref", "rule_id", "title", "severity", "status"]
    assert set(data) == set(CSV_COLUMNS)
    assert json.loads(json.dumps(data)) == data


def test_nested_and_odd_values_do_not_crash():
    deep = current = {}
    for _ in range(200):
        current["next"] = {}
        current = current["next"]
    rows = [{"title": {"a": [1, 2]}, "severity": ["high"], "asset": 12345, "description": deep,
             "evidence": [[1, 2], {"request_headers": "[" * 5000}, None, b"\xff\xfe raw"],
             "references": {"x": 1}, "cwe": {"id": 79}, "cvss": [1], "confidence": "high",
             "detail": {"k": float("inf"), "big": 10 ** 5000, "set": {"b", "a"}}, "id": 10 ** 5000}]
    item, = normalise_items(rows)
    assert item.detail["k"] is None and item.detail["set"] == ["a", "b"]
    for fmt in FORMATS:
        assert export(rows, fmt).item_count == 1


# --------------------------------------------------------------------------- redaction

def test_authorization_and_cookie_headers_on_one_line():
    text, count = redact_text("GET / HTTP/1.1 Authorization: Bearer " + BEARER + " Cookie: sid=" + COOKIE_VALUE
                              + "; theme=dark Accept: */*")
    assert BEARER not in text and COOKIE_VALUE not in text
    assert "Authorization: Bearer [REDACTED]" in text
    assert text.endswith("Accept: */*")
    assert count == 2


def test_header_value_stops_at_end_of_line():
    text, count = redact_text("Set-Cookie: sid=" + COOKIE_VALUE + "; Path=/\nX-Frame-Options: DENY")
    assert text == "Set-Cookie: [REDACTED]\nX-Frame-Options: DENY"
    assert count == 1


def test_jwt_shaped_string_is_masked():
    text, count = redact_text("token " + JWT + " seen in body")
    assert JWT not in text and JWT.split(".")[2] not in text
    assert count == 1 and text.endswith("seen in body")


def test_bearer_and_basic_credentials_outside_headers():
    text, count = redact_text("sent bearer " + BEARER + " then Basic " + BASIC + " to the API")
    assert BEARER not in text and BASIC not in text
    assert count == 2


@pytest.mark.parametrize("prose", [
    "Basic authentication over HTTP is offered",
    "Bearer authentication is required; basic Authentication is not",
    "Session: cookie lacks HttpOnly; token: missing; CSRF token: not found",
    "author: John; bypass=true; token_type=Bearer; max_tokens=5",
    "Header X-Frame-Options is missing",
])
def test_ordinary_prose_is_left_alone(prose):
    assert redact_text(prose) == (prose, 0)


def test_key_value_pairs_and_json_strings():
    text, count = redact_text('password=' + PASSWORD + '&page=2 {"client_secret": "' + API_KEY
                              + '", "user": "bob"} \\"access_token\\":\\"' + BEARER + '\\"')
    assert PASSWORD not in text and API_KEY not in text and BEARER not in text
    assert "&page=2" in text and '"user": "bob"' in text
    assert count == 3


def test_url_mode_keeps_a_usable_url():
    url = "https://user:" + URL_PASSWORD + "@app.example.com/cb?api_key=" + API_KEY + "&page=2"
    text, count = redact_text(url, url=True)
    assert text == "https://user:REDACTED@app.example.com/cb?api_key=REDACTED&page=2"
    assert count == 2


def test_prefixed_tokens_and_private_key_blocks():
    text, count = redact_text("keys " + PREFIXED + " and " + AWS_ID + " then\n" + PEM + "\nend")
    assert PREFIXED not in text and AWS_ID not in text
    assert "MIIEow" not in text and "PRIVATE KEY" not in text
    assert text.endswith("end") and count == 3


def test_unterminated_quote_and_whitespace_padded_headers():
    text, count = redact_text('password="' + PASSWORD + " rest of line\nnext")
    assert PASSWORD not in text and count == 1 and text.endswith("next")
    text, count = redact_text('{"token": "bearer ' + BEARER)
    assert BEARER not in text and count == 1
    started = time.perf_counter()
    padded, count = redact_text(("Cookie:" + " " * 12) * 60_000 + "\nend")
    assert time.perf_counter() - started < 2.0
    assert count == 0 and padded.endswith("end")


def test_redaction_is_idempotent():
    samples = [
        "Authorization: Bearer " + BEARER, '{"Authorization": "Bearer ' + BEARER + '"}',
        "token=" + API_KEY, "auth: Basic " + BASIC, "sid=abc; csrf_token=def", "x " + JWT,
        "https://u:" + URL_PASSWORD + "@h.example/", PREFIXED, "Cookie: a=" + COOKIE_VALUE,
    ]
    for sample in samples:
        once, count = redact_text(sample)
        assert count >= 1, sample
        assert redact_text(once) == (once, 0), sample


def test_evidence_rows_use_header_redaction():
    rows = [{"kind": "http", "request_method": "GET", "request_url": "https://shop.example.com/",
             "request_headers": {"Authorization": "Bearer " + BEARER, "Cookie": "sid=" + COOKIE_VALUE,
                                 "Accept": "*/*"},
             "response_status": 200}]
    item, = normalise_items([make_finding(evidence=rows)])
    assert BEARER not in item.evidence and COOKIE_VALUE not in item.evidence
    assert "Authorization: [REDACTED]" in item.evidence and "Accept: */*" in item.evidence
    assert "request_method: GET" in item.evidence and "response_status: 200" in item.evidence
    assert item.redactions == 2


def test_evidence_headers_given_as_json_text():
    rows = {"request_headers": json.dumps({"X-Api-Key": API_KEY, "Host": "a.example"})}
    item, = normalise_items([make_finding(evidence=rows)])
    assert API_KEY not in item.evidence and "Host: a.example" in item.evidence
    assert item.redactions == 1


def test_detail_values_are_redacted_by_key_name_and_shape():
    signal = make_signal(evidence="none", detail={
        "url": "https://app.example.com/", "password": PASSWORD, "note": "saw " + JWT,
        "nested": {"refresh_token": BEARER, "count": 3}, "flags": ["Secure"]})
    item, = normalise_items([signal])
    dumped = json.dumps(item.detail)
    assert PASSWORD not in dumped and JWT not in dumped and BEARER not in dumped
    assert item.detail["nested"]["count"] == 3 and item.detail["flags"] == ["Secure"]
    assert item.redactions == 3


@pytest.mark.parametrize("fmt", sorted(FORMATS))
def test_no_raw_secret_in_any_format(fmt):
    result = export(secret_laden_items(), fmt)
    for secret in SECRETS:
        assert secret not in result.content, (fmt, secret[:6])
    assert "MIIEow" not in result.content
    assert result.redaction_count >= 10
    assert result.redaction_count == sum(item.redactions for item in normalise_items(secret_laden_items()))


def test_pem_block_in_evidence_is_removed_from_exports():
    rows = [make_finding(evidence="leak:\n" + PEM)]
    for fmt in FORMATS:
        content = export(rows, fmt).content
        assert "MIIEow" not in content and "Qk9xQk9x" not in content


# --------------------------------------------------------------------------- SARIF

def test_sarif_required_structure():
    log = to_sarif([make_signal(), make_finding()], tool_version="7.0.1")
    assert log["$schema"] == SARIF_SCHEMA_URI and log["version"] == "2.1.0"
    assert len(log["runs"]) == 1
    run = log["runs"][0]
    driver = run["tool"]["driver"]
    assert driver["name"] == "RAVEN Recon" and driver["version"] == "7.0.1"
    assert len(run["results"]) == 2
    for result in run["results"]:
        assert {"ruleId", "ruleIndex", "kind", "level", "message", "partialFingerprints",
                "properties"} <= set(result)
        assert result["message"]["text"]
        assert driver["rules"][result["ruleIndex"]]["id"] == result["ruleId"]
    assert json.loads(json.dumps(log)) == log
    assert "version" not in to_sarif([])["runs"][0]["tool"]["driver"]


def test_sarif_rules_are_deduplicated_with_cwe_tags_and_help():
    rows = [make_finding(asset=f"https://shop.example.com/p{n}", cwe=cwe)
            for n, cwe in enumerate(["CWE-79", "CWE-79", [79, 80]])]
    rows += [make_signal(), make_signal(detail={"url": "https://b.example.com/"})]
    run = to_sarif(rows)["runs"][0]
    rules = run["tool"]["driver"]["rules"]
    assert [rule["id"] for rule in rules] == ["finding/cwe-79", "cookies.no-httponly"]
    xss = rules[0]
    assert xss["properties"]["tags"] == ["security", "external/cwe/cwe-79", "external/cwe/cwe-80"]
    assert xss["shortDescription"]["text"] and xss["help"]["text"]
    assert xss["helpUri"] == "https://cwe.mitre.org/data/definitions/79.html"
    assert xss["defaultConfiguration"]["level"] == "error"
    assert len(run["results"]) == 5


@pytest.mark.parametrize("severity, level", [
    ("critical", "error"), ("high", "error"), ("medium", "warning"), ("low", "note"), ("info", "note"),
])
def test_sarif_level_mapping_for_confirmed_items(severity, level):
    result, = to_sarif([make_finding(severity=severity)])["runs"][0]["results"]
    assert result["kind"] == "fail" and result["level"] == level
    assert result["properties"]["priorityLevel"] == level


def test_sarif_candidates_are_review_results_not_failures():
    signal = make_signal(severity="high")
    strict, = to_sarif([signal])["runs"][0]["results"]
    assert strict["kind"] == "review" and strict["level"] == "none"
    assert strict["properties"]["reviewStatus"] == "candidate"
    assert strict["properties"]["priorityLevel"] == "error"
    assert strict["properties"]["confidence"] == 0.8
    loose, = to_sarif([signal], strict_levels=False)["runs"][0]["results"]
    assert loose["kind"] == "review" and loose["level"] == "error"
    rule, = to_sarif([signal])["runs"][0]["tool"]["driver"]["rules"]
    assert rule["defaultConfiguration"]["level"] == "error"


def test_sarif_dismissed_item_is_suppressed():
    result, = to_sarif([make_finding(status="false_positive")])["runs"][0]["results"]
    assert result["kind"] == "informational" and result["level"] == "none"
    assert result["suppressions"][0]["kind"] == "external"
    assert result["properties"]["reviewStatus"] == "dismissed"


def test_sarif_locations_are_valid_web_uris():
    rows = [
        make_finding(asset='https://shop.example.com/a b?q="<x>"&r=100%&u=\u00e9'),
        make_signal(detail={}, location="header:Set-Cookie"),
        make_finding(title="Host only", asset="db01.internal", cwe=None),
        make_finding(title="No place", asset=None, cwe=None),
    ]
    results = {r["message"]["text"].split("\n")[0]: r for r in to_sarif(rows)["runs"][0]["results"]}
    uri = results["Search term is reflected without encoding"]["locations"][0]["physicalLocation"][
        "artifactLocation"]["uri"]
    assert uri == "https://shop.example.com/a%20b?q=%22%3Cx%3E%22&r=100%25&u=%C3%A9"
    assert re.fullmatch(r"[A-Za-z0-9:/?#\[\]@!$&'()*+,;=._~%-]+", uri)
    logical = results["Cookie 'sid' is set without HttpOnly"]["locations"][0]
    assert logical == {"logicalLocations": [{"name": "header:Set-Cookie"}]}
    assert results["Host only"]["locations"][0]["logicalLocations"][0]["name"] == "db01.internal"
    assert "locations" not in results["No place"]


def test_sarif_fingerprints_are_stable_across_runs():
    first = to_sarif([make_signal(), make_finding()])
    second = to_sarif([make_finding(), make_signal()])
    assert first == second
    prints = [r["partialFingerprints"]["ravenFingerprint/v1"] for r in first["runs"][0]["results"]]
    assert len(set(prints)) == 2 and all(re.fullmatch(r"[0-9a-f]{32}", p) for p in prints)


def test_sarif_run_properties():
    run = to_sarif([], run_properties={"program": "demo", "api_key": API_KEY, "n": 2})["runs"][0]
    assert run["properties"]["program"] == "demo" and run["properties"]["n"] == 2
    assert run["properties"]["reviewNotice"] == REVIEW_NOTICE
    assert API_KEY not in json.dumps(run)
    assert run["results"] == [] and run["tool"]["driver"]["rules"] == []
    with pytest.raises(ExportError):
        to_sarif([], run_properties=["x"])


# --------------------------------------------------------------------------- CSV

def test_csv_round_trips_through_the_csv_module():
    awkward = 'He said "hi", then left;\nsecond line\ttabbed'
    rows = [make_finding(description=awkward, title='Quote " and , comma'), make_signal()]
    text = to_csv(rows)
    parsed = list(csv.DictReader(io.StringIO(text, newline="")))
    assert list(parsed[0]) == list(DEFAULT_CSV_COLUMNS)
    assert len(parsed) == 2
    by_title = {row["title"]: row for row in parsed}
    row = by_title['Quote " and , comma']
    assert row["description"] == awkward
    assert row["severity"] == "high" and row["status"] == "confirmed"
    assert row["cwe"] == "CWE-79" and row["cvss_score"] == "6.1"
    assert by_title["Cookie 'sid' is set without HttpOnly"]["confidence"] == "0.8"


@pytest.mark.parametrize("payload", [
    "=HYPERLINK(\"http://evil.example\",\"x\")", "+1+1", "-2+3", "@SUM(A1:A9)", "\tcmd|' /C calc'!A0",
    "=cmd|' /C calc'!A0",
])
def test_csv_formula_injection_is_neutralised(payload):
    text = to_csv([make_finding(description=payload, mitigation=payload)])
    row, = csv.DictReader(io.StringIO(text, newline=""))
    assert row["description"] == "'" + payload
    assert row["mitigation"] == "'" + payload
    for column, cell in row.items():
        assert not cell.startswith(("=", "+", "-", "@", "\t", "\r")), column


def test_csv_safe_cell_rules():
    assert csv_safe_cell("\rcarriage") == "'\rcarriage"
    assert csv_safe_cell("\uff1dfullwidth") == "'\uff1dfullwidth"
    assert csv_safe_cell("plain = text") == "plain = text"
    assert csv_safe_cell("") == "" and csv_safe_cell(None) == ""
    assert csv_safe_cell(-1.5) == "'-1.5"
    assert csv_safe_cell("0.5") == "0.5"


def test_csv_formula_in_title_and_url_cells():
    row, = csv.DictReader(io.StringIO(to_csv([make_finding(title="=1+1", asset="@evil", id="+ref")]), newline=""))
    assert row["title"] == "'=1+1" and row["url"] == "'@evil" and row["ref"] == "'+ref"


def test_csv_bom_columns_and_dialects():
    rows = [make_finding(), make_signal()]
    assert to_csv(rows, bom=True).startswith("\ufeffid,")
    assert not to_csv(rows).startswith("\ufeff")
    narrow = to_csv(rows, columns=["title", "severity", "detail", "redactions"])
    parsed = list(csv.reader(io.StringIO(narrow, newline="")))
    assert parsed[0] == ["title", "severity", "detail", "redactions"]
    assert json.loads(parsed[2][2])["cwe"] == 1004
    tabbed = to_csv(rows, dialect="excel-tab")
    assert tabbed.splitlines()[0].split("\t") == list(DEFAULT_CSV_COLUMNS)
    assert list(csv.reader(io.StringIO(to_csv([]), newline=""))) == [list(DEFAULT_CSV_COLUMNS)]


@pytest.mark.parametrize("kwargs", [
    {"columns": ["title", "nope"]}, {"columns": []}, {"columns": "title"}, {"columns": [5]},
    {"dialect": "no-such-dialect"}, {"dialect": None},
])
def test_csv_bad_options_raise(kwargs):
    with pytest.raises(ExportError):
        to_csv([make_finding()], **kwargs)


# --------------------------------------------------------------------------- JSON / JSON Lines

def test_jsonl_is_one_valid_object_per_line():
    rows = [make_finding(description="line\u2028sep and \u2029 para\nnewline"), make_signal()]
    text = to_jsonl(rows)
    assert text.endswith("\n")
    lines = text.split("\n")[:-1]
    assert len(lines) == 2
    assert "\u2028" not in text and "\u2029" not in text
    objects = [json.loads(line) for line in lines]
    assert [list(obj) for obj in objects] == [list(normalise_items(rows)[0].to_dict())] * 2
    assert objects == [item.to_dict() for item in normalise_items(rows)]
    assert to_jsonl([]) == ""


def test_json_document_pretty_and_compact_agree():
    rows = [make_finding(), make_signal()]
    pretty = to_json(rows)
    compact = to_json(rows, pretty=False)
    assert "\n" in pretty and "\n" not in compact
    data = json.loads(pretty)
    assert data == json.loads(compact)
    assert list(data) == ["format", "notice", "count", "redactions", "summary", "items"]
    assert data["count"] == 2 and data["notice"] == REVIEW_NOTICE
    assert data["summary"][0] == {"severity": "high", "items": 1, "candidate": 0, "confirmed": 1, "dismissed": 0}
    assert data["redactions"] == sum(item["redactions"] for item in data["items"]) == 2
    assert json.loads(to_json([]))["items"] == []


def test_json_keeps_non_ascii_text_readable():
    item_title = "\u0639\u0646\u0648\u0627\u0646 \u2014 caf\u00e9"
    assert item_title in to_json([make_finding(title=item_title)])
    assert item_title in to_jsonl([make_finding(title=item_title)])


# --------------------------------------------------------------------------- Markdown

def test_markdown_structure_and_summary():
    text = to_markdown([make_finding(), make_signal(), make_finding(title="Other", status="dismissed",
                                                                    severity="high", asset="https://x.example/")],
                       title="Demo program")
    lines = text.split("\n")
    assert lines[0] == "# Demo program"
    assert f"> {REVIEW_NOTICE}" in lines
    assert "| High | 2 | 0 | 1 | 1 |" in lines and "| Medium | 1 | 1 | 0 | 0 |" in lines
    assert "## High (2)" in lines and "## Medium (1)" in lines
    assert "- **Status:** candidate" in lines
    assert "- **Asset:** `https://shop.example.com/search?q=test`" in lines
    assert "- **CWE:** CWE-79" in lines
    assert sum(1 for line in lines if line.startswith("### ")) == 3
    assert "No items." in to_markdown([])


def test_markdown_escapes_links_headings_tables_and_html():
    hostile = ("# Injected heading\n[click me](https://evil.example) ![img](https://evil.example/x.png)\n"
               "| a | b |\n|---|---|\n<script>alert(1)</script>\n===\n1. list\n- item\n> quote\n"
               "    indented code\n&#x6A;avascript: *bold* _em_ `code` ~~strike~~")
    text = to_markdown([make_finding(title="Title [x](https://evil.example) | cell\n# H", description=hostile,
                                     mitigation=hostile)], title="T\n# second")
    lines = text.split("\n")
    headings = [line for line in lines if line.startswith("#")]
    assert headings == [
        "# T # second",
        "## Summary",
        "## High (1)",
        "### 1. Title \\[x\\]\\(https://evil.example\\) \\| cell # H",
    ]
    assert "](" not in text and "<script" not in text and "&#x6A;" not in text
    assert "\\[click me\\]\\(https://evil.example\\)" in text
    assert "\\# Injected heading" in lines
    assert "\\===" in lines and "1\\. list" in lines and "\\- item" in lines and "&gt; quote" in lines
    assert "indented code" in lines  # leading indentation removed, so it is not a code block
    assert "\\| a \\| b \\|" in lines
    assert "\\*bold\\* \\_em\\_ \\`code\\` \\~\\~strike\\~\\~" in text
    # Table rows keep their column count: no unescaped pipe came from the title.
    row = next(line for line in lines if line.startswith("| 1 |"))
    assert len(re.findall(r"(?<!\\)\|", row)) == 7


def test_markdown_evidence_fence_cannot_be_closed_by_content():
    evidence = "before\n```\n# not a heading\n````\n[x](https://evil.example)\n`````` end"
    text = to_markdown([make_finding(evidence=evidence)])
    lines = text.split("\n")
    opening = next(index for index, line in enumerate(lines) if re.fullmatch(r"`{3,}text", line))
    fence = lines[opening][:-4]
    assert len(fence) == 7
    closing = lines.index(fence, opening + 1)
    assert "\n".join(lines[opening + 1:closing]) == evidence
    assert all(not line.startswith(fence) for line in lines[opening + 1:closing])


def test_markdown_code_spans_survive_backticks_and_pipes():
    text = to_markdown([make_finding(asset="https://a.example/`x`|y\\|z", cwe=None)])
    lines = text.split("\n")
    assert "- **Asset:** `` https://a.example/`x`|y\\|z ``" in lines
    row = next(line for line in lines if line.startswith("| 1 |"))
    assert "`` https://a.example/`x`\\|y\\\\\\|z ``" in row
    assert len(re.findall(r"(?<!\\)\|", row)) == 7


@pytest.mark.parametrize("group_by, expected", [
    ("severity", ["## High (1)", "## Medium (1)"]),
    ("status", ["## Candidate (1)", "## Confirmed (1)"]),
    ("rule", ["## cookies.no-httponly (1)", "## finding/cwe-79 (1)"]),
    ("asset", ["## app.example.com (1)", "## shop.example.com (1)"]),
    ("none", ["## Items (2)"]),
])
def test_markdown_grouping(group_by, expected):
    lines = to_markdown([make_finding(), make_signal()], group_by=group_by).split("\n")
    assert [line for line in lines if line.startswith("## ") and line != "## Summary"] == expected


def test_markdown_numbers_repeated_items_by_position():
    item, = normalise_items([make_finding()])
    lines = to_markdown([item, item, item]).split("\n")
    assert [line[:6] for line in lines if line.startswith("### ")] == ["### 1.", "### 2.", "### 3."]
    assert [line[:5] for line in lines if re.match(r"\| \d \|", line)] == ["| 1 |", "| 2 |", "| 3 |"]


def test_markdown_unknown_group_raises():
    with pytest.raises(ExportError):
        to_markdown([], group_by="colour")


# --------------------------------------------------------------------------- HTML

def hostile_finding():
    return make_finding(title=HOSTILE, asset="javascript:alert(1)//" + HOSTILE, description=HOSTILE,
                        evidence="</pre></code>" + HOSTILE, mitigation="</style>" + HOSTILE,
                        references=["javascript:alert(4)", 'https://r.example/"onmouseover="x'],
                        id=HOSTILE, rule_id=HOSTILE)


def test_html_contains_no_input_markup():
    page = to_html([hostile_finding(), make_signal(title=HOSTILE, location=HOSTILE)], title="</title>" + HOSTILE)
    parser = TagCollector()
    parser.feed(page)
    allowed = {"html", "head", "meta", "title", "style", "body", "h1", "h2", "h3", "h4", "p", "table", "thead",
               "tbody", "tr", "th", "td", "span", "a", "code", "article", "dl", "dt", "dd", "pre", "ul", "li"}
    assert set(parser.tags) <= allowed
    assert "script" not in parser.tags and "img" not in parser.tags and "svg" not in parser.tags
    for tag, name, value in parser.attrs:
        assert not name.startswith("on"), (tag, name)
        assert name in {"lang", "charset", "http-equiv", "content", "name", "class", "dir", "href", "id"}
        if name == "href":
            assert re.fullmatch(r"#item-\d+", value)
    lowered = page.lower()
    assert "<script" not in lowered and "<img" not in lowered and "<svg" not in lowered
    # The only quotes inside tags are the ones this module wrote around its own attribute values.
    for tag_text in re.findall(r"<[a-z][^>]*>", page):
        assert "alert" not in tag_text and "onerror" not in tag_text and "onload" not in tag_text
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in page
    assert parser.tags.count("style") == 1 and parser.tags.count("title") == 1


def test_html_policy_and_static_layout():
    page = to_html([make_finding(), make_signal()], title="Demo")
    assert page.startswith("<!DOCTYPE html>")
    policy = re.search(r'<meta http-equiv="Content-Security-Policy" content="([^"]+)">', page).group(1)
    assert "default-src 'none'" in policy and "script-src 'none'" in policy
    assert "<script" not in page and "javascript:" not in page
    assert "http-equiv=\"refresh\"" not in page and "<link" not in page and "<iframe" not in page
    assert "@media print" in page
    assert "<title>Demo</title>" in page and REVIEW_NOTICE in page
    assert '<span class="sev sev-high">high</span>' in page
    assert page.count("<article ") == 2 and 'id="item-2"' in page
    assert "<a href=\"https" not in page


def test_html_without_embedded_css():
    page = to_html([make_finding()], embed_css=False)
    assert "<style" not in page
    assert "style-src 'none'" in page
    assert "No items." in to_html([])


# --------------------------------------------------------------------------- JUnit XML

def test_junit_reports_candidates_as_skipped_and_confirmed_as_failures():
    rows = [make_signal(), make_finding(), make_finding(title="Dismissed thing", status="dismissed",
                                                        asset="https://d.example/")]
    text = to_junit_xml(rows)
    assert text.startswith('<?xml version="1.0" encoding="UTF-8"?>\n')
    root = ET.fromstring(text)
    assert root.tag == "testsuites"
    suite, = root.findall("testsuite")
    assert (suite.get("tests"), suite.get("failures"), suite.get("skipped"), suite.get("errors")) == (
        "3", "1", "1", "0")
    cases = {case.get("classname"): case for case in suite.findall("testcase")
             if "Dismissed" not in case.get("name")}
    candidate = cases["cookies.no-httponly"]
    assert candidate.find("skipped") is not None and candidate.find("failure") is None
    assert "candidate" in candidate.find("skipped").get("message")
    assert "status: candidate" in candidate.find("system-out").text
    confirmed = cases["finding/cwe-79"]
    assert confirmed.find("failure").get("type") == "high" and confirmed.find("skipped") is None
    dismissed = next(case for case in suite.findall("testcase") if "Dismissed" in case.get("name"))
    assert dismissed.find("failure") is None and dismissed.find("skipped") is None
    assert "timestamp" not in suite.attrib and "hostname" not in suite.attrib


def test_junit_round_trips_markup_characters():
    nasty = 'a < b & c > d ]]> <![CDATA[x]]> "quoted" <!-- c --> <?pi?> &amp; &#0;'
    rows = [make_finding(title=nasty, description=nasty, evidence=nasty, asset=None)]
    root = ET.fromstring(to_junit_xml(rows, suite_name='Suite "<&>'))
    case = root.find("testsuite/testcase")
    assert root.get("name") == 'Suite "<&>'
    assert case.get("name") == nasty
    assert case.find("failure").text == nasty
    assert nasty in case.find("system-out").text
    assert len(root.findall(".//testcase")) == 1


def test_junit_strips_characters_illegal_in_xml():
    raw = ExportItem(id="0" * 32, rule_id="r\x00ule", title="bad\x00\x0b\x1f\ufffe\uffff title",
                     status="confirmed", description="d\x01\x08esc\ud800", evidence="e\x0cvid\ttab\nline")
    text = to_junit_xml([raw], suite_name="s\x00uite")
    root = ET.fromstring(text)
    case = root.find("testsuite/testcase")
    assert case.get("name") == "bad title" and case.get("classname") == "rule"
    assert case.find("failure").text == "desc"
    assert "evid\ttab\nline" in case.find("system-out").text
    assert not re.search("[\x00-\x08\x0b\x0c\x0e-\x1f\ufffe\uffff]", text)


def test_junit_rejects_nothing_hostile_into_a_doctype():
    text = to_junit_xml([make_finding(title='<!DOCTYPE x [<!ENTITY e SYSTEM "file:///etc/passwd">]>&e;')])
    assert "<!DOCTYPE" not in text and "<!ENTITY" not in text
    assert ET.fromstring(text).find("testsuite/testcase").get("name").startswith("<!DOCTYPE x")


# --------------------------------------------------------------------------- DefectDojo

def test_defectdojo_generic_shape():
    document = to_defectdojo_generic([make_finding(), make_signal(), make_finding(
        title="Critical one", severity="critical", asset="db01.internal", cwe=None, status="rejected")])
    assert list(document) == ["findings"]
    by_title = {finding["title"]: finding for finding in document["findings"]}
    xss = by_title["Search term is reflected without encoding"]
    assert xss["severity"] == "High" and xss["cwe"] == 79
    assert xss["endpoints"] == ["https://shop.example.com/search?q=test"]
    assert xss["mitigation"] == "Encode output for the HTML context."
    assert xss["references"] == "https://cwe.mitre.org/data/definitions/79.html"
    assert xss["verified"] is True and xss["active"] is True and xss["false_p"] is False
    assert xss["cvssv3"].startswith("CVSS:3.1/") and xss["cvssv3_score"] == 6.1
    assert re.fullmatch(r"[0-9a-f]{32}", xss["unique_id_from_tool"])
    candidate = by_title["Cookie 'sid' is set without HttpOnly"]
    assert candidate["severity"] == "Medium" and candidate["verified"] is False
    assert "Review status: candidate" in candidate["description"]
    assert candidate["vuln_id_from_tool"] == "cookies.no-httponly"
    rejected = by_title["Critical one"]
    assert rejected["severity"] == "Critical" and rejected["active"] is False and rejected["false_p"] is True
    assert "endpoints" not in rejected and "cwe" not in rejected
    assert {finding["severity"] for finding in document["findings"]} <= {"Info", "Low", "Medium", "High", "Critical"}
    assert json.loads(json.dumps(document)) == document


def test_defectdojo_core_fields_only():
    version_four = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
    finding, = to_defectdojo_generic([make_finding(cvss=version_four)], extended=False)["findings"]
    assert set(finding) == {"title", "severity", "description", "mitigation", "references", "cwe", "endpoints"}
    extended, = to_defectdojo_generic([make_finding(cvss=version_four)])["findings"]
    assert "cvssv3" not in extended and "cvssv3_score" not in extended
    assert to_defectdojo_generic([]) == {"findings": []}


# --------------------------------------------------------------------------- export() and file names

@pytest.mark.parametrize("fmt, media_type, suffix", [
    ("sarif", "application/sarif+json", ".sarif"), ("csv", "text/csv; charset=utf-8", ".csv"),
    ("jsonl", "application/x-ndjson", ".jsonl"), ("json", "application/json", ".json"),
    ("markdown", "text/markdown; charset=utf-8", ".md"), ("html", "text/html; charset=utf-8", ".html"),
    ("junit", "application/xml", ".junit.xml"), ("defectdojo", "application/json", ".defectdojo.json"),
])
def test_export_dispatches_every_format(fmt, media_type, suffix):
    result = export([make_signal(), make_finding()], fmt, name="Acme scan")
    assert isinstance(result, ExportResult)
    assert result.format == fmt and result.media_type == media_type
    assert result.filename == "Acme-scan" + suffix
    assert result.item_count == 2 and result.redaction_count == 2
    assert isinstance(result.content, str) and result.content
    assert result.to_bytes() == result.content.encode("utf-8")
    assert list(result.to_dict()) == ["format", "content", "media_type", "filename", "item_count",
                                      "redaction_count", "encoding"]
    assert set(FORMATS) == {"sarif", "csv", "jsonl", "json", "markdown", "html", "junit", "defectdojo"}
    assert FORMATS[fmt].to_dict()["media_type"] == media_type


def test_export_content_matches_direct_calls_and_passes_options():
    rows = [make_signal(), make_finding()]
    assert export(rows, "csv", bom=True, columns=["title"]).content == to_csv(rows, bom=True, columns=["title"])
    assert export(rows, "markdown", title="T", group_by="rule").content == to_markdown(rows, title="T", group_by="rule")
    assert json.loads(export(rows, "sarif", tool_version="1.2").content) == to_sarif(rows, tool_version="1.2")
    assert json.loads(export(rows, "defectdojo", extended=False).content) == to_defectdojo_generic(rows, extended=False)
    assert export(rows, "json", pretty=False).content == to_json(rows, pretty=False)
    assert export(rows, "junit", suite_name="CI").content == to_junit_xml(rows, suite_name="CI")
    assert export(rows, "html", embed_css=False).content == to_html(rows, embed_css=False)
    assert export(rows, "jsonl").content == to_jsonl(rows)


def test_export_aliases_and_case():
    rows = [make_finding()]
    assert export(rows, "MD").format == "markdown"
    assert export(rows, " ndjson ").format == "jsonl"
    assert export(rows, "xml").format == "junit"


@pytest.mark.parametrize("fmt", ["pdf", "", None, 5, "../sarif", "sarif\x00"])
def test_export_unknown_format_raises(fmt):
    with pytest.raises(ExportError):
        export([make_finding()], fmt)


def test_export_unknown_option_raises():
    with pytest.raises(ExportError, match="bom"):
        export([make_finding()], "json", bom=True)
    with pytest.raises(ExportError):
        export([make_finding()], "csv", columns=["nope"])
    with pytest.raises(ExportError):
        export(["not an item"], "csv")


@pytest.mark.parametrize("name, expected", [
    ("../../etc/passwd", "etc-passwd.json"), ("C:\\Users\\me\\report", "C-Users-me-report.json"),
    ("report.exe", "report-exe.json"), (".hidden", "hidden.json"), ("", "raven-export.json"),
    ("\x00\n\r", "raven-export.json"), ("\u0639\u0646\u0648\u0627\u0646", "raven-export.json"),
    ("CON", "export-CON.json"), ("lpt1", "export-lpt1.json"), ("a" * 500, "a" * 80 + ".json"),
    ("name with  spaces & <tags>", "name-with-spaces-tags.json"), (None, "raven-export.json"),
    ("-rf", "rf.json"), ("%2e%2e%2fx", "2e-2e-2fx.json"),
])
def test_safe_filename(name, expected):
    result = safe_filename(name, "json")
    assert result == expected
    assert re.fullmatch(r"[A-Za-z0-9_-]+(\.[a-z]+)+", result)


def test_safe_filename_unknown_format():
    with pytest.raises(ExportError):
        safe_filename("x", "exe")


@pytest.mark.parametrize("fmt", sorted(FORMATS))
def test_empty_input_produces_a_valid_document(fmt):
    result = export([], fmt)
    assert result.item_count == 0 and result.redaction_count == 0
    if fmt in ("sarif", "json", "defectdojo"):
        json.loads(result.content)
    elif fmt == "junit":
        assert ET.fromstring(result.content).find("testsuite").get("tests") == "0"
    elif fmt == "jsonl":
        assert result.content == ""
    else:
        assert result.content


@pytest.mark.parametrize("fmt", sorted(FORMATS))
def test_output_is_deterministic(fmt):
    rows = secret_laden_items() + [make_signal(), make_finding(), hostile_finding()]
    first = export(rows, fmt).content
    assert first == export(list(reversed(rows)), fmt).content
    assert first == export(rows, fmt).content


# --------------------------------------------------------------------------- purity and performance

def test_module_is_offline_and_documented():
    source = open(mod.__file__, encoding="utf-8").read()
    for forbidden in ("import socket", "import subprocess", "import os", "urlopen", "open(", "eval(", "exec(",
                      "pickle", "requests"):
        assert forbidden not in source, forbidden
    assert set(mod.__all__) <= set(dir(mod))
    for name in mod.__all__:
        obj = getattr(mod, name)
        if callable(obj):
            assert obj.__doc__, name


def test_hostile_megabyte_inputs_finish_quickly():
    samples = ["token" * 200_000, "a:" * 500_000, "ey" + "J" * 900_000, "=" * 1_000_000, "Cookie:" * 150_000,
               "bearer " * 150_000, "https://a:" * 100_000, '"' * 1_000_000, "password=" * 110_000,
               ("a=b&token=" + "x" * 50 + " Cookie: a ") * 15_000, "-----BEGIN" * 100_000, "\\" * 1_000_000]
    started = time.perf_counter()
    for sample in samples:
        redact_text(sample)
        normalise_items([{"title": sample, "description": sample, "evidence": sample, "asset": sample,
                          "references": sample, "cwe": sample, "status": sample}])
    assert time.perf_counter() - started < 5.0


def test_twenty_thousand_items_export_within_budget():
    signals = [Signal(analyzer="headers", kind=f"headers.rule-{n % 40}", title=f"Header X-{n % 7} is missing",
                      severity=("info", "low", "medium", "high")[n % 4], confidence=(n % 10) / 10,
                      evidence=f"GET /p/{n} HTTP/1.1 Cookie: sid=v{n}alue; Authorization: Bearer " + BEARER,
                      location="header:X", detail={"url": f"https://app.example.com/p/{n}?q=1"},
                      references=("https://owasp.org/a",)) for n in range(10_000)]
    findings = [{"title": f"Finding {n} <b>", "severity": "high", "asset": f"https://shop.example.com/{n}",
                 "description": "Some description text. " * 10, "evidence": f"password=hunter{n}xx", "cwe": 79,
                 "status": "confirmed" if n % 3 == 0 else "open", "references": ["https://a.example/b"]}
                for n in range(10_000)]
    started = time.perf_counter()
    rows = normalise_items(signals + findings)
    normalise_seconds = time.perf_counter() - started
    assert len(rows) == 20_000
    assert sum(item.redactions for item in rows) == 30_000
    started = time.perf_counter()
    sizes = {fmt: len(export(rows, fmt).content) for fmt in FORMATS}
    export_seconds = time.perf_counter() - started
    assert all(size > 1_000_000 for size in sizes.values())
    # Measured at about 1 s and 2.5 s; the limits leave room for a slow CI machine.
    assert normalise_seconds < 10.0
    assert export_seconds < 25.0
