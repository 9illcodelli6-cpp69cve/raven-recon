"""Passive pipeline: exchange normalisation, routing, registry, bounds, redaction, determinism."""
import base64
import dataclasses
import json
import sys
import time

import pytest

from raven.analyzers import pipeline
from raven.analyzers.base import Signal, sort_signals
from raven.analyzers.pipeline import (
    BODY_KINDS,
    HARD_MAX_SIGNALS,
    MAX_BODY_CHARS,
    MAX_ENDPOINT_SIGNALS,
    MAX_HEADERS,
    MAX_JWTS,
    MAX_OPERATION_SIGNALS,
    MAX_SIGNALS_PER_ANALYZER,
    AnalyzerSpec,
    AnalyzerStat,
    Exchange,
    PipelineResult,
    analyze_exchange,
    analyze_many,
    builtin_errors,
    classify_body,
    quick_summary,
    register,
    registered,
    reset_registry,
    unregister,
)
from raven.importers.base import ImportedRequest

URL = "https://app.target.example/account"
BUILTIN_IDS = [
    "security_headers", "csp", "cookies", "cors", "cache_analysis", "waf_detect",
    "tech_fingerprint", "jwt_inspect", "secrets", "error_leak", "api_schema", "html_forms",
    "sourcemap", "js_endpoints", "dom_sinks", "graphql_intel",
]

# Credential-shaped test values are assembled from pieces so no literal in this
# file looks like a real key.
FAKE_KEY = "sk_" "live_" + "a1B2c3D4" * 3
SESSION = "Zx9Qw8Er7Ty6Ui5Op4As3"
URL_TOKEN = "Kq7Lm2Np9Rs4Tv6Wx8Yz1"


def b64(data):
    return base64.urlsafe_b64encode(json.dumps(data).encode()).rstrip(b"=").decode()


def make_jwt(payload=None, alg="HS256", index=0):
    body = {"sub": str(index), "admin": True, "exp": 100}
    body.update(payload or {})
    return ".".join([b64({"alg": alg, "typ": "JWT"}), b64(body), "c2lnbmF0dXJl" + "QUJD" * 4])


JWT = make_jwt()

HTML = """<!doctype html><html><head><title>Sign in</title>
<meta http-equiv="Content-Security-Policy" content="default-src *">
<meta name="generator" content="WordPress 6.2"></head>
<body><form action="http://other.example/login" method="post">
<input name="user"><input type="password" name="pw"></form>
Traceback (most recent call last):
  File "/srv/app/views.py", line 12, in view
ValueError: bad input
</body></html>"""

JS = """
const api = "/api/v1/users";
fetch("/api/v1/orders/" + id, {method: "POST"});
axios.get("https://api.target.example/v2/items");
document.getElementById("out").innerHTML = location.hash;
const Q = gql`query GetUser($id: ID!) { user(id: $id) { name email } }`;
const M = "mutation DeleteUser($id: ID!) { deleteUser(id: $id) { ok } }";
//# sourceMappingURL=app.js.map
"""

JSON_BODY = json.dumps({
    "users": [{"id": 1, "email": "a@b.example", "password_hash": "x"}, {"id": 2, "email": "c@d.example"}],
    "total": 2,
})


def html_exchange(**kw):
    headers = [
        ("Content-Type", "text/html; charset=utf-8"),
        ("Server", "nginx/1.18.0"),
        ("Set-Cookie", f"sessionid={SESSION}; Path=/"),
        ("Content-Security-Policy", "default-src 'self'; script-src 'unsafe-inline'"),
    ]
    args = dict(url=URL, status=200, response_headers=headers, body=HTML)
    args.update(kw)
    return Exchange(**args)


def js_exchange(body=JS, **kw):
    args = dict(url="https://app.target.example/static/app.js", status=200,
                response_headers=[("Content-Type", "application/javascript")], body=body)
    args.update(kw)
    return Exchange(**args)


def json_exchange(body=JSON_BODY, **kw):
    args = dict(url="https://api.target.example/v1/users/12", status=200,
                response_headers={"Content-Type": "application/json"}, body=body)
    args.update(kw)
    return Exchange(**args)


def sig(kind="custom.note", severity="info", confidence=0.5, evidence="", location="",
        analyzer="custom", **kw):
    return Signal(analyzer=analyzer, kind=kind, title=kw.pop("title", "Custom note observed"),
                  severity=severity, confidence=confidence, evidence=evidence,
                  location=location, **kw)


def spec(analyzer_id, signals=(), applies=True, categories=(), error=None):
    def run(exchange):
        if error is not None:
            raise error
        return signals(exchange) if callable(signals) else list(signals)

    return AnalyzerSpec(analyzer_id, f"Test analyzer {analyzer_id}", lambda ex: applies, run, categories)


def kinds(result):
    return [s.kind for s in result.signals]


def dump(result):
    return json.dumps(result.to_dict(), sort_keys=True)


@pytest.fixture(autouse=True)
def clean_registry():
    reset_registry()
    yield
    reset_registry()


# --------------------------------------------------------------------------- #
# Exchange
# --------------------------------------------------------------------------- #

def test_exchange_accepts_dict_pairs_and_raw_header_block():
    as_dict = Exchange(URL, response_headers={"Content-Type": "text/html", "Set-Cookie": ["a=1", "b=2"]})
    as_pairs = Exchange(URL, response_headers=[("Content-Type", "text/html"), ("Set-Cookie", "a=1"),
                                               ("Set-Cookie", "b=2")])
    as_block = Exchange(URL, response_headers="HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n"
                                              "Set-Cookie: a=1\r\nSet-Cookie: b=2\r\n")
    assert as_dict.response_headers == as_pairs.response_headers == as_block.response_headers
    assert as_dict.response_values("SET-COOKIE") == ("a=1", "b=2")
    assert as_dict.response_header("content-type") == "text/html"


def test_exchange_drops_malformed_headers_and_control_characters():
    ex = Exchange(URL, response_headers=[
        ("X-Ok", "line\r\nInjected: yes"), ("bad name", "v"), "notapair", ("X-None", None),
        (5, "v"), ("X-Num", 7), ("X-Bytes", b"raw"), ("X-Obj", object()),
    ])
    assert ex.response_headers == (("X-Ok", "line  Injected: yes"), ("X-Num", "7"), ("X-Bytes", "raw"))


def test_exchange_content_type_is_derived_from_headers_unless_given():
    derived = Exchange(URL, response_headers={"content-type": "Application/JSON; charset=UTF-8"})
    assert derived.content_type == "Application/JSON; charset=UTF-8"
    assert derived.media_type == "application/json"
    explicit = Exchange(URL, response_headers={"Content-Type": "text/html"}, content_type="text/css")
    assert explicit.media_type == "text/css"
    assert Exchange(URL).content_type == ""


def test_exchange_bounds_body_and_headers_and_notes_the_cut():
    ex = Exchange(URL, body="a" * (MAX_BODY_CHARS + 50),
                  response_headers=[(f"X-H{i}", "v") for i in range(MAX_HEADERS + 20)])
    assert len(ex.body) == MAX_BODY_CHARS
    assert len(ex.response_headers) == MAX_HEADERS
    assert any("body cut" in note for note in ex.notes)
    assert any("response_headers cut" in note for note in ex.notes)
    raw = Exchange(URL, body=bytearray(b"b" * (MAX_BODY_CHARS + 5)))
    assert isinstance(raw.body, bytes) and len(raw.body) == MAX_BODY_CHARS


def test_exchange_bounds_single_header_values():
    ex = Exchange(URL, response_headers={"X-Big": "v" * 200_000})
    assert len(ex.response_header("x-big")) == pipeline.MAX_HEADER_VALUE_CHARS


@pytest.mark.parametrize("kwargs", [
    {"url": None}, {"url": 5}, {"url": URL, "body": 12}, {"url": URL, "body": ["x"]},
    {"url": URL, "response_headers": 5}, {"url": URL, "request_headers": 1.5},
])
def test_exchange_rejects_unusable_types(kwargs):
    with pytest.raises(TypeError):
        Exchange(**kwargs)


@pytest.mark.parametrize("given,expected", [
    (200, 200), ("404", 404), (" 503 ", 503), (True, None), (99, None), (1000, None),
    ("abc", None), (None, None), (2.5, None), ("99999", None),
])
def test_exchange_status_is_coerced_or_dropped(given, expected):
    assert Exchange(URL, status=given).status == expected


@pytest.mark.parametrize("given,expected", [
    ("post", "POST"), (" get ", "GET"), ("", "GET"), (None, "GET"), ("DE LETE\r\n", "DELETE"),
    ("X" * 100, "X" * 16),
])
def test_exchange_method_is_normalised(given, expected):
    assert Exchange(URL, method=given).method == expected


def test_exchange_safe_url_removes_userinfo_fragment_and_credential_values():
    ex = Exchange(f"https://user:{SESSION}@app.target.example:8443/a/b?access_token={URL_TOKEN}"
                  f"&page=2&blob={'q' * 16}#frag-{SESSION}")
    assert ex.safe_url == ("https://app.target.example:8443/a/b?access_token=REDACTED"
                           "&page=2&blob=REDACTED")
    assert SESSION not in ex.safe_url and URL_TOKEN not in ex.safe_url
    assert Exchange("/relative/path?x=1").safe_url == "/relative/path?x=1"
    assert Exchange("http://[bad/x?token=" + URL_TOKEN).safe_url.endswith("/x")


def test_exchange_to_dict_has_names_but_no_header_values_or_body():
    ex = html_exchange(request_headers={"Authorization": "Bearer " + SESSION})
    data = ex.to_dict()
    blob = json.dumps(data)
    assert data["kind"] == "html" and data["status"] == 200
    assert data["request_header_names"] == ["authorization"]
    assert "set-cookie" in data["response_header_names"]
    assert SESSION not in blob and "Traceback" not in blob


def test_exchange_coerce_from_mapping_and_imported_request():
    from_map = Exchange.coerce({
        "url": URL, "method": "post", "response_status": 201,
        "request_headers": {"Origin": "https://x.example"},
        "response_headers": {"Content-Type": "application/json"}, "response_body": "{}",
    })
    assert (from_map.method, from_map.status, from_map.kind) == ("POST", 201, "json")
    assert from_map.request_header("origin") == "https://x.example"
    imported = ImportedRequest(
        method="GET", url=URL, headers={"Cookie": "a=1"}, body="request body",
        response_status=200, response_headers={"Content-Type": "text/html"}, response_body="<html></html>",
    )
    from_import = Exchange.coerce(imported)
    assert from_import.body == "<html></html>" and from_import.request_header("cookie") == "a=1"
    assert Exchange.coerce(from_map) is from_map
    for bad in (None, 5, "https://x.example/", object(), {"method": "GET"}):
        with pytest.raises(TypeError):
            Exchange.coerce(bad)


def test_exchange_text_uses_declared_charset_from_an_allow_list():
    latin = Exchange(URL, body="caf\xe9".encode("latin-1"), content_type="text/plain; charset=ISO-8859-1")
    assert latin.text == "caf\xe9"
    odd = Exchange(URL, body=b"\\x41 caf\xc3\xa9", content_type="text/plain; charset=unicode_escape")
    assert odd.text == "\\x41 caf\xe9"          # unknown label falls back to UTF-8
    broken = Exchange(URL, body=b"\xff\xfe\xfa ok", content_type="text/plain")
    assert broken.text.endswith(" ok")


@pytest.mark.parametrize("given,expected", [
    (1_700_000_000, 1_700_000_000.0), (1.5, 1.5), (None, None), (True, None), ("now", None),
    (-1, None), (float("nan"), None), (float("inf"), None), (10 ** 15, None),
])
def test_exchange_captured_at_is_validated(given, expected):
    assert Exchange(URL, captured_at=given).captured_at == expected


def test_exchange_is_frozen():
    ex = Exchange(URL)
    with pytest.raises(dataclasses.FrozenInstanceError):
        ex.url = "https://other.example/"
    assert hash(ex) == hash(Exchange(URL))


# --------------------------------------------------------------------------- #
# classify_body
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("content_type,expected", [
    ("text/html; charset=utf-8", "html"), ("application/xhtml+xml", "html"),
    ("application/javascript", "javascript"), ("text/javascript;charset=UTF-8", "javascript"),
    ("application/x-javascript", "javascript"), ("application/json", "json"),
    ("application/problem+json", "json"), ("application/vnd.api+json; ext=x", "json"),
    ("text/xml", "xml"), ("image/svg+xml", "xml"), ("text/css", "text"), ("text/csv", "text"),
    ("image/png", "binary"), ("font/woff2", "binary"), ("application/pdf", "binary"),
    ("APPLICATION/JSON", "json"),
])
def test_classify_body_trusts_a_recognised_content_type(content_type, expected):
    assert classify_body(content_type, "anything at all") == expected


@pytest.mark.parametrize("body,expected", [
    ("<!DOCTYPE html><html></html>", "html"),
    ("\ufeff  <html lang='en'>", "html"),
    ("<div class='x'>hello</div>", "html"),
    ("<?xml version='1.0'?><feed></feed>", "xml"),
    ("<?xml version='1.0'?><html xmlns='x'></html>", "html"),
    ("<config><item/></config>", "xml"),
    ('{"a": 1, "b": [1, 2]}', "json"),
    ('[{"id": 1}]', "json"),
    (")]}',\n{\"a\": 1}", "json"),
    ("{}", "json"),
    ('"use strict";var a=1;', "javascript"),
    ("!function(e){e.x=1}(window);", "javascript"),
    ("(function(){return 1})()", "javascript"),
    ("/*! license */\nvar a = function(){};", "javascript"),
    ("callback({\"a\": 1});", "javascript"),
    ("(self.webpackChunk=self.webpackChunk||[]).push([[1],{}]);", "javascript"),
    ("const x = 1;\nexport default x;", "javascript"),
    ("just some plain words", "text"),
    ("function of the committee is to review import duties", "text"),
    ("/* styles */ body { color: red; }", "text"),
    ("[draft] notes about the meeting", "text"),
    ("", "text"),
    ("   \n\t ", "text"),
    (b"\x89PNG\r\n\x1a\n\x00\x00", "binary"),
    (b"%PDF-1.7 stream", "binary"),
    (b"abc\x00\x00\x00def", "binary"),
    ("\x01\x02\x03\x04" * 50, "binary"),
    (b"\xff\xfe<\x00h\x00t\x00m\x00l\x00>\x00", "html"),
    (b"\x80\x81\x82\x83\x84\x85\x86\x87" * 20, "binary"),
])
def test_classify_body_sniffs_when_the_type_is_missing_or_generic(body, expected):
    assert classify_body("", body) == expected
    assert classify_body("text/plain", body) == expected
    assert classify_body("application/octet-stream", body) == expected


def test_classify_body_uses_the_url_extension_as_a_last_hint():
    assert classify_body("", "", url="https://x.example/app.min.js?v=3") == "javascript"
    assert classify_body("", "x=1", url="https://x.example/data.json#top") == "json"
    assert classify_body("", "<html></html>", url="https://x.example/app.js") == "html"
    assert classify_body("text/css", "a{}", url="https://x.example/app.js") == "text"


@pytest.mark.parametrize("content_type,body", [
    (None, None), (5, 5), (object(), object()), ("\x00/\x00", ["x"]), ("a/b/c;;;", b""),
    ("text/plain", "\U000103ff"), (b"text/html", "x"),
])
def test_classify_body_never_raises(content_type, body):
    assert classify_body(content_type, body) in BODY_KINDS


# --------------------------------------------------------------------------- #
# Registry
# --------------------------------------------------------------------------- #

def test_builtins_are_registered_lazily_and_in_run_order():
    assert pipeline._REGISTRY == {} and pipeline._MODULES == {}
    assert [s.id for s in registered()] == BUILTIN_IDS
    assert pipeline._MODULES == {}                    # listing imports no analyzer module
    analyze_exchange(html_exchange())
    assert "security_headers" in pipeline._MODULES
    assert "dom_sinks" not in pipeline._MODULES       # never applied, never imported


def test_register_adds_one_analyzer_after_the_builtins():
    added = register(spec("custom_check", [sig()], categories="extras"))
    assert [s.id for s in registered()][-1] == "custom_check"
    assert added.categories == ("extras",)
    assert added.to_dict() == {"id": "custom_check", "title": "Test analyzer custom_check",
                               "categories": ["extras"]}
    result = analyze_exchange(html_exchange())
    assert result.stats["custom_check"].status == "ran"
    assert "custom.note" in kinds(result)


def test_register_rejects_duplicates_unless_replacing_in_place():
    with pytest.raises(ValueError):
        register(spec("csp"))
    with pytest.raises(TypeError):
        register("csp")
    register(spec("csp", [sig(kind="custom.csp")]), replace_existing=True)
    assert [s.id for s in registered()] == BUILTIN_IDS
    assert kinds(analyze_exchange(html_exchange(), only="csp")) == ["custom.csp"]


def test_unregister_removes_builtins_until_reset():
    assert unregister("secrets") is True
    assert unregister("secrets") is False
    assert "secrets" not in [s.id for s in registered()]
    assert "secrets" not in analyze_exchange(html_exchange()).stats
    reset_registry()
    assert [s.id for s in registered()] == BUILTIN_IDS


@pytest.mark.parametrize("kwargs,error", [
    ({"id": "Bad-Id"}, ValueError), ({"id": ""}, ValueError), ({"id": 5}, ValueError),
    ({"id": "x" * 80}, ValueError), ({"title": " "}, ValueError), ({"applies": None}, TypeError),
    ({"run": "nope"}, TypeError),
])
def test_analyzer_spec_validates_its_fields(kwargs, error):
    args = dict(id="ok_id", title="Title", applies=lambda ex: True, run=lambda ex: [])
    args.update(kwargs)
    with pytest.raises(error):
        AnalyzerSpec(**args)
    assert AnalyzerSpec("ok_id", "Title", lambda ex: True, lambda ex: [], None).categories == ()


def test_missing_builtin_module_is_recorded_and_the_run_continues(monkeypatch):
    monkeypatch.setitem(sys.modules, "raven.analyzers.csp", None)
    result = analyze_exchange(html_exchange())
    stat = result.stats["csp"]
    assert (stat.status, stat.error) == ("failed", "ModuleNotFoundError")
    assert builtin_errors() == {"csp": "ModuleNotFoundError"}
    assert result.stats["security_headers"].status == "ran"
    assert result.stats["html_forms"].status == "ran"
    assert not any(s.analyzer == "csp" for s in result.signals) and result.signals
    again = analyze_exchange(html_exchange())            # the failure is remembered, not retried
    assert again.stats["csp"].error == "ModuleNotFoundError"
    assert "csp (ModuleNotFoundError)" in quick_summary(again)


def test_builtin_that_breaks_at_import_time_is_isolated(monkeypatch):
    real_import = pipeline.importlib.import_module

    def fake_import(name, *args, **kwargs):
        if name.endswith(".error_leak"):
            raise SyntaxError("broken module")
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(pipeline.importlib, "import_module", fake_import)
    result = analyze_exchange(html_exchange())
    assert result.stats["error_leak"].error == "SyntaxError"
    assert result.stats["secrets"].status == "ran"
    monkeypatch.undo()
    reset_registry()
    assert analyze_exchange(html_exchange()).stats["error_leak"].status == "ran"
    assert builtin_errors() == {}


def test_csp_adapter_survives_without_the_html_parser(monkeypatch):
    monkeypatch.setitem(sys.modules, "raven.analyzers.html_forms", None)
    result = analyze_exchange(html_exchange(), only=["csp", "html_forms"])
    assert result.stats["csp"].status == "ran" and "csp.unsafe-inline" in kinds(result)
    assert result.stats["html_forms"].status == "failed"
    assert not any(s.location.startswith("meta:") for s in result.signals)


def test_api_schema_adapter_falls_back_to_the_stdlib_json_parser(monkeypatch):
    monkeypatch.setitem(sys.modules, "raven.analyzers.json_diff", None)
    result = analyze_exchange(json_exchange(), only="api_schema")
    assert "api_schema.sensitive-field.credentials" in kinds(result)
    deep = analyze_exchange(json_exchange("[" * 50_000 + "]" * 50_000), only="api_schema")
    assert deep.stats["api_schema"].status == "ran" and deep.signals == []


# --------------------------------------------------------------------------- #
# Built-in adapters
# --------------------------------------------------------------------------- #

def cors_exchange():
    return json_exchange(
        request_headers={"Origin": "https://evil.example", "Cookie": f"sid={SESSION}"},
        response_headers={"Content-Type": "application/json",
                          "Access-Control-Allow-Origin": "https://evil.example",
                          "Access-Control-Allow-Credentials": "true"})


def cache_exchange():
    return json_exchange(
        request_headers={"Authorization": "Bearer " + SESSION},
        response_headers=[("Content-Type", "application/json"),
                          ("Cache-Control", "public, max-age=600"), ("Set-Cookie", "pref=1")])


def waf_exchange():
    return Exchange(URL, status=403,
                    response_headers=[("Content-Type", "text/html"), ("Server", "cloudflare"),
                                      ("CF-RAY", "8a1b2c3d4e5f-LHR")],
                    body="<html><title>Attention Required! | Cloudflare</title></html>")


BUILTIN_CASES = [
    ("security_headers", html_exchange, "security_headers.hsts.missing"),
    ("csp", html_exchange, "csp.unsafe-inline"),
    ("cookies", html_exchange, "cookies.secure-missing"),
    ("cors", cors_exchange, "cors.origin-reflected-with-credentials"),
    ("cache_analysis", cache_exchange, "cache.deception-candidate"),
    ("waf_detect", waf_exchange, "waf.block.blocked"),
    ("tech_fingerprint", html_exchange, "tech.version-disclosed"),
    ("jwt_inspect", lambda: json_exchange(json.dumps({"token": JWT})), "jwt.symmetric-alg"),
    ("secrets", lambda: js_exchange(f"var k = '{FAKE_KEY}';"), "secrets.stripe-live-secret-key"),
    ("error_leak", html_exchange, "error_leak.python.traceback"),
    ("api_schema", json_exchange, "api_schema.sensitive-field.credentials"),
    ("html_forms", html_exchange, "html_forms.password-posted-to-http"),
    ("sourcemap", js_exchange, "sourcemap.reference"),
    ("js_endpoints", js_exchange, "js_endpoints.summary"),
    ("dom_sinks", js_exchange, "dom.flow.inner-html"),
    ("graphql_intel", js_exchange, "graphql.operations"),
]


def test_builtin_cases_cover_every_registered_analyzer():
    assert [case[0] for case in BUILTIN_CASES] == [s.id for s in registered()]


@pytest.mark.parametrize("analyzer_id,factory,expected_kind", BUILTIN_CASES,
                         ids=[case[0] for case in BUILTIN_CASES])
def test_each_builtin_adapter_runs_on_a_small_sample(analyzer_id, factory, expected_kind):
    result = analyze_exchange(factory(), only=analyzer_id)
    stat = result.stats[analyzer_id]
    assert (stat.status, stat.error) == ("ran", "")
    assert stat.signals >= 1
    assert expected_kind in kinds(result)
    others = [s for s in result.stats.values() if s.id != analyzer_id]
    assert all(s.status == "skipped" and s.reason == "filtered" for s in others)


def test_html_response_routes_to_document_analyzers_only():
    result = analyze_exchange(html_exchange())
    ran = {s.id for s in result.stats.values() if s.status == "ran"}
    assert {"security_headers", "csp", "cookies", "html_forms", "error_leak", "secrets"} <= ran
    for skipped in ("js_endpoints", "dom_sinks", "api_schema", "cors", "graphql_intel", "sourcemap"):
        assert result.stats[skipped].reason == "not-applicable"
    assert not any(s.failed for s in result.stats.values())


def test_json_response_skips_document_and_script_analyzers():
    result = analyze_exchange(json_exchange())
    assert result.stats["api_schema"].status == "ran"
    for skipped in ("security_headers", "html_forms", "js_endpoints", "dom_sinks", "cookies"):
        assert result.stats[skipped].status == "skipped"


def test_binary_body_is_not_handed_to_body_analyzers():
    ex = Exchange(URL, status=200, response_headers={"Content-Type": "image/png"},
                  body=b"\x89PNG" + FAKE_KEY.encode() + b"\x00" * 64)
    result = analyze_exchange(ex)
    for body_analyzer in ("secrets", "error_leak", "html_forms", "api_schema", "js_endpoints"):
        assert result.stats[body_analyzer].status == "skipped"
    assert not any(s.analyzer == "secrets" for s in result.signals)


def test_cors_adapter_needs_a_request_origin():
    with_origin = analyze_exchange(cors_exchange(), only="cors")
    high = [s for s in with_origin.signals if s.kind == "cors.origin-reflected-with-credentials"]
    assert high and high[0].severity == "high"
    without = analyze_exchange(json_exchange(response_headers={
        "Content-Type": "application/json", "Access-Control-Allow-Origin": "*"}), only="cors")
    assert without.stats["cors"].reason == "not-applicable" and without.signals == []


def test_csp_adapter_reads_headers_and_meta_policies():
    result = analyze_exchange(html_exchange(), only="csp")
    locations = [s.location for s in result.signals]
    assert any(loc.startswith("content-security-policy") for loc in locations)
    assert any(loc.startswith("meta:content-security-policy") for loc in locations)
    api = analyze_exchange(json_exchange(), only="csp")
    assert api.stats["csp"].reason == "not-applicable"
    report_only = analyze_exchange(json_exchange(response_headers={
        "Content-Type": "application/json",
        "Content-Security-Policy-Report-Only": "default-src 'self'"}), only="csp")
    assert "csp.report-only" in kinds(report_only)


def test_jwt_adapter_finds_tokens_in_headers_cookies_and_body():
    first, second, third = make_jwt(index=1), make_jwt(index=2), make_jwt(index=3)
    ex = json_exchange(
        json.dumps({"access": third}),
        request_headers={"Authorization": "Bearer " + first},
        response_headers=[("Content-Type", "application/json"), ("Set-Cookie", f"jwt={second}; Path=/")])
    result = analyze_exchange(ex, only="jwt_inspect")
    locations = {s.location for s in result.signals}
    assert "request-header:authorization/header:alg" in locations
    assert "response-header:set-cookie/header:alg" in locations
    assert "body/header:alg" in locations
    blob = dump(result)
    for token in (first, second, third):
        assert token not in blob
    assert all(s.detail["token"].startswith("eyJ") and "redacted" in s.detail["token"]
               for s in result.signals)


def test_jwt_adapter_caps_the_number_of_tokens():
    tokens = [make_jwt(index=i) for i in range(MAX_JWTS + 5)]
    result = analyze_exchange(json_exchange(json.dumps(tokens)), only="jwt_inspect")
    capped = [s for s in result.signals if s.kind == "jwt.scan-capped"]
    assert len(capped) == 1 and capped[0].detail == {"audited": MAX_JWTS, "max_tokens": MAX_JWTS}
    assert len(pipeline._located_jwts(json_exchange(json.dumps(tokens)))[0]) == MAX_JWTS
    under = analyze_exchange(json_exchange(json.dumps(tokens[:MAX_JWTS])), only="jwt_inspect")
    assert "jwt.scan-capped" not in kinds(under)


def test_jwt_clock_checks_need_a_capture_time():
    body = json.dumps({"token": make_jwt({"exp": 100, "nbf": 4_000_000_000})})
    without_clock = analyze_exchange(json_exchange(body), only="jwt_inspect")
    assert "jwt.expired" not in kinds(without_clock) and "jwt.not-yet-valid" not in kinds(without_clock)
    with_clock = analyze_exchange(json_exchange(body, captured_at=1_700_000_000), only="jwt_inspect")
    assert {"jwt.expired", "jwt.not-yet-valid"} <= set(kinds(with_clock))


def test_jwt_prefilter_matches_the_finder_on_awkward_input():
    from raven.analyzers.jwt_inspect import find_jwts

    head = b64({"alg": "HS256"})
    texts = [
        f"Bearer {JWT}", f'"{JWT}","{make_jwt(index=7)}"', f"{head}..{'x' * 9000}",
        f"{'y' * 9000}{head}.abc.def", f"{head}.{'z' * 8193}.sig {JWT}", "eyJ.eyJ.eyJ.eyJ",
        f"{b64({'alg': 'RSA-OAEP', 'enc': 'A256GCM'})}.a.b.c.d", f"{head}.abc", "eyJ" * 5000,
        f"prefix_{head}.{head}.{head}.{head}", "",
    ]
    for text in texts:
        candidates = pipeline._jwt_candidates(text, 10_000)
        assert find_jwts(" ".join(candidates)) == find_jwts(text)
    assert pipeline._jwt_candidates("no tokens here", 10) == []
    assert len(pipeline._jwt_candidates(" ".join(make_jwt(index=i) for i in range(9)), 4)) == 4


def test_js_endpoints_adapter_summarises_and_lists_endpoints():
    ex = js_exchange(request_headers={"Referer": f"https://app.target.example/shop/?t={URL_TOKEN}"})
    result = analyze_exchange(ex, only="js_endpoints")
    summary = [s for s in result.signals if s.kind == "js_endpoints.summary"][0]
    assert summary.detail["unique"] == 3 and summary.detail["listed"] == 3
    assert summary.detail["base_url"] == "https://app.target.example/shop/"
    assert URL_TOKEN not in dump(result)
    listed = [s for s in result.signals if s.kind == "js_endpoints.endpoint"]
    assert [s.evidence for s in listed] == [
        "GET https://api.target.example/v2/items", "POST /api/v1/orders/{param}", "/api/v1/users"]
    assert listed[1].detail["resolved_url"] == "https://app.target.example/api/v1/orders/{param}"
    assert all(s.severity == "info" for s in result.signals)


def test_js_endpoints_adapter_caps_individual_signals():
    body = "\n".join(f'fetch("/api/v1/item{i}/list");' for i in range(MAX_ENDPOINT_SIGNALS + 60))
    result = analyze_exchange(js_exchange(body), only="js_endpoints", max_signals=1000)
    assert kinds(result).count("js_endpoints.endpoint") == MAX_ENDPOINT_SIGNALS
    summary = [s for s in result.signals if s.kind == "js_endpoints.summary"][0]
    assert summary.detail["unique"] == MAX_ENDPOINT_SIGNALS + 60


def test_sourcemap_adapter_reports_comment_header_and_inline_references():
    comment = analyze_exchange(js_exchange("var a=1;\n//# sourceMappingURL=app.js.map?sig=" + URL_TOKEN),
                               only="sourcemap")
    ref = comment.signals[0]
    assert (ref.kind, ref.severity) == ("sourcemap.reference", "low")
    assert ref.evidence == "sourceMappingURL=app.js.map?…" and URL_TOKEN not in dump(comment)
    assert ref.detail["resolved_url"] == "https://app.target.example/static/app.js.map?…"

    header = analyze_exchange(Exchange(
        "https://app.target.example/static/app.css", status=200,
        response_headers={"Content-Type": "text/css", "SourceMap": "/maps/app.css.map"}, body="a{}"),
        only="sourcemap")
    assert header.signals[0].location == "header:SourceMap"

    source_map = {"version": 3, "file": "a.js", "names": [], "mappings": "AAAA",
                  "sources": ["webpack:///./src/config/settings.env.js", "/home/alice/app/src/admin.ts"],
                  "sourcesContent": ["a", "b"]}
    inline = "data:application/json;base64," + base64.b64encode(json.dumps(source_map).encode()).decode()
    embedded = analyze_exchange(js_exchange("var a=1;\n//# sourceMappingURL=" + inline), only="sourcemap")
    assert {"sourcemap.reference", "sourcemap.sources-exposed"} <= set(kinds(embedded))
    assert "alice" not in dump(embedded)

    map_body = analyze_exchange(Exchange(
        "https://app.target.example/static/app.js.map", status=200,
        response_headers={"Content-Type": "application/json"}, body=json.dumps(source_map)),
        only="sourcemap")
    assert "sourcemap.sources-exposed" in kinds(map_body)

    assert analyze_exchange(js_exchange("var a=1;"), only="sourcemap").signals == []
    broken = json_exchange('{"version": 3, "sources": 5, "mappings": {}}')
    assert analyze_exchange(broken, only="sourcemap").stats["sourcemap"].status == "ran"


def test_graphql_adapter_summarises_operations_without_argument_values():
    body = JS + f'\nconst L = "mutation Login {{ login(password: \\"{SESSION}\\") {{ token }} }}";'
    result = analyze_exchange(js_exchange(body), only="graphql_intel")
    summary = [s for s in result.signals if s.kind == "graphql.operations"][0]
    assert summary.detail["by_type"] == {"mutation": 2, "query": 1}
    assert set(summary.detail["names"]) == {"GetUser", "DeleteUser", "Login"}
    operations = [s for s in result.signals if s.kind == "graphql.operation"]
    assert any(s.evidence == "query GetUser($id: ID!) { user }" for s in operations)
    assert all(s.severity == "info" and s.analyzer == "graphql_intel" for s in result.signals)
    assert SESSION not in dump(result)


def test_graphql_adapter_handles_persisted_queries_introspection_and_caps():
    persisted = json.dumps({"operationName": "Feed", "extensions": {
        "persistedQuery": {"version": 1, "sha256Hash": "ab" * 32}}})
    result = analyze_exchange(json_exchange(persisted), only="graphql_intel")
    assert result.signals[0].detail["persisted_query_hashes"] == 1

    introspection = {"data": {"__schema": {"queryType": {"name": "Query"}, "types": [
        {"kind": "OBJECT", "name": "Query", "fields": [
            {"name": "user", "args": [{"name": "id", "type": {"kind": "SCALAR", "name": "ID"}}],
             "type": {"kind": "OBJECT", "name": "User"}}]},
        {"kind": "OBJECT", "name": "User", "fields": [
            {"name": "passwordHash", "args": [], "type": {"kind": "SCALAR", "name": "String"}}]}]}}}
    schema = analyze_exchange(json_exchange(json.dumps(introspection)), only="graphql_intel")
    assert "graphql.introspection-enabled" in kinds(schema)
    malformed = analyze_exchange(json_exchange('{"data": {"__schema": {"types": "x"}}}'),
                                 only="graphql_intel")
    assert malformed.stats["graphql_intel"].status == "ran"

    many = "\n".join(f"const q{i} = gql`query Q{i} {{ field{i} }}`;"
                     for i in range(MAX_OPERATION_SIGNALS + 25))
    capped = analyze_exchange(js_exchange(many), only="graphql_intel", max_signals=1000)
    assert kinds(capped).count("graphql.operation") == MAX_OPERATION_SIGNALS

    plain = analyze_exchange(js_exchange("var a = 1;"), only="graphql_intel")
    assert plain.stats["graphql_intel"].reason == "not-applicable"


def test_api_schema_adapter_tolerates_non_json_and_scalars():
    for body in ("<html>blocked</html>", "12", '"text"', "{broken", '{"a": NaN}'):
        result = analyze_exchange(json_exchange(body), only="api_schema")
        assert result.stats["api_schema"].status == "ran" and result.signals == []
    xssi = analyze_exchange(json_exchange(")]}',\n" + JSON_BODY), only="api_schema")
    assert "api_schema.sensitive-field.credentials" in kinds(xssi)


def test_cookie_clock_checks_follow_the_capture_time():
    headers = [("Content-Type", "text/html"),
               ("Set-Cookie", f"sessionid={SESSION}; Expires=Wed, 01 Jan 2020 00:00:00 GMT; Path=/")]
    live = analyze_exchange(html_exchange(response_headers=headers, captured_at=1_500_000_000),
                            only="cookies")
    expired = analyze_exchange(html_exchange(response_headers=headers, captured_at=1_700_000_000),
                               only="cookies")
    assert live.signals and expired.signals == []     # a deletion produces no cookie signals


# --------------------------------------------------------------------------- #
# Fault isolation and analyzer output handling
# --------------------------------------------------------------------------- #

def test_failing_registered_analyzer_does_not_break_the_run():
    register(spec("boom", error=RuntimeError("kaboom with secret " + SESSION)))
    register(spec("after_boom", [sig(kind="custom.after")]))
    result = analyze_exchange(html_exchange())
    stat = result.stats["boom"]
    assert (stat.status, stat.error, stat.signals) == ("failed", "RuntimeError", 0)
    assert result.stats["after_boom"].status == "ran" and "custom.after" in kinds(result)
    assert result.stats["security_headers"].status == "ran"
    summary = result.summary()
    assert summary["analyzers"]["failed"] == [{"id": "boom", "error": "RuntimeError"}]
    assert "kaboom" not in dump(result) and SESSION not in dump(result)
    assert "Failed: boom (RuntimeError)" in quick_summary(result)


def test_failing_applies_is_recorded_as_failed():
    def applies(exchange):
        raise KeyError("missing")

    register(AnalyzerSpec("bad_applies", "Bad applies", applies, lambda ex: [sig()]))
    result = analyze_exchange(html_exchange(), only="bad_applies")
    assert result.stats["bad_applies"].error == "KeyError" and result.signals == []


def test_recursion_error_inside_an_analyzer_is_contained():
    def run(exchange):
        return run(exchange)

    register(AnalyzerSpec("deep_recursion", "Recursion", lambda ex: True, run))
    register(spec("survivor", [sig(kind="custom.survivor")]))
    result = analyze_exchange(html_exchange(), only=["deep_recursion", "survivor"])
    assert result.stats["deep_recursion"].error == "RecursionError"
    assert kinds(result) == ["custom.survivor"]


@pytest.mark.parametrize("returned,expected_kinds,discarded", [
    (None, [], 0),
    (sig(kind="custom.single"), ["custom.single"], 0),
    ((s for s in [sig(kind="custom.gen")]), ["custom.gen"], 0),
    ([sig(kind="custom.ok"), "junk", None, 5, {"kind": "x"}], ["custom.ok"], 4),
    ((), [], 0),
])
def test_analyzer_return_values_are_normalised(returned, expected_kinds, discarded):
    register(AnalyzerSpec("odd_return", "Odd return", lambda ex: True, lambda ex: returned))
    result = analyze_exchange(html_exchange(), only="odd_return")
    stat = result.stats["odd_return"]
    assert stat.status == "ran" and stat.discarded == discarded
    assert kinds(result) == expected_kinds


@pytest.mark.parametrize("returned", ["a string", b"bytes", {"kind": "x"}, 42])
def test_analyzer_returning_the_wrong_type_is_failed(returned):
    register(AnalyzerSpec("wrong_type", "Wrong type", lambda ex: True, lambda ex: returned))
    result = analyze_exchange(html_exchange(), only="wrong_type")
    assert result.stats["wrong_type"].error == "TypeError" and result.signals == []


def test_one_analyzer_cannot_flood_the_run():
    flood = (sig(kind="custom.flood", location=str(i)) for i in range(MAX_SIGNALS_PER_ANALYZER * 5))
    register(AnalyzerSpec("flood", "Flood", lambda ex: True, lambda ex: flood))
    result = analyze_exchange(html_exchange(), only="flood", max_signals=HARD_MAX_SIGNALS)
    stat = result.stats["flood"]
    assert stat.signals == MAX_SIGNALS_PER_ANALYZER and stat.discarded == MAX_SIGNALS_PER_ANALYZER
    assert len(result.signals) == MAX_SIGNALS_PER_ANALYZER


# --------------------------------------------------------------------------- #
# Filters and argument validation
# --------------------------------------------------------------------------- #

def test_only_filter_accepts_ids_categories_and_a_single_string():
    by_id = analyze_exchange(html_exchange(), only=["cookies", "csp"])
    assert {s.id for s in by_id.stats.values() if s.status == "ran"} == {"cookies", "csp"}
    assert {s.analyzer for s in by_id.signals} == {"cookies", "csp"}
    by_category = analyze_exchange(html_exchange(), only="headers")
    ran = {s.id for s in by_category.stats.values() if s.status == "ran"}
    assert ran == {"security_headers", "csp", "cookies", "cache_analysis"}
    mixed_case = analyze_exchange(html_exchange(), only={" Cookies "})
    assert mixed_case.stats["cookies"].status == "ran"


def test_skip_filter_wins_over_only():
    result = analyze_exchange(html_exchange(), only="headers", skip=["csp", "inventory"])
    ran = {s.id for s in result.stats.values() if s.status == "ran"}
    assert ran == {"security_headers", "cookies", "cache_analysis"}
    assert result.stats["csp"].reason == "filtered"
    everything_else = analyze_exchange(html_exchange(), skip="body")
    assert everything_else.stats["secrets"].reason == "filtered"
    assert everything_else.stats["security_headers"].status == "ran"


def test_unknown_filter_names_are_reported_not_ignored_silently():
    result = analyze_exchange(html_exchange(), only=["cps", "cookies"], skip=["nope", 5, None])
    assert result.unknown_filters == ("cps", "nope")
    assert result.to_dict()["unknown_filters"] == ["cps", "nope"]
    assert "unknown filter names: cps, nope" in quick_summary(result)
    nothing = analyze_exchange(html_exchange(), only=[])
    assert nothing.signals == [] and all(s.status == "skipped" for s in nothing.stats.values())


@pytest.mark.parametrize("kwargs,error", [
    ({"max_signals": -1}, ValueError), ({"max_signals": True}, TypeError),
    ({"max_signals": "10"}, TypeError), ({"max_signals": 2.5}, TypeError),
    ({"time_budget_s": -0.1}, ValueError), ({"time_budget_s": "5"}, TypeError),
    ({"time_budget_s": float("nan")}, ValueError), ({"time_budget_s": True}, TypeError),
    ({"only": 5}, TypeError), ({"skip": 1.5}, TypeError), ({"clock": 5}, TypeError),
])
def test_invalid_arguments_raise_documented_errors(kwargs, error):
    with pytest.raises(error):
        analyze_exchange(html_exchange(), **kwargs)
    with pytest.raises(error):
        analyze_many([html_exchange()], **kwargs)


def test_analyze_exchange_rejects_things_that_are_not_exchanges():
    for bad in (None, "https://x.example/", 5, object()):
        with pytest.raises(TypeError):
            analyze_exchange(bad)
    from_mapping = analyze_exchange({"url": URL, "status": 200, "body": "<html></html>",
                                     "response_headers": {"Content-Type": "text/html"}})
    assert from_mapping.exchanges == 1 and from_mapping.signals


# --------------------------------------------------------------------------- #
# De-duplication, ordering, bounds, time budget
# --------------------------------------------------------------------------- #

def test_duplicates_are_folded_by_analyzer_kind_location_and_evidence():
    same = dict(kind="custom.dup", location="here", evidence="proof")
    register(spec("dup_a", [sig(**same), sig(**same), sig(kind="custom.dup", location="there", evidence="proof")]))
    register(spec("dup_b", [sig(severity="medium", confidence=0.9, **same),
                            sig(analyzer="other", **same)]))
    result = analyze_exchange(html_exchange(), only=["dup_a", "dup_b"])
    assert len(result.signals) == 3 and result.produced == 5 and result.duplicates == 2
    folded = [(s, n) for s, n in zip(result.signals, result.occurrences) if s.location == "here"
              and s.analyzer == "custom"]
    assert folded[0][1] == 3 and folded[0][0].severity == "medium"     # strongest copy is kept
    assert result.stats["dup_a"].signals == 3                           # raw count, before folding


def test_signals_are_sorted_with_sort_signals():
    result = analyze_exchange(html_exchange())
    assert result.signals == sort_signals(result.signals)
    ranks = [s.rank for s in result.signals]
    assert ranks == sorted(ranks, reverse=True) and len(set(ranks)) > 1
    assert len(result.signals) == len(result.sources) == len(result.occurrences)
    assert set(result.sources) == {URL}


def test_max_signals_keeps_the_highest_priorities():
    noise = [sig(kind="custom.noise", location=str(i)) for i in range(300)]
    important = [sig(kind="custom.important", severity="high", confidence=0.9, location=str(i))
                 for i in range(3)]
    register(spec("noisy", noise + important))
    result = analyze_exchange(html_exchange(), only="noisy", max_signals=10)
    assert len(result.signals) == 10 and result.max_signals == 10
    assert kinds(result)[:3] == ["custom.important"] * 3
    assert result.truncated is True and result.dropped == 293 and result.produced == 303
    assert "list capped at 10 (293 dropped)" in quick_summary(result)
    assert result.summary()["truncated"] is True


def test_max_signals_zero_and_hard_ceiling():
    empty = analyze_exchange(html_exchange(), max_signals=0)
    assert empty.signals == [] and empty.dropped == empty.produced > 0
    assert empty.stats["security_headers"].status == "ran"
    huge = analyze_exchange(html_exchange(), max_signals=10 ** 9)
    assert huge.max_signals == HARD_MAX_SIGNALS and huge.truncated is False


def test_default_bound_holds_for_a_noisy_exchange():
    register(spec("noisy", [sig(kind="custom.noise", location=str(i)) for i in range(1500)]))
    result = analyze_exchange(html_exchange())
    assert len(result.signals) == pipeline.DEFAULT_MAX_SIGNALS
    assert result.signals[0].severity == "high"       # real findings are not pushed out by noise
    assert len(dump(result)) < 2_000_000


class FakeClock:
    def __init__(self, step=1.0):
        self.now = 0.0
        self.step = step

    def __call__(self):
        self.now += self.step
        return self.now


def test_time_budget_is_checked_between_analyzers():
    for name in ("step_a", "step_b", "step_c", "step_d"):
        register(spec(name, [sig(kind="custom." + name)]))
    names = ["step_a", "step_b", "step_c", "step_d"]
    # Every analyzer costs three ticks of the fake clock (check, start, stop).
    result = analyze_exchange(html_exchange(), only=names, time_budget_s=7.0, clock=FakeClock())
    assert [result.stats[n].status for n in names] == ["ran", "ran", "skipped", "skipped"]
    assert [result.stats[n].reason for n in names] == ["", "", "time-budget", "time-budget"]
    assert result.budget_exhausted is True and kinds(result) == ["custom.step_a", "custom.step_b"]
    assert result.stats["step_a"].elapsed_ms == 1000.0
    assert "time budget spent" in quick_summary(result)
    assert result.summary()["budget_exhausted"] is True


def test_time_budget_zero_skips_everything_and_none_disables_it():
    nothing = analyze_exchange(html_exchange(), time_budget_s=0)
    assert nothing.signals == [] and nothing.budget_exhausted is True
    assert all(s.reason == "time-budget" for s in nothing.stats.values())
    unlimited = analyze_exchange(html_exchange(), time_budget_s=None, clock=FakeClock(step=1000.0))
    assert unlimited.budget_exhausted is False and unlimited.signals


# --------------------------------------------------------------------------- #
# Determinism and serialisation
# --------------------------------------------------------------------------- #

def test_repeated_runs_are_identical():
    exchanges = [html_exchange(), js_exchange(), json_exchange(), cors_exchange(), waf_exchange()]
    first = [analyze_exchange(ex) for ex in exchanges]
    reset_registry()
    second = [analyze_exchange(ex) for ex in exchanges]
    for a, b in zip(first, second):
        assert a.signals == b.signals
        assert a.to_dict(include_timing=False) == b.to_dict(include_timing=False)
        assert quick_summary(a) == quick_summary(b)
    assert json.dumps(analyze_many(exchanges).to_dict(include_timing=False), sort_keys=True) == \
        json.dumps(analyze_many(exchanges).to_dict(include_timing=False), sort_keys=True)


def test_order_does_not_depend_on_registration_order():
    tie_a = sig(kind="custom.tie", location="same", evidence="alpha")
    tie_b = sig(kind="custom.tie", location="same", evidence="beta")
    register(spec("tie_first", [tie_b]))
    register(spec("tie_second", [tie_a]))
    forward = analyze_exchange(html_exchange(), only=["tie_first", "tie_second"])
    reset_registry()
    register(spec("tie_second", [tie_a]))
    register(spec("tie_first", [tie_b]))
    backward = analyze_exchange(html_exchange(), only=["tie_first", "tie_second"])
    assert [s.evidence for s in forward.signals] == [s.evidence for s in backward.signals] == ["alpha", "beta"]


def test_to_dict_is_json_serialisable_with_awkward_detail_values():
    nested = current = {}
    for _ in range(40):
        current["deeper"] = {}
        current = current["deeper"]
    detail = {"set": {"b", "a"}, "bytes": b"\x00\x01", "object": object(), "nan": float("nan"),
              "tuple": (1, 2), 5: "int key", "long": "x" * 10_000, "nested": nested,
              "wide": list(range(5000))}
    register(spec("awkward", [sig(kind="custom.awkward", detail=detail)]))
    result = analyze_exchange(html_exchange(), only="awkward")
    data = result.to_dict()
    row = json.loads(json.dumps(data))["signals"][0]
    assert row["detail"]["set"] == ["a", "b"] and row["detail"]["bytes"] == "<2 bytes>"
    assert row["detail"]["object"] == "<object>" and row["detail"]["nan"] == "nan"
    assert row["detail"]["5"] == "int key" and len(row["detail"]["long"]) == 4001
    assert "[truncated]" in json.dumps(row["detail"])
    assert row["source"] == URL and row["occurrences"] == 1
    assert result.signals[0].detail is detail           # the signal itself is left untouched


def test_to_dict_and_summary_shapes():
    result = analyze_exchange(html_exchange())
    data = result.to_dict()
    assert set(data) == {"signals", "stats", "summary", "exchanges", "rejected", "max_signals",
                         "unknown_filters", "elapsed_ms"}
    assert "elapsed_ms" not in result.to_dict(include_timing=False)
    assert [row["id"] for row in data["stats"]] == BUILTIN_IDS
    assert all("elapsed_ms" in row for row in data["stats"])
    assert all("elapsed_ms" not in row for row in result.to_dict(include_timing=False)["stats"])
    summary = result.summary()
    assert list(summary["by_severity"]) == ["high", "medium", "low", "info"]
    assert sum(summary["by_severity"].values()) == summary["total"] == len(result.signals)
    assert sum(summary["by_analyzer"].values()) == summary["total"]
    counts = list(summary["by_analyzer"].values())
    assert counts == sorted(counts, reverse=True)
    assert summary["highest_severity"] == "high" and len(summary["top_kinds"]) <= 10
    assert summary["top_kinds"][0]["count"] >= summary["top_kinds"][-1]["count"]
    assert set(summary["analyzers"]["ran"]) | set(summary["analyzers"]["skipped"]) == set(BUILTIN_IDS)
    assert analyze_exchange(Exchange(URL), only=[]).summary()["highest_severity"] == ""


def test_analyzer_stat_status_and_dict():
    assert AnalyzerStat("x").status == "skipped"
    assert AnalyzerStat("x", ran=2, skipped=1).status == "ran"
    assert AnalyzerStat("x", ran=2, failed=1, error="ValueError").status == "failed"
    assert AnalyzerStat("x", ran=1, elapsed_ms=1.23456).to_dict()["elapsed_ms"] == 1.235


def test_quick_summary_is_short_plain_text():
    result = analyze_exchange(html_exchange())
    text = quick_summary(result, max_lines=3)
    lines = text.splitlines()
    assert lines[0] == f"Passive pipeline: {len(result.signals)} signals from 1 exchange"
    assert lines[1].startswith("Severity: high ") and lines[2].startswith("Analyzers: ")
    assert sum(1 for line in lines if line.startswith("  [")) == 3
    assert f"... {len(result.signals) - 3} more" in text
    assert lines[-1] == "Signals are review priorities, not verdicts."
    assert " ms" in quick_summary(result, timing=True).splitlines()[0]
    assert "  [" not in quick_summary(result, max_lines=0)
    assert all(len(line) < 260 for line in lines)
    with pytest.raises(TypeError):
        quick_summary({"signals": []})


# --------------------------------------------------------------------------- #
# Redaction
# --------------------------------------------------------------------------- #

def test_raw_secrets_never_reach_the_output_of_the_builtin_analyzers():
    exchanges = [
        html_exchange(
            url=f"https://user:{SESSION}@app.target.example/account?access_token={URL_TOKEN}",
            request_headers={"Authorization": "Bearer " + JWT, "Cookie": f"sessionid={SESSION}",
                             "Origin": "https://evil.example"},
            body=HTML + f"<script>var k='{FAKE_KEY}'; var t='{JWT}';</script>"),
        js_exchange(JS + f"\nvar k = '{FAKE_KEY}';\nvar t = \"{JWT}\";\n"
                         f"fetch('/api/x?token={URL_TOKEN}');"),
        json_exchange(json.dumps({"token": JWT, "api_key": FAKE_KEY}),
                      response_headers=[("Content-Type", "application/json"),
                                        ("Set-Cookie", f"sid={SESSION}; Secure")]),
    ]
    results = [analyze_exchange(ex) for ex in exchanges] + [analyze_many(exchanges)]
    for result in results:
        assert not any(s.failed for s in result.stats.values())
        text = dump(result) + quick_summary(result, max_lines=500) + repr(result.signals)
        for secret in (FAKE_KEY, JWT, SESSION, URL_TOKEN):
            assert secret not in text
    assert "secrets.stripe-live-secret-key" in kinds(results[1])


def test_known_credentials_echoed_by_an_analyzer_are_masked():
    def leaky(exchange):
        return [sig(kind="custom.leak", title="Echo of " + SESSION,
                    evidence=f"cookie sessionid={SESSION}; bearer {JWT[:120]}",
                    location=exchange.url,
                    detail={"header": "Authorization: Bearer " + JWT,
                            "nested": [{"token": URL_TOKEN, "count": 3}], "safe": "keep this text"})]

    register(AnalyzerSpec("leaky", "Leaky analyzer", lambda ex: True, leaky))
    ex = html_exchange(
        url=f"https://app.target.example/account?session={URL_TOKEN}",
        request_headers={"Authorization": "Bearer " + JWT, "Cookie": f"sessionid={SESSION}; theme=dark-mode"})
    result = analyze_exchange(ex, only="leaky")
    signal = result.signals[0]
    blob = dump(result) + repr(signal)
    for secret in (SESSION, URL_TOKEN, JWT, JWT[:120]):
        assert secret not in blob
    assert "redacted" in signal.evidence and "redacted" in signal.location and "redacted" in signal.title
    assert signal.detail["safe"] == "keep this text" and signal.detail["nested"][0]["count"] == 3


def test_ordinary_values_are_not_masked():
    register(spec("wordy", [sig(kind="custom.wordy", evidence="theme dark-mode accepted en-US 12345")]))
    ex = html_exchange(request_headers={"Cookie": "theme=dark-mode; consent=accepted; n=12345; lang=en-US"})
    result = analyze_exchange(ex, only="wordy")
    assert result.signals[0].evidence == "theme dark-mode accepted en-US 12345"


def test_signals_without_known_secrets_are_passed_through_unchanged():
    original = sig(kind="custom.same", evidence="nothing secret", detail={"k": ("a", "b")})
    register(spec("same", [original]))
    ex = html_exchange(request_headers={"Authorization": "Bearer " + SESSION})
    assert analyze_exchange(ex, only="same").signals[0] is original


# --------------------------------------------------------------------------- #
# analyze_many
# --------------------------------------------------------------------------- #

def test_analyze_many_merges_and_counts_repeats_across_exchanges():
    second_url = "https://app.target.example/profile"
    result = analyze_many([html_exchange(), html_exchange(url=second_url), json_exchange()])
    single = analyze_exchange(html_exchange())
    assert result.exchanges == 3 and result.rejected == 0
    assert result.stats["security_headers"].ran == 2 and result.stats["security_headers"].skipped == 1
    assert result.stats["api_schema"].ran == 1 and result.stats["api_schema"].reason == "not-applicable"
    hsts = [(src, n) for s, src, n in zip(result.signals, result.sources, result.occurrences)
            if s.kind == "security_headers.hsts.missing"]
    assert hsts == [(URL, 2)]                           # first URL kept, both sightings counted
    assert result.duplicates >= len(single.signals) - 5
    assert result.signals == sort_signals(result.signals)
    assert "from 3 exchanges" in quick_summary(result)


def test_analyze_many_accepts_mappings_single_items_and_generators():
    as_mapping = {"url": URL, "status": 200, "body": HTML, "response_headers": {"Content-Type": "text/html"}}
    assert analyze_many(as_mapping).exchanges == 1
    assert analyze_many(html_exchange()).exchanges == 1
    assert analyze_many(ex for ex in [html_exchange(), as_mapping]).exchanges == 2
    assert analyze_many([]).signals == [] and analyze_many([]).exchanges == 0
    for bad in (None, 5, "https://x.example/"):
        with pytest.raises(TypeError):
            analyze_many(bad)


def test_analyze_many_counts_items_that_are_not_exchanges():
    result = analyze_many([html_exchange(), None, 5, {"no": "url"}, "text", {"url": URL, "body": 5}])
    assert result.exchanges == 1 and result.rejected == 5
    assert result.to_dict()["rejected"] == 5
    assert "5 items were not exchanges" in quick_summary(result)


def test_analyze_many_cap_keeps_the_best_signals_of_the_whole_batch():
    def per_url(exchange):
        found = [sig(kind="custom.page", location=exchange.url, evidence=str(i)) for i in range(40)]
        if exchange.url.endswith("/page0"):
            found.append(sig(kind="custom.key", severity="high", confidence=0.9, location=exchange.url))
        return found

    register(AnalyzerSpec("per_url", "Per URL", lambda ex: True, per_url))
    exchanges = [Exchange(f"https://app.target.example/page{i}") for i in range(60)]
    result = analyze_many(exchanges, only="per_url", max_signals=25)
    assert len(result.signals) == 25 and result.signals[0].kind == "custom.key"
    assert result.produced == 60 * 40 + 1 and result.dropped == result.produced - 25
    assert result.truncated is True and result.stats["per_url"].ran == 60
    reference = analyze_many(reversed(exchanges), only="per_url", max_signals=25)
    assert [s.to_dict() for s in reference.signals] == [s.to_dict() for s in result.signals]


def test_analyze_many_reads_a_bounded_number_of_exchanges(monkeypatch):
    monkeypatch.setattr(pipeline, "MAX_EXCHANGES", 7)
    register(spec("counter", [sig()]))
    endless = (Exchange(f"https://app.target.example/{i}") for i in range(10 ** 9))
    result = analyze_many(endless, only="counter")
    assert result.exchanges == 7 and result.occurrences == [7]


def test_analyze_many_total_budget_stops_between_exchanges():
    register(spec("counter", [sig()]))
    exchanges = [Exchange(f"https://app.target.example/{i}") for i in range(50)]
    result = analyze_many(exchanges, only="counter", time_budget_s=None, total_budget_s=20.0,
                          clock=FakeClock())
    assert 0 < result.exchanges < 50 and result.budget_exhausted is True
    with pytest.raises(ValueError):
        analyze_many(exchanges, total_budget_s=-1)


# --------------------------------------------------------------------------- #
# Hostile input and performance
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("content_type,body", [
    ("text/html", "<html><form action=x>\U000103ff<input type=password name=p></form>\x00</html>"),
    ("application/javascript", "fetch('/api/\ud800');el.innerHTML=location.hash+'\udc00';\x00gql`query A { a }`"),
    ("application/json", '{"a\ud800": "b\udc00", "password": "x", "query": "query A { a }"}'),
    ("application/json", "[" * 20_000 + "]" * 20_000),
    ("application/json", '{"id": ' + "9" * 6000 + "}"),
    ("text/html; charset=utf-16", b"\xff\xfe<\x00h\x00t\x00m\x00l\x00>\x00\xd8"),
    ("", "\x01\x02\x03" * 500),
    ("text/html", "<" * 20_000 + "<!--" * 5000),
    ("application/javascript", "`${" * 5000 + '"' * 5000),
    ("application/x-unknown", b"\x00\xff" * 4000),
])
def test_hostile_content_never_raises_and_no_builtin_fails(content_type, body):
    ex = Exchange(
        "https://app.target.example/\ud800?x=\x00&token=" + URL_TOKEN, status=200,
        request_headers={"Origin": "https://e.example\ud800", "Cookie": "a=\ud800; b"},
        response_headers=[("Content-Type", content_type), ("Set-Cookie", "a\ud800=b\x00; Path=/"),
                          ("X-Odd\x00Name", "v"), ("Content-Security-Policy", "default-src \ud800 'self'"),
                          ("Cache-Control", "max-age=\x00, public,,,=")],
        body=body)
    result = analyze_exchange(ex)
    assert isinstance(result, PipelineResult)
    assert [(s.id, s.error) for s in result.stats.values() if s.failed] == []
    encoded = json.dumps(result.to_dict()).encode("utf-8")
    assert URL_TOKEN.encode() not in encoded
    quick_summary(result, max_lines=50).encode("utf-8")


def test_header_floods_are_bounded():
    headers = [("Set-Cookie", f"c{i}=v{i}; Path=/") for i in range(5000)]
    headers += [("Content-Type", "text/html")]
    ex = Exchange(URL, status=200, response_headers=headers, body="<html></html>")
    assert len(ex.response_headers) == MAX_HEADERS
    assert ex.content_type == "" and ex.kind == "html"    # type header was cut, content decides
    result = analyze_exchange(ex)
    assert len(result.signals) <= result.max_signals
    assert not any(s.failed for s in result.stats.values())


def test_performance_one_megabyte_of_token_prefixes():
    # A megabyte of JWT prefixes used to cost seconds in the token finder; the
    # linear pre-pass has to keep the whole run fast.
    body = "eyJ" * 333_000 + " " + "eyJ." * 2000 + JWT
    ex = Exchange("https://app.target.example/blob", status=200,
                  request_headers={"Authorization": "Bearer " + "eyJ" * 3000},
                  response_headers={"Content-Type": "text/plain"}, body=body)
    started = time.perf_counter()
    result = analyze_exchange(ex, time_budget_s=None)
    elapsed = time.perf_counter() - started
    assert elapsed < 2.0, f"pipeline took {elapsed:.2f}s"
    assert result.stats["jwt_inspect"].status == "ran" and len(result.signals) <= result.max_signals
    assert not any(s.failed for s in result.stats.values())
    assert result.stats["jwt_inspect"].elapsed_ms < 500


def test_performance_pipeline_overhead_on_a_batch():
    register(spec("cheap", lambda ex: [sig(kind="custom.cheap", location=ex.url, evidence=str(i))
                                       for i in range(20)]))
    exchanges = [Exchange(f"https://app.target.example/p{i}", status=200, body="x") for i in range(400)]
    started = time.perf_counter()
    result = analyze_many(exchanges, only="cheap", max_signals=100)
    elapsed = time.perf_counter() - started
    assert elapsed < 2.0, f"batch took {elapsed:.2f}s"
    assert result.produced == 8000 and len(result.signals) == 100
    assert len(pipeline._Run(None, None, 100, None, None).entries) == 0


def test_time_budget_bounds_a_hostile_megabyte():
    body = "<" * 500_000 + '"' * 500_000
    ex = Exchange(URL, status=200, response_headers={"Content-Type": "text/html"}, body=body)
    started = time.perf_counter()
    result = analyze_exchange(ex, time_budget_s=0.05)
    elapsed = time.perf_counter() - started
    assert elapsed < 2.0, f"budgeted run took {elapsed:.2f}s"
    assert result.stats["security_headers"].status == "ran"      # cheap header checks come first
    assert isinstance(result.budget_exhausted, bool)
