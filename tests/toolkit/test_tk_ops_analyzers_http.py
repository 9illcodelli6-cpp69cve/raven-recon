"""Toolkit operations for the HTTP-facing analyzers (``ops_analyzers_http``).

All data is inline. Values that look like credentials are assembled from pieces
at run time and are valid nowhere.
"""
import base64
import hashlib
import hmac
import json
import re
import time
import urllib.parse
import zlib

import pytest

from raven import toolkit
from raven.scope import Scope
from raven.toolkit import OpContext, Operation
from raven.toolkit import ops_analyzers_http as mod

MODULE_NAME = "ops_analyzers_http"
GROUP = "analyzers"
WRAPPED = (
    "pipeline", "security_headers", "csp", "cookies", "cors", "cache_analysis", "redirects",
    "error_leak", "secrets", "pii_scan", "jwt_inspect", "oauth_oidc", "saml_inspect",
    "x509_inspect", "rate_limit",
)
OPS = mod.operations()
OP_IDS = [op.id for op in OPS]
BY_ID = {op.id: op for op in OPS}
TEXT_TYPES = ("string", "text")


@pytest.fixture(autouse=True)
def _isolated_registry(monkeypatch):
    # Only this module is loaded, so sibling modules cannot influence the tests.
    monkeypatch.setattr(toolkit, "BUILTIN_MODULES", (MODULE_NAME,))
    toolkit.reset_registry()
    yield
    toolkit.reset_registry()


# --------------------------------------------------------------------------- helpers

def run(name, params=None, **kwargs):
    out = toolkit.run_operation(f"{GROUP}.{name}", params, **kwargs)
    json.dumps(out)
    return out


def ok(name, params=None, **kwargs):
    out = run(name, params, **kwargs)
    assert out["ok"] is True, out
    return out["result"]


def err(name, params=None, **kwargs):
    out = run(name, params, **kwargs)
    assert out["ok"] is False, out
    assert "result" not in out
    return out["error"]


def kinds(signals):
    return {signal["kind"] for signal in signals}


def example(name):
    return dict(BY_ID[f"{GROUP}.{name}"].example)


def wrapped_module(op_id):
    name = op_id.split(".", 1)[1]
    matches = [module for module in WRAPPED if name == module or name.startswith(module + "_")]
    return max(matches, key=len) if matches else None


def b64url(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def make_jwt(payload, secret="unit-hmac-key-7f3a", alg="HS256"):
    header = b64url(json.dumps({"alg": alg, "typ": "JWT"}).encode())
    body = b64url(json.dumps(payload).encode())
    if alg == "none":
        return f"{header}.{body}."
    signature = hmac.new(secret.encode(), f"{header}.{body}".encode(), hashlib.sha256).digest()
    return f"{header}.{body}.{b64url(signature)}"


SESSION = "9d1f4b7a2c6e8035bd41aa"
BEARER = "tok" + "Zx81Kq27Lm93Vb45Nc60"
GITHUB_TOKEN = "gh" + "p_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
AWS_KEY_ID = "AK" + "IA" + "J5T7HN2QXB4LD6VM"
DB_PASSWORD = "Sup3rS3cretValue99"
NAME_ID = "alice.tester@corp-mail.test"
JWT_CLAIMS = {"sub": "user-1001", "admin": True, "iss": "https://idp.example.com", "exp": 1700000000}
JWT = make_jwt(JWT_CLAIMS)
JWT_SIGNATURE = JWT.rsplit(".", 1)[1]

HTML_HEADERS = {"Content-Type": "text/html", "Server": "Apache/2.4.41 (Ubuntu)",
                "Strict-Transport-Security": "max-age=300"}

ERROR_BODY = (
    "<h1>Server Error</h1><pre>Traceback (most recent call last):\n"
    '  File "/home/deploy/app/views.py", line 12, in view\n'
    "    cur.execute(q)\n"
    'psycopg2.errors.SyntaxError: syntax error at or near "\'"\n'
    f"password={DB_PASSWORD} host=10.2.3.4</pre>"
)

SAML_RESPONSE = (
    '<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"'
    ' xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_r1" Version="2.0"'
    ' IssueInstant="2024-01-01T00:00:00Z" Destination="https://sp.example.com/acs">'
    "<saml:Issuer>https://idp.example.com</saml:Issuer>"
    '<samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>'
    '<saml:Assertion ID="_a1" Version="2.0" IssueInstant="2024-01-01T00:00:00Z">'
    "<saml:Issuer>https://idp.example.com</saml:Issuer><saml:Subject>"
    '<saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">'
    f"{NAME_ID}</saml:NameID>"
    '<saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">'
    '<saml:SubjectConfirmationData Recipient="https://sp.example.com/acs"'
    ' NotOnOrAfter="2024-01-01T00:05:00Z"/></saml:SubjectConfirmation></saml:Subject>'
    '<saml:Conditions NotBefore="2024-01-01T00:00:00Z" NotOnOrAfter="2024-01-01T00:05:00Z">'
    "<saml:AudienceRestriction><saml:Audience>https://sp.example.com</saml:Audience>"
    "</saml:AudienceRestriction></saml:Conditions>"
    '<saml:AttributeStatement><saml:Attribute Name="role">'
    "<saml:AttributeValue>admin-group-7781</saml:AttributeValue></saml:Attribute>"
    "</saml:AttributeStatement></saml:Assertion></samlp:Response>"
)
SAML_B64 = base64.b64encode(SAML_RESPONSE.encode()).decode()

SAML_METADATA = (
    '<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata"'
    ' entityID="https://sp.example.com"><md:SPSSODescriptor AuthnRequestsSigned="false"'
    ' WantAssertionsSigned="false"'
    ' protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">'
    '<md:AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST"'
    ' Location="http://sp.example.com/acs" index="0"/></md:SPSSODescriptor></md:EntityDescriptor>'
)

# Throwaway certificates made for these tests (leaf for www.example.com, valid
# 2026-01-01 to 2027-01-01, and the test CA that issued it). Public data only.
LEAF_PEM = """-----BEGIN CERTIFICATE-----
MIIBpDCCAVagAwIBAgICEAEwBQYDK2VwMDExFTATBgNVBAoMDEV4YW1wbGUgVGVz
dDEYMBYGA1UEAwwPRXhhbXBsZSBUZXN0IENBMB4XDTI2MDEwMTAwMDAwMFoXDTI3
MDEwMTAwMDAwMFowMTEVMBMGA1UECgwMRXhhbXBsZSBUZXN0MRgwFgYDVQQDDA93
d3cuZXhhbXBsZS5jb20wKjAFBgMrZXADIQDZhz9EdXE0lKAsCLoYgK1N9if/QvK7
v7ixZ9pCZziTmqOBkTCBjjBIBgNVHREEQTA/gg93d3cuZXhhbXBsZS5jb22CESou
YXBpLmV4YW1wbGUuY29tghNzdGFnaW5nLmV4YW1wbGUub3JnhwTAAAIKMAwGA1Ud
EwEB/wQCMAAwEwYDVR0lBAwwCgYIKwYBBQUHAwEwHwYDVR0jBBgwFoAUwfbG1DcU
ZS80grTQ0RLGh+RiooswBQYDK2VwA0EA/y5LKcpXL2qSnViDCOnuBBqsDHotYxaz
HEUpHGf0fYdIH6NETmUHWBZB8DR98ZTuqDDBVgvg1Vk5L72pdN8RAA==
-----END CERTIFICATE-----
"""
CA_PEM = """-----BEGIN CERTIFICATE-----
MIIBRjCB+aADAgECAgIQADAFBgMrZXAwMTEVMBMGA1UECgwMRXhhbXBsZSBUZXN0
MRgwFgYDVQQDDA9FeGFtcGxlIFRlc3QgQ0EwHhcNMjYwMTAxMDAwMDAwWhcNMzYw
MTAxMDAwMDAwWjAxMRUwEwYDVQQKDAxFeGFtcGxlIFRlc3QxGDAWBgNVBAMMD0V4
YW1wbGUgVGVzdCBDQTAqMAUGAytlcAMhAF/QPxfV3sEKd5cxND5QPJly34VUmWAT
Lp7vhGzxCY8WozUwMzASBgNVHRMBAf8ECDAGAQH/AgEAMB0GA1UdDgQWBBTB9sbU
NxRlLzSCtNDREsaH5GKiizAFBgMrZXADQQCdBOLbLBtTteYDhfp64y9EzSMaF4zr
uWGwL9+rWI51/KFH0j3oGYZKZre3384uFfcJ8mhqsg+mafVOx684s1sB
-----END CERTIFICATE-----
"""
KEY_BODY = "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo3ODkwMTIzNA=="
FAKE_KEY_BLOCK = ("-----BEGIN " + "PRIVATE KEY-----\n" + KEY_BODY + "\n-----END "
                  + "PRIVATE KEY-----\n")
MID_2026 = 1780000000
YEAR_2030 = 1900000000


def rate_series(count=28, limit=25):
    series = []
    for index in range(count):
        throttled = index >= limit
        headers = {"X-RateLimit-Limit": str(limit), "X-RateLimit-Reset": "60",
                   "X-RateLimit-Remaining": str(max(0, limit - 1 - index))}
        if throttled:
            headers["Retry-After"] = "30"
        series.append({"ts": 1700000000 + index, "url": "https://api.example.com/v1/login",
                       "method": "POST", "status": 429 if throttled else 200, "headers": headers})
    return series


# --------------------------------------------------------------------------- catalogue

def test_module_exposes_only_operations():
    assert mod.__all__ == ["operations"]
    public = [name for name, value in vars(mod).items()
              if callable(value) and not name.startswith("_")
              and getattr(value, "__module__", "") == mod.__name__]
    assert public == ["operations"]


def test_operations_returns_fresh_operation_objects():
    first, second = mod.operations(), mod.operations()
    assert first is not second
    assert all(isinstance(op, Operation) for op in first)
    assert [op.id for op in first] == [op.id for op in second]


def test_ids_are_unique():
    assert len(OP_IDS) == len(set(OP_IDS)) >= len(WRAPPED)


def test_every_wrapped_module_has_an_operation():
    covered = {wrapped_module(op_id) for op_id in OP_IDS}
    assert covered == set(WRAPPED)


def test_registry_loads_the_module_cleanly():
    assert toolkit.load_errors() == {}
    listed = [op.id for op in toolkit.list_operations(GROUP)]
    assert listed == sorted(OP_IDS)
    assert toolkit.list_operations("reqlab") == []


@pytest.mark.parametrize("op_id", OP_IDS)
def test_id_format_group_and_prefix(op_id):
    op = BY_ID[op_id]
    assert re.fullmatch(r"analyzers\.[a-z][a-z0-9_]*", op_id)
    assert op.group == GROUP
    assert wrapped_module(op_id) is not None


@pytest.mark.parametrize("op_id", OP_IDS)
def test_metadata_is_complete_and_factual(op_id):
    op = BY_ID[op_id]
    assert op.title and len(op.title) <= 40
    assert op.summary.endswith(".") and "\n" not in op.summary
    assert "offline" in op.summary.lower()
    lowered = (op.title + " " + op.summary).lower()
    assert "vulnerab" not in lowered and "exploit" not in lowered
    assert op.returns in ("signals", "json", "text")
    assert 2 <= len(op.tags) <= 5
    assert all(tag == tag.lower() and " " not in tag for tag in op.tags)
    assert op.example is not None


@pytest.mark.parametrize("op_id", OP_IDS)
def test_params_are_declared_properly(op_id):
    for param in BY_ID[op_id].params:
        assert param.type in toolkit.PARAM_TYPES
        assert param.description and "\n" not in param.description
        if param.type in TEXT_TYPES:
            assert 0 < param.max_chars <= toolkit.MAX_INPUT_CHARS, param.name


@pytest.mark.parametrize("op_id", OP_IDS)
def test_describe_is_json_serialisable(op_id):
    info = toolkit.describe(BY_ID[op_id])
    assert info["id"] == op_id and info["group"] == GROUP
    assert json.loads(json.dumps(info))["params"] == info["params"]


@pytest.mark.parametrize("op_id", OP_IDS)
def test_example_runs_with_a_non_trivial_result(op_id):
    op = BY_ID[op_id]
    out = toolkit.run_operation(op_id, dict(op.example))
    assert out["ok"] is True, out
    assert out["returns"] == op.returns
    result = out["result"]
    assert result
    if op.returns == "signals":
        assert all({"analyzer", "kind", "title", "severity"} <= set(signal) for signal in result)
    elif op.returns == "text":
        assert isinstance(result, str) and len(result) > 20
    else:
        assert isinstance(result, (dict, list))
    assert len(json.dumps(result)) < 100_000


@pytest.mark.parametrize("op_id", OP_IDS)
def test_unknown_parameter_is_an_error_envelope(op_id):
    params = dict(BY_ID[op_id].example)
    params["no_such_parameter"] = 1
    out = toolkit.run_operation(op_id, params)
    assert out["ok"] is False and out["error"]["code"] == "unknown_parameter"


def test_examples_do_not_carry_credential_shaped_literals():
    source = open(mod.__file__, encoding="utf-8").read()
    for pattern in (r"AKIA[A-Z0-9]{16}", r"gh[pousr]_[A-Za-z0-9]{30,}", r"sk_live_[A-Za-z0-9]{16,}",
                    r"xox[abprs]-[A-Za-z0-9-]{10,}", r"AIza[0-9A-Za-z_-]{30,}",
                    r"eyJ[A-Za-z0-9_-]{10,}\.eyJ", r"BEGIN [A-Z ]*PRIVATE KEY"):
        assert not re.search(pattern, source), pattern


def test_all_examples_together_are_fast():
    started = time.perf_counter()
    for op in OPS:
        assert toolkit.run_operation(op.id, dict(op.example))["ok"] is True
    assert time.perf_counter() - started < 3.0


def test_examples_are_deterministic():
    # pii_scan fingerprints use a random per-call salt and the pipeline reports timings.
    varying = {"analyzers.pii_scan", "analyzers.pipeline"}
    for op in OPS:
        if op.id in varying:
            continue
        first = toolkit.run_operation(op.id, dict(op.example))["result"]
        assert toolkit.run_operation(op.id, dict(op.example))["result"] == first, op.id


# --------------------------------------------------------------------------- bad input, per operation

INVALID = {
    "pipeline": ({"url": "ftp://files.example.com/x"}, "invalid_input"),
    "pipeline_summary": ({"url": "https://app.example.com/", "max_lines": 0}, "invalid_input"),
    "pipeline_classify_body": ({}, "invalid_input"),
    "pipeline_analyzers": ({"url": "https://app.example.com/"}, "unknown_parameter"),
    "security_headers": ({}, "missing_parameter"),
    "security_headers_grade": ({"headers": 5}, "invalid_input"),
    "security_headers_parse": ({"header": "x-frame-options", "value": "DENY"}, "invalid_input"),
    "csp": ({}, "invalid_input"),
    "csp_parse": ({}, "missing_parameter"),
    "cookies": ({}, "invalid_input"),
    "cookies_parse": ({}, "missing_parameter"),
    "cookies_parse_request": ({"value": ["a=b"]}, "invalid_input"),
    "cors": ({}, "invalid_input"),
    "cors_plan_probes": ({"url": "not a url"}, "invalid_input"),
    "cache_analysis": ({"url": "https://app.example.com/", "headers": {}}, "missing_parameter"),
    "cache_analysis_state": ({"headers": {}, "status": 99}, "invalid_input"),
    "cache_analysis_path_variants": ({}, "missing_parameter"),
    "redirects": ({"url": "https://app.example.com/", "status": 302}, "missing_parameter"),
    "redirects_chain": ({"hops": "{not json"}, "invalid_input"),
    "redirects_param_candidates": ({"urls": []}, "invalid_input"),
    "redirects_parse_location": ({"url": "https://app.example.com/"}, "missing_parameter"),
    "error_leak": ({}, "missing_parameter"),
    "error_leak_summary": ({"body": "x", "status": 700}, "invalid_input"),
    "secrets": ({}, "missing_parameter"),
    "pii_scan": ({"text": "x", "max_matches_per_type": -1}, "invalid_input"),
    "pii_scan_signals": ({"text": "x", "salt": ""}, "invalid_input"),
    "pii_scan_impact": ({}, "missing_parameter"),
    "jwt_inspect": ({}, "missing_parameter"),
    "jwt_inspect_decode": ({"token": "not-a-token"}, "invalid_input"),
    "jwt_inspect_find": ({}, "missing_parameter"),
    "jwt_inspect_check_secret": ({"token": JWT}, "missing_parameter"),
    "oauth_oidc_authorization_request": ({}, "missing_parameter"),
    "oauth_oidc_callback": ({"url": ""}, "invalid_input"),
    "oauth_oidc_token_response": ({"response": 5}, "invalid_input"),
    "oauth_oidc_discovery": ({"metadata": [1, 2]}, "invalid_input"),
    "saml_inspect": ({"message": "!!! not base64 !!!"}, "invalid_input"),
    "saml_inspect_parse": ({"message": SAML_B64, "binding": "soap"}, "invalid_input"),
    "saml_inspect_extract": ({}, "missing_parameter"),
    "x509_inspect": ({"pem": "no certificate here"}, "invalid_input"),
    "x509_inspect_parse": ({"pem": "no certificate here"}, "invalid_input"),
    "x509_inspect_hostnames": ({}, "missing_parameter"),
    "x509_inspect_chain": ({"pem": FAKE_KEY_BLOCK}, "invalid_input"),
    "rate_limit_parse_headers": ({"headers": [["only-one"]]}, "invalid_input"),
    "rate_limit": ({"observations": "nope"}, "invalid_input"),
    "rate_limit_report": ({"observations": []}, "invalid_input"),
    "rate_limit_pacing_plan": ({"observations": rate_series(3), "program_max_rps": -1}, "invalid_input"),
}


def test_invalid_table_covers_every_operation():
    assert {f"{GROUP}.{name}" for name in INVALID} == set(OP_IDS)


@pytest.mark.parametrize("name", sorted(INVALID))
def test_missing_or_invalid_parameter_gives_an_error_envelope(name):
    params, code = INVALID[name]
    error = err(name, params)
    assert error["code"] == code
    assert error["message"] and len(error["message"]) <= 301


# --------------------------------------------------------------------------- pipeline

EXCHANGE = {
    "url": "https://app.example.com/account?id=7",
    "status": 500,
    "request_headers": {"Cookie": f"sessionid={SESSION}", "Origin": "https://other.example.net"},
    "response_headers": {
        "Content-Type": "text/html; charset=utf-8",
        "Set-Cookie": f"sessionid={SESSION}; Path=/",
        "Access-Control-Allow-Origin": "https://other.example.net",
        "Access-Control-Allow-Credentials": "true",
    },
    "body": ERROR_BODY,
}


def test_pipeline_runs_several_analyzers_and_sorts_by_priority():
    result = ok("pipeline", EXCHANGE)
    found = kinds(result["signals"])
    assert "cors.origin-reflected-with-credentials" in found
    assert "cookies.secure-missing" in found
    assert any(kind.startswith("error_leak.") for kind in found)
    assert result["signals"][0]["severity"] == "high"
    assert result["summary"]["analyzers"]["failed"] == []
    assert result["exchanges"] == 1


def test_pipeline_only_filter_and_max_signals():
    result = ok("pipeline", dict(EXCHANGE, only=["cookies"], max_signals=2))
    assert {signal["analyzer"] for signal in result["signals"]} == {"cookies"}
    assert len(result["signals"]) <= 2
    result = ok("pipeline", dict(EXCHANGE, skip="cookies\ncors", only=["no_such_analyzer"]))
    assert result["unknown_filters"] == ["no_such_analyzer"]


def test_pipeline_rejects_out_of_range_arguments():
    assert err("pipeline", dict(EXCHANGE, max_signals=0))["code"] == "invalid_input"
    assert err("pipeline", dict(EXCHANGE, max_signals=10**6))["code"] == "invalid_input"
    assert err("pipeline", dict(EXCHANGE, status=42))["code"] == "invalid_input"
    assert err("pipeline", dict(EXCHANGE, captured_at=-5))["code"] == "invalid_input"
    assert err("pipeline", dict(EXCHANGE, only=["a"] * 100))["code"] == "too_large"


def test_pipeline_captured_at_falls_back_to_the_context_clock():
    headers = {"Set-Cookie": "sessionid=" + SESSION
               + "; Secure; HttpOnly; SameSite=Lax; Expires=Wed, 01 Jan 2031 00:00:00 GMT"}
    params = {"url": "https://app.example.com/", "response_headers": headers, "only": ["cookies"]}
    without_clock = kinds(ok("pipeline", params)["signals"])
    with_clock = kinds(ok("pipeline", params, context=OpContext(now=1700000000.0))["signals"])
    explicit = kinds(ok("pipeline", dict(params, captured_at=1700000000))["signals"])
    assert with_clock == explicit
    assert with_clock - without_clock


def test_pipeline_summary_is_short_text():
    text = ok("pipeline_summary", dict(EXCHANGE, max_lines=2))
    assert text.startswith("Passive pipeline:")
    assert "review priorities, not verdicts" in text
    assert text.count("\n  [") == 2


@pytest.mark.parametrize("params,kind", [
    ({"content_type": "application/json", "body": "{}"}, "json"),
    ({"body": "<!doctype html><html><body>hi</body></html>"}, "html"),
    ({"url": "https://app.example.com/static/app.js"}, "javascript"),
    ({"content_type": "image/png", "body": "x"}, "binary"),
])
def test_pipeline_classify_body(params, kind):
    assert ok("pipeline_classify_body", params)["kind"] == kind


def test_pipeline_analyzers_lists_the_registry():
    result = ok("pipeline_analyzers", {})
    ids = [item["id"] for item in result["analyzers"]]
    assert result["count"] == len(ids) >= 10
    assert {"security_headers", "csp", "cookies", "cors"} <= set(ids)
    assert result["unavailable"] == {}


# --------------------------------------------------------------------------- security_headers

def test_security_headers_reports_weak_and_missing_headers():
    found = kinds(ok("security_headers", {"headers": HTML_HEADERS, "url": "https://www.example.com/"}))
    assert {"security_headers.hsts.short-max-age", "security_headers.csp.missing",
            "security_headers.disclosure.server-version"} <= found


def test_security_headers_accepts_raw_header_text_and_empty_input():
    raw = "Content-Type: text/html\r\nX-Frame-Options: ALLOWALL\r\n"
    assert "security_headers.xfo.invalid" in kinds(ok("security_headers", {"headers": raw}))
    assert kinds(ok("security_headers", {"headers": {}})) == {"security_headers.no-headers"}


def test_security_headers_grade_moves_with_the_headers():
    weak = ok("security_headers_grade", {"headers": HTML_HEADERS, "url": "https://www.example.com/"})
    strong_headers = {
        "Content-Type": "text/html",
        "Strict-Transport-Security": "max-age=63072000; includeSubDomains; preload",
        "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
        "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer",
        "Permissions-Policy": "camera=(), geolocation=()",
        "Cross-Origin-Opener-Policy": "same-origin", "Cross-Origin-Embedder-Policy": "require-corp",
        "Cross-Origin-Resource-Policy": "same-origin",
    }
    strong = ok("security_headers_grade", {"headers": strong_headers, "url": "https://www.example.com/"})
    assert weak["score"] < strong["score"]
    assert weak["grade"] != "A" and strong["grade"] == "A"
    assert "not a vulnerability assessment" in weak["note"]


def test_security_headers_parse_each_header():
    hsts = ok("security_headers_parse", {"header": "strict-transport-security",
                                         "value": "max-age=600; includeSubDomains"})["parsed"]
    assert hsts["max_age"] == 600 and hsts["include_subdomains"] is True and hsts["preload"] is False
    policy = ok("security_headers_parse", {"header": "permissions-policy",
                                           "value": "camera=*, geolocation=(self)"})["parsed"]
    assert policy["features"] == {"camera": ["*"], "geolocation": ["self"]}
    referrer = ok("security_headers_parse", {"header": "referrer-policy",
                                             "value": "no-referrer, bogus-token, unsafe-url"})["parsed"]
    assert referrer["effective"] == "unsafe-url" and referrer["unrecognised"] == ["bogus-token"]


# --------------------------------------------------------------------------- csp

def test_csp_flags_unsafe_inline_in_a_bare_policy():
    found = kinds(ok("csp", {"policy": "default-src 'self'; script-src 'self' 'unsafe-inline'"}))
    assert "csp.unsafe-inline" in found and "csp.missing-base-uri" in found


def test_csp_reads_headers_and_report_only():
    headers = [["Content-Security-Policy", "default-src *"],
               ["Content-Security-Policy-Report-Only", "script-src 'self'"]]
    found = kinds(ok("csp", {"headers": headers}))
    assert {"csp.wildcard-source", "csp.report-only"} <= found
    assert "csp.report-only" in kinds(ok("csp", {"policy": "default-src 'self'", "report_only": True}))
    assert kinds(ok("csp", {"headers": {"Content-Type": "text/html"}})) == {"csp.missing"}


def test_csp_cross_field_rules():
    both = {"policy": "default-src 'self'", "headers": {"Content-Security-Policy": "default-src *"}}
    assert err("csp", both)["code"] == "invalid_input"
    flagged = {"headers": {"Content-Security-Policy": "default-src *"}, "meta": True}
    assert "bare policy" in err("csp", flagged)["message"]


def test_csp_parse_splits_policies_and_redacts_nonces():
    nonce = "Zm9vYmFyYmF6cXV4MTIz"
    policy = f"default-src 'self'; script-src 'nonce-{nonce}', img-src *"
    result = ok("csp_parse", {"policy": policy})
    assert result["count"] == 2
    assert result["policies"][0]["directives"]["default-src"] == ["'self'"]
    assert result["policies"][1]["directives"] == {"img-src": ["*"]}
    assert nonce not in json.dumps(result)
    single = ok("csp_parse", {"policy": "default-src 'self', img-src *", "meta": True})
    assert single["count"] == 1 and single["policies"][0]["meta"] is True


# --------------------------------------------------------------------------- cookies

def test_cookies_reviews_set_cookie_values():
    values = [f"sessionid={SESSION}; Path=/; Domain=.example.com", "__Host-pref=1; Path=/"]
    result = ok("cookies", {"set_cookie": values, "url": "https://app.example.com/"})
    assert {"cookies.secure-missing", "cookies.httponly-missing", "cookies.prefix-violation"} <= kinds(result)
    assert result[0]["severity"] == "medium"


def test_cookies_reads_set_cookie_from_headers():
    raw = f"Content-Type: text/html\nSet-Cookie: sessionid={SESSION}; Path=/\nSet-Cookie: theme=dark\n"
    result = ok("cookies", {"headers": raw, "url": "https://app.example.com/"})
    assert "cookies.httponly-missing" in kinds(result)
    assert ok("cookies", {"headers": {"Content-Type": "text/html"}}) == []


def test_cookies_now_parameter_and_context_clock_enable_expires_checks():
    value = f"sessionid={SESSION}; Secure; HttpOnly; SameSite=Lax; Expires=Wed, 01 Jan 2031 00:00:00 GMT"
    params = {"set_cookie": [value], "url": "https://app.example.com/"}
    baseline = kinds(ok("cookies", params))
    with_param = kinds(ok("cookies", dict(params, now=1700000000)))
    with_context = kinds(ok("cookies", params, context=OpContext(now=1700000000.0)))
    assert with_param == with_context and with_param - baseline
    assert err("cookies", dict(params, now=1e30))["code"] == "invalid_input"


def test_cookies_parse_returns_attributes():
    result = ok("cookies_parse", {"value": f"Set-Cookie: sessionid={SESSION}; Path=/app; Secure; "
                                           "HttpOnly; SameSite=Strict; Max-Age=3600"})
    assert result["name"] == "sessionid" and result["path"] == "/app"
    assert result["secure"] is True and result["http_only"] is True
    assert result["same_site"] == "Strict" and result["max_age"] == 3600
    assert result["class"] == "session" and result["value_length"] == len(SESSION)


def test_cookies_parse_request_lists_names_and_classes():
    result = ok("cookies_parse_request", {"value": f"sessionid={SESSION}; _ga=GA1.2.3.4; lonely"})
    assert result["count"] == 3
    assert [item["name"] for item in result["cookies"]] == ["sessionid", "_ga", ""]
    assert result["cookies"][0]["class"] == "session" and result["cookies"][1]["class"] == "analytics"
    assert result["cookies"][0]["value_length"] == len(SESSION)


# --------------------------------------------------------------------------- cors

CORS_ONE = {
    "url": "https://api.example.com/v1/me?x=1",
    "request_origin": "https://attacker.example",
    "response_headers": {"Access-Control-Allow-Origin": "https://attacker.example",
                         "Access-Control-Allow-Credentials": "true"},
    "request_had_credentials": True,
}


def test_cors_single_exchange_reflection_with_credentials():
    result = ok("cors", CORS_ONE)
    assert result[0]["kind"] == "cors.origin-reflected-with-credentials"
    assert result[0]["severity"] == "high"
    assert "not_established" in result[0]["detail"]


def test_cors_several_observations_and_wildcard():
    observations = [
        dict(CORS_ONE),
        {"url": "https://api.example.com/v1/public", "request_origin": None, "status": 200,
         "response_headers": [["Access-Control-Allow-Origin", "*"]]},
    ]
    found = kinds(ok("cors", {"observations": observations}))
    assert "cors.origin-reflected-with-credentials" in found
    assert any("wildcard" in kind for kind in found)


@pytest.mark.parametrize("params", [
    {"observations": [dict(CORS_ONE)], "url": "https://api.example.com/"},
    {"observations": [{"url": "https://api.example.com/", "extra": 1}]},
    {"observations": [{"request_origin": "https://a.example"}]},
    {"observations": [{"url": "https://api.example.com/", "status": "200"}]},
    {"observations": [{"url": "https://api.example.com/", "response_headers": 7}]},
    {"observations": [5]},
    {"observations": []},
    {"url": "https://api.example.com/"},
    {"url": "javascript:alert(1)", "response_headers": {}},
])
def test_cors_rejects_malformed_input(params):
    assert err("cors", params)["code"] == "invalid_input"


def test_cors_plan_probes_describes_and_sends_nothing():
    result = ok("cors_plan_probes", {"url": "https://api.example.com/v1/me"})
    assert len(result) >= 4
    assert all(item["sent"] is False for item in result)
    assert {"baseline-same-origin", "null-origin"} <= {item["id"] for item in result}
    assert all(item["header"].startswith("Origin: ") for item in result)


# --------------------------------------------------------------------------- cache_analysis

CACHE_HEADERS = {"Cache-Control": "public, max-age=600", "Age": "30", "X-Cache": "HIT"}


def test_cache_analysis_flags_a_user_specific_cached_response():
    result = ok("cache_analysis", {
        "url": "https://app.example.com/account/profile", "status": 200, "headers": CACHE_HEADERS,
        "request_headers": {"Authorization": f"Bearer {BEARER}"}, "body_looks_personal": True})
    assert result[0]["kind"] == "cache.deception-candidate"
    assert result[0]["detail"]["observed"]["cache_state"] == "hit"


def test_cache_analysis_location_is_the_bare_url():
    result = ok("cache_analysis", {
        "url": "https://someone:pw@app.example.com/account/profile?view=full#top", "status": 200,
        "headers": CACHE_HEADERS, "body_looks_personal": True})
    assert result[0]["location"] == "https://app.example.com/account/profile"
    weird = ok("cache_analysis", {
        "url": "https://app.example.com/a//b@c/profile", "status": 200,
        "headers": CACHE_HEADERS, "body_looks_personal": True})
    assert weird[0]["location"] == "https://app.example.com/a//b@c/profile"


def test_cache_analysis_quiet_for_a_private_response():
    result = ok("cache_analysis", {
        "url": "https://app.example.com/account/profile", "status": 200,
        "headers": {"Cache-Control": "private, no-store"}, "body_looks_personal": True})
    assert "cache.deception-candidate" not in kinds(result)


def test_cache_analysis_state_reads_markers_and_storability():
    result = ok("cache_analysis_state", {"headers": CACHE_HEADERS, "status": 200})
    assert result["cache_state"]["state"] == "hit" and result["cache_state"]["age"] == 30
    assert result["cache_control"]["directives"] == {"public": True, "max-age": 600}
    assert result["shared_cache_may_store"] is True and result["reasons"]
    private = ok("cache_analysis_state", {"headers": "Cache-Control: no-store\n", "status": 200})
    assert private["shared_cache_may_store"] is False
    unknown = ok("cache_analysis_state", {"headers": CACHE_HEADERS})
    assert unknown["shared_cache_may_store"] is None and "status not given" in unknown["reasons"][0]


def test_cache_analysis_path_variants_are_text_for_manual_review():
    result = ok("cache_analysis_path_variants", {"url": "https://app.example.com/account/profile?x=1"})
    assert result["sent"] is False and result["count"] == len(result["variants"]) >= 3
    assert all(item.startswith("manual Repeater only:") for item in result["variants"])
    assert all("/account/profile" in item for item in result["variants"])


# --------------------------------------------------------------------------- redirects

def test_redirects_reports_a_reflected_target():
    result = ok("redirects", {
        "url": "https://app.example.com/login?next=https://other.example.net/x", "status": 302,
        "headers": {"Location": "https://other.example.net/x"}})
    assert result[0]["kind"] == "redirects.reflection-url"
    assert result[0]["detail"]["parameter"] == "next"
    assert "review candidate" in result[0]["title"]


def test_redirects_compares_request_body_parameters():
    result = ok("redirects", {
        "url": "https://app.example.com/login", "status": 303,
        "headers": {"Location": "https://other.example.net/landing"},
        "request_body": "user=a&return_to=https%3A%2F%2Fother.example.net%2Flanding"})
    reflected = [signal for signal in result if signal["kind"].startswith("redirects.reflection")]
    assert reflected and reflected[0]["detail"]["parameter"] == "return_to"
    assert ok("redirects", {"url": "https://app.example.com/", "status": 200, "headers": {}}) == []


def test_redirects_chain_summary():
    hops = [
        {"url": "http://example.com/", "status": 301, "headers": {"Location": "https://example.com/"}},
        {"url": "https://example.com/", "status": 302,
         "headers": [["Location", "https://www.example.com/home"]]},
        {"url": "https://www.example.com/home", "status": 200, "headers": "Content-Type: text/html\n"},
    ]
    result = ok("redirects_chain", {"hops": json.dumps(hops)})
    assert result["length"] == 3 and result["redirect_count"] == 2
    assert result["final_url"] == "https://www.example.com/home" and result["loop"] is False
    assert "redirects.chain-hsts-missing" in kinds(result["signals"])
    loop = [{"url": "https://a.example.com/x", "status": 302, "headers": {"Location": "/y"}},
            {"url": "https://a.example.com/y", "status": 302, "headers": {"Location": "/x"}},
            {"url": "https://a.example.com/x", "status": 302, "headers": {"Location": "/y"}}]
    assert ok("redirects_chain", {"hops": loop})["loop"] is True


@pytest.mark.parametrize("hops", [
    [{"url": "https://a.example.com/"}],
    [{"status": 200}],
    [{"url": "https://a.example.com/", "status": 200, "headers": [["a"]]}],
    [{"url": "https://a.example.com/", "status": 200, "path": "/etc/hosts"}],
    {"url": "gopher://a.example.com/", "status": 200},
    "5",
])
def test_redirects_chain_rejects_malformed_hops(hops):
    assert err("redirects_chain", {"hops": hops})["code"] == "invalid_input"


def test_redirects_param_candidates_are_ranked():
    result = ok("redirects_param_candidates", {"urls": [
        "https://app.example.com/login?next=/home&id=4",
        "https://app.example.com/out?url=https%3A%2F%2Fwww.example.org%2F",
        "not a url"]})
    assert result["count"] == 2
    assert [item["parameter"] for item in result["candidates"]] == ["url", "next"]
    assert result["candidates"][0]["score"] > result["candidates"][1]["score"]
    assert "manual_check" in result["candidates"][0]


def test_redirects_parse_location_resolves_like_a_browser():
    result = ok("redirects_parse_location", {"url": "https://app.example.com/a/b",
                                             "location": "//other.example.net\\@app.example.com/x"})
    assert result["kind"] == "scheme-relative" and result["host"] == "other.example.net"
    assert "backslash" in result["quirks"]
    relative = ok("redirects_parse_location", {"url": "https://app.example.com/a/b", "location": "c"})
    assert relative["kind"] == "path-relative" and relative["url"] == "https://app.example.com/a/c"


# --------------------------------------------------------------------------- error_leak

def test_error_leak_finds_traceback_and_database_error():
    result = ok("error_leak", {"body": ERROR_BODY, "status": 500, "content_type": "text/html"})
    assert {"error_leak.db.postgresql", "error_leak.python.traceback"} <= kinds(result)
    assert result[0]["severity"] == "medium"
    assert ok("error_leak", {"body": "<html><body>All good.</body></html>"}) == []


def test_error_leak_lowers_confidence_for_static_assets():
    page = ok("error_leak", {"body": ERROR_BODY, "url": "https://app.example.com/profile"})
    asset = ok("error_leak", {"body": ERROR_BODY, "url": "https://app.example.com/app.js?v=3"})
    assert page[0]["kind"] == asset[0]["kind"]
    assert asset[0]["confidence"] < page[0]["confidence"]


def test_error_leak_summary_rolls_up_categories():
    result = ok("error_leak_summary", {"body": ERROR_BODY, "status": 500})
    assert result["total"] >= 4 and result["highest_severity"] == "medium"
    assert {"PostgreSQL", "Python"} <= set(result["technologies"])
    assert result["review_candidates"] == ["database-error"]
    assert ok("error_leak_summary", {"body": "nothing to see"})["total"] == 0


# --------------------------------------------------------------------------- secrets

def test_secrets_reports_known_formats_with_a_fingerprint():
    text = f'const cfg = {{ awsKey: "{AWS_KEY_ID}", token: "{GITHUB_TOKEN}" }};'
    result = ok("secrets", {"text": text, "source": "https://app.example.com/static/app.js?v=1#x"})
    assert {"secrets.aws-access-key-id", "secrets.github-personal-access-token"} <= kinds(result)
    detail = result[0]["detail"]
    assert re.fullmatch(r"[0-9a-f]{12}", detail["fingerprint"])
    assert detail["source"] == "https://app.example.com/static/app.js"
    assert ok("secrets", {"text": "var apiKey = 'YOUR_API_KEY';"}) == []


# --------------------------------------------------------------------------- pii_scan

def pii_body(count=6):
    return json.dumps({"users": [{"id": i, "phone": "+1 415 555 01%02d" % i,
                                  "email": "person%d@corp-mail.org" % i} for i in range(count)]})


def test_pii_scan_reports_types_counts_and_bulk_exposure():
    result = ok("pii_scan", {"text": pii_body(), "source": "https://api.example.com/users?page=1",
                             "salt": "unit-salt"})
    assert result["source"] == "https://api.example.com/users" and result["mode"] == "json"
    counts = {item["type"]: item["count"] for item in result["types"]}
    assert counts == {"email": 6, "phone": 6}
    assert result["records_exposed"] == 6
    assert {item["array_path"] for item in result["bulk"]} == {"$.users"}


def test_pii_scan_salt_makes_fingerprints_repeatable():
    params = {"text": pii_body(), "salt": "unit-salt"}
    first, second = ok("pii_scan", params), ok("pii_scan", params)
    assert first == second
    other = ok("pii_scan", dict(params, salt="another-salt"))
    prints = lambda report: [match["fingerprint"] for match in report["matches"]]
    assert prints(first) != prints(other)
    assert prints(ok("pii_scan", {"text": pii_body()})) != prints(ok("pii_scan", {"text": pii_body()}))


def test_pii_scan_max_matches_per_type_bounds_the_detail():
    result = ok("pii_scan", {"text": pii_body(12), "salt": "unit-salt", "max_matches_per_type": 3})
    per_type = {}
    for match in result["matches"]:
        per_type[match["type"]] = per_type.get(match["type"], 0) + 1
    assert per_type == {"email": 3, "phone": 3}
    assert {item["type"]: item["count"] for item in result["types"]} == {"email": 12, "phone": 12}
    assert err("pii_scan", {"text": "x", "max_matches_per_type": 501})["code"] == "invalid_input"


def test_pii_scan_signals_one_per_type():
    result = ok("pii_scan_signals", {"text": pii_body(), "salt": "unit-salt"})
    assert {"pii.bulk-exposure", "pii.phone", "pii.email"} <= kinds(result)
    assert all(signal["analyzer"] == "pii_scan" for signal in result)
    assert ok("pii_scan_signals", {"text": "no personal data here"}) == []


def test_pii_scan_impact_is_a_masked_paragraph():
    text = ok("pii_scan_impact", {"text": pii_body(), "source": "https://api.example.com/users"})
    assert "6 phone numbers" in text and "https://api.example.com/users" in text
    assert "shown masked" in text


# --------------------------------------------------------------------------- jwt_inspect

def test_jwt_inspect_reports_review_signals():
    result = ok("jwt_inspect", {"token": JWT, "now": 1750000000})
    assert {"jwt.symmetric-alg", "jwt.authz-claim", "jwt.expired"} <= kinds(result)
    unsigned = ok("jwt_inspect", {"token": make_jwt(JWT_CLAIMS, alg="none"), "now": 1750000000})
    assert unsigned[0]["kind"] == "jwt.alg-none" and unsigned[0]["severity"] == "high"


def test_jwt_inspect_clock_comes_from_parameter_then_context():
    before_expiry = OpContext(now=1600000000.0)
    assert "jwt.expired" not in kinds(ok("jwt_inspect", {"token": JWT}, context=before_expiry))
    assert "jwt.expired" in kinds(ok("jwt_inspect", {"token": JWT, "now": 1750000000},
                                     context=before_expiry))
    assert err("jwt_inspect", {"token": JWT, "now": -1})["code"] == "invalid_input"


def test_jwt_inspect_undecodable_input_is_a_clean_result():
    result = ok("jwt_inspect", {"token": "garbage", "now": 1750000000})
    assert kinds(result) == {"jwt.undecodable"}


def test_jwt_inspect_decode_shows_claims_without_the_signature():
    result = ok("jwt_inspect_decode", {"token": JWT})
    assert result["alg"] == "HS256" and result["payload"] == JWT_CLAIMS
    assert result["signature_length"] == 32
    assert "segments" not in result


@pytest.mark.parametrize("token,needle", [
    ("a.b", "expected 3 segments"),
    ("a.b.c.d.e", "encrypted JWE"),
    ("!!!.???.###", "not a compact JWT"),
])
def test_jwt_inspect_decode_rejects_malformed_tokens(token, needle):
    error = err("jwt_inspect_decode", {"token": token})
    assert error["code"] == "invalid_input" and needle in error["message"]


def test_jwt_inspect_find_lists_tokens_once():
    other = make_jwt({"sub": "svc", "scope": "read"})
    text = f"Authorization: Bearer {JWT}\nX-Next: {other}\nagain {JWT}\nnot.a.token"
    result = ok("jwt_inspect_find", {"text": text})
    assert result["count"] == 2 and result["listed"] == 2
    assert result["tokens"][0]["alg"] == "HS256"
    assert result["tokens"][0]["claims"] == ["admin", "exp", "iss", "sub"]
    assert result["tokens"][1]["claims"] == ["scope", "sub"]
    assert ok("jwt_inspect_find", {"text": "nothing here"}) == {"count": 0, "listed": 0, "tokens": []}


def test_jwt_inspect_check_secret_match_and_miss():
    hit = ok("jwt_inspect_check_secret", {"token": JWT, "candidates": ["nope", "unit-hmac-key-7f3a"]})
    assert hit["matched"] is True and hit["candidate_index"] == 2 and hit["source"] == "candidates"
    assert hit["algorithm"] == "HS256" and hit["hmac_algorithm"] is True
    miss = ok("jwt_inspect_check_secret", {"token": JWT, "candidates": "nope\nstill-no"})
    assert miss["matched"] is False and miss["secret"] is None and miss["candidates_checked"] == 2
    unsigned = ok("jwt_inspect_check_secret", {"token": make_jwt(JWT_CLAIMS, alg="none"),
                                               "candidates": ["x"]})
    assert unsigned["matched"] is False and unsigned["hmac_algorithm"] is False


def test_jwt_inspect_check_secret_bounds_the_candidate_list():
    assert err("jwt_inspect_check_secret", {"token": JWT, "candidates": []})["code"] == "invalid_input"
    many = ["candidate-%d" % index for index in range(1001)]
    assert err("jwt_inspect_check_secret", {"token": JWT, "candidates": many})["code"] == "too_large"
    assert err("jwt_inspect_check_secret", {"token": "x.y", "candidates": ["a"]})["code"] == "invalid_input"


# --------------------------------------------------------------------------- oauth_oidc

AUTHZ_URL = ("https://idp.example.com/authorize?response_type=token&client_id=web-app"
             "&redirect_uri=http%3A%2F%2Fapp.example.com%2Fcb&scope=openid%20profile&state=abc")


def test_oauth_authorization_request_flags_implicit_flow():
    found = kinds(ok("oauth_oidc_authorization_request", {"url": AUTHZ_URL}))
    assert {"oauth.authz.implicit-flow", "oauth.authz.redirect-http", "oauth.authz.state-short"} <= found
    listed = kinds(ok("oauth_oidc_authorization_request", {
        "url": AUTHZ_URL, "known_redirects": ["https://app.example.com/other"], "public_client": True}))
    assert listed - found


def test_oauth_callback_state_mismatch_and_token_in_fragment():
    url = f"https://app.example.com/cb#access_token={BEARER}&token_type=bearer&state=abc"
    result = ok("oauth_oidc_callback", {"url": url, "sent_state": "zzz"})
    assert {"oauth.callback.state-mismatch", "oauth.callback.token-in-fragment"} <= kinds(result)
    matching = kinds(ok("oauth_oidc_callback", {"url": url, "sent_state": "abc"}))
    assert "oauth.callback.state-mismatch" not in matching


def test_oauth_token_response_reviews_body_and_cache_headers():
    response = {"access_token": BEARER, "token_type": "bearer", "expires_in": 999999999}
    result = ok("oauth_oidc_token_response", {"response": response,
                                              "headers": {"Cache-Control": "public"}})
    assert {"oauth.token.long-expires-in", "oauth.token.cache-no-store-missing"} <= kinds(result)
    as_text = ok("oauth_oidc_token_response", {"response": json.dumps(response)})
    assert "oauth.token.long-expires-in" in kinds(as_text)
    assert err("oauth_oidc_token_response", {"response": "{broken"})["code"] == "invalid_input"


def test_oauth_discovery_flags_weak_advertised_options():
    metadata = {
        "issuer": "https://idp.example.com",
        "authorization_endpoint": "http://idp.example.com/authorize",
        "token_endpoint": "https://idp.example.com/token",
        "response_types_supported": ["code", "token"],
        "id_token_signing_alg_values_supported": ["none", "RS256"],
        "code_challenge_methods_supported": ["plain"],
    }
    found = kinds(ok("oauth_oidc_discovery", {
        "metadata": metadata,
        "source_url": "https://login.example.com/.well-known/openid-configuration"}))
    assert {"oauth.discovery.alg-none", "oauth.discovery.pkce-no-s256",
            "oauth.discovery.plain-http-endpoint", "oauth.discovery.issuer-mismatch"} <= found
    assert err("oauth_oidc_discovery", {"metadata": metadata, "source_url": "file:///x"})["code"] \
        == "invalid_input"


# --------------------------------------------------------------------------- saml_inspect

def test_saml_inspect_reviews_an_unsigned_response():
    result = ok("saml_inspect", {"message": SAML_B64})
    assert "saml.response.unsigned" in kinds(result)
    assert "saml.conditions.expired" not in kinds(result)


def test_saml_inspect_clock_and_expectations():
    params = {"message": SAML_B64, "expected_audience": ["https://other.example.com"],
              "expected_destination": "https://sp.example.com/acs"}
    found = kinds(ok("saml_inspect", dict(params, now=YEAR_2030)))
    assert {"saml.audience.mismatch", "saml.conditions.expired"} <= found
    from_context = kinds(ok("saml_inspect", params, context=OpContext(now=float(YEAR_2030))))
    assert from_context == found


def test_saml_inspect_handles_metadata_and_bindings():
    found = kinds(ok("saml_inspect", {"message": SAML_METADATA, "binding": "xml"}))
    assert {"saml.metadata.http-endpoint", "saml.metadata.want-assertions-signed-false"} <= found
    assert err("saml_inspect", {"message": SAML_B64, "binding": "redirect"})["code"] == "invalid_input"


def test_saml_inspect_refuses_doctype_and_entities():
    hostile = '<!DOCTYPE x [<!ENTITY a "b">]><samlp:Response>&a;</samlp:Response>'
    for name in ("saml_inspect", "saml_inspect_parse"):
        error = err(name, {"message": hostile, "binding": "xml"})
        assert error["code"] == "invalid_input" and "DOCTYPE" in error["message"]


def test_saml_inspect_parse_returns_structure():
    result = ok("saml_inspect_parse", {"message": SAML_B64})
    assert result["message_type"] == "Response" and result["binding"] == "post"
    assert result["issuer"] == "https://idp.example.com" and result["signed"] is False
    assertion = result["assertions"][0]
    assert assertion["audiences"] == ["https://sp.example.com"]
    assert assertion["name_id_looks_like_email"] is True
    assert result["values_redacted"] is True


def test_saml_inspect_extract_finds_redirect_binding_parameters():
    compressor = zlib.compressobj(wbits=-15)
    deflated = compressor.compress(SAML_RESPONSE.encode()) + compressor.flush()
    value = urllib.parse.quote(base64.b64encode(deflated).decode(), safe="")
    relay = "relay-state-55aa91"
    result = ok("saml_inspect_extract", {
        "request": f"https://sp.example.com/acs?SAMLResponse={value}&RelayState={relay}"})
    assert result["count"] == 1
    message = result["messages"][0]
    assert message["message_type"] == "Response" and message["binding"] == "redirect"
    assert message["parameter"] == "SAMLResponse" and message["xml_chars"] == len(SAML_RESPONSE)
    assert "xml" not in message and relay not in json.dumps(result)
    assert ok("saml_inspect_extract", {"request": "https://sp.example.com/acs?x=1"}) \
        == {"count": 0, "messages": []}
    broken = ok("saml_inspect_extract", {"request": "SAMLRequest=%%%notbase64"})
    assert broken["count"] == 1 and broken["messages"][0]["error"]


# --------------------------------------------------------------------------- x509_inspect

def test_x509_inspect_hostname_mismatch_and_expiry_follow_the_clock():
    result = ok("x509_inspect", {"pem": LEAF_PEM, "hostname": "app.example.com", "now": MID_2026})
    assert result[0]["kind"] == "x509.hostname-mismatch"
    matching = kinds(ok("x509_inspect", {"pem": LEAF_PEM, "hostname": "www.example.com",
                                         "now": MID_2026}))
    assert "x509.hostname-mismatch" not in matching and "x509.expired" not in matching
    later = kinds(ok("x509_inspect", {"pem": LEAF_PEM}, context=OpContext(now=float(YEAR_2030))))
    assert "x509.expired" in later


def test_x509_inspect_accepts_unarmoured_base64():
    bare = "".join(LEAF_PEM.strip().splitlines()[1:-1])
    assert "x509.wildcard-san" in kinds(ok("x509_inspect", {"pem": bare, "now": MID_2026}))


def test_x509_inspect_parse_lists_fields_and_counts_key_blocks():
    result = ok("x509_inspect_parse", {"pem": LEAF_PEM + FAKE_KEY_BLOCK + CA_PEM})
    assert result["count"] == 2 and result["private_key_blocks"] == 1
    leaf, authority = result["certificates"]
    assert leaf["subject"] == "CN=www.example.com,O=Example Test"
    assert leaf["san_dns"] == ["www.example.com", "*.api.example.com", "staging.example.org"]
    assert leaf["not_after"] == "2027-01-01T00:00:00Z" and leaf["is_ca"] is False
    assert authority["is_ca"] is True and authority["self_issued"] is True
    assert result["signature_verified"] is False


def test_x509_inspect_hostnames_without_and_with_scope():
    plain = ok("x509_inspect_hostnames", {"pem": LEAF_PEM})
    assert plain["hosts"] == ["staging.example.org", "www.example.com"]
    assert plain["wildcards"] == ["*.api.example.com"] and plain["ips"] == ["192.0.2.10"]
    assert plain["scope_applied"] is False
    scope = Scope(include=["example.com", "*.example.com"], exclude=[], ports=[443])
    scoped = ok("x509_inspect_hostnames", {"pem": LEAF_PEM}, context=OpContext(scope=scope))
    assert scoped["scope_applied"] is True and scoped["hosts"] == ["www.example.com"]
    assert scoped["out_of_scope"] == ["192.0.2.10", "staging.example.org"]
    assert scope.include == ["example.com", "*.example.com"] and scope.exclude == []


def test_x509_inspect_hostnames_never_ignores_an_unusable_scope():
    out = run("x509_inspect_hostnames", {"pem": LEAF_PEM}, context=OpContext(scope=object()))
    assert out["ok"] is False and out["error"]["code"] == "operation_failed"


def test_x509_inspect_chain_orders_leaf_to_root():
    result = ok("x509_inspect_chain", {"pem": CA_PEM + LEAF_PEM})
    assert result["count"] == 2 and result["signature_verified"] is False
    assert [item["role"] for item in result["chain"]] == ["leaf", "root"]
    assert result["chain"][0]["issuer_in_bundle"] is True
    assert result["chain"][0]["linked_by"] == "name+key-id"


# --------------------------------------------------------------------------- rate_limit

def test_rate_limit_parse_headers_reads_the_budget():
    result = ok("rate_limit_parse_headers", {"headers": {
        "RateLimit-Limit": "100", "RateLimit-Remaining": "3", "RateLimit-Reset": "30",
        "Retry-After": "20"}})
    assert result["present"] is True and result["limit"] == 100 and result["remaining"] == 3
    assert result["reset_seconds"] == 30 and result["retry_after_seconds"] == 20
    assert ok("rate_limit_parse_headers", {"headers": "Content-Type: text/html"})["present"] is False


def test_rate_limit_parse_headers_uses_the_clock_for_absolute_resets():
    headers = {"X-RateLimit-Limit": "60", "X-RateLimit-Remaining": "10",
               "X-RateLimit-Reset": "1700000090"}
    assert ok("rate_limit_parse_headers", {"headers": headers})["reset_seconds"] is None
    assert ok("rate_limit_parse_headers", {"headers": headers, "now": 1700000000})["reset_seconds"] == 90
    from_context = ok("rate_limit_parse_headers", {"headers": headers},
                      context=OpContext(now=1700000030.0))
    assert from_context["reset_seconds"] == 60


def test_rate_limit_signals_note_throttling():
    result = ok("rate_limit", {"observations": rate_series()})
    assert {"rate_limit.throttled", "rate_limit.inventory"} <= kinds(result)
    assert all(signal["severity"] in ("info", "low") for signal in result)
    assert err("rate_limit", {"observations": rate_series(3), "min_auth_responses": 0})["code"] \
        == "invalid_input"


def test_rate_limit_report_per_host_and_family():
    result = ok("rate_limit_report", {"observations": json.dumps(rate_series())})
    assert result["accepted"] == 28 and result["skipped"] == 0
    family = result["hosts"][0]["families"][0]
    assert result["hosts"][0]["host"] == "api.example.com" and family["family"] == "/v1/login"
    assert family["limit"] == 25 and family["throttled_responses"] == 3
    assert family["first_429_after_requests"] == 25 and family["auth_related"] is True
    skipped = ok("rate_limit_report", {"observations": [{"ts": "bad", "url": "nope"}]})
    assert skipped["accepted"] == 0 and skipped["skipped"] == 1


def test_rate_limit_pacing_plan_pauses_and_never_exceeds_the_programme_rate():
    plan = ok("rate_limit_pacing_plan", {"observations": rate_series(), "program_max_rps": 5,
                                         "current_rps": 2, "now": 1700000030})
    assert plan["paused_hosts"] == ["api.example.com"] and plan["recommended_rps"] == 0.0
    host = plan["hosts"][0]
    assert host["action"] == "pause" and host["pause_seconds"] > 0
    assert host["resume_rps"] <= 2
    calm = ok("rate_limit_pacing_plan", {"observations": rate_series(5), "program_max_rps": 0.2,
                                         "now": 1700000030})
    assert calm["paused_hosts"] == [] and 0 < calm["recommended_rps"] <= 0.2


@pytest.mark.parametrize("observations", [
    [{"ts": 1, "url": "https://api.example.com/", "cookie": "x"}],
    [{"ts": 1, "url": 5}],
    [{"ts": 1, "url": "https://api.example.com/", "headers": 5}],
    ["https://api.example.com/"],
    7,
])
def test_rate_limit_rejects_malformed_observations(observations):
    for name in ("rate_limit", "rate_limit_report", "rate_limit_pacing_plan"):
        assert err(name, {"observations": observations})["code"] == "invalid_input"


# --------------------------------------------------------------------------- redaction

REDACTION = [
    ("pipeline", EXCHANGE, [SESSION, DB_PASSWORD]),
    ("pipeline_summary", EXCHANGE, [SESSION, DB_PASSWORD]),
    ("cookies", {"set_cookie": [f"sessionid={SESSION}; Path=/"], "url": "https://app.example.com/"},
     [SESSION]),
    ("cookies_parse", {"value": f"sessionid={SESSION}; Path=/"}, [SESSION]),
    ("cookies_parse_request", {"value": f"sessionid={SESSION}; auth_token={BEARER}"}, [SESSION, BEARER]),
    ("cache_analysis", {"url": "https://app.example.com/account", "status": 200,
                        "headers": {"Cache-Control": "public, max-age=60",
                                    "Set-Cookie": f"sessionid={SESSION}"},
                        "request_headers": {"Authorization": f"Bearer {BEARER}",
                                            "Cookie": f"sessionid={SESSION}"},
                        "set_cookie": True}, [SESSION, BEARER]),
    ("cache_analysis", {"url": f"https://user:{DB_PASSWORD}@app.example.com/account?access_token={BEARER}",
                        "status": 200, "headers": {"Cache-Control": "public, max-age=60", "X-Cache": "HIT"},
                        "body_looks_personal": True}, [BEARER, DB_PASSWORD]),
    ("redirects", {"url": f"https://app.example.com/login?next=/home&access_token={BEARER}",
                   "status": 302,
                   "headers": {"Location": f"https://other.example.net/x?access_token={BEARER}"}},
     [BEARER]),
    ("redirects_param_candidates",
     {"urls": [f"https://app.example.com/out?url=https%3A%2F%2Fwww.example.org%2F&access_token={BEARER}"]},
     [BEARER]),
    ("redirects_parse_location", {"url": "https://app.example.com/",
                                  "location": f"https://other.example.net/cb?session_id={SESSION}"},
     [SESSION]),
    ("redirects_chain", {"hops": [
        {"url": f"https://app.example.com/go?access_token={BEARER}", "status": 302,
         "headers": {"Location": f"https://other.example.net/in?access_token={BEARER}"}},
        {"url": f"https://other.example.net/in?access_token={BEARER}", "status": 200, "headers": {}}]},
     [BEARER]),
    ("error_leak", {"body": ERROR_BODY, "url": f"https://app.example.com/x?api_key={BEARER}"},
     [DB_PASSWORD, BEARER]),
    ("secrets", {"text": f'var a = "{AWS_KEY_ID}"; var b = "{GITHUB_TOKEN}";',
                 "source": f"https://user:{DB_PASSWORD}@app.example.com/app.js?token={BEARER}"},
     [AWS_KEY_ID, GITHUB_TOKEN, DB_PASSWORD, BEARER]),
    ("pii_scan", {"text": json.dumps({"users": [{"email": "jane.roe@corp-mail.org",
                                                 "phone": "+1 415 555 0142",
                                                 "password": DB_PASSWORD}]}),
                  "salt": "unit-salt-value"},
     ["jane.roe@corp-mail.org", "555 0142", "4155550142", DB_PASSWORD, "unit-salt-value"]),
    ("pii_scan_signals", {"text": "contact jane.roe@corp-mail.org or +1 415 555 0142"},
     ["jane.roe@corp-mail.org", "555 0142"]),
    ("pii_scan_impact", {"text": "contact jane.roe@corp-mail.org or +1 415 555 0142"},
     ["jane.roe@corp-mail.org", "555 0142"]),
    ("jwt_inspect", {"token": JWT, "now": 1750000000}, [JWT, JWT_SIGNATURE]),
    ("jwt_inspect_decode", {"token": JWT}, [JWT, JWT_SIGNATURE]),
    ("jwt_inspect_find", {"text": f"Authorization: Bearer {JWT}"}, [JWT, JWT_SIGNATURE]),
    ("jwt_inspect_check_secret", {"token": JWT, "candidates": ["nope", "unit-hmac-key-7f3a"]},
     [JWT, JWT_SIGNATURE, "unit-hmac-key-7f3a"]),
    ("oauth_oidc_authorization_request",
     {"url": AUTHZ_URL.replace("state=abc", "state=st4te-9f8e7d6c5b4a39281706")},
     ["st4te-9f8e7d6c5b4a39281706"]),
    ("oauth_oidc_callback",
     {"url": f"https://app.example.com/cb?code={SESSION}#access_token={BEARER}&state=abc",
      "sent_state": "sent-state-0a1b2c3d4e5f"}, [BEARER, SESSION, "sent-state-0a1b2c3d4e5f"]),
    ("oauth_oidc_token_response",
     {"response": {"access_token": BEARER, "refresh_token": "r3fresh" + SESSION,
                   "token_type": "bearer"}}, [BEARER, "r3fresh" + SESSION]),
    ("saml_inspect", {"message": SAML_B64, "now": YEAR_2030}, [NAME_ID, "admin-group-7781"]),
    ("saml_inspect_parse", {"message": SAML_B64}, [NAME_ID, "admin-group-7781"]),
    ("saml_inspect_extract", {"request": "SAMLResponse=" + urllib.parse.quote(SAML_B64, safe="")},
     [NAME_ID, "admin-group-7781", SAML_B64]),
    ("x509_inspect_parse", {"pem": LEAF_PEM + FAKE_KEY_BLOCK}, [KEY_BODY]),
    ("x509_inspect", {"pem": FAKE_KEY_BLOCK + LEAF_PEM, "now": MID_2026}, [KEY_BODY]),
    ("rate_limit_report", {"observations": [
        {"ts": 1700000000, "url": f"https://api.example.com/v1/items?api_key={BEARER}", "status": 200,
         "headers": {"X-RateLimit-Limit": "10", "Set-Cookie": f"sessionid={SESSION}"}}]},
     [BEARER, SESSION]),
]


@pytest.mark.parametrize("name,params,secrets", REDACTION, ids=[row[0] for row in REDACTION])
def test_secrets_never_reach_the_output(name, params, secrets):
    out = run(name, params)
    assert out["ok"] is True, out
    assert out["result"]
    encoded = json.dumps(out)
    for secret in secrets:
        assert secret not in encoded


def test_error_messages_do_not_echo_the_token():
    token = "eyJ" + "x" * 40 + ".!!bad!!." + "s" * 30
    for name in ("jwt_inspect_decode", "jwt_inspect_check_secret"):
        out = run(name, {"token": token, "candidates": ["a"]} if name.endswith("secret")
                  else {"token": token})
        assert out["ok"] is False and token not in json.dumps(out)


# --------------------------------------------------------------------------- hostile input

CONTROL = "".join(chr(code) for code in range(0, 32)) + "\x7f\u202e\ufeff"

HOSTILE = [
    ("pipeline", {"url": "https://app.example.com/", "body": "<html>" + "x'\"<>\x00\n" * 30_000,
                  "response_headers": [["X-" + CONTROL, CONTROL]] * 50}),
    ("pipeline", {"url": "https://app.example.com/\x00\r\nHost: evil"}),
    ("pipeline_classify_body", {"body": CONTROL * 2000, "content_type": CONTROL}),
    ("security_headers", {"headers": "Permissions-Policy: " + "a=(" * 4000}),
    ("security_headers", {"headers": [[CONTROL, CONTROL]] * 500, "url": "https://a.example.com/"}),
    ("security_headers_parse", {"header": "permissions-policy", "value": "a=(" * 5000}),
    ("security_headers_parse", {"header": "referrer-policy", "value": CONTROL * 100}),
    ("csp", {"policy": "script-src " + "https://a.example.com " * 2500}),
    ("csp", {"policy": CONTROL * 500 + ";;;,,,'" * 500}),
    ("csp_parse", {"policy": "; ".join("d%d-src *" % i for i in range(3000))}),
    ("cookies", {"set_cookie": ["a=" + "b" * 20_000 + ";" * 500] * 100}),
    ("cookies", {"set_cookie": [CONTROL, "=", ";;;;", "\ud800"]}),
    ("cookies_parse", {"value": "=" * 16_000}),
    ("cookies_parse_request", {"value": (CONTROL + "=" + CONTROL + "; ") * 2000}),
    ("cors", {"url": "https://api.example.com/", "request_origin": CONTROL,
              "response_headers": {"Access-Control-Allow-Origin": CONTROL * 300}}),
    ("cors", {"observations": [{"url": "https://api.example.com/%d" % i, "request_origin": "null",
                                "response_headers": {"Access-Control-Allow-Origin": "null"}}
                               for i in range(1500)]}),
    ("cors_plan_probes", {"url": "https://" + "a." * 2000 + "example.com/"}),
    ("cache_analysis", {"url": "https://app.example.com/", "status": 200,
                        "headers": {"Cache-Control": ',"' * 5000, "Age": "9" * 500}}),
    ("cache_analysis_state", {"headers": [["Cache-Control", "max-age=" + "9" * 4000]] * 200,
                              "status": 200}),
    ("cache_analysis_path_variants", {"url": "https://app.example.com/" + "a/" * 3000}),
    ("redirects", {"url": "https://a.example.com/?" + "next=//x&" * 800, "status": 302,
                   "headers": {"Location": "/\\/\\" * 2000}, "body": "<meta http-equiv=refresh " * 5000}),
    ("redirects_chain", {"hops": [{"url": "https://a.example.com/%d" % i, "status": 302,
                                   "headers": {"Location": "/%d" % (i + 1)}} for i in range(200)]}),
    ("redirects_param_candidates", {"urls": ["https://a.example.com/?" + "u=//x&" * 200] * 300}),
    ("redirects_parse_location", {"url": "https://a.example.com/", "location": "\\" * 8000}),
    ("error_leak", {"body": "Traceback (most recent call last):\n" * 20_000}),
    ("error_leak_summary", {"body": "ORA-00933: " * 20_000 + CONTROL}),
    ("secrets", {"text": ('api_key="' + "Zq9" * 12 + '"\n') * 10_000}),
    ("pii_scan", {"text": "[" * 100_000}),
    ("pii_scan_signals", {"text": "4111 1111 1111 1111 " * 20_000}),
    ("pii_scan_impact", {"text": CONTROL * 5000}),
    ("jwt_inspect", {"token": "eyJ" + "a" * 100_000 + ".b.c"}),
    ("jwt_inspect_decode", {"token": CONTROL}),
    ("jwt_inspect_find", {"text": "eyJ" + "a.b.c." * 50_000}),
    ("jwt_inspect_check_secret", {"token": "a.b.c", "candidates": [CONTROL] * 1000}),
    ("oauth_oidc_authorization_request", {"url": "https://idp.example.com/a?" + "state=a&" * 8000}),
    ("oauth_oidc_callback", {"url": "#" + "access_token=%00&" * 4000}),
    ("oauth_oidc_token_response", {"response": {"access_token": [CONTROL] * 1000, "x": {"y": None}}}),
    ("oauth_oidc_discovery", {"metadata": {("k%d" % i): [CONTROL] * 20 for i in range(1000)}}),
    ("saml_inspect", {"message": "<a>" * 50_000}),
    ("saml_inspect_parse", {"message": "A" * 500_000}),
    ("saml_inspect_extract", {"request": "SAMLRequest=" + "%41" * 100_000 + "&" + "x=1&" * 5000}),
    ("x509_inspect", {"pem": "-----BEGIN CERTIFICATE-----\n" + "A" * 300_000
                             + "\n-----END CERTIFICATE-----"}),
    ("x509_inspect_parse", {"pem": "-----BEGIN CERTIFICATE-----\n" * 5000}),
    ("x509_inspect_hostnames", {"pem": LEAF_PEM.replace("MIIB", "MIIC", 1)}),
    ("x509_inspect_chain", {"pem": CONTROL * 1000}),
    ("rate_limit_parse_headers", {"headers": {"RateLimit": "limit=" + "9" * 900,
                                              "Retry-After": CONTROL, "X-RateLimit-Reset": "1e999"}}),
    ("rate_limit", {"observations": [{"ts": i, "url": "https://api.example.com/x/%d" % i,
                                      "status": 200, "headers": {"X-RateLimit-Remaining": "9" * 500}}
                                     for i in range(3000)]}),
    ("rate_limit_report", {"observations": [{"ts": [1], "url": CONTROL, "method": {}, "status": "x"}]}),
    ("rate_limit_pacing_plan", {"observations": [{"ts": 1e300, "url": "https://a.example.com/",
                                                  "status": 429, "headers": {"Retry-After": "1e9"}}]}),
]


@pytest.mark.parametrize("name,params", HOSTILE,
                         ids=["%s-%d" % (row[0], index) for index, row in enumerate(HOSTILE)])
def test_hostile_input_gives_a_bounded_envelope(name, params):
    started = time.perf_counter()
    out = toolkit.run_operation(f"{GROUP}.{name}", params)
    elapsed = time.perf_counter() - started
    assert out["operation"] == f"{GROUP}.{name}"
    if out["ok"]:
        assert len(json.dumps(out["result"])) <= toolkit.MAX_OUTPUT_CHARS
    else:
        assert out["error"]["code"] in ("invalid_input", "too_large")
        assert len(out["error"]["message"]) <= 301
    assert elapsed < 2.0


WITH_TEXT_PARAM = [op.id for op in OPS if any(param.type in TEXT_TYPES for param in op.params)]


@pytest.mark.parametrize("op_id", WITH_TEXT_PARAM)
def test_oversized_text_parameter_is_refused(op_id):
    op = BY_ID[op_id]
    target = next(param for param in op.params if param.type in TEXT_TYPES)
    params = dict(op.example)
    params[target.name] = "A" * (target.max_chars + 1)
    out = toolkit.run_operation(op_id, params)
    assert out["ok"] is False and out["error"]["code"] == "too_large"


def test_too_many_header_pairs_is_refused():
    pairs = [["X-N", str(index)] for index in range(2001)]
    assert err("security_headers", {"headers": pairs})["code"] == "too_large"
    assert err("pipeline", {"url": "https://a.example.com/", "response_headers": pairs})["code"] \
        == "too_large"
    assert err("cors", {"observations": [{"url": "https://a.example.com/"}] * 2001})["code"] == "too_large"


def test_operations_do_not_change_their_parameters():
    for op in OPS:
        params = json.loads(json.dumps(dict(op.example)))
        before = json.dumps(params, sort_keys=True)
        assert toolkit.run_operation(op.id, params)["ok"] is True
        assert json.dumps(params, sort_keys=True) == before, op.id
