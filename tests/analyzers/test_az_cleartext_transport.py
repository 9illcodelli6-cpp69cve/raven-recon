"""Cleartext-transport review surface: http-scheme requests, credentials and
sensitive-looking data carried in the clear, HTTP Basic auth (flagged regardless
of scheme), redaction, caps and neutrality.

Every signal is a REVIEW PRIORITY, never a verdict: these tests check that the
analyzer flags the researcher's OWN captured requests (a plain http scheme, a
credential header / field over http, a PII- or token-shaped value over http, a
Basic-auth header) WITHOUT inventing any string, that https requests stay quiet
unless they use Basic auth, that no credential value or Basic-auth blob is ever
decoded or printed, that it bounds hostile input, and that wording stays neutral.
"""
import ast
import json
import time

import pytest

from raven.analyzers import cleartext_transport
from raven.analyzers.base import Signal, sort_signals
from raven.analyzers.cleartext_transport import (
    ANALYZER,
    KINDS,
    MAX_REQUESTS,
    MAX_SIGNALS,
    MIN_TOKEN_CHARS,
    CapturedRequest,
    analyze_cleartext_transport,
)

analyze = analyze_cleartext_transport
HTTP = "http://app.example.com"
HTTPS = "https://app.example.com"

# Fake secrets assembled from pieces so no credential-shaped literal exists here.
SECRET = "S3cr" + "etSessionValue" + "9" * 10
TOKEN = "QUERYTOKEN" + "1234567890" + "abcd"
FAKE_JWT = "ey" + "J" + "a" * 20 + "." + "b" * 24 + "." + "c" * 24
FAKE_KEY = "sk_" + "live_" + "a" * 24
# A base64-looking Basic-auth blob (never a real credential).
BASIC_BLOB = "QWxhZGRpbjpvcGVuc2VzYW1l" + "AAAA"


def req(url=None, **kw):
    return CapturedRequest(url=url, **kw)


def kinds(signals):
    return [s.kind for s in signals]


def by_kind(signals, kind):
    full = kind if kind.startswith(ANALYZER) else f"{ANALYZER}.{kind}"
    found = [s for s in signals if s.kind == full]
    assert found, f"{full} not in {kinds(signals)}"
    return found[0]


def dump(signals):
    return json.dumps([s.to_dict() for s in signals], sort_keys=True)


def strings(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for key, item in value.items():
            yield from strings(key)
            yield from strings(item)
    elif isinstance(value, (list, tuple)):
        for item in value:
            yield from strings(item)


# ----------------------------------------------------------- plain http-request

def test_plain_http_request_is_info():
    sig = by_kind(analyze(req(f"{HTTP}/health")), "http-request")
    assert sig.severity == "info" and sig.confidence == pytest.approx(0.4)
    assert sig.detail["scheme"] == "http"
    assert sig.detail["carriers"] == [] and sig.detail["data_shapes"] == []


def test_https_request_without_basic_is_silent():
    assert analyze(req(f"{HTTPS}/health")) == []
    assert analyze(req(f"{HTTPS}/login", method="POST",
                       body={"password": SECRET},
                       content_type="application/json")) == []


@pytest.mark.parametrize("url", [
    "ftp://files.example.com/x", "//app.example.com/x", "/relative/path?q=1",
])
def test_non_http_schemes_are_not_treated_as_cleartext(url):
    assert all(not s.kind.endswith("http-request") for s in analyze(req(url)))


# ------------------------------------------------------ credentials-over-http

def test_authorization_header_over_http_is_high():
    sig = by_kind(analyze(req(f"{HTTP}/api", headers={"Authorization": "Bearer " + SECRET})),
                  "credentials-over-http")
    assert sig.severity == "high" and sig.confidence == pytest.approx(0.8)
    assert "Authorization header" in sig.detail["carriers"]
    assert SECRET not in dump([sig])


def test_cookie_header_over_http_is_credentials():
    sig = by_kind(analyze(req(f"{HTTP}/app", headers={"Cookie": "sid=" + SECRET})),
                  "credentials-over-http")
    assert "Cookie header" in sig.detail["carriers"]
    assert SECRET not in dump([sig])


@pytest.mark.parametrize("field", ["password", "api_key", "token", "client_secret",
                                   "sessionId", "authKey"])
def test_credential_named_field_over_http(field):
    sig = by_kind(analyze(req(f"{HTTP}/login?{field}=supersecretvalue")),
                  "credentials-over-http")
    carriers = " ".join(sig.detail["carriers"])
    assert field in carriers and "supersecretvalue" not in dump([sig])


@pytest.mark.parametrize("value", [FAKE_JWT, FAKE_KEY])
def test_credential_shaped_value_over_http(value):
    sig = by_kind(analyze(req(f"{HTTP}/cb?state={value}")), "credentials-over-http")
    assert value not in dump([sig])
    assert sig.detail["carriers"]


def test_url_userinfo_over_http_is_credentials_and_never_printed():
    url = f"http://admin:{SECRET}@app.example.com/panel"
    sig = by_kind(analyze(req(url)), "credentials-over-http")
    assert any("user-info" in c for c in sig.detail["carriers"])
    text = dump([sig])
    assert SECRET not in text and "admin:" not in text


def test_credential_field_in_json_body_over_http():
    body = {"user": "bob", "auth": {"password": SECRET}}
    sig = by_kind(analyze(req(f"{HTTP}/login", method="POST", body=body,
                              content_type="application/json")),
                  "credentials-over-http")
    assert any("password" in c for c in sig.detail["carriers"])
    assert SECRET not in dump([sig])


@pytest.mark.parametrize("header", ["X-Api-Key", "X-Auth-Token", "X-Csrf-Token"])
def test_sensitive_request_headers_over_http_are_credentials(header):
    sig = by_kind(analyze(req(f"{HTTP}/api", headers={header: SECRET})),
                  "credentials-over-http")
    assert sig.detail["carriers"]
    assert SECRET not in dump([sig])


# ----------------------------------------------------- sensitive-data-over-http

def test_email_over_http_without_auth_is_medium():
    sig = by_kind(analyze(req(f"{HTTP}/signup?email=person@example.org")),
                  "sensitive-data-over-http")
    assert sig.severity == "medium" and sig.confidence == pytest.approx(0.6)
    assert any("email-shaped" in s for s in sig.detail["data_shapes"])
    assert "person@example.org" not in dump([sig])


def test_token_shaped_value_over_http_is_sensitive():
    sig = by_kind(analyze(req(f"{HTTP}/track?ref={TOKEN}")), "sensitive-data-over-http")
    assert any("token-shaped" in s for s in sig.detail["data_shapes"])
    assert TOKEN not in dump([sig])


def test_payment_card_shaped_value_over_http():
    # A Luhn-valid test card number (widely published as a non-live test value).
    card = "4111111111111111"
    sig = by_kind(analyze(req(f"{HTTP}/pay", method="POST", body={"card": card},
                              content_type="application/json")),
                  "sensitive-data-over-http")
    assert any("payment-card-shaped" in s for s in sig.detail["data_shapes"])
    assert card not in dump([sig])


def test_sensitive_with_auth_header_becomes_credentials():
    # An email AND an Authorization header over http => credentials wins.
    signals = analyze(req(f"{HTTP}/me?email=person@example.org",
                          headers={"Authorization": "Bearer " + SECRET}))
    assert "cleartext_transport.credentials-over-http" in kinds(signals)
    assert "cleartext_transport.sensitive-data-over-http" not in kinds(signals)


def test_short_value_is_not_token_shaped():
    assert len("en") < MIN_TOKEN_CHARS
    signals = analyze(req(f"{HTTP}/x?lang=en&page=2"))
    assert kinds(signals) == ["cleartext_transport.http-request"]


# ------------------------------------------------------------------- basic-auth

def test_basic_auth_over_http_emits_both_basic_and_credentials():
    signals = analyze(req(f"{HTTP}/api",
                          headers={"Authorization": "Basic " + BASIC_BLOB}))
    assert "cleartext_transport.basic-auth" in kinds(signals)
    assert "cleartext_transport.credentials-over-http" in kinds(signals)
    assert BASIC_BLOB not in dump(signals)


def test_basic_auth_over_https_is_flagged_regardless_of_scheme():
    signals = analyze(req(f"{HTTPS}/api",
                          headers={"Authorization": "Basic " + BASIC_BLOB}))
    assert kinds(signals) == ["cleartext_transport.basic-auth"]
    sig = by_kind(signals, "basic-auth")
    assert sig.severity == "high"
    assert sig.detail["scheme"] == "https"
    assert BASIC_BLOB not in dump(signals)


def test_basic_auth_blob_is_never_decoded_or_printed():
    sig = by_kind(analyze(req(f"{HTTPS}/api",
                  headers={"Authorization": "Basic " + BASIC_BLOB})), "basic-auth")
    text = dump([sig])
    assert BASIC_BLOB not in text
    # "Aladdin:open sesame" decodes from the classic blob; it must never appear.
    assert "Aladdin" not in text and "open sesame" not in text


def test_basic_auth_outranks_plain_http_request():
    # On a plain http request with Basic auth, the basic-auth signal is high
    # while a bare http request would be info.
    signals = analyze(req(f"{HTTP}/api",
                          headers={"Authorization": "Basic " + BASIC_BLOB}))
    basic = by_kind(signals, "basic-auth")
    assert basic.rank > Signal(analyzer=ANALYZER, kind=f"{ANALYZER}.http-request",
                               title="x", severity="info").rank


def test_bearer_auth_is_not_basic():
    signals = analyze(req(f"{HTTP}/api", headers={"Authorization": "Bearer " + SECRET}))
    assert "cleartext_transport.basic-auth" not in kinds(signals)


# ----------------------------------------------------------- credential safety

def test_credential_request_headers_values_never_appear():
    signals = analyze(req(f"{HTTP}/go", headers={
        "Authorization": "Bearer " + SECRET, "Cookie": "sid=" + SECRET,
        "X-Api-Key": FAKE_KEY}))
    text = dump(signals)
    assert SECRET not in text and FAKE_KEY not in text


def test_evidence_is_clipped_and_single_line():
    sig = analyze(req(f"{HTTP}/go?password=" + "x" * 500))[0]
    assert len(sig.evidence) <= 160 and "\n" not in sig.evidence and "\r" not in sig.evidence


# ------------------------------------------------------- ordering / determinism

def _mixed():
    return [
        req(f"{HTTP}/a", headers={"Authorization": "Basic " + BASIC_BLOB}),  # basic + creds
        req(f"{HTTP}/b?email=person@example.org"),                          # sensitive
        req(f"{HTTP}/c/health"),                                            # info http
        req(f"{HTTPS}/d", headers={"Authorization": "Basic " + BASIC_BLOB}),  # basic only
        req(f"{HTTPS}/e/ok"),                                               # silent
    ]


def test_signals_sorted_by_review_priority_highest_first():
    signals = analyze(_mixed())
    assert signals == sort_signals(signals)
    assert [s.rank for s in signals] == sorted((s.rank for s in signals), reverse=True)
    assert signals[0].severity == "high"


def test_output_is_deterministic_and_order_independent():
    forward = dump(analyze(_mixed()))
    assert forward == dump(analyze(_mixed()))
    assert forward == dump(analyze(list(reversed(_mixed()))))


def test_identical_requests_are_deduplicated():
    once = analyze([req(f"{HTTP}/health")])
    many = analyze([req(f"{HTTP}/health")] * 5)
    assert kinds(once) == kinds(many) == ["cleartext_transport.http-request"]


def test_inputs_are_not_mutated():
    headers = {"Authorization": "Bearer " + SECRET}
    body = {"password": SECRET}
    snapshot = json.dumps([headers, body], sort_keys=True)
    analyze(req(f"{HTTP}/go", headers=headers, body=body,
                content_type="application/json"))
    assert json.dumps([headers, body], sort_keys=True) == snapshot


# ------------------------------------------------------------- input handling

def test_accepts_single_request_iterable_and_none():
    one = req(f"{HTTP}/health")
    assert kinds(analyze(one)) == kinds(analyze([one])) == kinds(analyze(iter((one,))))
    assert analyze(None) == [] and analyze([]) == []


@pytest.mark.parametrize("bad", ["http://x", b"raw", {"url": "x"}, 42, [object()], [None]])
def test_wrong_types_raise_type_error(bad):
    with pytest.raises(TypeError):
        analyze(bad)


def test_request_without_url_or_headers_is_empty():
    assert analyze(req()) == []
    assert analyze(req(url="")) == []


@pytest.mark.parametrize("url", [
    "not a url", "http://[::1", "http://" + "a" * 20000 + "/x",
    "http://app.example.com:8080/x", "HTTP://APP.EXAMPLE.COM/x",
])
def test_odd_urls_never_crash(url):
    signals = analyze(req(url))
    for sig in signals:
        assert isinstance(sig, Signal) and len(sig.location) <= 300
    json.loads(dump(signals))


def test_uppercase_scheme_is_treated_as_http():
    sig = by_kind(analyze(req("HTTP://app.example.com/x")), "http-request")
    assert sig.detail["scheme"] == "http"


def test_pasted_header_block_is_parsed():
    block = "Host: app.example.com\nAuthorization: Basic " + BASIC_BLOB
    sig = by_kind(analyze(req(f"{HTTP}/x", headers=block)), "basic-auth")
    assert BASIC_BLOB not in dump([sig])


def test_bytes_body_does_not_crash():
    signals = analyze(req(f"{HTTP}/x", method="POST", body=b"email=person@example.org",
                          content_type="application/x-www-form-urlencoded"))
    assert isinstance(signals, list)
    json.loads(dump(signals))


# ------------------------------------------------------------------- caps

def test_request_cap_is_reported():
    # Silent https requests so the count cap (not the signal cap) is what trips.
    many = [req(f"{HTTPS}/list{i}") for i in range(MAX_REQUESTS + 3)]
    signals = analyze(many)
    trunc = by_kind(signals, "input-truncated")
    assert trunc.detail["dropped_requests"] == 3


def test_signal_cap_bounds_output():
    many = [req(f"{HTTP}/go{i}", headers={"Authorization": "Bearer " + SECRET})
            for i in range(MAX_SIGNALS + 50)]
    signals = analyze(many)
    assert len(signals) <= MAX_SIGNALS + 1
    assert "cleartext_transport.input-truncated" in kinds(signals)


def test_huge_body_and_many_fields_do_not_blow_up():
    body = "&".join(f"f{i}=v{i}" for i in range(50_000))
    signals = analyze(req(f"{HTTP}/go", method="POST", body=body,
                          content_type="application/x-www-form-urlencoded"))
    assert isinstance(signals, list)
    assert all(isinstance(s, Signal) for s in signals)


def test_one_megabyte_of_hostile_input_is_quick():
    hostile = req("http://app.example.com/" + "p" * 500_000 + "?email=a@b.co",
                  headers=[(f"x-{i}", "v") for i in range(5_000)],
                  body="tok=" + ("x" * 300_000),
                  content_type="application/x-www-form-urlencoded")
    start = time.perf_counter()
    signals = analyze([hostile] + [req(f"{HTTP}/q{i}") for i in range(100)])
    assert time.perf_counter() - start < 2.0
    assert isinstance(signals, list) and len(dump(signals)) < 400_000


# ------------------------------------------------------------- hostile content

@pytest.mark.parametrize("value", [
    "a\x00b", "\u202eevil", "x" * 5000, "\u2028\u2029", "a@b", "4111 1111",
])
def test_hostile_values_never_crash_and_stay_printable(value):
    from urllib.parse import quote
    signals = analyze(req(f"{HTTP}/go?x=" + quote(value, safe="%")
                          + "&note=" + quote(value, safe="%")))
    for sig in signals:
        for text in strings(sig.to_dict()):
            assert text.isprintable() and len(text) <= 400, repr(text[:80])
    json.loads(dump(signals))


# ------------------------------------------------------------- neutral wording

def test_title_and_contract_are_neutral():
    sig = analyze(req(f"{HTTP}/api", headers={"Authorization": "Bearer " + SECRET}))[0]
    assert sig.analyzer == ANALYZER and sig.kind in KINDS
    assert "review candidate" in sig.title.lower()
    for word in ("vulnerable", "exploitable", "payload", "confirmed"):
        assert word not in dump([sig]).lower()


def test_no_signal_output_claims_a_verdict():
    text = dump(analyze(_mixed())).lower()
    for word in ("vulnerable", "exploitable", "payload", "confirmed vuln"):
        assert word not in text
    for sig in analyze(_mixed()):
        for key in ("observed", "inferred", "not_established", "next_steps"):
            assert key in sig.detail
        assert any("review priority only" in line for line in sig.detail["not_established"])


# ------------------------------------------------------------- module contract

def test_module_docstring_states_the_golden_rule():
    assert "Signals are review priorities, never verdicts" in (cleartext_transport.__doc__ or "")


def test_kinds_cover_every_emitted_kind():
    produced = {s.kind for s in analyze(_mixed())}
    produced.add(f"{ANALYZER}.input-truncated")
    assert produced <= set(KINDS)
    assert all(k.startswith(ANALYZER + ".") for k in KINDS)


def test_signals_carry_references():
    sig = analyze(req(f"{HTTP}/health"))[0]
    assert sig.references and all(r.startswith("https://") for r in sig.references)


def test_module_is_offline_and_standard_library_only():
    with open(cleartext_transport.__file__, encoding="utf-8") as handle:
        tree = ast.parse(handle.read())
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            imported.add((node.module or "").split(".")[0])
    assert imported <= {"__future__", "json", "re", "dataclasses", "typing",
                        "urllib", "raven"}
    for banned in ("socket", "subprocess", "os", "requests", "http", "pickle",
                   "base64"):
        assert banned not in imported


def test_source_makes_no_subprocess_exec_or_eval_call():
    with open(cleartext_transport.__file__, encoding="utf-8") as handle:
        tree = ast.parse(handle.read())
    banned_builtins = {"exec", "eval", "compile", "__import__", "open"}
    banned_methods = {"system", "popen", "spawn", "check_output", "Popen",
                      "exec", "eval", "fork", "execv", "execve",
                      "b64decode", "b64encode", "decodebytes"}
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            func = node.func
            if isinstance(func, ast.Name):
                assert func.id not in banned_builtins, f"unexpected call to {func.id}"
            elif isinstance(func, ast.Attribute):
                assert func.attr not in banned_methods, f"unexpected call to .{func.attr}"
