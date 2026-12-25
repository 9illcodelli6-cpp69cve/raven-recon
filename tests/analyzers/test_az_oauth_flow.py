"""OAuth 2.0 / OIDC request-flow review.

Every signal is a REVIEW PRIORITY, never a verdict: these tests check that the
analyzer flags the researcher's own captured authorization and token requests
(missing state, implicit/hybrid response types, missing PKCE, a client_secret in
the front channel, a loose redirect_uri shape) without forging a payload,
redirect or token, stays quiet on a clean code+PKCE+state request, bounds hostile
input, is deterministic and order-independent, keeps neutral wording, and never
leaks a secret. It is kept distinct from the oauth_oidc analyzer.
"""
import ast
import json

import pytest

from raven.analyzers import oauth_flow
from raven.analyzers.base import Signal, sort_signals
from raven.analyzers.oauth_flow import (
    ANALYZER,
    KINDS,
    MAX_PARAMS,
    MAX_REQUESTS,
    MAX_SIGNALS,
    OAUTH_PARAMS,
    CapturedRequest,
    analyze_oauth_flow,
)

AUTHZ = "https://auth.example.com/authorize"
TOKEN = "https://auth.example.com/oauth/token"

# Fake secrets assembled from pieces so no credential-shaped literal exists here.
SECRET = "cs_" + "ConfidentialClient" + "Secret" + "9" * 16
CODEVAL = "authz" + "CodeValue" + "1234567890abcd"
STATEVAL = "st_" + "RandomStateValue" + "A1b2C3d4E5f6"
CHALLENGE = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"  # S256-length shape


def req(url=None, **kw):
    return CapturedRequest(url=url, **kw)


def kinds(signals):
    return [s.kind for s in signals]


def by_kind(signals, kind):
    full = kind if kind.startswith(ANALYZER) else f"{ANALYZER}.{kind}"
    found = [s for s in signals if s.kind == full]
    assert found, f"{full} not in {kinds(signals)}"
    return found[0]


def has(signals, kind):
    full = kind if kind.startswith(ANALYZER) else f"{ANALYZER}.{kind}"
    return any(s.kind == full for s in signals)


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


def authz_url(**params):
    base = {"response_type": "code", "client_id": "abc123",
            "redirect_uri": "https://app.example.com/cb", "scope": "openid profile"}
    base.update(params)
    query = "&".join(f"{k}={v}" for k, v in base.items() if v is not None)
    return f"{AUTHZ}?{query}"


# ---------------------------------------------------------------- basic shape

def test_module_constants_are_consistent():
    assert ANALYZER == "oauth_flow"
    assert set(KINDS) == {
        "oauth_flow.missing-state", "oauth_flow.implicit-flow",
        "oauth_flow.no-pkce", "oauth_flow.client-secret-in-front-channel",
        "oauth_flow.broad-redirect-uri", "oauth_flow.input-truncated",
    }
    assert {"client_id", "response_type", "redirect_uri", "grant_type",
            "code_challenge"} <= OAUTH_PARAMS


def test_empty_list_and_none_make_no_signals():
    assert analyze_oauth_flow([]) == []
    assert analyze_oauth_flow(None) == []


def test_clean_code_pkce_state_request_is_quiet():
    url = authz_url(state=STATEVAL, code_challenge=CHALLENGE,
                    code_challenge_method="S256")
    assert analyze_oauth_flow(req(url, method="GET")) == []


def test_non_oauth_request_is_ignored():
    url = "https://app.example.com/search?q=hello&page=2"
    assert analyze_oauth_flow(req(url, method="GET")) == []


def test_accepts_a_single_request_and_a_list_alike():
    url = authz_url(state=None, code_challenge=CHALLENGE, code_challenge_method="S256")
    one = analyze_oauth_flow(req(url))
    many = analyze_oauth_flow([req(url)])
    assert kinds(one) == kinds(many)
    assert has(one, "missing-state")


# ------------------------------------------------------------- missing state

def test_authorize_without_state_is_flagged():
    url = authz_url(state=None, code_challenge=CHALLENGE, code_challenge_method="S256")
    sig = by_kind(analyze_oauth_flow(req(url, method="GET")), "missing-state")
    assert sig.severity == "low"          # PKCE present lowers it
    assert sig.detail["pkce_present"] is True


def test_missing_state_without_pkce_is_medium():
    url = authz_url(state=None)
    sig = by_kind(analyze_oauth_flow(req(url, method="GET")), "missing-state")
    assert sig.severity == "medium"
    assert sig.detail["pkce_present"] is False


def test_empty_state_counts_as_missing():
    url = authz_url(state="", code_challenge=CHALLENGE)
    assert has(analyze_oauth_flow(req(url)), "missing-state")


def test_present_state_is_not_flagged():
    url = authz_url(state=STATEVAL)
    assert not has(analyze_oauth_flow(req(url)), "missing-state")


def test_token_request_without_state_is_not_an_authorize_missing_state():
    body = "grant_type=authorization_code&code=" + CODEVAL + "&client_id=abc123"
    sigs = analyze_oauth_flow(req(TOKEN, method="POST", body=body,
                              content_type="application/x-www-form-urlencoded"))
    assert not has(sigs, "missing-state")


# ------------------------------------------------------------- implicit flow

@pytest.mark.parametrize("rt, severity", [
    ("token", "medium"),
    ("id_token", "low"),
    ("id_token token", "medium"),
    ("code id_token", "low"),       # hybrid, id_token only -> low
    ("code token", "medium"),       # hybrid with access token -> medium
])
def test_front_channel_token_response_types(rt, severity):
    url = authz_url(response_type=rt.replace(" ", "+"), state=STATEVAL)
    sig = by_kind(analyze_oauth_flow(req(url, method="GET")), "implicit-flow")
    assert sig.severity == severity
    assert "token" in sig.detail["response_type"] or "id_token" in sig.detail["response_type"]


def test_plain_code_flow_is_not_implicit():
    url = authz_url(response_type="code", state=STATEVAL, code_challenge=CHALLENGE)
    assert not has(analyze_oauth_flow(req(url)), "implicit-flow")


def test_hybrid_flags_implicit_and_records_hybrid():
    url = authz_url(response_type="code+token", state=STATEVAL, code_challenge=CHALLENGE)
    sig = by_kind(analyze_oauth_flow(req(url)), "implicit-flow")
    assert sig.detail["hybrid"] is True


# --------------------------------------------------------------------- PKCE

def test_code_flow_without_pkce_is_flagged():
    url = authz_url(response_type="code", state=STATEVAL)
    sig = by_kind(analyze_oauth_flow(req(url, method="GET")), "no-pkce")
    assert sig.severity == "low"
    assert sig.detail["native_or_public_client_hint"] is False


def test_code_flow_with_pkce_is_quiet_on_pkce():
    url = authz_url(response_type="code", state=STATEVAL, code_challenge=CHALLENGE,
                    code_challenge_method="S256")
    assert not has(analyze_oauth_flow(req(url)), "no-pkce")


@pytest.mark.parametrize("redirect", [
    "com.example.app:/oauth2redirect",   # custom scheme (native)
    "http://127.0.0.1:8080/cb",          # loopback http (native)
])
def test_no_pkce_is_medium_for_native_client_hint(redirect):
    url = authz_url(response_type="code", state=STATEVAL, redirect_uri=redirect)
    sig = by_kind(analyze_oauth_flow(req(url, method="GET")), "no-pkce")
    assert sig.severity == "medium"
    assert sig.detail["native_or_public_client_hint"] is True


def test_pure_implicit_token_gets_no_pkce_signal():
    url = authz_url(response_type="token", state=STATEVAL)
    sigs = analyze_oauth_flow(req(url))
    assert has(sigs, "implicit-flow") and not has(sigs, "no-pkce")


# ------------------------------------------------- client_secret front channel

def test_client_secret_in_authorize_query_is_high_and_redacted():
    url = authz_url(state=STATEVAL, code_challenge=CHALLENGE, client_secret=SECRET)
    sig = by_kind(analyze_oauth_flow(req(url, method="GET")),
                  "client-secret-in-front-channel")
    assert sig.severity == "high"
    assert sig.detail["in_url"] is True
    assert SECRET not in dump(analyze_oauth_flow(req(url, method="GET")))


def test_client_secret_in_backchannel_token_body_is_not_flagged():
    body = ("grant_type=authorization_code&code=" + CODEVAL
            + "&client_id=abc123&client_secret=" + SECRET + "&redirect_uri=x")
    sigs = analyze_oauth_flow(req(TOKEN, method="POST", body=body,
                              content_type="application/x-www-form-urlencoded"))
    assert not has(sigs, "client-secret-in-front-channel")
    assert SECRET not in dump(sigs)


def test_client_secret_in_url_of_a_post_is_still_front_channel():
    url = TOKEN + "?client_secret=" + SECRET + "&client_id=abc123"
    sig = by_kind(analyze_oauth_flow(req(url, method="POST")),
                  "client-secret-in-front-channel")
    assert sig.detail["parameter_location"] in ("query", "fragment")


# -------------------------------------------------------------- redirect_uri

@pytest.mark.parametrize("redirect, reason_fragment", [
    ("http://app.example.com/cb", "plain http"),
    ("https://app.example.com/*", "wildcard"),
    ("https://user@evil.example.com/cb", "userinfo"),
    ("https://app.example.com/..%2f/cb", "dot segments"),
    ("https://app.example.com/cb?next=//elsewhere.example", "redirect-style"),
])
def test_loose_redirect_shapes_are_flagged(redirect, reason_fragment):
    url = authz_url(state=STATEVAL, code_challenge=CHALLENGE, redirect_uri=redirect)
    sig = by_kind(analyze_oauth_flow(req(url, method="GET")), "broad-redirect-uri")
    assert any(reason_fragment in r for r in sig.detail["reasons"]), sig.detail["reasons"]


def test_backslash_redirect_is_flagged():
    sig = by_kind(analyze_oauth_flow(req(
        AUTHZ + "?response_type=code&client_id=a&state=" + STATEVAL
        + "&redirect_uri=https://app.example.com\\@evil.example.com/cb")),
        "broad-redirect-uri")
    assert sig.severity == "medium"


def test_loopback_http_redirect_is_not_broad():
    url = authz_url(state=STATEVAL, code_challenge=CHALLENGE,
                    redirect_uri="http://127.0.0.1:1234/cb")
    assert not has(analyze_oauth_flow(req(url)), "broad-redirect-uri")


def test_normal_https_redirect_is_quiet():
    url = authz_url(state=STATEVAL, code_challenge=CHALLENGE,
                    redirect_uri="https://app.example.com/callback")
    assert not has(analyze_oauth_flow(req(url)), "broad-redirect-uri")


def test_off_origin_redirect_uses_origin_header():
    url = authz_url(state=STATEVAL, code_challenge=CHALLENGE,
                    redirect_uri="https://attacker-controlled.example.net/cb")
    sig = by_kind(analyze_oauth_flow(req(url, method="GET",
                  headers={"Origin": "https://app.example.com"})), "broad-redirect-uri")
    assert sig.detail["off_apparent_origin"] is True
    assert sig.detail["origin_host"] == "app.example.com"


def test_same_registrable_domain_redirect_is_not_off_origin():
    url = authz_url(state=STATEVAL, code_challenge=CHALLENGE,
                    redirect_uri="https://login.example.com/cb")
    assert not has(analyze_oauth_flow(req(url, method="GET",
                   headers={"Referer": "https://app.example.com/start"})),
                   "broad-redirect-uri")


# ------------------------------------------------------- body / json parsing

def test_json_body_token_request_is_recognised():
    body = {"grant_type": "authorization_code", "code": CODEVAL,
            "client_id": "abc123", "client_secret": SECRET}
    sigs = analyze_oauth_flow(req(TOKEN, method="POST", body=body,
                              content_type="application/json"))
    # back-channel body secret -> not flagged, and no secret leaks
    assert not has(sigs, "client-secret-in-front-channel")
    assert SECRET not in dump(sigs)


def test_form_body_authorize_params_are_read():
    # some servers accept POST /authorize with a form body
    body = "response_type=code&client_id=abc123&redirect_uri=https://app.example.com/cb"
    sig = by_kind(analyze_oauth_flow(req(AUTHZ, method="POST", body=body,
                  content_type="application/x-www-form-urlencoded")), "no-pkce")
    assert sig is not None


# --------------------------------------------------------- coercion / junk

def test_dict_input_is_coerced():
    item = {"url": authz_url(state=None), "method": "GET"}
    assert has(analyze_oauth_flow(item), "missing-state")


def test_url_string_input_is_coerced():
    assert has(analyze_oauth_flow(authz_url(state=None)), "missing-state")


def test_junk_items_are_skipped_and_counted():
    url = authz_url(state=None)
    sigs = analyze_oauth_flow([req(url), 123, None, object()])
    assert has(sigs, "missing-state")
    trunc = by_kind(sigs, "input-truncated")
    assert trunc.detail["ignored_items"] == 3


@pytest.mark.parametrize("bad", [
    req(url=12345),
    req(url="https://auth.example.com/authorize", headers=42, body=object()),
    req(url="://::::", method="\x00"),
    req(body=b"\xff\xfe\x00bad bytes"),
])
def test_hostile_content_never_raises(bad):
    out = analyze_oauth_flow(bad)
    assert isinstance(out, list)


# ---------------------------------------------------------------- input caps

def test_too_many_requests_recorded_as_truncated():
    many = [req(authz_url(state=None)) for _ in range(MAX_REQUESTS + 5)]
    sigs = analyze_oauth_flow(many)
    trunc = by_kind(sigs, "input-truncated")
    assert trunc.detail["dropped_requests"] == 5


def test_too_many_params_recorded_as_truncated():
    extra = "&".join(f"p{i}=v{i}" for i in range(MAX_PARAMS + 20))
    url = authz_url(state=STATEVAL, code_challenge=CHALLENGE) + "&" + extra
    sigs = analyze_oauth_flow(req(url, method="GET"))
    assert has(sigs, "input-truncated")


# ----------------------------------------------------- determinism / ordering

def test_order_independent_and_deterministic():
    a = req(authz_url(response_type="token", state=None))
    b = req(authz_url(response_type="code", state=STATEVAL,
                      redirect_uri="http://app.example.com/cb"))
    first = analyze_oauth_flow([a, b])
    second = analyze_oauth_flow([b, a])
    assert dump(first) == dump(second)
    assert dump(first) == dump(sort_signals(list(first)))


def test_duplicate_requests_are_deduplicated():
    one = analyze_oauth_flow(req(authz_url(state=None)))
    two = analyze_oauth_flow([req(authz_url(state=None)), req(authz_url(state=None))])
    assert kinds(one) == kinds(two)


# -------------------------------------------------------- neutral + redaction

def test_titles_are_neutral():
    a = req(authz_url(response_type="token", state=None,
                      redirect_uri="http://app.example.com/*", client_secret=SECRET))
    for sig in analyze_oauth_flow(a):
        low = sig.title.lower()
        assert "vulnerable" not in low and "exploitable" not in low


def test_signals_carry_references_and_valid_severity():
    sigs = analyze_oauth_flow(req(authz_url(response_type="token", state=None)))
    assert sigs
    for sig in sigs:
        assert sig.references
        assert sig.severity in ("info", "low", "medium", "high")
        assert 0.0 <= sig.confidence <= 1.0


def test_no_secret_value_appears_anywhere():
    url = authz_url(state=STATEVAL, response_type="code+token",
                    code_challenge=CHALLENGE, client_secret=SECRET,
                    redirect_uri="https://user:" + SECRET + "@evil.example.net/cb")
    blob = dump(analyze_oauth_flow(req(url, method="GET")))
    assert SECRET not in blob
    assert STATEVAL not in blob


def test_evidence_values_stay_within_bounds():
    url = authz_url(state=None, redirect_uri="https://app.example.com/" + "a" * 5000)
    for sig in analyze_oauth_flow(req(url)):
        assert len(sig.evidence) <= 300


def test_to_dict_is_json_serialisable_and_well_formed():
    sigs = analyze_oauth_flow(req(authz_url(response_type="token", state=None,
                              client_secret=SECRET)))
    blob = dump(sigs)
    parsed = json.loads(blob)
    assert isinstance(parsed, list) and parsed
    # ast round-trip ensures detail holds only plain data
    for sig in sigs:
        ast.literal_eval(repr(sig.to_dict()))


def test_distinct_from_oauth_oidc_kinds():
    sigs = analyze_oauth_flow(req(authz_url(response_type="token", state=None)))
    for sig in sigs:
        assert sig.kind.startswith("oauth_flow.")
        assert not sig.kind.startswith("oauth.")
