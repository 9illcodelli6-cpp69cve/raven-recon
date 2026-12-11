"""OAuth 2.0 / OIDC passive review: parsing, review candidates, redaction, flow summary."""
import ast
import base64
import hashlib
import json
import time
from pathlib import Path
from urllib.parse import quote, urlencode

import pytest

from raven.analyzers import oauth_oidc as mod
from raven.analyzers.base import Signal
from raven.analyzers.oauth_oidc import (
    AuthRequest,
    Callback,
    OAuthParseError,
    analyze_authorization_request,
    analyze_callback,
    analyze_discovery,
    analyze_token_response,
    flow_summary,
    parse_authorization_request,
    parse_callback,
)

PHRASE = "candidate for manual review"
AS = "https://as.example.com"
APP_CB = "https://app.example.com/cb"


def _tok(label: str, size: int = 32) -> str:
    """Deterministic, random-looking test value that is clearly not a real credential."""
    return label + "-" + hashlib.sha256(label.encode()).hexdigest()[:size]


STATE = _tok("st")
NONCE = _tok("nc")
CODE = _tok("cd")
ACCESS = _tok("at", 48)
REFRESH = _tok("rt", 48)
CLIENT_SECRET = _tok("cs")
VERIFIER = _tok("vf", 48)
CHALLENGE = base64.urlsafe_b64encode(
    hashlib.sha256(VERIFIER.encode()).digest()).decode().rstrip("=")
SECRETS = (STATE, NONCE, CODE, ACCESS, REFRESH, CLIENT_SECRET, VERIFIER, CHALLENGE)


def _b64(obj: dict) -> str:
    raw = json.dumps(obj, separators=(",", ":")).encode()
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def _jwt(header: dict, payload: dict, signature: str = "c2lnbmF0dXJl") -> str:
    return ".".join((_b64(header), _b64(payload), signature))


ID_TOKEN = _jwt({"alg": "RS256", "typ": "JWT"},
                {"iss": AS, "sub": "user-1", "aud": "app1", "nonce": NONCE,
                 "iat": 1_700_000_000, "exp": 1_700_003_600})


def _authz(**overrides) -> str:
    params = {
        "response_type": "code",
        "client_id": "app1",
        "redirect_uri": APP_CB,
        "scope": "openid profile",
        "state": STATE,
        "nonce": NONCE,
        "code_challenge": CHALLENGE,
        "code_challenge_method": "S256",
    }
    params.update(overrides)
    return AS + "/authorize?" + urlencode({k: v for k, v in params.items() if v is not None})


def _kinds(signals) -> list:
    return [s.kind for s in signals]


def _by_kind(signals, kind: str) -> Signal:
    matches = [s for s in signals if s.kind == kind]
    assert matches, f"{kind} not in {_kinds(signals)}"
    return matches[0]


def _dump(value) -> str:
    if isinstance(value, list):
        value = [s.to_dict() if isinstance(s, Signal) else s for s in value]
    return json.dumps(value, sort_keys=True, default=str)


def _assert_no_leak(value, *secrets) -> None:
    text = _dump(value)
    for secret in secrets or SECRETS:
        assert secret not in text


DISCOVERY = {
    "issuer": AS,
    "authorization_endpoint": AS + "/authorize",
    "token_endpoint": AS + "/token",
    "jwks_uri": AS + "/jwks",
    "revocation_endpoint": AS + "/revoke",
    "introspection_endpoint": AS + "/introspect",
    "response_types_supported": ["code"],
    "grant_types_supported": ["authorization_code", "refresh_token"],
    "id_token_signing_alg_values_supported": ["RS256", "ES256"],
    "code_challenge_methods_supported": ["S256"],
    "token_endpoint_auth_methods_supported": ["client_secret_basic", "private_key_jwt"],
    "authorization_response_iss_parameter_supported": True,
}
TOKEN_RESPONSE = {
    "access_token": ACCESS,
    "token_type": "Bearer",
    "expires_in": 3600,
    "refresh_token": REFRESH,
    "id_token": ID_TOKEN,
    "scope": "openid profile",
}
NO_STORE = {"Cache-Control": "no-store", "Pragma": "no-cache", "Content-Type": "application/json"}


# --------------------------------------------------------------------------- parsing

def test_parse_authorization_request_reads_all_named_fields():
    req = parse_authorization_request(_authz(prompt="consent", response_mode="form_post"))
    assert isinstance(req, AuthRequest)
    assert req.endpoint == AS + "/authorize"
    assert req.response_type == "code" and req.response_types == ("code",)
    assert req.client_id == "app1"
    assert req.redirect_uri == APP_CB
    assert req.scope == ["openid", "profile"]
    assert req.state == STATE and req.nonce == NONCE
    assert req.code_challenge == CHALLENGE and req.code_challenge_method == "S256"
    assert req.prompt == "consent" and req.response_mode == "form_post"
    assert not req.has_request and not req.has_request_uri
    assert req.extra == {} and req.duplicates == () and not req.truncated


def test_parse_scope_and_response_type_split_on_encoded_spaces():
    url = AS + "/authorize?response_type=Code%20ID_TOKEN&scope=openid+email%20offline_access"
    req = parse_authorization_request(url)
    assert req.response_types == ("code", "id_token")
    assert req.response_type == "Code ID_TOKEN"
    assert req.scope == ["openid", "email", "offline_access"]


def test_parse_bare_parameter_string_and_bytes():
    req = parse_authorization_request(b"response_type=token&client_id=spa&state=abc")
    assert req.endpoint == ""
    assert req.response_types == ("token",) and req.client_id == "spa" and req.state == "abc"


def test_parse_absent_parameters_are_none_not_empty():
    req = parse_authorization_request(AS + "/authorize?response_type=code&state=")
    assert req.state == "" and req.nonce is None and req.redirect_uri is None
    assert req.code_challenge is None and req.code_challenge_method is None


@pytest.mark.parametrize("bad", [None, 123, 4.5, ["x"], {"a": 1}, "", "   ", b""])
def test_parse_functions_reject_non_text_with_documented_error(bad):
    with pytest.raises(OAuthParseError):
        parse_authorization_request(bad)
    with pytest.raises(OAuthParseError):
        parse_callback(bad)
    assert issubclass(OAuthParseError, ValueError)


def test_parse_duplicates_first_occurrence_wins():
    url = AS + "/authorize?response_type=code&redirect_uri=https://a.example/cb" \
               "&redirect_uri=https://b.example/cb&state=one&state=two"
    req = parse_authorization_request(url)
    assert req.redirect_uri == "https://a.example/cb" and req.state == "one"
    assert req.duplicates == ("redirect_uri", "state")


def test_parse_request_object_presence_and_extra_parameters():
    request_object = _jwt({"alg": "RS256"}, {"client_id": "app1"})
    req = parse_authorization_request(_authz(
        request=request_object, request_uri="https://rp.example.com/r.jwt",
        audience="https://api.example.com", login_hint="user@example.com"))
    assert req.has_request and req.has_request_uri
    assert set(req.extra) == {"audience", "login_hint"}
    shown = req.to_dict()
    assert shown["extra"]["audience"] == "https://api.example.com"
    assert "user@example.com" not in _dump(shown)
    assert request_object not in _dump(shown) and request_object not in repr(req)


def test_auth_request_to_dict_and_repr_never_carry_secrets():
    req = parse_authorization_request(_authz(client_secret=CLIENT_SECRET))
    shown = req.to_dict()
    assert json.loads(json.dumps(shown)) == shown
    _assert_no_leak(shown)
    for secret in SECRETS:
        assert secret not in repr(req)
    assert shown["state"].startswith(STATE[:4]) and "redacted" in shown["state"]
    assert shown["client_id"] == "app1" and shown["scope"] == ["openid", "profile"]


def test_parse_oversized_url_is_truncated_not_rejected():
    url = _authz() + "&pad=" + "A" * 200_000
    req = parse_authorization_request(url)
    assert req.truncated and req.response_types == ("code",)
    assert "oauth.authz.input-truncated" in _kinds(analyze_authorization_request(req))


def test_parse_caps_the_number_of_parameters():
    url = AS + "/authorize?response_type=code&" + "&".join(f"p{i}=1" for i in range(5000))
    req = parse_authorization_request(url)
    assert req.truncated and len(req.extra) <= mod.MAX_PARAMS


# --------------------------------------------------------------------------- authorization request

def test_clean_pkce_code_flow_has_no_low_or_higher_candidates():
    signals = analyze_authorization_request(_authz(), known_redirects=[APP_CB])
    assert [s for s in signals if s.severity != "info"] == []
    assert "oauth.authz.pkce-missing" not in _kinds(signals)


def test_analyze_accepts_url_text_or_parsed_object_with_same_result():
    url = _authz(state=None)
    assert analyze_authorization_request(url) == \
        analyze_authorization_request(parse_authorization_request(url))


def test_implicit_flow_with_access_token_is_flagged():
    signals = analyze_authorization_request(
        _authz(response_type="token", code_challenge=None, code_challenge_method=None))
    signal = _by_kind(signals, "oauth.authz.implicit-flow")
    assert signal.severity == "medium" and "fragment" in signal.title
    assert "oauth.authz.pkce-missing" not in _kinds(signals)


def test_id_token_only_response_type_and_missing_nonce():
    signals = analyze_authorization_request(_authz(response_type="id_token", nonce=None))
    assert _by_kind(signals, "oauth.authz.implicit-id-token").severity == "low"
    assert _by_kind(signals, "oauth.authz.nonce-missing").severity == "medium"
    with_nonce = analyze_authorization_request(_authz(response_type="id_token"))
    assert "oauth.authz.nonce-missing" not in _kinds(with_nonce)


def test_hybrid_flow_is_flagged_with_front_channel_detail():
    signals = analyze_authorization_request(_authz(response_type="code id_token token"))
    signal = _by_kind(signals, "oauth.authz.hybrid-flow")
    assert signal.severity == "medium"
    assert signal.detail["front_channel"] == ["id_token", "token"]
    low = _by_kind(analyze_authorization_request(_authz(response_type="code id_token")),
                   "oauth.authz.hybrid-flow")
    assert low.severity == "low"


def test_openid_code_flow_without_nonce_is_only_informational():
    signal = _by_kind(analyze_authorization_request(_authz(nonce=None)),
                      "oauth.authz.nonce-missing-code-flow")
    assert signal.severity == "info"


def test_state_missing_priority_depends_on_pkce():
    with_pkce = _by_kind(analyze_authorization_request(_authz(state=None)),
                         "oauth.authz.state-missing")
    without = _by_kind(analyze_authorization_request(
        _authz(state=None, code_challenge=None, code_challenge_method=None)),
        "oauth.authz.state-missing")
    assert with_pkce.severity == "low" and without.severity == "medium"
    empty = analyze_authorization_request(_authz(state=""))
    assert "oauth.authz.state-missing" in _kinds(empty)


def test_short_state_is_flagged_and_masked():
    signal = _by_kind(analyze_authorization_request(_authz(state="x9Qk2")),
                      "oauth.authz.state-short")
    assert signal.detail["length"] == 5
    assert "x9Qk2" not in _dump([signal])


@pytest.mark.parametrize("state, reason", [
    ("1700000000123456", "digits only"),
    ("abababababababab", "repetitive"),
    ("aaaaaaaaaaaaaaaaaaaaaaaa", "distinct"),
])
def test_low_entropy_state_shapes(state, reason):
    signal = _by_kind(analyze_authorization_request(_authz(state=state)),
                      "oauth.authz.state-low-entropy")
    assert any(reason in r for r in signal.detail["reasons"])
    assert state not in _dump([signal])


@pytest.mark.parametrize("state", [
    STATE,
    "0f8fad5b-d9cb-469f-a165-70867728950e",
    base64.urlsafe_b64encode(hashlib.sha256(b"seed").digest()).decode().rstrip("="),
])
def test_strong_state_values_raise_no_state_signal(state):
    kinds = _kinds(analyze_authorization_request(_authz(state=state)))
    assert not [k for k in kinds if k.startswith("oauth.authz.state")]


def test_pkce_missing_priority_follows_client_type_hints():
    def pkce(**kw):
        public = kw.pop("public_client", None)
        url = _authz(code_challenge=None, code_challenge_method=None, **kw)
        return _by_kind(analyze_authorization_request(url, public_client=public),
                        "oauth.authz.pkce-missing")

    assert pkce().severity == "low"
    native = pkce(redirect_uri="com.example.app:/oauth2redirect")
    assert native.severity == "medium"
    assert native.detail["public_client_hints"] == ["custom-scheme redirect"]
    assert pkce(redirect_uri="http://127.0.0.1:8123/cb").severity == "medium"
    assert pkce(public_client=True).severity == "medium"
    assert pkce(public_client=False).severity == "info"


def test_pkce_plain_and_methodless_challenge():
    plain = _by_kind(analyze_authorization_request(_authz(code_challenge_method="plain")),
                     "oauth.authz.pkce-plain")
    assert plain.severity == "medium" and "plain" in plain.title
    absent = _by_kind(analyze_authorization_request(_authz(code_challenge_method=None)),
                      "oauth.authz.pkce-plain")
    assert absent.severity == "low" and "defaults to plain" in absent.title
    _assert_no_leak([plain, absent])


def test_pkce_s256_challenge_shape_and_unknown_method():
    shape = analyze_authorization_request(_authz(code_challenge="tooShort"))
    assert "oauth.authz.pkce-challenge-shape" in _kinds(shape)
    unknown = analyze_authorization_request(_authz(code_challenge_method="S512"))
    assert "oauth.authz.pkce-unknown-method" in _kinds(unknown)


def test_redirect_over_http_versus_loopback():
    remote = analyze_authorization_request(_authz(redirect_uri="http://app.example.com/cb"))
    assert _by_kind(remote, "oauth.authz.redirect-http").severity == "medium"
    loopback = _kinds(analyze_authorization_request(_authz(redirect_uri="http://localhost:9/cb")))
    assert "oauth.authz.redirect-loopback" in loopback
    assert "oauth.authz.redirect-http" not in loopback


def test_missing_redirect_uri_is_informational():
    signal = _by_kind(analyze_authorization_request(_authz(redirect_uri=None)),
                      "oauth.authz.redirect-missing")
    assert signal.severity == "info"


@pytest.mark.parametrize("redirect, known, expected", [
    ("https://evil.test/cb", [APP_CB], "oauth.authz.redirect-domain-mismatch"),
    ("https://app.example.com.evil.test/cb", ["app.example.com"],
     "oauth.authz.redirect-domain-mismatch"),
    ("https://attacker.co.uk/cb", ["https://shop.co.uk/cb"],
     "oauth.authz.redirect-domain-mismatch"),
    ("https://mallory.github.io/cb", ["team.github.io"], "oauth.authz.redirect-domain-mismatch"),
    ("https://dev.example.com/cb", [APP_CB], "oauth.authz.redirect-host-unlisted"),
    ("https://app.example.com/other", [APP_CB], "oauth.authz.redirect-path-unlisted"),
    ("com.other.app:/cb", [APP_CB], "oauth.authz.redirect-unlisted"),
])
def test_redirect_compared_with_known_redirects(redirect, known, expected):
    signals = analyze_authorization_request(_authz(redirect_uri=redirect), known_redirects=known)
    assert expected in _kinds(signals)


@pytest.mark.parametrize("redirect, known", [
    (APP_CB, [APP_CB]),
    (APP_CB, "https://app.example.com/cb"),
    ("https://dev.example.com/cb", ["*.example.com"]),
    ("https://app.example.com/anything", ["app.example.com"]),
    ("com.example.app:/cb", ["com.example.app://done"]),
    ("https://evil.test/cb", []),
    ("https://evil.test/cb", [None, 5, ""]),
    ("https://evil.test/cb", 42),
])
def test_redirect_expectation_passes_or_is_skipped(redirect, known):
    kinds = _kinds(analyze_authorization_request(_authz(redirect_uri=redirect),
                                                 known_redirects=known))
    assert not [k for k in kinds if "mismatch" in k or "unlisted" in k]


@pytest.mark.parametrize("redirect, shape", [
    ("https://app.example.com@evil.test/cb", "userinfo"),
    ("https://app.example.com/cb/../../open", "path-traversal"),
    ("https://app.example.com/cb/%2e%2e/open", "path-traversal"),
    ("https://*.example.com/cb", "wildcard"),
    ("https://app.example.com/cb/*", "wildcard"),
    ("https://app.example.com/cb#frag", "fragment"),
    ("https://app.example.com/cb?tenant=1", "extra-query"),
    ("https://app.example.com/cb?next=https://evil.test", "nested-redirect-parameter"),
    ("https://app.example.com\\@evil.test/cb", "backslash"),
    ("https://app.example.com/cb%2f..%2fopen", "encoded-delimiter"),
    ("https://app.example.com/cb\r\nX: y", "control-characters"),
    ("https://203.0.113.7/cb", "ip-literal-host"),
])
def test_redirect_uri_shapes(redirect, shape):
    signals = analyze_authorization_request(_authz(redirect_uri=redirect))
    signal = _by_kind(signals, f"oauth.authz.redirect-shape.{shape}")
    assert signal.location == "redirect_uri" and signal.detail == {"shape": shape}


def test_plain_https_redirect_has_no_shape_signal():
    kinds = _kinds(analyze_authorization_request(_authz()))
    assert not [k for k in kinds if k.startswith("oauth.authz.redirect")]


def test_redirect_uri_evidence_masks_embedded_secrets():
    redirect = f"https://user:{CLIENT_SECRET}@app.example.com/cb?token={ACCESS}&code={CODE}"
    signals = analyze_authorization_request(_authz(redirect_uri=redirect))
    assert "oauth.authz.redirect-shape.userinfo" in _kinds(signals)
    _assert_no_leak(signals)
    _assert_no_leak(parse_authorization_request(_authz(redirect_uri=redirect)).to_dict())


@pytest.mark.parametrize("scope", [
    "admin", "org:admin", "repo:delete", "read:all", "Directory.ReadWrite.All",
    "full_access", "api://*", "manage_pages",
])
def test_admin_like_scopes_are_flagged(scope):
    signal = _by_kind(analyze_authorization_request(_authz(scope=f"openid {scope}")),
                      "oauth.authz.scope-broad")
    assert signal.severity == "low" and scope in signal.detail["scopes"]


def test_offline_access_and_benign_scopes():
    signals = analyze_authorization_request(_authz(scope="openid offline_access email"))
    assert _by_kind(signals, "oauth.authz.scope-offline-access").severity == "info"
    benign = _kinds(analyze_authorization_request(_authz(scope="openid email calls administer")))
    assert "oauth.authz.scope-broad" not in benign
    assert "oauth.authz.scope-offline-access" not in benign


def test_response_mode_query_with_tokens():
    signals = analyze_authorization_request(
        _authz(response_type="id_token token", response_mode="query"))
    assert _by_kind(signals, "oauth.authz.response-mode-query-tokens").severity == "medium"
    code_flow = _kinds(analyze_authorization_request(_authz(response_mode="query")))
    assert "oauth.authz.response-mode-query-tokens" not in code_flow


def test_request_uri_is_a_server_side_fetch_candidate():
    signal = _by_kind(analyze_authorization_request(
        _authz(request_uri="https://rp.example.com/request.jwt")), "oauth.authz.request-uri")
    assert signal.severity == "low" and "server-side fetch" in signal.title


def test_pushed_request_uri_is_informational_and_handle_is_masked():
    handle = _tok("par")
    url = _authz(request_uri="urn:ietf:params:oauth:request_uri:" + handle)
    signals = analyze_authorization_request(url)
    assert _by_kind(signals, "oauth.authz.request-uri-par").severity == "info"
    assert "oauth.authz.request-uri" not in _kinds(signals)
    _assert_no_leak(signals, handle)
    _assert_no_leak(parse_authorization_request(url).to_dict(), handle)


def test_request_object_alg_none_is_noted():
    unsigned = _jwt({"alg": "none"}, {"client_id": "app1", "state": STATE}, "")
    signal = _by_kind(analyze_authorization_request(_authz(request=unsigned)),
                      "oauth.authz.request-object")
    assert signal.severity == "low" and signal.detail["alg"] == "none"
    assert unsigned not in _dump([signal])
    signed = _by_kind(analyze_authorization_request(
        _authz(request=_jwt({"alg": "RS256"}, {"client_id": "app1"}))),
        "oauth.authz.request-object")
    assert signed.severity == "info"


def test_client_secret_in_authorization_url_is_reported_masked():
    signals = analyze_authorization_request(_authz(client_secret=CLIENT_SECRET))
    signal = _by_kind(signals, "oauth.authz.client-secret-in-url")
    assert signal.severity == "medium"
    _assert_no_leak(signals)


def test_duplicate_oauth_parameter_is_reported():
    signals = analyze_authorization_request(_authz() + "&redirect_uri=https://evil.test/cb")
    signal = _by_kind(signals, "oauth.authz.duplicate-parameter")
    assert signal.location == "redirect_uri"


def test_prompt_none_and_web_message_are_informational():
    kinds = _kinds(analyze_authorization_request(
        _authz(prompt="none", response_mode="web_message")))
    assert "oauth.authz.prompt-none" in kinds
    assert "oauth.authz.response-mode-web-message" in kinds


def test_missing_response_type_is_reported_without_crash():
    signals = analyze_authorization_request(AS + "/authorize?client_id=app1")
    assert "oauth.authz.response-type-missing" in _kinds(signals)


# --------------------------------------------------------------------------- callback

def test_parse_callback_code_in_query():
    cb = parse_callback(f"{APP_CB}?code={CODE}&state={STATE}&iss={quote(AS, safe='')}")
    assert isinstance(cb, Callback)
    assert cb.endpoint == APP_CB and cb.code == CODE and cb.state == STATE and cb.iss == AS
    assert cb.locations == {"code": "query", "state": "query", "iss": "query"}
    assert cb.access_token is None and cb.error is None


def test_parse_callback_tokens_in_fragment_and_spa_hash_route():
    cb = parse_callback(f"{APP_CB}#access_token={ACCESS}&token_type=Bearer&expires_in=3600"
                        f"&state={STATE}")
    assert cb.access_token == ACCESS and cb.token_type == "Bearer" and cb.expires_in == "3600"
    assert cb.locations["access_token"] == "fragment"
    spa = parse_callback(f"https://app.example.com/#/callback?code={CODE}&state={STATE}")
    assert spa.code == CODE and spa.locations["code"] == "fragment"


def test_parse_callback_form_post_body():
    cb = parse_callback(f"code={CODE}&state={STATE}&id_token={ID_TOKEN}")
    assert cb.endpoint == "" and cb.locations["code"] == "body"
    kinds = _kinds(analyze_callback(cb, sent_state=STATE))
    assert not [k for k in kinds if "in-query" in k or "in-fragment" in k]


def test_callback_code_in_query_is_informational_and_masked():
    signals = analyze_callback(f"{APP_CB}?code={CODE}&state={STATE}", sent_state=STATE)
    signal = _by_kind(signals, "oauth.callback.code-in-query")
    assert signal.severity == "info"
    assert "oauth.callback.state-mismatch" not in _kinds(signals)
    _assert_no_leak(signals)


@pytest.mark.parametrize("name, place, severity", [
    ("access_token", "query", "medium"),
    ("id_token", "query", "medium"),
    ("refresh_token", "query", "high"),
    ("access_token", "fragment", "medium"),
    ("id_token", "fragment", "low"),
])
def test_tokens_in_the_callback_url(name, place, severity):
    value = ID_TOKEN if name == "id_token" else _tok(name, 40)
    sep = "?" if place == "query" else "#"
    signals = analyze_callback(f"{APP_CB}{sep}{name}={value}&state={STATE}")
    signal = _by_kind(signals, f"oauth.callback.token-in-{place}")
    assert signal.severity == severity and signal.location == name
    _assert_no_leak(signals, value, STATE)


def test_callback_state_mismatch_missing_and_encoded_match():
    url = f"{APP_CB}?code={CODE}&state={STATE}"
    mismatch = _by_kind(analyze_callback(url, sent_state=_tok("other")),
                        "oauth.callback.state-mismatch")
    assert mismatch.severity == "medium"
    _assert_no_leak([mismatch], STATE, _tok("other"))

    missing_sent = _by_kind(analyze_callback(f"{APP_CB}?code={CODE}", sent_state=STATE),
                            "oauth.callback.state-missing")
    missing_unknown = _by_kind(analyze_callback(f"{APP_CB}?code={CODE}"),
                               "oauth.callback.state-missing")
    assert missing_sent.severity == "medium" and missing_unknown.severity == "low"

    spaced = "a b+c/d=" + STATE
    encoded = analyze_callback(f"{APP_CB}?code={CODE}&state={quote(spaced, safe='')}",
                               sent_state=quote(spaced, safe=""))
    assert "oauth.callback.state-mismatch" not in _kinds(encoded)


def test_callback_error_response():
    url = f"{APP_CB}?error=access_denied&error_description=User+cancelled&state={STATE}"
    cb = parse_callback(url)
    assert cb.error == "access_denied" and cb.error_description == "User cancelled"
    signal = _by_kind(analyze_callback(cb, sent_state=STATE), "oauth.callback.error")
    assert signal.severity == "info" and "access_denied" in signal.evidence


def test_callback_iss_parameter_presence_and_mismatch():
    base = f"{APP_CB}?code={CODE}&state={STATE}"
    assert "oauth.callback.iss-missing" in _kinds(analyze_callback(base))
    with_iss = base + "&iss=" + quote(AS, safe="")
    assert "oauth.callback.iss-missing" not in _kinds(analyze_callback(with_iss))
    assert "oauth.callback.iss-mismatch" not in _kinds(
        analyze_callback(with_iss, expected_issuer=AS))
    other = analyze_callback(with_iss, expected_issuer="https://login.other.example")
    assert _by_kind(other, "oauth.callback.iss-mismatch").severity == "medium"


def test_callback_over_plain_http():
    remote = analyze_callback(f"http://app.example.com/cb?code={CODE}&state={STATE}")
    assert _by_kind(remote, "oauth.callback.plain-http").severity == "medium"
    loopback = analyze_callback(f"http://127.0.0.1:8080/cb?code={CODE}&state={STATE}")
    assert "oauth.callback.plain-http" not in _kinds(loopback)


def test_callback_id_token_nonce_is_compared_with_sent_nonce():
    url = f"{APP_CB}#id_token={ID_TOKEN}&state={STATE}"
    assert not [k for k in _kinds(analyze_callback(url, sent_nonce=NONCE))
                if k.startswith("oauth.id-token")]
    wrong = analyze_callback(url, sent_nonce=_tok("different"))
    assert _by_kind(wrong, "oauth.id-token.nonce-mismatch").severity == "medium"
    _assert_no_leak(wrong, NONCE, _tok("different"), ID_TOKEN)


def test_callback_without_oauth_parameters_and_duplicates():
    assert _kinds(analyze_callback("https://app.example.com/cb?utm=1")) == \
        ["oauth.callback.no-oauth-parameters"]
    dup = analyze_callback(f"{APP_CB}?code={CODE}&code={_tok('second')}&state={STATE}")
    assert _by_kind(dup, "oauth.callback.duplicate-parameter").location == "code"


def test_callback_to_dict_and_repr_never_carry_secrets():
    cb = parse_callback(f"{APP_CB}?code={CODE}&state={STATE}&session_state={_tok('ss')}"
                        f"#access_token={ACCESS}&refresh_token={REFRESH}&id_token={ID_TOKEN}")
    shown = cb.to_dict()
    assert json.loads(json.dumps(shown)) == shown
    for secret in (CODE, STATE, ACCESS, REFRESH, ID_TOKEN, _tok("ss")):
        assert secret not in _dump(shown) and secret not in repr(cb)
    assert shown["locations"]["access_token"] == "fragment"


# --------------------------------------------------------------------------- token response

def test_ordinary_token_response_yields_only_informational_signals():
    signals = analyze_token_response(TOKEN_RESPONSE, headers=NO_STORE)
    assert {s.severity for s in signals} == {"info"}
    assert "oauth.token.bearer" in _kinds(signals)
    _assert_no_leak(signals, ACCESS, REFRESH, ID_TOKEN, NONCE)


def test_token_response_accepts_json_text_and_bytes():
    text = json.dumps(TOKEN_RESPONSE)
    assert analyze_token_response(text) == analyze_token_response(TOKEN_RESPONSE)
    assert analyze_token_response(text.encode()) == analyze_token_response(TOKEN_RESPONSE)


@pytest.mark.parametrize("expires, severity", [
    (86_401, "low"), ("172800", "low"), (31 * 86_400, "medium"), (10 ** 30, "medium"),
])
def test_long_access_token_lifetime(expires, severity):
    signals = analyze_token_response({"access_token": ACCESS, "token_type": "Bearer",
                                      "expires_in": expires})
    assert _by_kind(signals, "oauth.token.long-expires-in").severity == severity


@pytest.mark.parametrize("expires", ["soon", True, None, [3600], float("nan"), float("inf"), -1])
def test_unusual_expires_in_values_do_not_crash(expires):
    signals = analyze_token_response({"access_token": ACCESS, "token_type": "Bearer",
                                      "expires_in": expires})
    assert "oauth.token.long-expires-in" not in _kinds(signals)
    assert all(isinstance(s, Signal) for s in signals)


def test_missing_expires_in_and_token_type():
    kinds = _kinds(analyze_token_response({"access_token": ACCESS}))
    assert "oauth.token.expires-in-missing" in kinds
    assert "oauth.token.token-type-missing" in kinds


def test_refresh_token_priority_depends_on_client_type():
    public = _by_kind(analyze_token_response(TOKEN_RESPONSE, public_client=True),
                      "oauth.token.refresh-token-issued")
    unknown = _by_kind(analyze_token_response(TOKEN_RESPONSE),
                       "oauth.token.refresh-token-issued")
    assert public.severity == "low" and "public-client" in public.title
    assert unknown.severity == "info"
    _assert_no_leak([public, unknown], REFRESH)


@pytest.mark.parametrize("headers", [
    {},
    {"cache-control": "private, max-age=0"},
    [("Cache-Control", "no-cache"), ("Content-Type", "application/json")],
    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nCache-Control: public\r\n",
])
def test_missing_no_store_is_flagged_for_every_header_shape(headers):
    signal = _by_kind(analyze_token_response(TOKEN_RESPONSE, headers=headers),
                      "oauth.token.cache-no-store-missing")
    assert signal.severity == "low" and signal.location == "Cache-Control"


def test_cache_check_needs_headers_and_accepts_no_store():
    without_headers = analyze_token_response(TOKEN_RESPONSE)
    assert "oauth.token.cache-no-store-missing" not in _kinds(without_headers)
    stored = analyze_token_response(TOKEN_RESPONSE, headers={"CACHE-CONTROL": "No-Store, private"})
    assert "oauth.token.cache-no-store-missing" not in _kinds(stored)
    html = analyze_token_response(TOKEN_RESPONSE, headers={"Cache-Control": "no-store",
                                                          "Content-Type": "text/html"})
    assert "oauth.token.content-type" in _kinds(html)


@pytest.mark.parametrize("bad", [
    None, 17, "", "not json", "[1, 2]", '"text"', "{", b"\xff\xfe", "[" * 100_000,
    '{"a":' * 50_000,
])
def test_unusable_token_response_gives_one_clean_signal(bad):
    signals = analyze_token_response(bad)
    assert _kinds(signals) == ["oauth.token.unparseable"]


def test_token_error_response():
    signals = analyze_token_response('{"error": "invalid_grant", "error_description": "expired"}')
    assert _kinds(signals) == ["oauth.token.error"]
    assert "invalid_grant" in signals[0].evidence


def test_id_token_claims_are_reviewed_when_decoder_is_available():
    unsigned = _jwt({"alg": "none"}, {"iss": "https://rogue.example", "iat": 1, "exp": 10 ** 6}, "")
    signals = analyze_token_response(
        {"access_token": ACCESS, "token_type": "Bearer", "expires_in": 60, "id_token": unsigned},
        sent_nonce=NONCE, expected_issuer=AS)
    kinds = _kinds(signals)
    assert _by_kind(signals, "oauth.id-token.alg-none").severity == "medium"
    assert "oauth.id-token.nonce-missing" in kinds
    assert "oauth.id-token.iss-mismatch" in kinds
    assert "oauth.id-token.long-lifetime" in kinds
    _assert_no_leak(signals, unsigned, NONCE, ACCESS)


def test_symmetric_id_token_and_matching_context_are_quiet():
    hs = _jwt({"alg": "HS256"}, {"iss": AS, "nonce": NONCE, "iat": 1, "exp": 61})
    signals = analyze_token_response({"token_type": "Bearer", "id_token": hs},
                                     sent_nonce=NONCE, expected_issuer=AS)
    assert [k for k in _kinds(signals) if k.startswith("oauth.id-token")] == \
        ["oauth.id-token.symmetric-alg"]


def test_id_token_without_decoder_is_reported_as_present(monkeypatch):
    monkeypatch.setattr(mod, "_decode_jwt", None)
    signals = analyze_token_response(TOKEN_RESPONSE)
    signal = _by_kind(signals, "oauth.id-token.not-decoded")
    assert signal.severity == "info"
    _assert_no_leak(signals, ID_TOKEN, ACCESS, REFRESH)
    request_object = _jwt({"alg": "none"}, {"a": 1}, "")
    authz = analyze_authorization_request(_authz(request=request_object))
    assert _by_kind(authz, "oauth.authz.request-object").detail["alg"] is None


@pytest.mark.parametrize("token, kind", [
    ("not-a-jwt", "oauth.id-token.undecodable"),
    ("a.b", "oauth.id-token.undecodable"),
    (".".join([_b64({"alg": "RSA-OAEP", "enc": "A256GCM"}), "a", "b", "c", "d"]),
     "oauth.id-token.encrypted"),
    (12345, "oauth.id-token.undecodable"),
])
def test_undecodable_or_encrypted_id_token(token, kind):
    signals = analyze_token_response({"token_type": "Bearer", "id_token": token})
    assert kind in _kinds(signals)


def test_decoder_failure_of_any_kind_is_contained(monkeypatch):
    def broken(_token):
        raise RuntimeError("decoder bug")

    monkeypatch.setattr(mod, "_decode_jwt", broken)
    signals = analyze_token_response(TOKEN_RESPONSE)
    assert "oauth.id-token.undecodable" in _kinds(signals)


# --------------------------------------------------------------------------- discovery

def test_well_formed_discovery_document_is_quiet():
    signals = analyze_discovery(DISCOVERY, source_url=AS + "/.well-known/openid-configuration")
    assert signals == []


@pytest.mark.parametrize("issuer, source", [
    (AS, AS + "/.well-known/openid-configuration"),
    (AS + "/", AS + "/.well-known/openid-configuration"),
    (AS + "/tenant1", AS + "/tenant1/.well-known/openid-configuration"),
    (AS + "/tenant1", AS + "/.well-known/oauth-authorization-server/tenant1"),
    (AS + "/tenant1", AS + "/.well-known/openid-configuration/tenant1?x=1"),
    (AS, "HTTPS://AS.example.com/.well-known/oauth-authorization-server"),
    (AS + "/tenant1", AS),
])
def test_issuer_matches_the_url_it_was_read_from(issuer, source):
    signals = analyze_discovery(dict(DISCOVERY, issuer=issuer), source_url=source)
    assert "oauth.discovery.issuer-mismatch" not in _kinds(signals)


@pytest.mark.parametrize("issuer, source", [
    (AS, "https://other.example.net/.well-known/openid-configuration"),
    (AS + "/tenant1", AS + "/tenant2/.well-known/openid-configuration"),
    (AS, "http://as.example.com/.well-known/openid-configuration"),
    (AS, "https://cdn.example.org/config.json"),
])
def test_issuer_mismatch_with_source_url(issuer, source):
    doc = dict(DISCOVERY, issuer=issuer)
    signal = _by_kind(analyze_discovery(doc, source_url=source), "oauth.discovery.issuer-mismatch")
    assert signal.severity == "medium" and signal.location == "issuer"


def test_issuer_missing_or_oddly_shaped():
    doc = {k: v for k, v in DISCOVERY.items() if k != "issuer"}
    assert "oauth.discovery.issuer-missing" in _kinds(analyze_discovery(doc))
    odd = analyze_discovery(dict(DISCOVERY, issuer=AS + "?tenant=1"))
    assert "oauth.discovery.issuer-shape" in _kinds(odd)


def test_none_signing_algorithm_is_flagged():
    doc = dict(DISCOVERY, id_token_signing_alg_values_supported=["RS256", "none"],
               request_object_signing_alg_values_supported=["none"])
    signals = [s for s in analyze_discovery(doc) if s.kind == "oauth.discovery.alg-none"]
    by_location = {s.location: s.severity for s in signals}
    assert by_location == {"id_token_signing_alg_values_supported": "medium",
                           "request_object_signing_alg_values_supported": "low"}


def test_implicit_and_password_grants_still_advertised():
    doc = dict(DISCOVERY, response_types_supported=["code", "token", "code id_token"],
               grant_types_supported=["authorization_code", "implicit", "password"])
    signals = analyze_discovery(doc)
    implicit = _by_kind(signals, "oauth.discovery.implicit-response-types")
    assert implicit.detail["response_types"] == ["code id_token", "token"]
    assert "oauth.discovery.implicit-grant" in _kinds(signals)
    assert "oauth.discovery.password-grant" in _kinds(signals)


@pytest.mark.parametrize("methods, kind, severity", [
    (["plain"], "oauth.discovery.pkce-no-s256", "medium"),
    (["S512"], "oauth.discovery.pkce-no-s256", "medium"),
    (["plain", "S256"], "oauth.discovery.pkce-plain-allowed", "low"),
    ([], "oauth.discovery.pkce-not-advertised", "low"),
    (None, "oauth.discovery.pkce-not-advertised", "low"),
])
def test_pkce_methods_in_discovery(methods, kind, severity):
    doc = dict(DISCOVERY)
    if methods is None:
        del doc["code_challenge_methods_supported"]
    else:
        doc["code_challenge_methods_supported"] = methods
    signal = _by_kind(analyze_discovery(doc), kind)
    assert signal.severity == severity
    if methods == ["plain"]:
        assert "only plain" in signal.title


def test_auth_method_none_and_registration_endpoint():
    doc = dict(DISCOVERY, token_endpoint_auth_methods_supported=["none", "client_secret_post"],
               registration_endpoint=AS + "/connect/register")
    signals = analyze_discovery(doc)
    assert _by_kind(signals, "oauth.discovery.token-auth-none").severity == "low"
    registration = _by_kind(signals, "oauth.discovery.registration-endpoint")
    assert "dynamic client registration" in registration.title


def test_plain_http_and_foreign_domain_endpoints():
    doc = dict(DISCOVERY, token_endpoint="http://as.example.com/token",
               userinfo_endpoint="https://api.partner.example.net/userinfo",
               end_session_endpoint="http://localhost:8080/logout")
    signals = analyze_discovery(doc)
    http = [s.location for s in signals if s.kind == "oauth.discovery.plain-http-endpoint"]
    assert http == ["token_endpoint"]
    foreign = {s.location: s.severity for s in signals
               if s.kind == "oauth.discovery.endpoint-other-domain"}
    assert foreign == {"userinfo_endpoint": "info", "end_session_endpoint": "info"}


def test_missing_optional_endpoints_and_request_uri_registration_are_low_key():
    doc = {k: v for k, v in DISCOVERY.items()
           if k not in ("revocation_endpoint", "introspection_endpoint",
                        "authorization_response_iss_parameter_supported")}
    doc["request_uri_parameter_supported"] = True
    signals = analyze_discovery(doc)
    assert _by_kind(signals, "oauth.discovery.revocation-endpoint-missing").severity == "info"
    assert _by_kind(signals, "oauth.discovery.introspection-endpoint-missing").severity == "info"
    assert _by_kind(signals, "oauth.discovery.iss-parameter-not-advertised").severity == "info"
    assert _by_kind(signals, "oauth.discovery.request-uri-unregistered").severity == "low"
    registered = analyze_discovery(dict(doc, require_request_uri_registration=True))
    assert "oauth.discovery.request-uri-unregistered" not in _kinds(registered)


@pytest.mark.parametrize("bad", [None, 3, "", "<html>", "[]", "null", "{" * 10_000])
def test_unusable_discovery_input_gives_one_clean_signal(bad):
    assert _kinds(analyze_discovery(bad, source_url=AS)) == ["oauth.discovery.unparseable"]


def test_discovery_with_hostile_value_types_does_not_crash():
    doc = {
        "issuer": ["https://as.example.com"],
        "authorization_endpoint": {"url": 1},
        "token_endpoint": "http://[::1",
        "jwks_uri": 7,
        "response_types_supported": "token",
        "grant_types_supported": [None, 1, {"x": 1}, "implicit"] * 5000,
        "id_token_signing_alg_values_supported": {"none": True},
        "code_challenge_methods_supported": [["plain"]],
        "token_endpoint_auth_methods_supported": 5,
        "registration_endpoint": True,
        3: "non-string key",
    }
    signals = analyze_discovery(doc, source_url=object())
    kinds = _kinds(signals)
    assert "oauth.discovery.issuer-missing" in kinds
    assert "oauth.discovery.implicit-grant" in kinds
    assert "oauth.discovery.implicit-response-types" in kinds
    assert all(isinstance(s, Signal) for s in signals)


def test_discovery_key_names_are_sanitised_before_reaching_titles():
    hostile_key = "x\r\nInjected: 1\x00" + "k" * 500 + "_endpoint"
    signals = analyze_discovery(dict(DISCOVERY, **{hostile_key: "http://as.example.com/x"}))
    signal = _by_kind(signals, "oauth.discovery.plain-http-endpoint")
    assert "\n" not in signal.title and "\x00" not in signal.title and len(signal.title) < 200
    assert "\n" not in signal.location and len(signal.location) <= 80


# --------------------------------------------------------------------------- flow summary

def _code_flow_items(**authz_overrides) -> list:
    token_request = urlencode({"grant_type": "authorization_code", "code": CODE,
                               "redirect_uri": APP_CB, "client_id": "app1",
                               "code_verifier": VERIFIER})
    return [
        ("discovery", json.dumps(DISCOVERY),
         {"source_url": AS + "/.well-known/openid-configuration"}),
        _authz(**authz_overrides),
        f"{APP_CB}?code={CODE}&state={STATE}&iss={quote(AS, safe='')}",
        token_request,
        {"kind": "token_response", "data": TOKEN_RESPONSE, "headers": NO_STORE},
    ]


def test_flow_summary_describes_authorization_code_with_pkce():
    summary = flow_summary(_code_flow_items())
    assert summary["flow"] == "authorization_code_pkce"
    assert summary["flow_label"] == "Authorization code with PKCE"
    assert summary["pkce"] == {"challenge_sent": True, "methods": ["S256"],
                               "verifier_observed": True}
    assert [step["kind"] for step in summary["steps"]] == [
        "discovery", "authorization_request", "callback", "token_request", "token_response"]
    assert [step["index"] for step in summary["steps"]] == [0, 1, 2, 3, 4]
    assert summary["issuer"] == AS and summary["client"]["client_id"] == "app1"
    assert summary["grants_observed"] == ["authorization_code"]
    assert summary["unrecognised"] == [] and not summary["truncated"]
    assert summary["by_severity"]["high"] == 0 and summary["by_severity"]["medium"] == 0
    assert list(summary["by_severity"]) == ["high", "medium", "low", "info"]


def test_flow_summary_groups_candidates_by_stage_with_step_index():
    items = _code_flow_items(state="12345", code_challenge_method="plain")
    summary = flow_summary(items)
    authz = summary["candidates"]["authorization_request"]
    assert {entry["step"] for entry in authz} == {1}
    assert {"oauth.authz.state-short", "oauth.authz.pkce-plain"} <= {e["kind"] for e in authz}
    callback_kinds = {e["kind"] for e in summary["candidates"]["callback"]}
    assert "oauth.callback.state-mismatch" in callback_kinds
    total = sum(len(entries) for entries in summary["candidates"].values())
    assert total == summary["signal_count"] == sum(summary["by_severity"].values())
    assert set(summary["kinds"]) == {e["kind"] for entries in summary["candidates"].values()
                                     for e in entries}
    assert set(summary["candidates"]) <= set(mod._STAGES)


def test_flow_summary_is_json_serialisable_and_redacted():
    summary = flow_summary(_code_flow_items(client_secret=CLIENT_SECRET))
    text = json.dumps(summary, sort_keys=True)
    for secret in SECRETS + (ID_TOKEN,):
        assert secret not in text


def test_flow_summary_is_deterministic():
    first = flow_summary(_code_flow_items(state="12345"))
    second = flow_summary(_code_flow_items(state="12345"))
    assert first == second
    assert json.dumps(first, sort_keys=True) == json.dumps(second, sort_keys=True)
    signals = analyze_authorization_request(_authz(response_type="token", state="1"))
    assert signals == analyze_authorization_request(_authz(response_type="token", state="1"))
    ranks = [s.rank for s in signals]
    assert ranks == sorted(ranks, reverse=True)


def test_flow_summary_passes_issuer_and_nonce_context_across_steps():
    rogue_token = _jwt({"alg": "RS256"}, {"iss": "https://rogue.example", "nonce": "other"})
    items = [
        DISCOVERY,
        _authz(),
        f"{APP_CB}?code={CODE}&state={STATE}&iss=https%3A%2F%2Frogue.example",
        dict(TOKEN_RESPONSE, id_token=rogue_token),
    ]
    summary = flow_summary(items)
    assert "oauth.callback.iss-mismatch" in summary["kinds"]
    assert "oauth.id-token.iss-mismatch" in summary["kinds"]
    assert "oauth.id-token.nonce-mismatch" in summary["kinds"]


def test_flow_summary_implicit_and_hybrid():
    implicit = flow_summary([
        _authz(response_type="token", code_challenge=None, code_challenge_method=None),
        f"{APP_CB}#access_token={ACCESS}&token_type=Bearer&state={STATE}",
    ])
    assert implicit["flow"] == "implicit" and implicit["flow_label"] == "Implicit"
    assert "oauth.callback.token-in-fragment" in implicit["kinds"]
    hybrid = flow_summary([_authz(response_type="code id_token")])
    assert hybrid["flow"] == "hybrid"
    from_callback = flow_summary([f"{APP_CB}#code={CODE}&id_token={ID_TOKEN}&state={STATE}"])
    assert from_callback["flow"] == "hybrid"
    assert flow_summary([f"{APP_CB}#access_token={ACCESS}"])["flow"] == "implicit"


def test_flow_summary_code_flow_without_pkce():
    summary = flow_summary([_authz(code_challenge=None, code_challenge_method=None),
                            f"{APP_CB}?code={CODE}&state={STATE}"])
    assert summary["flow"] == "authorization_code"
    assert summary["pkce"]["challenge_sent"] is False
    assert "oauth.authz.pkce-missing" in summary["kinds"]
    only_callback = flow_summary([f"{APP_CB}?code={CODE}&state={STATE}"])
    assert only_callback["flow"] == "authorization_code"


def test_flow_summary_device_flow():
    device_code, user_code = _tok("dc", 40), "WDJB-MJHT"
    summary = flow_summary([
        {"device_code": device_code, "user_code": user_code, "expires_in": 7200,
         "verification_uri": "http://as.example.com/device",
         "verification_uri_complete": "http://as.example.com/device?user_code=" + user_code},
        urlencode({"grant_type": "urn:ietf:params:oauth:grant-type:device_code",
                   "device_code": device_code, "client_id": "tv-app"}),
        {"access_token": ACCESS, "token_type": "Bearer", "expires_in": 3600},
    ])
    assert summary["flow"] == "device_code"
    assert summary["flow_label"] == "Device authorization"
    device_kinds = {e["kind"] for e in summary["candidates"]["device_authorization"]}
    assert device_kinds == {"oauth.device.verification-uri-http",
                            "oauth.device.verification-uri-complete",
                            "oauth.device.long-expires-in"}
    text = json.dumps(summary)
    assert device_code not in text and user_code not in text and ACCESS not in text
    assert flow_summary([{"device_code": device_code, "user_code": user_code}])["flow"] == \
        "device_code"


def test_flow_summary_client_credentials_and_password_grants():
    body = urlencode({"grant_type": "client_credentials", "client_id": "svc",
                      "client_secret": CLIENT_SECRET, "scope": "api.read"})
    summary = flow_summary([body, {"access_token": ACCESS, "token_type": "Bearer",
                                   "expires_in": 600, "scope": "api.read"}])
    assert summary["flow"] == "client_credentials"
    assert summary["client"]["authentication"] == "client_secret_post"
    assert summary["client"]["public_client_likely"] is False
    assert CLIENT_SECRET not in json.dumps(summary)

    password = flow_summary([{"grant_type": "password", "username": "tester",
                              "password": _tok("pw")}])
    assert password["flow"] == "password"
    assert "oauth.token-request.password-grant" in password["kinds"]
    assert _tok("pw") not in json.dumps(password)
    assert flow_summary(["grant_type=refresh_token&refresh_token=" + REFRESH])["flow"] == \
        "refresh_token"


def test_flow_summary_cross_checks_between_artefacts():
    items = [
        _authz(scope="openid"),
        f"https://app.example.com/other-callback?code={CODE}&state={STATE}",
        urlencode({"grant_type": "authorization_code", "code": CODE,
                   "redirect_uri": "https://app.example.com/other-callback"}),
        dict(TOKEN_RESPONSE, scope="openid admin:org"),
    ]
    summary = flow_summary(items)
    flow_kinds = {e["kind"]: e for e in summary["candidates"]["flow"]}
    assert set(flow_kinds) == {
        "oauth.flow.callback-redirect-differs",
        "oauth.flow.code-verifier-not-observed",
        "oauth.flow.token-redirect-differs",
        "oauth.flow.scope-broader-than-requested",
    }
    assert flow_kinds["oauth.flow.scope-broader-than-requested"]["detail"]["scopes"] == \
        ["admin:org"]
    assert flow_kinds["oauth.flow.callback-redirect-differs"]["step"] == 1
    assert summary["pkce"]["verifier_observed"] is False


def test_flow_summary_infers_public_client_from_native_redirect():
    native = "com.example.app:/oauth2redirect"
    items = [
        _authz(redirect_uri=native),
        f"{native}?code={CODE}&state={STATE}",
        urlencode({"grant_type": "authorization_code", "code": CODE,
                   "code_verifier": VERIFIER, "redirect_uri": native}),
        TOKEN_RESPONSE,
    ]
    summary = flow_summary(items)
    assert summary["client"]["public_client_likely"] is True
    assert summary["client"]["hints"] == ["custom-scheme redirect"]
    refresh = [e for e in summary["candidates"]["token_response"]
               if e["kind"] == "oauth.token.refresh-token-issued"]
    assert refresh[0]["severity"] == "low"

    with_secret = list(items)
    with_secret[2] += "&client_secret=" + CLIENT_SECRET
    embedded = flow_summary(with_secret)
    assert "oauth.flow.secret-in-native-client" in embedded["kinds"]
    assert CLIENT_SECRET not in json.dumps(embedded)


def test_flow_summary_token_request_headers_decide_client_authentication():
    body = urlencode({"grant_type": "authorization_code", "code": CODE})
    basic_header = {"Authorization": "Basic " + "eA=="}
    basic = flow_summary([("token_request", body, {"headers": basic_header})])
    assert basic["client"]["authentication"] == "client_secret_basic"
    none = flow_summary([("token_request", body, {"headers": {"Accept": "application/json"}})])
    assert none["client"]["authentication"] == "none"
    assert none["client"]["public_client_likely"] is True
    in_url = flow_summary([AS + "/token?" + body])
    assert "oauth.token-request.parameters-in-url" in in_url["kinds"]


def test_flow_summary_accepts_parsed_objects_and_single_items():
    req = parse_authorization_request(_authz())
    cb = parse_callback(f"{APP_CB}?code={CODE}&state={STATE}")
    assert flow_summary([req, cb])["flow"] == "authorization_code_pkce"
    assert flow_summary(_authz())["flow"] == "authorization_code_pkce"
    assert flow_summary(req)["steps"][0]["kind"] == "authorization_request"


@pytest.mark.parametrize("items", [[], None, 7, (), {}, [None], ""])
def test_flow_summary_with_nothing_usable(items):
    summary = flow_summary(items)
    assert summary["flow"] == "unknown" and summary["signal_count"] == 0
    assert summary["candidates"] == {} and summary["steps"] == []


def test_flow_summary_lists_unrecognised_items_by_index():
    items = [42, _authz(), "hello world", ("nonsense", "x"), {"unrelated": 1},
             ("callback", None), "{not json", ("token_request", "no_grant=1"), b"\x00\xff"]
    summary = flow_summary(items)
    assert summary["unrecognised"] == [0, 2, 3, 4, 5, 6, 7, 8]
    assert [step["index"] for step in summary["steps"]] == [1]


def test_flow_summary_caps_the_number_of_items():
    summary = flow_summary([_authz()] * (mod.MAX_FLOW_ITEMS + 50))
    assert summary["truncated"] and len(summary["steps"]) == mod.MAX_FLOW_ITEMS


# --------------------------------------------------------------------------- cross-cutting

def _every_signal() -> list:
    signals = []
    signals += analyze_authorization_request(
        _authz(response_type="code id_token token", state="1", nonce=None,
               code_challenge_method="plain", response_mode="query", prompt="none",
               redirect_uri="http://a@evil.test/x/../y?next=//z#f", scope="admin offline_access",
               request_uri="https://x.test/r", client_secret=CLIENT_SECRET),
        known_redirects=[APP_CB])
    signals += analyze_authorization_request(AS + "/authorize?response_type=code&client_id=a")
    signals += analyze_callback(
        f"http://app.example.com/cb?access_token={ACCESS}&refresh_token={REFRESH}"
        f"&code={CODE}&state={STATE}&error=x#id_token={ID_TOKEN}",
        sent_state="zzz", expected_issuer=AS, sent_nonce="other")
    signals += analyze_token_response(
        dict(TOKEN_RESPONSE, expires_in=10 ** 9, token_type="weird"),
        headers={"Content-Type": "text/plain"}, public_client=True, sent_nonce="other",
        expected_issuer="https://x.example")
    signals += analyze_token_response("nope")
    signals += analyze_discovery(
        {"issuer": "http://as.example.com?x", "token_endpoint": "http://t.example.net/token",
         "response_types_supported": ["token"], "grant_types_supported": ["implicit", "password"],
         "id_token_signing_alg_values_supported": ["none"],
         "code_challenge_methods_supported": ["plain"],
         "token_endpoint_auth_methods_supported": ["none"],
         "registration_endpoint": "https://as.example.com/reg",
         "request_uri_parameter_supported": True},
        source_url="https://elsewhere.example/.well-known/openid-configuration")
    signals += analyze_discovery("nope")
    return signals


def test_every_title_is_a_review_candidate_and_never_a_verdict():
    signals = _every_signal()
    assert len({s.kind for s in signals}) >= 45
    for signal in signals:
        assert isinstance(signal, Signal) and signal.analyzer == "oauth_oidc"
        assert signal.kind.startswith("oauth.")
        assert signal.title.endswith(PHRASE)
        lowered = (signal.title + " " + json.dumps(signal.detail)).lower()
        assert "vulnerab" not in lowered and "exploit" not in lowered
        assert signal.references and all(r.startswith("https://") for r in signal.references)
        json.dumps(signal.to_dict())


def test_no_secret_reaches_any_signal_in_the_broad_sample():
    signals = _every_signal()
    _assert_no_leak(signals, *SECRETS, ID_TOKEN)


def test_vendor_shaped_secrets_in_parameters_are_masked():
    stripe_like = "sk_" + "live_" + "a1B2c3D4" * 3
    aws_like = "AK" + "IA" + "1234567890ABCDEF"
    url = _authz(api_key=stripe_like, redirect_uri=f"{APP_CB}?key={aws_like}")
    shown = parse_authorization_request(url).to_dict()
    signals = analyze_authorization_request(url)
    for secret in (stripe_like, aws_like):
        assert secret not in _dump(shown) and secret not in _dump(signals)


def test_hostile_unicode_and_control_characters_are_contained():
    url = AS + "/authorize?response_type=code&state=%00%0d%0a%E2%80%AE&redirect_uri=%0d%0a" \
               "&scope=%ff%fe&client_id=" + quote("\u202eevil\x00<script>")
    signals = analyze_authorization_request(url)
    for signal in signals:
        assert "\n" not in signal.evidence and "\r" not in signal.evidence
        assert "\x00" not in signal.evidence
    cb = analyze_callback("https://[::1/cb?code=%00&state=%zz&error=%0a%0d")
    assert all(isinstance(s, Signal) for s in cb)


@pytest.mark.parametrize("url", [
    "http://[::1", "://", "?", "#", "&&&&", "=", "a=b=c&&=d", "https://x/?%", "\\\\x?response_type",
    "javascript:alert(1)//?response_type=token", "https://as.example.com/authorize?" + "&" * 5000,
])
def test_malformed_urls_never_raise_from_analysis(url):
    assert isinstance(analyze_authorization_request(url), list)
    assert isinstance(analyze_callback(url), list)
    assert isinstance(parse_callback(url).to_dict(), dict)
    assert flow_summary([url])["truncated"] is False


def test_one_megabyte_hostile_inputs_finish_quickly():
    big = 1_000_000
    started = time.perf_counter()
    analyze_authorization_request(AS + "/authorize?response_type=code&state=" + "a" * big)
    analyze_authorization_request(AS + "/authorize?" + "a=%25&" * (big // 6))
    analyze_authorization_request(_authz(redirect_uri="https://a.example/" + "../" * 20_000
                                         + "?" + "next=1&" * 20_000))
    analyze_callback(APP_CB + "#" + "access_token=" + "." * big)
    analyze_callback(APP_CB + "?" + "state=x&" * (big // 8), sent_state="s" * big)
    analyze_token_response("[" * big)
    analyze_token_response('{"access_token": "' + "A" * big + '", "id_token": "'
                           + "eyJ" + "." * big + '"}', headers="Cache-Control: " + "x," * big)
    analyze_token_response({"id_token": "a." * (big // 2), "expires_in": "9" * big})
    analyze_discovery({"issuer": "https://" + "a." * (big // 2),
                       "response_types_supported": ["token " * 1000] * 10_000,
                       "grant_types_supported": "implicit " * big})
    analyze_discovery('{"issuer": "' + "x" * big + '"}', source_url="h" * big)
    flow_summary(["grant_type=" + "x" * big, "{" * big, AS + "/cb?code=" + "%41" * (big // 3)])
    assert time.perf_counter() - started < 2.0


def test_inputs_are_not_mutated():
    doc = json.loads(json.dumps(DISCOVERY))
    response = json.loads(json.dumps(TOKEN_RESPONSE))
    items = _code_flow_items()
    snapshot = json.dumps(items, default=str)
    analyze_discovery(doc)
    analyze_token_response(response, headers=NO_STORE)
    flow_summary(items)
    assert doc == DISCOVERY and response == TOKEN_RESPONSE
    assert json.dumps(items, default=str) == snapshot


def test_module_is_offline_and_exports_its_public_api():
    tree = ast.parse(Path(mod.__file__).read_text(encoding="utf-8"))
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported |= {alias.name.split(".")[0] for alias in node.names}
        elif isinstance(node, ast.ImportFrom):
            imported.add((node.module or "").split(".")[0])
    assert imported <= {"__future__", "ipaddress", "json", "math", "re", "collections",
                        "dataclasses", "typing", "urllib", "raven"}
    for name in mod.__all__:
        assert hasattr(mod, name)
    assert {"parse_authorization_request", "analyze_authorization_request", "parse_callback",
            "analyze_callback", "analyze_token_response", "analyze_discovery",
            "flow_summary"} <= set(mod.__all__)
    assert set(mod.FLOW_LABELS) >= {"authorization_code_pkce", "implicit", "hybrid",
                                    "device_code", "client_credentials"}
