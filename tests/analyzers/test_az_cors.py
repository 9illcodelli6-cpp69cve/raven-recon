"""Passive CORS analyzer: classification, inference limits, hostile input, redaction."""
import json
import time

import pytest

from raven.analyzers.base import Signal, sort_signals
from raven.analyzers.cors import (
    ATTACKER_ORIGIN,
    MAX_OBSERVATIONS,
    CorsObservation,
    analyze_cors,
    plan_cors_probes,
)

URL = "https://api.target.com/v1/me"
ACAO = "Access-Control-Allow-Origin"
ACAC = "Access-Control-Allow-Credentials"


def obs(origin, acao=None, creds=False, url=URL, extra=None, **kw):
    headers = {}
    if acao is not None:
        headers[ACAO] = acao
    if creds:
        headers[ACAC] = "true"
    headers.update(extra or {})
    return CorsObservation(url, origin, headers, **kw)


def kinds(signals):
    return [s.kind for s in signals]


def by_kind(signals, kind):
    found = [s for s in signals if s.kind == kind]
    assert found, f"{kind} not in {kinds(signals)}"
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


# ----------------------------------------------------------------- reflection

def test_credentialed_reflection_is_high_priority():
    signals = analyze_cors(obs(ATTACKER_ORIGIN, ATTACKER_ORIGIN, creds=True))
    top = signals[0]
    assert top.kind == "cors.origin-reflected-with-credentials"
    assert top.severity == "high"
    assert top.location == URL
    assert "Access-Control-Allow-Credentials: true" in top.evidence
    assert top.detail["allow_credentials"] is True


def test_single_noncredentialed_reflection_is_low_and_claims_no_impact():
    signals = analyze_cors(obs("https://partner.io", "https://partner.io"))
    sig = by_kind(signals, "cors.origin-reflected")
    assert sig.severity == "low"
    assert all(s.rank <= 1 for s in signals)
    assert any("no impact is established" in line for line in sig.detail["not_established"])
    text = dump(signals).lower()
    assert "vulnerable" not in text and "exploitable" not in text


def test_single_reflection_states_allowlist_ambiguity_as_inference():
    sig = by_kind(analyze_cors(obs("https://partner.io", "https://partner.io", creds=True)),
                  "cors.origin-reflected-with-credentials")
    assert sig.confidence == pytest.approx(0.85)
    assert any("static allowlist" in line for line in sig.detail["inferred"])
    assert any("equalled the request Origin" in line for line in sig.detail["observed"])


def test_two_distinct_reflected_origins_raise_confidence():
    signals = analyze_cors([
        obs("https://one.io", "https://one.io", creds=True),
        obs("https://two.net", "https://two.net", creds=True),
    ])
    sig = by_kind(signals, "cors.origin-reflected-with-credentials")
    assert sig.confidence == pytest.approx(0.95)
    assert sig.detail["reflected_origins"] == ["https://one.io", "https://two.net"]
    assert sig.detail["observation_count"] == 2


def test_reserved_placeholder_reflection_is_treated_as_strong_evidence():
    sig = by_kind(analyze_cors(obs(ATTACKER_ORIGIN, ATTACKER_ORIGIN)), "cors.origin-reflected")
    assert sig.confidence == pytest.approx(0.95)
    assert any("reserved documentation domain" in line for line in sig.detail["inferred"])


def test_request_credentials_flag_changes_what_is_observed():
    without = by_kind(analyze_cors(obs(ATTACKER_ORIGIN, ATTACKER_ORIGIN, creds=True)),
                      "cors.origin-reflected-with-credentials")
    with_ = by_kind(analyze_cors(obs(ATTACKER_ORIGIN, ATTACKER_ORIGIN, creds=True,
                                     request_had_credentials=True)),
                    "cors.origin-reflected-with-credentials")
    assert any("No captured request carried credentials" in l for l in without.detail["not_established"])
    assert any("carried credentials" in l for l in with_.detail["observed"])
    assert with_.detail["request_had_credentials"] is True


def test_credentialed_and_plain_reflection_are_reported_separately():
    signals = analyze_cors([
        obs("https://one.io", "https://one.io", creds=True),
        obs("https://two.net", "https://two.net"),
    ])
    assert "cors.origin-reflected-with-credentials" in kinds(signals)
    assert "cors.origin-reflected" in kinds(signals)
    assert by_kind(signals, "cors.origin-reflected").detail["reflected_origins"] == ["https://two.net"]


def test_same_origin_echo_is_not_a_reflection_signal():
    signals = analyze_cors(obs("https://api.target.com", "https://api.target.com", creds=True,
                               extra={"Vary": "Origin"}))
    assert signals == []


def test_no_cors_headers_yields_nothing():
    assert analyze_cors(obs(ATTACKER_ORIGIN, extra={"Content-Type": "text/html"})) == []


def test_static_own_origin_with_unrelated_request_origin_yields_nothing():
    assert analyze_cors(obs(ATTACKER_ORIGIN, "https://api.target.com", creds=True)) == []


# ------------------------------------------------------- null / wildcard / etc

def test_null_origin_with_credentials_is_high():
    sig = by_kind(analyze_cors(obs("null", "null", creds=True)), "cors.null-origin-allowed")
    assert sig.severity == "high"
    assert "carried Origin: null" in sig.detail["observed"][0]


def test_null_origin_without_credentials_is_low_and_static_null_is_described():
    sig = by_kind(analyze_cors(obs("https://x.io", "null")), "cors.null-origin-allowed")
    assert sig.severity == "low"
    assert "did not carry Origin: null" in sig.detail["observed"][0]


def test_credentialed_reflection_sorts_before_credentialed_null():
    signals = analyze_cors([
        obs("null", "null", creds=True),
        obs("https://partner.io", "https://partner.io", creds=True),
    ])
    assert kinds(signals)[:2] == ["cors.origin-reflected-with-credentials", "cors.null-origin-allowed"]


def test_wildcard_is_info():
    signals = analyze_cors(obs(None, "*"))
    assert kinds(signals) == ["cors.wildcard-origin"]
    assert signals[0].severity == "info"


def test_wildcard_with_credentials_is_a_misconfiguration_not_a_credentialed_read():
    signals = analyze_cors(obs(ATTACKER_ORIGIN, "*", creds=True))
    assert kinds(signals) == ["cors.wildcard-with-credentials"]
    sig = signals[0]
    assert sig.severity == "low"
    assert any("Browsers refuse the wildcard for credentialed requests" in l for l in sig.detail["inferred"])


def test_http_origin_on_https_resource():
    with_creds = by_kind(analyze_cors(obs("http://api.target.com", "http://api.target.com", creds=True)),
                         "cors.http-origin-allowed")
    without = by_kind(analyze_cors(obs("http://www.target.com", "http://www.target.com")),
                      "cors.http-origin-allowed")
    assert (with_creds.severity, without.severity) == ("medium", "low")


def test_http_origin_on_http_resource_is_not_a_downgrade():
    signals = analyze_cors(obs("http://www.target.com", "http://www.target.com",
                               url="http://api.target.com/x"))
    assert "cors.http-origin-allowed" not in kinds(signals)
    assert "cors.same-site-origin-allowed" in kinds(signals)


def test_same_site_origin_is_info_or_low_never_reflection():
    plain = analyze_cors(obs("https://app.target.com", "https://app.target.com"))
    cred = analyze_cors(obs("https://app.target.com", "https://app.target.com", creds=True))
    assert by_kind(plain, "cors.same-site-origin-allowed").severity == "info"
    assert by_kind(cred, "cors.same-site-origin-allowed").severity == "low"
    assert not any(k.startswith("cors.origin-reflected") for k in kinds(plain + cred))


def test_shared_hosting_tenant_is_not_same_site():
    signals = analyze_cors(obs("https://evil.github.io", "https://evil.github.io", creds=True,
                               url="https://victim.github.io/api"))
    assert signals[0].kind == "cors.origin-reflected-with-credentials"


def test_country_code_second_level_is_not_a_site():
    signals = analyze_cors(obs("https://evil.co.uk", "https://evil.co.uk", creds=True,
                               url="https://shop.target.co.uk/api"))
    assert signals[0].kind == "cors.origin-reflected-with-credentials"


def test_loopback_origin_allowed():
    sig = by_kind(analyze_cors(obs("http://localhost:3000", "http://localhost:3000", creds=True)),
                  "cors.loopback-origin-allowed")
    assert sig.severity == "low"
    assert by_kind(analyze_cors(obs(None, "http://127.0.0.1:8080")),
                   "cors.loopback-origin-allowed").severity == "info"


def test_static_third_party_origin():
    signals = analyze_cors(obs(None, "https://cdn.partner.io", creds=True))
    sig = by_kind(signals, "cors.third-party-origin-allowed")
    assert sig.severity == "low"
    assert sig.detail["basis"] == "static"
    assert sig.detail["allowed_origins"] == ["https://cdn.partner.io"]


# ------------------------------------------------- multi-observation inference

def test_suffix_matching_is_inferred_only_with_a_refused_contrast():
    accepted = obs("https://attackertarget.com", "https://attackertarget.com", creds=True)
    alone = analyze_cors(accepted)
    assert "cors.origin-suffix-match" not in kinds(alone)
    reflected = by_kind(alone, "cors.origin-reflected-with-credentials")
    assert reflected.detail["lookalike_shapes"] == ["suffix"]

    signals = analyze_cors([accepted, obs(ATTACKER_ORIGIN)])
    sig = by_kind(signals, "cors.origin-suffix-match")
    assert sig.severity == "high"
    assert sig.detail["refused_origins"] == [ATTACKER_ORIGIN]
    assert not any(k.startswith("cors.origin-reflected") for k in kinds(signals))
    assert any("inferred from the contrast" in l for l in sig.detail["inferred"])


def test_prefix_matching_inferred():
    signals = analyze_cors([
        obs("https://target.com.attacker.example", "https://target.com.attacker.example"),
        obs(ATTACKER_ORIGIN, "https://api.target.com"),
    ])
    sig = by_kind(signals, "cors.origin-prefix-match")
    assert sig.severity == "low"
    assert sig.detail["accepted_origins"] == ["https://target.com.attacker.example"]


def test_prefix_matching_on_full_host_and_without_dot():
    signals = analyze_cors([
        obs("https://api.target.com.attacker.example", "https://api.target.com.attacker.example"),
        obs("https://target.community", "https://target.community"),
        obs(ATTACKER_ORIGIN),
    ])
    sig = by_kind(signals, "cors.origin-prefix-match")
    assert len(sig.detail["accepted_origins"]) == 2


def test_unescaped_dot_matching_inferred_and_other_shapes_listed():
    signals = analyze_cors([
        obs("https://apixtarget.com", "https://apixtarget.com", creds=True),
        obs(ATTACKER_ORIGIN),
    ])
    sig = by_kind(signals, "cors.origin-unescaped-dot-match")
    assert sig.severity == "high"
    assert sig.detail["consistent_shapes"] == ["suffix", "unescaped-dot"]
    assert "cors.origin-suffix-match" not in kinds(signals)


def test_selective_reflection_is_reported_as_allowlisted_third_party():
    signals = analyze_cors([
        obs("https://partner.io", "https://partner.io", creds=True),
        obs(ATTACKER_ORIGIN),
    ])
    sig = by_kind(signals, "cors.third-party-origin-allowed")
    assert sig.detail["basis"] == "selective-reflection"
    assert "cors.origin-reflected-with-credentials" not in kinds(signals)


def test_contrast_does_not_leak_between_endpoints():
    signals = analyze_cors([
        obs("https://attackertarget.com", "https://attackertarget.com", creds=True),
        obs(ATTACKER_ORIGIN, url="https://api.target.com/other"),
    ])
    assert "cors.origin-suffix-match" not in kinds(signals)
    assert "cors.origin-reflected-with-credentials" in kinds(signals)


def test_query_string_does_not_split_an_endpoint():
    signals = analyze_cors([
        obs("https://attackertarget.com", "https://attackertarget.com", url=URL + "?a=1"),
        obs(ATTACKER_ORIGIN, url=URL + "?b=2"),
    ])
    assert "cors.origin-suffix-match" in kinds(signals)


def test_different_urls_get_their_own_locations():
    signals = analyze_cors([
        obs(None, "*", url="https://a.target.com/x"),
        obs(None, "*", url="https://b.target.com/y"),
    ])
    assert sorted(s.location for s in signals) == ["https://a.target.com/x", "https://b.target.com/y"]


# ------------------------------------------------------------------------ vary

def test_vary_missing_inferred_from_single_reflection():
    sig = by_kind(analyze_cors(obs(ATTACKER_ORIGIN, ATTACKER_ORIGIN)), "cors.vary-origin-missing")
    assert sig.severity == "low"
    assert sig.detail["basis"] == "inferred"
    assert "Vary: (absent)" in sig.evidence


def test_vary_missing_observed_when_acao_differs_across_observations():
    signals = analyze_cors([
        obs("https://app.target.com", "https://app.target.com", extra={"Vary": "Accept-Encoding"}),
        obs("https://www.target.com", "https://www.target.com", extra={"Vary": "Accept-Encoding"}),
    ])
    sig = by_kind(signals, "cors.vary-origin-missing")
    assert sig.detail["basis"] == "observed"
    assert sig.confidence == pytest.approx(0.9)
    assert sig.detail["vary"] == ["accept-encoding"]


@pytest.mark.parametrize("vary", ["Origin", "accept-encoding, ORIGIN", "*", ["Accept", "Origin"]])
def test_vary_origin_present_suppresses_signal(vary):
    signals = analyze_cors(obs(ATTACKER_ORIGIN, ATTACKER_ORIGIN, extra={"Vary": vary}))
    assert "cors.vary-origin-missing" not in kinds(signals)


def test_vary_not_required_for_wildcard_or_static_origin():
    assert "cors.vary-origin-missing" not in kinds(analyze_cors(obs(ATTACKER_ORIGIN, "*")))
    assert "cors.vary-origin-missing" not in kinds(analyze_cors(obs(ATTACKER_ORIGIN, "https://cdn.partner.io")))


def test_vary_missing_is_info_when_response_is_private():
    sig = by_kind(analyze_cors(obs(ATTACKER_ORIGIN, ATTACKER_ORIGIN,
                                   extra={"Cache-Control": "private, max-age=60"})),
                  "cors.vary-origin-missing")
    assert sig.severity == "info"
    assert sig.detail["cache_control"] == ["max-age", "private"]


# ------------------------------------------------------- static header checks

def test_allow_methods_wildcard_and_risky_methods():
    star = by_kind(analyze_cors(obs(None, extra={"Access-Control-Allow-Methods": "*"})),
                   "cors.allow-methods-broad")
    trace = by_kind(analyze_cors(obs(None, extra={"Access-Control-Allow-Methods": "GET, trace"})),
                    "cors.allow-methods-broad")
    assert star.severity == trace.severity == "low"
    assert "TRACE" in trace.detail["reasons"][0]


def test_allow_methods_long_list_is_info_and_normal_list_is_quiet():
    broad = analyze_cors(obs(None, extra={"Access-Control-Allow-Methods": "GET,POST,PUT,PATCH,DELETE,OPTIONS"}))
    assert by_kind(broad, "cors.allow-methods-broad").severity == "info"
    assert analyze_cors(obs(None, extra={"Access-Control-Allow-Methods": "GET, POST, OPTIONS"})) == []


def test_allow_headers_wildcard_long_list_and_odd_names():
    star = by_kind(analyze_cors(obs(None, extra={"Access-Control-Allow-Headers": "*"})),
                   "cors.allow-headers-broad")
    long_list = ", ".join(f"x-h{i}" for i in range(20))
    many = by_kind(analyze_cors(obs(None, extra={"Access-Control-Allow-Headers": long_list})),
                   "cors.allow-headers-broad")
    odd = by_kind(analyze_cors(obs(None, extra={"Access-Control-Allow-Headers": "Content-Type, Cookie"})),
                  "cors.allow-headers-broad")
    assert (star.severity, many.severity, odd.severity) == ("low", "info", "info")
    assert analyze_cors(obs(None, extra={"Access-Control-Allow-Headers": "Content-Type, Authorization"})) == []


@pytest.mark.parametrize("value,kind,severity", [
    ("600", None, None),
    ("7200", None, None),
    ("-1", None, None),
    ("86400", "cors.max-age-long", "info"),
    ("31536000", "cors.max-age-long", "low"),
    ("forever", "cors.max-age-invalid", "info"),
    ("1e9", "cors.max-age-invalid", "info"),
    ("²", "cors.max-age-invalid", "info"),
    ("9" * 400, "cors.max-age-invalid", "info"),
])
def test_max_age(value, kind, severity):
    signals = analyze_cors(obs(None, extra={"Access-Control-Max-Age": value}))
    if kind is None:
        assert signals == []
    else:
        assert kinds(signals) == [kind] and signals[0].severity == severity


def test_expose_headers_sensitive_names_and_wildcard():
    sig = by_kind(analyze_cors(obs(None, "*", extra={
        "Access-Control-Expose-Headers": "X-Request-Id, X-Auth-Token, Set-Cookie"})),
        "cors.expose-headers-sensitive")
    assert sig.severity == "low"
    assert sig.detail["exposed_sensitive"] == ["set-cookie", "x-auth-token"]
    assert sig.detail["permissive_origin_on_same_response"] is True
    star = by_kind(analyze_cors(obs(None, extra={"Access-Control-Expose-Headers": "*"})),
                   "cors.expose-headers-sensitive")
    assert star.severity == "info" and star.detail["wildcard"] is True
    assert analyze_cors(obs(None, extra={"Access-Control-Expose-Headers": "X-Request-Id, ETag"})) == []


def test_private_network_priority_depends_on_origin_policy():
    low = by_kind(analyze_cors(obs(None, "https://api.target.com",
                                   extra={"Access-Control-Allow-Private-Network": "true"})),
                  "cors.private-network-allowed")
    medium = by_kind(analyze_cors(obs(ATTACKER_ORIGIN, ATTACKER_ORIGIN, method="OPTIONS",
                                      extra={"Access-Control-Allow-Private-Network": "true"})),
                     "cors.private-network-allowed")
    assert (low.severity, medium.severity) == ("low", "medium")
    assert medium.detail["methods"] == ["OPTIONS"]
    assert analyze_cors(obs(None, extra={"Access-Control-Allow-Private-Network": "false"})) == []


@pytest.mark.parametrize("acao", [
    "https://*.target.com", "https://api.target.com/", "target.com",
    "https://a.target.com https://b.target.com", "https://a.target.com, https://b.target.com",
    "HTTPS://API.TARGET.COM", "NULL",
])
def test_malformed_allow_origin_is_reported_as_info(acao):
    signals = analyze_cors(obs(ATTACKER_ORIGIN, acao, extra={"Vary": "Origin"}))
    sig = by_kind(signals, "cors.header-malformed")
    assert sig.severity == "info" and sig.detail["header"] == "access-control-allow-origin"


def test_repeated_allow_origin_header_is_malformed_and_not_classified():
    pairs = [(ACAO, ATTACKER_ORIGIN), (ACAO, "https://api.target.com"), (ACAC, "true")]
    signals = analyze_cors(CorsObservation(URL, ATTACKER_ORIGIN, pairs))
    assert kinds(signals) == ["cors.header-malformed"]


@pytest.mark.parametrize("value", ["True", "TRUE", "1", "yes"])
def test_allow_credentials_must_be_exactly_true(value):
    signals = analyze_cors(obs(ATTACKER_ORIGIN, ATTACKER_ORIGIN, extra={ACAC: value}))
    assert "cors.origin-reflected" in kinds(signals)
    assert "cors.origin-reflected-with-credentials" not in kinds(signals)
    assert by_kind(signals, "cors.header-malformed").detail["header"] == "access-control-allow-credentials"


# ------------------------------------------------------------- input handling

def test_accepts_single_observation_iterables_and_none():
    one = obs(None, "*")
    assert kinds(analyze_cors(one)) == kinds(analyze_cors([one])) == kinds(analyze_cors(iter((one,))))
    assert analyze_cors(None) == [] and analyze_cors([]) == []


@pytest.mark.parametrize("bad", ["https://x", b"raw", {"url": URL}, 42, [object()], [None]])
def test_wrong_types_raise_type_error(bad):
    with pytest.raises(TypeError):
        analyze_cors(bad)


@pytest.mark.parametrize("headers", ["Access-Control-Allow-Origin: *", b"raw", 7])
def test_wrong_header_container_raises_type_error(headers):
    with pytest.raises(TypeError):
        analyze_cors(CorsObservation(URL, None, headers))


def test_header_names_are_case_insensitive_and_pairs_or_bytes_work():
    pairs = [(b"ACCESS-CONTROL-ALLOW-ORIGIN", ATTACKER_ORIGIN.encode()),
             ("access-control-allow-credentials", b"true"),
             ("broken",), "junk", None, ("X", None)]
    signals = analyze_cors(CorsObservation(URL, ATTACKER_ORIGIN, pairs))
    assert signals[0].kind == "cors.origin-reflected-with-credentials"


def test_missing_headers_and_odd_scalars_are_tolerated():
    weird = CorsObservation(URL, 12345, None, method=None, status="200")
    assert analyze_cors(weird) == []
    assert weird.to_dict()["method"] == "GET" and weird.to_dict()["status"] is None


@pytest.mark.parametrize("url", ["", None, "not a url", "ftp://target.com/x", "https://[::1", "//target.com/x",
                                 "https://" + "a" * 9000 + ".com/"])
def test_unparsable_url_still_reports_with_capped_confidence(url):
    signals = analyze_cors(obs(ATTACKER_ORIGIN, ATTACKER_ORIGIN, creds=True, url=url))
    sig = by_kind(signals, "cors.origin-reflected-with-credentials")
    assert sig.confidence <= 0.5
    assert any("could not be parsed" in line for line in sig.detail["inferred"])
    assert len(sig.location) <= 300


@pytest.mark.parametrize("origin", [
    "garbage", "https://", "javascript:alert(1)", "https://[::1", "https://a\x00b.com",
    "https://evil.com\r\nX-Injected: 1", "‮https://evil.com", "chrome-extension://abcdef",
])
def test_hostile_origin_values_never_crash_and_stay_single_line(origin):
    signals = analyze_cors(obs(origin, origin, creds=True))
    for sig in signals:
        assert isinstance(sig, Signal)
        for text in strings(sig.to_dict()):
            assert text.isprintable() and len(text) <= 400, repr(text)
    json.loads(dump(signals))


def test_hostile_header_tokens_are_clipped_and_printable_in_detail():
    nasty = "x-token\x00\r\n" + "z" * 3000
    signals = analyze_cors(obs(ATTACKER_ORIGIN, ATTACKER_ORIGIN, creds=True, extra={
        "Access-Control-Expose-Headers": nasty, nasty: "v" * 50,
        "Access-Control-Allow-Headers": "*, " + nasty, "Access-Control-Allow-Methods": "*, " + nasty,
        "Cache-Control": nasty, "Vary": nasty, "Access-Control-Max-Age": nasty,
    }, method=nasty))
    assert len(signals) >= 5
    for sig in signals:
        for text in strings(sig.to_dict()):
            assert text.isprintable() and len(text) <= 400, repr(text[:80])


def test_reflected_garbage_origin_counts_as_reflection():
    signals = analyze_cors(obs("garbage", "garbage", creds=True))
    assert "cors.origin-reflected-with-credentials" in kinds(signals)


def test_ipv6_and_ip_targets():
    v6 = analyze_cors(obs("https://[2001:db8::1]:8443", "https://[2001:db8::1]:8443", creds=True,
                          url="https://[2001:db8::1]:8443/api", extra={"Vary": "Origin"}))
    assert v6 == []
    ip = analyze_cors(obs("https://10.0.0.6", "https://10.0.0.6", creds=True, url="https://10.0.0.5/api"))
    assert ip[0].kind == "cors.origin-reflected-with-credentials"


def test_status_and_method_are_recorded():
    sig = analyze_cors(obs(None, "*", method="options", status=204))[0]
    assert sig.detail["methods"] == ["OPTIONS"] and sig.detail["statuses"] == [204]


def test_observation_cap_is_reported():
    many = [obs(None, "*")] * (MAX_OBSERVATIONS + 3)
    signals = analyze_cors(many)
    trunc = by_kind(signals, "cors.input-truncated")
    assert trunc.detail == {"analysed": MAX_OBSERVATIONS, "ignored": 3}
    assert by_kind(signals, "cors.wildcard-origin").detail["observation_count"] == MAX_OBSERVATIONS


# ------------------------------------------------------------------ redaction

def test_exposed_secret_header_values_are_redacted():
    secret = "tok_live_9f8e7d6c5b4a39281706f5e4d3c2b1a0"
    signals = analyze_cors(obs(ATTACKER_ORIGIN, ATTACKER_ORIGIN, creds=True, extra={
        "Access-Control-Expose-Headers": "X-Auth-Token",
        "X-Auth-Token": secret,
    }))
    sig = by_kind(signals, "cors.expose-headers-sensitive")
    assert "x-auth-token" in sig.detail["present_in_response"]
    assert secret not in dump(signals) and secret[8:] not in dump(signals)


def test_query_string_secrets_and_url_userinfo_never_reach_output():
    url = "https://user:Sup3rS3cretPassw0rd@api.target.com/v1/me?access_token=QUERYSECRET1234567890#frag"
    signals = analyze_cors(obs(ATTACKER_ORIGIN, ATTACKER_ORIGIN, creds=True, url=url))
    text = dump(signals)
    assert signals and "QUERYSECRET1234567890" not in text and "Sup3rS3cretPassw0rd" not in text
    assert signals[0].location == URL


def test_userinfo_in_origin_is_redacted():
    origin = "https://admin:Hunter2Hunter2Hunter2@evil.io"
    signals = analyze_cors(obs(origin, origin, creds=True))
    assert signals and "Hunter2Hunter2Hunter2" not in dump(signals)


def test_observation_to_dict_redacts_and_is_json_serialisable():
    cookie = "session=abcdef0123456789abcdef0123456789"
    o = CorsObservation(URL + "?key=QUERYSECRET1234567890", ATTACKER_ORIGIN,
                        [("Set-Cookie", cookie), (ACAO, "*"), ("Authorization", "Bearer zzzzYYYYxxxxWWWW1234")],
                        method="post", status=200, request_had_credentials=True)
    data = o.to_dict()
    text = json.dumps(data)
    assert cookie not in text and "zzzzYYYYxxxxWWWW1234" not in text and "QUERYSECRET" not in text
    assert data["url"] == URL and data["method"] == "POST" and data["status"] == 200
    assert data["response_headers"]["access-control-allow-origin"] == ["*"]
    assert data["request_had_credentials"] is True


# ------------------------------------------------------ determinism / contract

def _mixed():
    return [
        obs("https://attackertarget.com", "https://attackertarget.com", creds=True),
        obs(ATTACKER_ORIGIN),
        obs("null", "null", url="https://api.target.com/b"),
        obs(None, "*", url="https://api.target.com/c", extra={
            "Access-Control-Allow-Methods": "*", "Access-Control-Max-Age": "99999999",
            "Access-Control-Expose-Headers": "X-Csrf-Token"}),
        obs("http://www.target.com", "http://www.target.com", creds=True, url="https://api.target.com/d"),
    ]


def test_output_is_deterministic_and_independent_of_input_order():
    forward = dump(analyze_cors(_mixed()))
    assert forward == dump(analyze_cors(_mixed()))
    assert forward == dump(analyze_cors(list(reversed(_mixed()))))


def test_output_is_sorted_by_review_priority_and_follows_the_signal_contract():
    signals = analyze_cors(_mixed())
    assert signals == sort_signals(signals)
    assert signals[0].severity == "high"
    for sig in signals:
        assert sig.analyzer == "cors" and sig.kind.startswith("cors.")
        assert len(sig.evidence) <= 300
        for key in ("observed", "inferred", "not_established", "url"):
            assert key in sig.detail
        assert sig.detail["observed"], sig.kind
        assert "vulnerable" not in sig.title.lower()


def test_inputs_are_not_mutated():
    headers = {ACAO: ATTACKER_ORIGIN, "Vary": ["Accept"]}
    snapshot = json.dumps(headers, sort_keys=True)
    analyze_cors(CorsObservation(URL, ATTACKER_ORIGIN, headers))
    assert json.dumps(headers, sort_keys=True) == snapshot


# ---------------------------------------------------------------- performance

def test_one_megabyte_hostile_values_finish_quickly():
    blob = "https://" + ("a." * 500_000) + "attacker.example"
    commas = "," * 1_000_000
    hostile = CorsObservation(
        "https://api.target.com/" + "p" * 1_000_000,
        blob,
        {ACAO: blob, ACAC: "true", "Vary": commas, "Access-Control-Allow-Headers": "x-a," * 250_000,
         "Access-Control-Expose-Headers": commas + "x-token", "Access-Control-Max-Age": "9" * 1_000_000,
         "Access-Control-Allow-Methods": "(" * 1_000_000},
    )
    many_headers = CorsObservation(URL, ATTACKER_ORIGIN, [(f"x-{i}", "v") for i in range(200_000)])
    start = time.perf_counter()
    signals = analyze_cors([hostile, many_headers] + [obs(f"https://o{i}.io", f"https://o{i}.io") for i in range(500)])
    elapsed = time.perf_counter() - start
    assert elapsed < 2.0
    assert signals and len(dump(signals)) < 200_000


# --------------------------------------------------------------- probe planning

def test_plan_lists_expected_origins_without_sending():
    probes = plan_cors_probes("https://api.target.com/v1/me?x=1")
    origins = {p["id"]: p["origin"] for p in probes}
    assert origins == {
        "baseline-same-origin": "https://api.target.com",
        "arbitrary-origin": "https://attacker.example",
        "null-origin": "null",
        "subdomain": "https://raven-probe.api.target.com",
        "prefix-confusion": "https://target.com.attacker.example",
        "prefix-confusion-host": "https://api.target.com.attacker.example",
        "suffix-confusion": "https://attackertarget.com",
        "unescaped-dot": "https://apixtarget.com",
        "http-downgrade": "http://api.target.com",
        "loopback": "http://localhost",
    }
    for p in probes:
        assert p["sent"] is False
        assert p["header"] == "Origin: " + p["origin"]
        assert p["related_signal"].startswith("cors.") and p["tests"] and p["if_echoed"]
    assert len({p["id"] for p in probes}) == len(probes)


def test_plan_for_apex_http_and_ip_targets():
    apex = {p["id"]: p["origin"] for p in plan_cors_probes("https://target.com/")}
    assert apex["suffix-confusion"] == "https://attackertarget.com"
    assert apex["prefix-confusion"] == "https://target.com.attacker.example"
    assert "unescaped-dot" not in apex and "prefix-confusion-host" not in apex
    plain = {p["id"] for p in plan_cors_probes("http://target.com:8080/a")}
    assert "http-downgrade" not in plain
    ip = {p["id"] for p in plan_cors_probes("https://192.0.2.10/")}
    assert ip == {"baseline-same-origin", "arbitrary-origin", "null-origin", "http-downgrade", "loopback"}
    port = {p["id"]: p["origin"] for p in plan_cors_probes("https://api.target.com:8443/")}
    assert port["baseline-same-origin"] == "https://api.target.com:8443"
    assert port["http-downgrade"] == "http://api.target.com"


@pytest.mark.parametrize("bad", ["", "target.com", "ftp://target.com/", "https://user:pw@target.com/",
                                 "https://tar get.com/", None, 5, "https://" + "a" * 9000])
def test_plan_rejects_invalid_urls(bad):
    with pytest.raises(ValueError):
        plan_cors_probes(bad)


def test_planned_probes_round_trip_through_the_analyzer():
    probes = {p["id"]: p for p in plan_cors_probes(URL)}
    # A server that only checks "ends with target.com": accepts the suffix probe, refuses the rest.
    captured = [
        obs(probes["suffix-confusion"]["origin"], probes["suffix-confusion"]["origin"], creds=True),
        obs(probes["arbitrary-origin"]["origin"]),
        obs(probes["prefix-confusion"]["origin"]),
    ]
    signals = analyze_cors(captured)
    assert signals[0].kind == probes["suffix-confusion"]["related_signal"]
    assert plan_cors_probes(URL) == plan_cors_probes(URL)
