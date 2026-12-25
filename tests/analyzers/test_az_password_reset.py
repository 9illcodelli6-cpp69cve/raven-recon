"""Password-reset-flow review surface: host-override on reset, token-in-link,
reset endpoint, user-param-only.

Every signal is a REVIEW PRIORITY, never a verdict: these tests check that the
analyzer flags the researcher's OWN captured reset requests/responses (a Host or
forwarding header whose host differs from the canonical host, a reset token in a
link's query, a reset endpoint, a reset keyed only by an e-mail) without crafting
a poisoned host or an example reset link, that it stays scoped to reset / forgot
endpoints, stays quiet on clean input, bounds hostile input, and never prints a
reset token or a credential.
"""
import json

import pytest

from raven.analyzers import password_reset
from raven.analyzers.base import Signal, sort_signals
from raven.analyzers.password_reset import (
    ANALYZER,
    KINDS,
    MAX_REQUESTS,
    MAX_SIGNALS,
    OVERRIDE_HEADERS,
    RESET_KEYWORDS,
    CapturedRequest,
    analyze_password_reset,
)

BASE = "https://app.example.com"
# Fake secrets assembled from pieces so no credential-shaped literal exists here.
TOKEN = "RESETtok" + "3" * 24
SECRET = "S3cr" + "etSessionValue" + "9" * 10
FAKE_JWT = "ey" + "J" + "a" * 20 + "." + "b" * 24 + "." + "c" * 24
FAKE_KEY = "sk_" + "live_" + "a" * 24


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


# ------------------------------------------------------------- reset endpoint

@pytest.mark.parametrize("path", ["/reset", "/account/forgot-password",
                                  "/recover", "/api/password/reset", "/ForgotPassword"])
def test_reset_endpoint_detected_for_each_keyword_path(path):
    sigs = analyze_password_reset(req(f"{BASE}{path}", method="POST"))
    s = by_kind(sigs, "reset-endpoint")
    assert s.severity == "info"
    assert s.detail["matched_keyword"] in RESET_KEYWORDS


def test_non_reset_endpoint_is_silent():
    assert analyze_password_reset(req(f"{BASE}/api/profile", method="POST",
                                      headers={"Host": "evil.example"})) == []


# --------------------------------------------------- host override on reset

def test_forwarded_host_on_reset_differs_is_high():
    s = by_kind(
        analyze_password_reset(req(f"{BASE}/reset", method="POST",
                                   headers={"X-Forwarded-Host": "attacker.example"})),
        "host-override-on-reset")
    assert s.severity == "high"
    assert s.detail["header"] == "x-forwarded-host"
    assert s.detail["differs_from_canonical"] is True


@pytest.mark.parametrize("header", sorted(OVERRIDE_HEADERS))
def test_each_override_header_flagged_on_reset(header):
    s = by_kind(
        analyze_password_reset(req(f"{BASE}/forgot", method="POST",
                                   headers={header: "attacker.example"})),
        "host-override-on-reset")
    assert s.detail["header"] == header.lower()


def test_host_header_differing_from_canonical_is_medium():
    s = by_kind(
        analyze_password_reset(req(f"{BASE}/reset", method="POST",
                                   headers={"Host": "attacker.example"})),
        "host-override-on-reset")
    assert s.severity == "medium"
    assert s.detail["header"] == "host"


def test_matching_host_header_is_not_overridden():
    # Host equal to the connection target raises no override signal.
    sigs = analyze_password_reset(req(f"{BASE}/reset", method="POST",
                                      headers={"Host": "app.example.com"}))
    assert not [s for s in sigs if s.kind == f"{ANALYZER}.host-override-on-reset"]


def test_forwarded_host_without_canonical_is_still_flagged_medium():
    # Path-only URL: no connection host to compare against, header still worth review.
    s = by_kind(
        analyze_password_reset(req("/password/reset", method="POST",
                                   headers={"X-Host": "anything.example"})),
        "host-override-on-reset")
    assert s.severity == "medium"
    assert s.detail["differs_from_canonical"] is False


def test_override_header_on_non_reset_path_is_silent():
    assert analyze_password_reset(req(f"{BASE}/search",
                                      headers={"X-Forwarded-Host": "x.example"})) == []


# --------------------------------------------------------- reset token in url

def test_reset_token_in_captured_url():
    s = by_kind(
        analyze_password_reset(req(f"{BASE}/reset-password?token={TOKEN}")),
        "reset-token-in-url")
    assert s.detail["source"] == "url"
    assert "token" in [k.lower() for k in s.detail["token_param_names"]]


def test_reset_token_in_response_body_link():
    body = (f'<a href="{BASE}/account/reset?reset_token={TOKEN}">Reset your password</a>')
    s = by_kind(
        analyze_password_reset(req(f"{BASE}/forgot", method="POST",
                                   body="email=user%40example.com",
                                   response_body=body)),
        "reset-token-in-url")
    assert s.detail["source"] == "response-body"


def test_reset_token_value_never_appears_in_output():
    sigs = analyze_password_reset(req(f"{BASE}/reset?token={TOKEN}",
                                      response_body=f"{BASE}/reset?code={TOKEN}"))
    blob = dump(sigs)
    assert TOKEN not in blob
    assert "3" * 24 not in blob


def test_non_reset_link_with_token_in_body_is_ignored():
    # A token in a non-reset link path is out of this analyzer's scope.
    body = f'{BASE}/newsletter?token={TOKEN}'
    sigs = analyze_password_reset(req(f"{BASE}/home", response_body=body))
    assert not [s for s in sigs if s.kind == f"{ANALYZER}.reset-token-in-url"]


# ----------------------------------------------------------- user param only

def test_user_param_only_on_reset_initiation():
    s = by_kind(
        analyze_password_reset(req(f"{BASE}/forgot-password", method="POST",
                                   body="email=victim%40example.com",
                                   content_type="application/x-www-form-urlencoded")),
        "user-param-only")
    assert s.severity == "info"
    assert "email" in s.detail["identity_params"]


def test_user_param_only_suppressed_when_token_present():
    sigs = analyze_password_reset(
        req(f"{BASE}/reset", method="POST",
            body="email=victim%40example.com&token=" + TOKEN,
            content_type="application/x-www-form-urlencoded"))
    assert not [s for s in sigs if s.kind == f"{ANALYZER}.user-param-only"]


def test_user_param_only_from_json_body():
    s = by_kind(
        analyze_password_reset(req(f"{BASE}/api/forgot", method="POST",
                                   body='{"email":"a@example.com"}',
                                   content_type="application/json")),
        "user-param-only")
    assert "email" in s.detail["identity_params"]


# --------------------------------------------------------------- input shapes

def test_accepts_single_object_and_list_equivalently():
    one = analyze_password_reset(req(f"{BASE}/reset", headers={"X-Host": "e.example"}))
    many = analyze_password_reset([req(f"{BASE}/reset", headers={"X-Host": "e.example"})])
    assert dump(one) == dump(many)


def test_accepts_dict_and_url_string_coercion():
    from_dict = analyze_password_reset({"url": f"{BASE}/reset?token={TOKEN}"})
    from_str = analyze_password_reset(f"{BASE}/reset?token={TOKEN}")
    assert [s.kind for s in from_dict] == [s.kind for s in from_str]
    assert by_kind(from_dict, "reset-token-in-url")


def test_none_and_empty_are_empty():
    assert analyze_password_reset(None) == []
    assert analyze_password_reset([]) == []


def test_junk_items_skipped_not_raised():
    sigs = analyze_password_reset([123, object(), None, req(f"{BASE}/reset")])
    assert by_kind(sigs, "reset-endpoint")
    trunc = by_kind(sigs, "input-truncated")
    assert trunc.detail["ignored_items"] >= 2


def test_bad_header_block_does_not_raise():
    # Pasted header block + binary-ish body must not raise.
    sigs = analyze_password_reset(req(
        f"{BASE}/reset", method="POST",
        headers="X-Forwarded-Host: h.example\nGarbage line no colon\n: empty",
        body=b"\x00\x01\x02 email=a@example.com"))
    assert by_kind(sigs, "host-override-on-reset")


# ----------------------------------------------------------------- caps

def test_request_count_cap_truncates():
    # Identical reset endpoint: findings dedup to one signal, so only the request
    # count cap (not the signal cap) can truncate here.
    reqs = [req(f"{BASE}/reset") for _ in range(MAX_REQUESTS + 5)]
    sigs = analyze_password_reset(reqs)
    t = by_kind(sigs, "input-truncated")
    assert t.detail["dropped_requests"] == 5
    assert t.detail["signal_cap_reached"] is False


def test_signal_cap_truncates():
    reqs = [req(f"{BASE}/reset", headers={"X-Forwarded-Host": f"h{i}.example"})
            for i in range(MAX_SIGNALS + 50)]
    sigs = analyze_password_reset(reqs)
    assert len([s for s in sigs if s.kind != f"{ANALYZER}.input-truncated"]) <= MAX_SIGNALS
    assert by_kind(sigs, "input-truncated").detail["signal_cap_reached"] is True


def test_oversized_body_bounded():
    big = (f'<a href="{BASE}/reset?token={TOKEN}">x</a>' + "A" * 5_000_000)
    sigs = analyze_password_reset(req(f"{BASE}/forgot", response_body=big))
    assert by_kind(sigs, "reset-token-in-url")  # still found, no error/hang
    assert TOKEN not in dump(sigs)


# ------------------------------------------------- determinism / neutrality

def test_deterministic_and_order_independent():
    a = req(f"{BASE}/reset", headers={"X-Forwarded-Host": "one.example"})
    b = req(f"{BASE}/forgot-password", method="POST", body="email=x%40example.com",
            content_type="application/x-www-form-urlencoded")
    assert dump(analyze_password_reset([a, b])) == dump(analyze_password_reset([a, b]))
    assert dump(sort_signals(analyze_password_reset([a, b]))) == \
        dump(sort_signals(analyze_password_reset([b, a])))


def test_neutral_wording_no_verdict_language():
    reqs = [
        req(f"{BASE}/reset?token={TOKEN}", headers={"X-Forwarded-Host": "e.example"}),
        req(f"{BASE}/forgot", method="POST", body="email=a%40example.com",
            content_type="application/x-www-form-urlencoded",
            response_body=f'{BASE}/reset?code={TOKEN}'),
    ]
    sigs = analyze_password_reset(reqs)
    for s in sigs:
        assert "vulnerable" not in s.title.lower()
        assert "exploitable" not in s.title.lower()
    blob = dump(sigs).lower()
    assert "vulnerable" not in blob
    assert "exploitable" not in blob


def test_every_emitted_kind_is_declared():
    reqs = [
        req(f"{BASE}/reset?token={TOKEN}", headers={"X-Forwarded-Host": "e.example"}),
        req(f"{BASE}/forgot", method="POST", body="email=a%40example.com",
            content_type="application/x-www-form-urlencoded"),
    ]
    for s in analyze_password_reset(reqs):
        assert s.kind in KINDS
    assert all(k.startswith(ANALYZER + ".") for k in KINDS)


def test_credential_shaped_values_not_leaked():
    sigs = analyze_password_reset(req(
        f"{BASE}/reset?token={TOKEN}&apikey={FAKE_KEY}&jwt={FAKE_JWT}",
        headers={"X-Forwarded-Host": "e.example", "Cookie": SECRET},
        response_body=f'session={SECRET} {BASE}/reset?reset_token={TOKEN}'))
    blob = dump(sigs)
    for secret in (TOKEN, FAKE_KEY, FAKE_JWT, SECRET):
        assert secret not in blob


def test_signals_carry_references_and_detail_shape():
    s = by_kind(analyze_password_reset(req(f"{BASE}/reset",
                                           headers={"X-Forwarded-Host": "e.example"})),
                "host-override-on-reset")
    assert s.references
    for key in ("observed", "inferred", "not_established", "next_steps"):
        assert isinstance(s.detail[key], list) and s.detail[key]
    assert isinstance(s, Signal)
