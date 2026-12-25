"""Webhook-receiver surface: endpoint detection, signature/timestamp headers.

Every signal is a REVIEW PRIORITY, never a verdict: these tests check that the
analyzer flags the researcher's own captured webhook requests (by endpoint shape
and header names) without inventing payloads or reading header values, stays
quiet on non-webhook traffic, bounds hostile input, is deterministic and
order-independent, and never leaks a signature or credential value.
"""
import ast
import time

import pytest

from raven.analyzers import webhook_security
from raven.analyzers.base import Signal, sort_signals
from raven.analyzers.webhook_security import (
    ANALYZER,
    KINDS,
    MAX_HEADERS,
    MAX_REQUESTS,
    MAX_SIGNALS,
    SIGNATURE_HEADERS,
    WEBHOOK_PATH_KEYWORDS,
    CapturedRequest,
    analyze_webhook_security,
)

BASE = "https://app.example.com"
# Fake secret-shaped values assembled from pieces: no credential literal exists.
SIG_VALUE = "sha256=" + "a" * 64
FAKE_JWT = "ey" + "J" + "a" * 20 + "." + "b" * 24 + "." + "c" * 24
FAKE_KEY = "sk_" + "live_" + "a" * 24


def req(url=None, **kw):
    return CapturedRequest(url=url, **kw)


def kinds(signals):
    return [s.kind for s in signals]


def of_kind(signals, kind):
    full = f"{ANALYZER}.{kind}"
    return [s for s in signals if s.kind == full]


# --------------------------------------------------------------- module shape

def test_module_constants():
    assert ANALYZER == "webhook_security"
    assert all(k.startswith("webhook_security.") for k in KINDS)
    # Every advertised kind is unique and the KINDS tuple has no duplicates.
    assert len(set(KINDS)) == len(KINDS)


def test_empty_and_none_inputs():
    assert analyze_webhook_security(None) == []
    assert analyze_webhook_security([]) == []
    assert analyze_webhook_security(()) == []


def test_all_emitted_kinds_are_declared():
    """Whatever the analyzer emits across these scenarios must be in KINDS."""
    sigs = []
    sigs += analyze_webhook_security(req(f"{BASE}/webhooks/stripe"))  # no-sig
    sigs += analyze_webhook_security(
        req(f"{BASE}/hooks/gh", headers={"X-Hub-Signature-256": SIG_VALUE,
                                         "X-Hub-Timestamp": "1700000000"}))
    sigs += analyze_webhook_security(
        req(f"{BASE}/callback", headers={"X-Signature": SIG_VALUE}))  # ts-missing
    sigs += analyze_webhook_security("not-a-request-object-just-a-url/hook")
    sigs += analyze_webhook_security([object()])  # ignored
    for s in sigs:
        assert s.kind in KINDS


# --------------------------------------------------------------- happy paths

def test_webhook_endpoint_without_signature_flags_no_signature_header():
    sigs = analyze_webhook_security(
        req(f"{BASE}/api/webhooks/incoming", method="POST",
            headers={"Content-Type": "application/json",
                     "User-Agent": "provider/1.0"}))
    assert of_kind(sigs, "no-signature-header")
    # Context signal is also emitted.
    assert of_kind(sigs, "webhook-endpoint")
    nos = of_kind(sigs, "no-signature-header")[0]
    assert nos.severity == "medium"
    assert "/api/webhooks/incoming" in nos.location


def test_signed_webhook_with_timestamp_is_present_and_not_missing():
    sigs = analyze_webhook_security(
        req(f"{BASE}/hooks/github", method="POST",
            headers={"X-Hub-Signature-256": SIG_VALUE,
                     "X-Hub-Timestamp": "1700000000"}))
    assert of_kind(sigs, "signature-present")
    assert not of_kind(sigs, "timestamp-missing")
    assert not of_kind(sigs, "no-signature-header")
    present = of_kind(sigs, "signature-present")[0]
    assert "x-hub-signature-256" in present.detail["signature_headers"]
    assert present.severity == "info"


def test_signed_webhook_without_timestamp_flags_timestamp_missing():
    sigs = analyze_webhook_security(
        req(f"{BASE}/callback", method="POST",
            headers={"X-Signature": SIG_VALUE}))
    assert of_kind(sigs, "signature-present")
    tm = of_kind(sigs, "timestamp-missing")
    assert tm and tm[0].severity == "low"
    assert not of_kind(sigs, "no-signature-header")


def test_stripe_signature_embeds_timestamp_so_no_timestamp_missing():
    # Stripe's signature header carries its own timestamp; no separate header
    # is expected, so the replay cue is not raised.
    sigs = analyze_webhook_security(
        req(f"{BASE}/webhooks/stripe", method="POST",
            headers={"Stripe-Signature": SIG_VALUE}))
    assert of_kind(sigs, "signature-present")
    assert not of_kind(sigs, "timestamp-missing")


def test_signature_header_makes_non_keyword_path_a_webhook():
    # No webhook keyword in the path, but a signature header is present.
    sigs = analyze_webhook_security(
        req(f"{BASE}/ingest", method="POST",
            headers={"X-Shopify-Hmac-Sha256": SIG_VALUE,
                     "Svix-Timestamp": "1700000000"}))
    assert of_kind(sigs, "webhook-endpoint")
    assert of_kind(sigs, "signature-present")


@pytest.mark.parametrize("kw", list(WEBHOOK_PATH_KEYWORDS))
def test_each_path_keyword_is_detected(kw):
    sigs = analyze_webhook_security(req(f"{BASE}/svc/{kw}/receive"))
    assert of_kind(sigs, "webhook-endpoint")
    assert kw in of_kind(sigs, "webhook-endpoint")[0].detail["path_keywords"]


@pytest.mark.parametrize("hdr", sorted(SIGNATURE_HEADERS))
def test_each_known_signature_header_is_recognised(hdr):
    sigs = analyze_webhook_security(
        req(f"{BASE}/hook", headers={hdr: SIG_VALUE,
                                     "X-Timestamp": "1700000000"}))
    present = of_kind(sigs, "signature-present")
    assert present and hdr in present[0].detail["signature_headers"]


# --------------------------------------------------------------- clean input

def test_non_webhook_endpoint_is_silent():
    sigs = analyze_webhook_security(
        req(f"{BASE}/account/profile", method="GET",
            headers={"Accept": "application/json", "Cookie": "x=1"}))
    assert sigs == []


def test_ordinary_api_traffic_is_silent():
    reqs = [
        req(f"{BASE}/users/42", headers={"Authorization": "Bearer " + FAKE_JWT}),
        req(f"{BASE}/search?q=books"),
        req(f"{BASE}/static/logo.png"),
    ]
    assert analyze_webhook_security(reqs) == []


# --------------------------------------------------------------- input coercion

def test_accepts_single_request_and_list_equivalently():
    one = analyze_webhook_security(req(f"{BASE}/webhook"))
    many = analyze_webhook_security([req(f"{BASE}/webhook")])
    assert kinds(one) == kinds(many)


def test_coerces_mapping_input():
    sigs = analyze_webhook_security(
        {"url": f"{BASE}/webhooks/x", "method": "POST",
         "headers": {"X-Signature": SIG_VALUE}})
    assert of_kind(sigs, "signature-present")


def test_coerces_string_input_as_url():
    sigs = analyze_webhook_security(f"{BASE}/events/stream")
    assert of_kind(sigs, "webhook-endpoint")


def test_header_formats_pair_list_and_dict_list_and_block():
    expected = of_kind(
        analyze_webhook_security(
            req(f"{BASE}/hook", headers={"X-Signature": SIG_VALUE,
                                         "X-Timestamp": "1"})),
        "signature-present")[0].detail["signature_headers"]
    pair = analyze_webhook_security(
        req(f"{BASE}/hook", headers=[("X-Signature", SIG_VALUE),
                                     ("X-Timestamp", "1")]))
    dictlist = analyze_webhook_security(
        req(f"{BASE}/hook",
            headers=[{"name": "X-Signature", "value": SIG_VALUE},
                     {"name": "X-Timestamp", "value": "1"}]))
    block = analyze_webhook_security(
        req(f"{BASE}/hook", headers=f"X-Signature: {SIG_VALUE}\nX-Timestamp: 1"))
    for got in (pair, dictlist, block):
        assert of_kind(got, "signature-present")[0].detail[
            "signature_headers"] == expected


# --------------------------------------------------------------- junk / defensive

@pytest.mark.parametrize("junk", [object(), 123, 4.5, True, None])
def test_junk_items_are_ignored_not_raised(junk):
    sigs = analyze_webhook_security([junk])
    assert of_kind(sigs, "input-ignored")
    # Nothing crashed and no finding kind was emitted for pure junk.
    assert not of_kind(sigs, "no-signature-header")


def test_mixed_valid_and_junk():
    sigs = analyze_webhook_security([req(f"{BASE}/webhook"), object(), 7])
    assert of_kind(sigs, "webhook-endpoint")
    assert of_kind(sigs, "input-ignored")[0].detail["ignored_items"] == 2


def test_bad_url_and_empty_headers_do_not_raise():
    for bad in [req(url=None, headers=None),
                req(url="://::::"),
                req(url=12345),
                req(url=f"{BASE}/hook", headers=object()),
                req(url=f"{BASE}/hook", headers=12345)]:
        assert isinstance(analyze_webhook_security(bad), list)


def test_non_iterable_single_object_is_handled():
    assert isinstance(analyze_webhook_security(req(f"{BASE}/hook")), list)


# --------------------------------------------------------------- caps

def test_request_cap_truncation():
    # Non-webhook URLs produce no findings, so the request cap (not the signal
    # cap) is what trips here.
    many = [req(f"{BASE}/account/{i}") for i in range(MAX_REQUESTS + 5)]
    sigs = analyze_webhook_security(many)
    trunc = of_kind(sigs, "input-truncated")
    assert trunc and trunc[0].detail["dropped_requests"] == 5


def test_signal_cap_truncation():
    # Each distinct endpoint yields a webhook-endpoint + no-signature-header.
    many = [req(f"{BASE}/webhook/{i}") for i in range(MAX_SIGNALS)]
    sigs = analyze_webhook_security(many)
    findings = [s for s in sigs if not s.kind.endswith(
        ("input-truncated", "input-ignored"))]
    assert len(findings) <= MAX_SIGNALS
    assert of_kind(sigs, "input-truncated")[0].detail["signal_cap_reached"]


def test_header_count_cap_does_not_raise():
    big = {f"X-H-{i}": str(i) for i in range(MAX_HEADERS + 50)}
    big["X-Signature"] = SIG_VALUE
    sigs = analyze_webhook_security(req(f"{BASE}/hook", headers=big))
    assert isinstance(sigs, list)


def test_oversized_url_is_bounded():
    huge = f"{BASE}/webhook/" + "a" * 100_000
    sigs = analyze_webhook_security(req(huge))
    assert of_kind(sigs, "webhook-endpoint")
    for s in sigs:
        assert len(s.location) <= 300
        assert len(s.evidence) <= 300


# --------------------------------------------------------------- determinism

def test_deterministic_repeat():
    reqs = [
        req(f"{BASE}/webhooks/a", headers={"X-Signature": SIG_VALUE}),
        req(f"{BASE}/hooks/b"),
        req(f"{BASE}/callback/c", headers={"Stripe-Signature": SIG_VALUE}),
    ]
    a = [s.to_dict() for s in analyze_webhook_security(reqs)]
    b = [s.to_dict() for s in analyze_webhook_security(reqs)]
    assert a == b


def test_order_independence():
    reqs = [
        req(f"{BASE}/webhooks/a", headers={"X-Signature": SIG_VALUE}),
        req(f"{BASE}/hooks/b"),
        req(f"{BASE}/callback/c", headers={"X-Hub-Signature-256": SIG_VALUE,
                                           "X-Hub-Timestamp": "1"}),
    ]
    forward = sort_signals(analyze_webhook_security(reqs))
    backward = sort_signals(analyze_webhook_security(list(reversed(reqs))))
    assert [s.kind for s in forward] == [s.kind for s in backward]
    assert {s.location for s in forward} == {s.location for s in backward}


def test_duplicate_requests_deduped():
    one = req(f"{BASE}/webhook")
    sigs = analyze_webhook_security([one, one, one])
    assert len(of_kind(sigs, "no-signature-header")) == 1
    assert len(of_kind(sigs, "webhook-endpoint")) == 1


# --------------------------------------------------------------- neutral wording

def test_neutral_wording_in_titles_and_detail():
    reqs = [
        req(f"{BASE}/webhook"),
        req(f"{BASE}/hook", headers={"X-Signature": SIG_VALUE}),
    ]
    sigs = analyze_webhook_security(reqs)
    assert sigs
    banned = ("vulnerable", "exploit", "exploitable")
    for s in sigs:
        hay = (s.title + " " + repr(s.detail)).lower()
        for word in banned:
            assert word not in hay
        assert s.detail["not_established"]


def test_severities_are_valid():
    sigs = analyze_webhook_security([
        req(f"{BASE}/webhook"),
        req(f"{BASE}/hook", headers={"X-Signature": SIG_VALUE}),
        req(f"{BASE}/notify", headers={"Stripe-Signature": SIG_VALUE}),
    ])
    for s in sigs:
        assert s.severity in ("info", "low", "medium", "high")


# --------------------------------------------------------------- redaction

def test_signature_value_never_appears_in_output():
    sigs = analyze_webhook_security(
        req(f"{BASE}/webhooks/stripe", method="POST",
            headers={"Stripe-Signature": SIG_VALUE,
                     "X-Signature": SIG_VALUE,
                     "Authorization": "Bearer " + FAKE_JWT}))
    blob = repr([s.to_dict() for s in sigs])
    assert SIG_VALUE not in blob
    assert FAKE_JWT not in blob
    assert "a" * 64 not in blob


def test_credential_shaped_query_not_echoed():
    # A token in the captured URL query must not survive into output
    # (locations/evidence strip the query entirely).
    sigs = analyze_webhook_security(
        req(f"{BASE}/webhook?access_token={FAKE_KEY}"))
    blob = repr([s.to_dict() for s in sigs])
    assert FAKE_KEY not in blob
    assert "access_token" not in blob


def test_offline_source_has_no_network_or_io_imports():
    with open(webhook_security.__file__, "r", encoding="utf-8") as fh:
        tree = ast.parse(fh.read())
    banned = {"socket", "requests", "httpx", "subprocess", "pickle"}
    banned_sub = {"urllib.request"}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                assert a.name not in banned
                assert a.name not in banned_sub
        elif isinstance(node, ast.ImportFrom):
            assert (node.module or "") not in banned
            assert (node.module or "") not in banned_sub


# --------------------------------------------------------------- perf sanity

def test_runs_quickly_on_many_requests():
    reqs = [req(f"{BASE}/webhook/{i}",
                headers={"X-Signature": SIG_VALUE}) for i in range(1000)]
    start = time.perf_counter()
    sigs = analyze_webhook_security(reqs)
    assert time.perf_counter() - start < 5.0
    assert all(isinstance(s, Signal) for s in sigs)
