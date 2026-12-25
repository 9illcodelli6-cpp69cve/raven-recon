"""Referrer-leak analyzer: policy, URL secrets, cross-origin links, redaction, hostile input."""
import json

import pytest

from raven.analyzers.base import SEVERITIES, Signal
from raven.analyzers.referrer_leak import (
    ANALYZER,
    KINDS,
    MAX_LINKS,
    MAX_RESPONSES,
    CapturedResponse,
    analyze_referrer_leak,
)

PAGE = "https://app.example.test/account/settings"
# A secret-shaped value used only as captured input; it must never be echoed.
SECRET = "s3cr3t-RESET-TOKEN-abcdef0123456789-value"


def run(**kw):
    return analyze_referrer_leak(CapturedResponse(**kw))


def kinds(signals):
    return {s.kind.removeprefix(ANALYZER + ".") for s in signals}


def one(signals, slug):
    found = [s for s in signals if s.kind == f"{ANALYZER}.{slug}"]
    assert len(found) == 1, f"expected exactly one {slug}, got {sorted(kinds(signals))}"
    return found[0]


def dump(signals):
    return json.dumps([s.to_dict() for s in signals], sort_keys=True)


# ----------------------------------------------------------------- contract

def test_module_constants():
    assert ANALYZER == "referrer_leak"
    assert set(KINDS) == {
        "referrer_leak.weak-referrer-policy",
        "referrer_leak.sensitive-data-in-url",
        "referrer_leak.cross-origin-link",
        "referrer_leak.input-truncated",
    }


def test_none_and_empty_yield_nothing():
    assert analyze_referrer_leak(None) == []
    # A page with a strict policy, benign URL and only same-origin links.
    signals = run(
        url=PAGE,
        headers={"Referrer-Policy": "strict-origin-when-cross-origin",
                 "Content-Type": "text/html"},
        body='<a href="/next">next</a><img src="https://app.example.test/logo.png">',
    )
    assert signals == []


def test_signals_use_shared_contract():
    signals = run(
        url=f"https://app.example.test/reset?reset_token={SECRET}",
        headers={"Referrer-Policy": "unsafe-url"},
        body='<a href="https://tracker.example.com/pixel">x</a>',
    )
    assert signals and all(isinstance(s, Signal) for s in signals)
    assert all(s.analyzer == ANALYZER and s.kind.startswith(ANALYZER + ".") for s in signals)
    assert all(s.kind in KINDS for s in signals)
    assert all(s.severity in SEVERITIES and 0.0 <= s.confidence <= 1.0 for s in signals)
    assert all(s.references for s in signals)


# ----------------------------------------------------- Referrer-Policy itself

@pytest.mark.parametrize("value", [
    "unsafe-url",
    "no-referrer-when-downgrade",
    "origin-when-cross-origin",
    None,  # header absent
])
def test_weak_policy_flagged(value):
    headers = {"Content-Type": "text/html"}
    if value is not None:
        headers["Referrer-Policy"] = value
    signals = run(url=PAGE, headers=headers)
    assert "weak-referrer-policy" in kinds(signals)


@pytest.mark.parametrize("value", [
    "no-referrer",
    "same-origin",
    "strict-origin",
    "strict-origin-when-cross-origin",
    "origin",
])
def test_safe_policy_not_flagged(value):
    signals = run(url=PAGE, headers={"Referrer-Policy": value})
    assert "weak-referrer-policy" not in kinds(signals)


def test_last_recognised_value_wins():
    # unknown tokens skipped; the last recognised one decides.
    signals = run(url=PAGE, headers={"Referrer-Policy": "unsafe-url, bogus, no-referrer"})
    assert "weak-referrer-policy" not in kinds(signals)
    signals = run(url=PAGE, headers={"Referrer-Policy": "no-referrer, unsafe-url"})
    wp = one(signals, "weak-referrer-policy")
    assert wp.detail["referrer_policy"] == "unsafe-url"


def test_absent_policy_lower_confidence_than_explicit():
    absent = one(run(url=PAGE, headers={}), "weak-referrer-policy")
    explicit = one(run(url=PAGE, headers={"Referrer-Policy": "unsafe-url"}),
                   "weak-referrer-policy")
    assert absent.confidence < explicit.confidence


# ----------------------------------------------------- sensitive data in URL

@pytest.mark.parametrize("param", [
    "reset_token", "access_token", "sessionid", "apikey", "jwt",
    "auth", "password", "code", "sig",
])
def test_sensitive_param_in_own_url(param):
    signals = run(
        url=f"https://app.example.test/p?{param}={SECRET}",
        headers={"Referrer-Policy": "unsafe-url"},
    )
    sd = one(signals, "sensitive-data-in-url")
    assert sd.detail["in"] == "response-url"
    assert param in sd.detail["parameters"]


def test_benign_url_params_not_flagged():
    signals = run(
        url="https://app.example.test/search?q=shoes&page=2&color=red",
        headers={"Referrer-Policy": "unsafe-url"},
    )
    assert "sensitive-data-in-url" not in kinds(signals)


def test_sensitive_url_more_severe_under_full_url_policy():
    full = one(run(url=f"https://app.example.test/p?token={SECRET}",
                   headers={"Referrer-Policy": "unsafe-url"}),
               "sensitive-data-in-url")
    origin = one(run(url=f"https://app.example.test/p?token={SECRET}",
                     headers={"Referrer-Policy": "origin-when-cross-origin"}),
                 "sensitive-data-in-url")
    assert full.severity == "medium"
    assert origin.severity == "low"


def test_sensitive_param_in_body_link():
    signals = run(
        url=PAGE,
        headers={"Referrer-Policy": "no-referrer"},
        body=f'<a href="https://third.example.com/cb?token={SECRET}">go</a>',
    )
    link_sd = [s for s in signals if s.kind == f"{ANALYZER}.sensitive-data-in-url"]
    assert link_sd and link_sd[0].detail["in"] == "body-link"
    assert link_sd[0].detail["cross_origin"] is True


# -------------------------------------------------------- cross-origin links

def test_cross_origin_link_flagged():
    signals = run(
        url=PAGE,
        headers={"Referrer-Policy": "unsafe-url"},
        body='<img src="https://cdn.other.test/a.js"><a href="https://cdn.other.test/x">x</a>'
             '<a href="/local">local</a>',
    )
    col = one(signals, "cross-origin-link")
    assert col.detail["destination_origin"] == "https://cdn.other.test"
    assert col.detail["link_count"] == 2  # grouped per origin


def test_same_origin_links_not_cross_origin():
    signals = run(
        url=PAGE,
        headers={"Referrer-Policy": "unsafe-url"},
        body='<a href="/a">a</a><a href="https://app.example.test/b">b</a>',
    )
    assert "cross-origin-link" not in kinds(signals)


def test_no_referer_policy_suppresses_cross_origin_link():
    # no-referrer sends no Referer cross-origin, so the link carries nothing.
    signals = run(
        url=PAGE,
        headers={"Referrer-Policy": "no-referrer"},
        body='<a href="https://cdn.other.test/x">x</a>',
    )
    assert "cross-origin-link" not in kinds(signals)


def test_cross_origin_link_more_severe_when_url_is_sensitive():
    sensitive = one(run(
        url=f"https://app.example.test/p?token={SECRET}",
        headers={"Referrer-Policy": "unsafe-url"},
        body='<a href="https://third.example.com/x">x</a>',
    ), "cross-origin-link")
    benign = one(run(
        url="https://app.example.test/p",
        headers={"Referrer-Policy": "unsafe-url"},
        body='<a href="https://third.example.com/x">x</a>',
    ), "cross-origin-link")
    assert sensitive.severity == "medium"
    assert benign.severity == "low"


def test_skip_schemes_are_not_links():
    signals = run(
        url=PAGE,
        headers={"Referrer-Policy": "unsafe-url"},
        body='<a href="mailto:a@b.test">m</a><a href="javascript:void(0)">j</a>'
             '<a href="tel:+100">t</a><a href="#top">top</a>',
    )
    assert "cross-origin-link" not in kinds(signals)


# ------------------------------------------------------------------ redaction

def test_secret_never_appears_in_output():
    signals = run(
        url=f"https://user:pw@app.example.test/reset?reset_token={SECRET}&q=ok",
        headers={"Referrer-Policy": "unsafe-url"},
        body=f'<a href="https://third.example.com/cb?access_token={SECRET}">go</a>'
             f'<img src="https://third.example.com/t.png?sid={SECRET}">',
    )
    blob = dump(signals)
    assert SECRET not in blob
    assert "s3cr3t" not in blob
    assert "user:pw" not in blob
    assert "pw@" not in blob
    # the non-secret query value is still readable context
    assert "q=ok" in blob


def test_evidence_and_titles_are_neutral():
    signals = run(
        url=f"https://app.example.test/p?token={SECRET}",
        headers={"Referrer-Policy": "unsafe-url"},
        body='<a href="https://third.example.com/x">x</a>',
    )
    blob = dump(signals).lower()
    assert "vulnerable" not in blob
    assert "exploitable" not in blob


# ------------------------------------------------------- input handling / caps

def test_accepts_single_object_and_list_equivalently():
    r = CapturedResponse(url=PAGE, headers={"Referrer-Policy": "unsafe-url"})
    assert dump(analyze_referrer_leak(r)) == dump(analyze_referrer_leak([r]))


def test_coerces_mapping_and_string():
    from_map = analyze_referrer_leak({"url": PAGE, "headers": {"Referrer-Policy": "unsafe-url"}})
    assert "weak-referrer-policy" in kinds(from_map)
    # a bare string is treated as a response body
    from_str = analyze_referrer_leak(
        '<a href="https://x.other.test/a">a</a>')
    assert all(isinstance(s, Signal) for s in from_str)


@pytest.mark.parametrize("junk", [123, 4.5, object(), b"\xff\xfe", [1, 2, 3]])
def test_hostile_input_never_raises(junk):
    out = analyze_referrer_leak(junk)
    assert isinstance(out, list)
    assert all(isinstance(s, Signal) for s in out)


def test_junk_items_in_list_are_counted():
    good = CapturedResponse(url=PAGE, headers={"Referrer-Policy": "unsafe-url"})
    signals = analyze_referrer_leak([good, 42, None, object()])
    trunc = one(signals, "input-truncated")
    assert trunc.detail["ignored_items"] == 3


def test_response_count_cap():
    many = [CapturedResponse(url=PAGE, headers={"Referrer-Policy": "unsafe-url"})
            for _ in range(MAX_RESPONSES + 5)]
    signals = analyze_referrer_leak(many)
    trunc = one(signals, "input-truncated")
    assert trunc.detail["dropped_responses"] == 5


def test_link_byte_and_count_cap():
    body = "".join(
        f'<a href="https://h{i}.other.test/p">x</a>' for i in range(MAX_LINKS + 50)
    )
    signals = run(url=PAGE, headers={"Referrer-Policy": "unsafe-url"}, body=body)
    assert "input-truncated" in kinds(signals)
    assert one(signals, "input-truncated").detail["link_truncated"] is True


def test_huge_body_is_bounded(monkeypatch):
    big = '<a href="https://z.other.test/a">a</a>' + ("A" * 5_000_000)
    signals = run(url=PAGE, headers={"Referrer-Policy": "unsafe-url"}, body=big)
    assert isinstance(signals, list)
    assert "cross-origin-link" in kinds(signals)


# --------------------------------------------------- determinism / ordering

def test_determinism_and_order_independence():
    a = CapturedResponse(
        url=f"https://app.example.test/p?token={SECRET}",
        headers={"Referrer-Policy": "unsafe-url"},
        body='<a href="https://a.other.test/x">x</a>')
    b = CapturedResponse(
        url="https://shop.example.test/cart",
        headers={"Referrer-Policy": "no-referrer-when-downgrade"},
        body='<img src="https://b.other.test/y.png">')
    assert dump(analyze_referrer_leak([a, b])) == dump(analyze_referrer_leak([a, b]))
    assert dump(analyze_referrer_leak([a, b])) == dump(analyze_referrer_leak([b, a]))


def test_signals_sorted_by_priority():
    signals = run(
        url=f"https://app.example.test/p?token={SECRET}",
        headers={"Referrer-Policy": "unsafe-url"},
        body='<a href="https://third.example.com/x">x</a>')
    ranks = [s.rank for s in signals]
    assert ranks == sorted(ranks, reverse=True)


def test_duplicate_findings_collapse():
    # the same URL + link captured twice produces no duplicate signals
    r = CapturedResponse(
        url=f"https://app.example.test/p?token={SECRET}",
        headers={"Referrer-Policy": "unsafe-url"},
        body='<a href="https://third.example.com/x">x</a>')
    once = analyze_referrer_leak(r)
    twice = analyze_referrer_leak([r, r])
    assert dump(once) == dump(twice)


def test_header_pair_cap_recorded():
    headers = [("X-Filler", "v")] * 3000 + [("Referrer-Policy", "unsafe-url")]
    signals = run(url=PAGE, headers=headers)
    trunc = one(signals, "input-truncated")
    assert trunc.detail["header_truncated"] is True
