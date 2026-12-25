"""Web-cache-deception review surface: authed + static-looking path, cacheable
authed responses, shared-cache hints, redaction, caps and determinism.

Every signal is a REVIEW PRIORITY, never a verdict. These tests check that the
analyzer flags the researcher's OWN captured request/response pairs (an
authenticated request whose response is cacheable, served under a static-looking
or path-confusion URL) without inventing paths or payloads, stays quiet on clean
input, bounds hostile input, is deterministic and order-independent, keeps
wording neutral, and never leaks a credential value.
"""
import json

import pytest

from raven.analyzers import cache_deception
from raven.analyzers.base import Signal
from raven.analyzers.cache_deception import (
    ANALYZER,
    AUTH_HEADERS,
    KINDS,
    MAX_RESPONSES,
    MAX_SIGNALS,
    STATIC_EXTENSIONS,
    CapturedResponse,
    analyze_cache_deception,
)

BASE = "https://shop.example.com"

# A credential-shaped value so we can assert it is never echoed verbatim.
SECRET = "sessio" + "nId" + "A1B2C3D4E5F6" + "9" * 12


def resp(**kw):
    return CapturedResponse(**kw)


def kinds(signals):
    return [s.kind for s in signals]


def by_kind(signals, kind):
    full = kind if kind.startswith(ANALYZER) else f"{ANALYZER}.{kind}"
    found = [s for s in signals if s.kind == full]
    assert found, f"{full} not in {kinds(signals)}"
    return found[0]


def has_kind(signals, kind):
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


def all_text(signals):
    return list(strings([s.to_dict() for s in signals]))


# ------------------------------------------------------------ module contract

def test_module_constants():
    assert ANALYZER == "cache_deception"
    assert all(k.startswith("cache_deception.") for k in KINDS)
    assert len(KINDS) == len(set(KINDS))
    for expected in (
        "cache_deception.static-looking-authed-path",
        "cache_deception.cacheable-authed-response",
        "cache_deception.cache-hint",
        "cache_deception.input-truncated",
        "cache_deception.input-ignored",
    ):
        assert expected in KINDS
    assert "cookie" in AUTH_HEADERS and "authorization" in AUTH_HEADERS
    assert "css" in STATIC_EXTENSIONS and "js" in STATIC_EXTENSIONS


def test_all_signals_use_the_module_analyzer_id():
    signals = analyze_cache_deception(
        resp(
            url=f"{BASE}/account/profile.css",
            headers={"Cookie": SECRET},
            response_headers={"Cache-Control": "public, max-age=600", "X-Cache": "HIT"},
            status=200,
        )
    )
    assert signals
    assert all(isinstance(s, Signal) for s in signals)
    assert all(s.analyzer == ANALYZER for s in signals)
    assert all(s.kind in KINDS for s in signals)


# ------------------------------------------------------------ happy path

def test_static_looking_authed_path_flagged():
    signals = analyze_cache_deception(
        resp(
            url=f"{BASE}/account/settings/style.css",
            headers={"Cookie": SECRET},
            response_headers={"Cache-Control": "public, max-age=3600"},
            status=200,
        )
    )
    sig = by_kind(signals, "static-looking-authed-path")
    assert sig.detail["observed"]["static_extension"] == "css"
    assert "cookie" in sig.detail["observed"]["request_authenticated_via"]
    # a cacheable (not yet hit) response is a medium review priority
    assert sig.severity == "medium"


def test_static_segment_counts_as_static_looking():
    signals = analyze_cache_deception(
        resp(
            url=f"{BASE}/static/me/dashboard",
            headers={"Authorization": "Bearer " + SECRET},
            response_headers={"Cache-Control": "max-age=120"},
            status=200,
        )
    )
    sig = by_kind(signals, "static-looking-authed-path")
    assert sig.detail["observed"]["static_segment"] == "static"
    assert "authorization" in sig.detail["observed"]["request_authenticated_via"]


@pytest.mark.parametrize(
    "path",
    [
        "/account;.css",
        "/me%2e%2e/x.js",
        "/profile%2fstatic",
        "/orders%00.css",
        "/wallet\\style",
    ],
)
def test_path_confusion_suffix_flagged(path):
    signals = analyze_cache_deception(
        resp(
            url=f"{BASE}{path}",
            headers={"Cookie": SECRET},
            response_headers={"Cache-Control": "public"},
            status=200,
        )
    )
    sig = by_kind(signals, "static-looking-authed-path")
    assert sig.detail["observed"]["path_confusion"], sig.detail


def test_hit_on_static_authed_path_is_high():
    signals = analyze_cache_deception(
        resp(
            url=f"{BASE}/me/avatar.png",
            headers={"Cookie": SECRET},
            response_headers={"Cache-Control": "public, max-age=600", "Age": "42"},
            status=200,
        )
    )
    sig = by_kind(signals, "static-looking-authed-path")
    assert sig.severity == "high"
    assert sig.detail["observed"]["shared_cache_hit"] in (True, False)


def test_cacheable_authed_response_without_static_path():
    signals = analyze_cache_deception(
        resp(
            url=f"{BASE}/api/me",
            headers={"Cookie": SECRET},
            response_headers={"Cache-Control": "public, max-age=300"},
            status=200,
        )
    )
    assert has_kind(signals, "cacheable-authed-response")
    # a plain /api/me path is not static-looking
    assert not has_kind(signals, "static-looking-authed-path")


def test_cacheable_authed_response_high_on_live_hit():
    signals = analyze_cache_deception(
        resp(
            url=f"{BASE}/account/overview",
            headers={"Authorization": "Bearer " + SECRET},
            response_headers={"CF-Cache-Status": "HIT", "Age": "10"},
            status=200,
        )
    )
    sig = by_kind(signals, "cacheable-authed-response")
    assert sig.severity == "high"


def test_cache_hint_is_info_and_present():
    signals = analyze_cache_deception(
        resp(
            url=f"{BASE}/account/home",
            headers={"Cookie": SECRET},
            response_headers={"X-Cache": "HIT", "Age": "5"},
            status=200,
        )
    )
    hint = by_kind(signals, "cache-hint")
    assert hint.severity == "info"
    assert "x-cache" in hint.detail["observed"]["markers"]


# ------------------------------------------------------------ clean input

def test_private_response_is_not_flagged():
    # Cache-Control: private is the CORRECT behaviour for a personalized page.
    signals = analyze_cache_deception(
        resp(
            url=f"{BASE}/account/profile.css",
            headers={"Cookie": SECRET},
            response_headers={"Cache-Control": "private, no-store"},
            status=200,
        )
    )
    assert not has_kind(signals, "static-looking-authed-path")
    assert not has_kind(signals, "cacheable-authed-response")


def test_unauthenticated_static_asset_is_quiet():
    # No Cookie/Authorization -> not a deception setup, even on a .css path.
    signals = analyze_cache_deception(
        resp(
            url=f"{BASE}/static/app.css",
            headers={"Accept": "text/css"},
            response_headers={"Cache-Control": "public, max-age=86400"},
            status=200,
        )
    )
    assert not has_kind(signals, "static-looking-authed-path")
    assert not has_kind(signals, "cacheable-authed-response")


def test_authed_dynamic_uncacheable_is_quiet():
    signals = analyze_cache_deception(
        resp(
            url=f"{BASE}/account/overview",
            headers={"Cookie": SECRET},
            response_headers={"Cache-Control": "no-store", "Content-Type": "text/html"},
            status=200,
        )
    )
    assert signals == []


def test_empty_and_none_inputs():
    assert analyze_cache_deception([]) == []
    assert analyze_cache_deception(None) == []


# ------------------------------------------------------------ redaction

def test_credential_values_never_leak():
    signals = analyze_cache_deception(
        [
            resp(
                url=f"{BASE}/account/x.css",
                headers={"Cookie": SECRET, "Authorization": "Bearer " + SECRET},
                response_headers={
                    "Cache-Control": "public, max-age=600",
                    "Set-Cookie": "sid=" + SECRET,
                    "X-Cache": "HIT",
                },
                status=200,
            )
        ]
    )
    assert signals
    blob = dump(signals)
    assert SECRET not in blob
    assert "Bearer " + SECRET not in blob


def test_auth_reported_by_presence_only():
    sig = by_kind(
        analyze_cache_deception(
            resp(
                url=f"{BASE}/me/pic.png",
                headers={"Cookie": SECRET},
                response_headers={"Cache-Control": "public"},
                status=200,
            )
        ),
        "static-looking-authed-path",
    )
    assert sig.detail["observed"]["request_authenticated_via"] == ["cookie"]
    assert SECRET not in dump([sig])


# ------------------------------------------------------------ neutral wording

def test_no_verdict_language():
    signals = analyze_cache_deception(
        [
            resp(
                url=f"{BASE}/account/profile.css",
                headers={"Cookie": SECRET},
                response_headers={"Cache-Control": "public, max-age=600", "X-Cache": "HIT"},
                status=200,
            )
        ]
    )
    for s in signals:
        lowered = (s.title + " " + json.dumps(s.detail)).lower()
        assert "vulnerable" not in lowered
        assert "exploitable" not in lowered
    # titles stay neutral
    for s in signals:
        assert "vulnerable" not in s.title.lower()
        assert "exploitable" not in s.title.lower()


def test_signals_carry_references():
    signals = analyze_cache_deception(
        resp(
            url=f"{BASE}/account/x.css",
            headers={"Cookie": SECRET},
            response_headers={"Cache-Control": "public, max-age=600"},
            status=200,
        )
    )
    assert signals
    assert all(s.references for s in signals)


# ------------------------------------------------------------ input shapes

def test_accepts_single_object_and_list_equivalently():
    one = resp(
        url=f"{BASE}/me/a.css",
        headers={"Cookie": SECRET},
        response_headers={"Cache-Control": "public"},
        status=200,
    )
    assert dump(analyze_cache_deception(one)) == dump(analyze_cache_deception([one]))


def test_accepts_coercible_mapping():
    signals = analyze_cache_deception(
        {
            "url": f"{BASE}/account/x.js",
            "headers": {"Cookie": SECRET},
            "response_headers": {"Cache-Control": "public, max-age=600"},
            "status": 200,
        }
    )
    assert has_kind(signals, "static-looking-authed-path")


def test_mapping_response_status_alias():
    signals = analyze_cache_deception(
        {
            "url": f"{BASE}/account/x.css",
            "headers": {"Cookie": SECRET},
            "response_headers": {"Cache-Control": "public"},
            "response_status": 200,
        }
    )
    sig = by_kind(signals, "static-looking-authed-path")
    assert sig.detail["observed"]["status"] == 200


def test_pasted_header_block_parses():
    signals = analyze_cache_deception(
        resp(
            url=f"{BASE}/account/pic.png",
            headers="Host: shop.example.com\nCookie: " + SECRET,
            response_headers="Cache-Control: public, max-age=600\nX-Cache: HIT",
            status=200,
        )
    )
    assert has_kind(signals, "static-looking-authed-path")
    assert SECRET not in dump(signals)


def test_header_pairs_list_and_dict_items():
    signals = analyze_cache_deception(
        resp(
            url=f"{BASE}/me/a.css",
            headers=[("Cookie", SECRET)],
            response_headers=[{"name": "Cache-Control", "value": "public"}],
            status=200,
        )
    )
    assert has_kind(signals, "static-looking-authed-path")


# ------------------------------------------------------------ defensive / junk

@pytest.mark.parametrize("junk", [b"not a pair", "raw string", 12345])
def test_bare_scalar_is_ignored_not_raised(junk):
    signals = analyze_cache_deception(junk)
    assert has_kind(signals, "input-ignored")


def test_list_with_uncoercible_items_counted():
    good = resp(
        url=f"{BASE}/account/x.css",
        headers={"Cookie": SECRET},
        response_headers={"Cache-Control": "public"},
        status=200,
    )
    signals = analyze_cache_deception([good, 42, None, object()])
    assert has_kind(signals, "static-looking-authed-path")
    ignored = by_kind(signals, "input-ignored")
    assert ignored.detail["ignored_items"] == 3


def test_hostile_values_do_not_raise():
    signals = analyze_cache_deception(
        resp(
            url="://" + "x" * 50_000,
            method="\x00" * 100,
            headers={"Cookie": "\x00" * 10_000},
            response_headers={"Cache-Control": "max-age=" + "9" * 50},
            body=b"\xff\xfe" * 100_000,
            status="not-a-status",
        )
    )
    assert isinstance(signals, list)


def test_junk_response_headers_shapes():
    for rh in (None, 123, object(), ["bad"], [("only-one",)]):
        signals = analyze_cache_deception(
            resp(url=f"{BASE}/me/a.css", headers={"Cookie": SECRET}, response_headers=rh, status=200)
        )
        assert isinstance(signals, list)


# ------------------------------------------------------------ caps

def test_response_count_cap():
    # Signal-free responses (unauthenticated, no cache markers) so the response
    # count cap is what triggers, not the signal cap.
    quiet = resp(
        url=f"{BASE}/static/app.css",
        headers={"Accept": "text/css"},
        response_headers={"Content-Type": "text/css"},
        status=200,
    )
    signals = analyze_cache_deception([quiet] * (MAX_RESPONSES + 5))
    trunc = by_kind(signals, "input-truncated")
    assert trunc.detail["dropped_responses"] == 5
    assert trunc.detail["signal_cap_reached"] is False


def test_signal_cap_enforced():
    many = [
        resp(
            url=f"{BASE}/account/item{i}.css",
            headers={"Cookie": SECRET},
            response_headers={"Cache-Control": "public, max-age=600", "X-Cache": "HIT"},
            status=200,
        )
        for i in range(MAX_SIGNALS)
    ]
    signals = analyze_cache_deception(many)
    assert len(signals) <= MAX_SIGNALS + 2
    assert has_kind(signals, "input-truncated")


def test_many_headers_bounded():
    big = {f"X-H-{i}": str(i) for i in range(5_000)}
    big["Cookie"] = SECRET
    big_resp = {f"X-R-{i}": str(i) for i in range(5_000)}
    big_resp["Cache-Control"] = "public, max-age=600"
    signals = analyze_cache_deception(
        resp(url=f"{BASE}/account/x.css", headers=big, response_headers=big_resp, status=200)
    )
    assert isinstance(signals, list)


# ------------------------------------------------------------ determinism

def test_deterministic_and_order_independent():
    a = resp(
        url=f"{BASE}/account/x.css",
        headers={"Cookie": SECRET},
        response_headers={"Cache-Control": "public, max-age=600", "X-Cache": "HIT"},
        status=200,
    )
    b = resp(
        url=f"{BASE}/static/me/home",
        headers={"Authorization": "Bearer " + SECRET},
        response_headers={"CF-Cache-Status": "HIT"},
        status=200,
    )
    c = resp(
        url=f"{BASE}/api/me",
        headers={"Cookie": SECRET},
        response_headers={"Cache-Control": "max-age=300"},
        status=200,
    )
    first = dump(analyze_cache_deception([a, b, c]))
    second = dump(analyze_cache_deception([a, b, c]))
    assert first == second
    # order of inputs does not change the sorted output set of kinds
    forward = sorted(kinds(analyze_cache_deception([a, b, c])))
    backward = sorted(kinds(analyze_cache_deception([c, b, a])))
    assert forward == backward


def test_sorted_by_review_priority():
    signals = analyze_cache_deception(
        resp(
            url=f"{BASE}/account/x.css",
            headers={"Cookie": SECRET},
            response_headers={"Cache-Control": "public, max-age=600", "X-Cache": "HIT"},
            status=200,
        )
    )
    ranks = [s.rank for s in signals]
    assert ranks == sorted(ranks, reverse=True)
