"""Tests for the passive JSONP / callback review-surface analyzer.

Captured bodies here are ordinary data wrapped in a function call (the JSONP
shape) — none is a crafted attack string. The analyzer is detection-only and
the tests assert it never emits verdict wording.
"""
from __future__ import annotations

import pytest

from raven.analyzers import jsonp_callback as m
from raven.analyzers.base import Signal


CR = m.CapturedResponse


def _kinds(signals):
    return {s.kind for s in signals}


def _by_kind(signals, suffix):
    full = f"{m.ANALYZER}.{suffix}"
    return [s for s in signals if s.kind == full]


# --------------------------------------------------------------- module shape

def test_module_constants():
    assert m.ANALYZER == "jsonp_callback"
    assert all(k.startswith("jsonp_callback.") for k in m.KINDS)
    # every emittable kind is declared
    for suffix in ("callback-param", "js-content-type-with-callback",
                   "reflected-callback-name", "input-truncated", "input-ignored"):
        assert f"jsonp_callback.{suffix}" in m.KINDS
    assert callable(m.analyze_jsonp_callback)


def test_empty_and_none_inputs_clean():
    assert m.analyze_jsonp_callback(None) == []
    assert m.analyze_jsonp_callback([]) == []
    # a plain JSON data response with no callback and no JS content type
    clean = CR(url="https://t.example/api?x=1",
               body='{"ok": true, "items": [1, 2, 3]}',
               content_type="application/json")
    assert m.analyze_jsonp_callback(clean) == []


# --------------------------------------------------------------- happy paths

def test_callback_param_with_wrapper():
    resp = CR(
        url="https://t.example/api/profile?callback=handleProfile&id=7",
        body='handleProfile({"id": 7, "name": "a"});',
        content_type="application/javascript",
    )
    sigs = m.analyze_jsonp_callback(resp)
    assert "jsonp_callback.callback-param" in _kinds(sigs)
    cp = _by_kind(sigs, "callback-param")[0]
    assert cp.detail["param"] == "callback"
    assert cp.detail["wrapper_matches_param"] is True
    assert cp.severity == "medium"


def test_js_content_type_with_callback_no_url_param():
    # No callback parameter captured, but the JS body is a function-call wrapper.
    resp = CR(
        url="https://t.example/data.js",
        body='/**/ typeof window.cb === "function" && window.cb({"v": 1});',
        content_type="text/javascript; charset=utf-8",
    )
    sigs = m.analyze_jsonp_callback(resp)
    assert "jsonp_callback.js-content-type-with-callback" in _kinds(sigs)
    js = _by_kind(sigs, "js-content-type-with-callback")[0]
    assert js.detail["wrapper_name"] == "window.cb"
    assert js.detail["has_callback_param"] is False


def test_reflected_callback_name():
    resp = CR(
        url="https://t.example/api?jsonp=myReader",
        body='myReader({"ok": 1});',
        content_type="application/javascript",
    )
    sigs = m.analyze_jsonp_callback(resp)
    assert "jsonp_callback.reflected-callback-name" in _kinds(sigs)
    rc = _by_kind(sigs, "reflected-callback-name")[0]
    assert rc.detail["param"] == "jsonp"
    assert rc.detail["reflected_in_js"] is True


def test_content_type_recovered_from_headers():
    resp = CR(
        url="https://t.example/x?cb=load",
        body="load([1,2,3])",
        headers={"Content-Type": "application/javascript"},
    )
    sigs = m.analyze_jsonp_callback(resp)
    assert "jsonp_callback.js-content-type-with-callback" in _kinds(sigs)


def test_content_type_from_header_block_and_pairs():
    block = CR(url="https://t.example/a?callback=f", body="f({})",
               headers="HTTP/1.1 200 OK\nContent-Type: text/javascript\n")
    pairs = CR(url="https://t.example/a?callback=f", body="f({})",
               headers=[("Server", "x"), ("Content-Type", "application/javascript")])
    assert "jsonp_callback.js-content-type-with-callback" in _kinds(
        m.analyze_jsonp_callback(block))
    assert "jsonp_callback.js-content-type-with-callback" in _kinds(
        m.analyze_jsonp_callback(pairs))


@pytest.mark.parametrize("name", sorted(m.CALLBACK_PARAMS))
def test_each_callback_param_name_recognised(name):
    resp = CR(url=f"https://t.example/a?{name}=wrapFn",
              body="wrapFn({})", content_type="application/javascript")
    sigs = m.analyze_jsonp_callback(resp)
    assert "jsonp_callback.callback-param" in _kinds(sigs)
    assert _by_kind(sigs, "callback-param")[0].detail["param"] == name


@pytest.mark.parametrize("body,expect_wrapper", [
    ("cb({})", True),
    ("  \n  cb([1,2])", True),
    ("/* comment */ cb({})", True),
    ("// line\ncb({})", True),
    (";cb({})", True),
    ("angular.callbacks._0({})", True),
    ('window["cb"]({})', True),
    ('{"plain": "json"}', False),
    ("<html></html>", False),
    ("", False),
])
def test_wrapper_detection(body, expect_wrapper):
    assert bool(m._wrapper_name(body)) is expect_wrapper


def test_callback_param_present_but_no_wrapper_is_quiet():
    # Param in URL but the body is plain JSON and not served as JS → no signal.
    resp = CR(url="https://t.example/a?callback=foo",
              body='{"not": "wrapped"}', content_type="application/json")
    assert m.analyze_jsonp_callback(resp) == []


# ----------------------------------------------------------- non-callback noise

def test_substring_param_not_matched():
    # "feedback" contains "cb"/"callback"-ish letters but is not a callback param.
    resp = CR(url="https://t.example/a?feedback=hello",
              body='{"x":1}', content_type="application/json")
    assert m.analyze_jsonp_callback(resp) == []


# --------------------------------------------------------------- redaction

def test_credential_shaped_callback_value_redacted():
    secret = "sk_" + "live_" + "A" * 32
    resp = CR(url=f"https://t.example/a?callback={secret}",
              body=f"{secret}({{}})", content_type="application/javascript")
    sigs = m.analyze_jsonp_callback(resp)
    assert sigs  # something is flagged
    blob = repr([s.to_dict() for s in sigs])
    assert secret not in blob


def test_userinfo_and_token_in_url_redacted():
    url = ("https://user:" + "p" * 20
           + "@t.example/a?callback=cb&access_token=" + "T" * 30)
    resp = CR(url=url, body="cb({})", content_type="application/javascript")
    sigs = m.analyze_jsonp_callback(resp)
    blob = repr([s.to_dict() for s in sigs])
    assert "p" * 20 not in blob
    assert "T" * 30 not in blob


# --------------------------------------------------------------- bounds / caps

def test_response_count_cap():
    # Signal-free responses, so the response cap (not the signal cap) fires.
    many = [CR(url=f"https://t.example/a{i}?x=1", body='{"ok":1}',
               content_type="application/json")
            for i in range(m.MAX_RESPONSES + 5)]
    sigs = m.analyze_jsonp_callback(many)
    trunc = _by_kind(sigs, "input-truncated")
    assert trunc and trunc[0].detail["dropped_responses"] == 5


def test_signal_cap():
    many = [CR(url=f"https://t.example/a{i}?callback=cb{i}", body=f"cb{i}({{}})",
               content_type="application/javascript")
            for i in range(m.MAX_SIGNALS + 50)]
    sigs = m.analyze_jsonp_callback(many)
    non_meta = [s for s in sigs if not s.kind.endswith(("input-truncated",
                                                        "input-ignored"))]
    assert len(non_meta) <= m.MAX_SIGNALS
    assert _by_kind(sigs, "input-truncated")


def test_body_byte_cap_no_crash():
    big = "cb(" + "0" * (m.MAX_BODY_CHARS + 10_000) + ")"
    resp = CR(url="https://t.example/a?callback=cb", body=big,
              content_type="application/javascript")
    sigs = m.analyze_jsonp_callback(resp)  # must not raise or hang
    assert "jsonp_callback.callback-param" in _kinds(sigs)


# --------------------------------------------------- defensive / junk input

def test_junk_items_ignored_not_raised():
    bad = [123, 4.5, object(), None, CR(url="https://t.example/a?callback=cb",
                                        body="cb({})",
                                        content_type="application/javascript")]
    sigs = m.analyze_jsonp_callback(bad)
    assert _by_kind(sigs, "input-ignored")
    assert "jsonp_callback.callback-param" in _kinds(sigs)


def test_coerces_dict_str_bytes():
    d = m.analyze_jsonp_callback({"url": "https://t.example/a?cb=f",
                                  "body": "f({})",
                                  "content_type": "application/javascript"})
    assert "jsonp_callback.callback-param" in _kinds(d)
    # a bare string is treated as a body; no url/ctype → no JS-ctype signal
    assert m.analyze_jsonp_callback("f({})") == []
    assert m.analyze_jsonp_callback(b"f({})") == []


def test_bytes_body_and_weird_values():
    resp = CR(url="https://t.example/a?callback=cb",
              body=b'cb({"\xff\xfe": 1})', content_type="application/javascript")
    sigs = m.analyze_jsonp_callback(resp)
    assert "jsonp_callback.callback-param" in _kinds(sigs)


def test_no_url_only_js_body():
    resp = CR(body="renderWidget({})", content_type="application/javascript")
    sigs = m.analyze_jsonp_callback(resp)
    assert "jsonp_callback.js-content-type-with-callback" in _kinds(sigs)
    assert not _by_kind(sigs, "callback-param")


# ------------------------------------------------ determinism / order / neutrality

def test_determinism_and_order_independence():
    a = CR(url="https://t.example/a?callback=fa", body="fa({})",
           content_type="application/javascript")
    b = CR(url="https://t.example/b?jsonp=fb", body="fb({})",
           content_type="application/javascript")
    s1 = m.analyze_jsonp_callback([a, b])
    s2 = m.analyze_jsonp_callback([b, a])
    assert [s.to_dict() for s in s1] == [s.to_dict() for s in s2]
    # repeated run is identical
    assert [s.to_dict() for s in s1] == \
        [s.to_dict() for s in m.analyze_jsonp_callback([a, b])]


def test_all_signals_are_signal_objects_with_refs():
    resp = CR(url="https://t.example/a?callback=handle", body="handle({})",
              content_type="application/javascript")
    sigs = m.analyze_jsonp_callback(resp)
    assert sigs
    for s in sigs:
        assert isinstance(s, Signal)
        assert s.analyzer == "jsonp_callback"
        assert s.references  # OWASP/MDN refs attached
        assert s.severity in ("info", "low", "medium", "high")


def test_neutral_wording():
    resp = CR(url="https://t.example/a?callback=handle", body="handle({})",
              content_type="application/javascript")
    sigs = m.analyze_jsonp_callback(resp)
    blob = repr([s.to_dict() for s in sigs]).lower()
    assert "vulnerable" not in blob
    assert "exploitable" not in blob


def test_dedupe_identical_signals():
    # Same captured response twice collapses to one set of signals.
    resp = CR(url="https://t.example/a?callback=cb", body="cb({})",
              content_type="application/javascript")
    once = m.analyze_jsonp_callback(resp)
    twice = m.analyze_jsonp_callback([resp, resp])
    assert [s.to_dict() for s in once] == [s.to_dict() for s in twice]
