"""CRLF / HTTP-response-splitting surface map: CR/LF-shaped captured values,
inputs reflected into response headers, header-sink-named fields, redaction,
caps and neutrality.

Every signal is a REVIEW PRIORITY, never a verdict: these tests check that the
analyzer flags the researcher's own captured inputs (values that already carry a
CR/LF shape, inputs echoed into a captured response header, names that read like
a response-header sink) WITHOUT inventing a header-splitting string, that it
stays quiet on clean input, bounds hostile input, never prints a response header
value, and never leaks a credential.
"""
import ast
import json
import time
from urllib.parse import quote

import pytest

from raven.analyzers import crlf_injection
from raven.analyzers.base import Signal, sort_signals
from raven.analyzers.crlf_injection import (
    ANALYZER,
    HEADER_SINK_NAME_KEYWORDS,
    KINDS,
    MAX_REQUESTS,
    MAX_SIGNALS,
    MIN_REFLECT_CHARS,
    CapturedRequest,
    analyze_crlf_injection,
)

analyze = analyze_crlf_injection
BASE = "https://app.example.com"

# Fake secrets assembled from pieces so no credential-shaped literal exists here.
SECRET = "S3cr" + "etSessionValue" + "9" * 10
TOKEN = "QUERYTOKEN" + "1234567890"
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


# ------------------------------------------------------------- crlf-in-input

@pytest.mark.parametrize("raw, label", [
    ("%0d%0a", "encoded-crlf"),
    ("%0d", "encoded-cr"),
    ("%0a", "encoded-lf"),
    ("%250d", "double-encoded-cr"),
    ("%250a", "double-encoded-lf"),
    ("%u000d", "unicode-escaped-cr"),
    ("%u000a", "unicode-escaped-lf"),
    ("%e5%98%8a", "overlong-utf8-lf"),
    ("%e5%98%8d", "overlong-utf8-cr"),
    ("%e2%80%a8", "unicode-line-separator"),
    ("%e2%80%a9", "unicode-paragraph-separator"),
])
def test_encoded_crlf_shapes_in_sink_field_are_medium(raw, label):
    # The percent sequence is placed verbatim (not re-encoded): it is the raw,
    # pre-decode form the researcher captured.
    sig = by_kind(analyze(req(f"{BASE}/go?url=before{raw}after")), "crlf-in-input")
    assert sig.severity == "medium" and sig.confidence == pytest.approx(0.6)
    assert label in sig.detail["shapes"]
    assert sig.detail["source"] == "query" and sig.detail["field"] == "url"


def test_raw_control_chars_from_decoded_value_are_flagged():
    sig = by_kind(analyze(req(f"{BASE}/go?lang=" + quote("en\r\nFoo", safe=""))),
                  "crlf-in-input")
    assert "raw-crlf" in sig.detail["shapes"]
    # The raw CR+LF pair is reported as the compound shape, not its halves.
    assert "raw-cr" not in sig.detail["shapes"]
    assert "raw-lf" not in sig.detail["shapes"]


def test_lone_cr_and_lone_lf_are_distinct_labels():
    # Raw CR / LF supplied directly in a JSON value (no percent-encoding), so the
    # lone-control label stands alone without an encoded sibling.
    cr = by_kind(analyze(req(f"{BASE}/w", method="POST", body={"lang": "a\rb"},
                             content_type="application/json")), "crlf-in-input")
    lf = by_kind(analyze(req(f"{BASE}/w", method="POST", body={"lang": "a\nb"},
                             content_type="application/json")), "crlf-in-input")
    assert cr.detail["shapes"] == ["raw-cr"]
    assert lf.detail["shapes"] == ["raw-lf"]
    assert "raw-crlf" not in cr.detail["shapes"]


def test_unicode_separator_in_json_value_is_flagged():
    body = {"lang": "en" + "\u2028" + "zz"}
    sig = by_kind(analyze(req(f"{BASE}/w", method="POST", body=body,
                              content_type="application/json")), "crlf-in-input")
    assert "unicode-line-separator" in sig.detail["shapes"]
    assert sig.detail["source"] == "json" and sig.detail["field"] == "lang"


def test_crlf_shape_in_ordinary_field_is_low():
    sig = by_kind(analyze(req(f"{BASE}/comment?note=hi%0d%0abye")), "crlf-in-input")
    assert sig.severity == "low" and sig.confidence == pytest.approx(0.5)
    assert sig.detail["name_keywords"] == []


def test_shapes_order_is_deterministic():
    one = analyze(req(f"{BASE}/go?url=a%0d%0ab%250d"))[0].detail["shapes"]
    two = analyze(req(f"{BASE}/go?url=a%0d%0ab%250d"))[0].detail["shapes"]
    assert one == two and one[0] == "raw-crlf"


def test_double_encoded_is_not_misread_as_single_encoded():
    sig = by_kind(analyze(req(f"{BASE}/go?url=x%250d%250ay")), "crlf-in-input")
    assert "double-encoded-cr" in sig.detail["shapes"]
    assert "double-encoded-lf" in sig.detail["shapes"]
    assert "encoded-cr" not in sig.detail["shapes"]
    assert "encoded-lf" not in sig.detail["shapes"]


# ----------------------------------------------------- input-reflected-in-header

def test_reflection_into_response_header_is_medium():
    sig = by_kind(analyze(req(f"{BASE}/p?ref=ABC123XYZ",
                  response_headers={"Content-Language": "ABC123XYZ"})),
                  "input-reflected-in-header")
    assert sig.severity == "medium" and sig.confidence == pytest.approx(0.6)
    assert sig.detail["response_header"] == "Content-Language"
    assert sig.detail["field"] == "ref"


def test_reflection_with_crlf_shape_is_high():
    # Captured input carries an encoded CR/LF and is also echoed in Location.
    sig = by_kind(analyze(req(f"{BASE}/p?q=%0d%0aMARK123VAL",
                  response_headers={"Location": "https://app.example.com/x MARK123VAL"})),
                  "input-reflected-in-header")
    assert sig.severity == "high" and sig.confidence == pytest.approx(0.65)
    assert sig.detail["response_header"] == "Location"
    assert sig.detail["shapes"]  # the CR/LF shape travelled with the reflection


def test_reflection_into_set_cookie_names_header_without_leaking_value():
    # The Set-Cookie VALUE carries a secret; only the input value and the header
    # NAME may appear in output — never the header value.
    headers = {"Set-Cookie": f"sid={SECRET}; marker=ABC123XYZ; Path=/"}
    signals = analyze(req(f"{BASE}/p?ret=ABC123XYZ", response_headers=headers))
    sig = by_kind(signals, "input-reflected-in-header")
    assert sig.detail["response_header"] == "Set-Cookie"
    text = dump(signals)
    assert SECRET not in text and "sid=" not in text and "Path=/" not in text


def test_short_reflections_are_ignored_as_noise():
    # A value shorter than the reflection floor matches too much header text.
    assert len("en") < MIN_REFLECT_CHARS
    signals = analyze(req(f"{BASE}/p?x=en", response_headers={"Content-Language": "en"}))
    assert all(s.kind != "crlf_injection.input-reflected-in-header" for s in signals)


def test_no_reflection_without_response_headers():
    signals = analyze(req(f"{BASE}/p?ref=ABC123XYZ"))
    assert all(s.kind != "crlf_injection.input-reflected-in-header" for s in signals)


# --------------------------------------------------------- header-named sink

@pytest.mark.parametrize("name", sorted({
    "url", "location", "redirect", "lang", "header", "uri", "referer",
    "charset", "filename", "redirectUrl", "content_type", "contentDisposition",
}))
def test_header_sink_names_with_plain_values_make_an_info_signal(name):
    signals = analyze(req(f"{BASE}/go?{name}=plainvalue123"))
    sig = by_kind(signals, "header-named-sink")
    assert sig.severity == "info" and sig.confidence == pytest.approx(0.4)
    assert sig.detail["name_keywords"], name


def test_every_name_keyword_is_lowercase_wordlike():
    for kw in HEADER_SINK_NAME_KEYWORDS:
        assert kw == kw.lower() and kw.isalnum()


@pytest.mark.parametrize("name", ["q", "page", "sort", "color", "qty", "title"])
def test_ordinary_names_with_plain_values_make_no_signal(name):
    assert analyze(req(f"{BASE}/list?{name}=blue")) == []


def test_short_keyword_does_not_match_inside_a_longer_word():
    # "url" / "lang" must not match inside "curl" / "slanguage"-like glued names.
    assert analyze(req(f"{BASE}/x?curl=10001&uptime=yes")) == []


def test_header_sink_name_plus_shape_prefers_crlf_in_input():
    # A sink name whose value carries a shape is reported as crlf-in-input
    # (medium), not merely header-named-sink.
    signals = analyze(req(f"{BASE}/go?location=home%0d%0ax"))
    assert "crlf_injection.crlf-in-input" in kinds(signals)
    assert "crlf_injection.header-named-sink" not in kinds(signals)


# ------------------------------------------------------------- input sources

def test_query_values_are_url_decoded():
    sig = by_kind(analyze(req(f"{BASE}/go?url=a%0d%0ab")), "crlf-in-input")
    assert "raw-crlf" in sig.detail["shapes"]


def test_matrix_path_parameters_are_read():
    sig = by_kind(analyze(req(f"{BASE}/go;url=x%0d%0ay")), "crlf-in-input")
    assert sig.detail["source"] == "path-param" and sig.detail["field"] == "url"


def test_form_body_fields_are_read():
    sig = by_kind(analyze(req(f"{BASE}/go", method="POST",
                  body="redirect=x%0d%0aSet%3a1&ok=1",
                  content_type="application/x-www-form-urlencoded")),
                  "crlf-in-input")
    assert sig.detail["source"] == "form" and sig.detail["field"] == "redirect"


def test_json_body_is_flattened_with_paths():
    body = {"url": "ok", "cfg": {"lang": "en%0d%0aX"}, "ok": "fine"}
    signals = analyze(req(f"{BASE}/w", method="POST", body=body,
                          content_type="application/json"))
    meta = by_kind(signals, "crlf-in-input")
    assert meta.detail["source"] == "json" and meta.detail["field"] == "cfg.lang"


def test_sniffed_json_body_without_content_type():
    body = '{"location": "home%0d%0aok"}'
    sig = by_kind(analyze(req(f"{BASE}/w", method="POST", body=body)), "crlf-in-input")
    assert sig.detail["source"] == "json"


def test_multipart_body_is_not_parsed():
    assert analyze(req(f"{BASE}/u", method="POST",
                       body="--x\r\nurl=a%0d%0ab\r\n--x--",
                       content_type="multipart/form-data; boundary=x")) == []


def test_path_segment_value_with_shape_is_flagged_as_noncommand():
    sig = by_kind(analyze(req(f"{BASE}/go/a%0d%0ab")), "crlf-in-input")
    assert sig.severity == "low" and sig.detail["source"] == "path"
    assert sig.detail["name_keywords"] == []


# ----------------------------------------------------------- credential safety

@pytest.mark.parametrize("name", ["token", "access_token", "password", "api_key",
                                  "sessionid", "client_secret", "csrfToken",
                                  "cookie"])
def test_credential_named_fields_are_never_emitted(name):
    signals = analyze(req(f"{BASE}/go?{name}=x%0d%0ay"))
    assert signals == []
    assert "x%0d%0ay" not in dump(signals)


@pytest.mark.parametrize("value", [FAKE_JWT, FAKE_KEY, "Bearer " + SECRET])
def test_credential_shaped_values_are_skipped(value):
    signals = analyze(req(f"{BASE}/go?url=" + quote(value, safe="")))
    assert signals == []
    assert value not in dump(signals)


def test_credential_request_headers_are_never_read():
    signals = analyze(req(BASE + "/go?url=home", headers={
        "Authorization": "Bearer " + SECRET, "Cookie": "sid=" + SECRET}))
    assert SECRET not in dump(signals)


def test_userinfo_and_token_query_params_in_a_value_are_redacted():
    value = f"https://user:{SECRET}@host.io/p?access_token={TOKEN}"
    signals = analyze(req(f"{BASE}/go?url=" + quote(value, safe="")))
    text = dump(signals)
    assert signals and SECRET not in text and TOKEN not in text


def test_request_url_userinfo_never_reaches_location():
    url = f"https://admin:{SECRET}@app.example.com/go?url=home%0d%0ax"
    signals = analyze(req(url))
    assert signals and SECRET not in dump(signals)
    assert all("admin:" not in s.location for s in signals)


def test_evidence_is_clipped_and_single_line():
    sig = analyze(req(f"{BASE}/go?url=" + "x" * 500 + "%0d%0a"))[0]
    assert len(sig.evidence) <= 120 and "\n" not in sig.evidence and "\r" not in sig.evidence


# ------------------------------------------------------- ordering / determinism

def _mixed():
    return [
        req(f"{BASE}/a?q=%0d%0aMARK123VAL",
            response_headers={"Location": "x MARK123VAL"}),   # high reflection+shape
        req(f"{BASE}/b?ref=ABC123XYZ",
            response_headers={"Content-Language": "ABC123XYZ"}),  # medium reflection
        req(f"{BASE}/c?url=home%0d%0ax"),                     # medium crlf in sink
        req(f"{BASE}/d?note=hi%0d%0abye"),                    # low crlf ordinary
        req(f"{BASE}/e?location=home"),                       # info header-named-sink
    ]


def test_signals_sorted_by_review_priority_highest_first():
    signals = analyze(_mixed())
    assert signals == sort_signals(signals)
    assert [s.rank for s in signals] == sorted((s.rank for s in signals), reverse=True)
    assert signals[0].kind == "crlf_injection.input-reflected-in-header"
    assert signals[0].severity == "high"


def test_output_is_deterministic_and_order_independent():
    forward = dump(analyze(_mixed()))
    assert forward == dump(analyze(_mixed()))
    assert forward == dump(analyze(list(reversed(_mixed()))))


def test_identical_field_across_requests_is_deduplicated():
    once = analyze([req(f"{BASE}/go?url=a%0d%0ab")])
    many = analyze([req(f"{BASE}/go?url=a%0d%0ab")] * 5)
    assert kinds(once) == kinds(many) == ["crlf_injection.crlf-in-input"]


def test_inputs_are_not_mutated():
    headers = {"Content-Type": "application/json"}
    body = {"url": "home%0d%0ax"}
    resp = {"Location": "home%0d%0ax"}
    snapshot = json.dumps([headers, body, resp], sort_keys=True)
    analyze(req(BASE + "/go", headers=headers, body=body, response_headers=resp))
    assert json.dumps([headers, body, resp], sort_keys=True) == snapshot


# ------------------------------------------------------------- input handling

def test_accepts_single_request_iterable_and_none():
    one = req(f"{BASE}/go?url=a%0d%0ab")
    assert kinds(analyze(one)) == kinds(analyze([one])) == kinds(analyze(iter((one,))))
    assert analyze(None) == [] and analyze([]) == []


@pytest.mark.parametrize("bad", ["https://x", b"raw", {"url": "x"}, 42, [object()], [None]])
def test_wrong_types_raise_type_error(bad):
    with pytest.raises(TypeError):
        analyze(bad)


def test_request_without_url_body_or_headers_is_empty():
    assert analyze(req()) == []
    assert analyze(req(url="")) == []


def test_response_status_is_accepted_and_harmless():
    signals = analyze(req(f"{BASE}/go?url=home%0d%0ax", response_status=302,
                          response_headers={"Location": "home MARK123VAL"}))
    assert isinstance(signals, list) and signals


@pytest.mark.parametrize("url", [
    "not a url", "ftp://[::1", "//evil.example/x",
    "/relative/go?url=a%0d%0ab",
    "https://" + "a" * 20000 + "/x",
])
def test_odd_urls_never_crash(url):
    signals = analyze(req(url))
    for sig in signals:
        assert isinstance(sig, Signal) and len(sig.location) <= 300
    json.loads(dump(signals))


def test_path_only_url_still_reads_query_targets():
    sig = by_kind(analyze(req("/relative/go?url=a%0d%0ab")), "crlf-in-input")
    assert sig.detail["field"] == "url"


# ------------------------------------------------------------------- caps

def test_request_cap_is_reported():
    many = [req(f"{BASE}/list?page={i}") for i in range(MAX_REQUESTS + 3)]
    signals = analyze(many)
    trunc = by_kind(signals, "input-truncated")
    assert trunc.detail["dropped_requests"] == 3


def test_signal_cap_bounds_output():
    many = [req(f"{BASE}/go{i}?url=x%0d%0ay") for i in range(MAX_SIGNALS + 50)]
    signals = analyze(many)
    assert len(signals) <= MAX_SIGNALS + 1  # +1 for the input-truncated signal
    assert "crlf_injection.input-truncated" in kinds(signals)


def test_huge_body_and_many_fields_do_not_blow_up():
    body = "&".join(f"url{i}=a{i}%0d%0ab" for i in range(50_000))
    signals = analyze(req(f"{BASE}/go", method="POST", body=body,
                          content_type="application/x-www-form-urlencoded"))
    assert isinstance(signals, list)
    assert all(isinstance(s, Signal) for s in signals)


def test_one_megabyte_of_hostile_input_is_quick():
    blob = "%0d%0a" * 200_000
    hostile = req("https://app.example.com/" + "p" * 500_000 + "?url=" + blob,
                  headers=[(f"x-{i}", "v") for i in range(5_000)],
                  body="url=" + ("%0a" * 300_000),
                  content_type="application/x-www-form-urlencoded",
                  response_headers={"Location": "z" * 500_000})
    start = time.perf_counter()
    signals = analyze([hostile] + [req(f"{BASE}/q?url=c{i}") for i in range(100)])
    assert time.perf_counter() - start < 2.0
    assert isinstance(signals, list) and len(dump(signals)) < 400_000


# ------------------------------------------------------------- hostile content

@pytest.mark.parametrize("value", [
    "a%0d%0aX-Injected: 1", "a\x00b", "\u202eevil", "x" * 5000,
    "\u2028\u2029", "%250d%u000a%e5%98%8a",
])
def test_hostile_values_never_crash_and_stay_printable(value):
    signals = analyze(req(f"{BASE}/go?url=" + quote(value, safe="%")
                          + "&note=" + quote(value, safe="%")))
    for sig in signals:
        for text in strings(sig.to_dict()):
            assert text.isprintable() and len(text) <= 400, repr(text[:80])
    json.loads(dump(signals))


# ------------------------------------------------------------- neutral wording

def test_title_and_contract_are_neutral():
    sig = analyze(req(f"{BASE}/go?url=a%0d%0ab"))[0]
    assert sig.analyzer == ANALYZER and sig.kind in KINDS
    assert "review candidate" in sig.title.lower()
    for word in ("vulnerable", "exploitable", "payload", "confirmed"):
        assert word not in dump([sig]).lower()


def test_no_signal_output_claims_a_verdict():
    text = dump(analyze(_mixed())).lower()
    for word in ("vulnerable", "exploitable", "payload", "0wn", "confirmed vuln"):
        assert word not in text
    for sig in analyze(_mixed()):
        for key in ("observed", "inferred", "not_established", "next_steps"):
            assert key in sig.detail
        assert any("review priority only" in line for line in sig.detail["not_established"])


def test_next_steps_never_emit_a_split_string():
    # next_steps is prose only: it never echoes the captured value or a CR/LF
    # shape to send.
    sig = analyze(req(f"{BASE}/go?url=home%0d%0aMARK123VAL"))[0]
    joined = " ".join(sig.detail["next_steps"]).lower()
    for marker in ("%0d%0a", "mark123val", "\r", "\n"):
        assert marker not in joined
    assert "sending nothing new" in joined


# ------------------------------------------------------------- module contract

def test_module_docstring_states_the_golden_rule():
    assert "Signals are review priorities, never verdicts" in (crlf_injection.__doc__ or "")


def test_kinds_cover_every_emitted_kind():
    produced = {s.kind for s in analyze(_mixed())}
    produced.add(f"{ANALYZER}.input-truncated")
    assert produced <= set(KINDS)
    assert all(k.startswith(ANALYZER + ".") for k in KINDS)


def test_signals_carry_references():
    sig = analyze(req(f"{BASE}/go?url=a%0d%0ab"))[0]
    assert sig.references and all(r.startswith("https://") for r in sig.references)


def test_module_is_offline_and_standard_library_only():
    with open(crlf_injection.__file__, encoding="utf-8") as handle:
        tree = ast.parse(handle.read())
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            imported.add((node.module or "").split(".")[0])
    assert imported <= {"__future__", "json", "re", "dataclasses", "typing",
                        "urllib", "raven"}
    for banned in ("socket", "subprocess", "os", "requests", "http", "pickle"):
        assert banned not in imported


def test_source_makes_no_subprocess_exec_or_eval_call():
    with open(crlf_injection.__file__, encoding="utf-8") as handle:
        tree = ast.parse(handle.read())
    banned_builtins = {"exec", "eval", "compile", "__import__", "open"}
    banned_methods = {"system", "popen", "spawn", "check_output", "Popen",
                      "exec", "eval", "fork", "execv", "execve"}
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            func = node.func
            if isinstance(func, ast.Name):
                assert func.id not in banned_builtins, f"unexpected call to {func.id}"
            elif isinstance(func, ast.Attribute):
                assert func.attr not in banned_methods, f"unexpected call to .{func.attr}"
