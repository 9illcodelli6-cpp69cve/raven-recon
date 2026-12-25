"""Path-confusion / normalization surface map: path shapes, redaction, caps.

Every signal is a REVIEW PRIORITY, never a verdict: these tests check that the
analyzer flags normalisation shapes already present in the researcher's own
captured path (encoded or double-encoded separators, dot segments, doubled
slashes, trailing / matrix variants and mixed-case segments) without inventing
any bypass string, that it reads the path and not the query, that it stays quiet
on clean input, bounds hostile input, and never leaks a credential.
"""
import ast
import json
import time
from urllib.parse import quote

import pytest

from raven.analyzers import path_confusion
from raven.analyzers.base import Signal, sort_signals
from raven.analyzers.path_confusion import (
    ANALYZER,
    KINDS,
    MAX_REQUESTS,
    MAX_SIGNALS,
    PATH_HEADERS,
    CapturedRequest,
    analyze_path_confusion,
)

BASE = "https://app.example.com"
# Fake secrets assembled from pieces so no credential-shaped literal exists here.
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


# ------------------------------------------------------- encoded separators

@pytest.mark.parametrize("path", ["/app%2fadmin", "/x%5cadmin", "/a/b%2Fc"])
def test_encoded_separator_is_medium(path):
    sig = by_kind(analyze_path_confusion(req(BASE + path)), "encoded-slash-or-dot")
    assert sig.severity == "medium" and sig.confidence == pytest.approx(0.6)
    assert "encoded-separator" in sig.detail["shapes"]


@pytest.mark.parametrize("path", ["/app%252fadmin", "/%252e%252e/admin", "/x%255cy"])
def test_double_encoded_is_encoded_slash_or_dot(path):
    sig = by_kind(analyze_path_confusion(req(BASE + path)), "encoded-slash-or-dot")
    assert "double-encoded" in sig.detail["shapes"]


def test_double_encoded_is_not_misread_as_a_plain_encoded_separator():
    sig = analyze_path_confusion(req(BASE + "/a%252fb"))[0]
    assert sig.detail["shapes"] == ["double-encoded"]


# --------------------------------------------------------------- dot segments

def test_single_dot_segment_is_medium():
    sig = by_kind(analyze_path_confusion(req(BASE + "/app/./admin")), "dot-segment")
    assert sig.severity == "medium" and sig.confidence == pytest.approx(0.55)
    assert "dot-segment" in sig.detail["shapes"]


def test_double_dot_segment_is_flagged():
    sig = by_kind(analyze_path_confusion(req(BASE + "/app/../admin")), "dot-segment")
    assert "dot-segment" in sig.detail["shapes"]


@pytest.mark.parametrize("path", ["/%2e/admin", "/%2e%2e/admin", "/app/.%2e/x"])
def test_encoded_dot_segment_is_dot_segment(path):
    sig = by_kind(analyze_path_confusion(req(BASE + path)), "dot-segment")
    assert "encoded-dot-segment" in sig.detail["shapes"]


def test_dot_in_a_filename_is_not_a_dot_segment():
    # An encoded dot inside a real filename segment (a.b) is normal, not a segment.
    assert analyze_path_confusion(req(BASE + "/files/a%2eb")) == []


# --------------------------------------------------------------- double slash

def test_double_slash_in_path_is_low():
    sig = by_kind(analyze_path_confusion(req(BASE + "/app//admin")), "double-slash")
    assert sig.severity == "low" and sig.confidence == pytest.approx(0.45)
    assert "double-slash" in sig.detail["shapes"]


def test_leading_double_slash_path_is_flagged():
    sig = by_kind(analyze_path_confusion(req(BASE + "//admin")), "double-slash")
    assert "double-slash" in sig.detail["shapes"]


def test_scheme_relative_authority_is_not_a_double_slash_path():
    # "//evil/x" parses as an authority; its path is "/x" with no doubled slash.
    assert analyze_path_confusion(req("//evil/x")) == []


# ------------------------------------------------------------ trailing variants

def test_trailing_dot_is_a_trailing_variant():
    sig = by_kind(analyze_path_confusion(req(BASE + "/admin.")), "trailing-variant")
    assert sig.severity == "low" and sig.confidence == pytest.approx(0.4)
    assert "trailing-dot" in sig.detail["shapes"]


def test_matrix_parameter_is_a_trailing_variant():
    sig = by_kind(analyze_path_confusion(req(BASE + "/admin;sessionless=1")),
                  "trailing-variant")
    assert "matrix-param" in sig.detail["shapes"]


def test_fake_extension_shape_is_flagged():
    sig = by_kind(analyze_path_confusion(req(BASE + "/admin;.css")), "trailing-variant")
    assert "fake-extension" in sig.detail["shapes"]
    assert "matrix-param" in sig.detail["shapes"]


def test_trailing_slash_on_a_file_like_segment_is_flagged():
    sig = by_kind(analyze_path_confusion(req(BASE + "/report.pdf/")), "trailing-variant")
    assert "trailing-slash-on-file" in sig.detail["shapes"]


def test_plain_directory_trailing_slash_is_quiet():
    # A bare directory trailing slash (no extension) is normal, not a variant.
    assert analyze_path_confusion(req(BASE + "/admin/")) == []


# --------------------------------------------------------------- case variant

def test_mixed_case_segment_is_info():
    sig = by_kind(analyze_path_confusion(req(BASE + "/Admin")), "case-variant")
    assert sig.severity == "info" and sig.confidence == pytest.approx(0.3)
    assert "mixed-case" in sig.detail["shapes"]


@pytest.mark.parametrize("path", ["/admin", "/api/v1/users", "/health", "/API", "/x/1"])
def test_non_mixed_case_paths_are_quiet(path):
    assert analyze_path_confusion(req(BASE + path)) == []


# ---------------------------------------------------- path, not query, is read

def test_query_string_shapes_are_ignored():
    # dot segments and encoded slashes in the QUERY are out of scope here.
    assert analyze_path_confusion(req(BASE + "/api/users?file=../../etc&p=%2fx")) == []


def test_fragment_is_ignored():
    assert analyze_path_confusion(req(BASE + "/api/users#//.."))  == []


def test_clean_path_makes_no_signal():
    assert analyze_path_confusion(req(BASE + "/api/v1/users/42")) == []
    assert analyze_path_confusion(req(BASE + "/")) == []
    assert analyze_path_confusion(req(BASE)) == []


# ------------------------------------------------------------- precedence

def test_encoded_wins_over_dot_segment():
    sig = analyze_path_confusion(req(BASE + "/%2fapp/../x"))[0]
    assert sig.kind == "path_confusion.encoded-slash-or-dot"
    assert {"encoded-separator", "dot-segment"} <= set(sig.detail["shapes"])


def test_double_slash_wins_over_trailing_variant():
    sig = analyze_path_confusion(req(BASE + "/app//admin;x=1"))[0]
    assert sig.kind == "path_confusion.double-slash"
    assert {"double-slash", "matrix-param"} <= set(sig.detail["shapes"])


def test_dot_segment_wins_over_case_variant():
    sig = analyze_path_confusion(req(BASE + "/App/../Home"))[0]
    assert sig.kind == "path_confusion.dot-segment"
    assert {"dot-segment", "mixed-case"} <= set(sig.detail["shapes"])


# ------------------------------------------------------------------ headers

def test_path_header_with_dot_segment_is_flagged():
    sig = by_kind(analyze_path_confusion(req(BASE + "/", headers={
        "X-Original-URL": "/app/../admin"})), "dot-segment")
    assert sig.detail["source"] == "header" and sig.detail["field"] == "X-Original-URL"


def test_path_header_full_url_value_reads_its_path():
    sig = by_kind(analyze_path_confusion(req(BASE + "/", headers={
        "Destination": "https://app.example.com/dav//x"})), "double-slash")
    assert sig.detail["source"] == "header"


def test_plain_path_header_value_is_quiet():
    assert analyze_path_confusion(req(BASE + "/", headers={
        "Destination": "/files/report"})) == []


def test_non_path_headers_are_ignored_even_with_a_shape():
    assert analyze_path_confusion(req(BASE + "/", headers={
        "Referer": "https://app.example.com/app/../x",
        "User-Agent": "scanner/1.0"})) == []


def test_credential_headers_are_never_read():
    signals = analyze_path_confusion(req(BASE + "/", headers={
        "Authorization": "Bearer " + SECRET, "Cookie": "sid=" + SECRET}))
    assert signals == [] and SECRET not in dump(signals)


def test_raw_header_block_is_accepted():
    block = ("GET / HTTP/1.1\r\nHost: app.example.com\r\n"
             "X-Rewrite-URL: /app/..%2fadmin\r\n\r\n")
    sig = by_kind(analyze_path_confusion(req(headers=block)), "encoded-slash-or-dot")
    assert sig.detail["field"] == "X-Rewrite-URL"


# ---------------------------------------------------------- credential safety

def test_credential_shaped_header_value_is_skipped():
    for value in (FAKE_JWT, FAKE_KEY, "Bearer " + SECRET):
        signals = analyze_path_confusion(req(BASE + "/", headers={
            "X-Original-URL": value}))
        assert value not in dump(signals)


def test_request_url_userinfo_never_reaches_output():
    url = f"https://admin:{SECRET}@app.example.com/app/../admin"
    signals = analyze_path_confusion(req(url))
    assert signals and SECRET not in dump(signals)
    assert all("admin:" + SECRET[:3] not in dump([s]) for s in signals)


def test_evidence_is_clipped_and_single_line():
    long_path = "/a" + "/./b" * 400
    sig = analyze_path_confusion(req(BASE + long_path))[0]
    assert len(sig.evidence) <= 160 and "\n" not in sig.evidence


# ------------------------------------------------------------- neutral wording

def test_title_and_contract_are_neutral():
    sig = analyze_path_confusion(req(BASE + "/app/../admin"))[0]
    assert sig.analyzer == ANALYZER and sig.kind in KINDS
    assert "review candidate" in sig.title.lower()
    for word in ("vulnerable", "exploitable", "payload", "confirmed", "bypass string"):
        assert word not in dump([sig]).lower()


def test_no_signal_output_claims_a_verdict():
    signals = analyze_path_confusion(_mixed())
    text = dump(signals).lower()
    for word in ("vulnerable", "exploitable", "payload", "confirmed vuln"):
        assert word not in text
    for sig in signals:
        for key in ("observed", "inferred", "not_established", "next_steps"):
            assert key in sig.detail
        assert any("review priority only" in line for line in sig.detail["not_established"])


def test_next_steps_never_emit_a_bypass_string():
    sig = by_kind(analyze_path_confusion(req(BASE + "/app/..%2fadmin")),
                  "encoded-slash-or-dot")
    joined = " ".join(sig.detail["next_steps"]).lower()
    for forbidden in ("%2f", "%2e", "%5c", "%252", "../", "..\\", "//"):
        assert forbidden not in joined


def test_evidence_shows_the_capture_but_next_steps_never_do():
    sig = by_kind(analyze_path_confusion(req(BASE + "/app//admin")), "double-slash")
    assert "//admin" in sig.evidence              # the researcher's own capture
    assert "//admin" not in " ".join(sig.detail["next_steps"])


# ------------------------------------------------------ ordering / determinism

def _mixed():
    return [
        req(BASE + "/a%2fb"),           # encoded separator (medium)
        req(BASE + "/x/../y"),          # dot segment (medium)
        req(BASE + "/u//v"),            # double slash (low)
        req(BASE + "/w.pdf/"),          # trailing variant (low)
        req(BASE + "/Portal"),          # case variant (info)
    ]


def test_signals_sorted_by_review_priority_highest_first():
    signals = analyze_path_confusion(_mixed())
    assert signals == sort_signals(signals)
    assert [s.rank for s in signals] == sorted((s.rank for s in signals), reverse=True)
    assert signals[0].severity == "medium"
    assert signals[-1].severity == "info"


def test_output_is_deterministic_and_order_independent():
    forward = dump(analyze_path_confusion(_mixed()))
    assert forward == dump(analyze_path_confusion(_mixed()))
    assert forward == dump(analyze_path_confusion(list(reversed(_mixed()))))


def test_identical_path_across_requests_is_deduplicated():
    one = analyze_path_confusion([req(BASE + "/x/../y")])
    many = analyze_path_confusion([req(BASE + "/x/../y")] * 5)
    assert kinds(one) == kinds(many) == ["path_confusion.dot-segment"]


def test_same_path_on_distinct_endpoints_each_get_a_signal():
    signals = analyze_path_confusion([
        req("https://a.example.com/x/../y"),
        req("https://b.example.com/x/../y"),
    ])
    assert len(signals) == 2 and set(kinds(signals)) == {"path_confusion.dot-segment"}


def test_inputs_are_not_mutated():
    headers = {"X-Original-URL": "/app/../admin"}
    snapshot = json.dumps(headers, sort_keys=True)
    analyze_path_confusion(req(BASE + "/app//x", headers=headers))
    assert json.dumps(headers, sort_keys=True) == snapshot


# ------------------------------------------------------------- input handling

def test_accepts_single_request_iterable_and_none():
    one = req(BASE + "/x/../y")
    assert kinds(analyze_path_confusion(one)) == kinds(analyze_path_confusion([one])) \
        == kinds(analyze_path_confusion(iter((one,))))
    assert analyze_path_confusion(None) == [] and analyze_path_confusion([]) == []


@pytest.mark.parametrize("bad", ["https://x", b"raw", {"url": "x"}, 42, [object()], [None]])
def test_wrong_types_raise_type_error(bad):
    with pytest.raises(TypeError):
        analyze_path_confusion(bad)


def test_request_without_url_or_headers_is_empty():
    assert analyze_path_confusion(req()) == []
    assert analyze_path_confusion(req(url="")) == []


@pytest.mark.parametrize("url", [
    "not a url", "ftp://[::1", "//evil.example/x", "/relative/app/../x",
    "https://" + "a" * 20000 + "/x",
])
def test_odd_urls_never_crash(url):
    signals = analyze_path_confusion(req(url))
    for sig in signals:
        assert isinstance(sig, Signal) and len(sig.location) <= 300
    json.loads(dump(signals))


def test_path_only_url_still_reads_the_path():
    sig = by_kind(analyze_path_confusion(req("/relative/app/../x")), "dot-segment")
    assert sig.detail["source"] == "url"


def test_content_type_field_is_accepted_and_ignored():
    sig = by_kind(analyze_path_confusion(req(BASE + "/x/../y", method="POST",
                  content_type="application/json")), "dot-segment")
    assert sig.detail["method"] == "POST"


# ------------------------------------------------------------------- caps

def test_request_cap_is_reported():
    many = [req(BASE + f"/list{i}") for i in range(MAX_REQUESTS + 3)]
    signals = analyze_path_confusion(many)
    trunc = by_kind(signals, "input-truncated")
    assert trunc.detail["dropped_requests"] == 3


def test_signal_cap_bounds_output():
    many = [req(BASE + f"/x{i}/../a") for i in range(MAX_SIGNALS + 50)]
    signals = analyze_path_confusion(many)
    assert len(signals) <= MAX_SIGNALS + 1
    assert "path_confusion.input-truncated" in kinds(signals)


def test_long_path_and_many_segments_do_not_blow_up():
    signals = analyze_path_confusion(req(BASE + "/" + "/".join(["a"] * 50_000) + "/../x"))
    assert isinstance(signals, list)
    assert all(isinstance(s, Signal) for s in signals)


def test_one_megabyte_of_hostile_input_is_quick():
    blob = "/.." * 300_000 + "/x"
    hostile = req("https://app.example.com" + blob,
                  headers=[(f"x-{i}", "v") for i in range(5_000)])
    start = time.perf_counter()
    signals = analyze_path_confusion([hostile] + [req(BASE + f"/q{i}/../a")
                                                  for i in range(100)])
    assert time.perf_counter() - start < 2.0
    assert isinstance(signals, list) and len(dump(signals)) < 400_000


# ------------------------------------------------------------- hostile content

@pytest.mark.parametrize("path", [
    "/a/../b\r\nX-Injected: 1", "/a\x00b/../c", "/x%2f..%2fy",
    "/\u202e/../etc", "/" + "a" * 5000 + "/../x", "/%2e%2e/" * 200,
])
def test_hostile_values_never_crash_and_stay_printable(path):
    signals = analyze_path_confusion(req(BASE + quote(path, safe=":/@?=&%\\;.")))
    for sig in signals:
        for text in strings(sig.to_dict()):
            assert text.isprintable() and len(text) <= 400, repr(text[:80])
    json.loads(dump(signals))


# ------------------------------------------------------------- module contract

def test_module_docstring_states_the_golden_rule():
    assert "Signals are review priorities, never vulnerability verdicts" in (
        path_confusion.__doc__ or "")


def test_path_headers_are_lowercase():
    for name in PATH_HEADERS:
        assert name == name.lower()


def test_module_is_offline_and_standard_library_only():
    with open(path_confusion.__file__, encoding="utf-8") as handle:
        source = handle.read()
    tree = ast.parse(source)
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            imported.add((node.module or "").split(".")[0])
    assert imported <= {"__future__", "re", "dataclasses", "typing", "urllib", "raven"}
    for banned in ("socket", "subprocess", "os", "requests", "http", "pickle",
                   "ctypes"):
        assert banned not in imported
    names = {node.id for node in ast.walk(tree) if isinstance(node, ast.Name)}
    assert not names & {"eval", "exec", "open", "compile", "__import__"}
    for forbidden in ("eval(", "exec(", "open(", "subprocess", "socket.", "urlopen"):
        assert forbidden not in source
    assert set(path_confusion.__all__) <= set(dir(path_confusion))


def test_all_emitted_kinds_are_declared():
    produced = set(kinds(analyze_path_confusion(_mixed())))
    produced.add("path_confusion.input-truncated")
    assert produced <= set(KINDS)


def test_every_signal_carries_references():
    for sig in analyze_path_confusion(_mixed()):
        assert sig.references and all("http" in r for r in sig.references)
