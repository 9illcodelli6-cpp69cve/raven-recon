"""Path-traversal / LFI surface map: traversal & absolute-path shapes, redaction, caps.

Every signal is a REVIEW PRIORITY, never a verdict: these tests check that the
analyzer flags the researcher's own captured inputs (path/include-suggestive
names and values that already carry a traversal, absolute-path, wrapper or
null-byte shape) without inventing any traversal string, and that it stays quiet
on clean input, bounds hostile input, and never leaks a credential.
"""
import ast
import json
import time
from urllib.parse import quote

import pytest

from raven.analyzers import path_traversal
from raven.analyzers.base import Signal, sort_signals
from raven.analyzers.path_traversal import (
    ANALYZER,
    KINDS,
    MAX_REQUESTS,
    MAX_SIGNALS,
    PATH_NAME_KEYWORDS,
    CapturedRequest,
    analyze_path_traversal,
)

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


# ------------------------------------------------------- literal dot-dot

def test_literal_traversal_sequence_is_high():
    sig = by_kind(analyze_path_traversal(req(f"{BASE}/download?file=../../../../etc/passwd")),
                  "traversal-sequence")
    assert sig.severity == "high" and sig.confidence == pytest.approx(0.75)
    assert sig.detail["shapes"] == ["dot-dot"]
    assert sig.detail["source"] == "query" and sig.detail["field"] == "file"


def test_backslash_traversal_sequence_is_flagged():
    sig = by_kind(analyze_path_traversal(req(f"{BASE}/x?file=..\\..\\boot.ini")),
                  "traversal-sequence")
    assert sig.detail["shapes"] == ["dot-dot"]


def test_traversal_fires_regardless_of_field_name():
    # A value-level shape is flagged even when the name is not path-suggestive.
    sig = by_kind(analyze_path_traversal(req(f"{BASE}/x?q=../../../etc/shadow")),
                  "traversal-sequence")
    assert sig.detail["name_keywords"] == []


def test_title_and_contract_are_neutral():
    sig = analyze_path_traversal(req(f"{BASE}/d?file=../../a"))[0]
    assert sig.analyzer == ANALYZER and sig.kind in KINDS
    assert "review candidate" in sig.title.lower()
    for word in ("vulnerable", "exploitable", "payload", "confirmed"):
        assert word not in dump([sig]).lower()


def test_bare_dotdot_path_segment_is_flagged():
    sig = by_kind(analyze_path_traversal(req(f"{BASE}/download/../../etc/passwd")),
                  "traversal-sequence")
    assert sig.detail["source"] == "path"


# ------------------------------------------------------- encoded traversal

@pytest.mark.parametrize("raw_value", [
    "%2e%2e%2f%2e%2e%2fetc",     # fully encoded ../../
    "..%2f..%2fetc",             # dots + encoded slash
    "%2e%2e%5cwindows",          # encoded ..\
    "%252e%252e%252fetc",        # double-encoded
    "%c0%ae%c0%aeetc",           # over-long
])
def test_encoded_traversal_in_json_body_is_medium(raw_value):
    body = {"file": raw_value}
    sig = by_kind(analyze_path_traversal(req(f"{BASE}/w", method="POST", body=body,
                  content_type="application/json")), "encoded-traversal")
    assert sig.severity == "medium" and sig.confidence == pytest.approx(0.7)
    assert sig.detail["shapes"] == ["encoded-traversal"]


def test_double_encoded_in_query_stays_encoded():
    # One URL-decode leaves a still-encoded dot-dot: encoded-traversal, not literal.
    sig = by_kind(analyze_path_traversal(req(f"{BASE}/x?file=%252e%252e%252fpasswd")),
                  "encoded-traversal")
    assert "encoded-traversal" in sig.detail["shapes"]


def test_single_encoded_in_query_decodes_to_literal():
    sig = by_kind(analyze_path_traversal(req(f"{BASE}/x?file=%2e%2e%2f%2e%2e%2fpasswd")),
                  "traversal-sequence")
    assert sig.detail["shapes"] == ["dot-dot"]


# -------------------------------------------------------- stream wrappers

@pytest.mark.parametrize("value, ok", [
    ("php://filter/convert.base64-encode/resource=index", True),
    ("php://input", True),
    ("file:///etc/passwd", True),
    ("phar://archive.phar/x", True),
    ("data://text/plain;base64,aGVsbG8=", True),
    ("zip://archive.zip%23file", True),
    ("expect://id", True),
])
def test_stream_wrappers_are_high(value, ok):
    sig = by_kind(analyze_path_traversal(req(f"{BASE}/v?page=" + quote(value, safe=":/@?=&;,%"))),
                  "stream-wrapper")
    assert sig.severity == "high" and sig.confidence == pytest.approx(0.8)
    assert "stream-wrapper" in sig.detail["shapes"]


def test_wrapper_inside_value_is_detected():
    sig = by_kind(analyze_path_traversal(req(f"{BASE}/v?page=index|php://filter/x")),
                  "stream-wrapper")
    assert "stream-wrapper" in sig.detail["shapes"]


# ------------------------------------------------------------- null byte

@pytest.mark.parametrize("url", [
    f"{BASE}/x?file=/etc/passwd%00.png",       # actual NUL after decode
    f"{BASE}/x?file=boot.ini%2500",            # encoded %2500 -> %00
])
def test_null_byte_markers_are_high(url):
    sig = by_kind(analyze_path_traversal(req(url)), "null-byte")
    assert sig.severity == "high" and sig.confidence == pytest.approx(0.8)
    assert "null-byte" in sig.detail["shapes"]


@pytest.mark.parametrize("raw", ["a\\x00b", "etc\\u0000", "x%00y"])
def test_null_byte_text_markers_in_json(raw):
    body = {"file": raw}
    sig = by_kind(analyze_path_traversal(req(f"{BASE}/w", method="POST", body=body,
                  content_type="application/json")), "null-byte")
    assert "null-byte" in sig.detail["shapes"]


def test_null_byte_wins_over_dotdot_in_precedence():
    sig = analyze_path_traversal(req(f"{BASE}/x?file=../../etc/passwd%00"))[0]
    assert sig.kind == "path_traversal.null-byte"
    assert "dot-dot" in sig.detail["shapes"]


# ---------------------------------------------------------- absolute path

def test_windows_drive_path_is_absolute_medium():
    sig = by_kind(analyze_path_traversal(req(f"{BASE}/x?template=C:\\windows\\win.ini")),
                  "absolute-path")
    assert sig.severity == "medium" and sig.confidence == pytest.approx(0.6)
    assert sig.detail["shapes"] == ["windows-absolute"]


def test_unc_path_is_windows_absolute():
    sig = by_kind(analyze_path_traversal(req(f"{BASE}/x?file=\\\\server\\share\\x")),
                  "absolute-path")
    assert sig.detail["shapes"] == ["windows-absolute"]


def test_windows_absolute_fires_without_a_path_name():
    sig = by_kind(analyze_path_traversal(req(f"{BASE}/x?q=D:/data/secret")), "absolute-path")
    assert sig.detail["shapes"] == ["windows-absolute"] and sig.detail["name_keywords"] == []


def test_posix_absolute_needs_a_path_suggestive_name():
    sig = by_kind(analyze_path_traversal(req(f"{BASE}/x?file=/etc/passwd")), "absolute-path")
    assert sig.detail["shapes"] == ["posix-absolute"]
    assert sig.confidence == pytest.approx(0.55)
    assert "file" in sig.detail["name_keywords"]


@pytest.mark.parametrize("name", ["q", "next", "redirect", "return", "data"])
def test_posix_absolute_without_path_name_is_not_flagged(name):
    # A leading-slash value in a non-path field is open-redirect territory, not LFI.
    assert analyze_path_traversal(req(f"{BASE}/x?{name}=/dashboard/home")) == []


def test_scheme_relative_value_is_not_treated_as_absolute():
    # "//host/a" is scheme-relative, not a leading-slash absolute path; with a
    # non-path field name it produces nothing.
    assert analyze_path_traversal(req(f"{BASE}/x?q=//cdn.example/a")) == []


# ---------------------------------------------------------- name matching

@pytest.mark.parametrize("name", sorted({
    "file", "path", "dir", "template", "page", "include", "doc", "download",
    "attachment", "img", "load", "view",
}))
def test_core_path_names_produce_at_least_an_info_signal(name):
    signals = analyze_path_traversal(req(f"{BASE}/go?{name}=plainvalue123"))
    assert signals, name
    assert signals[0].detail["name_keywords"], name


@pytest.mark.parametrize("name", [
    "fileName", "file_path", "templateName", "downloadUrl", "includeFile",
    "pathname", "directory", "attachmentId", "thumbnail",
])
def test_compound_and_camelcase_names_match(name):
    sig = by_kind(analyze_path_traversal(req(f"{BASE}/go?{name}=plainvalue123")),
                  "path-named-field")
    assert sig.severity == "info" and sig.confidence == pytest.approx(0.4)
    assert sig.detail["name_keywords"]


@pytest.mark.parametrize("name", ["q", "id", "sort", "color", "qty", "comment", "search", "url"])
def test_ordinary_names_with_plain_values_make_no_signal(name):
    assert analyze_path_traversal(req(f"{BASE}/list?{name}=blue")) == []


def test_redirect_does_not_match_the_dir_keyword():
    # "redirect" / "directory-less" names must not trip the short word "dir".
    assert analyze_path_traversal(req(f"{BASE}/x?redirect=home&direction=up")) == []


def test_every_name_keyword_is_lowercase_wordlike():
    for kw in PATH_NAME_KEYWORDS:
        assert kw == kw.lower() and kw.isalnum()


def test_name_only_match_lists_no_shapes():
    sig = by_kind(analyze_path_traversal(req(f"{BASE}/go?template=home")), "path-named-field")
    assert sig.detail["shapes"] == []


# -------------------------------------------------------------- sources

def test_matrix_parameter_is_read():
    sig = by_kind(analyze_path_traversal(req(f"{BASE}/get;file=..%2f..%2fetc%2fpasswd/x")),
                  "traversal-sequence")
    assert sig.detail["source"] == "path-param" and sig.detail["field"] == "file"


def test_query_values_are_url_decoded():
    sig = by_kind(analyze_path_traversal(req(f"{BASE}/x?file=%2e%2e%2f%2e%2e%2fetc")),
                  "traversal-sequence")
    assert sig.detail["source"] == "query"


def test_form_body_fields_are_read():
    sig = by_kind(analyze_path_traversal(req(f"{BASE}/submit", method="POST",
                  body="file=..%2f..%2fetc%2fpasswd&name=ok",
                  content_type="application/x-www-form-urlencoded")), "traversal-sequence")
    assert sig.detail["source"] == "form" and sig.detail["field"] == "file"


def test_json_body_is_flattened_with_paths():
    body = {"include": "../inc/footer.php",
            "cfg": {"tpl": "php://filter/convert.base64-encode/resource=x"},
            "name": "fine", "pages": ["/etc/hosts"]}
    signals = analyze_path_traversal(req(f"{BASE}/w", method="POST", body=body,
                                         content_type="application/json"))
    fields = {s.detail["field"] for s in signals}
    assert {"include", "cfg.tpl"} <= fields
    assert by_kind(signals, "stream-wrapper").detail["source"] == "json"


def test_sniffed_json_body_without_content_type():
    body = '{"file": "/etc/passwd%00"}'
    sig = by_kind(analyze_path_traversal(req(f"{BASE}/w", method="POST", body=body)),
                  "null-byte")
    assert sig.detail["source"] == "json"


def test_multipart_body_is_not_parsed():
    assert analyze_path_traversal(req(f"{BASE}/u", method="POST",
                                      body="--x\r\nfile=../../etc/passwd",
                                      content_type="multipart/form-data; boundary=x")) == []


def test_path_segment_name_does_not_self_match_the_path_keyword():
    # The synthetic segment name "path[i]" must not count as a "path" name match.
    assert analyze_path_traversal(req(f"{BASE}/documents/report")) == []


# ------------------------------------------------------------- headers

def test_path_header_with_traversal_value_is_flagged():
    sig = by_kind(analyze_path_traversal(req(BASE + "/", headers={
        "Destination": "/dav/../../etc/passwd"})), "traversal-sequence")
    assert sig.detail["source"] == "header" and sig.detail["field"] == "Destination"


def test_x_original_url_wrapper_is_flagged():
    sig = by_kind(analyze_path_traversal(req(BASE + "/", headers={
        "X-Original-URL": "file:///etc/passwd"})), "stream-wrapper")
    assert sig.detail["source"] == "header"


def test_plain_path_header_value_is_not_flagged():
    # A normal absolute path in a path header (no traversal shape) is quiet.
    assert analyze_path_traversal(req(BASE + "/", headers={
        "Destination": "/files/report.pdf"})) == []


def test_non_path_headers_are_ignored_even_with_traversal_shape():
    assert analyze_path_traversal(req(BASE + "/", headers={
        "Referer": "https://app.example.com/../../etc",
        "User-Agent": "scanner/1.0", "X-Forwarded-For": "10.0.0.1"})) == []


def test_credential_headers_are_never_read():
    signals = analyze_path_traversal(req(BASE + "/", headers={
        "Authorization": "Bearer " + SECRET, "Cookie": "sid=" + SECRET}))
    assert signals == [] and SECRET not in dump(signals)


def test_raw_header_block_is_accepted():
    block = "GET / HTTP/1.1\r\nHost: app.example.com\r\nDestination: /x/../../etc/passwd\r\n\r\n"
    sig = by_kind(analyze_path_traversal(req(headers=block)), "traversal-sequence")
    assert sig.detail["field"] == "Destination"


# ---------------------------------------------------------- credential safety

@pytest.mark.parametrize("name", ["token", "access_token", "password", "api_key",
                                  "sessionid", "client_secret", "csrfToken"])
def test_credential_named_fields_are_never_emitted(name):
    signals = analyze_path_traversal(req(f"{BASE}/x?{name}=../../etc/passwd"))
    assert signals == [] and "etc/passwd" not in dump(signals)


@pytest.mark.parametrize("value", [FAKE_JWT, FAKE_KEY, "Bearer " + SECRET])
def test_credential_shaped_values_are_skipped(value):
    signals = analyze_path_traversal(req(f"{BASE}/x?file=" + quote(value)))
    assert signals == [] and value not in dump(signals)


def test_token_query_param_inside_a_value_is_redacted():
    url = f"{BASE}/x?file=" + quote(f"../../x?access_token={TOKEN}", safe=":/@?=&")
    signals = analyze_path_traversal(req(url))
    text = dump(signals)
    assert signals and TOKEN not in text
    assert by_kind(signals, "traversal-sequence").detail["shapes"] == ["dot-dot"]


def test_userinfo_in_a_value_is_redacted():
    url = f"{BASE}/x?file=" + quote(f"https://u:{SECRET}@h/../../a", safe=":/@?=&")
    signals = analyze_path_traversal(req(url))
    assert signals and SECRET not in dump(signals)


def test_evidence_is_clipped_and_single_line():
    long_value = "../" * 400 + "etc/passwd"
    sig = analyze_path_traversal(req(f"{BASE}/x?file={long_value}"))[0]
    assert len(sig.evidence) <= 120 and "\n" not in sig.evidence


def test_request_url_userinfo_never_reaches_location():
    url = f"https://admin:{SECRET}@app.example.com/x?file=../../etc/passwd"
    signals = analyze_path_traversal(req(url))
    assert signals and SECRET not in dump(signals)
    assert all("admin:" not in s.location for s in signals)


# ------------------------------------------------------------ precedence

def test_wrapper_wins_over_dotdot():
    sig = analyze_path_traversal(req(f"{BASE}/x?page=php://filter/resource=../../x"))[0]
    assert sig.kind == "path_traversal.stream-wrapper"
    assert set(sig.detail["shapes"]) >= {"stream-wrapper", "dot-dot"}


def test_each_shape_on_the_same_field_is_distinct():
    signals = analyze_path_traversal([
        req(f"{BASE}/x?file=../../etc/passwd"),
        req(f"{BASE}/x?file=php://input"),
    ])
    assert set(kinds(signals)) == {"path_traversal.traversal-sequence",
                                   "path_traversal.stream-wrapper"}


# ------------------------------------------------------ ordering / determinism

def _mixed():
    return [
        req(f"{BASE}/a?file=../../etc/passwd%00"),       # null-byte (high)
        req(f"{BASE}/b?page=php://filter/x"),            # wrapper (high)
        req(f"{BASE}/c?img=%252e%252e%252fx"),           # encoded (medium)
        req(f"{BASE}/d?template=home"),                  # name-only (info)
        req(f"{BASE}/e?file=/var/www/x"),                # absolute (medium)
    ]


def test_signals_sorted_by_review_priority_highest_first():
    signals = analyze_path_traversal(_mixed())
    assert signals == sort_signals(signals)
    assert [s.rank for s in signals] == sorted((s.rank for s in signals), reverse=True)
    assert signals[0].severity == "high"


def test_output_is_deterministic_and_order_independent():
    forward = dump(analyze_path_traversal(_mixed()))
    assert forward == dump(analyze_path_traversal(_mixed()))
    assert forward == dump(analyze_path_traversal(list(reversed(_mixed()))))


def test_identical_field_across_requests_is_deduplicated():
    one = analyze_path_traversal([req(f"{BASE}/x?file=../../etc/passwd")])
    many = analyze_path_traversal([req(f"{BASE}/x?file=../../etc/passwd")] * 5)
    assert kinds(one) == kinds(many) == ["path_traversal.traversal-sequence"]


def test_same_field_on_distinct_endpoints_each_get_a_signal():
    signals = analyze_path_traversal([
        req(f"{BASE}/a?file=../../etc/passwd"),
        req(f"{BASE}/b?file=../../etc/passwd"),
    ])
    assert len(signals) == 2 and set(kinds(signals)) == {"path_traversal.traversal-sequence"}


def test_inputs_are_not_mutated():
    headers = {"Destination": "/x/../../etc/passwd"}
    body = {"file": "../../etc/passwd"}
    snapshot = json.dumps([headers, body], sort_keys=True)
    analyze_path_traversal(req(BASE + "/", headers=headers, body=body,
                               content_type="application/json"))
    assert json.dumps([headers, body], sort_keys=True) == snapshot


# ------------------------------------------------------------- input handling

def test_accepts_single_request_iterable_and_none():
    one = req(f"{BASE}/x?file=../../etc/passwd")
    assert kinds(analyze_path_traversal(one)) == kinds(analyze_path_traversal([one])) \
        == kinds(analyze_path_traversal(iter((one,))))
    assert analyze_path_traversal(None) == [] and analyze_path_traversal([]) == []


@pytest.mark.parametrize("bad", ["https://x", b"raw", {"file": "x"}, 42, [object()], [None]])
def test_wrong_types_raise_type_error(bad):
    with pytest.raises(TypeError):
        analyze_path_traversal(bad)


def test_request_without_url_body_or_headers_is_empty():
    assert analyze_path_traversal(req()) == []
    assert analyze_path_traversal(req(url="")) == []


@pytest.mark.parametrize("url", [
    "not a url", "ftp://[::1", "//evil.example/x", "/relative/path?file=../../etc/passwd",
    "https://" + "a" * 20000 + "/x",
])
def test_odd_urls_never_crash(url):
    signals = analyze_path_traversal(req(url))
    for sig in signals:
        assert isinstance(sig, Signal) and len(sig.location) <= 300
    json.loads(dump(signals))


def test_path_only_url_still_reads_query_targets():
    sig = by_kind(analyze_path_traversal(req("/relative/path?file=../../etc/passwd")),
                  "traversal-sequence")
    assert sig.detail["source"] == "query"


# ------------------------------------------------------------------- caps

def test_request_cap_is_reported():
    many = [req(f"{BASE}/list?q={i}") for i in range(MAX_REQUESTS + 3)]
    signals = analyze_path_traversal(many)
    trunc = by_kind(signals, "input-truncated")
    assert trunc.detail["dropped_requests"] == 3


def test_signal_cap_bounds_output():
    many = [req(f"{BASE}/x{i}?file=../../etc/passwd") for i in range(MAX_SIGNALS + 50)]
    signals = analyze_path_traversal(many)
    assert len(signals) <= MAX_SIGNALS + 1
    assert "path_traversal.input-truncated" in kinds(signals)


def test_huge_body_and_many_fields_do_not_blow_up():
    body = "&".join(f"p{i}=../../etc/passwd" for i in range(50_000))
    signals = analyze_path_traversal(req(f"{BASE}/x", method="POST", body=body,
                                         content_type="application/x-www-form-urlencoded"))
    assert isinstance(signals, list)
    assert all(isinstance(s, Signal) for s in signals)


def test_one_megabyte_of_hostile_input_is_quick():
    blob = "../" * 300_000 + "etc/passwd"
    hostile = req("https://app.example.com/" + "p" * 400_000 + "?file=" + blob,
                  headers=[(f"x-{i}", "v") for i in range(5_000)],
                  body="x=" + "<" * 400_000, content_type="application/x-www-form-urlencoded")
    start = time.perf_counter()
    signals = analyze_path_traversal([hostile] + [req(f"{BASE}/q{i}?file=../../a")
                                                  for i in range(100)])
    assert time.perf_counter() - start < 2.0
    assert isinstance(signals, list) and len(dump(signals)) < 400_000


# ------------------------------------------------------------- hostile content

@pytest.mark.parametrize("value", [
    "../../etc/passwd\r\nX-Injected: 1", "../a\x00b", "..\\..\\x",
    "\u202e../etc", "php://filter/" + "x" * 5000, "%2e%2e%2f" * 200,
])
def test_hostile_values_never_crash_and_stay_printable(value):
    signals = analyze_path_traversal(req(f"{BASE}/x?file=" + quote(value, safe=":/@?=&%\\")
                                         + "&dir=" + value))
    for sig in signals:
        for text in strings(sig.to_dict()):
            assert text.isprintable() and len(text) <= 400, repr(text[:80])
    json.loads(dump(signals))


# --------------------------------------------------------------- no verdicts

def test_no_signal_output_claims_a_verdict():
    signals = analyze_path_traversal(_mixed())
    text = dump(signals).lower()
    for word in ("vulnerable", "exploitable", "payload", "0wn", "confirmed vuln"):
        assert word not in text
    for sig in signals:
        for key in ("observed", "inferred", "not_established", "next_steps"):
            assert key in sig.detail
        assert any("review priority only" in line for line in sig.detail["not_established"])


def test_next_steps_do_not_emit_traversal_strings_to_try():
    sig = by_kind(analyze_path_traversal(req(f"{BASE}/x?file=../../../etc/passwd")),
                  "traversal-sequence")
    joined = " ".join(sig.detail["next_steps"]).lower()
    for forbidden in ("../", "..\\", "%2e", "php://", "file://", "/etc/", "\\windows"):
        assert forbidden not in joined


def test_evidence_shows_the_capture_but_next_steps_never_do():
    sig = by_kind(analyze_path_traversal(req(f"{BASE}/x?file=../../secret.txt")),
                  "traversal-sequence")
    assert "../" in sig.evidence                         # the researcher's own capture
    assert "../" not in " ".join(sig.detail["next_steps"])


# ------------------------------------------------------------- module contract

def test_module_docstring_states_the_golden_rule():
    assert "Signals are review priorities, never vulnerability verdicts" in (
        path_traversal.__doc__ or "")


def test_module_is_offline_and_standard_library_only():
    with open(path_traversal.__file__, encoding="utf-8") as handle:
        source = handle.read()
    tree = ast.parse(source)
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            imported.add((node.module or "").split(".")[0])
    assert imported <= {"__future__", "json", "re", "dataclasses", "typing",
                        "urllib", "raven"}
    for banned in ("socket", "subprocess", "os", "requests", "http", "pickle",
                   "ctypes"):
        assert banned not in imported
    names = {node.id for node in ast.walk(tree) if isinstance(node, ast.Name)}
    assert not names & {"eval", "exec", "open", "compile", "__import__"}
    for forbidden in ("eval(", "exec(", "open(", "subprocess", "socket.", "urlopen"):
        assert forbidden not in source
    assert set(path_traversal.__all__) <= set(dir(path_traversal))


def test_all_emitted_kinds_are_declared():
    produced = set(kinds(analyze_path_traversal(_mixed())))
    produced.add("path_traversal.input-truncated")
    assert produced <= set(KINDS)


def test_every_signal_carries_references():
    for sig in analyze_path_traversal(_mixed()):
        assert sig.references and all("http" in r for r in sig.references)
