"""CSV / formula-injection surface: leading-character shapes, export context,
redaction, caps.

Every signal is a REVIEW PRIORITY, never a verdict: these tests check that the
analyzer flags the researcher's own captured inputs whose LEADING CHARACTER is a
spreadsheet-formula trigger (and a command/DDE token SHAPE that follows one)
without inventing a formula or payload, that it recognises a CSV/spreadsheet
export context, stays quiet on ordinary input (plain numbers included), bounds
hostile input, and never leaks a credential.

No formula or DDE attack string is authored here: the "dde" shapes used below are
assembled from inert fragments and are minimal leading-character shapes, not
working payloads.
"""
import ast
import json
import time
from urllib.parse import quote

import pytest

from raven.analyzers import csv_injection
from raven.analyzers.base import Signal, sort_signals
from raven.analyzers.csv_injection import (
    ANALYZER,
    FORMULA_CHARS,
    KINDS,
    MAX_REQUESTS,
    MAX_SIGNALS,
    CapturedRequest,
    analyze_csv_injection,
)

BASE = "https://app.example.com"
# Fake secrets assembled from pieces so no credential-shaped literal exists here.
SECRET = "S3cr" + "etSessionValue" + "9" * 10
TOKEN = "QUERYTOKEN" + "1234567890"
FAKE_JWT = "ey" + "J" + "a" * 20 + "." + "b" * 24 + "." + "c" * 24
FAKE_KEY = "sk_" + "live_" + "a" * 24

# Inert leading-character shapes (not working payloads), built from fragments.
EQ = "="            # the formula-triggering equals sign
AT = "@"            # at-sign (function) trigger
PLUS = "+"
MINUS = "-"
DDE_TOKEN_SHAPE = EQ + "cm" + "d"          # '=' followed by a command token shape
DDE_PIPE_SHAPE = EQ + "a" + "|" + "b"      # '=' with a DDE separator shape
PLAIN_FORMULA = EQ + "1+2"                 # harmless arithmetic formula shape
AT_FORMULA = AT + "SUM(1,2)"               # harmless function shape


def req(url=None, **kw):
    return CapturedRequest(url=url, **kw)


def qreq(name, value, **kw):
    """A GET with a single url-encoded query parameter."""
    return req(f"{BASE}/x?{name}={quote(value, safe='')}", **kw)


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


# ----------------------------------------------------- formula leading char

@pytest.mark.parametrize("value, lead", [
    (PLAIN_FORMULA, "="),
    (AT_FORMULA, "@"),
    (MINUS + "2+3", "-"),         # non-numeric body after the sign
    (PLUS + "A1", "+"),
])
def test_leading_formula_chars_are_flagged(value, lead):
    sig = by_kind(analyze_csv_injection(qreq("title", value)), "formula-leading-char")
    assert sig.detail["leading_char"] == lead
    assert sig.detail["source"] == "query" and sig.detail["field"] == "title"
    assert sig.severity == "low"


@pytest.mark.parametrize("ws, label", [("\t", "tab"), ("\r", "carriage-return")])
def test_leading_tab_or_cr_before_the_trigger_is_recognised(ws, label):
    sig = by_kind(analyze_csv_injection(qreq("note", ws + PLAIN_FORMULA)),
                  "formula-leading-char")
    assert sig.detail["leading_whitespace"] == label
    assert sig.detail["leading_char"] == "="


def test_equals_and_at_are_low_with_confidence_point_six():
    for value in (PLAIN_FORMULA, AT_FORMULA):
        sig = by_kind(analyze_csv_injection(qreq("c", value)), "formula-leading-char")
        assert sig.severity == "low" and sig.confidence == pytest.approx(0.6)


@pytest.mark.parametrize("value", [MINUS + "5", PLUS + "3.14", MINUS + "1,000",
                                   PLUS + "1e9", MINUS + "50%", MINUS + "0"])
def test_plain_numbers_after_a_sign_are_not_flagged(value):
    assert analyze_csv_injection(qreq("price", value)) == []


@pytest.mark.parametrize("value", ["blue", "hello world", "user@host.example",
                                   "123", "a=b", "C:/path"])
def test_ordinary_values_make_no_signal(value):
    assert analyze_csv_injection(qreq("field", value)) == []


def test_empty_and_whitespace_only_values_are_quiet():
    assert analyze_csv_injection(qreq("a", "")) == []
    assert analyze_csv_injection(qreq("a", "\t\r")) == []


# ----------------------------------------------------------------- dde prefix

@pytest.mark.parametrize("value", [DDE_TOKEN_SHAPE, DDE_PIPE_SHAPE])
def test_dde_command_shape_is_medium(value):
    sig = by_kind(analyze_csv_injection(qreq("payloadfield", value)), "dde-prefix")
    assert sig.severity == "medium" and sig.confidence == pytest.approx(0.6)
    assert sig.detail["dde_shape"] is True and sig.detail["leading_char"] == "="


def test_dde_prefix_outranks_a_plain_formula_in_sort_order():
    signals = analyze_csv_injection([qreq("a", PLAIN_FORMULA), qreq("b", DDE_TOKEN_SHAPE)])
    assert signals[0].kind == "csv_injection.dde-prefix"
    assert signals == sort_signals(signals)


def test_dde_shape_requires_a_leading_formula_char():
    # The same token without a leading formula character is not a dde-prefix.
    assert analyze_csv_injection(qreq("a", "cm" + "d something")) == []


# --------------------------------------------------------------- export context

def test_export_content_type_is_an_info_signal():
    sig = by_kind(analyze_csv_injection(req(f"{BASE}/users", content_type="text/csv")),
                  "export-context")
    assert sig.severity == "info" and sig.detail["indicator_kind"] == "content-type"


@pytest.mark.parametrize("ctype", [
    "application/vnd.ms-excel",
    "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    "text/tab-separated-values",
])
def test_spreadsheet_content_types_are_export_contexts(ctype):
    sig = by_kind(analyze_csv_injection(req(f"{BASE}/u", content_type=ctype)), "export-context")
    assert sig.detail["indicator_kind"] == "content-type"


def test_endpoint_extension_is_an_export_context():
    sig = by_kind(analyze_csv_injection(req(f"{BASE}/reports/users.csv")), "export-context")
    assert sig.detail["indicator_kind"] == "endpoint"


def test_export_query_parameter_is_an_export_context():
    sig = by_kind(analyze_csv_injection(req(f"{BASE}/users?format=xlsx")), "export-context")
    assert sig.detail["indicator_kind"] == "query"


def test_content_disposition_filename_is_an_export_context():
    sig = by_kind(analyze_csv_injection(req(f"{BASE}/dl", headers={
        "Content-Disposition": 'attachment; filename="users.csv"'})), "export-context")
    assert sig.detail["indicator_kind"] == "content-disposition"


def test_accept_header_csv_is_an_export_context():
    sig = by_kind(analyze_csv_injection(req(f"{BASE}/u", headers={"Accept": "text/csv"})),
                  "export-context")
    assert sig.detail["indicator_kind"] == "content-type"


def test_non_export_request_has_no_export_context():
    assert "csv_injection.export-context" not in kinds(
        analyze_csv_injection(req(f"{BASE}/users?format=json", content_type="application/json")))


def test_export_context_raises_confidence_of_a_formula_field():
    url = f"{BASE}/export?format=csv&name={quote(PLAIN_FORMULA, safe='')}"
    signals = analyze_csv_injection(req(url))
    formula = by_kind(signals, "formula-leading-char")
    assert formula.detail["export_context"] is True
    assert formula.confidence == pytest.approx(0.7)   # 0.6 bumped by +0.1
    assert "csv_injection.export-context" in kinds(signals)


# ------------------------------------------------------------- input sources

def test_form_body_fields_are_read():
    sig = by_kind(analyze_csv_injection(req(f"{BASE}/submit", method="POST",
                  body="comment=" + quote(PLAIN_FORMULA, safe="") + "&ok=yes",
                  content_type="application/x-www-form-urlencoded")),
                  "formula-leading-char")
    assert sig.detail["source"] == "form" and sig.detail["field"] == "comment"


def test_json_body_is_flattened_with_paths():
    body = {"label": AT_FORMULA, "cfg": {"note": PLAIN_FORMULA}, "ok": "fine",
            "rows": [MINUS + "2+3"]}
    signals = analyze_csv_injection(req(f"{BASE}/w", method="POST", body=body,
                                        content_type="application/json"))
    fields = {s.detail["field"] for s in signals}
    assert {"label", "cfg.note", "rows[0]"} <= fields
    assert by_kind(signals, "formula-leading-char").detail["source"] == "json"


def test_sniffed_json_body_without_content_type():
    body = json.dumps({"title": PLAIN_FORMULA})
    sig = by_kind(analyze_csv_injection(req(f"{BASE}/w", method="POST", body=body)),
                  "formula-leading-char")
    assert sig.detail["source"] == "json" and sig.detail["field"] == "title"


def test_multipart_body_is_not_parsed():
    assert analyze_csv_injection(req(f"{BASE}/u", method="POST",
            body="--x\r\nname=" + PLAIN_FORMULA,
            content_type="multipart/form-data; boundary=x")) == []


def test_query_values_are_url_decoded():
    # %09 is a tab; %3D is '='.
    sig = by_kind(analyze_csv_injection(req(f"{BASE}/x?v=%09%3D1")), "formula-leading-char")
    assert sig.detail["leading_whitespace"] == "tab" and sig.detail["leading_char"] == "="


def test_json_numeric_scalars_do_not_trigger():
    body = {"a": -5, "b": 3.14, "c": True, "d": None}
    assert analyze_csv_injection(req(f"{BASE}/w", method="POST", body=body,
                                     content_type="application/json")) == []


# ----------------------------------------------------------- credential safety

@pytest.mark.parametrize("name", ["password", "api_key", "token", "access_token",
                                  "sessionid", "client_secret", "csrfToken"])
def test_credential_named_fields_are_never_emitted(name):
    signals = analyze_csv_injection(qreq(name, PLAIN_FORMULA))
    assert signals == []


@pytest.mark.parametrize("value", [FAKE_JWT, FAKE_KEY, "Bearer " + SECRET])
def test_credential_shaped_values_are_skipped(value):
    signals = analyze_csv_injection(qreq("note", value))
    assert signals == []
    assert value not in dump(signals)


def test_userinfo_and_token_in_a_formula_value_are_redacted():
    # A captured value that begins with '=' and happens to embed a URL credential.
    value = EQ + f"HYPERLINK(https://user:{SECRET}@x.io/?access_token={TOKEN})"
    signals = analyze_csv_injection(qreq("link", value))
    text = dump(signals)
    assert signals and SECRET not in text and TOKEN not in text


def test_request_url_userinfo_never_reaches_location():
    url = f"https://admin:{SECRET}@app.example.com/x?t={quote(PLAIN_FORMULA, safe='')}"
    signals = analyze_csv_injection(req(url))
    assert signals and SECRET not in dump(signals)
    assert all("admin:" not in s.location for s in signals)


def test_evidence_is_clipped_and_single_line():
    long_value = EQ + "A" * 500
    sig = analyze_csv_injection(qreq("c", long_value))[0]
    assert len(sig.evidence) <= 120 and "\n" not in sig.evidence


def test_opaque_long_value_keeps_only_its_leading_char_visible():
    opaque = EQ + "B" * 40   # alnum, no spaces -> masked, leading '=' kept
    sig = analyze_csv_injection(qreq("c", opaque))[0]
    assert "BBBBBBBB" not in sig.evidence


# -------------------------------------------------- neutral wording / contract

def test_titles_and_output_are_neutral():
    signals = analyze_csv_injection([qreq("a", PLAIN_FORMULA), qreq("b", DDE_TOKEN_SHAPE),
                                     req(f"{BASE}/u.csv")])
    text = dump(signals).lower()
    for word in ("vulnerable", "exploitable", "0wn", "confirmed vuln"):
        assert word not in text
    for sig in signals:
        assert sig.analyzer == ANALYZER and sig.kind in KINDS
        assert "review" in sig.title.lower() or "export context" in sig.title.lower()


def test_signal_detail_carries_the_review_contract():
    signals = analyze_csv_injection([qreq("a", PLAIN_FORMULA), req(f"{BASE}/u.csv")])
    for sig in signals:
        for key in ("observed", "inferred", "not_established", "next_steps"):
            assert key in sig.detail
        assert any("review priority only" in line for line in sig.detail["not_established"])


def test_next_steps_do_not_emit_a_formula_or_dde_string():
    sig = by_kind(analyze_csv_injection(qreq("a", DDE_TOKEN_SHAPE)), "dde-prefix")
    joined = " ".join(sig.detail["next_steps"] + sig.detail["inferred"])
    for ch in ("=", "@"):
        assert ch not in joined
    assert "cmd" not in joined.lower()


# ------------------------------------------------------ ordering / determinism

def _mixed():
    return [
        qreq("a", DDE_TOKEN_SHAPE),
        qreq("b", PLAIN_FORMULA),
        qreq("c", AT_FORMULA),
        req(f"{BASE}/reports/data.csv"),
        req(f"{BASE}/plain?q=hello"),
    ]


def test_signals_sorted_by_review_priority_highest_first():
    signals = analyze_csv_injection(_mixed())
    assert signals == sort_signals(signals)
    assert [s.rank for s in signals] == sorted((s.rank for s in signals), reverse=True)
    assert signals[0].kind == "csv_injection.dde-prefix"


def test_output_is_deterministic_and_order_independent():
    forward = dump(analyze_csv_injection(_mixed()))
    assert forward == dump(analyze_csv_injection(_mixed()))
    assert forward == dump(analyze_csv_injection(list(reversed(_mixed()))))


def test_identical_field_across_requests_is_deduplicated():
    one = analyze_csv_injection([qreq("t", PLAIN_FORMULA)])
    many = analyze_csv_injection([qreq("t", PLAIN_FORMULA)] * 5)
    assert kinds(one) == kinds(many) == ["csv_injection.formula-leading-char"]


def test_inputs_are_not_mutated():
    headers = {"Accept": "text/csv"}
    body = {"title": PLAIN_FORMULA}
    snapshot = json.dumps([headers, body], sort_keys=True)
    analyze_csv_injection(req(f"{BASE}/x", headers=headers, body=body,
                              content_type="application/json"))
    assert json.dumps([headers, body], sort_keys=True) == snapshot


# ------------------------------------------------------------- input handling

def test_accepts_single_request_iterable_and_none():
    one = qreq("t", PLAIN_FORMULA)
    assert kinds(analyze_csv_injection(one)) == kinds(analyze_csv_injection([one])) \
        == kinds(analyze_csv_injection(iter((one,))))
    assert analyze_csv_injection(None) == [] and analyze_csv_injection([]) == []


@pytest.mark.parametrize("bad", ["https://x", b"raw", {"url": "x"}, 42, [object()], [None]])
def test_wrong_types_raise_type_error(bad):
    with pytest.raises(TypeError):
        analyze_csv_injection(bad)


def test_request_without_url_body_or_headers_is_empty():
    assert analyze_csv_injection(req()) == []
    assert analyze_csv_injection(req(url="")) == []


@pytest.mark.parametrize("url", [
    "not a url", "ftp://[::1", "//evil.example/x",
    f"/relative/path?t={quote(PLAIN_FORMULA, safe='')}",
    "https://" + "a" * 20000 + "/x",
])
def test_odd_urls_never_crash(url):
    signals = analyze_csv_injection(req(url))
    for sig in signals:
        assert isinstance(sig, Signal) and len(sig.location) <= 300
    json.loads(dump(signals))


def test_path_only_url_still_reads_query_targets():
    sig = by_kind(analyze_csv_injection(req(f"/relative/path?t={quote(PLAIN_FORMULA, safe='')}")),
                  "formula-leading-char")
    assert sig.detail["leading_char"] == "="


# ------------------------------------------------------------------- caps

def test_request_cap_is_reported():
    many = [req(f"{BASE}/list?page={i}") for i in range(MAX_REQUESTS + 3)]
    signals = analyze_csv_injection(many)
    trunc = by_kind(signals, "input-truncated")
    assert trunc.detail["dropped_requests"] == 3


def test_signal_cap_bounds_output():
    many = [qreq(f"f{i}", EQ + f"N{i}") for i in range(MAX_SIGNALS + 50)]
    signals = analyze_csv_injection(many)
    assert len(signals) <= MAX_SIGNALS + 1  # +1 for the input-truncated signal
    assert "csv_injection.input-truncated" in kinds(signals)


def test_huge_body_and_many_fields_do_not_blow_up():
    body = "&".join(f"p{i}=" + quote(EQ + str(i), safe="") for i in range(50_000))
    signals = analyze_csv_injection(req(f"{BASE}/x", method="POST", body=body,
                                        content_type="application/x-www-form-urlencoded"))
    assert isinstance(signals, list)
    assert all(isinstance(s, Signal) for s in signals)


def test_one_megabyte_of_hostile_input_is_quick():
    hostile = req("https://app.example.com/" + "p" * 500_000
                  + "?t=" + quote(EQ + "A" * 5000, safe=""),
                  headers=[(f"x-{i}", "v") for i in range(5_000)],
                  body="x=" + "<" * 500_000, content_type="application/x-www-form-urlencoded")
    start = time.perf_counter()
    signals = analyze_csv_injection([hostile] + [qreq(f"g{i}", EQ + str(i)) for i in range(100)])
    assert time.perf_counter() - start < 2.0
    assert isinstance(signals, list) and len(dump(signals)) < 400_000


# ------------------------------------------------------------- hostile content

@pytest.mark.parametrize("value", [
    EQ + "A\r\nX-Injected: 1", EQ + "a\x00b", EQ + "\u202eRTL",
    EQ + "x" * 5000, EQ + "例え", AT + "S\tUM",
])
def test_hostile_values_never_crash_and_stay_printable(value):
    signals = analyze_csv_injection(qreq("c", value))
    for sig in signals:
        for text in strings(sig.to_dict()):
            assert text.isprintable() and len(text) <= 400, repr(text[:80])
    json.loads(dump(signals))


# ------------------------------------------------------------- module contract

def test_module_docstring_states_the_golden_rule():
    assert "Signals are review priorities, never verdicts" in (csv_injection.__doc__ or "")


def test_formula_chars_constant_is_the_expected_set():
    assert FORMULA_CHARS == frozenset("=+-@")


def test_module_is_offline_and_standard_library_only():
    with open(csv_injection.__file__, encoding="utf-8") as handle:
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
    names = {node.id for node in ast.walk(tree) if isinstance(node, ast.Name)}
    assert not names & {"eval", "exec", "open", "compile", "__import__"}
    for forbidden in ("eval(", "exec(", "open(", "subprocess", "socket.",
                      "urlopen", "pickle"):
        assert forbidden not in source
    assert set(csv_injection.__all__) <= set(dir(csv_injection))


def test_all_emitted_kinds_are_declared():
    produced = set(kinds(analyze_csv_injection(_mixed())))
    produced.add("csv_injection.input-truncated")
    assert produced <= set(KINDS)
