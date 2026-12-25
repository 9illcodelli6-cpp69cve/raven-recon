"""Classic-SQL-injection surface map: metacharacter/keyword values, query-named
fields, and database error signatures in captured responses.

Every signal is a REVIEW PRIORITY, never a verdict: these tests check that the
analyzer flags the researcher's own captured inputs that carry a SQL
metacharacter or query shape, that contain a SQL keyword in a query-like
position, that are named like a query/filter/identifier parameter, or whose
captured response already quotes a relational-database error — WITHOUT running a
SQL engine, inventing a query string or emitting a payload. They also check it
stays quiet on clean input, bounds hostile input, and never leaks a credential.

The metacharacter- and keyword-carrying fixtures below are assembled from benign
pieces (a surname with an apostrophe, the English word "union", a double-dash in
prose, a self-equal comparison of a word with itself). They are stand-ins for
data a researcher ALREADY captured against an authorized target: inputs to the
detector, not attack strings to send anywhere. The error strings are verbatim
database error messages used as recognition signatures, not inputs to send.
"""
import ast
import json
import time

import pytest

from raven.analyzers import sql_injection_surface
from raven.analyzers.base import Signal, sort_signals
from raven.analyzers.sql_injection_surface import (
    ANALYZER,
    KINDS,
    MAX_FIELDS,
    MAX_REQUESTS,
    MAX_SIGNALS,
    QUERY_FIELDS,
    SQL_KEYWORDS,
    CapturedRequest,
    analyze_sql_injection_surface,
)

BASE = "https://app.example.com"

# Fake secrets assembled from pieces so no credential-shaped literal exists here.
SECRET = "S3cr" + "etSessionValue" + "9" * 12
TOKEN = "QUERYTOKEN" + "1234567890"
FAKE_JWT = "ey" + "J" + "a" * 20 + "." + "b" * 24 + "." + "c" * 24
FAKE_KEY = "sk_" + "live_" + "a" * 24

# Metacharacter / query shapes, assembled from benign pieces, captured-data only.
APOS = "'"
SURNAME = "O" + APOS + "Brien"                  # a surname with an apostrophe
DASHDASH = "draft " + "-" + "-" + " note"       # a double-dash lead-in in prose
BLOCK = "note " + "/" + "*" + " x " + "*" + "/"  # block-comment delimiters in prose
SEMI = "alpha" + ";" + "beta"                   # a statement separator in a value
_W = "wid" + "th"
TAUT = _W + "=" + _W                            # a self-equal comparison (width=width)
# SQL keywords as ordinary English words / tokens.
KW_UNION = "trade " + "union"
KW_SLEEP = "go to " + "sleep"
KW_SELECT = "please " + "select" + " one"
LOGICAL = "size" + "=" + "small or large"       # an equals sign beside the word "or"

# Verbatim relational-database error messages used as recognition signatures.
ORA_ERR = "ORA-" + "00933" + ": SQL command not properly ended"
MYSQL_ERR = "You have an error in your SQL syntax"
CLEAN_RESPONSE = "<html><body>ok</body></html>"


def req(url=None, **kw):
    return CapturedRequest(url=url, **kw)


def jreq(field, value, path="/w"):
    return req(f"{BASE}{path}", method="POST", body={field: value},
               content_type="application/json")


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


# --------------------------------------------------------- metacharacter value

def test_single_quote_value_is_low_metacharacter():
    sig = by_kind(analyze_sql_injection_surface(jreq("comment", SURNAME)),
                  "sql-metacharacter-value")
    assert sig.severity == "low" and sig.confidence == pytest.approx(0.5)
    assert sig.detail["query_named"] is False
    assert "single-quote" in sig.detail["sql_metacharacters"]


def test_single_quote_in_query_named_field_bumps_confidence():
    sig = by_kind(analyze_sql_injection_surface(jreq("filter", SURNAME)),
                  "sql-metacharacter-value")
    assert sig.severity == "low" and sig.confidence == pytest.approx(0.6)
    assert sig.detail["query_named"] is True
    assert "filter" in sig.detail["query_keywords"]


def test_inline_comment_lead_in_is_medium():
    sig = by_kind(analyze_sql_injection_surface(jreq("comment", DASHDASH)),
                  "sql-metacharacter-value")
    assert sig.severity == "medium" and sig.confidence == pytest.approx(0.6)
    assert "inline-comment" in sig.detail["sql_metacharacters"]


def test_block_comment_delimiter_is_medium():
    sig = by_kind(analyze_sql_injection_surface(jreq("comment", BLOCK)),
                  "sql-metacharacter-value")
    assert sig.severity == "medium"
    assert "block-comment" in sig.detail["sql_metacharacters"]


def test_self_equal_comparison_shape_is_medium():
    sig = by_kind(analyze_sql_injection_surface(jreq("comment", TAUT)),
                  "sql-metacharacter-value")
    assert sig.severity == "medium"
    assert "tautology" in sig.detail["sql_metacharacters"]


def test_semicolon_value_is_low_metacharacter():
    sig = by_kind(analyze_sql_injection_surface(jreq("comment", SEMI)),
                  "sql-metacharacter-value")
    assert sig.severity == "low"
    assert "semicolon" in sig.detail["sql_metacharacters"]


def test_metacharacter_value_in_query_param_is_url_decoded():
    from urllib.parse import quote
    sig = by_kind(analyze_sql_injection_surface(
        req(f"{BASE}/s?comment=" + quote(DASHDASH, safe=""))),
        "sql-metacharacter-value")
    assert sig.detail["source"] == "query"
    assert "inline-comment" in sig.detail["sql_metacharacters"]


def test_metacharacter_value_in_form_body():
    sig = by_kind(analyze_sql_injection_surface(req(f"{BASE}/login", method="POST",
                  body="comment=" + SURNAME + "&token=secretpw",
                  content_type="application/x-www-form-urlencoded")),
                  "sql-metacharacter-value")
    assert sig.detail["source"] == "form" and sig.detail["field"] == "comment"


# --------------------------------------------------------- keyword in value

def test_strong_keyword_in_value_is_medium():
    sig = by_kind(analyze_sql_injection_surface(jreq("comment", KW_SLEEP)),
                  "sql-keyword-in-value")
    assert sig.severity == "medium" and sig.confidence == pytest.approx(0.6)
    assert "SLEEP" in sig.detail["sql_keywords"]


def test_union_keyword_in_value_is_medium():
    sig = by_kind(analyze_sql_injection_surface(jreq("comment", KW_UNION)),
                  "sql-keyword-in-value")
    assert sig.severity == "medium" and "UNION" in sig.detail["sql_keywords"]


def test_general_keyword_in_value_is_low():
    sig = by_kind(analyze_sql_injection_surface(jreq("comment", KW_SELECT)),
                  "sql-keyword-in-value")
    assert sig.severity == "low" and sig.confidence == pytest.approx(0.5)
    assert "SELECT" in sig.detail["sql_keywords"]


def test_logical_keyword_only_counts_in_query_like_position():
    sig = by_kind(analyze_sql_injection_surface(jreq("comment", LOGICAL)),
                  "sql-keyword-in-value")
    assert sig.severity == "low" and "OR" in sig.detail["sql_keywords"]


def test_logical_keyword_in_plain_prose_is_not_flagged():
    # "cats and dogs" has a logical token but no query-like position.
    assert analyze_sql_injection_surface(jreq("comment", "cats and dogs")) == []


def test_strong_keyword_bumps_in_query_named_field():
    sig = by_kind(analyze_sql_injection_surface(jreq("filter", KW_SLEEP)),
                  "sql-keyword-in-value")
    assert sig.confidence == pytest.approx(0.7) and sig.detail["query_named"] is True


# --------------------------------------------------------- precedence

def test_strong_metacharacter_wins_over_a_keyword():
    sig = analyze_sql_injection_surface(jreq("comment", BLOCK + " " + "union"))[0]
    assert sig.kind == "sql_injection_surface.sql-metacharacter-value"
    assert sig.severity == "medium"


def test_strong_keyword_wins_over_a_lone_quote():
    sig = analyze_sql_injection_surface(jreq("comment", SURNAME + " " + "sleep"))[0]
    assert sig.kind == "sql_injection_surface.sql-keyword-in-value"
    assert "SLEEP" in sig.detail["sql_keywords"]


# --------------------------------------------------------- query-named field

def test_query_named_field_is_info():
    sig = by_kind(analyze_sql_injection_surface(req(f"{BASE}/u?filter=admin")),
                  "query-named-field")
    assert sig.severity == "info" and sig.confidence == pytest.approx(0.4)
    assert sig.detail["source"] == "query" and sig.detail["field"] == "filter"
    assert sig.detail["query_named"] is True
    assert sig.detail["sql_metacharacters"] == []


@pytest.mark.parametrize("name", ["id", "uid", "userid", "q", "query", "search",
                                  "filter", "where", "order", "orderby", "sort",
                                  "column", "table", "group", "select"])
def test_query_field_names_are_flagged(name):
    sig = by_kind(analyze_sql_injection_surface(req(f"{BASE}/s?{name}=value")),
                  "query-named-field")
    assert name in sig.detail["query_keywords"]


@pytest.mark.parametrize("name", ["orderBy", "group_by", "user_id", "sortOrder"])
def test_camel_and_separated_query_names_match(name):
    signals = analyze_sql_injection_surface(req(f"{BASE}/s?{name}=value"))
    assert signals and signals[0].kind == "sql_injection_surface.query-named-field"


def test_query_named_json_field_is_flagged():
    sig = by_kind(analyze_sql_injection_surface(jreq("orderBy", "name")),
                  "query-named-field")
    assert sig.detail["source"] == "json" and sig.detail["field"] == "orderBy"


# --------------------------------------------------------- error in response

def test_oracle_error_in_response_is_medium():
    sig = by_kind(analyze_sql_injection_surface(
        req(f"{BASE}/p?id=7", response_body=ORA_ERR)), "sql-error-in-response")
    assert sig.severity == "medium" and sig.confidence == pytest.approx(0.6)
    assert sig.detail["source"] == "response"
    assert sig.detail["error_signature"] == "oracle-ora"


def test_mysql_syntax_error_in_response_is_flagged():
    sig = by_kind(analyze_sql_injection_surface(
        req(f"{BASE}/p", response_body=MYSQL_ERR)), "sql-error-in-response")
    assert sig.detail["error_signature"] == "mysql-syntax"


def test_clean_response_body_makes_no_error_signal():
    assert analyze_sql_injection_surface(
        req(f"{BASE}/p", response_body=CLEAN_RESPONSE)) == []


def test_request_can_produce_a_field_and_a_response_signal():
    signals = analyze_sql_injection_surface(
        req(f"{BASE}/p?filter=admin", response_body=ORA_ERR))
    assert set(kinds(signals)) == {
        "sql_injection_surface.query-named-field",
        "sql_injection_surface.sql-error-in-response",
    }


def test_same_error_signature_deduplicated_across_requests():
    one = analyze_sql_injection_surface([req(f"{BASE}/p", response_body=ORA_ERR)])
    many = analyze_sql_injection_surface([req(f"{BASE}/p", response_body=ORA_ERR)] * 4)
    assert kinds(one) == kinds(many) == ["sql_injection_surface.sql-error-in-response"]


# --------------------------------------------------------- clean / no-op input

@pytest.mark.parametrize("url", [
    f"{BASE}/list?color=red&size=large&qty=3",
    f"{BASE}/products/42?color=blue&year=2026",
    f"{BASE}/report?year=2026&format=pdf",
])
def test_clean_requests_make_no_signal(url):
    assert analyze_sql_injection_surface(req(url)) == []


def test_clean_json_body_makes_no_signal():
    assert analyze_sql_injection_surface(req(f"{BASE}/u", method="POST",
            body={"title": "bob", "age": 30, "tags": ["a", "b"]},
            content_type="application/json")) == []


def test_query_substring_does_not_false_match_inside_words():
    # "quantity"/"discount" contain no whole-word query field; "q"/"id" must not
    # match inside them.
    assert analyze_sql_injection_surface(req(f"{BASE}/x?quantity=5&discount=1")) == []


def test_request_without_url_body_or_response_is_empty():
    assert analyze_sql_injection_surface(req()) == []
    assert analyze_sql_injection_surface(req(url="")) == []


def test_multipart_body_is_not_parsed():
    assert analyze_sql_injection_surface(req(f"{BASE}/u", method="POST",
            body="--x\r\nContent-Disposition: form-data; name=\"id\"\r\n\r\n1",
            content_type="multipart/form-data; boundary=x")) == []


# ---------------------------------------------------------------- contract

def test_title_and_contract_are_neutral():
    sig = analyze_sql_injection_surface(jreq("comment", BLOCK))[0]
    assert sig.analyzer == ANALYZER and sig.kind in KINDS
    assert "review candidate" in sig.title.lower()
    for word in ("vulnerable", "exploitable", "payload", "confirmed"):
        assert word not in dump([sig]).lower()


def test_every_signal_has_the_detail_convention():
    signals = analyze_sql_injection_surface(_mixed())
    assert signals
    for sig in signals:
        for key in ("observed", "inferred", "not_established", "next_steps"):
            assert key in sig.detail and sig.detail[key]
        assert any("review priority only" in line for line in sig.detail["not_established"])


def test_references_point_at_sql_guidance():
    sig = analyze_sql_injection_surface(jreq("comment", BLOCK))[0]
    assert any("SQL" in r or "89" in r for r in sig.references)


def test_next_steps_do_not_emit_a_query_string_to_try():
    signals = analyze_sql_injection_surface(_mixed())
    for sig in signals:
        joined = " ".join(sig.detail["next_steps"] + sig.detail["not_established"])
        for seq in ("--", "/*", "*/"):
            assert seq not in joined


def test_no_signal_output_claims_a_verdict():
    text = dump(analyze_sql_injection_surface(_mixed())).lower()
    for word in ("vulnerable", "exploitable", "payload", "confirmed vuln"):
        assert word not in text


# ----------------------------------------------------------- credential safety

@pytest.mark.parametrize("value", [FAKE_JWT, FAKE_KEY])
def test_credential_shaped_values_are_redacted_in_evidence(value):
    # A query-named field whose captured value is credential-shaped is still
    # flagged, but the value never appears in the output.
    signals = analyze_sql_injection_surface(jreq("filter", value + APOS))
    assert signals and value not in dump(signals)


def test_long_opaque_token_value_is_masked():
    signals = analyze_sql_injection_surface(jreq("filter", SECRET + APOS))
    assert signals and SECRET not in dump(signals)


def test_token_query_param_inside_value_is_redacted():
    from urllib.parse import quote
    url = f"{BASE}/s?filter=" + quote(f"cb?access_token={TOKEN}" + APOS, safe="")
    signals = analyze_sql_injection_surface(req(url))
    assert signals and TOKEN not in dump(signals)


def test_secret_in_response_excerpt_is_redacted():
    body = ORA_ERR + " near token=" + TOKEN
    signals = analyze_sql_injection_surface(req(f"{BASE}/p", response_body=body))
    assert signals and TOKEN not in dump(signals)


def test_evidence_is_clipped_and_single_line():
    sig = analyze_sql_injection_surface(jreq("comment", "a" * 500 + APOS))[0]
    assert len(sig.evidence) <= 120 and "\n" not in sig.evidence


# ------------------------------------------------------ ordering / determinism

def _mixed():
    return [
        jreq("comment", BLOCK, path="/x"),              # medium metacharacter
        req(f"{BASE}/login?filter=admin"),              # info query-named
        jreq("comment", SURNAME, path="/y"),            # low metacharacter
        req(f"{BASE}/z", response_body=ORA_ERR),        # medium error
    ]


def test_signals_sorted_by_review_priority_highest_first():
    signals = analyze_sql_injection_surface(_mixed())
    assert signals == sort_signals(signals)
    assert [s.rank for s in signals] == sorted((s.rank for s in signals), reverse=True)
    assert signals[0].severity == "medium"


def test_output_is_deterministic_and_order_independent():
    forward = dump(analyze_sql_injection_surface(_mixed()))
    assert forward == dump(analyze_sql_injection_surface(_mixed()))
    assert forward == dump(analyze_sql_injection_surface(list(reversed(_mixed()))))


def test_identical_field_across_requests_is_deduplicated():
    one = analyze_sql_injection_surface([req(f"{BASE}/u?filter=admin")])
    many = analyze_sql_injection_surface([req(f"{BASE}/u?filter=admin")] * 5)
    assert kinds(one) == kinds(many) == ["sql_injection_surface.query-named-field"]


def test_distinct_fields_on_the_same_endpoint_each_get_a_signal():
    signals = analyze_sql_injection_surface([
        req(f"{BASE}/s?id=1"),
        req(f"{BASE}/s?query=abc"),
    ])
    assert len(signals) == 2
    assert set(kinds(signals)) == {"sql_injection_surface.query-named-field"}


def test_inputs_are_not_mutated():
    body = {"filter": "admin", "nested": {"orderBy": "name"}}
    snapshot = json.dumps(body, sort_keys=True)
    analyze_sql_injection_surface(req(f"{BASE}/u", method="POST", body=body,
                                      content_type="application/json"))
    assert json.dumps(body, sort_keys=True) == snapshot


# ------------------------------------------------------------- input handling

def test_accepts_single_request_iterable_and_none():
    one = req(f"{BASE}/u?filter=admin")
    assert kinds(analyze_sql_injection_surface(one)) \
        == kinds(analyze_sql_injection_surface([one])) \
        == kinds(analyze_sql_injection_surface(iter((one,))))
    assert analyze_sql_injection_surface(None) == []
    assert analyze_sql_injection_surface([]) == []


@pytest.mark.parametrize("bad", ["https://x", b"raw", {"url": "x"}, 42,
                                 [object()], [None]])
def test_wrong_types_raise_type_error(bad):
    with pytest.raises(TypeError):
        analyze_sql_injection_surface(bad)


@pytest.mark.parametrize("url", [
    "not a url", "ftp://[::1", "//evil.example/x?id=1",
    "/relative/path?filter=admin", "https://" + "a" * 20000 + "/x",
])
def test_odd_urls_never_crash(url):
    signals = analyze_sql_injection_surface(req(url))
    for sig in signals:
        assert isinstance(sig, Signal) and len(sig.location) <= 300
    json.loads(dump(signals))


def test_path_only_url_still_reads_query():
    sig = by_kind(analyze_sql_injection_surface(req("/relative/path?filter=admin")),
                  "query-named-field")
    assert sig.detail["field"] == "filter"


def test_malformed_json_body_does_not_crash():
    signals = analyze_sql_injection_surface(req(f"{BASE}/w", method="POST",
              body='{"filter": ', content_type="application/json"))
    assert isinstance(signals, list)
    json.loads(dump(signals))


# ------------------------------------------------------------------- caps

def test_request_cap_is_reported():
    many = [req(f"{BASE}/list?color={i}") for i in range(MAX_REQUESTS + 3)]
    signals = analyze_sql_injection_surface(many)
    trunc = by_kind(signals, "input-truncated")
    assert trunc.detail["dropped_requests"] == 3


def test_signal_cap_bounds_output():
    many = [jreq("comment", SURNAME, path=f"/p{i}") for i in range(MAX_SIGNALS + 50)]
    signals = analyze_sql_injection_surface(many)
    assert len(signals) <= MAX_SIGNALS + 1  # +1 for the input-truncated signal
    assert "sql_injection_surface.input-truncated" in kinds(signals)


def test_many_fields_in_one_body_are_bounded():
    body = {f"c{i}": SURNAME for i in range(MAX_FIELDS + 200)}
    signals = analyze_sql_injection_surface(req(f"{BASE}/w", method="POST", body=body,
                                                content_type="application/json"))
    assert all(isinstance(s, Signal) for s in signals)
    produced = [s for s in signals if s.kind != "sql_injection_surface.input-truncated"]
    assert len(produced) <= MAX_FIELDS


def test_deeply_nested_json_does_not_recurse_forever():
    node = {"comment": SURNAME}
    for _ in range(5000):
        node = {"a": node}
    signals = analyze_sql_injection_surface(req(f"{BASE}/w", method="POST", body=node,
                                                content_type="application/json"))
    assert isinstance(signals, list)


def test_huge_form_body_is_quick():
    body = "&".join(f"c{i}=" + SURNAME for i in range(50_000))
    start = time.perf_counter()
    signals = analyze_sql_injection_surface(req(f"{BASE}/w", method="POST", body=body,
                                                content_type="application/x-www-form-urlencoded"))
    assert time.perf_counter() - start < 2.0
    assert isinstance(signals, list) and len(signals) <= MAX_FIELDS + 1
    json.loads(dump(signals))


def test_huge_response_body_is_quick():
    body = ("x" * 2_000_000) + ORA_ERR
    start = time.perf_counter()
    signals = analyze_sql_injection_surface(req(f"{BASE}/p", response_body=body))
    assert time.perf_counter() - start < 2.0
    assert isinstance(signals, list)


# ------------------------------------------------------------- hostile content

@pytest.mark.parametrize("value", [
    "x\r\nInjected: 1", "a\x00b", "\u202eevil", "x" * 5000, "例え",
])
def test_hostile_values_never_crash_and_stay_printable(value):
    signals = analyze_sql_injection_surface(jreq("comment", value + APOS))
    for sig in signals:
        for text in strings(sig.to_dict()):
            assert text.isprintable() and len(text) <= 400, repr(text[:80])
    json.loads(dump(signals))


def test_hostile_response_stays_printable():
    signals = analyze_sql_injection_surface(
        req(f"{BASE}/p", response_body="\x00\x01 " + ORA_ERR + " \u202e"))
    for sig in signals:
        for text in strings(sig.to_dict()):
            assert text.isprintable()
    json.loads(dump(signals))


def test_binary_body_is_handled():
    signals = analyze_sql_injection_surface(req(f"{BASE}/w", method="POST",
              body=b"\x00\x01\x02 comment=" + SURNAME.encode(),
              content_type="application/x-www-form-urlencoded"))
    assert isinstance(signals, list)


# ------------------------------------------------------------- module contract

def test_module_docstring_states_the_golden_rule():
    assert "Signals are review priorities, never verdicts" in \
        (sql_injection_surface.__doc__ or "")


def test_query_and_keyword_sets_are_lowercase():
    for name in QUERY_FIELDS | SQL_KEYWORDS:
        assert name == name.lower() and name.isascii()


def test_module_is_offline_and_standard_library_only():
    with open(sql_injection_surface.__file__, encoding="utf-8") as handle:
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
    for forbidden in ("eval(", "exec(", "open(", "subprocess", "socket.",
                      "urlopen", "xml.etree", "xml.dom", "xml.sax"):
        assert forbidden not in source
    assert set(sql_injection_surface.__all__) <= set(dir(sql_injection_surface))


def test_all_emitted_kinds_are_declared():
    produced = set(kinds(analyze_sql_injection_surface(_mixed())))
    produced.add(by_kind(analyze_sql_injection_surface(jreq("comment", KW_SLEEP)),
                         "sql-keyword-in-value").kind)
    produced.add("sql_injection_surface.input-truncated")
    assert produced <= set(KINDS)
    assert len(set(KINDS)) == len(KINDS)


def test_runs_on_a_small_sample():
    sample = [
        req(f"{BASE}/u?filter=admin"),
        jreq("comment", BLOCK),
        req(f"{BASE}/p", response_body=ORA_ERR),
    ]
    signals = analyze_sql_injection_surface(sample)
    assert len(signals) == 3
    assert all(s.analyzer == ANALYZER for s in signals)
