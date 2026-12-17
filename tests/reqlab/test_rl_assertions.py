"""Request Lab assertions: declarative checks over a captured response, text syntax, presets."""
import ast
import itertools
import json
import socket
import time

import pytest

from raven.reqlab import assertions as ra
from raven.reqlab.assertions import (
    COMPARISONS,
    ERROR_CATEGORIES,
    MAX_ASSERTIONS,
    MAX_RESPONSES,
    OPERATORS,
    OUTCOMES,
    PRESETS,
    TARGETS,
    Assertion,
    AssertionOutcome,
    AssertionReport,
    AssertionSpecError,
    AssertionSyntaxError,
    access_denied,
    evaluate,
    evaluate_many,
    format_assertions,
    json_shape_unchanged,
    no_server_error,
    no_stack_trace,
    not_cached,
    parse_assertions,
    preset,
    security_headers_present,
    summarize,
)
from raven.reqlab.variables import MAX_PATTERN_CHARS, ExtractError, check_regex

# Fake secrets, assembled from pieces so that no credential-shaped literal exists.
API_KEY = "sk_" "live_" + "a1B2c3D4" * 3
SESSION = "s3ss-" + "Qw7Lm9Zx" * 3
BEARER = "tok" + "Zx9Qw7Lm" * 4
SHORT_BEARER = "abc123" + "def456xyz"
PASSWORD = "hunter2 " + "with spaces"
JWT = ("ey" + "J" + "hbGciOiJIUzI1NiJ9" + "." + "ey" + "J" + "zdWIiOiIxMjM0NTY3ODkwIn0" + "."
       + "sig" + "Na7ur3" * 4)
PEM = ("-" * 5 + "BEGIN RSA PRIVATE " + "KEY" + "-" * 5 + "\n" + "MIIEvQIBADANBgkqhkiG9w0BAQ/EFAASC" + "\n"
       + "-" * 5 + "END RSA PRIVATE " + "KEY" + "-" * 5)
SECRETS = (API_KEY, SESSION, BEARER, SHORT_BEARER, PASSWORD, JWT)

BODY = {
    "user": {"id": 42, "name": "bob", "admin": False, "token": API_KEY, "manager": None},
    "items": [{"id": 1, "owner": "me"}, {"id": 2, "owner": "me"}, {"id": 3, "owner": "eve"}],
    "total": 3,
    "ratio": 0.5,
    "tags": ["a", "b"],
    "id_text": "42",
}


def response(**changes):
    data = {
        "status": 200,
        "headers": [
            ("Content-Type", "application/json; charset=UTF-8"),
            ("Set-Cookie", f"session={SESSION}; Path=/; HttpOnly"),
            ("Set-Cookie", "theme=dark"),
            ("Authorization", "Bearer " + BEARER),
            ("X-Cache", "MISS"),
            ("Cache-Control", "no-store"),
        ],
        "body": json.dumps(BODY),
        "elapsed_ms": 120.5,
        "url": "https://user:pw@app.example.test/api/me?token=" + SHORT_BEARER,
    }
    data.update(changes)
    return data


def one(spec, resp=None, **kwargs):
    """The single outcome of one assertion given as text, Assertion or dict."""
    items = parse_assertions(spec) if isinstance(spec, str) else [spec]
    assert len(items) == 1
    report = evaluate(items, response() if resp is None else resp, **kwargs)
    assert len(report.outcomes) == 1
    return report.outcomes[0]


def outcome_of(spec, resp=None, **kwargs):
    return one(spec, resp, **kwargs).outcome


def everything(report):
    """All text a report can show, as one string."""
    return json.dumps(report.to_dict(), ensure_ascii=False) + "\n" + report.render_text()


# --------------------------------------------------------------------------- #
# Module contract
# --------------------------------------------------------------------------- #

def test_public_names_exist_and_constants_are_consistent():
    for name in ra.__all__:
        assert hasattr(ra, name), name
    assert sorted(ra.__all__) == sorted(set(ra.__all__))
    assert OUTCOMES == ("pass", "fail", "error")
    assert set(COMPARISONS) == {"==", "!=", "<", "<=", ">", ">="}
    assert {"status", "header", "body", "json", "time_ms"} <= set(TARGETS)
    assert {"equals", "contains", "matches", "exists", "lt"} <= set(OPERATORS)


def test_source_has_no_execution_network_or_file_primitives():
    with open(ra.__file__, encoding="utf-8") as handle:     # the test reads; the module never does
        source = handle.read()
    tree = ast.parse(source)
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            imported.add((node.module or "").split(".")[0])
    assert imported <= {"__future__", "json", "math", "re", "dataclasses", "itertools", "typing",
                        "urllib", "raven"}
    called = {node.func.id for node in ast.walk(tree)
              if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)}
    assert not called & {"eval", "exec", "compile", "open", "__import__", "input", "getattr_static"}
    assert "@@APPEND@@" not in source
    assert "urlopen" not in source and "subprocess" not in source and "environ" not in source


def test_evaluation_never_opens_a_socket(monkeypatch):
    def refuse(*args, **kwargs):
        raise AssertionError("the module tried to open a socket")

    monkeypatch.setattr(socket, "socket", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse)
    monkeypatch.setattr(socket, "getaddrinfo", refuse)
    resp = response(status=302, headers=[("Location", "https://other.example.test/next?x=1")])
    report = evaluate(parse_assertions("redirect host == other.example.test\nstatus == 302"), resp)
    assert report.passed


# --------------------------------------------------------------------------- #
# Targets and operators
# --------------------------------------------------------------------------- #

def test_status_equals_passes_and_fails_with_the_actual_value():
    assert outcome_of("status == 200") == "pass"
    failed = one("status == 403")
    assert failed.outcome == "fail"
    assert failed.actual == "200" and failed.expected == "403"
    assert failed.message == "the values differ"
    assert not failed.passed


@pytest.mark.parametrize("text, expected", [
    ("status != 500", "pass"),
    ("status in [200, 204]", "pass"),
    ("status in [401, 403, 404]", "fail"),
    ("status not in [401, 403]", "pass"),
    ("status between 200 and 299", "pass"),
    ("status between 300 and 399", "fail"),
    ("status < 500", "pass"),
    ("status >= 201", "fail"),
    ("status exists", "pass"),
])
def test_status_operators(text, expected):
    assert outcome_of(text) == expected


def test_status_text_is_read_as_a_number_and_a_bad_status_is_an_error():
    assert outcome_of("status == 403", response(status="403")) == "pass"
    assert outcome_of("status == 403", response(status=403.0)) == "pass"
    for bad in ("abc", True, float("inf"), 10 ** 30, [403], "4" * 40):
        result = one("status == 403", response(status=bad))
        assert result.outcome == "error"
        assert result.message == "status is not a whole number"


def test_missing_status_is_an_error_for_comparisons_but_not_for_absent():
    resp = response()
    del resp["status"]
    assert one("status == 200", resp).message == "the capture has no status"
    assert outcome_of("status == 200", resp) == "error"
    assert outcome_of("status absent", resp) == "pass"
    assert outcome_of("status exists", resp) == "fail"


def test_header_name_is_case_insensitive_and_mapping_or_pairs_both_work():
    assert outcome_of("header content-type contains json") == "pass"
    assert outcome_of("header CONTENT-TYPE starts with application/") == "pass"
    as_mapping = response(headers={"X-Frame-Options": "DENY"})
    assert outcome_of("header x-frame-options == DENY", as_mapping) == "pass"
    assert outcome_of("header x-frame-options == deny", as_mapping) == "fail"
    assert outcome_of("header x-frame-options == deny @nocase", as_mapping) == "pass"


def test_header_present_and_absent():
    assert outcome_of("header x-cache exists") == "pass"
    assert outcome_of("header x-powered-by absent") == "pass"
    missing = one("header x-powered-by exists")
    assert missing.outcome == "fail" and missing.message == "header x-powered-by is absent"
    present = one("header x-cache absent")
    assert present.outcome == "fail" and present.actual == '"MISS"'


def test_several_headers_of_one_name_are_joined_and_noted():
    resp = response(headers=[("Vary", "Origin"), ("vary", "Accept"), ("Vary", "Cookie")])
    result = one('header vary == "Origin, Accept, Cookie"', resp)
    assert result.outcome == "pass"
    assert result.notes == ("3 headers of this name were joined",)


def test_absent_value_fails_positive_checks_and_passes_negative_ones():
    assert outcome_of("header x-none contains a") == "fail"
    assert outcome_of("header x-none == a") == "fail"
    assert outcome_of("header x-none not contains a") == "pass"
    assert outcome_of("header x-none != a") == "pass"
    assert "header x-none is absent" in one("header x-none != a").notes


def test_cookie_value_comes_from_the_first_set_cookie_of_that_name():
    assert outcome_of("cookie theme == dark") == "pass"
    assert outcome_of("cookie session exists") == "pass"
    assert outcome_of("cookie nope absent") == "pass"
    assert outcome_of(Assertion("cookie", "session", "equals", SESSION)) == "pass"
    resp = response(headers=[("Set-Cookie", "a=first"), ("Set-Cookie", "a=second")])
    assert outcome_of("cookie a == first", resp) == "pass"


@pytest.mark.parametrize("text, expected", [
    ('body contains "bob"', "pass"),
    ('body contains "BOB"', "fail"),
    ('body contains "BOB" @nocase', "pass"),
    ('body not contains "stack trace"', "pass"),
    ('body not contains "bob"', "fail"),
    ('body starts with "{"', "pass"),
    ('body ends with "}"', "pass"),
    ('body ends with "]"', "fail"),
    ("body is json", "pass"),
    ("body is empty", "fail"),
    ("not body is empty", "pass"),
])
def test_body_text_operators(text, expected):
    assert outcome_of(text) == expected


def test_body_bytes_are_decoded_leniently():
    resp = response(body=b"caf\xc3\xa9 \xff\xfe end")
    assert outcome_of('body contains "café"', resp) == "pass"
    assert outcome_of('body ends with "end"', resp) == "pass"
    assert outcome_of("size == 12", resp) == "pass"


def test_missing_and_empty_bodies():
    assert outcome_of("body is empty", response(body="")) == "pass"
    assert outcome_of("body is empty", response(body="  \n")) == "pass"
    assert outcome_of("body is empty", response(body=None)) == "pass"
    assert outcome_of("body absent", response(body=None)) == "pass"
    assert outcome_of("size == 0", response(body=None)) == "pass"
    wrong_type = one('body contains "x"', response(body=12345))
    assert wrong_type.outcome == "error" and wrong_type.message == "body must be text or bytes"


@pytest.mark.parametrize("text, expected", [
    ("json $.user.id == 42", "pass"),
    ('json $.user.id == "42"', "fail"),            # typed: the number is not the text
    ('json $.id_text == "42"', "pass"),
    ("json $.id_text == 42", "fail"),
    ("json $.user.admin == false", "pass"),
    ("json $.user.admin == 0", "fail"),            # typed: false is not 0
    ("json $.user.manager == null", "pass"),
    ("json $.user.manager exists", "pass"),        # JSON null is a value, not absence
    ("json $.user.nothing absent", "pass"),
    ("json $.ratio == 0.5", "pass"),
    ("json $.total between 1 and 99", "pass"),
    ("json $.total > 3", "fail"),
    ("json /user/name == bob", "pass"),            # RFC 6901 pointer
    ("json $.user.name == BOB @nocase", "pass"),
    ('json $.tags == ["a", "b"]', "pass"),
    ('json $.tags == ["b", "a"]', "fail"),
    ('json $.tags contains "b"', "pass"),
    ('json $.user contains "name"', "pass"),       # an object contains a key
    ('json $.user.name in ["alice", "bob"]', "pass"),
    ('json $.user.name not in ["alice", "bob"]', "fail"),
])
def test_json_path_values_are_compared_with_their_json_type(text, expected):
    assert outcome_of(text) == expected


@pytest.mark.parametrize("text, expected", [
    ("json $.items length >= 1", "pass"),
    ("json $.items length == 3", "pass"),
    ("json $.items length < 3", "fail"),
    ("json $.user.name length 3", "pass"),          # the comparison defaults to ==
    ("json $.user.id type is number", "pass"),
    ("json $.user.id type is string", "fail"),
    ("json $.items type is array", "pass"),
    ("json $.user type is object", "pass"),
    ("json $.user.manager type is null", "pass"),
    ("json $.user.admin type is boolean", "pass"),
    ("json $.tags is empty", "fail"),
])
def test_json_length_and_type(text, expected):
    assert outcome_of(text) == expected


def test_length_of_a_number_is_an_error_not_a_crash():
    result = one("json $.total length == 1")
    assert result.outcome == "error"
    assert result.message == "json $.total is number and has no length"


def test_path_with_several_matches_compares_the_first_and_says_so():
    result = one("json $.items[*].id == 1")
    assert result.outcome == "pass"
    assert result.notes == ("the path matches 3 nodes; the first one is compared",)
    assert outcome_of('json $.items[?(@.owner=="eve")].id == 3') == "pass"
    assert outcome_of('json $.items[?(@.owner=="mallory")] absent') == "pass"
    assert outcome_of('json $.items[?(@.owner!="me")] absent') == "fail"


def test_json_assertion_on_a_body_that_is_not_json_is_an_error():
    result = one("json $.a == 1", response(body="<html>not json</html>"))
    assert result.outcome == "error" and result.message == "body is not valid JSON"
    assert outcome_of("not json $.a == 1", response(body="<html>")) == "error"   # negate never hides it
    assert outcome_of("body is json", response(body="<html>")) == "fail"
    assert outcome_of("body is json", response(body="NaN")) == "fail"            # not JSON


def test_anti_hijacking_prefix_is_skipped_and_noted():
    report = evaluate(parse_assertions("json $.a == 1"), response(body=")]}',\n{\"a\": 1}"))
    assert report.passed
    assert report.notes == ("an anti-hijacking prefix was skipped before the body was read as JSON",)


@pytest.mark.parametrize("text, elapsed, expected", [
    ("time_ms < 2000", 120.5, "pass"),
    ("time_ms < 100", 120.5, "fail"),
    ("time_ms <= 120.5", 120.5, "pass"),
    ("time_ms between 100 and 200", 120.5, "pass"),
    ("time_ms > 5000", 0, "fail"),
    ("time_ms < 2000", None, "error"),
    ("time_ms < 2000", -1, "error"),
    ("time_ms < 2000", float("nan"), "error"),
    ("time_ms < 2000", "fast", "error"),
    ("time_ms < 2000", True, "error"),
])
def test_timing_bound(text, elapsed, expected):
    assert outcome_of(text, response(elapsed_ms=elapsed)) == expected


def test_size_counts_bytes():
    assert outcome_of("size == 5", response(body="hello")) == "pass"
    assert outcome_of("size == 6", response(body="héllo")) == "pass"     # UTF-8 length
    assert outcome_of("size == 3", response(body=b"\x00\x01\x02")) == "pass"
    assert outcome_of("size > 100000", response(body="x" * 10)) == "fail"


def test_content_type_and_charset():
    assert outcome_of("content_type == application/json") == "pass"
    assert outcome_of("content_type charset == utf-8") == "pass"
    assert outcome_of("content_type contains html") == "fail"
    assert outcome_of("content_type absent", response(headers=[])) == "pass"
    plain = response(headers={"Content-Type": "text/html"})
    assert outcome_of("content_type charset absent", plain) == "pass"


def test_redirect_reads_location_of_a_3xx_only():
    resp = response(status=302, headers={"Location": "/next?to=https%3A%2F%2Fevil.example%2F&n=1"})
    assert outcome_of("redirect == /next?to=https%3A%2F%2Fevil.example%2F&n=1", resp) == "pass"
    assert outcome_of("redirect host == app.example.test", resp) == "pass"      # resolved against url
    assert outcome_of("redirect path == /next", resp) == "pass"
    assert outcome_of("redirect query.to starts with https://evil.example", resp) == "pass"
    assert outcome_of("redirect query.missing absent", resp) == "pass"
    not_a_redirect = one("redirect exists", response(headers={"Location": "/x"}))
    assert not_a_redirect.outcome == "fail"
    assert not_a_redirect.notes == ("the response is not a 3xx redirect",)
    no_location = one("redirect absent", response(status=301, headers=[]))
    assert no_location.outcome == "pass"
    assert no_location.notes == ("the 3xx response has no Location header",)


def test_negate_inverts_pass_and_fail_but_never_an_error():
    assert outcome_of("not status == 200") == "fail"
    assert outcome_of("not status == 404") == "pass"
    assert one("not status == 200").message == "the check holds, and the assertion expects it not to"
    assert outcome_of("not time_ms < 5", response(elapsed_ms="x")) == "error"


def test_matches_is_a_bounded_search():
    assert outcome_of('body matches "\\"id\\": 4[0-9]"') == "pass"
    assert outcome_of('body matches "^\\\\{"') == "pass"
    assert outcome_of('body matches "BOB"') == "fail"
    assert outcome_of('body matches "BOB" @nocase') == "pass"
    assert outcome_of('body matches "(bo)(b)"') == "pass"                 # groups are allowed
    assert outcome_of('body matches "(?P<n>bob)"') == "pass"
    assert outcome_of("header content-type =~ json") == "pass"
    assert outcome_of("header content-type !~ html") == "pass"
    assert outcome_of("status matches ^2") == "pass"


def test_matches_reports_when_the_work_budget_limits_the_scan():
    result = one('body matches "[a-z]+@[a-z]+"', response(body="a" * 200_000))
    assert result.outcome == "fail"
    assert any("scanned the first" in note for note in result.notes)


HOSTILE_PATTERNS = [
    "(a+)+$",
    "(a|aa)*b",
    "^(?:[a-z]+)*$",
    "(a?){40}b",
    "(x+x+)+y",
    "(?P<q>a)\\1",
    "(?P<q>a)(?P=q)",
    "a{99999}",
    "(",
    "[a-",
    "(?(1)a|b)",
    "x" * (MAX_PATTERN_CHARS + 1),
]


@pytest.mark.parametrize("pattern", HOSTILE_PATTERNS)
def test_hostile_patterns_are_refused_like_variables_refuses_them(pattern):
    with pytest.raises(ExtractError):
        check_regex(pattern)                      # the shared rule
    with pytest.raises(AssertionSpecError) as raised:
        Assertion("body", "", "matches", pattern)
    assert raised.value.field == "expected"
    with pytest.raises(AssertionSpecError):
        Assertion("json", "$", "json_schema_lite", {"type": "string", "pattern": pattern})
    with pytest.raises(AssertionSyntaxError):
        parse_assertions("body matches " + json.dumps(pattern))


def test_hostile_pattern_in_dict_form_is_an_error_outcome_not_an_exception():
    spec = {"target": "body", "operator": "matches", "expected": "(a+)+$"}
    started = time.perf_counter()
    result = one(spec, response(body="a" * 5000 + "!"))
    assert time.perf_counter() - started < 1.0
    assert result.outcome == "error"
    assert result.description == "(invalid assertion)"
    assert "nested quantifier" in result.message


def test_pattern_runs_are_budgeted_per_response():
    checks = [Assertion("body", "", "matches", "a")] * 990
    schema = {"type": "array", "items": {"type": "string", "pattern": "^a"}}
    checks += [Assertion("json", "$", "json_schema_lite", schema)] * 3
    report = evaluate(checks, response(body=json.dumps(["a"] * 1500)))
    assert [o.outcome for o in report.outcomes[:992]] == ["pass"] * 992
    last = report.outcomes[-1]
    assert last.outcome == "error"
    assert str(ra.MAX_REGEX_RUNS) in last.message and "used up" in last.message
    assert evaluate(checks[:5], response(body="aaa")).passed        # a new response, a new budget


def test_expressions_are_data_and_never_evaluated(monkeypatch):
    def refuse(*args, **kwargs):
        raise AssertionError("an expression was evaluated")

    monkeypatch.setattr("builtins.eval", refuse)
    monkeypatch.setattr("builtins.exec", refuse)
    code = "__import__('os').system('id')"
    resp = response(body="result: " + code)
    assert outcome_of(Assertion("body", "", "contains", code), resp) == "pass"
    assert outcome_of(Assertion("body", "", "equals", "1 + 1"), response(body="2")) == "fail"
    assert outcome_of(Assertion("body", "", "equals", "2"), response(body="2")) == "pass"
    for script_path in ("$[(@.length-1)]", "$[?(@.a && __import__('os'))]", "$.a.length()"):
        with pytest.raises(AssertionSpecError) as raised:
            Assertion("json", script_path, "exists")
        assert raised.value.field == "selector"
    with pytest.raises(AssertionSpecError):
        Assertion("body", "", "equals", lambda: 1)            # no callables inside an assertion


# --------------------------------------------------------------------------- #
# Schema subset, baseline, analyzers
# --------------------------------------------------------------------------- #

def test_schema_subset_accepts_a_matching_document():
    schema = {
        "type": "object",
        "required": ["user", "items"],
        "properties": {
            "user": {"type": "object", "required": ["id"], "properties": {
                "id": {"type": "integer", "minimum": 1, "maximum": 100},
                "name": {"type": "string", "minLength": 1, "maxLength": 8, "pattern": "^[a-z]+$"},
                "manager": {"type": ["object", "null"]},
            }},
            "items": {"type": "array", "items": {"type": "object", "required": ["id", "owner"]}},
            "tags": {"type": "array", "items": {"enum": ["a", "b", "c"]}},
        },
        "title": "ignored annotation",
    }
    assert outcome_of(Assertion("json", "$", "json_schema_lite", schema)) == "pass"
    assert outcome_of(Assertion("body", "", "json_schema_lite", schema)) == "pass"


def test_schema_subset_reports_paths_and_reasons_but_no_values():
    schema = {"type": "object", "required": ["id", "email"], "properties": {
        "token": {"type": "integer"}, "name": {"type": "string", "maxLength": 2}}}
    result = one(Assertion("json", "$.user", "json_schema_lite", schema))
    assert result.outcome == "fail"
    assert "$: required property 'email' is missing" in result.message
    assert "$.token: type is string, expected integer" in result.message
    assert "$.name: length 3 is above maxLength 2" in result.message
    assert "3 schema difference(s)" in result.notes
    assert API_KEY not in result.message and API_KEY not in result.actual


def test_schema_text_form_and_unknown_keywords():
    assert outcome_of('json $.user json_schema_lite {"type": "object", "required": ["id"]}') == "pass"
    assert outcome_of('json $.user schema {"type": "array"}') == "fail"
    for bad in ({"type": "object", "additionalProperties": False}, {"type": "str"}, {"required": "id"},
                {"minLength": -1}, {"enum": []}, {"items": [1]}, [1], "object"):
        with pytest.raises(AssertionSpecError):
            Assertion("json", "$", "json_schema_lite", bad)
    assert outcome_of(Assertion("json", "$.ratio", "json_schema_lite", {"type": "integer"})) == "fail"
    assert outcome_of(Assertion("json", "$.total", "json_schema_lite", {"type": "integer"})) == "pass"


def test_same_as_compares_with_the_baseline_and_needs_one():
    base = response()
    assert outcome_of("status same as", base, baseline=base) == "pass"
    assert outcome_of("json $.user.id same as", base, baseline=base) == "pass"
    changed = response(status=500, body=json.dumps({"user": {"id": 43}}))
    assert outcome_of("status same as", changed, baseline=base) == "fail"
    differs = one("json $.user.id same as", changed, baseline=base)
    assert differs.outcome == "fail" and differs.expected == "baseline 42" and differs.actual == "43"
    missing = one("status same as", base)
    assert missing.outcome == "error" and missing.message == "same_as needs a baseline response"
    bad = one("status same as", base, baseline="not a mapping")
    assert bad.outcome == "error" and "baseline must be a mapping" in bad.message


def test_same_shape_preset_reports_shape_differences_or_an_error_without_the_analyzer(monkeypatch):
    base = {"body": json.dumps({"a": 1, "b": "x"})}
    same = evaluate(json_shape_unchanged(), {"body": json.dumps({"a": 7, "b": "other"})}, baseline=base)
    assert same.passed
    moved = evaluate(json_shape_unchanged(), {"body": json.dumps({"a": "7", "c": 1})}, baseline=base)
    assert moved.outcomes[0].outcome == "fail"
    assert "shape difference(s) from the baseline" in moved.outcomes[0].message
    monkeypatch.setattr(ra, "_infer_schema", None)
    gone = evaluate(json_shape_unchanged(), {"body": "{}"}, baseline=base)
    assert gone.outcomes[0].outcome == "error"
    assert gone.outcomes[0].message == "the api_schema analyzer is not available"


TRACE = ('Traceback (most recent call last):\n  File "/srv/app/main.py", line 3, in <module>\n'
         "    1/0\nZeroDivisionError: division by zero")


def test_no_error_text_uses_the_error_leak_analyzer_and_degrades_to_an_error(monkeypatch):
    clean = evaluate(no_stack_trace(), response())
    assert clean.passed and clean.outcomes[0].actual == "no error text observed"
    leaking = evaluate(no_stack_trace(), response(status=500, body=TRACE))
    result = leaking.outcomes[0]
    assert result.outcome == "fail"
    assert result.message == "error text was observed in the body"
    assert "stack-trace" in result.actual and "ZeroDivisionError" not in result.actual
    assert outcome_of('body no_error_text ["database-error"]', response(body=TRACE)) == "pass"

    def broken(*args, **kwargs):
        raise RuntimeError("analyzer bug with " + API_KEY)

    monkeypatch.setattr(ra, "_scan_errors", broken)
    failed = evaluate(no_stack_trace(), response(body=TRACE)).outcomes[0]
    assert failed.outcome == "error"
    assert failed.message == "the error_leak analyzer failed (RuntimeError)"
    monkeypatch.setattr(ra, "_scan_errors", None)
    absent = evaluate(no_stack_trace(), response(body=TRACE)).outcomes[0]
    assert absent.outcome == "error" and absent.message == "the error_leak analyzer is not available"


def test_json_assertions_report_an_error_when_the_typed_path_evaluator_is_missing(monkeypatch):
    monkeypatch.setattr(ra, "_compile_path", None)
    result = one(Assertion("json", "$.user.id", "equals", 42))
    assert result.outcome == "error"
    assert result.message == "typed JSON path evaluation is not available in this build"
    assert outcome_of("status == 200") == "pass"


# --------------------------------------------------------------------------- #
# Assertion definitions are data: validation and caps
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("kwargs, field", [
    ({"target": "bogus"}, "target"),
    ({"target": 5}, "target"),
    ({"target": "status", "operator": "run"}, "operator"),
    ({"target": "status", "operator": ["equals"]}, "operator"),
    ({"target": "status", "selector": "x", "operator": "exists"}, "selector"),
    ({"target": "header", "selector": "", "operator": "exists"}, "selector"),
    ({"target": "header", "selector": "a\r\nb", "operator": "exists"}, "selector"),
    ({"target": "header", "selector": "a" * 513, "operator": "exists"}, "selector"),
    ({"target": "header", "selector": 7, "operator": "exists"}, "selector"),
    ({"target": "json", "selector": "$.a[", "operator": "exists"}, "selector"),
    ({"target": "content_type", "selector": "boundary", "operator": "exists"}, "selector"),
    ({"target": "redirect", "selector": "bogus.part", "operator": "exists"}, "selector"),
    ({"target": "status", "operator": "equals", "expected": "200"}, "expected"),
    ({"target": "status", "operator": "equals", "expected": True}, "expected"),
    ({"target": "status", "operator": "exists", "expected": 1}, "expected"),
    ({"target": "status", "operator": "in", "expected": []}, "expected"),
    ({"target": "status", "operator": "in", "expected": 200}, "expected"),
    ({"target": "status", "operator": "between", "expected": [5, 1]}, "expected"),
    ({"target": "status", "operator": "lt", "expected": "5"}, "expected"),
    ({"target": "status", "operator": "lt", "expected": float("nan")}, "expected"),
    ({"target": "body", "operator": "contains", "expected": ""}, "expected"),
    ({"target": "body", "operator": "equals", "expected": None}, "expected"),
    ({"target": "body", "operator": "length", "expected": -1}, "expected"),
    ({"target": "body", "operator": "length", "expected": 1, "comparison": "~"}, "comparison"),
    ({"target": "body", "operator": "equals", "expected": "a", "comparison": "=="}, "comparison"),
    ({"target": "json", "selector": "$", "operator": "type_is", "expected": "int"}, "expected"),
    ({"target": "status", "operator": "type_is", "expected": "number"}, "operator"),
    ({"target": "content_type", "operator": "lt", "expected": 1}, "operator"),
    ({"target": "status", "operator": "lt", "expected": 1, "ignore_case": True}, "ignore_case"),
    ({"target": "status", "operator": "exists", "negate": "yes"}, "negate"),
    ({"target": "status", "operator": "exists", "severity": "critical"}, "severity"),
    ({"target": "status", "operator": "exists", "label": "x" * 201}, "label"),
    ({"target": "body", "operator": "no_error_text", "expected": ["made-up"]}, "expected"),
])
def test_malformed_assertions_are_refused_with_the_offending_field(kwargs, field):
    with pytest.raises(AssertionSpecError) as raised:
        Assertion(**kwargs)
    assert raised.value.field == field
    assert isinstance(raised.value, ValueError)


def test_expected_values_are_capped_in_size_depth_and_count():
    with pytest.raises(AssertionSpecError, match="longer than"):
        Assertion("body", "", "equals", "x" * (ra.MAX_EXPECTED_CHARS + 1))
    with pytest.raises(AssertionSpecError, match="characters in all"):
        Assertion("json", "$", "equals", ["x" * 60_000] * 5)
    with pytest.raises(AssertionSpecError, match="elements"):
        Assertion("json", "$", "equals", list(range(ra.MAX_EXPECTED_NODES + 1)))
    deep = []
    for _ in range(ra.MAX_EXPECTED_DEPTH + 2):
        deep = [deep]
    with pytest.raises(AssertionSpecError, match="nests deeper"):
        Assertion("json", "$", "equals", deep)
    cyclic = []
    cyclic.append(cyclic)
    with pytest.raises(AssertionSpecError):
        Assertion("json", "$", "equals", cyclic)
    with pytest.raises(AssertionSpecError, match="list of 1 to"):
        Assertion("status", "", "in", list(range(ra.MAX_LIST_ITEMS + 1)))
    with pytest.raises(AssertionSpecError, match="out of range"):
        Assertion("json", "$", "equals", 10 ** 50)
    with pytest.raises(AssertionSpecError):
        Assertion("json", "$", "equals", {1: "non-text key"})


def test_number_of_assertions_is_capped_and_iterables_are_never_drained():
    check = Assertion("status", "", "equals", 200)
    assert evaluate([check] * MAX_ASSERTIONS, response()).counts["pass"] == MAX_ASSERTIONS
    with pytest.raises(AssertionSpecError, match="more than 1000 assertions"):
        evaluate([check] * (MAX_ASSERTIONS + 1), response())
    started = time.perf_counter()
    with pytest.raises(AssertionSpecError):
        evaluate(itertools.repeat(check), response())                 # endless
    with pytest.raises(AssertionSpecError):
        format_assertions(itertools.repeat(check))
    with pytest.raises(AssertionSpecError, match="responses"):
        evaluate_many([check], itertools.repeat(response()))
    with pytest.raises(AssertionSpecError, match="reports"):
        summarize(itertools.repeat(evaluate([check], response())))
    with pytest.raises(AssertionSpecError):
        access_denied("secret-marker", statuses=itertools.count())
    with pytest.raises(AssertionSpecError):
        access_denied(itertools.repeat("marker"))
    with pytest.raises(AssertionSpecError):
        no_stack_trace(categories=itertools.repeat("stack-trace"))
    assert time.perf_counter() - started < 2.0
    with pytest.raises(AssertionSpecError):
        evaluate_many([check], [response()] * (MAX_RESPONSES + 1))


@pytest.mark.parametrize("not_a_list", [None, "status == 200", b"status == 200", {"target": "status"}, 7])
def test_assertions_argument_must_be_a_sequence(not_a_list):
    with pytest.raises(AssertionSpecError):
        evaluate(not_a_list, response())


def test_single_assertion_and_empty_list_are_accepted():
    assert evaluate(Assertion("status", "", "equals", 200), response()).passed
    empty = evaluate([], response())
    assert empty.passed and empty.counts == {"total": 0, "pass": 0, "fail": 0, "error": 0}
    assert empty.worst_severity == "" and "(no assertions)" in empty.render_text()


def test_to_dict_and_from_dict_round_trip_and_are_strict():
    original = Assertion("json", "$.items", "length", 2, negate=True, label="few items",
                         severity="high", comparison=">=")
    data = original.to_dict()
    assert json.loads(json.dumps(data)) == data
    assert Assertion.from_dict(data) == original
    data["expected"] = 99
    assert original.expected == 2                              # to_dict hands out a copy
    with pytest.raises(AssertionSpecError, match="unknown key"):
        Assertion.from_dict({"target": "status", "operator": "exists", "callback": "x"})
    with pytest.raises(AssertionSpecError, match="needs 'expected'"):
        Assertion.from_dict({"target": "status", "operator": "equals"})
    with pytest.raises(AssertionSpecError, match="needs 'operator'"):
        Assertion.from_dict({"target": "status"})
    with pytest.raises(AssertionSpecError):
        Assertion.from_dict(["status", "exists"])


def test_expected_is_copied_so_later_changes_to_the_callers_list_do_not_reach_it():
    codes = [401, 403]
    check = Assertion("status", "", "in", codes)
    codes.append(200)
    assert check.expected == [401, 403]
    assert outcome_of(check) == "fail"


def test_malformed_items_become_error_outcomes_at_their_index():
    report = evaluate(
        [Assertion("status", "", "equals", 200), "status == 200", None, 42,
         {"target": "status"}, {"target": "body", "operator": "contains", "expected": ""},
         {"target": "status", "operator": "equals", "expected": 200}],
        response())
    assert [o.outcome for o in report.outcomes] == ["pass", "error", "error", "error", "error",
                                                    "error", "pass"]
    assert [o.index for o in report.outcomes] == list(range(7))
    assert report.outcomes[1].message == "not an Assertion"
    assert "needs 'operator'" in report.outcomes[4].message
    assert not report.passed and report.counts["error"] == 5
    assert report.outcomes[1].to_dict()["target"] == ""


# --------------------------------------------------------------------------- #
# Hostile and malformed responses
# --------------------------------------------------------------------------- #

ALL_TARGETS = """status == 200
header a exists
cookie a exists
body contains x
json $.a exists
time_ms < 5
size > 1
content_type == a
redirect host == a
body matches "a.*b"
body no_error_text
json $ same shape
body same as"""


class _RaisingMapping(dict):
    def get(self, key, default=None):
        raise RuntimeError("hostile mapping " + API_KEY)


class _RaisingHeaders(dict):
    def items(self):
        raise RuntimeError("hostile headers " + API_KEY)


@pytest.mark.parametrize("resp", [
    None, 5, "text", [], [("status", 200)], {},
    {"status": "abc"}, {"status": None, "headers": None, "body": None},
    {"headers": 5}, {"headers": [1, 2, 3]}, {"headers": [("a",)]}, {"headers": {"a": object()}},
    {"body": 5}, {"body": ["x"]}, {"body": b"\xff\xfe\x00"}, {"body": "\x00" * 100},
    {"elapsed_ms": "x"}, {"url": 5}, {"url": object()}, {"url": "http://[::1"},
    {"status": 302, "headers": {"Location": "http://[bad"}, "url": "https://a.example.test/"},
    {"body": "[" * 100_000}, {"body": '{"a":' * 3000 + "1" + "}" * 3000},
    {"body": "9" * 10_000}, {"body": '{"a": 1e999}'}, {"body": "\ud800 lone surrogate"},
    _RaisingMapping(status=200), {"headers": _RaisingHeaders(a="b")},
], ids=lambda resp: repr(resp)[:48])
def test_malformed_responses_never_raise(resp):
    checks = parse_assertions(ALL_TARGETS)
    report = evaluate(checks, resp, baseline=resp)
    assert len(report.outcomes) == len(checks)
    assert {o.outcome for o in report.outcomes} <= set(OUTCOMES)
    shown = everything(report)
    assert "Traceback" not in shown
    assert API_KEY not in shown
    if not isinstance(resp, dict):
        assert {o.outcome for o in report.outcomes} == {"error"}
        assert "response must be a mapping" in report.outcomes[0].message


def test_unexpected_exception_is_reported_by_type_only():
    result = one("header a exists", {"headers": _RaisingHeaders(a="b")})
    assert result.outcome == "error"
    assert result.message == "unexpected RuntimeError during evaluation"


def test_very_large_numbers_in_the_body_do_not_crash():
    huge = "1" + "0" * 3000
    resp = response(body='{"n": ' + huge + ', "f": 1e308}')
    assert outcome_of("json $.n > 5", resp) == "pass"
    assert outcome_of("json $.n == 5", resp) == "fail"
    assert outcome_of("json $.f > 1", resp) == "pass"
    assert outcome_of("json $.n == 1e308", resp) == "fail"
    assert outcome_of('json $ json_schema_lite {"properties": {"n": {"type": "integer", "maximum": 9}}}',
                      resp) == "fail"


def test_inputs_are_not_modified():
    resp = response()
    snapshot = json.dumps(resp, sort_keys=True)
    checks = parse_assertions(ALL_TARGETS)
    texts = format_assertions(checks)
    evaluate(checks, resp, baseline=resp)
    assert json.dumps(resp, sort_keys=True) == snapshot
    assert format_assertions(checks) == texts


# --------------------------------------------------------------------------- #
# Redaction
# --------------------------------------------------------------------------- #

def test_secrets_are_masked_in_failure_output():
    checks = parse_assertions("\n".join([
        'json $.user.token == "wrong"',
        'json $.user == "wrong"',
        'json $ == "wrong"',
        'header authorization == "wrong"',
        'header set-cookie == "wrong"',
        "cookie session absent",
        'cookie session == "wrong"',
        'body == "wrong"',
        'body contains "@@not there@@"',
        "body length == 1",
        'json $.user.token matches "^zz"',
        "json $.user.token type is number",
        "json $.user.token same as",
        "json $.user same as",
    ]))
    report = evaluate(checks, response(), baseline=response(body=json.dumps({"user": {"token": "x"}})))
    assert report.counts["fail"] == len(checks)
    shown = everything(report)
    for secret in SECRETS:
        assert secret not in shown
    assert SESSION[8:] not in shown and API_KEY[8:] not in shown and BEARER[4:] not in shown
    assert "redacted" in shown


def test_secret_looking_expected_values_are_masked_too():
    check = Assertion("header", "authorization", "equals", "Bearer " + BEARER)
    report = evaluate([check], response(headers=[("Authorization", "Bearer other" + SESSION)]))
    assert report.outcomes[0].outcome == "fail"
    shown = everything(report)
    assert BEARER not in shown and SESSION not in shown
    by_shape = evaluate([Assertion("body", "", "equals", API_KEY)], response(body="no"))
    assert API_KEY not in everything(by_shape)


@pytest.mark.parametrize("text, secret", [
    ("Authorization: Bearer " + SHORT_BEARER + "\nnext line", SHORT_BEARER),
    ("proxy said: basic " + "dXNlcjpwYXNzd29yZA==" + " and more", "dXNlcjpwYXNzd29yZA=="),
    ("GET / HTTP/1.1\r\nCookie: theme=dark; cart=" + "abcdef0123456789" + "\r\nAccept: */*",
     "abcdef0123456789"),
    ("Set-Cookie: sid=" + "9f8e7d6c5b" + "; Path=/", "9f8e7d6c5b"),
    ('{"password": "' + PASSWORD + '", "note": "kept"}', PASSWORD),
    ("{'secret': '" + PASSWORD + "'}", PASSWORD),
    ('{"api_key":"' + "k-12345" + '"}', "k-12345"),
    ("login?user=bob&token=" + "t0ps3cret" + "&lang=en", "t0ps3cret"),
    ("debug dump " + JWT + " end", JWT),
    ("value " + API_KEY + " in a sentence", API_KEY),
    ("config:\n" + PEM + "\ntrailer", "MIIEvQIBADANBgkqhkiG9w0BAQ"),
    ("x" * 9000 + "\n" + PEM, "MIIEvQIBADANBgkqhkiG9w0BAQ"),
], ids=lambda value: value[:24] if len(value) < 400 else "long")
def test_secrets_inside_a_text_body_are_masked_in_the_shown_excerpt(text, secret):
    for check in (Assertion("body", "", "contains", "@@not there@@"),
                  Assertion("body", "", "length", 0), Assertion("body", "", "absent")):
        report = evaluate([check], response(body=text if len(text) < 400 else text[-1100:]))
        assert report.outcomes[0].outcome == "fail"
        shown = everything(report)
        assert secret not in shown
    kept = evaluate([Assertion("body", "", "contains", "@@")], response(body='{"note": "kept"}'))
    assert "kept" in kept.outcomes[0].actual                   # ordinary text stays readable


def test_report_url_drops_user_info_query_and_fragment():
    report = evaluate([], response(url="https://user:" + PASSWORD.replace(" ", "") + "@app.example.test:8443"
                                       "/a/b?token=" + SHORT_BEARER + "#frag-" + SESSION))
    assert report.url == "https://app.example.test:8443/a/b?…"
    shown = everything(report)
    assert SHORT_BEARER not in shown and SESSION not in shown and "user:" not in shown
    assert evaluate([], response(url="http://[::1")).url == "(unparsable URL)"
    for not_text in (5, object(), ["https://a.example.test/"], {"href": "x"}):
        assert evaluate([], response(url=not_text)).url == ""      # only text is taken as a URL
    assert evaluate([], response(url=b"https://b.example.test/p?q=1")).url == "https://b.example.test/p?…"


def test_shown_values_are_clipped_and_single_line():
    result = one('body contains "@@not there@@"', response(body="line one\nline two\t" + "word " * 5000))
    assert "\n" not in result.actual and "\t" not in result.actual
    assert len(result.actual) < 260
    assert "characters)" in result.actual
    wide = one("json $ == 1", response(body=json.dumps({f"k{i}": list(range(50)) for i in range(50)})))
    assert len(wide.actual) < 260 and "(50 keys)" in wide.actual


# --------------------------------------------------------------------------- #
# Text syntax
# --------------------------------------------------------------------------- #

DOCUMENTED_EXAMPLES = """
status == 403
header content-type contains json
json $.user.id == 42
json $.items length >= 1
body not contains "stack trace"
cookie session absent
time_ms < 2000
status in [401, 403, 404]
json $.total between 1 and 99
not header x-powered-by matches "^PHP" @nocase @severity low
json $.user json_schema_lite {"type": "object", "required": ["id"]}
"""


def test_documented_examples_parse_to_the_expected_assertions():
    parsed = parse_assertions(DOCUMENTED_EXAMPLES)
    assert len(parsed) == 11
    assert parsed[0] == Assertion("status", "", "equals", 403)
    assert parsed[1] == Assertion("header", "content-type", "contains", "json")
    assert parsed[3] == Assertion("json", "$.items", "length", 1, comparison=">=")
    assert parsed[4] == Assertion("body", "", "not_contains", "stack trace")
    assert parsed[5] == Assertion("cookie", "session", "absent")
    assert parsed[7] == Assertion("status", "", "in", [401, 403, 404])
    assert parsed[8] == Assertion("json", "$.total", "between", [1, 99])
    assert parsed[9] == Assertion("header", "x-powered-by", "matches", "^PHP", negate=True,
                                  severity="low", ignore_case=True)
    assert parsed[10].expected == {"type": "object", "required": ["id"]}


def test_comments_blank_lines_line_endings_bom_and_bytes():
    text = "\ufeff# first\r\n\r\nstatus == 200   # trailing comment\r   \n\tbody contains a#b\n"
    parsed = parse_assertions(text)
    assert parsed == [Assertion("status", "", "equals", 200), Assertion("body", "", "contains", "a#b")]
    assert parse_assertions(text.encode("utf-8")) == parsed
    assert parse_assertions("") == [] and parse_assertions("# only a comment\n\n") == []


def test_values_are_typed_and_quotes_keep_text():
    assert parse_assertions("json $.a == 42")[0].expected == 42
    assert parse_assertions('json $.a == "42"')[0].expected == "42"
    assert parse_assertions("json $.a == -1.5e3")[0].expected == -1500.0
    assert parse_assertions("json $.a == true")[0].expected is True
    assert parse_assertions("json $.a == 'true'")[0].expected == "true"
    assert parse_assertions("json $.a == null")[0].expected is None
    assert parse_assertions("json $.a == word")[0].expected == "word"
    assert parse_assertions('json $.a == {"k": [1, "two words"]}')[0].expected == {"k": [1, "two words"]}
    assert parse_assertions(r'body contains "tab\there \"q\" \u00e9 \ud83d\ude00 \\ end"')[0].expected == (
        'tab\there "q" é \U0001f600 \\ end')
    assert parse_assertions("body matches 4")[0].expected == "4"           # a pattern stays text


def test_operator_spellings_and_options():
    assert parse_assertions("body starts-with a")[0].operator == "starts_with"
    assert parse_assertions("BODY Not Contains a")[0].operator == "not_contains"
    assert parse_assertions("status not == 5")[0].operator == "not_equals"
    assert parse_assertions("header a not exists")[0].operator == "absent"
    assert parse_assertions("json $.a not matches x")[0] == Assertion(
        "json", "$.a", "matches", "x", negate=True)
    assert parse_assertions("json $.a length gte 2")[0].comparison == ">="
    assert parse_assertions("status between [1, 5]")[0].expected == [1, 5]
    labelled = parse_assertions('status == 200 @label "all good" @severity info')[0]
    assert labelled.label == "all good" and labelled.severity == "info"
    assert parse_assertions("body contains a @i")[0].ignore_case is True
    assert parse_assertions('header "x weird name" exists')[0].selector == "x weird name"
    assert parse_assertions("json $.a[?(@.b == 'c d')].e exists")[0].selector == "$.a[?(@.b == 'c d')].e"


@pytest.mark.parametrize("text, line, column, fragment", [
    ("status", 1, 7, "expected an operator"),
    ("status ==", 1, 10, "needs a value"),
    ("status==403", 1, 1, "put spaces around the operator"),
    ("\n\nbogus == 1", 3, 1, "unknown target"),
    ("header == 1", 1, 8, "needs a header name"),
    ("json", 1, 5, "needs a JSON path"),
    ("status == 1 2", 1, 13, "unexpected '2'"),
    ("status == 1 @color red", 1, 13, "unknown option"),
    ("status == 1 @severity", 1, 22, "@severity needs a value"),
    ("status == 1 @severity urgent", 1, 23, "severity must be one of"),
    ("status == 1 @label a @label b", 1, 22, "given twice"),
    ('body contains "abc', 1, 15, "unterminated string"),
    ("body contains 'a\\q'", 1, 17, "unknown escape"),
    ("json $.a[ == 1", 1, 9, "unclosed ["),
    ("not not status == 1", 1, 5, "unknown target"),
    ("not status !~ 2", 1, 12, "negated twice"),
    ("status in 5", 1, 11, "needs a list"),
    ("status in [1 2]", 1, 14, "invalid JSON value"),
    ("status in [NaN]", 1, 11, "invalid JSON value"),
    ("status between 1", 1, 17, "between needs 'and'"),
    ("status between 5 and 1", 1, 16, "the lower one first"),
    ("body length >= x", 1, 16, "non-negative integer"),
    ("json $.a type is date", 1, 18, "type_is needs one of"),
    ('json $.a schema {"format": "email"}', 1, 17, "not in the supported subset"),
    ("status == 1e999", 1, 11, "out of range"),
    ("status < 5 @nocase", 1, 12, "ignore_case has no meaning"),
    ("status exists 5", 1, 15, "unexpected '5'"),
    ('"status" == 1', 1, 1, "expected a target"),
    ("body contains @admin", 1, 15, "needs a value"),
    ("header a\x00b exists", 1, 8, "CR, LF or NUL"),
    ("status == 200\nstatus == " + "x" * 20_000, 2, ra.MAX_LINE_CHARS + 1, "line is longer"),
    ("json $.a == " + "[" * 3000 + "]" * 3000, 1, 13, "nests deeper"),
])
def test_syntax_errors_carry_line_column_and_reason(text, line, column, fragment):
    with pytest.raises(AssertionSyntaxError) as raised:
        parse_assertions(text)
    error = raised.value
    assert (error.line, error.column) == (line, column)
    assert fragment in error.reason
    assert str(error).startswith(f"line {line}, column {column}: ")
    assert isinstance(error, AssertionSpecError)


def test_assertion_text_is_capped():
    with pytest.raises(AssertionSpecError, match="longer than"):
        parse_assertions("#" * (ra.MAX_TEXT_CHARS + 1))
    with pytest.raises(AssertionSyntaxError, match="more than 1000 assertions") as raised:
        parse_assertions("status == 200\n" * (MAX_ASSERTIONS + 1))
    assert raised.value.line == MAX_ASSERTIONS + 1
    for not_text in (None, 5, ["status == 200"], {"a": 1}):
        with pytest.raises(AssertionSpecError):
            parse_assertions(not_text)


ROUND_TRIP = [
    Assertion("status", "", "equals", 403),
    Assertion("status", "", "not_in", [500, 502.5]),
    Assertion("status", "", "between", [200, 299], negate=True),
    Assertion("header", "X-Weird Name", "exists", severity="info"),
    Assertion("header", "==", "absent"),
    Assertion("header", "#frag", "contains", "@value", ignore_case=True),
    Assertion("header", "not", "equals", "exists"),
    Assertion("cookie", "sid", "matches", '^[a-f0-9]{8}"\\s', label='say "hi"\n# not a comment'),
    Assertion("body", "", "contains", "tab\tnewline\nquote\" backslash\\ é \U0001f600 \x01"),
    Assertion("body", "", "equals", "true"),
    Assertion("body", "", "equals", True),
    Assertion("body", "", "length", 0, comparison="!="),
    Assertion("body", "", "no_error_text"),
    Assertion("body", "", "no_error_text", ["stack-trace", "database-error"], severity="high"),
    Assertion("body", "", "is_json"),
    Assertion("json", "$", "is_empty", negate=True),
    Assertion("json", "$.a[?(@.b == 'c d')]['e f']", "equals", None),
    Assertion("json", "/a/0/b c", "equals", {"k": [1, 2.5, None, True, "x y"], "": {}}),
    Assertion("json", "$.n", "lt", -1.5e-7),
    Assertion("json", "$.n", "gte", 10 ** 30),
    Assertion("json", "$.t", "type_is", "boolean"),
    Assertion("json", "$.s", "same_as", ignore_case=True),
    Assertion("json", "$", "same_shape"),
    Assertion("json", "$.u", "json_schema_lite", {"type": ["object", "null"], "required": ["a b"]}),
    Assertion("time_ms", "", "lte", 2000),
    Assertion("size", "", "gt", 0),
    Assertion("content_type", "charset", "equals", "utf-8"),
    Assertion("content_type", "", "starts_with", "text/"),
    Assertion("redirect", "", "ends_with", "/login"),
    Assertion("redirect", "query.next", "not_contains", "//"),
    Assertion("redirect", "path.0", "in", ["a", "b"]),
]


@pytest.mark.parametrize("check", ROUND_TRIP, ids=lambda check: check.to_text()[:40])
def test_format_and_parse_round_trip(check):
    text = check.to_text()
    assert "\n" not in text
    assert parse_assertions(text) == [check]
    assert Assertion.from_dict(json.loads(json.dumps(check.to_dict()))) == check


def test_format_assertions_is_canonical_and_refuses_non_assertions():
    text = format_assertions(ROUND_TRIP)
    assert parse_assertions(text) == ROUND_TRIP
    assert format_assertions(parse_assertions(text)) == text
    assert format_assertions(parse_assertions(DOCUMENTED_EXAMPLES)).splitlines()[:2] == [
        "status == 403", 'header content-type contains "json"']
    assert format_assertions([]) == ""
    with pytest.raises(AssertionSpecError):
        format_assertions([{"target": "status", "operator": "exists"}])


# --------------------------------------------------------------------------- #
# Reports, runs, presets
# --------------------------------------------------------------------------- #

def test_report_counts_severity_and_failures():
    report = evaluate(parse_assertions(
        "status == 200\nstatus == 500 @severity low\nbody contains zzz @severity high\n"
        "time_ms < 1 @severity info"), response())
    assert report.counts == {"total": 4, "pass": 1, "fail": 3, "error": 0}
    assert not report.passed and report.worst_severity == "high"
    assert [o.index for o in report.failures()] == [1, 2, 3]
    assert report.status == 200 and report.url == "https://app.example.test/api/me?…"
    data = report.to_dict()
    assert json.loads(json.dumps(data)) == data
    assert data["passed"] is False and data["worst_severity"] == "high"
    assert data["outcomes"][1]["operator"] == "equals" and data["outcomes"][1]["severity"] == "low"
    assert isinstance(report, AssertionReport) and isinstance(report.outcomes[0], AssertionOutcome)


def test_render_text_is_factual_and_lists_every_outcome():
    report = evaluate(parse_assertions(
        'status == 403 @label "access was refused" @severity high\nstatus == 200\n'
        "json $.x == 1\nheader x-none != a"), response(body="<html>"))
    text = report.render_text()
    lines = text.splitlines()
    assert lines[0] == ("Assertions on https://app.example.test/api/me?… (status 200): "
                        "2 passed, 1 failed, 1 errors, 4 total")
    assert lines[1] == ("  FAIL  access was refused [status == 403] - high: actual 200; "
                        "the values differ")
    assert lines[2] == "  PASS  status == 200"
    assert lines[3] == "  ERROR json $.x == 1 - medium: body is not valid JSON"
    assert "        note: header x-none is absent" in lines
    assert lines[-1] == "Outcomes are measurements for review, not verdicts."
    lowered = text.lower()
    assert "vulnerable" not in lowered and "exploit" not in lowered and "secure" not in lowered


def test_evaluate_many_and_summarize_show_inconsistent_positions():
    checks = parse_assertions("status in [401, 403]\nbody not contains invoice-4711\njson $.a exists")
    captures = [
        response(status=403, body='{"a": 1}'),
        response(status=200, body='{"a": "invoice-4711"}'),
        response(status=401, body="denied"),
    ]
    reports = evaluate_many(checks, captures)
    assert [r.passed for r in reports] == [True, False, False]
    assert reports == [evaluate(checks, capture) for capture in captures]
    summary = summarize(reports + ["not a report", None])
    assert json.loads(json.dumps(summary)) == summary
    assert summary["reports"] == 3 and summary["passed"] == 1 and summary["not_passed"] == 2
    assert summary["all_passed"] is False and summary["skipped"] == 2
    assert summary["counts"] == {"total": 9, "pass": 6, "fail": 2, "error": 1}
    assert summary["inconsistent"] == [0, 1, 2]
    assert summary["assertions"][2] == {
        "index": 2, "description": "json $.a exists", "label": "", "severity": "medium",
        "pass": 2, "fail": 0, "error": 1, "consistent": False}
    assert [entry["status"] for entry in summary["per_report"]] == [403, 200, 401]
    assert summarize([])["all_passed"] is False and summarize(None)["reports"] == 0
    assert summarize(reports[0])["reports"] == 1
    assert evaluate_many(checks, []) == []
    with pytest.raises(AssertionSpecError):
        evaluate_many(checks, response())


def test_evaluate_many_shares_one_baseline():
    base = response()
    reports = evaluate_many(parse_assertions("status same as\njson $ same shape"),
                            [response(), response(status=500), response(body='{"other": 1}')],
                            baseline=base)
    assert [[o.outcome for o in r.outcomes] for r in reports] == [
        ["pass", "pass"], ["fail", "pass"], ["pass", "fail"]]


def test_access_denied_preset():
    checks = access_denied(["invoice-4711", "Bob Example"], ignore_case=True)
    assert [c.operator for c in checks] == ["in", "not_contains", "not_contains"]
    assert all(c.severity == "high" for c in checks)
    assert evaluate(checks, response(status=403, body="Forbidden")).passed
    leaked = evaluate(checks, response(status=200, body="Invoice-4711 for BOB EXAMPLE"))
    assert leaked.counts == {"total": 3, "pass": 0, "fail": 3, "error": 0}
    assert evaluate(access_denied("x", statuses=[404]), response(status=404, body="")).passed
    for bad in ((), "", [""], [1], None, ["a"] * 300):
        with pytest.raises(AssertionSpecError):
            access_denied(bad)
    with pytest.raises(AssertionSpecError):
        access_denied("marker", statuses=5)
    with pytest.raises(AssertionSpecError):
        access_denied("marker", statuses=["403"])


def test_header_and_cache_presets():
    present = security_headers_present(["Content-Security-Policy", "X-Frame-Options"])
    report = evaluate(present, response(headers={"x-frame-options": "DENY"}))
    assert [o.outcome for o in report.outcomes] == ["fail", "pass"]
    assert report.outcomes[0].label == "Content-Security-Policy header is present"
    assert report.worst_severity == "low"
    assert evaluate(not_cached(), response()).passed
    cached = evaluate(not_cached(), response(headers=[
        ("Cache-Control", "public, max-age=600"), ("Age", "17"), ("X-Cache", "HIT from edge")]))
    assert [o.outcome for o in cached.outcomes] == ["fail", "fail", "fail", "pass"]
    assert evaluate(not_cached(), response(headers={"cache-control": "MAX-AGE=0"})).passed
    assert not evaluate(not_cached(), response(headers={"cache-control": "max-age=01"})).passed
    assert evaluate(no_server_error(), response(status=404)).passed
    assert not evaluate(no_server_error(), response(status=503)).passed


def test_preset_lookup_and_argument_errors():
    assert set(PRESETS) == {"access-denied", "no-server-error", "no-stack-trace",
                            "security-headers-present", "not-cached", "json-shape-unchanged"}
    assert preset("no-server-error") == no_server_error()
    assert preset("access-denied", "marker", statuses=[403]) == access_denied("marker", statuses=[403])
    assert preset("no-stack-trace", categories=None)[0].expected is None
    assert set(no_stack_trace(categories=ERROR_CATEGORIES)[0].expected) == set(ERROR_CATEGORIES)
    for name in ("nope", "", None, 5, ["access-denied"]):
        with pytest.raises(AssertionSpecError, match="unknown preset"):
            preset(name)
    with pytest.raises(AssertionSpecError):
        preset("no-server-error", "unexpected positional")
    with pytest.raises(AssertionSpecError):
        preset("access-denied")
    with pytest.raises(AssertionSpecError):
        preset("no-stack-trace", categories=5)
    with pytest.raises(AssertionSpecError):
        preset("security-headers-present", [])
    for name, factory in PRESETS.items():
        built = factory("marker") if name == "access-denied" else (
            factory(["x-a"]) if name == "security-headers-present" else factory())
        assert built and all(isinstance(item, Assertion) for item in built)
        assert parse_assertions(format_assertions(built)) == built


# --------------------------------------------------------------------------- #
# Determinism and performance
# --------------------------------------------------------------------------- #

def test_output_is_deterministic():
    checks = parse_assertions(ALL_TARGETS) + access_denied("bob") + not_cached()
    first = evaluate(checks, response(), baseline=response(status=201))
    second = evaluate(list(checks), response(), baseline=response(status=201))
    assert first == second
    assert first.to_dict() == second.to_dict()
    assert first.render_text() == second.render_text()
    assert format_assertions(checks) == format_assertions(list(checks))


def _fastest_of_two(run):
    started = time.perf_counter()
    result = run()
    elapsed = time.perf_counter() - started
    if elapsed >= 2.0:                         # machine noise: measure once more, keep the faster
        started = time.perf_counter()
        result = run()
        elapsed = min(elapsed, time.perf_counter() - started)
    return result, elapsed


PERFORMANCE_CHECKS = """status == 200
header x-a contains zz
cookie sid absent
body contains "needle that is not there"
body contains NEEDLE @nocase
body not contains "stack trace"
body matches "a.*b"
body matches "(?i)A+B"
body matches "[a-z]+@[a-z]+\\\\.[a-z]+"
body matches ".*.*.*.*x"
body matches "token=.{0,40}!"
body is json
body is empty
body length > 5
body ends with zz
json $..a exists
json $ json_schema_lite {"type": "object"}
size > 10
time_ms < 2000
body no_error_text"""


@pytest.mark.parametrize("name, body", [
    ("letters", "a" * 1_000_000),
    ("open-brackets", "[" * 1_000_000),
    ("nested-objects", '{"a":' * 150_000 + "1" + "}" * 150_000),
    ("credential-bait", "token=" * 170_000),
    ("quote-bait", 'password: "' * 90_000),
    ("escapes", "\\" * 1_000_000),
    ("lines", "Cookie: \n" * 110_000),
], ids=lambda value: value if len(value) < 32 else "1MB")
def test_one_megabyte_of_hostile_input_finishes_quickly(name, body):
    checks = parse_assertions(PERFORMANCE_CHECKS)
    assert len(checks) == 20 and len(body) >= 900_000
    resp = {"status": 200, "headers": [("X-A", body[:60_000]), ("Set-Cookie", body[:60_000])],
            "body": body, "elapsed_ms": 5, "url": "https://app.example.test/"}
    report, elapsed = _fastest_of_two(lambda: evaluate(checks, resp))
    assert elapsed < 2.0, f"{name}: {elapsed:.2f}s"
    assert len(report.outcomes) == 20
    assert {o.outcome for o in report.outcomes} <= set(OUTCOMES)
    assert len(everything(report)) < 40_000                     # output stays small


def test_parsing_hostile_assertion_text_finishes_quickly():
    texts = [
        "body contains " + '"' + "\\\\" * 8000 + '"',
        "json " + "$" + "[0]" * 5000 + " exists",
        "status in [" + "1, " * 5000 + "1]",
        "body contains " + "(" * 16_000,
        ("status == 200 # " + "x" * 300 + "\n") * 1000,
    ]

    def run():
        results = []
        for text in texts:
            try:
                results.append(len(parse_assertions(text)))
            except AssertionSpecError as exc:
                results.append(type(exc).__name__)
        return results

    results, elapsed = _fastest_of_two(run)
    assert elapsed < 2.0
    assert results[0] == 1 and results[-1] == 1000
    assert results[1:4] == ["AssertionSyntaxError"] * 3
