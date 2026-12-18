"""NoSQL-operator surface map: operator shapes in captured params/bodies.

Every signal is a REVIEW PRIORITY, never a verdict: these tests check that the
analyzer flags the researcher's own captured inputs that already carry a NoSQL
operator shape (bracketed ``field[$ne]=``, a JSON value that is an operator
object where a scalar is expected, ``$where`` / JS-function values) WITHOUT
executing anything, inventing operator strings or emitting a payload. They also
check it stays quiet on clean input, bounds hostile input, and never leaks a
credential.
"""
import ast
import json
import time

import pytest

from raven.analyzers import nosql_surface
from raven.analyzers.base import Signal, sort_signals
from raven.analyzers.nosql_surface import (
    ANALYZER,
    JS_OPERATORS,
    KINDS,
    MAX_FIELDS,
    MAX_REQUESTS,
    MAX_SIGNALS,
    OPERATORS,
    CapturedRequest,
    analyze_nosql_surface,
)

BASE = "https://app.example.com"
# Fake secrets assembled from pieces so no credential-shaped literal exists here.
SECRET = "S3cr" + "etSessionValue" + "9" * 12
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


# --------------------------------------------------------- bracketed operators

def test_bracketed_ne_in_query_is_a_bracket_candidate():
    sig = by_kind(analyze_nosql_surface(req(f"{BASE}/login?username[$ne]=admin")),
                  "bracketed-operator")
    assert sig.severity == "medium" and sig.confidence == pytest.approx(0.6)
    assert sig.detail["source"] == "query" and sig.detail["carrier"] == "bracket"
    assert sig.detail["field"] == "username[$ne]"
    assert "$ne" in sig.detail["operators"]


def test_two_bracketed_fields_each_get_a_signal():
    signals = analyze_nosql_surface(req(f"{BASE}/login?username[$ne]=admin&password[$ne]=x"))
    assert kinds(signals) == ["nosql_surface.bracketed-operator"] * 2
    assert {s.detail["field"] for s in signals} == {"username[$ne]", "password[$ne]"}


@pytest.mark.parametrize("op", ["$ne", "$gt", "$lt", "$gte", "$lte", "$regex",
                                "$in", "$nin", "$exists", "$all", "$elemMatch"])
def test_bracketed_known_operators_are_flagged(op):
    sig = by_kind(analyze_nosql_surface(req(f"{BASE}/s?field[{op}]=1")), "bracketed-operator")
    assert op in sig.detail["operators"]


def test_bracketed_js_operator_is_high_where():
    sig = by_kind(analyze_nosql_surface(req(f"{BASE}/s?q[$where]=x")), "where-operator")
    assert sig.severity == "high" and sig.confidence == pytest.approx(0.7)
    assert sig.detail["javascript_operator"] is True


@pytest.mark.parametrize("key", ["tags[0]", "user[name]", "a[b][c]", "list[]", "x[ne]"])
def test_non_operator_brackets_make_no_signal(key):
    assert analyze_nosql_surface(req(f"{BASE}/s?{key}=value")) == []


def test_unknown_dollar_operator_in_bracket_is_ignored():
    # $custom is not a recognised MongoDB operator shape.
    assert analyze_nosql_surface(req(f"{BASE}/s?field[$custom]=1")) == []


# --------------------------------------------------------- JSON operator objects

def test_json_operator_object_in_login_field_is_medium():
    sig = by_kind(analyze_nosql_surface(req(f"{BASE}/login", method="POST",
                  body={"username": {"$ne": None}}, content_type="application/json")),
                  "operator-object")
    assert sig.severity == "medium" and sig.confidence == pytest.approx(0.7)
    assert sig.detail["source"] == "json" and sig.detail["field"] == "username"
    assert sig.detail["carrier"] == "json-object"
    assert sig.detail["scalar_field_name"] is True


def test_each_scalar_slot_with_an_operator_object_gets_a_signal():
    body = {"username": {"$ne": None}, "password": {"$gt": ""}}
    signals = analyze_nosql_surface(req(f"{BASE}/login", method="POST", body=body,
                                        content_type="application/json"))
    assert set(kinds(signals)) == {"nosql_surface.operator-object"}
    assert {s.detail["field"] for s in signals} == {"username", "password"}


def test_operator_object_on_non_scalar_field_is_lower_confidence():
    sig = by_kind(analyze_nosql_surface(req(f"{BASE}/w", method="POST",
                  body={"customdata": {"$in": [1, 2, 3]}}, content_type="application/json")),
                  "operator-object")
    assert sig.confidence == pytest.approx(0.6) and sig.detail["scalar_field_name"] is False


def test_nested_json_path_is_reported():
    body = {"filter": {"profile": {"email": {"$regex": "^adm"}}}}
    sig = by_kind(analyze_nosql_surface(req(f"{BASE}/w", method="POST", body=body,
                  content_type="application/json")), "operator-object")
    assert sig.detail["field"] == "filter.profile.email"


def test_operator_object_inside_array_element():
    body = {"filters": [{"age": {"$gt": 18}}]}
    sig = by_kind(analyze_nosql_surface(req(f"{BASE}/w", method="POST", body=body,
                  content_type="application/json")), "operator-object")
    assert sig.detail["field"] == "filters[0].age"


def test_already_parsed_json_body_is_accepted():
    sig = by_kind(analyze_nosql_surface(req(f"{BASE}/w", method="POST",
                  body={"id": {"$ne": ""}})), "operator-object")
    assert sig.detail["source"] == "json"


def test_sniffed_json_body_without_content_type():
    body = '{"username": {"$ne": ""}}'
    sig = by_kind(analyze_nosql_surface(req(f"{BASE}/login", method="POST", body=body)),
                  "operator-object")
    assert sig.detail["field"] == "username"


def test_query_value_that_is_a_json_operator_object():
    sig = by_kind(analyze_nosql_surface(req(f'{BASE}/s?user={{"$ne":""}}')), "operator-object")
    assert sig.detail["source"] == "query" and sig.detail["field"] == "user"


# ------------------------------------------------------------ root query doc

def test_root_operator_document_is_operator_key_low():
    sig = by_kind(analyze_nosql_surface(req(f"{BASE}/q", method="POST",
                  body={"$or": [{"a": 1}]}, content_type="application/json")),
                  "operator-key")
    assert sig.severity == "low" and sig.confidence == pytest.approx(0.5)
    assert sig.detail["field"] == "$"


# ---------------------------------------------------------------- $where / JS

def test_where_operator_at_root_is_high():
    sig = by_kind(analyze_nosql_surface(req(f"{BASE}/q", method="POST",
                  body={"$where": "this.a==this.b"}, content_type="application/json")),
                  "where-operator")
    assert sig.severity == "high" and sig.detail["javascript_operator"] is True


@pytest.mark.parametrize("op", sorted(JS_OPERATORS))
def test_all_js_operators_are_high(op):
    sig = by_kind(analyze_nosql_surface(req(f"{BASE}/q", method="POST",
                  body={"filter": {op: "x"}}, content_type="application/json")),
                  "where-operator")
    assert sig.severity == "high"


@pytest.mark.parametrize("value", [
    "function(){return true}",
    "function (x) { return x.pw; }",
    "() => 1",
    "(a,b) => a==b",
    "x => x.secret",
])
def test_javascript_function_values_are_where_operator(value):
    sig = by_kind(analyze_nosql_surface(req(f"{BASE}/w", method="POST",
                  body={"filter": value}, content_type="application/json")),
                  "where-operator")
    assert sig.detail["carrier"] == "js-value"


@pytest.mark.parametrize("value", [
    "functional requirement", "the function of x", "a normal sentence",
    "report.pdf", "dysfunction",
])
def test_plain_text_is_not_a_js_function(value):
    assert analyze_nosql_surface(req(f"{BASE}/w", method="POST",
            body={"note": value}, content_type="application/json")) == []


def test_js_function_in_query_value():
    from urllib.parse import quote
    sig = by_kind(analyze_nosql_surface(req(f"{BASE}/s?cb=" + quote("function(){return 1}"))),
                  "where-operator")
    assert sig.detail["carrier"] == "js-value"


# ---------------------------------------------------------------- form bodies

def test_form_body_bracket_operator_is_read():
    sig = by_kind(analyze_nosql_surface(req(f"{BASE}/login", method="POST",
                  body="username[$ne]=admin&password[$ne]=x",
                  content_type="application/x-www-form-urlencoded")), "bracketed-operator")
    assert sig.detail["source"] == "form"


def test_form_values_are_url_decoded():
    # %24 is '$' -> username[$ne]
    sig = by_kind(analyze_nosql_surface(req(f"{BASE}/login", method="POST",
                  body="username[%24ne]=admin",
                  content_type="application/x-www-form-urlencoded")), "bracketed-operator")
    assert "$ne" in sig.detail["operators"]


def test_multipart_body_is_not_parsed():
    assert analyze_nosql_surface(req(f"{BASE}/u", method="POST",
            body="--x\r\nContent-Disposition: form-data; name=\"q[$ne]\"\r\n\r\n1",
            content_type="multipart/form-data; boundary=x")) == []


# --------------------------------------------------------- clean / no-op input

@pytest.mark.parametrize("url", [
    f"{BASE}/list?page=2&sort=asc&q=shoes",
    f"{BASE}/users/42?fields=name,email",
    f"{BASE}/search?term=mongodb",
])
def test_clean_requests_make_no_signal(url):
    assert analyze_nosql_surface(req(url)) == []


def test_clean_json_body_makes_no_signal():
    assert analyze_nosql_surface(req(f"{BASE}/u", method="POST",
            body={"name": "bob", "age": 30, "tags": ["a", "b"]},
            content_type="application/json")) == []


@pytest.mark.parametrize("key", ["$schema", "$ref", "$id", "$comment"])
def test_non_mongo_dollar_keys_are_ignored(key):
    # JSON-Schema style keys are not query operators.
    assert analyze_nosql_surface(req(f"{BASE}/u", method="POST",
            body={key: "x", "name": "bob"}, content_type="application/json")) == []


def test_price_value_with_dollar_sign_is_not_an_operator():
    assert analyze_nosql_surface(req(f"{BASE}/buy?price=$19.99")) == []


# ---------------------------------------------------------------- contract

def test_title_and_contract_are_neutral():
    sig = analyze_nosql_surface(req(f"{BASE}/login?username[$ne]=admin"))[0]
    assert sig.analyzer == ANALYZER and sig.kind in KINDS
    assert "review candidate" in sig.title.lower()
    for word in ("vulnerable", "exploitable", "payload", "confirmed"):
        assert word not in dump([sig]).lower()


def test_every_signal_has_the_detail_convention():
    signals = analyze_nosql_surface(_mixed())
    assert signals
    for sig in signals:
        for key in ("observed", "inferred", "not_established", "next_steps"):
            assert key in sig.detail and sig.detail[key]
        assert any("review priority only" in line for line in sig.detail["not_established"])


def test_references_point_at_nosql_guidance():
    sig = analyze_nosql_surface(req(f"{BASE}/login?username[$ne]=admin"))[0]
    assert any("NoSQL" in r for r in sig.references)


def test_next_steps_do_not_emit_operator_strings_to_try():
    sig = by_kind(analyze_nosql_surface(req(f"{BASE}/q", method="POST",
                  body={"$where": "this.x"}, content_type="application/json")),
                  "where-operator")
    joined = " ".join(sig.detail["next_steps"])
    assert "$" not in joined and "function(" not in joined


# ----------------------------------------------------------- credential safety

@pytest.mark.parametrize("value", [FAKE_JWT, FAKE_KEY, "Bearer " + SECRET])
def test_credential_shaped_values_are_redacted_in_evidence(value):
    signals = analyze_nosql_surface(req(f"{BASE}/login", method="POST",
              body={"password": {"$ne": value}}, content_type="application/json"))
    assert signals and value not in dump(signals)
    assert by_kind(signals, "operator-object").detail["field"] == "password"


def test_long_opaque_token_value_is_masked():
    signals = analyze_nosql_surface(req(f"{BASE}/login", method="POST",
              body={"token": {"$ne": SECRET}}, content_type="application/json"))
    assert signals and SECRET not in dump(signals)


def test_userinfo_in_regex_value_is_masked():
    url = f"{BASE}/s?field[$regex]=https://user:{SECRET}@host.example/"
    signals = analyze_nosql_surface(req(url))
    assert signals and SECRET not in dump(signals)


def test_token_query_param_in_value_is_redacted():
    body = {"q": {"$regex": f"callback?access_token={TOKEN}"}}
    signals = analyze_nosql_surface(req(f"{BASE}/w", method="POST", body=body,
                                        content_type="application/json"))
    assert signals and TOKEN not in dump(signals)


def test_evidence_is_clipped_and_single_line():
    body = {"q": {"$regex": "a" * 500}}
    sig = analyze_nosql_surface(req(f"{BASE}/w", method="POST", body=body,
                                    content_type="application/json"))[0]
    assert len(sig.evidence) <= 120 and "\n" not in sig.evidence


# ------------------------------------------------------ ordering / determinism

def _mixed():
    return [
        req(f"{BASE}/q", method="POST", body={"$where": "this.a"},
            content_type="application/json"),
        req(f"{BASE}/login?username[$ne]=admin"),
        req(f"{BASE}/l", method="POST", body={"user": {"$gt": ""}},
            content_type="application/json"),
        req(f"{BASE}/qd", method="POST", body={"$or": [{"a": 1}]},
            content_type="application/json"),
    ]


def test_signals_sorted_by_review_priority_highest_first():
    signals = analyze_nosql_surface(_mixed())
    assert signals == sort_signals(signals)
    assert [s.rank for s in signals] == sorted((s.rank for s in signals), reverse=True)
    assert signals[0].kind == "nosql_surface.where-operator"
    assert signals[0].severity == "high"


def test_output_is_deterministic_and_order_independent():
    forward = dump(analyze_nosql_surface(_mixed()))
    assert forward == dump(analyze_nosql_surface(_mixed()))
    assert forward == dump(analyze_nosql_surface(list(reversed(_mixed()))))


def test_identical_field_across_requests_is_deduplicated():
    one = analyze_nosql_surface([req(f"{BASE}/login?username[$ne]=admin")])
    many = analyze_nosql_surface([req(f"{BASE}/login?username[$ne]=admin")] * 5)
    assert kinds(one) == kinds(many) == ["nosql_surface.bracketed-operator"]


def test_distinct_fields_on_the_same_endpoint_each_get_a_signal():
    signals = analyze_nosql_surface([
        req(f"{BASE}/s?a[$ne]=1"),
        req(f"{BASE}/s?b[$ne]=1"),
    ])
    assert len(signals) == 2 and set(kinds(signals)) == {"nosql_surface.bracketed-operator"}


def test_inputs_are_not_mutated():
    body = {"username": {"$ne": None}, "nested": {"x": {"$gt": 1}}}
    url = f"{BASE}/login?password[$ne]=x"
    snapshot = json.dumps(body, sort_keys=True)
    analyze_nosql_surface(req(url, method="POST", body=body,
                             content_type="application/json"))
    assert json.dumps(body, sort_keys=True) == snapshot


# ------------------------------------------------------------- input handling

def test_accepts_single_request_iterable_and_none():
    one = req(f"{BASE}/login?username[$ne]=admin")
    assert kinds(analyze_nosql_surface(one)) == kinds(analyze_nosql_surface([one])) \
        == kinds(analyze_nosql_surface(iter((one,))))
    assert analyze_nosql_surface(None) == [] and analyze_nosql_surface([]) == []


@pytest.mark.parametrize("bad", ["https://x", b"raw", {"url": "x"}, 42, [object()], [None]])
def test_wrong_types_raise_type_error(bad):
    with pytest.raises(TypeError):
        analyze_nosql_surface(bad)


def test_request_without_url_body_is_empty():
    assert analyze_nosql_surface(req()) == []
    assert analyze_nosql_surface(req(url="")) == []


@pytest.mark.parametrize("url", [
    "not a url", "ftp://[::1", "//evil.example/x?user[$ne]=1",
    "/relative/path?username[$ne]=admin", "https://" + "a" * 20000 + "/x",
])
def test_odd_urls_never_crash(url):
    signals = analyze_nosql_surface(req(url))
    for sig in signals:
        assert isinstance(sig, Signal) and len(sig.location) <= 300
    json.loads(dump(signals))


def test_path_only_url_still_reads_query_operators():
    sig = by_kind(analyze_nosql_surface(req("/relative/path?username[$ne]=admin")),
                  "bracketed-operator")
    assert sig.detail["field"] == "username[$ne]"


def test_malformed_json_body_does_not_crash():
    signals = analyze_nosql_surface(req(f"{BASE}/w", method="POST",
              body='{"username": {"$ne":', content_type="application/json"))
    assert isinstance(signals, list)
    json.loads(dump(signals))


# ------------------------------------------------------------------- caps

def test_request_cap_is_reported():
    many = [req(f"{BASE}/list?page={i}") for i in range(MAX_REQUESTS + 3)]
    signals = analyze_nosql_surface(many)
    trunc = by_kind(signals, "input-truncated")
    assert trunc.detail["dropped_requests"] == 3


def test_signal_cap_bounds_output():
    many = [req(f"{BASE}/s?f{i}[$ne]=1") for i in range(MAX_SIGNALS + 50)]
    signals = analyze_nosql_surface(many)
    assert len(signals) <= MAX_SIGNALS + 1  # +1 for the input-truncated signal
    assert "nosql_surface.input-truncated" in kinds(signals)


def test_many_fields_in_one_body_are_bounded():
    body = {f"f{i}": {"$ne": i} for i in range(MAX_FIELDS + 200)}
    signals = analyze_nosql_surface(req(f"{BASE}/w", method="POST", body=body,
                                        content_type="application/json"))
    assert all(isinstance(s, Signal) for s in signals)
    produced = [s for s in signals if s.kind != "nosql_surface.input-truncated"]
    assert len(produced) <= MAX_FIELDS


def test_deeply_nested_json_does_not_recurse_forever():
    node = {"$ne": 1}
    for _ in range(5000):
        node = {"a": node}
    signals = analyze_nosql_surface(req(f"{BASE}/w", method="POST", body=node,
                                        content_type="application/json"))
    assert isinstance(signals, list)


def test_huge_form_body_is_quick():
    body = "&".join(f"f{i}[$ne]=1" for i in range(50_000))
    start = time.perf_counter()
    signals = analyze_nosql_surface(req(f"{BASE}/w", method="POST", body=body,
                                        content_type="application/x-www-form-urlencoded"))
    assert time.perf_counter() - start < 2.0
    assert isinstance(signals, list) and len(signals) <= MAX_FIELDS + 1
    json.loads(dump(signals))


# ------------------------------------------------------------- hostile content

@pytest.mark.parametrize("value", [
    "x\r\nInjected: 1", "a\x00b", "\u202eevil", "{broken", "x" * 5000, "例え",
])
def test_hostile_values_never_crash_and_stay_printable(value):
    from urllib.parse import quote
    signals = analyze_nosql_surface(req(f"{BASE}/s?q[$ne]=" + quote(value, safe="")))
    for sig in signals:
        for text in strings(sig.to_dict()):
            assert text.isprintable() and len(text) <= 400, repr(text[:80])
    json.loads(dump(signals))


def test_binary_body_is_handled():
    signals = analyze_nosql_surface(req(f"{BASE}/w", method="POST",
              body=b"\x00\x01\x02 username[$ne]=1",
              content_type="application/x-www-form-urlencoded"))
    assert isinstance(signals, list)


def test_no_signal_output_claims_a_verdict():
    text = dump(analyze_nosql_surface(_mixed())).lower()
    for word in ("vulnerable", "exploitable", "payload", "0wn", "confirmed vuln"):
        assert word not in text


# ------------------------------------------------------------- module contract

def test_module_docstring_states_the_golden_rule():
    assert "Signals are review priorities, never verdicts" in (nosql_surface.__doc__ or "")


def test_operator_set_is_lowercase_dollar_prefixed():
    for op in OPERATORS:
        assert op.startswith("$") and op == op.lower()
    assert JS_OPERATORS <= OPERATORS


def test_module_is_offline_and_standard_library_only():
    with open(nosql_surface.__file__, encoding="utf-8") as handle:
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
    assert set(nosql_surface.__all__) <= set(dir(nosql_surface))


def test_all_emitted_kinds_are_declared():
    produced = set(kinds(analyze_nosql_surface(_mixed())))
    produced.add("nosql_surface.input-truncated")
    assert produced <= set(KINDS)
    assert len(set(KINDS)) == len(KINDS)


def test_runs_on_a_small_sample():
    sample = [
        req(f"{BASE}/login?username[$ne]=admin"),
        req(f"{BASE}/w", method="POST", body={"id": {"$gt": ""}},
            content_type="application/json"),
    ]
    signals = analyze_nosql_surface(sample)
    assert len(signals) == 2
    assert all(s.analyzer == ANALYZER for s in signals)
