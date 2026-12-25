"""GraphQL security-posture review: introspection, suggestions, batching, GET
mutations, query complexity, redaction and caps.

Every signal is a REVIEW PRIORITY, never a verdict: these tests check that the
analyzer flags the researcher's OWN captured traffic (never a crafted query or
payload), stays quiet on clean input, bounds hostile input, is deterministic and
order-independent, keeps wording neutral, and never leaks a credential.
"""
import json

import pytest

from raven.analyzers import graphql_security
from raven.analyzers.base import Signal, sort_signals
from raven.analyzers.graphql_security import (
    ANALYZER,
    BATCH_MIN_OPS,
    DEEP_NESTING_DEPTH,
    KINDS,
    MAX_RESPONSES,
    MAX_SIGNALS,
    CapturedResponse,
    analyze_graphql_security,
)

GQL = "https://api.example.com/graphql"

# Credential-shaped values assembled from pieces so no literal secret lives here.
FAKE_JWT = "ey" + "J" + "a" * 28 + "." + "b" * 22 + "." + "c" * 22
FAKE_TOKEN = "T0k" + "en" + "9" * 34
SECRET_PW = "P@ss" + "word" + "1" * 30


def resp(**kw):
    return CapturedResponse(**kw)


def kinds(signals):
    return [s.kind for s in signals]


def by_kind(signals, kind):
    full = kind if kind.startswith(ANALYZER) else f"{ANALYZER}.{kind}"
    found = [s for s in signals if s.kind == full]
    assert found, f"{full} not in {kinds(signals)}"
    return found[0]


def dump(signals):
    return json.dumps([s.to_dict() for s in signals], sort_keys=True)


def all_strings(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for key, item in value.items():
            yield from all_strings(key)
            yield from all_strings(item)
    elif isinstance(value, (list, tuple)):
        for item in value:
            yield from all_strings(item)


# --------------------------------------------------------------- basic shape

def test_analyzer_identity_and_kinds_prefixed():
    assert ANALYZER == "graphql_security"
    assert all(k.startswith("graphql_security.") for k in KINDS)
    assert len(KINDS) == len(set(KINDS))


def test_empty_and_none_inputs():
    assert analyze_graphql_security(None) == []
    assert analyze_graphql_security([]) == []
    assert analyze_graphql_security(()) == []


def test_every_declared_kind_is_reachable():
    produced = set()
    produced.update(kinds(analyze_graphql_security(resp(
        response_body={"data": {"__schema": {"types": [{"name": "Q"}]}}}))))
    produced.update(kinds(analyze_graphql_security(resp(
        response_body={"errors": [{"message": 'Did you mean "user"?'}]}))))
    produced.update(kinds(analyze_graphql_security(resp(
        request_body=[{"query": "query{a}"}, {"query": "query{b}"}]))))
    produced.update(kinds(analyze_graphql_security(resp(
        method="GET", url=GQL + "?query=mutation%20M%7Bdo%7D"))))
    deep = "query D" + "{a" * (DEEP_NESTING_DEPTH + 2) + "}" * (DEEP_NESTING_DEPTH + 2)
    produced.update(kinds(analyze_graphql_security(resp(request_body={"query": deep}))))
    produced.update(kinds(analyze_graphql_security([object()])))
    assert set(KINDS) <= produced


# ------------------------------------------------------- introspection-enabled

def test_introspection_from_parsed_json_response():
    schema = {"queryType": {"name": "Query"},
              "types": [{"name": "Query"}, {"name": "User"}, {"name": "ID"}]}
    sigs = analyze_graphql_security(resp(url=GQL, method="POST",
                                         response_body={"data": {"__schema": schema}}))
    sig = by_kind(sigs, "introspection-enabled")
    assert sig.severity == "medium"
    assert sig.detail["type_count"] == 3
    assert sig.detail["object"] == "__schema"


def test_introspection_from_raw_json_text_response():
    body = json.dumps({"data": {"__schema": {"types": [{"name": "A"}]}}})
    sig = by_kind(analyze_graphql_security(resp(response_body=body)), "introspection-enabled")
    assert sig.detail["object"] == "__schema"


def test_introspection_type_only_response():
    body = {"data": {"__type": {"name": "User", "fields": [{"name": "id"}]}}}
    sig = by_kind(analyze_graphql_security(resp(response_body=body)), "introspection-enabled")
    assert sig.detail["object"] == "__type"
    assert sig.detail["type_name"] == "User"


def test_no_introspection_when_response_is_plain_data():
    sigs = analyze_graphql_security(resp(response_body={"data": {"user": {"id": "1"}}}))
    assert "graphql_security.introspection-enabled" not in kinds(sigs)


def test_schema_mentioned_only_inside_request_query_is_not_introspection():
    # The researcher's own introspection *request* text is not a server response.
    sigs = analyze_graphql_security(resp(
        method="POST",
        request_body={"query": "query I{__schema{types{name}}}"},
        response_body={"data": {"__schema": None}},  # null -> not an introspection object
    ))
    assert "graphql_security.introspection-enabled" not in kinds(sigs)


# -------------------------------------------------------- field-suggestions

def test_field_suggestion_hint_flagged():
    body = {"errors": [{"message": 'Cannot query field "nam" on type "User". Did you mean "name"?'}]}
    sig = by_kind(analyze_graphql_security(resp(response_body=body)), "field-suggestions")
    assert sig.severity == "low"


def test_field_suggestion_from_raw_text_response():
    body = 'oops\n{"errors":[{"message":"Did you mean to use an inline fragment?"}]}'
    sigs = analyze_graphql_security(resp(response_body=body))
    assert "graphql_security.field-suggestions" in kinds(sigs)


def test_error_without_suggestion_is_quiet():
    body = {"errors": [{"message": "Unauthorized"}]}
    sigs = analyze_graphql_security(resp(response_body=body))
    assert "graphql_security.field-suggestions" not in kinds(sigs)


# ------------------------------------------------------------- batched-query

def test_batched_array_body_flagged_with_count():
    batch = [{"query": "query{a}"}, {"query": "query{b}"}, {"query": "query{c}"}]
    sig = by_kind(analyze_graphql_security(resp(request_body=batch)), "batched-query")
    assert sig.detail["operation_count"] == 3


def test_batched_array_from_raw_text_body():
    batch = json.dumps([{"query": "query{a}"}, {"query": "query{b}"}])
    sig = by_kind(analyze_graphql_security(resp(request_body=batch)), "batched-query")
    assert sig.detail["operation_count"] == BATCH_MIN_OPS


def test_single_operation_array_not_flagged_as_batch():
    sigs = analyze_graphql_security(resp(request_body=[{"query": "query{a}"}]))
    assert "graphql_security.batched-query" not in kinds(sigs)


def test_single_object_body_not_flagged_as_batch():
    sigs = analyze_graphql_security(resp(request_body={"query": "query{a}"}))
    assert "graphql_security.batched-query" not in kinds(sigs)


# --------------------------------------------------------------- get-mutation

def test_mutation_over_get_from_url_query():
    sigs = analyze_graphql_security(resp(method="GET", url=GQL + "?query=mutation%20Zap%7Bzap%7D"))
    sig = by_kind(sigs, "get-mutation")
    assert sig.severity == "medium"
    assert "Zap" in sig.detail["mutations"]


def test_mutation_over_post_is_not_get_mutation():
    sigs = analyze_graphql_security(resp(method="POST", request_body={"query": "mutation Z{zap}"}))
    assert "graphql_security.get-mutation" not in kinds(sigs)


def test_query_over_get_is_not_get_mutation():
    sigs = analyze_graphql_security(resp(method="GET", url=GQL + "?query=query%20Q%7Bme%7D"))
    assert "graphql_security.get-mutation" not in kinds(sigs)


# --------------------------------------------------------------- deep-nesting

def test_deep_nesting_depth_flagged():
    n = DEEP_NESTING_DEPTH + 3
    deep = "query D" + "{a" * n + "}" * n
    sig = by_kind(analyze_graphql_security(resp(request_body={"query": deep})), "deep-nesting")
    assert sig.detail["max_depth"] >= DEEP_NESTING_DEPTH
    assert sig.severity in ("info", "low")


def test_repeated_top_level_aliases_flagged():
    fields = " ".join(f"a{i}: user {{ id }}" for i in range(14))
    query = "query Amp { " + fields + " }"
    sig = by_kind(analyze_graphql_security(resp(request_body={"query": query})), "deep-nesting")
    assert sig.detail["max_repeated_alias"] >= 10


def test_shallow_query_not_flagged():
    sigs = analyze_graphql_security(resp(request_body={"query": "query{me{id name email}}"}))
    assert "graphql_security.deep-nesting" not in kinds(sigs)


# --------------------------------------------------------------- redaction

@pytest.mark.parametrize("captured", [
    resp(response_body={"errors": [{"message": "token=" + FAKE_TOKEN + ". Did you mean \"user\"?"}]}),
    resp(response_body={"errors": [{"message": "bad bearer " + FAKE_JWT + ". Did you mean \"id\"?"}]}),
    resp(request_body={"query": 'mutation L{login(password:"' + SECRET_PW + '"){ok}}'}, method="POST"),
    resp(method="GET", url=GQL + "?query=mutation%20M%7Bdo%7D&access_token=" + FAKE_TOKEN),
])
def test_credentials_never_appear_in_output(captured):
    blob = dump(analyze_graphql_security(captured))
    for secret in (FAKE_TOKEN, FAKE_JWT, SECRET_PW):
        assert secret not in blob


def test_no_full_schema_dumped_in_evidence():
    schema = {"types": [{"name": "SuperSecretTypeXYZ"}], "queryType": {"name": "Query"}}
    sigs = analyze_graphql_security(resp(response_body={"data": {"__schema": schema}}))
    sig = by_kind(sigs, "introspection-enabled")
    # the posture signal reports counts, not the schema members themselves
    assert "SuperSecretTypeXYZ" not in sig.evidence


# ------------------------------------------------------- neutral wording

def test_no_verdict_language_anywhere():
    cases = [
        resp(response_body={"data": {"__schema": {"types": [{"name": "A"}]}}}),
        resp(response_body={"errors": [{"message": 'Did you mean "name"?'}]}),
        resp(request_body=[{"query": "query{a}"}, {"query": "query{b}"}]),
        resp(method="GET", url=GQL + "?query=mutation%20M%7Bdo%7D"),
        resp(request_body={"query": "query D" + "{a" * 12 + "}" * 12}),
    ]
    for case in cases:
        for sig in analyze_graphql_security(case):
            lower = (sig.title + " " + dump([sig])).lower()
            assert "vulnerable" not in lower
            assert "exploitable" not in lower


def test_references_present_on_signals():
    sigs = analyze_graphql_security(resp(
        response_body={"data": {"__schema": {"types": [{"name": "A"}]}}}))
    assert all(sig.references for sig in sigs if sig.kind != f"{ANALYZER}.input-truncated")


# ----------------------------------------------------- determinism / order

def test_deterministic_and_order_independent():
    batch = [
        resp(url=GQL, response_body={"data": {"__schema": {"types": [{"name": "A"}]}}}),
        resp(url=GQL, response_body={"errors": [{"message": 'Did you mean "x"?'}]}),
        resp(url=GQL, request_body=[{"query": "query{a}"}, {"query": "query{b}"}]),
        resp(url=GQL + "?query=mutation%20M%7Bdo%7D", method="GET"),
    ]
    first = dump(analyze_graphql_security(batch))
    assert dump(analyze_graphql_security(batch)) == first
    assert dump(analyze_graphql_security(list(reversed(batch)))) == first


def test_single_object_equals_singleton_list():
    one = resp(response_body={"data": {"__schema": {"types": [{"name": "A"}]}}})
    assert dump(analyze_graphql_security(one)) == dump(analyze_graphql_security([one]))


def test_duplicate_responses_dedupe():
    one = resp(url=GQL, response_body={"data": {"__schema": {"types": [{"name": "A"}]}}})
    sigs = analyze_graphql_security([one, one, one])
    intro = [s for s in sigs if s.kind == f"{ANALYZER}.introspection-enabled"]
    assert len(intro) == 1


def test_output_is_priority_sorted():
    sigs = analyze_graphql_security([
        resp(url=GQL, response_body={"errors": [{"message": 'Did you mean "x"?'}]}),
        resp(url=GQL + "?query=mutation%20M%7Bdo%7D", method="GET"),
    ])
    assert sigs == sort_signals(sigs)


# --------------------------------------------------------- defensive input

@pytest.mark.parametrize("junk", [
    123, 3.14, object(), b"\xff\xfe\x00raw-bytes",
    resp(request_body=b"\x00\x01\x02not json"),
    resp(response_body=12345),
    resp(url=12345, method=None),
    resp(request_body={"query": 999}),
    resp(response_body="}{ not json at all"),
])
def test_junk_inputs_never_raise(junk):
    out = analyze_graphql_security(junk)
    assert isinstance(out, list)
    assert all(isinstance(s, Signal) for s in out)


def test_uncoercible_items_counted_as_ignored():
    sigs = analyze_graphql_security([123, object(), None])
    trunc = by_kind(sigs, "input-truncated")
    assert trunc.detail["ignored_inputs"] == 3


def test_malformed_json_bodies_do_not_raise():
    out = analyze_graphql_security([
        resp(request_body="[{bad json"),
        resp(response_body='{"errors": [oops'),
    ])
    assert isinstance(out, list)


# ----------------------------------------------------------------- caps

def test_response_count_cap_reports_dropped():
    many = [resp(response_body={"data": {"__schema": {"types": [{"name": "A"}]}}})
            for _ in range(MAX_RESPONSES + 5)]
    sigs = analyze_graphql_security(many)
    trunc = by_kind(sigs, "input-truncated")
    assert trunc.detail["dropped_responses"] == 5


def test_byte_cap_recorded():
    huge = "query D{" + "a " * 800_000 + "}"  # exceeds MAX_BODY_CHARS
    sigs = analyze_graphql_security(resp(request_body=huge))
    trunc = [s for s in sigs if s.kind == f"{ANALYZER}.input-truncated"]
    assert trunc and trunc[0].detail["body_truncated"] is True


def test_signal_cap_is_enforced():
    distinct = []
    for i in range(MAX_SIGNALS + 50):
        distinct.append(resp(
            url=f"{GQL}/{i}",
            response_body={"data": {"__schema": {"types": [{"name": "A"}]}}}))
    sigs = analyze_graphql_security(distinct)
    non_trunc = [s for s in sigs if s.kind != f"{ANALYZER}.input-truncated"]
    assert len(non_trunc) <= MAX_SIGNALS
    assert by_kind(sigs, "input-truncated").detail["signal_cap_reached"] is True


def test_many_batched_ops_do_not_blow_up():
    batch = [{"query": "query Q%d{a}" % i} for i in range(5_000)]
    sig = by_kind(analyze_graphql_security(resp(request_body=batch)), "batched-query")
    assert sig.detail["operation_count"] == 5_000


# --------------------------------------------------------- end-to-end mix

def test_mixed_capture_reports_each_posture_once():
    sigs = analyze_graphql_security([
        resp(url=GQL, method="POST",
             response_body={"data": {"__schema": {"types": [{"name": "A"}, {"name": "B"}]}}}),
        resp(url=GQL, method="POST",
             response_body={"errors": [{"message": 'Did you mean "node"?'}]}),
        resp(url=GQL, method="POST",
             request_body=[{"query": "query{a}"}, {"query": "query{b}"}]),
        resp(url=GQL + "?query=mutation%20Z%7Bzap%7D", method="GET"),
    ])
    got = set(kinds(sigs))
    assert {f"{ANALYZER}.introspection-enabled", f"{ANALYZER}.field-suggestions",
            f"{ANALYZER}.batched-query", f"{ANALYZER}.get-mutation"} <= got
    assert all(isinstance(s.to_dict(), dict) for s in sigs)
