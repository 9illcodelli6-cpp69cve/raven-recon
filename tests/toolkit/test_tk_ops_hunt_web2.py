"""Toolkit wrappers for the seven round-7 web / trust review analyzers.

These tests cover ``raven.toolkit.ops_hunt_web2``: the seven operations wrap the
clickjacking, HTTP-method, GraphQL-security, cache-poisoning, Unicode-normalization,
CSV-injection and referrer-leak analyzers. The parent appends the module to
``BUILTIN_MODULES``; until then the module is imported directly and its operations
are registered for the duration of each test.

Five operations take a json-array parameter named ``responses`` (each building its
own ``CapturedResponse`` with a per-module field set); the Unicode and CSV maps take
one named ``requests`` (building ``CapturedRequest``). Every check treats a signal as
a review priority, never a verdict, and confirms the wrappers re-cap the json input
the registry does not cap, refuse missing input, refuse an unknown key per the
analyzer's own field set, coerce a status to int-or-None, stay deterministic, keep the
wording neutral, pass redaction through and never emit a tool-authored verdict. No
test builds a crafted framing / method / query / identifier / formula / link payload;
the inputs are ordinary captured data.
"""
import ast
import json
from pathlib import Path

import pytest

import raven.toolkit as tk
from raven.toolkit import OpContext, ToolkitError
import raven.toolkit.ops_hunt_web2 as m

# --------------------------------------------------------------------------- fixtures

OP_IDS = (
    "analyzers.clickjacking_review",
    "analyzers.http_methods_review",
    "analyzers.graphql_security_review",
    "analyzers.cache_poisoning_review",
    "analyzers.unicode_normalization_review",
    "analyzers.csv_injection_review",
    "analyzers.referrer_leak_review",
)

_OP_ANALYZER = {
    "analyzers.clickjacking_review": "clickjacking",
    "analyzers.http_methods_review": "http_methods",
    "analyzers.graphql_security_review": "graphql_security",
    "analyzers.cache_poisoning_review": "cache_poisoning",
    "analyzers.unicode_normalization_review": "unicode_normalization",
    "analyzers.csv_injection_review": "csv_injection",
    "analyzers.referrer_leak_review": "referrer_leak",
}

# The json-array parameter name is "requests" for the two request-side maps.
_REQUEST_OPS = ("analyzers.unicode_normalization_review", "analyzers.csv_injection_review")
_PARAM = {op_id: ("requests" if op_id in _REQUEST_OPS else "responses") for op_id in OP_IDS}

_KEYS = {
    "analyzers.clickjacking_review": m._CLICKJACKING_KEYS,
    "analyzers.http_methods_review": m._HTTP_METHODS_KEYS,
    "analyzers.graphql_security_review": m._GRAPHQL_KEYS,
    "analyzers.cache_poisoning_review": m._CACHE_KEYS,
    "analyzers.unicode_normalization_review": m._UNICODE_KEYS,
    "analyzers.csv_injection_review": m._CSV_KEYS,
    "analyzers.referrer_leak_review": m._REFERRER_KEYS,
}


@pytest.fixture
def run():
    """Register the module's operations and return a runner; unregister afterwards."""
    ops = m.operations()
    for op in ops:
        tk.register(op, replace_existing=True)
    try:
        yield lambda op_id, params=None: tk.run_operation(op_id, params, context=OpContext())
    finally:
        for op in ops:
            tk.unregister(op.id)


def ok_result(env):
    assert env["ok"] is True, env
    return env["result"]


def kinds(result):
    return sorted({s["kind"] for s in result["signals"]})


def minimal(op_id):
    """A minimal valid object for the op's json-array parameter (url is a key for all)."""
    return {"url": "https://x.io/a"}


def wrap(op_id, objs):
    return {_PARAM[op_id]: objs}


# --------------------------------------------------------------------------- sample inputs

CJ_HAPPY = {"responses": [{
    "url": "https://app.example.com/page", "status": 200,
    "headers": {"Content-Type": "text/html; charset=utf-8"}}]}
CJ_CLEAN = {"responses": [{
    "url": "https://app.example.com/page", "status": 200,
    "headers": {"X-Frame-Options": "SAMEORIGIN"}}]}

HM_HAPPY = {"responses": [{
    "url": "https://api.example.com/items/42", "status": 200, "method": "GET",
    "headers": {"Allow": "GET, HEAD, OPTIONS, PUT, DELETE"}}]}
HM_CLEAN = {"responses": [{
    "url": "https://api.example.com/items", "status": 200, "method": "GET",
    "headers": {"Allow": "GET, HEAD, OPTIONS"}}]}

GQL_HAPPY = {"responses": [{
    "url": "https://api.example.com/graphql", "method": "POST",
    "content_type": "application/json",
    "request_body": "[{\"query\":\"query { viewer { name } }\"},"
                    "{\"query\":\"query { config { version } }\"}]"}]}
GQL_CLEAN = {"responses": [{
    "url": "https://api.example.com/graphql", "method": "POST",
    "content_type": "application/json",
    "request_body": "{\"query\":\"query { viewer { name } }\"}"}]}

CACHE_HAPPY = {"responses": [{
    "url": "https://cdn.example.com/app.css", "method": "GET",
    "response_headers": {"Cache-Control": "public, max-age=3600",
                         "X-Cache": "HIT", "Content-Type": "text/css"}}]}
CACHE_CLEAN = {"responses": [{
    "url": "https://app.example.com/account", "method": "GET",
    "response_headers": {"Cache-Control": "private", "Content-Type": "text/html"}}]}

UNI_HAPPY = {"requests": [{"url": "https://xn--n3h.example.com/", "method": "GET"}]}
UNI_CLEAN = {"requests": [{"url": "https://app.example.com/users?name=Jordan", "method": "GET"}]}

CSV_HAPPY = {"requests": [{
    "url": "https://app.example.com/report?format=csv&name=Jordan+Lee", "method": "GET"}]}
CSV_CLEAN = {"requests": [{"url": "https://app.example.com/profile?name=Jordan", "method": "GET"}]}

REF_HAPPY = {"responses": [{
    "url": "https://app.example.com/account", "status": 200,
    "headers": {"Referrer-Policy": "unsafe-url", "Content-Type": "text/html"}}]}
REF_CLEAN = {"responses": [{
    "url": "https://app.example.com/account", "status": 200,
    "headers": {"Referrer-Policy": "no-referrer", "Content-Type": "text/html"}}]}

HAPPY = {
    "analyzers.clickjacking_review": (CJ_HAPPY, "clickjacking.no-framing-protection"),
    "analyzers.http_methods_review": (HM_HAPPY, "http_methods.dangerous-method-advertised"),
    "analyzers.graphql_security_review": (GQL_HAPPY, "graphql_security.batched-query"),
    "analyzers.cache_poisoning_review": (CACHE_HAPPY, "cache_poisoning.cache-hint"),
    "analyzers.unicode_normalization_review": (UNI_HAPPY, "unicode_normalization.idn-punycode"),
    "analyzers.csv_injection_review": (CSV_HAPPY, "csv_injection.export-context"),
    "analyzers.referrer_leak_review": (REF_HAPPY, "referrer_leak.weak-referrer-policy"),
}
CLEAN = {
    "analyzers.clickjacking_review": CJ_CLEAN,
    "analyzers.http_methods_review": HM_CLEAN,
    "analyzers.graphql_security_review": GQL_CLEAN,
    "analyzers.cache_poisoning_review": CACHE_CLEAN,
    "analyzers.unicode_normalization_review": UNI_CLEAN,
    "analyzers.csv_injection_review": CSV_CLEAN,
    "analyzers.referrer_leak_review": REF_CLEAN,
}


# --------------------------------------------------------------------------- module shape

def test_operations_returns_seven():
    assert len(m.operations()) == 7


def test_operation_ids_are_the_expected_seven():
    assert sorted(o.id for o in m.operations()) == sorted(OP_IDS)


def test_operation_ids_are_distinct():
    ids = [o.id for o in m.operations()]
    assert len(ids) == len(set(ids))


def test_every_operation_is_in_the_analyzers_group():
    assert all(o.group == "analyzers" for o in m.operations())
    assert all(o.group in tk.GROUPS for o in m.operations())


def test_all_is_operations_only():
    assert m.__all__ == ["operations"]


def test_count_via_import_matches_done_criterion():
    assert len(m.operations()) == 7


def test_every_operation_returns_json_and_has_an_example():
    for op in m.operations():
        assert op.returns == "json"
        assert op.example is not None
        assert op.title and op.summary


def test_every_operation_requires_its_json_array_param():
    for op in m.operations():
        names = {p.name: p for p in op.params}
        pname = _PARAM[op.id]
        assert pname in names
        assert names[pname].type == "json"
        assert names[pname].required is True


def test_examples_use_only_known_keys():
    for op in m.operations():
        allowed = set(_KEYS[op.id])
        for obj in op.example[_PARAM[op.id]]:
            assert set(obj) <= allowed


# --------------------------------------------------------------------------- happy paths

@pytest.mark.parametrize("op_id", OP_IDS)
def test_happy_path_yields_expected_signal(run, op_id):
    params, expected_kind = HAPPY[op_id]
    result = ok_result(run(op_id, params))
    assert expected_kind in kinds(result)
    assert result["count"] >= 1


@pytest.mark.parametrize("op_id", OP_IDS)
def test_example_runs_and_yields_a_signal(run, op_id):
    op = next(o for o in m.operations() if o.id == op_id)
    result = ok_result(run(op_id, dict(op.example)))
    assert result["count"] >= 1


def test_http_methods_trace_is_flagged(run):
    params = {"responses": [{
        "url": "https://api.example.com/x", "status": 200, "method": "GET",
        "headers": {"Allow": "GET, TRACE"}}]}
    result = ok_result(run("analyzers.http_methods_review", params))
    assert "http_methods.trace-enabled" in kinds(result)


def test_graphql_get_mutation_is_flagged(run):
    params = {"responses": [{
        "url": "https://api.example.com/graphql?query=mutation+Save{save{ok}}",
        "method": "GET"}]}
    result = ok_result(run("analyzers.graphql_security_review", params))
    assert "graphql_security.get-mutation" in kinds(result)


def test_referrer_sensitive_param_is_flagged(run):
    params = {"responses": [{
        "url": "https://app.example.com/reset?resettoken=abc123def456",
        "status": 200, "headers": {"Referrer-Policy": "unsafe-url"}}]}
    result = ok_result(run("analyzers.referrer_leak_review", params))
    assert "referrer_leak.sensitive-data-in-url" in kinds(result)


def test_single_object_is_accepted(run):
    # One object (not wrapped in a list) is accepted for the json array param.
    params = {"responses": {
        "url": "https://app.example.com/page", "status": 200,
        "headers": {"Content-Type": "text/html"}}}
    result = ok_result(run("analyzers.clickjacking_review", params))
    assert "clickjacking.no-framing-protection" in kinds(result)


def test_single_request_object_is_accepted(run):
    params = {"requests": {"url": "https://xn--n3h.example.com/"}}
    result = ok_result(run("analyzers.unicode_normalization_review", params))
    assert result["count"] >= 1


# --------------------------------------------------------------------------- clean input

@pytest.mark.parametrize("op_id", OP_IDS)
def test_clean_input_yields_no_signals(run, op_id):
    result = ok_result(run(op_id, CLEAN[op_id]))
    assert result["count"] == 0
    assert result["signals"] == []


# --------------------------------------------------------------------------- result contract

@pytest.mark.parametrize("op_id", OP_IDS)
def test_result_sets_sent_false(run, op_id):
    params, _ = HAPPY[op_id]
    result = ok_result(run(op_id, params))
    assert result["sent"] is False


@pytest.mark.parametrize("op_id", OP_IDS)
def test_result_has_summary_note_and_severity_counts(run, op_id):
    params, _ = HAPPY[op_id]
    result = ok_result(run(op_id, params))
    assert result["summary"] and isinstance(result["summary"], str)
    assert result["note"] and isinstance(result["note"], str)
    assert isinstance(result["severity_counts"], dict)
    assert sum(result["severity_counts"].values()) == result["count"]


@pytest.mark.parametrize("op_id", OP_IDS)
def test_result_names_its_analyzer(run, op_id):
    params, _ = HAPPY[op_id]
    result = ok_result(run(op_id, params))
    assert result["analyzer"] == _OP_ANALYZER[op_id]


@pytest.mark.parametrize("op_id", OP_IDS)
def test_every_signal_carries_an_analyzer_and_severity(run, op_id):
    params, _ = HAPPY[op_id]
    result = ok_result(run(op_id, params))
    for signal in result["signals"]:
        assert signal["analyzer"]
        assert signal["severity"] in ("info", "low", "medium", "high")


@pytest.mark.parametrize("op_id", OP_IDS)
def test_every_signal_kind_is_namespaced_to_its_analyzer(run, op_id):
    params, _ = HAPPY[op_id]
    result = ok_result(run(op_id, params))
    prefix = _OP_ANALYZER[op_id] + "."
    for signal in result["signals"]:
        assert signal["kind"].startswith(prefix)


# --------------------------------------------------------------------------- missing required param

@pytest.mark.parametrize("op_id", OP_IDS)
def test_missing_required_param_is_refused(run, op_id):
    env = run(op_id, {})
    assert env["ok"] is False
    assert env["error"]["code"] == "missing_parameter"


@pytest.mark.parametrize("op_id", OP_IDS)
def test_empty_list_is_refused(run, op_id):
    env = run(op_id, wrap(op_id, []))
    assert env["ok"] is False
    assert env["error"]["code"] == "missing_parameter"


# --------------------------------------------------------------------------- bad shape / unknown keys

@pytest.mark.parametrize("op_id", OP_IDS)
def test_unknown_object_key_is_refused(run, op_id):
    obj = dict(minimal(op_id))
    obj["nope"] = 1
    env = run(op_id, wrap(op_id, [obj]))
    assert env["ok"] is False
    assert env["error"]["code"] == "invalid_input"


@pytest.mark.parametrize("op_id", OP_IDS)
def test_param_wrong_type_is_refused(run, op_id):
    env = run(op_id, wrap(op_id, 5))
    assert env["ok"] is False


@pytest.mark.parametrize("op_id", OP_IDS)
def test_item_not_object_is_refused(run, op_id):
    env = run(op_id, wrap(op_id, ["not-an-object"]))
    assert env["ok"] is False


def test_clickjacking_rejects_method_key(run):
    # method is a key for http_methods, not for clickjacking.
    env = run("analyzers.clickjacking_review",
              {"responses": [{"url": "https://x.io/a", "method": "GET"}]})
    assert env["ok"] is False
    assert env["error"]["code"] == "invalid_input"


def test_graphql_rejects_status_key(run):
    # status is a key for clickjacking / http_methods / referrer, not for graphql.
    env = run("analyzers.graphql_security_review",
              {"responses": [{"url": "https://x.io/a", "status": 200}]})
    assert env["ok"] is False
    assert env["error"]["code"] == "invalid_input"


def test_cache_rejects_content_type_key(run):
    # content_type is a key for graphql / unicode / csv, not for cache_poisoning.
    env = run("analyzers.cache_poisoning_review",
              {"responses": [{"url": "https://x.io/a", "content_type": "text/html"}]})
    assert env["ok"] is False
    assert env["error"]["code"] == "invalid_input"


def test_referrer_rejects_method_key(run):
    env = run("analyzers.referrer_leak_review",
              {"responses": [{"url": "https://x.io/a", "method": "GET"}]})
    assert env["ok"] is False
    assert env["error"]["code"] == "invalid_input"


def test_csv_rejects_status_key(run):
    # status is not a CapturedRequest field.
    env = run("analyzers.csv_injection_review",
              {"requests": [{"url": "https://x.io/a", "status": 200}]})
    assert env["ok"] is False
    assert env["error"]["code"] == "invalid_input"


def test_cache_accepts_response_headers_key(run):
    params = {"responses": [{
        "url": "https://cdn.example.com/a.js", "method": "GET",
        "response_headers": {"X-Cache": "HIT", "Cache-Control": "public, max-age=60"}}]}
    result = ok_result(run("analyzers.cache_poisoning_review", params))
    assert result["count"] >= 1


def test_graphql_accepts_response_body_key(run):
    params = {"responses": [{
        "url": "https://api.example.com/graphql", "method": "POST",
        "response_body": "{\"errors\":[{\"message\":\"Did you mean \\\"name\\\"?\"}]}"}]}
    result = ok_result(run("analyzers.graphql_security_review", params))
    assert "graphql_security.field-suggestions" in kinds(result)


# --------------------------------------------------------------------------- status coercion

def test_string_status_is_coerced_and_does_not_crash(run):
    # A non-int status is coerced to None (like ops_hunt_vulns); the op still runs.
    params = {"responses": [{
        "url": "https://app.example.com/page", "status": "200",
        "headers": {"Content-Type": "text/html"}}]}
    result = ok_result(run("analyzers.clickjacking_review", params))
    assert "clickjacking.no-framing-protection" in kinds(result)


def test_status_helper_coerces_int_or_none():
    assert m._status({"status": 302}) == 302
    assert m._status({"status": "302"}) is None
    assert m._status({}) is None


# --------------------------------------------------------------------------- input re-cap (json)

@pytest.mark.parametrize("op_id", OP_IDS)
def test_item_count_cap(run, op_id):
    params = wrap(op_id, [minimal(op_id)] * (m._MAX_ITEMS + 1))
    env = run(op_id, params)
    assert env["ok"] is False
    assert env["error"]["code"] == "too_large"


@pytest.mark.parametrize("op_id", OP_IDS)
def test_serialized_size_cap(run, op_id):
    # The registry does not cap max_chars on json params, so the wrapper re-caps by size.
    big = "x" * (m._INPUT_BUDGET + 100)
    obj = dict(minimal(op_id))
    obj["url"] = big
    env = run(op_id, wrap(op_id, [obj]))
    assert env["ok"] is False
    assert env["error"]["code"] == "too_large"


def test_input_recap_helper_rejects_oversized_json():
    with pytest.raises(ToolkitError) as exc:
        m._cap_serialized(["y" * (m._INPUT_BUDGET + 10)], "responses")
    assert exc.value.code == "too_large"


def test_objects_helper_refuses_unknown_key():
    with pytest.raises(ToolkitError):
        m._objects([{"url": "https://x.io/a", "nope": 1}], "responses", m._CLICKJACKING_KEYS)


def test_objects_helper_accepts_single_mapping():
    out = m._objects({"url": "https://x.io/a"}, "responses", m._CLICKJACKING_KEYS)
    assert out == [{"url": "https://x.io/a"}]


def test_objects_helper_empty_is_missing_parameter():
    with pytest.raises(ToolkitError) as exc:
        m._objects([], "responses", m._CLICKJACKING_KEYS)
    assert exc.value.code == "missing_parameter"


# --------------------------------------------------------------------------- determinism

@pytest.mark.parametrize("op_id", OP_IDS)
def test_determinism_same_input_same_output(run, op_id):
    params, _ = HAPPY[op_id]
    first = ok_result(run(op_id, params))
    second = ok_result(run(op_id, params))
    assert json.dumps(first, sort_keys=True) == json.dumps(second, sort_keys=True)


def test_http_methods_order_independent(run):
    a = ok_result(run("analyzers.http_methods_review",
                      {"responses": [HM_HAPPY["responses"][0],
                                     {"url": "https://api.example.com/y",
                                      "headers": {"Allow": "GET, TRACE"}}]}))
    b = ok_result(run("analyzers.http_methods_review",
                      {"responses": [{"url": "https://api.example.com/y",
                                      "headers": {"Allow": "GET, TRACE"}},
                                     HM_HAPPY["responses"][0]]}))
    assert kinds(a) == kinds(b)


# --------------------------------------------------------------------------- neutral wording

@pytest.mark.parametrize("op_id", OP_IDS)
def test_output_never_calls_anything_vulnerable_or_exploitable(run, op_id):
    params, _ = HAPPY[op_id]
    result = ok_result(run(op_id, params))
    text = json.dumps(result, sort_keys=True).lower()
    assert "vulnerable" not in text
    assert "exploitable" not in text


@pytest.mark.parametrize("op_id", OP_IDS)
def test_notes_say_nothing_was_sent_or_run(run, op_id):
    params, _ = HAPPY[op_id]
    result = ok_result(run(op_id, params))
    note = result["note"].lower()
    # Each note states, in its own words, that no action was taken on the target.
    assert "no" in note
    assert any(word in note for word in (
        "sent", "fetched", "contacted", "run", "executed", "parsed",
        "crafted", "rendered", "resolved", "produced", "framed", "probed", "opened"))


# --------------------------------------------------------------------------- redaction passthrough

def test_referrer_masks_sensitive_query_value(run):
    secret = "supersecretvalue1234567"
    params = {"responses": [{
        "url": "https://app.example.com/reset?resettoken=" + secret,
        "status": 200, "headers": {"Referrer-Policy": "unsafe-url"}}]}
    result = ok_result(run("analyzers.referrer_leak_review", params))
    assert result["count"] >= 1
    assert secret not in json.dumps(result)


@pytest.mark.parametrize("op_id", ("analyzers.unicode_normalization_review",
                                   "analyzers.csv_injection_review"))
def test_credential_shaped_value_never_appears(run, op_id):
    # A credential-shaped value in a token-named field must not be echoed.
    secret = "ghp_" + "A" * 36
    params = {"requests": [{"url": "https://app.example.com/go?token=" + secret}]}
    result = ok_result(run(op_id, params))
    assert secret not in json.dumps(result)


# --------------------------------------------------------------------------- offline / pure source

SOURCE = Path(m.__file__).read_text(encoding="utf-8")


def test_module_imports_only_safe_modules():
    tree = ast.parse(SOURCE)
    dotted = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            dotted.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.level == 0:
            dotted.add(node.module or "")
    banned = {"os", "socket", "subprocess", "urllib", "http", "http.client",
              "requests", "pickle", "ctypes", "shutil", "xml",
              "xml.etree", "xml.dom", "xml.sax"}
    assert not any(name.split(".")[0] in banned or name in banned for name in dotted)


def test_module_uses_no_dangerous_builtins():
    tree = ast.parse(SOURCE)
    called = {node.func.id for node in ast.walk(tree)
              if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)}
    assert not (called & {"eval", "exec", "open", "compile", "__import__"})


def test_module_docstring_states_offline_and_golden_rule():
    assert "OFFLINE" in m.__doc__ or "offline" in m.__doc__.lower()
    assert "review priorities, never verdicts" in m.__doc__.lower()


def test_imported_operations_are_registrable_and_in_groups():
    ops = m.operations()
    assert len(ops) == 7
    assert len({o.id for o in ops}) == 7
    for op in ops:
        assert op.group in tk.GROUPS
