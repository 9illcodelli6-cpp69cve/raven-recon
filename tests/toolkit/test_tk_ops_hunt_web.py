"""Toolkit wrappers for the five round-5 web request-review analyzers.

These tests cover ``raven.toolkit.ops_hunt_web``: the five operations wrap the
path-traversal, XXE-surface, CSRF-review, host-header and NoSQL-surface
analyzers. The parent appends the module to ``BUILTIN_MODULES``; until then the
module is imported directly and its operations are registered for the duration
of each test.

Every check treats a signal as a review priority, never a verdict, and confirms
the wrappers re-cap the json input the registry does not cap, refuse missing
input, stay deterministic and never emit a tool-authored verdict.
"""
import ast
import json
from pathlib import Path

import pytest

import raven.toolkit as tk
from raven.toolkit import OpContext, ToolkitError
import raven.toolkit.ops_hunt_web as m

# --------------------------------------------------------------------------- fixtures

OP_IDS = (
    "analyzers.path_traversal_review",
    "analyzers.xxe_surface_review",
    "analyzers.csrf_review",
    "analyzers.host_header_review",
    "analyzers.nosql_surface_review",
)

_OP_ANALYZER = {
    "analyzers.path_traversal_review": "path_traversal",
    "analyzers.xxe_surface_review": "xxe_surface",
    "analyzers.csrf_review": "csrf_review",
    "analyzers.host_header_review": "host_header",
    "analyzers.nosql_surface_review": "nosql_surface",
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


# --------------------------------------------------------------------------- sample inputs

PT_TRAVERSAL = {"requests": [{"url": "https://app.example.com/download?file=../../../etc/passwd"}]}
PT_NULLBYTE = {"requests": [{"url": "https://app.example.com/read?path=/var/log/app%00.png"}]}
PT_NAMED = {"requests": [{"url": "https://app.example.com/view?template=home"}]}
PT_CLEAN = {"requests": [{"url": "https://app.example.com/home"}]}

XXE_EXTERNAL = {"requests": [{
    "url": "https://app.example.com/soap", "method": "POST",
    "content_type": "application/xml",
    "body": "<?xml version=\"1.0\"?><!DOCTYPE t SYSTEM \"http://example.invalid/t.dtd\"><t/>"}]}
XXE_DOCTYPE = {"requests": [{
    "url": "https://app.example.com/upload", "method": "POST",
    "content_type": "application/xml",
    "body": "<?xml version=\"1.0\"?><!DOCTYPE note><note><to>x</to></note>"}]}
XXE_CLEAN = {"requests": [{
    "url": "https://app.example.com/api", "method": "POST",
    "content_type": "application/json", "body": "{\"name\": \"alice\"}"}]}

CSRF_POST = {"requests": [{
    "url": "https://app.example.com/account/delete", "method": "POST",
    "headers": {"Cookie": "sessionid=example-session-value"}}]}
CSRF_SAMESITE_NONE = {"requests": [{
    "url": "https://app.example.com/account/delete", "method": "POST",
    "headers": {"Cookie": "sessionid=example-session-value"},
    "set_cookie": "sessionid=example-session-value; Path=/; SameSite=None; Secure"}]}
CSRF_TOKEN_PRESENT = {"requests": [{
    "url": "https://app.example.com/account/delete", "method": "POST",
    "headers": {"Cookie": "sessionid=example-session-value", "X-CSRF-Token": "t0ken-value-here"}}]}
CSRF_CLEAN = {"requests": [{"url": "https://app.example.com/profile", "method": "GET"}]}

HOST_FWD = {"requests": [{
    "url": "https://app.example.com/reset", "method": "POST",
    "headers": {"X-Forwarded-Host": "cdn.partner.example"}}]}
HOST_DUPLICATE = {"requests": [{
    "url": "https://app.example.com/login", "method": "POST",
    "headers": [["Host", "app.example.com"], ["Host", "evil.example"]]}]}
HOST_CLEAN = {"requests": [{
    "url": "https://app.example.com/home", "method": "GET", "headers": {"Accept": "*/*"}}]}

NOSQL_BRACKET = {"requests": [{"url": "https://app.example.com/login?username[$ne]=&password[$ne]="}]}
NOSQL_WHERE = {"requests": [{
    "url": "https://app.example.com/find", "method": "POST",
    "content_type": "application/json", "body": "{\"$where\": \"function(){ return true }\"}"}]}
NOSQL_CLEAN = {"requests": [{"url": "https://app.example.com/search?q=shoes"}]}

HAPPY = {
    "analyzers.path_traversal_review": (PT_TRAVERSAL, "path_traversal.traversal-sequence"),
    "analyzers.xxe_surface_review": (XXE_EXTERNAL, "xxe_surface.external-reference"),
    "analyzers.csrf_review": (CSRF_POST, "csrf_review.no-anti-csrf-token"),
    "analyzers.host_header_review": (HOST_FWD, "host_header.forwarded-host"),
    "analyzers.nosql_surface_review": (NOSQL_BRACKET, "nosql_surface.bracketed-operator"),
}
CLEAN = {
    "analyzers.path_traversal_review": PT_CLEAN,
    "analyzers.xxe_surface_review": XXE_CLEAN,
    "analyzers.csrf_review": CSRF_CLEAN,
    "analyzers.host_header_review": HOST_CLEAN,
    "analyzers.nosql_surface_review": NOSQL_CLEAN,
}


# --------------------------------------------------------------------------- module shape

def test_operations_returns_five():
    assert len(m.operations()) == 5


def test_operation_ids_are_the_expected_five():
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
    assert len(m.operations()) == 5


def test_every_operation_returns_json_and_has_an_example():
    for op in m.operations():
        assert op.returns == "json"
        assert op.example is not None
        assert op.title and op.summary


def test_every_operation_requires_the_requests_param():
    for op in m.operations():
        names = {p.name: p for p in op.params}
        assert "requests" in names
        assert names["requests"].type == "json"
        assert names["requests"].required is True


def test_examples_use_only_known_keys():
    allowed = {
        "analyzers.path_traversal_review": set(m._PATH_KEYS),
        "analyzers.xxe_surface_review": set(m._XXE_KEYS),
        "analyzers.csrf_review": set(m._CSRF_KEYS),
        "analyzers.host_header_review": set(m._HOST_KEYS),
        "analyzers.nosql_surface_review": set(m._NOSQL_KEYS),
    }
    for op in m.operations():
        for obj in op.example["requests"]:
            assert set(obj) <= allowed[op.id]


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


def test_path_traversal_null_byte_is_flagged(run):
    result = ok_result(run("analyzers.path_traversal_review", PT_NULLBYTE))
    assert "path_traversal.null-byte" in kinds(result)


def test_path_traversal_named_field_only_is_info(run):
    result = ok_result(run("analyzers.path_traversal_review", PT_NAMED))
    assert "path_traversal.path-named-field" in kinds(result)


def test_xxe_doctype_without_external_is_doctype_present(run):
    result = ok_result(run("analyzers.xxe_surface_review", XXE_DOCTYPE))
    got = kinds(result)
    assert "xxe_surface.doctype-present" in got
    assert "xxe_surface.external-reference" not in got


def test_csrf_samesite_none_is_higher_priority(run):
    result = ok_result(run("analyzers.csrf_review", CSRF_SAMESITE_NONE))
    sev = {s["kind"]: s["severity"] for s in result["signals"]}
    assert sev.get("csrf_review.no-anti-csrf-token") == "high"


def test_csrf_visible_token_yields_no_signal(run):
    result = ok_result(run("analyzers.csrf_review", CSRF_TOKEN_PRESENT))
    assert result["count"] == 0


def test_host_duplicate_host_is_flagged(run):
    result = ok_result(run("analyzers.host_header_review", HOST_DUPLICATE))
    assert "host_header.duplicate-host" in kinds(result)


def test_nosql_where_operator_is_flagged(run):
    result = ok_result(run("analyzers.nosql_surface_review", NOSQL_WHERE))
    assert "nosql_surface.where-operator" in kinds(result)


def test_single_object_is_accepted(run):
    # One object (not wrapped in a list) is accepted for the json requests param.
    params = {"requests": {"url": "https://app.example.com/account/delete", "method": "POST",
                           "headers": {"Cookie": "sessionid=example-session-value"}}}
    result = ok_result(run("analyzers.csrf_review", params))
    assert "csrf_review.no-anti-csrf-token" in kinds(result)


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
def test_empty_requests_list_is_refused(run, op_id):
    env = run(op_id, {"requests": []})
    assert env["ok"] is False
    assert env["error"]["code"] == "missing_parameter"


# --------------------------------------------------------------------------- bad shape / unknown keys

@pytest.mark.parametrize("op_id", OP_IDS)
def test_unknown_object_key_is_refused(run, op_id):
    env = run(op_id, {"requests": [{"url": "https://x.io/a", "nope": 1}]})
    assert env["ok"] is False
    assert env["error"]["code"] == "invalid_input"


@pytest.mark.parametrize("op_id", OP_IDS)
def test_requests_wrong_type_is_refused(run, op_id):
    env = run(op_id, {"requests": 5})
    assert env["ok"] is False


@pytest.mark.parametrize("op_id", OP_IDS)
def test_requests_item_not_object_is_refused(run, op_id):
    env = run(op_id, {"requests": ["not-an-object"]})
    assert env["ok"] is False


def test_host_header_rejects_body_key(run):
    # host_header's CapturedRequest has no 'body' field, so it is an unknown key here.
    env = run("analyzers.host_header_review",
              {"requests": [{"url": "https://x.io/a", "body": "x"}]})
    assert env["ok"] is False
    assert env["error"]["code"] == "invalid_input"


def test_csrf_accepts_set_cookie_key(run):
    # set_cookie is a known key for csrf_review but for no other op.
    result = ok_result(run("analyzers.csrf_review", CSRF_SAMESITE_NONE))
    assert result["count"] >= 1


def test_path_traversal_rejects_set_cookie_key(run):
    env = run("analyzers.path_traversal_review",
              {"requests": [{"url": "https://x.io/a", "set_cookie": "a=b"}]})
    assert env["ok"] is False
    assert env["error"]["code"] == "invalid_input"


# --------------------------------------------------------------------------- input re-cap (json)

@pytest.mark.parametrize("op_id", OP_IDS)
def test_requests_count_cap(run, op_id):
    params = {"requests": [{"url": "https://x.io/a"}] * (m._MAX_ITEMS + 1)}
    env = run(op_id, params)
    assert env["ok"] is False
    assert env["error"]["code"] == "too_large"


@pytest.mark.parametrize("op_id", OP_IDS)
def test_requests_serialized_size_cap(run, op_id):
    # The registry does not cap max_chars on json params, so the wrapper re-caps by size.
    big = "x" * (m._INPUT_BUDGET + 100)
    env = run(op_id, {"requests": [{"url": big}]})
    assert env["ok"] is False
    assert env["error"]["code"] == "too_large"


def test_input_recap_helper_rejects_oversized_json():
    with pytest.raises(ToolkitError) as exc:
        m._cap_serialized(["y" * (m._INPUT_BUDGET + 10)], "requests")
    assert exc.value.code == "too_large"


def test_objects_helper_refuses_unknown_key():
    with pytest.raises(ToolkitError):
        m._objects([{"url": "https://x.io/a", "nope": 1}], "requests", m._PATH_KEYS)


def test_objects_helper_accepts_single_mapping():
    out = m._objects({"url": "https://x.io/a"}, "requests", m._PATH_KEYS)
    assert out == [{"url": "https://x.io/a"}]


# --------------------------------------------------------------------------- determinism

@pytest.mark.parametrize("op_id", OP_IDS)
def test_determinism_same_input_same_output(run, op_id):
    params, _ = HAPPY[op_id]
    first = ok_result(run(op_id, params))
    second = ok_result(run(op_id, params))
    assert json.dumps(first, sort_keys=True) == json.dumps(second, sort_keys=True)


def test_nosql_order_independent(run):
    a = ok_result(run("analyzers.nosql_surface_review",
                      {"requests": [NOSQL_BRACKET["requests"][0], NOSQL_WHERE["requests"][0]]}))
    b = ok_result(run("analyzers.nosql_surface_review",
                      {"requests": [NOSQL_WHERE["requests"][0], NOSQL_BRACKET["requests"][0]]}))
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
    assert "nothing was" in note or "nothing is" in note


# --------------------------------------------------------------------------- redaction passthrough

def test_csrf_does_not_echo_cookie_value(run):
    secret = "s3cr3t-session-" + "value" * 6
    params = {"requests": [{
        "url": "https://app.example.com/account/delete", "method": "POST",
        "headers": {"Cookie": f"sessionid={secret}"}}]}
    result = ok_result(run("analyzers.csrf_review", params))
    assert secret not in json.dumps(result)


def test_host_header_does_not_echo_bearer_token(run):
    secret = "A" * 40
    params = {"requests": [{
        "url": "https://app.example.com/reset", "method": "POST",
        "headers": {"X-Forwarded-Host": "cdn.partner.example",
                    "Authorization": f"Bearer {secret}"}}]}
    result = ok_result(run("analyzers.host_header_review", params))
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
    assert len(ops) == 5
    assert len({o.id for o in ops}) == 5
    for op in ops:
        assert op.group in tk.GROUPS
