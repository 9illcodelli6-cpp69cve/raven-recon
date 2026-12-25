"""Toolkit wrappers for the five round-10 OAuth / client review analyzers.

These tests cover ``raven.toolkit.ops_hunt_inject4``: the five operations wrap the
OAuth-flow, postMessage, debug-endpoints, client-redirect and form-action
analyzers. The parent appends the module to ``BUILTIN_MODULES``; until then the
module is imported directly and its operations are registered for the duration of
each test.

Each analyzer defines its OWN input dataclass with a per-module field set, so each
wrapper builds that dataclass from its one json-array parameter (``requests`` for
the OAuth request map, ``responses`` for the debug-endpoints response map,
``documents`` for the HTML / JS maps). Every check treats a signal as a review
priority, never a verdict, and confirms the wrappers re-cap the json input the
registry does not cap, refuse missing input, refuse an unknown key per the
analyzer's own field set, coerce a status to int-or-None, stay deterministic, keep
the wording neutral, pass redaction through and never emit a tool-authored verdict.
No test builds a crafted redirect, payload, origin, token or host; the inputs are
ordinary captured data (a credential-shaped value in the redaction tests only,
never echoed).
"""
import ast
import json
from pathlib import Path

import pytest

import raven.toolkit as tk
from raven.toolkit import OpContext, ToolkitError
import raven.toolkit.ops_hunt_inject4 as m

# --------------------------------------------------------------------------- fixtures

OP_IDS = (
    "analyzers.oauth_flow_review",
    "analyzers.postmessage_review",
    "analyzers.debug_endpoints_review",
    "analyzers.client_redirect_review",
    "analyzers.form_action_review",
)

_OP_ANALYZER = {
    "analyzers.oauth_flow_review": "oauth_flow",
    "analyzers.postmessage_review": "postmessage_review",
    "analyzers.debug_endpoints_review": "debug_endpoints",
    "analyzers.client_redirect_review": "client_redirect",
    "analyzers.form_action_review": "form_action",
}

_PARAM = {
    "analyzers.oauth_flow_review": "requests",
    "analyzers.postmessage_review": "documents",
    "analyzers.debug_endpoints_review": "responses",
    "analyzers.client_redirect_review": "documents",
    "analyzers.form_action_review": "documents",
}

_KEYS = {
    "analyzers.oauth_flow_review": m._OAUTH_KEYS,
    "analyzers.postmessage_review": m._POSTMESSAGE_KEYS,
    "analyzers.debug_endpoints_review": m._DEBUG_KEYS,
    "analyzers.client_redirect_review": m._CLIENT_REDIRECT_KEYS,
    "analyzers.form_action_review": m._FORM_ACTION_KEYS,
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

OAUTH_HAPPY = {"requests": [{
    "url": "https://app.example.com/authorize?response_type=code&client_id=webapp"
           "&redirect_uri=https://app.example.com/callback&scope=openid",
    "method": "GET"}]}
OAUTH_CLEAN = {"requests": [{"url": "https://app.example.com/home", "method": "GET"}]}

POSTMSG_HAPPY = {"documents": [{
    "url": "https://app.example.com/page",
    "html": "<script>window.addEventListener('message', function (e) "
            "{ render(e.data); });</script>"}]}
POSTMSG_CLEAN = {"documents": [{
    "url": "https://app.example.com/page", "html": "<a href=\"/home\">Home</a>"}]}

DEBUG_HAPPY = {"responses": [{
    "url": "https://app.example.com/actuator/health", "status": 200}]}
DEBUG_CLEAN = {"responses": [{"url": "https://app.example.com/home", "status": 200}]}

REDIRECT_HAPPY = {"documents": [{
    "url": "https://app.example.com/page",
    "html": "<meta http-equiv=\"refresh\" content=\"0; url=https://app.example.com/home\">"}]}
REDIRECT_CLEAN = {"documents": [{
    "url": "https://app.example.com/page", "html": "<a href=\"/home\">Home</a>"}]}

FORM_HAPPY = {"documents": [{
    "url": "https://app.example.com/pay",
    "html": "<form action=\"https://payments.example.net/charge\" method=\"post\"></form>"}]}
FORM_CLEAN = {"documents": [{
    "url": "https://app.example.com/page",
    "html": "<form action=\"/submit\" method=\"post\"></form>"}]}

HAPPY = {
    "analyzers.oauth_flow_review": (OAUTH_HAPPY, "oauth_flow.missing-state"),
    "analyzers.postmessage_review": (POSTMSG_HAPPY, "postmessage_review.listener-no-origin-check"),
    "analyzers.debug_endpoints_review": (DEBUG_HAPPY, "debug_endpoints.debug-path"),
    "analyzers.client_redirect_review": (REDIRECT_HAPPY, "client_redirect.meta-refresh"),
    "analyzers.form_action_review": (FORM_HAPPY, "form_action.cross-origin-action"),
}

CLEAN = {
    "analyzers.oauth_flow_review": OAUTH_CLEAN,
    "analyzers.postmessage_review": POSTMSG_CLEAN,
    "analyzers.debug_endpoints_review": DEBUG_CLEAN,
    "analyzers.client_redirect_review": REDIRECT_CLEAN,
    "analyzers.form_action_review": FORM_CLEAN,
}
CLEAN_OPS = tuple(CLEAN)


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


def test_every_operation_requires_its_json_array_param():
    for op in m.operations():
        names = {p.name: p for p in op.params}
        pname = _PARAM[op.id]
        assert pname in names
        assert names[pname].type == "json"
        assert names[pname].required is True


def test_each_operation_has_exactly_one_param():
    for op in m.operations():
        assert len(op.params) == 1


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


def test_oauth_no_pkce_is_flagged(run):
    result = ok_result(run("analyzers.oauth_flow_review", OAUTH_HAPPY))
    assert "oauth_flow.no-pkce" in kinds(result)


def test_oauth_client_secret_front_channel_is_flagged(run):
    secret = "superSecretClientValue1234567890"
    params = {"requests": [{
        "url": "https://app.example.com/authorize?response_type=code&client_id=webapp"
               "&client_secret=" + secret,
        "method": "GET"}]}
    result = ok_result(run("analyzers.oauth_flow_review", params))
    assert "oauth_flow.client-secret-in-front-channel" in kinds(result)
    assert secret not in json.dumps(result)


def test_postmessage_wildcard_send_is_flagged(run):
    params = {"documents": [{
        "url": "https://app.example.com/page",
        "html": "<script>frame.postMessage(payload, '*');</script>"}]}
    result = ok_result(run("analyzers.postmessage_review", params))
    assert "postmessage_review.wildcard-target-origin" in kinds(result)


def test_debug_actuator_env_path_is_flagged(run):
    params = {"responses": [{
        "url": "https://app.example.com/actuator/env", "status": 200}]}
    result = ok_result(run("analyzers.debug_endpoints_review", params))
    assert "debug_endpoints.debug-path" in kinds(result)


def test_client_redirect_dom_from_input_is_flagged(run):
    params = {"documents": [{
        "url": "https://app.example.com/page",
        "html": "<script>location.href = location.search;</script>"}]}
    result = ok_result(run("analyzers.client_redirect_review", params))
    assert "client_redirect.dom-redirect-from-input" in kinds(result)


def test_form_action_insecure_is_flagged(run):
    params = {"documents": [{
        "url": "https://app.example.com/login",
        "html": "<form action=\"http://app.example.com/login\" method=\"post\">"
                "<input type=\"password\" name=\"pw\"></form>"}]}
    result = ok_result(run("analyzers.form_action_review", params))
    assert "form_action.insecure-action" in kinds(result)


def test_single_request_object_is_accepted(run):
    params = {"requests": {
        "url": "https://app.example.com/authorize?response_type=code&client_id=webapp"
               "&redirect_uri=https://app.example.com/callback&scope=openid",
        "method": "GET"}}
    result = ok_result(run("analyzers.oauth_flow_review", params))
    assert result["count"] >= 1


def test_single_document_object_is_accepted(run):
    params = {"documents": {
        "url": "https://app.example.com/page",
        "html": "<form action=\"https://payments.example.net/charge\" method=\"post\"></form>"}}
    result = ok_result(run("analyzers.form_action_review", params))
    assert "form_action.cross-origin-action" in kinds(result)


# --------------------------------------------------------------------------- clean input

@pytest.mark.parametrize("op_id", CLEAN_OPS)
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


def test_oauth_rejects_html_key(run):
    # html is a document field, not an oauth_flow CapturedRequest field.
    env = run("analyzers.oauth_flow_review",
              {"requests": [{"url": "https://x.io/a", "html": "<p>"}]})
    assert env["ok"] is False
    assert env["error"]["code"] == "invalid_input"


def test_postmessage_rejects_method_key(run):
    env = run("analyzers.postmessage_review",
              {"documents": [{"url": "https://x.io/a", "method": "GET"}]})
    assert env["ok"] is False
    assert env["error"]["code"] == "invalid_input"


def test_debug_rejects_html_key(run):
    env = run("analyzers.debug_endpoints_review",
              {"responses": [{"url": "https://x.io/a", "html": "<p>"}]})
    assert env["ok"] is False
    assert env["error"]["code"] == "invalid_input"


def test_client_redirect_rejects_status_key(run):
    env = run("analyzers.client_redirect_review",
              {"documents": [{"url": "https://x.io/a", "status": 200}]})
    assert env["ok"] is False
    assert env["error"]["code"] == "invalid_input"


def test_form_action_rejects_method_key(run):
    env = run("analyzers.form_action_review",
              {"documents": [{"url": "https://x.io/a", "method": "GET"}]})
    assert env["ok"] is False
    assert env["error"]["code"] == "invalid_input"


def test_debug_accepts_headers_and_body_keys(run):
    params = {"responses": [{
        "url": "https://app.example.com/actuator/health", "status": 200,
        "headers": {"Content-Type": "application/json"}, "body": "{\"status\":\"UP\"}"}]}
    result = ok_result(run("analyzers.debug_endpoints_review", params))
    assert result["count"] >= 1


def test_oauth_accepts_headers_body_content_type_keys(run):
    params = {"requests": [{
        "url": "https://app.example.com/authorize?response_type=code&client_id=webapp"
               "&redirect_uri=https://app.example.com/callback&scope=openid",
        "method": "GET", "headers": {"Referer": "https://app.example.com/"},
        "body": "", "content_type": ""}]}
    result = ok_result(run("analyzers.oauth_flow_review", params))
    assert result["count"] >= 1


# --------------------------------------------------------------------------- status coercion

def test_debug_string_status_is_coerced_and_does_not_crash(run):
    # A non-int status is coerced to None (like ops_hunt_inject3); the op still runs.
    params = {"responses": [{
        "url": "https://app.example.com/actuator/health", "status": "200"}]}
    result = ok_result(run("analyzers.debug_endpoints_review", params))
    assert "debug_endpoints.debug-path" in kinds(result)


def test_int_or_none_helper_coerces():
    assert m._int_or_none(302) == 302
    assert m._int_or_none("302") is None
    assert m._int_or_none(None) is None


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
        m._cap_serialized(["y" * (m._INPUT_BUDGET + 10)], "requests")
    assert exc.value.code == "too_large"


def test_objects_helper_refuses_unknown_key():
    with pytest.raises(ToolkitError):
        m._objects([{"url": "https://x.io/a", "nope": 1}], "requests", m._OAUTH_KEYS)


def test_objects_helper_accepts_single_mapping():
    out = m._objects({"url": "https://x.io/a"}, "requests", m._OAUTH_KEYS)
    assert out == [{"url": "https://x.io/a"}]


def test_objects_helper_empty_is_missing_parameter():
    with pytest.raises(ToolkitError) as exc:
        m._objects([], "requests", m._OAUTH_KEYS)
    assert exc.value.code == "missing_parameter"


# --------------------------------------------------------------------------- determinism

@pytest.mark.parametrize("op_id", OP_IDS)
def test_determinism_same_input_same_output(run, op_id):
    params, _ = HAPPY[op_id]
    first = ok_result(run(op_id, params))
    second = ok_result(run(op_id, params))
    assert json.dumps(first, sort_keys=True) == json.dumps(second, sort_keys=True)


def test_debug_order_independent(run):
    a = ok_result(run("analyzers.debug_endpoints_review", {"responses": [
        {"url": "https://app.example.com/actuator/health", "status": 200},
        {"url": "https://app.example.com/metrics", "status": 200}]}))
    b = ok_result(run("analyzers.debug_endpoints_review", {"responses": [
        {"url": "https://app.example.com/metrics", "status": 200},
        {"url": "https://app.example.com/actuator/health", "status": 200}]}))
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
        "sent", "fetched", "contacted", "run", "executed", "resolved",
        "verified", "cached", "submitted", "decoded", "rendered", "triggered",
        "produced", "read", "probed"))


# --------------------------------------------------------------------------- redaction passthrough

def test_postmessage_masks_credential_in_listener_snippet(run):
    secret = "ghp_" + "aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3z"
    params = {"documents": [{
        "url": "https://app.example.com/page",
        "html": "<script>window.addEventListener('message', function (e) { var apiKey = '"
                + secret + "'; render(e.data); });</script>"}]}
    result = ok_result(run("analyzers.postmessage_review", params))
    assert secret not in json.dumps(result)


def test_debug_masks_secret_query_in_url(run):
    secret = "ghp_" + "aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3z"
    params = {"responses": [{
        "url": "https://app.example.com/actuator/env?token=" + secret, "status": 200}]}
    result = ok_result(run("analyzers.debug_endpoints_review", params))
    assert "debug_endpoints.debug-path" in kinds(result)
    assert secret not in json.dumps(result)


def test_client_redirect_masks_token_in_meta_target(run):
    secret = "ghp_" + "aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3z"
    params = {"documents": [{
        "url": "https://app.example.com/page",
        "html": "<meta http-equiv=\"refresh\" content=\"0; url=https://app.example.com/go?token="
                + secret + "\">"}]}
    result = ok_result(run("analyzers.client_redirect_review", params))
    assert "client_redirect.meta-refresh" in kinds(result)
    assert secret not in json.dumps(result)


def test_form_action_masks_token_in_action_path(run):
    secret = "tokenValueABCdef1234567890xyz"
    params = {"documents": [{
        "url": "https://app.example.com/pay",
        "html": "<form action=\"https://payments.example.net/charge/" + secret
                + "\" method=\"post\"></form>"}]}
    result = ok_result(run("analyzers.form_action_review", params))
    assert "form_action.cross-origin-action" in kinds(result)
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
