"""Toolkit wrappers for three round-13 review analyzers.

These tests cover ``raven.toolkit.ops_hunt_web6``: the three operations wrap the
meta-refresh redirect, mixed-content and verbose-error analyzers. The parent
appends the module to ``BUILTIN_MODULES``; until then the module is imported
directly and its operations are registered for the duration of each test.

Each analyzer defines its OWN input dataclass with a per-module field set, so
each wrapper builds that dataclass from its one json-array parameter
(``documents`` for the two HTML maps, ``responses`` for the verbose-error map).
Every check treats a signal as a review priority, never a verdict, and confirms
the wrappers re-cap the json input the registry does not cap, refuse missing
input, refuse an unknown key per the analyzer's own field set, coerce a status
to int-or-None, stay deterministic, keep the wording neutral, pass redaction
through and never emit a tool-authored verdict. No test builds a crafted
payload, redirect, subresource, error or host; the inputs are ordinary captured
data (a credential-shaped value in the redaction tests only, never echoed).
"""
import ast
import json
from pathlib import Path

import pytest

import raven.toolkit as tk
from raven.toolkit import OpContext, ToolkitError
import raven.toolkit.ops_hunt_web6 as m

# --------------------------------------------------------------------------- fixtures

OP_IDS = (
    "analyzers.meta_refresh_review",
    "analyzers.mixed_content_review",
    "analyzers.error_verbosity_review",
)

_OP_ANALYZER = {
    "analyzers.meta_refresh_review": "meta_refresh",
    "analyzers.mixed_content_review": "mixed_content",
    "analyzers.error_verbosity_review": "error_verbosity",
}

_PARAM = {
    "analyzers.meta_refresh_review": "documents",
    "analyzers.mixed_content_review": "documents",
    "analyzers.error_verbosity_review": "responses",
}

_KEYS = {
    "analyzers.meta_refresh_review": m._META_REFRESH_KEYS,
    "analyzers.mixed_content_review": m._MIXED_CONTENT_KEYS,
    "analyzers.error_verbosity_review": m._ERROR_VERBOSITY_KEYS,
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

META_HAPPY = {"documents": [{
    "url": "https://app.example.com/moved",
    "html": "<meta http-equiv=\"refresh\" content=\"0;url=https://other.example.net/\">"}]}
# A same-origin relative refresh is clean (nothing to review).
META_CLEAN = {"documents": [{
    "url": "https://app.example.com/moved",
    "html": "<meta http-equiv=\"refresh\" content=\"3;url=/dashboard\">"}]}

MIXED_HAPPY = {"documents": [{
    "url": "https://app.example.com/",
    "html": "<script src=\"http://cdn.example.net/a.js\"></script>"}]}
# All subresources are https on an https page: nothing to review.
MIXED_CLEAN = {"documents": [{
    "url": "https://app.example.com/",
    "html": "<img src=\"https://img.example.net/logo.png\">"}]}

ERRV_HAPPY = {"responses": [{
    "url": "https://app.example.com/boom", "status": 500,
    "body": "Traceback (most recent call last):\n  ValueError: bad thing"}]}
ERRV_CLEAN = {"responses": [{
    "url": "https://app.example.com/ok", "status": 200,
    "headers": {"Content-Type": "text/html"},
    "body": "<html><body><p>hello</p></body></html>"}]}

HAPPY = {
    "analyzers.meta_refresh_review": (META_HAPPY, "meta_refresh.off-origin"),
    "analyzers.mixed_content_review": (MIXED_HAPPY, "mixed_content.active"),
    "analyzers.error_verbosity_review": (ERRV_HAPPY, "error_verbosity.stack-trace"),
}

CLEAN = {
    "analyzers.meta_refresh_review": META_CLEAN,
    "analyzers.mixed_content_review": MIXED_CLEAN,
    "analyzers.error_verbosity_review": ERRV_CLEAN,
}
CLEAN_OPS = tuple(CLEAN)


# --------------------------------------------------------------------------- module shape

def test_operations_returns_three():
    assert len(m.operations()) == 3


def test_operation_ids_are_the_expected_three():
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
    assert len(m.operations()) == 3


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


def test_meta_refresh_immediate_offsite_is_flagged(run):
    # A 0-second off-origin refresh earns the immediate-offsite kind too.
    result = ok_result(run("analyzers.meta_refresh_review", META_HAPPY))
    assert "meta_refresh.immediate-offsite" in kinds(result)


def test_meta_refresh_param_target_is_flagged(run):
    params = {"documents": [{
        "url": "https://app.example.com/go",
        "html": "<meta http-equiv=\"refresh\" content=\"5;url=/next?dest=home\">"}]}
    result = ok_result(run("analyzers.meta_refresh_review", params))
    assert "meta_refresh.param-target" in kinds(result)


def test_mixed_content_passive_is_flagged(run):
    params = {"documents": [{
        "url": "https://app.example.com/",
        "html": "<img src=\"http://img.example.net/logo.png\">"}]}
    result = ok_result(run("analyzers.mixed_content_review", params))
    assert "mixed_content.passive" in kinds(result)


def test_mixed_content_protocol_relative_is_flagged(run):
    params = {"documents": [{
        "url": "https://app.example.com/",
        "html": "<script src=\"//cdn.example.net/a.js\"></script>"}]}
    result = ok_result(run("analyzers.mixed_content_review", params))
    assert "mixed_content.protocol-relative" in kinds(result)


def test_mixed_content_http_document_yields_no_signal(run):
    # Only an https document can carry mixed content.
    params = {"documents": [{
        "url": "http://app.example.com/",
        "html": "<script src=\"http://cdn.example.net/a.js\"></script>"}]}
    result = ok_result(run("analyzers.mixed_content_review", params))
    assert result["count"] == 0


def test_error_verbosity_version_banner_header_is_flagged(run):
    params = {"responses": [{
        "url": "https://app.example.com/", "status": 200,
        "headers": {"Server": "nginx/1.18.0"}}]}
    result = ok_result(run("analyzers.error_verbosity_review", params))
    assert "error_verbosity.version-banner" in kinds(result)


def test_error_verbosity_database_error_is_flagged(run):
    params = {"responses": [{
        "url": "https://app.example.com/q", "status": 500,
        "body": "ORA-00933: something went wrong"}]}
    result = ok_result(run("analyzers.error_verbosity_review", params))
    assert "error_verbosity.database-error" in kinds(result)


def test_single_document_object_is_accepted(run):
    params = {"documents": {
        "url": "https://app.example.com/moved",
        "html": "<meta http-equiv=\"refresh\" content=\"0;url=https://other.example.net/\">"}}
    result = ok_result(run("analyzers.meta_refresh_review", params))
    assert "meta_refresh.off-origin" in kinds(result)


def test_single_response_object_is_accepted(run):
    params = {"responses": {
        "url": "https://app.example.com/", "status": 200,
        "headers": {"Server": "nginx/1.18.0"}}}
    result = ok_result(run("analyzers.error_verbosity_review", params))
    assert result["count"] >= 1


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


def test_meta_refresh_rejects_status_key(run):
    # status is a response field, not a meta_refresh CapturedDocument field.
    env = run("analyzers.meta_refresh_review",
              {"documents": [{"url": "https://x.io/a", "status": 200}]})
    assert env["ok"] is False
    assert env["error"]["code"] == "invalid_input"


def test_mixed_content_rejects_status_key(run):
    env = run("analyzers.mixed_content_review",
              {"documents": [{"url": "https://x.io/a", "status": 200}]})
    assert env["ok"] is False
    assert env["error"]["code"] == "invalid_input"


def test_error_verbosity_rejects_html_key(run):
    # html is a document field, not an error_verbosity CapturedResponse field.
    env = run("analyzers.error_verbosity_review",
              {"responses": [{"url": "https://x.io/a", "html": "<p>"}]})
    assert env["ok"] is False
    assert env["error"]["code"] == "invalid_input"


def test_meta_refresh_accepts_content_type_key(run):
    params = {"documents": [{
        "url": "https://app.example.com/moved",
        "html": "<meta http-equiv=\"refresh\" content=\"0;url=https://other.example.net/\">",
        "content_type": "text/html"}]}
    result = ok_result(run("analyzers.meta_refresh_review", params))
    assert result["count"] >= 1


def test_error_verbosity_accepts_header_pairs(run):
    params = {"responses": [{
        "url": "https://app.example.com/", "status": 200,
        "headers": [["Content-Type", "text/html"], ["Server", "nginx/1.18.0"]]}]}
    result = ok_result(run("analyzers.error_verbosity_review", params))
    assert "error_verbosity.version-banner" in kinds(result)


# --------------------------------------------------------------------------- status coercion

def test_error_verbosity_string_status_is_coerced_and_does_not_crash(run):
    # A non-int status is coerced to None (like ops_hunt_web5); the op still runs.
    params = {"responses": [{
        "url": "https://app.example.com/boom", "status": "500",
        "body": "Traceback (most recent call last):\n  ValueError: bad thing"}]}
    result = ok_result(run("analyzers.error_verbosity_review", params))
    assert "error_verbosity.stack-trace" in kinds(result)


def test_int_or_none_helper_coerces():
    assert m._int_or_none(500) == 500
    assert m._int_or_none("500") is None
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
        m._cap_serialized(["y" * (m._INPUT_BUDGET + 10)], "documents")
    assert exc.value.code == "too_large"


def test_objects_helper_refuses_unknown_key():
    with pytest.raises(ToolkitError):
        m._objects([{"url": "https://x.io/a", "nope": 1}], "documents", m._META_REFRESH_KEYS)


def test_objects_helper_accepts_single_mapping():
    out = m._objects({"url": "https://x.io/a"}, "documents", m._META_REFRESH_KEYS)
    assert out == [{"url": "https://x.io/a"}]


def test_objects_helper_empty_is_missing_parameter():
    with pytest.raises(ToolkitError) as exc:
        m._objects([], "documents", m._META_REFRESH_KEYS)
    assert exc.value.code == "missing_parameter"


# --------------------------------------------------------------------------- determinism

@pytest.mark.parametrize("op_id", OP_IDS)
def test_determinism_same_input_same_output(run, op_id):
    params, _ = HAPPY[op_id]
    first = ok_result(run(op_id, params))
    second = ok_result(run(op_id, params))
    assert json.dumps(first, sort_keys=True) == json.dumps(second, sort_keys=True)


def test_mixed_content_order_independent(run):
    a = ok_result(run("analyzers.mixed_content_review", {"documents": [
        {"url": "https://a.example/", "html": "<script src=\"http://cdn.example.net/a.js\"></script>"},
        {"url": "https://b.example/", "html": "<img src=\"http://img.example.net/l.png\">"}]}))
    b = ok_result(run("analyzers.mixed_content_review", {"documents": [
        {"url": "https://b.example/", "html": "<img src=\"http://img.example.net/l.png\">"},
        {"url": "https://a.example/", "html": "<script src=\"http://cdn.example.net/a.js\"></script>"}]}))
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
        "produced", "read", "probed", "registered", "followed", "loaded"))


# --------------------------------------------------------------------------- redaction passthrough

def test_meta_refresh_masks_token_in_target(run):
    secret = "ghp_" + "aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3z"
    params = {"documents": [{
        "url": "https://app.example.com/moved",
        "html": "<meta http-equiv=\"refresh\" "
                "content=\"0;url=https://other.example.net/next?token=" + secret + "\">"}]}
    result = ok_result(run("analyzers.meta_refresh_review", params))
    assert "meta_refresh.off-origin" in kinds(result)
    assert secret not in json.dumps(result)


def test_mixed_content_masks_token_in_src(run):
    secret = "ghp_" + "aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3z"
    params = {"documents": [{
        "url": "https://app.example.com/",
        "html": "<script src=\"http://cdn.example.net/a.js?token=" + secret + "\"></script>"}]}
    result = ok_result(run("analyzers.mixed_content_review", params))
    assert "mixed_content.active" in kinds(result)
    assert secret not in json.dumps(result)


def test_error_verbosity_masks_credential_in_body(run):
    secret = "ghp_" + "aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3z"
    params = {"responses": [{
        "url": "https://app.example.com/boom", "status": 500,
        "body": "Traceback (most recent call last):\n  ValueError: bad\ntoken=" + secret}]}
    result = ok_result(run("analyzers.error_verbosity_review", params))
    assert "error_verbosity.stack-trace" in kinds(result)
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
    assert len(ops) == 3
    assert len({o.id for o in ops}) == 3
    for op in ops:
        assert op.group in tk.GROUPS
