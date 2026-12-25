"""Toolkit wrapper for one round-16 review analyzer.

These tests cover ``raven.toolkit.ops_hunt_web9``: the single operation wraps the
PWA Web App Manifest (``manifest.json`` / ``.webmanifest``) posture analyzer
(:func:`raven.analyzers.webmanifest.analyze_webmanifest`). The parent appends the
module to ``BUILTIN_MODULES``; until then the module is imported directly and its
operation is registered for the duration of each test.

The analyzer takes the ``CapturedResponse(url, status, headers, body)`` shape, so
the wrapper builds that dataclass from its one json-array parameter
(``responses``). Every check treats a signal as a review priority, never a
verdict, and confirms the wrapper re-caps the json input the registry does not
cap, refuses missing input, refuses an unknown key per the analyzer's own field
set, coerces a status to int-or-None, stays deterministic and order-independent,
keeps the wording neutral and never emits a tool-authored verdict. No test builds
a crafted payload, redirect, scope or off-site URL; the inputs are ordinary
captured manifests (a credential-shaped value in the redaction test only, never
echoed).
"""
import ast
import json
from pathlib import Path

import pytest

import raven.toolkit as tk
from raven.toolkit import OpContext, ToolkitError
import raven.toolkit.ops_hunt_web9 as m

# --------------------------------------------------------------------------- fixtures

OP_ID = "analyzers.webmanifest_review"
ANALYZER = "webmanifest"
PARAM = "responses"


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


def wrap(objs):
    return {PARAM: objs}


# --------------------------------------------------------------------------- sample inputs

# A captured manifest.json whose start_url resolves to another host than the
# manifest's own origin: a review hint, not a verdict. Everything else stays on
# the manifest's own origin, so exactly one shape is flagged.
MANIFEST_OFF_ORIGIN = {"responses": [{
    "url": "https://app.example.com/manifest.json",
    "status": 200,
    "headers": {"Content-Type": "application/manifest+json"},
    "body": {
        "name": "Example App",
        "short_name": "Example",
        "display": "standalone",
        "start_url": "https://cdn.example.net/app/",
        "icons": [{"src": "/icons/192.png", "sizes": "192x192", "type": "image/png"}]}}]}

# A manifest whose every field stays on its own origin: nothing to review.
MANIFEST_CLEAN = {"responses": [{
    "url": "https://app.example.com/manifest.json",
    "status": 200,
    "headers": {"Content-Type": "application/manifest+json"},
    "body": {
        "name": "Clean App",
        "short_name": "Clean",
        "display": "standalone",
        "start_url": "/home",
        "icons": [{"src": "/icons/192.png", "sizes": "192x192", "type": "image/png"}]}}]}

HAPPY_KIND = "webmanifest.start-url-off-origin"


# --------------------------------------------------------------------------- module shape

def test_operations_returns_one():
    assert len(m.operations()) == 1


def test_operation_id_is_expected():
    assert [o.id for o in m.operations()] == [OP_ID]


def test_operation_is_in_the_analyzers_group():
    op = m.operations()[0]
    assert op.group == "analyzers"
    assert op.group in tk.GROUPS


def test_all_is_operations_only():
    assert m.__all__ == ["operations"]


def test_operation_returns_json_and_has_an_example():
    op = m.operations()[0]
    assert op.returns == "json"
    assert op.example is not None
    assert op.title and op.summary


def test_operation_requires_its_json_array_param():
    op = m.operations()[0]
    names = {p.name: p for p in op.params}
    assert PARAM in names
    assert names[PARAM].type == "json"
    assert names[PARAM].required is True


def test_operation_has_exactly_one_param():
    assert len(m.operations()[0].params) == 1


def test_example_uses_only_known_keys():
    op = m.operations()[0]
    allowed = set(m._WEBMANIFEST_KEYS)
    for obj in op.example[PARAM]:
        assert set(obj) <= allowed


# --------------------------------------------------------------------------- happy paths

def test_happy_path_yields_expected_signal(run):
    result = ok_result(run(OP_ID, MANIFEST_OFF_ORIGIN))
    assert HAPPY_KIND in kinds(result)
    assert result["count"] >= 1


def test_example_runs_and_yields_a_signal(run):
    op = m.operations()[0]
    result = ok_result(run(OP_ID, dict(op.example)))
    assert HAPPY_KIND in kinds(result)
    assert result["count"] >= 1


def test_scope_off_origin_flagged(run):
    params = {"responses": [{
        "url": "https://app.example.com/manifest.json",
        "headers": {"Content-Type": "application/manifest+json"},
        "body": {"name": "A", "start_url": "/", "scope": "https://other.example.net/app/"}}]}
    result = ok_result(run(OP_ID, params))
    assert "webmanifest.scope-off-origin" in kinds(result)


def test_scope_root_is_a_note(run):
    params = {"responses": [{
        "url": "https://app.example.com/manifest.json",
        "headers": {"Content-Type": "application/manifest+json"},
        "body": {"name": "A", "start_url": "/", "scope": "/"}}]}
    result = ok_result(run(OP_ID, params))
    assert "webmanifest.scope-broad" in kinds(result)


def test_detected_by_url_suffix_without_content_type(run):
    # A .webmanifest url marks the response as a manifest even with no manifest content type.
    params = {"responses": [{
        "url": "https://app.example.com/site.webmanifest",
        "body": {"name": "A", "start_url": "https://cdn.example.net/app/"}}]}
    result = ok_result(run(OP_ID, params))
    assert HAPPY_KIND in kinds(result)


def test_non_manifest_json_yields_no_signal(run):
    # An ordinary JSON API object that is not a manifest is out of scope.
    params = {"responses": [{
        "url": "https://app.example.com/api/user",
        "headers": {"Content-Type": "application/json"},
        "body": {"id": 7, "email": "a@example.com"}}]}
    result = ok_result(run(OP_ID, params))
    assert result["count"] == 0


def test_malformed_body_yields_no_signal_and_does_not_crash(run):
    params = {"responses": [{
        "url": "https://app.example.com/manifest.json",
        "headers": {"Content-Type": "application/manifest+json"},
        "body": "{not valid json"}]}
    result = ok_result(run(OP_ID, params))
    assert result["count"] == 0


# --------------------------------------------------------------------------- single object accepted

def test_single_response_object_is_accepted(run):
    single = {PARAM: MANIFEST_OFF_ORIGIN[PARAM][0]}
    result = ok_result(run(OP_ID, single))
    assert result["count"] >= 1


def test_body_as_json_string_is_accepted(run):
    # The analyzer parses a text body as JSON; an https page delivering it still works.
    params = {"responses": [{
        "url": "https://app.example.com/manifest.json",
        "headers": {"Content-Type": "application/manifest+json"},
        "body": json.dumps({"name": "A", "start_url": "https://cdn.example.net/app/"})}]}
    result = ok_result(run(OP_ID, params))
    assert HAPPY_KIND in kinds(result)


# --------------------------------------------------------------------------- clean input

def test_clean_input_yields_no_signals(run):
    result = ok_result(run(OP_ID, MANIFEST_CLEAN))
    assert result["count"] == 0
    assert result["signals"] == []


# --------------------------------------------------------------------------- result contract

def test_result_sets_sent_false(run):
    result = ok_result(run(OP_ID, MANIFEST_OFF_ORIGIN))
    assert result["sent"] is False


def test_result_has_summary_note_and_severity_counts(run):
    result = ok_result(run(OP_ID, MANIFEST_OFF_ORIGIN))
    assert result["summary"] and isinstance(result["summary"], str)
    assert result["note"] and isinstance(result["note"], str)
    assert isinstance(result["severity_counts"], dict)
    assert sum(result["severity_counts"].values()) == result["count"]


def test_result_names_its_analyzer(run):
    result = ok_result(run(OP_ID, MANIFEST_OFF_ORIGIN))
    assert result["analyzer"] == ANALYZER


def test_every_signal_carries_an_analyzer_and_severity(run):
    result = ok_result(run(OP_ID, MANIFEST_OFF_ORIGIN))
    for signal in result["signals"]:
        assert signal["analyzer"]
        assert signal["severity"] in ("info", "low", "medium", "high")


def test_every_signal_kind_is_namespaced_to_its_analyzer(run):
    result = ok_result(run(OP_ID, MANIFEST_OFF_ORIGIN))
    for signal in result["signals"]:
        assert signal["kind"].startswith(ANALYZER + ".")


# --------------------------------------------------------------------------- missing required param

def test_missing_required_param_is_refused(run):
    env = run(OP_ID, {})
    assert env["ok"] is False
    assert env["error"]["code"] == "missing_parameter"


def test_empty_list_is_refused(run):
    env = run(OP_ID, wrap([]))
    assert env["ok"] is False
    assert env["error"]["code"] == "missing_parameter"


# --------------------------------------------------------------------------- bad shape / unknown keys

def test_unknown_object_key_is_refused(run):
    env = run(OP_ID, wrap([{"url": "https://x.io/a", "nope": 1}]))
    assert env["ok"] is False
    assert env["error"]["code"] == "invalid_input"


def test_param_wrong_type_is_refused(run):
    env = run(OP_ID, wrap(5))
    assert env["ok"] is False


def test_item_not_object_is_refused(run):
    env = run(OP_ID, wrap(["not-an-object"]))
    assert env["ok"] is False


def test_html_key_is_refused(run):
    # html is a document field, not a CapturedResponse field for this analyzer.
    env = run(OP_ID, wrap([{"url": "https://x.io/a", "html": "<p>"}]))
    assert env["ok"] is False
    assert env["error"]["code"] == "invalid_input"


def test_body_key_is_accepted(run):
    # body is a valid CapturedResponse field; it must not be rejected as unknown.
    env = run(OP_ID, wrap([{"url": "https://x.io/a", "body": "{}"}]))
    assert env["ok"] is True


def test_header_pairs_are_accepted(run):
    # headers as a list of [name, value] pairs is accepted, like a mapping.
    env = run(OP_ID, wrap([{
        "url": "https://app.example.com/manifest.json",
        "headers": [["Content-Type", "application/manifest+json"]],
        "body": {"name": "A", "start_url": "https://cdn.example.net/app/"}}]))
    assert env["ok"] is True
    assert HAPPY_KIND in kinds(ok_result(env))


# --------------------------------------------------------------------------- status coercion

def test_string_status_is_coerced_and_does_not_crash(run):
    # A non-int status is coerced to None (like ops_hunt_web8); the op still runs.
    objs = [dict(o, status="200") for o in MANIFEST_OFF_ORIGIN[PARAM]]
    result = ok_result(run(OP_ID, wrap(objs)))
    assert HAPPY_KIND in kinds(result)


def test_int_or_none_helper_coerces():
    assert m._int_or_none(500) == 500
    assert m._int_or_none("500") is None
    assert m._int_or_none(None) is None
    assert m._int_or_none(True) is True  # bool is an int subclass, kept as-is


# --------------------------------------------------------------------------- input re-cap (json)

def test_item_count_cap(run):
    params = wrap([{"url": "https://x.io/a"}] * (m._MAX_ITEMS + 1))
    env = run(OP_ID, params)
    assert env["ok"] is False
    assert env["error"]["code"] == "too_large"


def test_serialized_size_cap(run):
    # The registry does not cap max_chars on json params, so the wrapper re-caps by size.
    big = "x" * (m._INPUT_BUDGET + 100)
    env = run(OP_ID, wrap([{"url": big}]))
    assert env["ok"] is False
    assert env["error"]["code"] == "too_large"


def test_input_recap_helper_rejects_oversized_json():
    with pytest.raises(ToolkitError) as exc:
        m._cap_serialized(["y" * (m._INPUT_BUDGET + 10)], "responses")
    assert exc.value.code == "too_large"


def test_objects_helper_refuses_unknown_key():
    with pytest.raises(ToolkitError) as exc:
        m._objects([{"url": "https://x.io/a", "nope": 1}], "responses", m._WEBMANIFEST_KEYS)
    assert exc.value.code == "invalid_input"


def test_objects_helper_accepts_single_mapping():
    out = m._objects({"url": "https://x.io/a"}, "responses", m._WEBMANIFEST_KEYS)
    assert out == [{"url": "https://x.io/a"}]


def test_objects_helper_empty_is_missing_parameter():
    with pytest.raises(ToolkitError) as exc:
        m._objects([], "responses", m._WEBMANIFEST_KEYS)
    assert exc.value.code == "missing_parameter"


# --------------------------------------------------------------------------- determinism

def test_determinism_same_input_same_output(run):
    first = ok_result(run(OP_ID, MANIFEST_OFF_ORIGIN))
    second = ok_result(run(OP_ID, MANIFEST_OFF_ORIGIN))
    assert json.dumps(first, sort_keys=True) == json.dumps(second, sort_keys=True)


def test_order_independent(run):
    off_b = {"url": "https://b.example/manifest.json",
             "headers": {"Content-Type": "application/manifest+json"},
             "body": {"name": "B", "start_url": "https://cdn.example.net/app/"}}
    clean_a = MANIFEST_CLEAN[PARAM][0]
    a = ok_result(run(OP_ID, {"responses": [clean_a, off_b]}))
    b = ok_result(run(OP_ID, {"responses": [off_b, clean_a]}))
    assert kinds(a) == kinds(b)


# --------------------------------------------------------------------------- neutral wording

def test_output_never_calls_anything_vulnerable_or_exploitable(run):
    result = ok_result(run(OP_ID, MANIFEST_OFF_ORIGIN))
    text = json.dumps(result, sort_keys=True).lower()
    assert "vulnerable" not in text
    assert "exploitable" not in text


def test_titles_stay_neutral(run):
    result = ok_result(run(OP_ID, MANIFEST_OFF_ORIGIN))
    for signal in result["signals"]:
        title = signal["title"].lower()
        assert "vulnerable" not in title
        assert "exploitable" not in title


def test_note_says_nothing_was_sent_or_run(run):
    result = ok_result(run(OP_ID, MANIFEST_OFF_ORIGIN))
    note = result["note"].lower()
    assert "no" in note
    assert any(word in note for word in (
        "sent", "fetched", "contacted", "run", "executed", "resolved",
        "verified", "cached", "submitted", "decoded", "rendered", "triggered",
        "produced", "read", "probed", "registered", "followed", "loaded",
        "parsed", "emitted", "installed", "retrieved"))


# --------------------------------------------------------------------------- redaction / no-leak passthrough

def test_captured_sensitive_header_is_not_echoed(run):
    # The analyzer reads only Content-Type from headers; a captured credential header
    # is never surfaced in the review output.
    secret = "ghp_" + "aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3z"
    params = {"responses": [{
        "url": "https://app.example.com/manifest.json",
        "headers": {"Content-Type": "application/manifest+json", "Authorization": "Bearer " + secret},
        "body": {"name": "A", "start_url": "https://cdn.example.net/app/"}}]}
    result = ok_result(run(OP_ID, params))
    assert result["count"] >= 1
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
    assert len(ops) == 1
    assert len({o.id for o in ops}) == 1
    for op in ops:
        assert op.group in tk.GROUPS
