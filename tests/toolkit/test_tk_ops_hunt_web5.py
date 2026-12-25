"""Toolkit wrappers for the four round-11 browser / client review analyzers.

These tests cover ``raven.toolkit.ops_hunt_web5``: the four operations wrap the
CSTI-surface, iframe-embed, service-worker and permissions-policy analyzers. The
parent appends the module to ``BUILTIN_MODULES``; until then the module is
imported directly and its operations are registered for the duration of each
test.

Each analyzer defines its OWN input dataclass with a per-module field set, so
each wrapper builds that dataclass from its one json-array parameter
(``documents`` for the three HTML / JS maps, ``responses`` for the
permissions-policy response map). Every check treats a signal as a review
priority, never a verdict, and confirms the wrappers re-cap the json input the
registry does not cap, refuse missing input, refuse an unknown key per the
analyzer's own field set, coerce a status to int-or-None, stay deterministic,
keep the wording neutral, pass redaction through and never emit a tool-authored
verdict. No test builds a crafted payload, template, origin, frame or host; the
inputs are ordinary captured data (a credential-shaped value in the redaction
tests only, never echoed).
"""
import ast
import json
from pathlib import Path

import pytest

import raven.toolkit as tk
from raven.toolkit import OpContext, ToolkitError
import raven.toolkit.ops_hunt_web5 as m

# --------------------------------------------------------------------------- fixtures

OP_IDS = (
    "analyzers.csti_surface_review",
    "analyzers.iframe_embed_review",
    "analyzers.service_worker_review",
    "analyzers.permissions_policy_review",
)

_OP_ANALYZER = {
    "analyzers.csti_surface_review": "csti_surface",
    "analyzers.iframe_embed_review": "iframe_embed",
    "analyzers.service_worker_review": "service_worker",
    "analyzers.permissions_policy_review": "permissions_policy",
}

_PARAM = {
    "analyzers.csti_surface_review": "documents",
    "analyzers.iframe_embed_review": "documents",
    "analyzers.service_worker_review": "documents",
    "analyzers.permissions_policy_review": "responses",
}

_KEYS = {
    "analyzers.csti_surface_review": m._CSTI_KEYS,
    "analyzers.iframe_embed_review": m._IFRAME_KEYS,
    "analyzers.service_worker_review": m._SERVICE_WORKER_KEYS,
    "analyzers.permissions_policy_review": m._PERMISSIONS_POLICY_KEYS,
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
# Delimiter characters assembled from pieces so no crafted literal exists here.
_OB, _CB = "{" + "{", "}" + "}"

ANGULAR_CTX = "<html ng-app=\"shop\"><body ng-controller=\"Main\">"

CSTI_HAPPY = {"documents": [{
    "url": "https://app.example.com/p",
    "html": ANGULAR_CTX + "<p>" + _OB + " user.name " + _CB + "</p></body></html>"}]}
CSTI_CLEAN = {"documents": [{
    "url": "https://app.example.com/p", "html": "<div><p>hello</p></div>"}]}

IFRAME_HAPPY = {"documents": [{
    "url": "https://app.example.com/dashboard",
    "html": "<iframe src=\"https://widgets.partner.io/w\"></iframe>"}]}
IFRAME_CLEAN = {"documents": [{
    "url": "https://app.example.com/dashboard",
    "html": "<html><body><p>hi</p></body></html>"}]}

SW_HAPPY = {"documents": [{
    "url": "https://app.example.com/app.js",
    "html": "navigator.serviceWorker.register('/assets/js/sw.js');"}]}
SW_CLEAN = {"documents": [{
    "url": "https://app.example.com/sw.js",
    "html": "importScripts('/sw/helper.js');"}]}

PP_HAPPY = {"responses": [{
    "url": "https://app.example.com/", "status": 200,
    "headers": {"Content-Type": "text/html"}}]}
PP_CLEAN = {"responses": [{
    "url": "https://app.example.com/", "status": 200,
    "headers": {"Content-Type": "text/html", "Permissions-Policy": "camera=(self)"}}]}

HAPPY = {
    "analyzers.csti_surface_review": (CSTI_HAPPY, "csti_surface.angular-interpolation"),
    "analyzers.iframe_embed_review": (IFRAME_HAPPY, "iframe_embed.no-sandbox"),
    "analyzers.service_worker_review": (SW_HAPPY, "service_worker.registration-present"),
    "analyzers.permissions_policy_review": (PP_HAPPY, "permissions_policy.missing-policy"),
}

CLEAN = {
    "analyzers.csti_surface_review": CSTI_CLEAN,
    "analyzers.iframe_embed_review": IFRAME_CLEAN,
    "analyzers.service_worker_review": SW_CLEAN,
    "analyzers.permissions_policy_review": PP_CLEAN,
}
CLEAN_OPS = tuple(CLEAN)


# --------------------------------------------------------------------------- module shape

def test_operations_returns_four():
    assert len(m.operations()) == 4


def test_operation_ids_are_the_expected_four():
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
    assert len(m.operations()) == 4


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


def test_csti_vue_interpolation_is_flagged(run):
    params = {"documents": [{
        "url": "https://app.example.com/v",
        "html": "<div id=\"app\"><span v-if=\"ok\"></span><p>" + _OB + " user.name " + _CB
                + "</p></div>"}]}
    result = ok_result(run("analyzers.csti_surface_review", params))
    assert "csti_surface.vue-template" in kinds(result)


def test_iframe_srcdoc_script_is_flagged(run):
    params = {"documents": [{
        "url": "https://app.example.com/dashboard",
        "html": "<iframe srcdoc=\"<script>run()</script>\"></iframe>"}]}
    result = ok_result(run("analyzers.iframe_embed_review", params))
    assert "iframe_embed.srcdoc-script" in kinds(result)


def test_service_worker_broad_scope_is_flagged(run):
    params = {"documents": [{
        "url": "https://app.example.com/app.js",
        "html": "navigator.serviceWorker.register('/sw.js', {scope: '/'});"}]}
    result = ok_result(run("analyzers.service_worker_review", params))
    assert "service_worker.broad-scope" in kinds(result)


def test_service_worker_offsite_importscripts_is_flagged(run):
    params = {"documents": [{
        "url": "https://app.example.com/sw.js",
        "html": "importScripts('https://cdn.other.test/x.js');"}]}
    result = ok_result(run("analyzers.service_worker_review", params))
    assert "service_worker.offsite-importscripts" in kinds(result)


def test_permissions_policy_broad_feature_is_flagged(run):
    params = {"responses": [{
        "url": "https://app.example.com/",
        "headers": {"Content-Type": "text/html", "Permissions-Policy": "camera=*"}}]}
    result = ok_result(run("analyzers.permissions_policy_review", params))
    assert "permissions_policy.powerful-feature-broad" in kinds(result)


def test_permissions_policy_legacy_header_is_flagged(run):
    params = {"responses": [{
        "url": "https://app.example.com/",
        "headers": {"Content-Type": "text/html", "Feature-Policy": "camera 'self'"}}]}
    result = ok_result(run("analyzers.permissions_policy_review", params))
    assert "permissions_policy.legacy-feature-policy" in kinds(result)


def test_single_document_object_is_accepted(run):
    params = {"documents": {
        "url": "https://app.example.com/dashboard",
        "html": "<iframe src=\"https://widgets.partner.io/w\"></iframe>"}}
    result = ok_result(run("analyzers.iframe_embed_review", params))
    assert "iframe_embed.no-sandbox" in kinds(result)


def test_single_response_object_is_accepted(run):
    params = {"responses": {
        "url": "https://app.example.com/", "status": 200,
        "headers": {"Content-Type": "text/html"}}}
    result = ok_result(run("analyzers.permissions_policy_review", params))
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


def test_csti_rejects_status_key(run):
    # status is a response field, not a csti_surface CapturedDocument field.
    env = run("analyzers.csti_surface_review",
              {"documents": [{"url": "https://x.io/a", "status": 200}]})
    assert env["ok"] is False
    assert env["error"]["code"] == "invalid_input"


def test_iframe_rejects_status_key(run):
    env = run("analyzers.iframe_embed_review",
              {"documents": [{"url": "https://x.io/a", "status": 200}]})
    assert env["ok"] is False
    assert env["error"]["code"] == "invalid_input"


def test_service_worker_rejects_status_key(run):
    env = run("analyzers.service_worker_review",
              {"documents": [{"url": "https://x.io/a", "status": 200}]})
    assert env["ok"] is False
    assert env["error"]["code"] == "invalid_input"


def test_permissions_policy_rejects_html_key(run):
    # html is a document field, not a permissions_policy CapturedResponse field.
    env = run("analyzers.permissions_policy_review",
              {"responses": [{"url": "https://x.io/a", "html": "<p>"}]})
    assert env["ok"] is False
    assert env["error"]["code"] == "invalid_input"


def test_csti_accepts_content_type_key(run):
    params = {"documents": [{
        "url": "https://app.example.com/p",
        "html": ANGULAR_CTX + "<p>" + _OB + " user.name " + _CB + "</p></body></html>",
        "content_type": "text/html"}]}
    result = ok_result(run("analyzers.csti_surface_review", params))
    assert result["count"] >= 1


def test_permissions_policy_accepts_header_pairs(run):
    params = {"responses": [{
        "url": "https://app.example.com/", "status": 200,
        "headers": [["Content-Type", "text/html"], ["Permissions-Policy", "camera=*"]]}]}
    result = ok_result(run("analyzers.permissions_policy_review", params))
    assert "permissions_policy.powerful-feature-broad" in kinds(result)


# --------------------------------------------------------------------------- status coercion

def test_permissions_policy_string_status_is_coerced_and_does_not_crash(run):
    # A non-int status is coerced to None (like ops_hunt_inject4); the op still runs.
    params = {"responses": [{
        "url": "https://app.example.com/", "status": "200",
        "headers": {"Content-Type": "text/html"}}]}
    result = ok_result(run("analyzers.permissions_policy_review", params))
    assert "permissions_policy.missing-policy" in kinds(result)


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
        m._cap_serialized(["y" * (m._INPUT_BUDGET + 10)], "documents")
    assert exc.value.code == "too_large"


def test_objects_helper_refuses_unknown_key():
    with pytest.raises(ToolkitError):
        m._objects([{"url": "https://x.io/a", "nope": 1}], "documents", m._CSTI_KEYS)


def test_objects_helper_accepts_single_mapping():
    out = m._objects({"url": "https://x.io/a"}, "documents", m._CSTI_KEYS)
    assert out == [{"url": "https://x.io/a"}]


def test_objects_helper_empty_is_missing_parameter():
    with pytest.raises(ToolkitError) as exc:
        m._objects([], "documents", m._CSTI_KEYS)
    assert exc.value.code == "missing_parameter"


# --------------------------------------------------------------------------- determinism

@pytest.mark.parametrize("op_id", OP_IDS)
def test_determinism_same_input_same_output(run, op_id):
    params, _ = HAPPY[op_id]
    first = ok_result(run(op_id, params))
    second = ok_result(run(op_id, params))
    assert json.dumps(first, sort_keys=True) == json.dumps(second, sort_keys=True)


def test_permissions_policy_order_independent(run):
    a = ok_result(run("analyzers.permissions_policy_review", {"responses": [
        {"url": "https://a/", "headers": {"Content-Type": "text/html", "Permissions-Policy": "camera=*"}},
        {"url": "https://b/", "headers": {"Content-Type": "text/html", "Feature-Policy": "camera 'self'"}}]}))
    b = ok_result(run("analyzers.permissions_policy_review", {"responses": [
        {"url": "https://b/", "headers": {"Content-Type": "text/html", "Feature-Policy": "camera 'self'"}},
        {"url": "https://a/", "headers": {"Content-Type": "text/html", "Permissions-Policy": "camera=*"}}]}))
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
        "produced", "read", "probed", "registered"))


# --------------------------------------------------------------------------- redaction passthrough

def test_csti_masks_credential_in_binding_snippet(run):
    secret = "ghp_" + "aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3z"
    params = {"documents": [{
        "url": "https://app.example.com/p",
        "html": "<div id=\"app\"><p v-html=\"data\" data-k=\"" + secret + "\">x</p></div>"}]}
    result = ok_result(run("analyzers.csti_surface_review", params))
    assert "csti_surface.unescaped-binding" in kinds(result)
    assert secret not in json.dumps(result)


def test_iframe_masks_token_in_src(run):
    secret = "ghp_" + "aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3z"
    params = {"documents": [{
        "url": "https://app.example.com/dashboard",
        "html": "<iframe src=\"https://widgets.partner.io/w?token=" + secret + "\"></iframe>"}]}
    result = ok_result(run("analyzers.iframe_embed_review", params))
    assert "iframe_embed.no-sandbox" in kinds(result)
    assert secret not in json.dumps(result)


def test_service_worker_masks_token_in_importscripts(run):
    secret = "ghp_" + "aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3z"
    params = {"documents": [{
        "url": "https://app.example.com/sw.js",
        "html": "importScripts('https://cdn.other.test/x.js?token=" + secret + "');"}]}
    result = ok_result(run("analyzers.service_worker_review", params))
    assert "service_worker.offsite-importscripts" in kinds(result)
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
    assert len(ops) == 4
    assert len({o.id for o in ops}) == 4
    for op in ops:
        assert op.group in tk.GROUPS
