"""Toolkit wrapper for one round-18 review analyzer.

These tests cover ``raven.toolkit.ops_hunt_web11``: the single operation wraps
the deprecated browser-plugin embed review map
(:func:`raven.analyzers.legacy_plugin.analyze_legacy_plugin`). The parent appends
the module to ``BUILTIN_MODULES``; until then the module is imported directly and
its operation is registered for the duration of each test.

The analyzer takes the ``CapturedDocument(url, html, content_type)`` shape, so
the wrapper builds that dataclass from its one json-array parameter
(``documents``). Every check treats a signal as a review priority, never a
verdict, and confirms the wrapper re-caps the json input the registry does not
cap, refuses missing input, refuses an unknown key per the analyzer's own field
set, stays deterministic and order-independent, keeps the wording neutral and
never emits a tool-authored verdict. No test builds a crafted payload; the inputs
are ordinary captured HTML documents that still carry a legacy plugin embed (a
credential-shaped value in the redaction test only, never echoed).
"""
import ast
import json
from pathlib import Path

import pytest

import raven.toolkit as tk
from raven.toolkit import OpContext, ToolkitError
import raven.toolkit.ops_hunt_web11 as m

# --------------------------------------------------------------------------- fixtures

OP_ID = "analyzers.legacy_plugin_review"
ANALYZER = "legacy_plugin"
PARAM = "documents"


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

# A captured HTML page that still carries an <embed> referencing an Adobe Flash
# (.swf) movie: a legacy-surface review hint, not a verdict. The .swf reference
# is the researcher's own captured markup, not a crafted string.
DOC_FLASH = {"documents": [{
    "url": "https://app.example.com/media/player",
    "content_type": "text/html",
    "html": (
        "<!doctype html><html><body>"
        "<embed src=\"https://media.example.com/intro/player.swf\" "
        "type=\"application/x-shockwave-flash\" width=\"640\" height=\"480\">"
        "</body></html>")}]}

# A captured HTML page with an <applet> element referencing a Java archive.
DOC_JAVA = {"documents": [{
    "url": "https://app.example.com/legacy/viewer",
    "content_type": "text/html",
    "html": "<html><body><applet code=\"Viewer.class\" archive=\"viewer.jar\"></applet></body></html>"}]}

# A captured HTML page with only modern markup: nothing to review.
DOC_CLEAN = {"documents": [{
    "url": "https://app.example.com/home",
    "content_type": "text/html",
    "html": "<!doctype html><html><body><video src=\"/clip.mp4\" controls></video></body></html>"}]}

HAPPY_KIND = "legacy_plugin.flash"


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
    allowed = set(m._LEGACY_PLUGIN_KEYS)
    for obj in op.example[PARAM]:
        assert set(obj) <= allowed


# --------------------------------------------------------------------------- happy paths

def test_happy_path_yields_expected_signal(run):
    result = ok_result(run(OP_ID, DOC_FLASH))
    assert HAPPY_KIND in kinds(result)
    assert result["count"] >= 1


def test_example_runs_and_yields_a_signal(run):
    op = m.operations()[0]
    result = ok_result(run(OP_ID, dict(op.example)))
    assert HAPPY_KIND in kinds(result)
    assert result["count"] >= 1


def test_java_applet_flagged(run):
    result = ok_result(run(OP_ID, DOC_JAVA))
    assert "legacy_plugin.java-applet" in kinds(result)


def test_detected_without_content_type(run):
    # A missing content_type is treated as HTML, so the embed is still mapped.
    params = {"documents": [{
        "url": "https://app.example.com/media/player",
        "html": DOC_FLASH["documents"][0]["html"]}]}
    result = ok_result(run(OP_ID, params))
    assert HAPPY_KIND in kinds(result)


def test_non_html_document_yields_no_signal(run):
    # A saved response that is plainly not HTML is out of scope.
    params = {"documents": [{
        "url": "https://app.example.com/data.json",
        "content_type": "application/json",
        "html": DOC_FLASH["documents"][0]["html"]}]}
    result = ok_result(run(OP_ID, params))
    assert result["count"] == 0


def test_malformed_markup_yields_no_crash(run):
    params = {"documents": [{
        "url": "https://app.example.com/x",
        "content_type": "text/html",
        "html": "<object <<< type=\"application/x-shockwave-flash\""}]}
    env = run(OP_ID, params)
    assert env["ok"] is True


# --------------------------------------------------------------------------- single object / raw markup

def test_single_document_object_is_accepted(run):
    single = {PARAM: DOC_FLASH[PARAM][0]}
    result = ok_result(run(OP_ID, single))
    assert result["count"] >= 1


def test_html_only_object_is_accepted(run):
    # url and content_type are optional; html alone is a usable document.
    params = {"documents": [{"html": DOC_FLASH["documents"][0]["html"]}]}
    result = ok_result(run(OP_ID, params))
    assert HAPPY_KIND in kinds(result)


# --------------------------------------------------------------------------- clean input

def test_clean_input_yields_no_signals(run):
    result = ok_result(run(OP_ID, DOC_CLEAN))
    assert result["count"] == 0
    assert result["signals"] == []


# --------------------------------------------------------------------------- result contract

def test_result_sets_sent_false(run):
    result = ok_result(run(OP_ID, DOC_FLASH))
    assert result["sent"] is False


def test_result_has_summary_note_and_severity_counts(run):
    result = ok_result(run(OP_ID, DOC_FLASH))
    assert result["summary"] and isinstance(result["summary"], str)
    assert result["note"] and isinstance(result["note"], str)
    assert isinstance(result["severity_counts"], dict)
    assert sum(result["severity_counts"].values()) == result["count"]


def test_result_names_its_analyzer(run):
    result = ok_result(run(OP_ID, DOC_FLASH))
    assert result["analyzer"] == ANALYZER


def test_every_signal_carries_an_analyzer_and_severity(run):
    result = ok_result(run(OP_ID, DOC_FLASH))
    for signal in result["signals"]:
        assert signal["analyzer"]
        assert signal["severity"] in ("info", "low", "medium", "high")


def test_every_signal_kind_is_namespaced_to_its_analyzer(run):
    result = ok_result(run(OP_ID, DOC_FLASH))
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


def test_body_key_is_refused(run):
    # body is a CapturedResponse field, not a CapturedDocument field for this analyzer.
    env = run(OP_ID, wrap([{"url": "https://x.io/a", "body": "{}"}]))
    assert env["ok"] is False
    assert env["error"]["code"] == "invalid_input"


def test_html_key_is_accepted(run):
    # html is a valid CapturedDocument field; it must not be rejected as unknown.
    env = run(OP_ID, wrap([{"url": "https://x.io/a", "html": "<p>"}]))
    assert env["ok"] is True


def test_content_type_key_is_accepted(run):
    env = run(OP_ID, wrap([{"html": "<p>", "content_type": "text/html"}]))
    assert env["ok"] is True


# --------------------------------------------------------------------------- input re-cap (json)

def test_item_count_cap(run):
    params = wrap([{"url": "https://x.io/a"}] * (m._MAX_ITEMS + 1))
    env = run(OP_ID, params)
    assert env["ok"] is False
    assert env["error"]["code"] == "too_large"


def test_serialized_size_cap(run):
    # The registry does not cap max_chars on json params, so the wrapper re-caps by size.
    big = "x" * (m._INPUT_BUDGET + 100)
    env = run(OP_ID, wrap([{"html": big}]))
    assert env["ok"] is False
    assert env["error"]["code"] == "too_large"


def test_input_recap_helper_rejects_oversized_json():
    with pytest.raises(ToolkitError) as exc:
        m._cap_serialized(["y" * (m._INPUT_BUDGET + 10)], "documents")
    assert exc.value.code == "too_large"


def test_objects_helper_refuses_unknown_key():
    with pytest.raises(ToolkitError) as exc:
        m._objects([{"url": "https://x.io/a", "nope": 1}], "documents", m._LEGACY_PLUGIN_KEYS)
    assert exc.value.code == "invalid_input"


def test_objects_helper_accepts_single_mapping():
    out = m._objects({"url": "https://x.io/a"}, "documents", m._LEGACY_PLUGIN_KEYS)
    assert out == [{"url": "https://x.io/a"}]


def test_objects_helper_empty_is_missing_parameter():
    with pytest.raises(ToolkitError) as exc:
        m._objects([], "documents", m._LEGACY_PLUGIN_KEYS)
    assert exc.value.code == "missing_parameter"


# --------------------------------------------------------------------------- determinism

def test_determinism_same_input_same_output(run):
    first = ok_result(run(OP_ID, DOC_FLASH))
    second = ok_result(run(OP_ID, DOC_FLASH))
    assert json.dumps(first, sort_keys=True) == json.dumps(second, sort_keys=True)


def test_order_independent(run):
    flash_b = {"url": "https://b.example/player",
               "content_type": "text/html",
               "html": DOC_FLASH["documents"][0]["html"]}
    clean_a = DOC_CLEAN[PARAM][0]
    a = ok_result(run(OP_ID, {"documents": [clean_a, flash_b]}))
    b = ok_result(run(OP_ID, {"documents": [flash_b, clean_a]}))
    assert kinds(a) == kinds(b)


# --------------------------------------------------------------------------- neutral wording

def test_output_never_calls_anything_vulnerable_or_exploitable(run):
    result = ok_result(run(OP_ID, DOC_FLASH))
    text = json.dumps(result, sort_keys=True).lower()
    assert "vulnerable" not in text
    assert "exploitable" not in text


def test_titles_stay_neutral(run):
    result = ok_result(run(OP_ID, DOC_FLASH))
    for signal in result["signals"]:
        title = signal["title"].lower()
        assert "vulnerable" not in title
        assert "exploitable" not in title


def test_note_says_nothing_was_sent_or_run(run):
    result = ok_result(run(OP_ID, DOC_FLASH))
    note = result["note"].lower()
    assert "no" in note
    assert any(word in note for word in (
        "sent", "fetched", "contacted", "run", "executed", "resolved",
        "verified", "cached", "submitted", "decoded", "rendered", "triggered",
        "produced", "read", "probed", "registered", "followed", "loaded",
        "parsed", "emitted", "installed", "retrieved"))


# --------------------------------------------------------------------------- redaction / no-leak passthrough

def test_captured_credential_in_source_url_is_not_echoed(run):
    # A token-shaped value in a captured .swf source URL is masked by the analyzer
    # and never surfaced in the review output.
    secret = "aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3z"
    params = {"documents": [{
        "url": "https://app.example.com/media/player",
        "content_type": "text/html",
        "html": (
            "<embed src=\"https://media.example.com/p/player.swf?token=" + secret + "\" "
            "type=\"application/x-shockwave-flash\">")}]}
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
