"""Toolkit wrappers for the seven round-6 injection / trust review analyzers.

These tests cover ``raven.toolkit.ops_hunt_inject``: the seven operations wrap
the open-redirect, SSTI-surface, OS-command-injection, LDAP-injection,
XPath-injection, prototype-pollution and subresource-integrity analyzers. The
parent appends the module to ``BUILTIN_MODULES``; until then the module is
imported directly and its operations are registered for the duration of each
test.

Six operations take a json-array parameter named ``requests`` (each building its
own ``CapturedRequest`` with a per-module field set); the resource-integrity map
takes one named ``documents`` (building ``CapturedDocument``). Every check treats
a signal as a review priority, never a verdict, and confirms the wrappers re-cap
the json input the registry does not cap, refuse missing input, refuse an unknown
key per the analyzer's own field set, stay deterministic, keep the wording
neutral, pass redaction through and never emit a tool-authored verdict. No test
builds a crafted redirect / template / command / filter / property payload; the
inputs are ordinary captured data.
"""
import ast
import json
from pathlib import Path

import pytest

import raven.toolkit as tk
from raven.toolkit import OpContext, ToolkitError
import raven.toolkit.ops_hunt_inject as m

# --------------------------------------------------------------------------- fixtures

OP_IDS = (
    "analyzers.open_redirect_review",
    "analyzers.ssti_markers",
    "analyzers.cmd_injection_surface",
    "analyzers.ldap_injection_surface",
    "analyzers.xpath_injection_surface",
    "analyzers.prototype_pollution_review",
    "analyzers.resource_integrity_review",
)

_OP_ANALYZER = {
    "analyzers.open_redirect_review": "open_redirect",
    "analyzers.ssti_markers": "ssti_surface",
    "analyzers.cmd_injection_surface": "cmd_injection_surface",
    "analyzers.ldap_injection_surface": "ldap_injection_surface",
    "analyzers.xpath_injection_surface": "xpath_injection_surface",
    "analyzers.prototype_pollution_review": "prototype_pollution",
    "analyzers.resource_integrity_review": "resource_integrity",
}

# The json-array parameter name differs for the resource-integrity map.
_PARAM = {op_id: ("documents" if op_id == "analyzers.resource_integrity_review"
                  else "requests") for op_id in OP_IDS}

_KEYS = {
    "analyzers.open_redirect_review": m._OPEN_REDIRECT_KEYS,
    "analyzers.ssti_markers": m._SSTI_KEYS,
    "analyzers.cmd_injection_surface": m._CMD_KEYS,
    "analyzers.ldap_injection_surface": m._LDAP_KEYS,
    "analyzers.xpath_injection_surface": m._XPATH_KEYS,
    "analyzers.prototype_pollution_review": m._PROTO_KEYS,
    "analyzers.resource_integrity_review": m._RESOURCE_KEYS,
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
    """A minimal valid object for the op's json-array parameter."""
    if op_id == "analyzers.resource_integrity_review":
        return {"url": "https://x.io/", "html": "<p>x</p>"}
    return {"url": "https://x.io/a"}


def wrap(op_id, objs):
    return {_PARAM[op_id]: objs}


# --------------------------------------------------------------------------- sample inputs

OPEN_REDIRECT_PARAM = {"requests": [{"url": "https://app.example.com/login?next=/dashboard"}]}
OPEN_REDIRECT_PROTOREL = {"requests": [{"url": "https://app.example.com/go?next=//cdn.example.com/x"}]}
OPEN_REDIRECT_CLEAN = {"requests": [{"url": "https://app.example.com/home"}]}

SSTI_CTYPE = {"requests": [{"url": "https://app.example.com/render", "content_type": "application/x-tpl"}]}
SSTI_CLEAN = {"requests": [{"url": "https://app.example.com/home?name=alice", "content_type": "text/html"}]}

CMD_NAMED = {"requests": [{"url": "https://app.example.com/diagnostics?host=status.example.com"}]}
CMD_CLEAN = {"requests": [{"url": "https://app.example.com/home?name=alice"}]}

LDAP_NAMED = {"requests": [{"url": "https://directory.example.com/people?cn=Jordan+Lee"}]}
LDAP_CLEAN = {"requests": [{"url": "https://app.example.com/home?color=blue"}]}

XPATH_XML = {"requests": [{
    "url": "https://app.example.com/search", "method": "POST",
    "content_type": "application/xml", "body": "<search><name>umbrella</name></search>"}]}
XPATH_CLEAN = {"requests": [{"url": "https://app.example.com/home?color=blue"}]}

PROTO_NAMED = {"requests": [{"url": "https://app.example.com/preferences?constructor=1"}]}
PROTO_CLEAN = {"requests": [{"url": "https://app.example.com/home?color=blue"}]}

RESOURCE_SRI = {"documents": [{
    "url": "https://app.example.com/",
    "html": "<script src=\"https://cdn.example.com/app.js\"></script>"}]}
RESOURCE_CROSSORIGIN = {"documents": [{
    "url": "https://app.example.com/",
    "html": "<script src=\"https://cdn.example.com/a.js\" integrity=\"sha384-abc\"></script>"}]}
RESOURCE_CLEAN = {"documents": [{"url": "https://app.example.com/", "html": "<p>hello</p>"}]}

HAPPY = {
    "analyzers.open_redirect_review": (OPEN_REDIRECT_PARAM, "open_redirect.redirect-param"),
    "analyzers.ssti_markers": (SSTI_CTYPE, "ssti_surface.template-content-type"),
    "analyzers.cmd_injection_surface": (CMD_NAMED, "cmd_injection_surface.command-named-field"),
    "analyzers.ldap_injection_surface": (LDAP_NAMED, "ldap_injection_surface.directory-named-field"),
    "analyzers.xpath_injection_surface": (XPATH_XML, "xpath_injection_surface.xpath-named-field"),
    "analyzers.prototype_pollution_review": (PROTO_NAMED, "prototype_pollution.proto-key"),
    "analyzers.resource_integrity_review": (RESOURCE_SRI, "resource_integrity.sri-missing"),
}
CLEAN = {
    "analyzers.open_redirect_review": OPEN_REDIRECT_CLEAN,
    "analyzers.ssti_markers": SSTI_CLEAN,
    "analyzers.cmd_injection_surface": CMD_CLEAN,
    "analyzers.ldap_injection_surface": LDAP_CLEAN,
    "analyzers.xpath_injection_surface": XPATH_CLEAN,
    "analyzers.prototype_pollution_review": PROTO_CLEAN,
    "analyzers.resource_integrity_review": RESOURCE_CLEAN,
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


def test_open_redirect_protocol_relative_is_flagged(run):
    result = ok_result(run("analyzers.open_redirect_review", OPEN_REDIRECT_PROTOREL))
    assert "open_redirect.protocol-relative" in kinds(result)


def test_xpath_xml_body_yields_xml_context(run):
    result = ok_result(run("analyzers.xpath_injection_surface", XPATH_XML))
    assert "xpath_injection_surface.xml-context" in kinds(result)


def test_resource_integrity_crossorigin_without_integrity_is_flagged(run):
    result = ok_result(run("analyzers.resource_integrity_review", RESOURCE_CROSSORIGIN))
    assert "resource_integrity.sri-no-crossorigin" in kinds(result)


def test_single_object_is_accepted(run):
    # One object (not wrapped in a list) is accepted for the json array param.
    params = {"requests": {"url": "https://app.example.com/login?next=/dashboard"}}
    result = ok_result(run("analyzers.open_redirect_review", params))
    assert "open_redirect.redirect-param" in kinds(result)


def test_single_document_object_is_accepted(run):
    params = {"documents": {"url": "https://app.example.com/",
                            "html": "<script src=\"https://cdn.example.com/app.js\"></script>"}}
    result = ok_result(run("analyzers.resource_integrity_review", params))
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


def test_open_redirect_accepts_response_status_key(run):
    params = {"requests": [{
        "url": "https://app.example.com/login?next=/dashboard",
        "response_status": 302}]}
    result = ok_result(run("analyzers.open_redirect_review", params))
    assert result["count"] >= 1


def test_ssti_accepts_response_body_key(run):
    params = {"requests": [{"url": "https://app.example.com/render",
                            "content_type": "application/x-tpl",
                            "response_body": "hello world"}]}
    result = ok_result(run("analyzers.ssti_markers", params))
    assert result["count"] >= 1


def test_cmd_rejects_response_body_key(run):
    # response_body is a key for ssti, not for cmd_injection_surface.
    env = run("analyzers.cmd_injection_surface",
              {"requests": [{"url": "https://x.io/a", "response_body": "x"}]})
    assert env["ok"] is False
    assert env["error"]["code"] == "invalid_input"


def test_ssti_rejects_response_headers_key(run):
    # response_headers is a key for open_redirect, not for ssti.
    env = run("analyzers.ssti_markers",
              {"requests": [{"url": "https://x.io/a", "response_headers": {}}]})
    assert env["ok"] is False
    assert env["error"]["code"] == "invalid_input"


def test_resource_rejects_request_only_keys(run):
    # resource_integrity's CapturedDocument has no method/body field.
    env = run("analyzers.resource_integrity_review",
              {"documents": [{"url": "https://x.io/", "html": "<p>x</p>", "method": "GET"}]})
    assert env["ok"] is False
    assert env["error"]["code"] == "invalid_input"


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
        m._objects([{"url": "https://x.io/a", "nope": 1}], "requests", m._CMD_KEYS)


def test_objects_helper_accepts_single_mapping():
    out = m._objects({"url": "https://x.io/a"}, "requests", m._CMD_KEYS)
    assert out == [{"url": "https://x.io/a"}]


def test_objects_helper_empty_is_missing_parameter():
    with pytest.raises(ToolkitError) as exc:
        m._objects([], "requests", m._CMD_KEYS)
    assert exc.value.code == "missing_parameter"


# --------------------------------------------------------------------------- determinism

@pytest.mark.parametrize("op_id", OP_IDS)
def test_determinism_same_input_same_output(run, op_id):
    params, _ = HAPPY[op_id]
    first = ok_result(run(op_id, params))
    second = ok_result(run(op_id, params))
    assert json.dumps(first, sort_keys=True) == json.dumps(second, sort_keys=True)


def test_cmd_order_independent(run):
    a = ok_result(run("analyzers.cmd_injection_surface",
                      {"requests": [CMD_NAMED["requests"][0],
                                    {"url": "https://app.example.com/run?exec=ls"}]}))
    b = ok_result(run("analyzers.cmd_injection_surface",
                      {"requests": [{"url": "https://app.example.com/run?exec=ls"},
                                    CMD_NAMED["requests"][0]]}))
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
        "crafted", "rendered", "resolved", "produced"))


# --------------------------------------------------------------------------- redaction passthrough

def test_open_redirect_masks_userinfo_in_value(run):
    secret = "supersecretvalue1234567"
    params = {"requests": [{
        "url": "https://app.example.com/login?next=https://" + secret + ":pw@evil.example/"}]}
    result = ok_result(run("analyzers.open_redirect_review", params))
    assert result["count"] >= 1
    assert secret not in json.dumps(result)


@pytest.mark.parametrize("op_id", ("analyzers.open_redirect_review",
                                   "analyzers.cmd_injection_surface",
                                   "analyzers.ldap_injection_surface",
                                   "analyzers.xpath_injection_surface"))
def test_credential_shaped_value_never_appears(run, op_id):
    # A credential-shaped value in a benign-named field must not be echoed.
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
