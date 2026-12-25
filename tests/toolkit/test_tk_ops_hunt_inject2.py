"""Toolkit wrappers for the seven round-8 injection / client review analyzers.

These tests cover ``raven.toolkit.ops_hunt_inject2``: the seven operations wrap the
JSONP/callback, email-injection, CRLF-injection, security.txt, content-type, URL
path-confusion and client-storage analyzers. The parent appends the module to
``BUILTIN_MODULES``; until then the module is imported directly and its operations
are registered for the duration of each test.

Each analyzer defines its OWN input dataclass with a per-module field set, so each
wrapper builds that dataclass from its one json-array parameter (``responses`` for
the response-side maps, ``requests`` for the request-side maps, ``documents`` for
security.txt, ``items`` for client storage). Every check treats a signal as a
review priority, never a verdict, and confirms the wrappers re-cap the json input
the registry does not cap, refuse missing input, refuse an unknown key per the
analyzer's own field set, coerce a status / response_status to int-or-None, stay
deterministic, keep the wording neutral, pass redaction through and never emit a
tool-authored verdict. No test builds a crafted callback name, header string,
CR/LF shape, bypass string, formula or payload; the inputs are ordinary captured
data (a credential-shaped value in the redaction test only, never echoed).
"""
import ast
import json
from pathlib import Path

import pytest

import raven.toolkit as tk
from raven.toolkit import OpContext, ToolkitError
import raven.toolkit.ops_hunt_inject2 as m

# --------------------------------------------------------------------------- fixtures

OP_IDS = (
    "analyzers.jsonp_callback_review",
    "analyzers.email_injection_review",
    "analyzers.crlf_injection_review",
    "analyzers.security_txt_review",
    "analyzers.content_type_review",
    "analyzers.path_confusion_review",
    "analyzers.client_storage_review",
)

_OP_ANALYZER = {
    "analyzers.jsonp_callback_review": "jsonp_callback",
    "analyzers.email_injection_review": "email_injection",
    "analyzers.crlf_injection_review": "crlf_injection",
    "analyzers.security_txt_review": "security_txt",
    "analyzers.content_type_review": "content_type_review",
    "analyzers.path_confusion_review": "path_confusion",
    "analyzers.client_storage_review": "client_storage",
}

_PARAM = {
    "analyzers.jsonp_callback_review": "responses",
    "analyzers.email_injection_review": "requests",
    "analyzers.crlf_injection_review": "requests",
    "analyzers.security_txt_review": "documents",
    "analyzers.content_type_review": "responses",
    "analyzers.path_confusion_review": "requests",
    "analyzers.client_storage_review": "items",
}

_KEYS = {
    "analyzers.jsonp_callback_review": m._JSONP_KEYS,
    "analyzers.email_injection_review": m._EMAIL_KEYS,
    "analyzers.crlf_injection_review": m._CRLF_KEYS,
    "analyzers.security_txt_review": m._SECURITY_TXT_KEYS,
    "analyzers.content_type_review": m._CONTENT_TYPE_KEYS,
    "analyzers.path_confusion_review": m._PATH_KEYS,
    "analyzers.client_storage_review": m._CLIENT_STORAGE_KEYS,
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

JSONP_HAPPY = {"responses": [{
    "url": "https://api.example.com/data?callback=renderWidget",
    "content_type": "application/javascript",
    "body": "renderWidget({\"items\": []});"}]}
JSONP_CLEAN = {"responses": [{
    "url": "https://api.example.com/data", "content_type": "application/json",
    "body": "{\"items\": []}"}]}

EMAIL_HAPPY = {"requests": [{
    "url": "https://app.example.com/contact?name=Jordan+Lee"
           "&email=jordan%40example.com&subject=Hello", "method": "GET"}]}
EMAIL_CLEAN = {"requests": [{
    "url": "https://app.example.com/search?q=shoes&page=2", "method": "GET"}]}

CRLF_HAPPY = {"requests": [{"url": "https://app.example.com/set?lang=en-US", "method": "GET"}]}
CRLF_CLEAN = {"requests": [{"url": "https://app.example.com/search?q=shoes", "method": "GET"}]}

SECTXT_HAPPY = {"documents": [{
    "url": "https://example.com/.well-known/security.txt",
    "body": "Contact: mailto:security@example.com\n"
            "Expires: 2030-01-01T00:00:00Z\n"
            "Policy: https://example.com/security-policy"}]}

CT_HAPPY = {"responses": [{
    "url": "https://app.example.com/page", "status": 200,
    "headers": {"Content-Type": "text/html"}}]}
CT_CLEAN = {"responses": [{
    "url": "https://api.example.com/data", "status": 200,
    "headers": {"Content-Type": "application/json; charset=utf-8",
                "X-Content-Type-Options": "nosniff"},
    "body": "{\"ok\": true}"}]}

PATH_HAPPY = {"requests": [{"url": "https://app.example.com/api/v1/userProfile", "method": "GET"}]}
PATH_CLEAN = {"requests": [{"url": "https://app.example.com/api/v1/users", "method": "GET"}]}

STORE_HAPPY = {"items": [{
    "url": "https://app.example.com", "kind": "localStorage",
    "data": {"authToken": "pending", "theme": "dark"}}]}
STORE_CLEAN = {"items": [{
    "url": "https://app.example.com", "kind": "localStorage",
    "data": {"theme": "dark", "locale": "en"}}]}

HAPPY = {
    "analyzers.jsonp_callback_review": (JSONP_HAPPY, "jsonp_callback.js-content-type-with-callback"),
    "analyzers.email_injection_review": (EMAIL_HAPPY, "email_injection.mail-field"),
    "analyzers.crlf_injection_review": (CRLF_HAPPY, "crlf_injection.header-named-sink"),
    "analyzers.security_txt_review": (SECTXT_HAPPY, "security_txt.found"),
    "analyzers.content_type_review": (CT_HAPPY, "content_type_review.missing-charset"),
    "analyzers.path_confusion_review": (PATH_HAPPY, "path_confusion.case-variant"),
    "analyzers.client_storage_review": (STORE_HAPPY, "client_storage.sensitive-key-name"),
}

# security.txt always reports at least a `found` signal on a real file, so it is
# not part of the "clean input yields nothing" set; it has its own check below.
CLEAN = {
    "analyzers.jsonp_callback_review": JSONP_CLEAN,
    "analyzers.email_injection_review": EMAIL_CLEAN,
    "analyzers.crlf_injection_review": CRLF_CLEAN,
    "analyzers.content_type_review": CT_CLEAN,
    "analyzers.path_confusion_review": PATH_CLEAN,
    "analyzers.client_storage_review": STORE_CLEAN,
}
CLEAN_OPS = tuple(CLEAN)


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


def test_jsonp_reflected_callback_is_flagged(run):
    # A JSONP response whose wrapper name matches the callback value: ordinary
    # captured data from a JSONP endpoint, not a crafted payload.
    result = ok_result(run("analyzers.jsonp_callback_review", JSONP_HAPPY))
    assert "jsonp_callback.callback-param" in kinds(result)


def test_crlf_reflection_into_header_is_flagged(run):
    params = {"requests": [{
        "url": "https://app.example.com/go?redirect=https%3A%2F%2Fapp.example.com%2Fhome",
        "method": "GET",
        "response_headers": {"Location": "https://app.example.com/home"},
        "response_status": 302}]}
    result = ok_result(run("analyzers.crlf_injection_review", params))
    assert "crlf_injection.input-reflected-in-header" in kinds(result)


def test_content_type_inline_html_is_flagged(run):
    params = {"responses": [{
        "url": "https://uploads.example.com/file", "status": 200,
        "headers": {"Content-Type": "text/plain"},
        "body": "<html><body>hi</body></html>"}]}
    result = ok_result(run("analyzers.content_type_review", params))
    assert "content_type_review.inline-user-content" in kinds(result)


def test_path_confusion_encoded_separator_is_flagged(run):
    # An encoded slash in a captured path: the researcher's own capture.
    params = {"requests": [{"url": "https://app.example.com/api%2fv1/users", "method": "GET"}]}
    result = ok_result(run("analyzers.path_confusion_review", params))
    assert "path_confusion.encoded-slash-or-dot" in kinds(result)


def test_security_txt_missing_contact_is_flagged(run):
    params = {"documents": [{
        "url": "https://example.com/.well-known/security.txt",
        "body": "Expires: 2030-01-01T00:00:00Z\nPolicy: https://example.com/p"}]}
    result = ok_result(run("analyzers.security_txt_review", params))
    assert "security_txt.missing-contact" in kinds(result)


def test_security_txt_single_object_is_accepted(run):
    # One object (not wrapped in a list) is accepted for the documents param.
    params = {"documents": {
        "url": "https://example.com/.well-known/security.txt",
        "body": "Contact: mailto:a@example.com\nExpires: 2030-01-01T00:00:00Z"}}
    result = ok_result(run("analyzers.security_txt_review", params))
    assert "security_txt.found" in kinds(result)


def test_single_object_is_accepted(run):
    # One object (not wrapped in a list) is accepted for the json array param.
    params = {"responses": {
        "url": "https://app.example.com/page", "status": 200,
        "headers": {"Content-Type": "text/html"}}}
    result = ok_result(run("analyzers.content_type_review", params))
    assert "content_type_review.missing-charset" in kinds(result)


def test_single_request_object_is_accepted(run):
    params = {"requests": {"url": "https://app.example.com/set?lang=en-US"}}
    result = ok_result(run("analyzers.crlf_injection_review", params))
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


def test_jsonp_rejects_status_key(run):
    # status is a CapturedResponse field for content_type, not for jsonp_callback.
    env = run("analyzers.jsonp_callback_review",
              {"responses": [{"url": "https://x.io/a", "status": 200}]})
    assert env["ok"] is False
    assert env["error"]["code"] == "invalid_input"


def test_content_type_rejects_method_key(run):
    # method is not a content_type_review CapturedResponse field.
    env = run("analyzers.content_type_review",
              {"responses": [{"url": "https://x.io/a", "method": "GET"}]})
    assert env["ok"] is False
    assert env["error"]["code"] == "invalid_input"


def test_security_txt_rejects_method_key(run):
    env = run("analyzers.security_txt_review",
              {"documents": [{"url": "https://x.io/a", "method": "GET"}]})
    assert env["ok"] is False
    assert env["error"]["code"] == "invalid_input"


def test_path_confusion_rejects_body_key(run):
    # path_confusion reads only the path; body is not one of its fields.
    env = run("analyzers.path_confusion_review",
              {"requests": [{"url": "https://x.io/a", "body": "x"}]})
    assert env["ok"] is False
    assert env["error"]["code"] == "invalid_input"


def test_client_storage_rejects_headers_key(run):
    env = run("analyzers.client_storage_review",
              {"items": [{"url": "https://x.io/a", "headers": {}}]})
    assert env["ok"] is False
    assert env["error"]["code"] == "invalid_input"


def test_crlf_accepts_response_headers_and_status_keys(run):
    params = {"requests": [{
        "url": "https://app.example.com/set?lang=en", "method": "GET",
        "response_headers": {"Location": "/home"}, "response_status": 302}]}
    result = ok_result(run("analyzers.crlf_injection_review", params))
    assert result["count"] >= 1


def test_security_txt_accepts_as_of_key(run):
    params = {"documents": [{
        "url": "https://example.com/.well-known/security.txt",
        "body": "Contact: mailto:a@example.com\nExpires: 2000-01-01T00:00:00Z",
        "as_of": "2026-01-01T00:00:00Z"}]}
    result = ok_result(run("analyzers.security_txt_review", params))
    assert "security_txt.expired" in kinds(result)


# --------------------------------------------------------------------------- status coercion

def test_string_status_is_coerced_and_does_not_crash(run):
    # A non-int status is coerced to None (like ops_hunt_vulns); the op still runs.
    params = {"responses": [{
        "url": "https://app.example.com/page", "status": "200",
        "headers": {"Content-Type": "text/html"}}]}
    result = ok_result(run("analyzers.content_type_review", params))
    assert "content_type_review.missing-charset" in kinds(result)


def test_string_response_status_is_coerced_and_does_not_crash(run):
    params = {"requests": [{
        "url": "https://app.example.com/set?lang=en", "method": "GET",
        "response_status": "302"}]}
    result = ok_result(run("analyzers.crlf_injection_review", params))
    assert result["count"] >= 1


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
        m._cap_serialized(["y" * (m._INPUT_BUDGET + 10)], "responses")
    assert exc.value.code == "too_large"


def test_objects_helper_refuses_unknown_key():
    with pytest.raises(ToolkitError):
        m._objects([{"url": "https://x.io/a", "nope": 1}], "responses", m._JSONP_KEYS)


def test_objects_helper_accepts_single_mapping():
    out = m._objects({"url": "https://x.io/a"}, "responses", m._JSONP_KEYS)
    assert out == [{"url": "https://x.io/a"}]


def test_objects_helper_empty_is_missing_parameter():
    with pytest.raises(ToolkitError) as exc:
        m._objects([], "responses", m._JSONP_KEYS)
    assert exc.value.code == "missing_parameter"


# --------------------------------------------------------------------------- determinism

@pytest.mark.parametrize("op_id", OP_IDS)
def test_determinism_same_input_same_output(run, op_id):
    params, _ = HAPPY[op_id]
    first = ok_result(run(op_id, params))
    second = ok_result(run(op_id, params))
    assert json.dumps(first, sort_keys=True) == json.dumps(second, sort_keys=True)


def test_content_type_order_independent(run):
    a = ok_result(run("analyzers.content_type_review",
                      {"responses": [CT_HAPPY["responses"][0],
                                     {"url": "https://x/y", "status": 200,
                                      "headers": {"Content-Type": "text/html"}}]}))
    b = ok_result(run("analyzers.content_type_review",
                      {"responses": [{"url": "https://x/y", "status": 200,
                                      "headers": {"Content-Type": "text/html"}},
                                     CT_HAPPY["responses"][0]]}))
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
        "crafted", "rendered", "resolved", "produced", "composed", "mailed",
        "split", "decoded", "read"))


# --------------------------------------------------------------------------- redaction passthrough

def test_client_storage_jwt_redacted_to_shape(run):
    # A JWT in a token-named storage key is reported as a shape, not echoed.
    jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhYmMxMjMifQ.c2lnbmF0dXJlX3ZhbHVlX2hlcmU"
    params = {"items": [{
        "url": "https://app.example.com", "kind": "localStorage",
        "data": {"authToken": jwt}}]}
    result = ok_result(run("analyzers.client_storage_review", params))
    assert "client_storage.token-in-storage" in kinds(result)
    assert jwt not in json.dumps(result)


def test_crlf_masks_sensitive_query_value(run):
    secret = "ghp_" + "aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3zAbc"
    params = {"requests": [{
        "url": "https://app.example.com/redirect?token=" + secret + "&lang=en",
        "method": "GET"}]}
    result = ok_result(run("analyzers.crlf_injection_review", params))
    assert secret not in json.dumps(result)


def test_content_type_masks_sensitive_url_value(run):
    secret = "sk_live_" + "Z9y8x7w6v5u4t3s2r1q0p9o8"
    params = {"responses": [{
        "url": "https://app.example.com/page?apikey=" + secret, "status": 200,
        "headers": {"Content-Type": "text/html"}}]}
    result = ok_result(run("analyzers.content_type_review", params))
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
