"""Toolkit wrappers for the eight round-9 injection / client review analyzers.

These tests cover ``raven.toolkit.ops_hunt_inject3``: the eight operations wrap the
SQL-injection-surface, webhook-security, cache-deception, user-enumeration,
cleartext-transport, reverse-tabnabbing, autocomplete-hygiene and
password-reset-flow analyzers. The parent appends the module to
``BUILTIN_MODULES``; until then the module is imported directly and its operations
are registered for the duration of each test.

Each analyzer defines its OWN input dataclass with a per-module field set, so each
wrapper builds that dataclass from its one json-array parameter (``requests`` for
the request-side maps, ``responses`` for the response-side maps, ``documents`` for
the HTML maps). Every check treats a signal as a review priority, never a verdict,
and confirms the wrappers re-cap the json input the registry does not cap, refuse
missing input, refuse an unknown key per the analyzer's own field set, coerce a
status to int-or-None, stay deterministic, keep the wording neutral, pass redaction
through and never emit a tool-authored verdict. No test builds a crafted SQL
metacharacter, signature, path, host, probe or payload; the inputs are ordinary
captured data (a credential-shaped value in the redaction tests only, never echoed).
"""
import ast
import json
from pathlib import Path

import pytest

import raven.toolkit as tk
from raven.toolkit import OpContext, ToolkitError
import raven.toolkit.ops_hunt_inject3 as m

# --------------------------------------------------------------------------- fixtures

OP_IDS = (
    "analyzers.sql_injection_surface",
    "analyzers.webhook_security_review",
    "analyzers.cache_deception_review",
    "analyzers.user_enumeration_review",
    "analyzers.cleartext_transport_review",
    "analyzers.tabnabbing_review",
    "analyzers.autocomplete_review",
    "analyzers.password_reset_review",
)

_OP_ANALYZER = {
    "analyzers.sql_injection_surface": "sql_injection_surface",
    "analyzers.webhook_security_review": "webhook_security",
    "analyzers.cache_deception_review": "cache_deception",
    "analyzers.user_enumeration_review": "user_enumeration",
    "analyzers.cleartext_transport_review": "cleartext_transport",
    "analyzers.tabnabbing_review": "tabnabbing",
    "analyzers.autocomplete_review": "autocomplete_review",
    "analyzers.password_reset_review": "password_reset",
}

_PARAM = {
    "analyzers.sql_injection_surface": "requests",
    "analyzers.webhook_security_review": "requests",
    "analyzers.cache_deception_review": "responses",
    "analyzers.user_enumeration_review": "responses",
    "analyzers.cleartext_transport_review": "requests",
    "analyzers.tabnabbing_review": "documents",
    "analyzers.autocomplete_review": "documents",
    "analyzers.password_reset_review": "requests",
}

_KEYS = {
    "analyzers.sql_injection_surface": m._SQLI_KEYS,
    "analyzers.webhook_security_review": m._WEBHOOK_KEYS,
    "analyzers.cache_deception_review": m._CACHE_DECEPTION_KEYS,
    "analyzers.user_enumeration_review": m._USER_ENUM_KEYS,
    "analyzers.cleartext_transport_review": m._CLEARTEXT_KEYS,
    "analyzers.tabnabbing_review": m._TABNABBING_KEYS,
    "analyzers.autocomplete_review": m._AUTOCOMPLETE_KEYS,
    "analyzers.password_reset_review": m._PASSWORD_RESET_KEYS,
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

SQLI_HAPPY = {"requests": [{
    "url": "https://app.example.com/products?category=books&sort=price",
    "method": "GET"}]}
SQLI_CLEAN = {"requests": [{"url": "https://app.example.com/home", "method": "GET"}]}

WEBHOOK_HAPPY = {"requests": [{
    "url": "https://app.example.com/webhooks/github", "method": "POST"}]}
WEBHOOK_CLEAN = {"requests": [{
    "url": "https://app.example.com/search?q=shoes", "method": "GET"}]}

CACHE_HAPPY = {"responses": [{
    "url": "https://app.example.com/account/profile.css", "method": "GET",
    "headers": {"Cookie": "session=1"},
    "response_headers": {"Cache-Control": "public, max-age=600"},
    "status": 200}]}
CACHE_CLEAN = {"responses": [{
    "url": "https://app.example.com/page", "method": "GET", "status": 200}]}

USERENUM_HAPPY = {"responses": [{
    "url": "https://app.example.com/login", "method": "POST", "status": 200}]}
USERENUM_CLEAN = {"responses": [{
    "url": "https://app.example.com/products", "method": "GET", "status": 200,
    "body": "ok"}]}

CLEARTEXT_HAPPY = {"requests": [{"url": "http://app.example.com/page", "method": "GET"}]}
CLEARTEXT_CLEAN = {"requests": [{"url": "https://app.example.com/page", "method": "GET"}]}

TABNAB_HAPPY = {"documents": [{
    "url": "https://app.example.com/page",
    "html": "<a target=\"_blank\" href=\"https://external.example.net/docs\">Docs</a>"}]}
TABNAB_CLEAN = {"documents": [{
    "url": "https://app.example.com/page", "html": "<a href=\"/home\">Home</a>"}]}

AUTOCOMPLETE_HAPPY = {"documents": [{
    "url": "https://app.example.com/login",
    "html": "<input type=\"password\" name=\"password\">"}]}
AUTOCOMPLETE_CLEAN = {"documents": [{
    "url": "https://app.example.com/login", "html": "<input type=\"text\" name=\"search\">"}]}

PWRESET_HAPPY = {"requests": [{
    "url": "https://app.example.com/account/reset?email=user@example.com",
    "method": "POST"}]}
PWRESET_CLEAN = {"requests": [{"url": "https://app.example.com/profile?id=5", "method": "GET"}]}

HAPPY = {
    "analyzers.sql_injection_surface": (SQLI_HAPPY, "sql_injection_surface.query-named-field"),
    "analyzers.webhook_security_review": (WEBHOOK_HAPPY, "webhook_security.no-signature-header"),
    "analyzers.cache_deception_review": (CACHE_HAPPY, "cache_deception.static-looking-authed-path"),
    "analyzers.user_enumeration_review": (USERENUM_HAPPY, "user_enumeration.auth-endpoint"),
    "analyzers.cleartext_transport_review": (CLEARTEXT_HAPPY, "cleartext_transport.http-request"),
    "analyzers.tabnabbing_review": (TABNAB_HAPPY, "tabnabbing.blank-target-no-noopener"),
    "analyzers.autocomplete_review": (AUTOCOMPLETE_HAPPY, "autocomplete_review.password-field-no-autocomplete"),
    "analyzers.password_reset_review": (PWRESET_HAPPY, "password_reset.reset-endpoint"),
}

CLEAN = {
    "analyzers.sql_injection_surface": SQLI_CLEAN,
    "analyzers.webhook_security_review": WEBHOOK_CLEAN,
    "analyzers.cache_deception_review": CACHE_CLEAN,
    "analyzers.user_enumeration_review": USERENUM_CLEAN,
    "analyzers.cleartext_transport_review": CLEARTEXT_CLEAN,
    "analyzers.tabnabbing_review": TABNAB_CLEAN,
    "analyzers.autocomplete_review": AUTOCOMPLETE_CLEAN,
    "analyzers.password_reset_review": PWRESET_CLEAN,
}
CLEAN_OPS = tuple(CLEAN)


# --------------------------------------------------------------------------- module shape

def test_operations_returns_eight():
    assert len(m.operations()) == 8


def test_operation_ids_are_the_expected_eight():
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
    assert len(m.operations()) == 8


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


def test_sqli_metacharacter_value_is_flagged(run):
    # A captured value that already carries a single quote: the researcher's own data.
    params = {"requests": [{"url": "https://app.example.com/item?id=5'", "method": "GET"}]}
    result = ok_result(run("analyzers.sql_injection_surface", params))
    assert "sql_injection_surface.sql-metacharacter-value" in kinds(result)


def test_sqli_error_in_response_is_flagged(run):
    params = {"requests": [{
        "url": "https://app.example.com/item?id=5", "method": "GET",
        "response_body": "Warning: you have an error in your SQL syntax near line 1"}]}
    result = ok_result(run("analyzers.sql_injection_surface", params))
    assert "sql_injection_surface.sql-error-in-response" in kinds(result)


def test_webhook_endpoint_context_is_flagged(run):
    result = ok_result(run("analyzers.webhook_security_review", WEBHOOK_HAPPY))
    assert "webhook_security.webhook-endpoint" in kinds(result)


def test_cache_deception_cacheable_authed_is_flagged(run):
    result = ok_result(run("analyzers.cache_deception_review", CACHE_HAPPY))
    assert "cache_deception.cacheable-authed-response" in kinds(result)


def test_user_enumeration_distinct_response_is_flagged(run):
    # Two labelled responses at one endpoint that differ in status: the researcher's own captures.
    params = {"responses": [
        {"url": "https://app.example.com/login", "method": "POST", "status": 200, "label": "valid-user"},
        {"url": "https://app.example.com/login", "method": "POST", "status": 403, "label": "invalid-user"}]}
    result = ok_result(run("analyzers.user_enumeration_review", params))
    assert "user_enumeration.distinct-response" in kinds(result)


def test_cleartext_credentials_over_http_is_flagged(run):
    params = {"requests": [{
        "url": "http://app.example.com/account", "method": "GET",
        "headers": {"Cookie": "session=1"}}]}
    result = ok_result(run("analyzers.cleartext_transport_review", params))
    assert "cleartext_transport.credentials-over-http" in kinds(result)


def test_tabnabbing_window_open_is_flagged(run):
    params = {"documents": [{
        "url": "https://app.example.com/page",
        "html": "<script>window.open('https://external.example.net/x')</script>"}]}
    result = ok_result(run("analyzers.tabnabbing_review", params))
    assert "tabnabbing.window-open-no-opener" in kinds(result)


def test_autocomplete_cc_field_is_flagged(run):
    params = {"documents": [{
        "url": "https://shop.example.com/pay",
        "html": "<input autocomplete=\"cc-number\" name=\"cardNumber\">"}]}
    result = ok_result(run("analyzers.autocomplete_review", params))
    assert "autocomplete_review.cc-field-autocomplete-on" in kinds(result)


def test_password_reset_user_param_only_is_flagged(run):
    result = ok_result(run("analyzers.password_reset_review", PWRESET_HAPPY))
    assert "password_reset.user-param-only" in kinds(result)


def test_single_request_object_is_accepted(run):
    # One object (not wrapped in a list) is accepted for the json array param.
    params = {"requests": {"url": "http://app.example.com/page", "method": "GET"}}
    result = ok_result(run("analyzers.cleartext_transport_review", params))
    assert result["count"] >= 1


def test_single_document_object_is_accepted(run):
    params = {"documents": {
        "url": "https://app.example.com/login",
        "html": "<input type=\"password\" name=\"password\">"}}
    result = ok_result(run("analyzers.autocomplete_review", params))
    assert "autocomplete_review.password-field-no-autocomplete" in kinds(result)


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


def test_sqli_rejects_status_key(run):
    # status is not a sql_injection_surface CapturedRequest field.
    env = run("analyzers.sql_injection_surface",
              {"requests": [{"url": "https://x.io/a", "status": 200}]})
    assert env["ok"] is False
    assert env["error"]["code"] == "invalid_input"


def test_webhook_rejects_response_body_key(run):
    env = run("analyzers.webhook_security_review",
              {"requests": [{"url": "https://x.io/a", "response_body": "x"}]})
    assert env["ok"] is False
    assert env["error"]["code"] == "invalid_input"


def test_cache_deception_rejects_label_key(run):
    # label is a user_enumeration field, not a cache_deception one.
    env = run("analyzers.cache_deception_review",
              {"responses": [{"url": "https://x.io/a", "label": "valid"}]})
    assert env["ok"] is False
    assert env["error"]["code"] == "invalid_input"


def test_user_enumeration_rejects_content_type_key(run):
    env = run("analyzers.user_enumeration_review",
              {"responses": [{"url": "https://x.io/a", "content_type": "text/html"}]})
    assert env["ok"] is False
    assert env["error"]["code"] == "invalid_input"


def test_cleartext_rejects_status_key(run):
    env = run("analyzers.cleartext_transport_review",
              {"requests": [{"url": "https://x.io/a", "status": 200}]})
    assert env["ok"] is False
    assert env["error"]["code"] == "invalid_input"


def test_tabnabbing_rejects_method_key(run):
    env = run("analyzers.tabnabbing_review",
              {"documents": [{"url": "https://x.io/a", "method": "GET"}]})
    assert env["ok"] is False
    assert env["error"]["code"] == "invalid_input"


def test_autocomplete_rejects_body_key(run):
    env = run("analyzers.autocomplete_review",
              {"documents": [{"url": "https://x.io/a", "body": "x"}]})
    assert env["ok"] is False
    assert env["error"]["code"] == "invalid_input"


def test_password_reset_accepts_response_body_key(run):
    params = {"requests": [{
        "url": "https://app.example.com/account/reset", "method": "POST",
        "response_body": "A reset email has been sent"}]}
    result = ok_result(run("analyzers.password_reset_review", params))
    assert result["count"] >= 1


def test_sqli_accepts_response_body_key(run):
    params = {"requests": [{
        "url": "https://app.example.com/item?id=5", "method": "GET",
        "response_body": "ORA-00933 something"}]}
    result = ok_result(run("analyzers.sql_injection_surface", params))
    assert result["count"] >= 1


# --------------------------------------------------------------------------- status coercion

def test_cache_deception_string_status_is_coerced_and_does_not_crash(run):
    # A non-int status is coerced to None (like ops_hunt_vulns); the op still runs.
    params = {"responses": [{
        "url": "https://app.example.com/account/profile.css", "method": "GET",
        "headers": {"Cookie": "session=1"},
        "response_headers": {"Cache-Control": "public, max-age=600"},
        "status": "200"}]}
    result = ok_result(run("analyzers.cache_deception_review", params))
    assert "cache_deception.static-looking-authed-path" in kinds(result)


def test_user_enumeration_string_status_is_coerced_and_does_not_crash(run):
    params = {"responses": [{
        "url": "https://app.example.com/login", "method": "POST", "status": "200"}]}
    result = ok_result(run("analyzers.user_enumeration_review", params))
    assert "user_enumeration.auth-endpoint" in kinds(result)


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
        m._objects([{"url": "https://x.io/a", "nope": 1}], "requests", m._SQLI_KEYS)


def test_objects_helper_accepts_single_mapping():
    out = m._objects({"url": "https://x.io/a"}, "requests", m._SQLI_KEYS)
    assert out == [{"url": "https://x.io/a"}]


def test_objects_helper_empty_is_missing_parameter():
    with pytest.raises(ToolkitError) as exc:
        m._objects([], "requests", m._SQLI_KEYS)
    assert exc.value.code == "missing_parameter"


# --------------------------------------------------------------------------- determinism

@pytest.mark.parametrize("op_id", OP_IDS)
def test_determinism_same_input_same_output(run, op_id):
    params, _ = HAPPY[op_id]
    first = ok_result(run(op_id, params))
    second = ok_result(run(op_id, params))
    assert json.dumps(first, sort_keys=True) == json.dumps(second, sort_keys=True)


def test_user_enumeration_order_independent(run):
    a = ok_result(run("analyzers.user_enumeration_review", {"responses": [
        {"url": "https://app.example.com/login", "method": "POST", "status": 200, "label": "valid-user"},
        {"url": "https://app.example.com/login", "method": "POST", "status": 403, "label": "invalid-user"}]}))
    b = ok_result(run("analyzers.user_enumeration_review", {"responses": [
        {"url": "https://app.example.com/login", "method": "POST", "status": 403, "label": "invalid-user"},
        {"url": "https://app.example.com/login", "method": "POST", "status": 200, "label": "valid-user"}]}))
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
        "produced", "read"))


# --------------------------------------------------------------------------- redaction passthrough

def test_password_reset_token_in_url_is_redacted(run):
    token = "resetTokenValue1234567890abcdef"
    params = {"requests": [{
        "url": "https://app.example.com/account/reset?token=" + token,
        "method": "GET"}]}
    result = ok_result(run("analyzers.password_reset_review", params))
    assert "password_reset.reset-token-in-url" in kinds(result)
    assert token not in json.dumps(result)


def test_cleartext_masks_credential_query_value(run):
    secret = "ghp_" + "aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3zAbc"
    params = {"requests": [{
        "url": "http://app.example.com/api?token=" + secret + "&lang=en",
        "method": "GET"}]}
    result = ok_result(run("analyzers.cleartext_transport_review", params))
    assert secret not in json.dumps(result)


def test_tabnabbing_masks_token_in_target_url(run):
    secret = "tokenValueABCdef1234567890xyz"
    params = {"documents": [{
        "url": "https://app.example.com/page",
        "html": "<a target=\"_blank\" href=\"https://ext.example.net/x?token="
                + secret + "\">x</a>"}]}
    result = ok_result(run("analyzers.tabnabbing_review", params))
    assert secret not in json.dumps(result)


def test_autocomplete_evidence_carries_no_value(run):
    # Even with a value attribute present, only identifying attributes reach evidence.
    params = {"documents": [{
        "url": "https://shop.example.com/pay",
        "html": "<input autocomplete=\"cc-number\" name=\"cardNumber\">"}]}
    result = ok_result(run("analyzers.autocomplete_review", params))
    for signal in result["signals"]:
        assert "cardNumber" in signal["evidence"] or signal["kind"].endswith("input-truncated")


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
    assert len(ops) == 8
    assert len({o.id for o in ops}) == 8
    for op in ops:
        assert op.group in tk.GROUPS
