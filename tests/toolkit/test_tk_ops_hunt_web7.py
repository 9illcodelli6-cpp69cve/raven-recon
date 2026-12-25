"""Toolkit wrappers for two round-14 review analyzers.

These tests cover ``raven.toolkit.ops_hunt_web7``: the two operations wrap the
HSTS header-posture analyzer and the WebAuthn / FIDO2 credential-options
analyzer. The parent appends the module to ``BUILTIN_MODULES``; until then the
module is imported directly and its operations are registered for the duration
of each test.

Both round-14 analyzers take the same ``CapturedResponse(url, status, headers,
body)`` shape, so each wrapper builds that dataclass from its one json-array
parameter (``responses`` for both). Every check treats a signal as a review
priority, never a verdict, and confirms the wrappers re-cap the json input the
registry does not cap, refuse missing input, refuse an unknown key per the
analyzer's own field set, coerce a status to int-or-None, stay deterministic,
keep the wording neutral, pass redaction through (the WebAuthn challenge is
redacted to a byte length) and never emit a tool-authored verdict. No test
builds a crafted payload, header, directive or challenge; the inputs are
ordinary captured data (a credential-shaped value in the redaction tests only,
never echoed).
"""
import ast
import json
from pathlib import Path

import pytest

import raven.toolkit as tk
from raven.toolkit import OpContext, ToolkitError
import raven.toolkit.ops_hunt_web7 as m

# --------------------------------------------------------------------------- fixtures

OP_IDS = (
    "analyzers.hsts_review",
    "analyzers.webauthn_review",
)

_OP_ANALYZER = {
    "analyzers.hsts_review": "hsts",
    "analyzers.webauthn_review": "webauthn",
}

_PARAM = {
    "analyzers.hsts_review": "responses",
    "analyzers.webauthn_review": "responses",
}

_KEYS = {
    "analyzers.hsts_review": m._HSTS_KEYS,
    "analyzers.webauthn_review": m._WEBAUTHN_KEYS,
}

# A benign, high-entropy captured challenge: 32 varied bytes as a list of ints
# (one valid captured representation). Redacted by the analyzer to a byte length.
GOOD_CHALLENGE = [1, 255, 16, 200, 33, 180, 7, 99, 240, 12, 170, 55, 88, 3, 219,
                  140, 61, 202, 19, 77, 250, 44, 130, 8, 166, 211, 29, 95, 248,
                  6, 122, 193]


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
    """A minimal valid object for the op's json-array parameter (url is a key for both)."""
    return {"url": "https://x.io/a"}


def wrap(op_id, objs):
    return {_PARAM[op_id]: objs}


# --------------------------------------------------------------------------- sample inputs

# An https response with no Strict-Transport-Security header at all.
HSTS_HAPPY = {"responses": [{
    "url": "https://app.example.com/",
    "status": 200,
    "headers": {"Content-Type": "text/html"}}]}
# A strong, active HSTS policy: nothing to review.
HSTS_CLEAN = {"responses": [{
    "url": "https://app.example.com/",
    "status": 200,
    "headers": {"Strict-Transport-Security": "max-age=31536000; includeSubDomains; preload"}}]}

# A captured WebAuthn registration-options body with userVerification discouraged.
WEBAUTHN_HAPPY = {"responses": [{
    "url": "https://app.example.com/webauthn/register",
    "status": 200,
    "body": {
        "challenge": GOOD_CHALLENGE,
        "rp": {"id": "app.example.com", "name": "Example"},
        "pubKeyCredParams": [{"type": "public-key", "alg": -7}],
        "authenticatorSelection": {"userVerification": "discouraged"}}}]}
# A well-formed options object with sound posture: nothing to review.
WEBAUTHN_CLEAN = {"responses": [{
    "url": "https://app.example.com/webauthn/register",
    "status": 200,
    "body": {
        "challenge": GOOD_CHALLENGE,
        "rp": {"id": "app.example.com", "name": "Example"},
        "pubKeyCredParams": [{"type": "public-key", "alg": -7}],
        "timeout": 60000,
        "attestation": "direct",
        "authenticatorSelection": {
            "userVerification": "required",
            "residentKey": "required",
            "requireResidentKey": True}}}]}

HAPPY = {
    "analyzers.hsts_review": (HSTS_HAPPY, "hsts.missing"),
    "analyzers.webauthn_review": (WEBAUTHN_HAPPY, "webauthn.user-verification-discouraged"),
}

CLEAN = {
    "analyzers.hsts_review": HSTS_CLEAN,
    "analyzers.webauthn_review": WEBAUTHN_CLEAN,
}
CLEAN_OPS = tuple(CLEAN)


# --------------------------------------------------------------------------- module shape

def test_operations_returns_two():
    assert len(m.operations()) == 2


def test_operation_ids_are_the_expected_two():
    assert sorted(o.id for o in m.operations()) == sorted(OP_IDS)


def test_operation_ids_are_distinct():
    ids = [o.id for o in m.operations()]
    assert len(ids) == len(set(ids))


def test_every_operation_is_in_the_analyzers_group():
    assert all(o.group == "analyzers" for o in m.operations())
    assert all(o.group in tk.GROUPS for o in m.operations())


def test_all_is_operations_only():
    assert m.__all__ == ["operations"]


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


def test_hsts_max_age_zero_is_flagged(run):
    params = {"responses": [{
        "url": "https://app.example.com/",
        "status": 200,
        "headers": {"Strict-Transport-Security": "max-age=0"}}]}
    result = ok_result(run("analyzers.hsts_review", params))
    assert "hsts.max-age-zero" in kinds(result)


def test_hsts_http_response_yields_no_signal(run):
    # HSTS has meaning only on https; an http response is out of scope here.
    params = {"responses": [{
        "url": "http://app.example.com/",
        "status": 200,
        "headers": {"Content-Type": "text/html"}}]}
    result = ok_result(run("analyzers.hsts_review", params))
    assert result["count"] == 0


def test_hsts_short_max_age_is_flagged(run):
    params = {"responses": [{
        "url": "https://app.example.com/",
        "status": 200,
        "headers": {"Strict-Transport-Security": "max-age=600; includeSubDomains; preload"}}]}
    result = ok_result(run("analyzers.hsts_review", params))
    assert "hsts.short-max-age" in kinds(result)


def test_webauthn_rpid_broad_is_flagged(run):
    # rp.id is a parent domain of the response origin host.
    params = {"responses": [{
        "url": "https://app.example.com/webauthn/register",
        "status": 200,
        "body": {
            "challenge": GOOD_CHALLENGE,
            "rp": {"id": "example.com"},
            "pubKeyCredParams": [{"type": "public-key", "alg": -7}]}}]}
    result = ok_result(run("analyzers.webauthn_review", params))
    assert "webauthn.rpid-broad" in kinds(result)


def test_webauthn_challenge_short_is_flagged(run):
    # A challenge decoding to fewer than the recommended minimum bytes.
    params = {"responses": [{
        "url": "https://app.example.com/webauthn/register",
        "status": 200,
        "body": {
            "challenge": [1, 2, 3, 4],
            "rpId": "app.example.com",
            "allowCredentials": []}}]}
    result = ok_result(run("analyzers.webauthn_review", params))
    assert "webauthn.challenge-short" in kinds(result)


def test_webauthn_non_webauthn_body_yields_no_signal(run):
    # A body that is not a WebAuthn options object produces nothing.
    params = {"responses": [{
        "url": "https://app.example.com/api",
        "status": 200,
        "body": {"hello": "world"}}]}
    result = ok_result(run("analyzers.webauthn_review", params))
    assert result["count"] == 0


def test_single_response_object_is_accepted_hsts(run):
    params = {"responses": {
        "url": "https://app.example.com/",
        "status": 200,
        "headers": {"Content-Type": "text/html"}}}
    result = ok_result(run("analyzers.hsts_review", params))
    assert "hsts.missing" in kinds(result)


def test_single_response_object_is_accepted_webauthn(run):
    params = {"responses": WEBAUTHN_HAPPY["responses"][0]}
    result = ok_result(run("analyzers.webauthn_review", params))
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


@pytest.mark.parametrize("op_id", OP_IDS)
def test_html_key_is_refused(run, op_id):
    # html is a document field, not a response CapturedResponse field for either op.
    env = run(op_id, wrap(op_id, [{"url": "https://x.io/a", "html": "<p>"}]))
    assert env["ok"] is False
    assert env["error"]["code"] == "invalid_input"


def test_hsts_accepts_body_key(run):
    # body is a valid (unused) CapturedResponse field; it must not be rejected.
    params = {"responses": [{
        "url": "https://app.example.com/",
        "status": 200,
        "headers": {"Content-Type": "text/html"},
        "body": "<html></html>"}]}
    result = ok_result(run("analyzers.hsts_review", params))
    assert "hsts.missing" in kinds(result)


def test_hsts_accepts_header_pairs(run):
    params = {"responses": [{
        "url": "https://app.example.com/",
        "status": 200,
        "headers": [["Content-Type", "text/html"],
                    ["Strict-Transport-Security", "max-age=0"]]}]}
    result = ok_result(run("analyzers.hsts_review", params))
    assert "hsts.max-age-zero" in kinds(result)


# --------------------------------------------------------------------------- status coercion

def test_hsts_string_status_is_coerced_and_does_not_crash(run):
    # A non-int status is coerced to None (like ops_hunt_web6); the op still runs.
    params = {"responses": [{
        "url": "https://app.example.com/",
        "status": "200",
        "headers": {"Content-Type": "text/html"}}]}
    result = ok_result(run("analyzers.hsts_review", params))
    assert "hsts.missing" in kinds(result)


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
        m._cap_serialized(["y" * (m._INPUT_BUDGET + 10)], "responses")
    assert exc.value.code == "too_large"


def test_objects_helper_refuses_unknown_key():
    with pytest.raises(ToolkitError):
        m._objects([{"url": "https://x.io/a", "nope": 1}], "responses", m._HSTS_KEYS)


def test_objects_helper_accepts_single_mapping():
    out = m._objects({"url": "https://x.io/a"}, "responses", m._HSTS_KEYS)
    assert out == [{"url": "https://x.io/a"}]


def test_objects_helper_empty_is_missing_parameter():
    with pytest.raises(ToolkitError) as exc:
        m._objects([], "responses", m._HSTS_KEYS)
    assert exc.value.code == "missing_parameter"


# --------------------------------------------------------------------------- determinism

@pytest.mark.parametrize("op_id", OP_IDS)
def test_determinism_same_input_same_output(run, op_id):
    params, _ = HAPPY[op_id]
    first = ok_result(run(op_id, params))
    second = ok_result(run(op_id, params))
    assert json.dumps(first, sort_keys=True) == json.dumps(second, sort_keys=True)


def test_hsts_order_independent(run):
    a = ok_result(run("analyzers.hsts_review", {"responses": [
        {"url": "https://a.example/", "status": 200, "headers": {"Content-Type": "text/html"}},
        {"url": "https://b.example/", "status": 200,
         "headers": {"Strict-Transport-Security": "max-age=0"}}]}))
    b = ok_result(run("analyzers.hsts_review", {"responses": [
        {"url": "https://b.example/", "status": 200,
         "headers": {"Strict-Transport-Security": "max-age=0"}},
        {"url": "https://a.example/", "status": 200, "headers": {"Content-Type": "text/html"}}]}))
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
        "produced", "read", "probed", "registered", "followed", "loaded", "parsed"))


# --------------------------------------------------------------------------- redaction passthrough

def test_hsts_masks_token_in_header(run):
    # A malformed/junk STS header could echo a secret; the wrapped analyzer masks it.
    secret = "ghp_" + "aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3z"
    params = {"responses": [{
        "url": "https://app.example.com/",
        "status": 200,
        "headers": {"Strict-Transport-Security": "max-age=31536000; token=" + secret}}]}
    result = ok_result(run("analyzers.hsts_review", params))
    assert result["count"] >= 1
    assert secret not in json.dumps(result)


def test_webauthn_redacts_challenge_value(run):
    # The challenge value is never echoed; only its decoded byte length is reported.
    secret = "ZZZchallengeSECRETvalueZZZ"
    params = {"responses": [{
        "url": "https://app.example.com/webauthn/register",
        "status": 200,
        "body": {
            "challenge": secret,
            "rp": {"id": "app.example.com"},
            "pubKeyCredParams": [{"type": "public-key", "alg": -7}],
            "authenticatorSelection": {"userVerification": "discouraged"}}}]}
    result = ok_result(run("analyzers.webauthn_review", params))
    assert "webauthn.user-verification-discouraged" in kinds(result)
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
    assert len(ops) == 2
    assert len({o.id for o in ops}) == 2
    for op in ops:
        assert op.group in tk.GROUPS
