"""Toolkit wrappers for four round-12 review analyzers.

These tests cover ``raven.toolkit.ops_hunt_inject5``: the four operations wrap the
one-time-code / 2FA review, HTTP-parameter-pollution, sensitive-HTML-comment and
application / terminal log-forging analyzers. The parent appends the module to
``BUILTIN_MODULES``; until then the module is imported directly and its
operations are registered for the duration of each test.

Each analyzer defines its OWN input dataclass with a per-module field set, so
each wrapper builds that dataclass from its one json-array parameter
(``responses`` for the OTP review, ``requests`` for the parameter-pollution and
log-forging maps, ``documents`` for the HTML-comment map). Every check treats a
signal as a review priority, never a verdict, and confirms the wrappers re-cap
the json input the registry does not cap, refuse missing input, refuse an unknown
key per the analyzer's own field set, coerce a status to int-or-None, stay
deterministic, keep the wording neutral, pass redaction through and never emit a
tool-authored verdict. No test builds a crafted attack payload: inputs are
ordinary captured data, control characters are assembled from ``chr()`` pieces and
any suspicious substring is assembled from pieces, and credential-shaped values
appear only in the redaction tests, never echoed back.
"""
import ast
import json
from pathlib import Path

import pytest

import raven.toolkit as tk
from raven.toolkit import OpContext, ToolkitError
import raven.toolkit.ops_hunt_inject5 as m

# --------------------------------------------------------------------------- fixtures

OP_IDS = (
    "analyzers.otp_review",
    "analyzers.param_pollution_review",
    "analyzers.html_comments_review",
    "analyzers.log_injection_review",
)

_OP_ANALYZER = {
    "analyzers.otp_review": "otp_review",
    "analyzers.param_pollution_review": "param_pollution",
    "analyzers.html_comments_review": "html_comments",
    "analyzers.log_injection_review": "log_injection",
}

_PARAM = {
    "analyzers.otp_review": "responses",
    "analyzers.param_pollution_review": "requests",
    "analyzers.html_comments_review": "documents",
    "analyzers.log_injection_review": "requests",
}

_KEYS = {
    "analyzers.otp_review": m._OTP_KEYS,
    "analyzers.param_pollution_review": m._PARAM_POLLUTION_KEYS,
    "analyzers.html_comments_review": m._HTML_COMMENTS_KEYS,
    "analyzers.log_injection_review": m._LOG_INJECTION_KEYS,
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
# Control characters assembled from pieces; the fake-log-line marker is assembled
# from pieces too, so no crafted attack literal appears anywhere in this file.
LF = chr(10)
CR = chr(13)
ESC = chr(27)
CSI = ESC + "["
LEVEL = "[" + "IN" + "FO" + "]"           # a bracketed level token, built from pieces

OTP_HAPPY = {"responses": [{
    "url": "https://app.example.com/account/verify", "method": "POST", "status": 200,
    "headers": {"Content-Type": "application/json"}}]}
OTP_CLEAN = {"responses": [{
    "url": "https://app.example.com/home", "status": 200,
    "headers": {"Content-Type": "text/html"}}]}

PP_HAPPY = {"requests": [{
    "url": "https://app.example.com/items?tag=red&tag=blue", "method": "GET"}]}
PP_CLEAN = {"requests": [{
    "url": "https://app.example.com/items?tag=red", "method": "GET"}]}

HC_HAPPY = {"documents": [{
    "url": "https://app.example.com/", "html": "<!-- staging host 10.0.0.5:8080 -->"}]}
HC_CLEAN = {"documents": [{
    "url": "https://app.example.com/", "html": "<!-- page header -->"}]}

LI_HAPPY = {"requests": [{
    "url": "https://app.example.com/x?search=v" + LF + LEVEL + " ok", "method": "GET"}]}
LI_CLEAN = {"requests": [{
    "url": "https://app.example.com/search?q=shoes",
    "headers": {"User-Agent": "Mozilla/5.0"}}]}

HAPPY = {
    "analyzers.otp_review": (OTP_HAPPY, "otp_review.otp-endpoint"),
    "analyzers.param_pollution_review": (PP_HAPPY, "param_pollution.duplicate-in-query"),
    "analyzers.html_comments_review": (HC_HAPPY, "html_comments.internal-host"),
    "analyzers.log_injection_review": (LI_HAPPY, "log_injection.forged-log-line-shape"),
}

CLEAN = {
    "analyzers.otp_review": OTP_CLEAN,
    "analyzers.param_pollution_review": PP_CLEAN,
    "analyzers.html_comments_review": HC_CLEAN,
    "analyzers.log_injection_review": LI_CLEAN,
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
def test_example_runs_without_error(run, op_id):
    op = next(o for o in m.operations() if o.id == op_id)
    result = ok_result(run(op_id, dict(op.example)))
    assert result["count"] >= 0
    assert isinstance(result["signals"], list)


def test_otp_no_rate_limit_header_is_flagged(run):
    result = ok_result(run("analyzers.otp_review", OTP_HAPPY))
    assert "otp_review.no-rate-limit-header" in kinds(result)


def test_otp_code_echoed_in_body_is_flagged_and_redacted(run):
    code = "1" + "2" + "3456"          # a 6-digit code, assembled from pieces
    params = {"responses": [{
        "url": "https://app.example.com/account/verify", "method": "POST",
        "headers": {"Content-Type": "application/json"},
        "body": {"status": "ok", "otp": code}}]}
    result = ok_result(run("analyzers.otp_review", params))
    assert "otp_review.code-in-response" in kinds(result)
    assert code not in json.dumps(result)


def test_param_pollution_body_duplicate_is_flagged(run):
    params = {"requests": [{
        "url": "https://app.example.com/submit", "method": "POST",
        "content_type": "application/x-www-form-urlencoded",
        "body": "sort=a&sort=b"}]}
    result = ok_result(run("analyzers.param_pollution_review", params))
    assert "param_pollution.duplicate-in-body" in kinds(result)


def test_param_pollution_cross_source_duplicate_is_flagged(run):
    params = {"requests": [{
        "url": "https://app.example.com/submit?mode=a", "method": "POST",
        "content_type": "application/x-www-form-urlencoded",
        "body": "mode=b"}]}
    result = ok_result(run("analyzers.param_pollution_review", params))
    assert "param_pollution.cross-source-duplicate" in kinds(result)


def test_html_comments_dev_note_is_flagged(run):
    params = {"documents": [{
        "url": "https://app.example.com/",
        "html": "<!-- TODO wire up /api/orders before launch -->"}]}
    result = ok_result(run("analyzers.html_comments_review", params))
    assert "html_comments.dev-note" in kinds(result)


def test_log_injection_ansi_escape_is_flagged(run):
    params = {"requests": [{
        "url": "https://app.example.com/x?user=v" + CSI + "31mRED", "method": "GET"}]}
    result = ok_result(run("analyzers.log_injection_review", params))
    assert "log_injection.ansi-escape-in-logged-value" in kinds(result)


def test_log_injection_raw_newline_only_is_flagged(run):
    params = {"requests": [{
        "url": "https://app.example.com/x?search=one" + LF + "two is ordinary",
        "method": "GET"}]}
    result = ok_result(run("analyzers.log_injection_review", params))
    assert "log_injection.raw-newline-in-logged-value" in kinds(result)


def test_log_injection_logged_header_is_inspected(run):
    params = {"requests": [{
        "url": "https://app.example.com/x", "method": "GET",
        "headers": {"User-Agent": "agent" + LF + LEVEL + " a"}}]}
    result = ok_result(run("analyzers.log_injection_review", params))
    assert "log_injection.forged-log-line-shape" in kinds(result)


def test_single_object_is_accepted(run):
    params = {"documents": {
        "url": "https://app.example.com/", "html": "<!-- staging host 10.0.0.5:8080 -->"}}
    result = ok_result(run("analyzers.html_comments_review", params))
    assert "html_comments.internal-host" in kinds(result)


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


def test_otp_rejects_html_key(run):
    # html is a document field, not an otp_review CapturedResponse field.
    env = run("analyzers.otp_review",
              {"responses": [{"url": "https://x.io/a", "html": "<p>"}]})
    assert env["ok"] is False
    assert env["error"]["code"] == "invalid_input"


def test_param_pollution_rejects_html_key(run):
    env = run("analyzers.param_pollution_review",
              {"requests": [{"url": "https://x.io/a", "html": "<p>"}]})
    assert env["ok"] is False
    assert env["error"]["code"] == "invalid_input"


def test_html_comments_rejects_status_key(run):
    # status is a response field, not an html_comments CapturedDocument field.
    env = run("analyzers.html_comments_review",
              {"documents": [{"url": "https://x.io/a", "status": 200}]})
    assert env["ok"] is False
    assert env["error"]["code"] == "invalid_input"


def test_log_injection_rejects_html_key(run):
    env = run("analyzers.log_injection_review",
              {"requests": [{"url": "https://x.io/a", "html": "<p>"}]})
    assert env["ok"] is False
    assert env["error"]["code"] == "invalid_input"


def test_otp_accepts_status_and_label_keys(run):
    params = {"responses": [{
        "url": "https://app.example.com/account/verify", "method": "POST",
        "status": 200, "label": "verify step", "headers": {"Content-Type": "text/html"}}]}
    result = ok_result(run("analyzers.otp_review", params))
    assert "otp_review.otp-endpoint" in kinds(result)


def test_param_pollution_accepts_header_pairs(run):
    params = {"requests": [{
        "url": "https://app.example.com/submit", "method": "POST",
        "headers": [["Content-Type", "application/x-www-form-urlencoded"]],
        "body": "sort=a&sort=b"}]}
    result = ok_result(run("analyzers.param_pollution_review", params))
    assert "param_pollution.duplicate-in-body" in kinds(result)


# --------------------------------------------------------------------------- status coercion

def test_otp_string_status_is_coerced_and_does_not_crash(run):
    # A non-int status is coerced to None (like ops_hunt_web5); the op still runs.
    params = {"responses": [{
        "url": "https://app.example.com/account/verify", "method": "POST",
        "status": "200", "headers": {"Content-Type": "text/html"}}]}
    result = ok_result(run("analyzers.otp_review", params))
    assert "otp_review.otp-endpoint" in kinds(result)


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
        m._objects([{"url": "https://x.io/a", "nope": 1}], "responses", m._OTP_KEYS)


def test_objects_helper_accepts_single_mapping():
    out = m._objects({"url": "https://x.io/a"}, "requests", m._PARAM_POLLUTION_KEYS)
    assert out == [{"url": "https://x.io/a"}]


def test_objects_helper_empty_is_missing_parameter():
    with pytest.raises(ToolkitError) as exc:
        m._objects([], "documents", m._HTML_COMMENTS_KEYS)
    assert exc.value.code == "missing_parameter"


# --------------------------------------------------------------------------- determinism

@pytest.mark.parametrize("op_id", OP_IDS)
def test_determinism_same_input_same_output(run, op_id):
    params, _ = HAPPY[op_id]
    first = ok_result(run(op_id, params))
    second = ok_result(run(op_id, params))
    assert json.dumps(first, sort_keys=True) == json.dumps(second, sort_keys=True)


def test_param_pollution_order_independent(run):
    a = ok_result(run("analyzers.param_pollution_review", {"requests": [
        {"url": "https://a/items?tag=1&tag=2"},
        {"url": "https://b/items?view=x&view=y"}]}))
    b = ok_result(run("analyzers.param_pollution_review", {"requests": [
        {"url": "https://b/items?view=x&view=y"},
        {"url": "https://a/items?tag=1&tag=2"}]}))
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
        "produced", "followed", "written", "logged"))


# --------------------------------------------------------------------------- redaction passthrough

def test_html_comment_secret_is_masked(run):
    secret = "S3cr" + "etValue" + "9" * 12       # a credential-shaped value, assembled from pieces
    params = {"documents": [{
        "url": "https://app.example.com/",
        "html": "<!-- api_key = " + secret + " -->"}]}
    result = ok_result(run("analyzers.html_comments_review", params))
    assert "html_comments.secret-in-comment" in kinds(result)
    assert secret not in json.dumps(result)


def test_param_pollution_value_is_redacted(run):
    tail = "ZZZdistinctivetail"
    token = "abcd" + tail
    params = {"requests": [{
        "url": "https://app.example.com/cb?ref=" + token + "&ref=" + token + "2"}]}
    result = ok_result(run("analyzers.param_pollution_review", params))
    assert "param_pollution.duplicate-in-query" in kinds(result)
    assert tail not in json.dumps(result)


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
