"""Toolkit wrappers for the five passive vulnerability-review analyzers.

These tests cover ``raven.toolkit.ops_hunt_vulns``: the five operations wrap the
request-smuggling, race-condition, SSRF-surface, deserialization-marker and
auth-token analyzers. The parent appends the module to ``BUILTIN_MODULES``;
until then the module is imported directly and its operations are registered for
the duration of each test.

Every check treats a signal as a review priority, never a verdict, and confirms
the wrappers re-cap json input the registry does not cap, refuse missing input,
stay deterministic and never emit a tool-authored verdict.
"""
import ast
import json
from pathlib import Path

import pytest

import raven.toolkit as tk
from raven.toolkit import OpContext, ToolkitError
import raven.toolkit.ops_hunt_vulns as m

# --------------------------------------------------------------------------- fixtures

OP_IDS = (
    "analyzers.request_smuggling_review",
    "analyzers.race_conditions_review",
    "analyzers.ssrf_surface_map",
    "analyzers.deserialization_markers",
    "analyzers.auth_token_review",
)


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


# --------------------------------------------------------------------------- sample inputs

MULTI_HOST = "GET / HTTP/1.1\r\nHost: a.example\r\nHost: b.example\r\n\r\n"
CLEAN_GET = "GET /home HTTP/1.1\r\nHost: shop.example\r\n\r\n"
CL_TE = ("POST /cart HTTP/1.1\r\nHost: shop.example\r\n"
         "Content-Length: 0\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n")

RACE_WITHDRAW = {"captures": [{"method": "POST", "path": "/api/wallet/withdraw",
                              "body": {"amount": 5}}]}
RACE_CLEAN = {"captures": [{"method": "GET", "path": "/api/profile"}]}

SSRF_URL = {"requests": [{"url": "https://app.example.com/fetch?url=https://cdn.partner.io/a.png"}]}
SSRF_META = {"requests": [{"url": "https://app.example.com/p?host=169.254.169.254"}]}
SSRF_CLEAN = {"requests": [{"url": "https://app.example.com/home"}]}

JAVA_B64 = "rO0" + "ABXNy" + "ABBleGFtcGxl"
DESER_JAVA = {"captures": [{"cookies": {"SESS": JAVA_B64}}]}
DESER_CLEAN = {"captures": [{"cookies": {"theme": "dark", "lang": "en-US"}}]}

SESSION_VALUE = "KRUGS4ZANFZSA5DINFZSA3TPON2A" + "WXYZ234567"
AUTH_SID = {"observations": [{"url": "https://site.test/app?sid=" + SESSION_VALUE}]}
AUTH_CLEAN = {"observations": [{"url": "https://site.test/home"}]}

HAPPY = {
    "analyzers.request_smuggling_review": ({"request": MULTI_HOST},
                                           "request_smuggling.multiple-host-headers"),
    "analyzers.race_conditions_review": (RACE_WITHDRAW, "race_conditions.single-use-operation"),
    "analyzers.ssrf_surface_map": (SSRF_URL, "ssrf_surface.url-value"),
    "analyzers.deserialization_markers": (DESER_JAVA, "deserialization_sinks.java"),
    "analyzers.auth_token_review": (AUTH_SID, "auth_tokens.session-id-in-url"),
}
CLEAN = {
    "analyzers.request_smuggling_review": {"request": CLEAN_GET},
    "analyzers.race_conditions_review": RACE_CLEAN,
    "analyzers.ssrf_surface_map": SSRF_CLEAN,
    "analyzers.deserialization_markers": DESER_CLEAN,
    "analyzers.auth_token_review": AUTH_CLEAN,
}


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


# --------------------------------------------------------------------------- happy paths

@pytest.mark.parametrize("op_id", OP_IDS)
def test_happy_path_yields_expected_signal(run, op_id):
    params, expected_kind = HAPPY[op_id]
    result = ok_result(run(op_id, params))
    assert expected_kind in kinds(result)
    assert result["count"] >= 1


def test_request_smuggling_cl_te(run):
    result = ok_result(run("analyzers.request_smuggling_review", {"request": CL_TE}))
    assert "request_smuggling.cl-te-both-present" in kinds(result)


def test_ssrf_metadata_host_is_flagged(run):
    result = ok_result(run("analyzers.ssrf_surface_map", SSRF_META))
    assert "ssrf_surface.cloud-metadata-host" in kinds(result)


def test_request_smuggling_accepts_batch_list(run):
    params = {"requests": [MULTI_HOST, CL_TE]}
    result = ok_result(run("analyzers.request_smuggling_review", params))
    got = kinds(result)
    assert "request_smuggling.multiple-host-headers" in got
    assert "request_smuggling.cl-te-both-present" in got


def test_race_single_object_accepted(run):
    # One object (not wrapped in a list) is accepted for the json captures param.
    params = {"captures": {"method": "POST", "path": "/coupons/redeem", "body": {"code": "X"}}}
    result = ok_result(run("analyzers.race_conditions_review", params))
    assert "race_conditions.single-use-operation" in kinds(result)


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


_OP_ANALYZER = {
    "analyzers.request_smuggling_review": "request_smuggling",
    "analyzers.race_conditions_review": "race_conditions",
    "analyzers.ssrf_surface_map": "ssrf_surface",
    "analyzers.deserialization_markers": "deserialization_sinks",
    "analyzers.auth_token_review": "auth_tokens",
}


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


# --------------------------------------------------------------------------- missing required param

@pytest.mark.parametrize("op_id", OP_IDS)
def test_missing_required_param_is_refused(run, op_id):
    env = run(op_id, {})
    assert env["ok"] is False
    assert env["error"]["code"] == "missing_parameter"


def test_request_smuggling_empty_request_string_is_refused(run):
    env = run("analyzers.request_smuggling_review", {"request": ""})
    assert env["ok"] is False
    assert env["error"]["code"] == "missing_parameter"


def test_empty_captures_list_is_refused(run):
    env = run("analyzers.race_conditions_review", {"captures": []})
    assert env["ok"] is False
    assert env["error"]["code"] == "missing_parameter"


def test_race_object_missing_required_key_is_refused(run):
    env = run("analyzers.race_conditions_review", {"captures": [{"method": "POST"}]})
    assert env["ok"] is False
    assert env["error"]["code"] == "missing_parameter"


def test_auth_object_missing_url_is_refused(run):
    env = run("analyzers.auth_token_review", {"observations": [{"method": "GET"}]})
    assert env["ok"] is False
    assert env["error"]["code"] == "missing_parameter"


# --------------------------------------------------------------------------- bad shape / unknown keys

def test_unknown_object_key_is_refused(run):
    env = run("analyzers.ssrf_surface_map", {"requests": [{"url": "https://x.io/a", "nope": 1}]})
    assert env["ok"] is False
    assert env["error"]["code"] == "invalid_input"


def test_requests_must_be_an_array_of_strings(run):
    env = run("analyzers.request_smuggling_review", {"requests": [123]})
    assert env["ok"] is False
    assert env["error"]["code"] == "invalid_input"


def test_captures_wrong_type_is_refused(run):
    env = run("analyzers.deserialization_markers", {"captures": 5})
    assert env["ok"] is False


# --------------------------------------------------------------------------- input re-cap (json)

def test_request_smuggling_batch_count_cap(run):
    params = {"requests": [MULTI_HOST] * (m._MAX_ITEMS + 1)}
    env = run("analyzers.request_smuggling_review", params)
    assert env["ok"] is False
    assert env["error"]["code"] == "too_large"


def test_captures_count_cap(run):
    params = {"captures": [{"method": "GET", "path": "/"}] * (m._MAX_ITEMS + 1)}
    env = run("analyzers.race_conditions_review", params)
    assert env["ok"] is False
    assert env["error"]["code"] == "too_large"


def test_captures_serialized_size_cap(run):
    # The registry does not cap max_chars on json params, so the wrapper re-caps by size.
    big = "x" * (m._INPUT_BUDGET + 100)
    env = run("analyzers.deserialization_markers", {"captures": [{"body": big}]})
    assert env["ok"] is False
    assert env["error"]["code"] == "too_large"


def test_input_recap_helper_rejects_oversized_json():
    with pytest.raises(ToolkitError) as exc:
        m._cap_serialized(["y" * (m._INPUT_BUDGET + 10)], "captures")
    assert exc.value.code == "too_large"


# --------------------------------------------------------------------------- determinism

@pytest.mark.parametrize("op_id", OP_IDS)
def test_determinism_same_input_same_output(run, op_id):
    params, _ = HAPPY[op_id]
    first = ok_result(run(op_id, params))
    second = ok_result(run(op_id, params))
    assert json.dumps(first, sort_keys=True) == json.dumps(second, sort_keys=True)


def test_request_smuggling_order_independent(run):
    a = ok_result(run("analyzers.request_smuggling_review", {"requests": [MULTI_HOST, CL_TE]}))
    b = ok_result(run("analyzers.request_smuggling_review", {"requests": [CL_TE, MULTI_HOST]}))
    assert kinds(a) == kinds(b)


# --------------------------------------------------------------------------- neutral wording

@pytest.mark.parametrize("op_id", OP_IDS)
def test_output_never_calls_anything_vulnerable_or_exploitable(run, op_id):
    params, _ = HAPPY[op_id]
    result = ok_result(run(op_id, params))
    text = json.dumps(result, sort_keys=True).lower()
    assert "vulnerable" not in text
    assert "exploitable" not in text


def test_notes_say_nothing_was_sent(run):
    for op_id in OP_IDS:
        params, _ = HAPPY[op_id]
        result = ok_result(run(op_id, params))
        assert "nothing was" in result["note"].lower() or "nothing is" in result["note"].lower()


# --------------------------------------------------------------------------- redaction passthrough

def test_request_smuggling_does_not_echo_credentials(run):
    secret = "s3cr3t-cookie-" + "value" * 5
    raw = ("POST /cart HTTP/1.1\r\nHost: shop.example\r\n"
           f"Cookie: session={secret}\r\nContent-Length: 0\r\n"
           "Transfer-Encoding: chunked\r\n\r\n0\r\n\r\n")
    result = ok_result(run("analyzers.request_smuggling_review", {"request": raw}))
    assert secret not in json.dumps(result)


def test_auth_token_value_is_not_echoed(run):
    result = ok_result(run("analyzers.auth_token_review", AUTH_SID))
    assert SESSION_VALUE not in json.dumps(result)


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
              "requests", "pickle", "ctypes", "shutil"}
    assert not any(name.split(".")[0] in banned or name in banned for name in dotted)


def test_module_uses_no_dangerous_builtins():
    tree = ast.parse(SOURCE)
    called = {node.func.id for node in ast.walk(tree)
              if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)}
    assert not (called & {"eval", "exec", "open", "compile", "__import__"})


def test_module_docstring_states_offline_and_golden_rule():
    assert "OFFLINE" in m.__doc__ or "offline" in m.__doc__.lower()
    assert "signals it returns are review priorities, never verdicts" in m.__doc__.lower() \
        or "review priorities, never verdicts" in m.__doc__.lower()
