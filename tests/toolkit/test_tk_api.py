"""Local API wiring for the offline toolkit.

Handler-level tests call ``raven.api.toolkit_handlers`` directly with fake
operations.  Route-level tests drive ``raven.api.server.Handler`` on a loopback
socket, the same way ``tests/test_api_security.py`` does; they are skipped when
the server module cannot be imported.
"""
import ast
import http.client
import json
import threading
import time
from http.server import ThreadingHTTPServer
from pathlib import Path

import pytest

from raven import toolkit
from raven.api import toolkit_handlers as th
from raven.scope import Scope
from raven.toolkit import Operation, Param, ToolkitError

ECHO = "reqlab.tk_api_echo"
SCOPED = "importers.tk_api_scoped"
BOOM = "analyzers.tk_api_boom"
CODED = "reportkit.tk_api_coded"
REJECT = "reqlab.tk_api_reject"
BIG = "reqlab.tk_api_big"
SLOW = "reqlab.tk_api_slow"

# Built from pieces: nothing in this file is shaped like a real credential.
SECRET = "tk-" + "api-" + "s3cr3t-" + "value-" + "0123456789"


class _Calls:
    def __init__(self):
        self.contexts = []
        self.count = 0


@pytest.fixture(autouse=True)
def _clean_registry():
    toolkit.reset_registry()
    yield
    toolkit.reset_registry()


@pytest.fixture
def calls():
    """Register the fake operations and record every call they receive."""
    seen = _Calls()

    def echo(params, ctx):
        seen.count += 1
        seen.contexts.append(ctx)
        return {"text": params["text"], "n": params["n"], "actor": ctx.actor,
                "has_scope": ctx.scope is not None}

    def scoped(params, ctx):
        seen.count += 1
        seen.contexts.append(ctx)
        urls = params["urls"]
        if ctx.scope is None:
            return {"kept": urls, "filtered": False}
        return {"kept": [u for u in urls if ctx.scope.allows_url(u)], "filtered": True}

    def boom(params, ctx):
        seen.count += 1
        raise RuntimeError("internal detail " + SECRET)

    def coded(params, ctx):
        seen.count += 1
        raise ToolkitError("refused " + str(params.get("code")), str(params.get("code")))

    def reject(params, ctx):
        seen.count += 1
        raise ValueError("cannot parse " + str(params.get("text")))

    def big(params, ctx):
        seen.count += 1
        return {"blob": "x" * (toolkit.MAX_OUTPUT_CHARS + 10)}

    def slow(params, ctx):
        seen.count += 1
        return "done"

    toolkit.register(Operation(
        id=ECHO, title="Echo", summary="Returns its input.", run=echo,
        params=(Param("text", "text", required=True), Param("n", "integer", default=1))))
    toolkit.register(Operation(
        id=SCOPED, title="Scoped", summary="Keeps in-scope URLs.", run=scoped,
        params=(Param("urls", "list", required=True),)))
    toolkit.register(Operation(id=BOOM, title="Boom", summary="Always fails.", run=boom))
    toolkit.register(Operation(
        id=CODED, title="Coded", summary="Fails with the given code.", run=coded,
        params=(Param("code", "string", required=True),)))
    toolkit.register(Operation(
        id=REJECT, title="Reject", summary="Rejects its input.", run=reject,
        params=(Param("text", "text"),)))
    toolkit.register(Operation(id=BIG, title="Big", summary="Returns too much.", run=big))
    toolkit.register(Operation(id=SLOW, title="Slow", summary="Returns text.", run=slow,
                               returns="text"))
    return seen


# --------------------------------------------------------------------------- operations

def test_operations_lists_registered_ops(calls):
    data, code = th.handle_toolkit_operations(None)
    assert code == 200
    ids = [op["id"] for op in data["operations"]]
    assert ECHO in ids and SCOPED in ids and BOOM in ids
    assert data["count"] == len(data["operations"])
    assert data["groups"] == list(toolkit.GROUPS)
    assert isinstance(data["load_errors"], dict)
    assert ids == sorted(ids)
    json.dumps(data)


def test_operations_shape_matches_describe_all(calls):
    data, code = th.handle_toolkit_operations({})
    expected = toolkit.describe_all()
    assert code == 200
    assert {k: v for k, v in data.items() if k != "load_errors"} == expected
    assert data["load_errors"] == toolkit.load_errors()


@pytest.mark.parametrize("query", [{"group": "reqlab"}, {"group": ["reqlab"]}, {"group": ("reqlab",)}])
def test_operations_group_filter(calls, query):
    data, code = th.handle_toolkit_operations(query)
    assert code == 200
    ids = [op["id"] for op in data["operations"]]
    assert ECHO in ids and REJECT in ids
    assert BOOM not in ids and SCOPED not in ids
    assert all(op["group"] == "reqlab" for op in data["operations"])
    assert data["count"] == len(ids)


@pytest.mark.parametrize("query", [{"group": ""}, {"group": []}, {"group": None}, {"other": "x"}])
def test_operations_empty_group_means_all(calls, query):
    data, code = th.handle_toolkit_operations(query)
    assert code == 200
    assert {ECHO, SCOPED, BOOM} <= {op["id"] for op in data["operations"]}


def test_operations_unknown_group_is_empty_200(calls):
    data, code = th.handle_toolkit_operations({"group": "nosuchgroup"})
    assert code == 200
    assert data["count"] == 0 and data["operations"] == []
    assert "load_errors" in data


@pytest.mark.parametrize("query", [
    {"group": 5}, {"group": {"a": 1}}, {"group": ["reqlab", "analyzers"]},
    {"group": [5]}, {"group": "g" * 65}, "group=reqlab", ["group"], 7,
])
def test_operations_bad_query_is_400(calls, query):
    data, code = th.handle_toolkit_operations(query)
    assert code == 400
    assert data["ok"] is False and data["error"]["code"] == "invalid_request"
    assert "operations" not in data


def test_operations_does_not_run_anything(calls):
    th.handle_toolkit_operations({"group": "reqlab"}, scope=Scope(["example.com"], [], [443]))
    assert calls.count == 0


def test_operations_registry_failure_is_500(calls, monkeypatch):
    def broken(group=None):
        raise RuntimeError(SECRET)
    monkeypatch.setattr(toolkit, "describe_all", broken)
    data, code = th.handle_toolkit_operations(None)
    assert code == 500 and data["error"]["code"] == "operation_failed"
    assert SECRET not in json.dumps(data)


# --------------------------------------------------------------------------- run: success

def test_run_success_envelope(calls):
    env, code = th.handle_toolkit_run({"operation": ECHO, "params": {"text": "hello"}})
    assert code == 200
    assert env["ok"] is True and env["operation"] == ECHO and env["returns"] == "json"
    assert env["result"] == {"text": "hello", "n": 1, "actor": "local", "has_scope": False}
    assert isinstance(env["elapsed_ms"], int)
    assert calls.count == 1
    json.dumps(env)


def test_run_params_absent_is_allowed(calls):
    env, code = th.handle_toolkit_run({"operation": SLOW})
    assert code == 200 and env["result"] == "done" and env["returns"] == "text"


def test_run_empty_params_object_is_allowed(calls):
    env, code = th.handle_toolkit_run({"operation": SLOW, "params": {}})
    assert code == 200 and env["ok"] is True


def test_run_matches_registry_envelope(calls):
    env, _ = th.handle_toolkit_run({"operation": ECHO, "params": {"text": "a", "n": 3}})
    direct = toolkit.run_operation(ECHO, {"text": "a", "n": 3})
    env.pop("elapsed_ms")
    direct.pop("elapsed_ms")
    assert env == direct


def test_run_truncated_result_is_still_200(calls):
    env, code = th.handle_toolkit_run({"operation": BIG})
    assert code == 200 and env["ok"] is True and env["truncated"] is True
    assert len(json.dumps(env)) < 100_000


# --------------------------------------------------------------------------- run: error codes

def test_run_unknown_operation_is_404(calls):
    env, code = th.handle_toolkit_run({"operation": "reqlab.no_such_op", "params": {}})
    assert code == 404
    assert env == {"ok": False, "operation": "reqlab.no_such_op",
                   "error": {"code": "unknown_operation", "message": "unknown operation"}}


def test_run_operation_failed_is_500_and_generic(calls):
    env, code = th.handle_toolkit_run({"operation": BOOM})
    assert code == 500 and env["error"]["code"] == "operation_failed"
    assert SECRET not in json.dumps(env)


def test_run_too_large_from_operation_is_413(calls):
    env, code = th.handle_toolkit_run({"operation": CODED, "params": {"code": "too_large"}})
    assert code == 413 and env["error"]["code"] == "too_large"


def test_run_too_large_from_validation_is_413(calls):
    env, code = th.handle_toolkit_run(
        {"operation": CODED, "params": {"code": "c" * (toolkit.MAX_STRING_PARAM + 1)}})
    assert code == 413 and env["error"]["code"] == "too_large"
    assert calls.count == 0


def test_run_invalid_input_from_operation_is_400(calls):
    env, code = th.handle_toolkit_run({"operation": REJECT, "params": {"text": "zz"}})
    assert code == 400 and env["error"]["code"] == "invalid_input"


def test_run_missing_parameter_is_400(calls):
    env, code = th.handle_toolkit_run({"operation": ECHO, "params": {}})
    assert code == 400 and env["error"]["code"] == "missing_parameter"
    assert calls.count == 0


def test_run_unknown_parameter_is_400(calls):
    env, code = th.handle_toolkit_run({"operation": ECHO, "params": {"text": "a", "extra": 1}})
    assert code == 400 and env["error"]["code"] == "unknown_parameter"
    assert calls.count == 0


def test_run_bad_parameter_type_is_400(calls):
    env, code = th.handle_toolkit_run({"operation": ECHO, "params": {"text": "a", "n": "many"}})
    assert code == 400 and env["error"]["code"] == "invalid_input"


@pytest.mark.parametrize("custom", ["custom_code", "not_supported", "bad_format"])
def test_run_any_other_code_is_400(calls, custom):
    env, code = th.handle_toolkit_run({"operation": CODED, "params": {"code": custom}})
    assert code == 400 and env["error"]["code"] == custom


@pytest.mark.parametrize("envelope,expected", [
    ({"ok": True}, 200),
    ({"ok": False, "error": {"code": "unknown_operation"}}, 404),
    ({"ok": False, "error": {"code": "operation_failed"}}, 500),
    ({"ok": False, "error": {"code": "too_large"}}, 413),
    ({"ok": False, "error": {"code": "invalid_input"}}, 400),
    ({"ok": False, "error": {"code": "missing_parameter"}}, 400),
    ({"ok": False, "error": {"code": "unknown_parameter"}}, 400),
    ({"ok": False, "error": {"code": "invalid_request"}}, 400),
    ({"ok": False, "error": {"code": 404}}, 400),
    ({"ok": False, "error": "text"}, 400),
    ({"ok": False}, 400),
    ({"ok": 1}, 500),
    ({}, 500),
    (None, 500),
    ("ok", 500),
])
def test_status_for_mapping(envelope, expected):
    assert th.status_for(envelope) == expected


# --------------------------------------------------------------------------- run: payload shape

@pytest.mark.parametrize("payload", [None, [], "text", 5, [{"operation": ECHO}], True])
def test_run_payload_must_be_object(calls, payload):
    env, code = th.handle_toolkit_run(payload)
    assert code == 400 and env["ok"] is False
    assert env["error"]["code"] == "invalid_request" and env["operation"] is None
    assert calls.count == 0


@pytest.mark.parametrize("operation", [None, 5, 1.5, True, ["reqlab.tk_api_echo"], {"id": ECHO}, ""])
def test_run_operation_must_be_a_nonempty_string(calls, operation):
    env, code = th.handle_toolkit_run({"operation": operation, "params": {"text": "a"}})
    assert code == 400 and env["error"]["code"] == "invalid_request"
    assert calls.count == 0


def test_run_operation_missing_is_400(calls):
    env, code = th.handle_toolkit_run({"params": {"text": "a"}})
    assert code == 400 and env["error"]["code"] == "invalid_request"
    env, code = th.handle_toolkit_run({})
    assert code == 400 and env["error"]["code"] == "invalid_request"


def test_run_overlong_operation_id_is_400_and_not_echoed(calls):
    long_id = "reqlab." + "a" * 5000
    env, code = th.handle_toolkit_run({"operation": long_id})
    assert code == 400 and env["operation"] is None
    assert long_id not in json.dumps(env)


@pytest.mark.parametrize("params", [None, [], ["text"], "text=a", 5, True, [["text", "a"]]])
def test_run_params_must_be_object_or_absent(calls, params):
    env, code = th.handle_toolkit_run({"operation": ECHO, "params": params})
    assert code == 400 and env["error"]["code"] == "invalid_request"
    assert calls.count == 0


@pytest.mark.parametrize("extra", ["scope", "actor", "context", "url", "Operation", "param", "now"])
def test_run_unknown_top_level_key_is_400(calls, extra):
    env, code = th.handle_toolkit_run({"operation": ECHO, "params": {"text": "a"}, extra: "x"})
    assert code == 400 and env["error"]["code"] == "invalid_request"
    assert extra in env["error"]["message"]
    assert calls.count == 0


def test_run_unknown_key_message_is_bounded(calls):
    payload = {"operation": ECHO}
    payload.update({("k%03d" % i) + "z" * 500: SECRET for i in range(50)})
    env, code = th.handle_toolkit_run(payload)
    assert code == 400
    assert len(env["error"]["message"]) < 400
    assert SECRET not in json.dumps(env)


# --------------------------------------------------------------------------- run: context

def test_run_scope_reaches_the_operation(calls):
    scope = Scope(include=["example.com"], exclude=[], ports=[443])
    urls = ["https://example.com/a", "https://other.test/b"]
    env, code = th.handle_toolkit_run({"operation": SCOPED, "params": {"urls": urls}}, scope=scope)
    assert code == 200
    assert env["result"] == {"kept": ["https://example.com/a"], "filtered": True}
    assert calls.contexts[-1].scope is scope


def test_run_without_scope_passes_none(calls):
    env, _ = th.handle_toolkit_run({"operation": SCOPED, "params": {"urls": ["https://other.test/b"]}})
    assert env["result"]["filtered"] is False
    assert calls.contexts[-1].scope is None


def test_run_does_not_change_the_scope(calls):
    scope = Scope(include=["example.com"], exclude=["admin.example.com"], ports=[443])
    before = (list(scope.include), list(scope.exclude), list(scope.ports))
    th.handle_toolkit_run({"operation": SCOPED, "params": {"urls": ["https://example.com/"]}}, scope=scope)
    assert (list(scope.include), list(scope.exclude), list(scope.ports)) == before


def test_run_scope_cannot_come_from_the_payload(calls):
    env, code = th.handle_toolkit_run(
        {"operation": SCOPED, "params": {"urls": ["https://other.test/b"]},
         "scope": {"include": ["other.test"], "exclude": [], "ports": [443]}},
        scope=Scope(include=["example.com"], exclude=[], ports=[443]))
    assert code == 400 and calls.count == 0


@pytest.mark.parametrize("actor,seen", [
    ("local", "local"), ("agent", "agent"), ("cli", "cli"),
    ("root", "local"), ("", "local"), (None, "local"), (5, "local"), (["agent"], "local"),
])
def test_run_actor_comes_from_the_caller(calls, actor, seen):
    env, code = th.handle_toolkit_run({"operation": ECHO, "params": {"text": "a"}}, actor=actor)
    assert code == 200 and env["result"]["actor"] == seen


def test_run_never_raises_when_registry_raises(calls, monkeypatch):
    def broken(*a, **k):
        raise RuntimeError(SECRET)
    monkeypatch.setattr(toolkit, "run_operation", broken)
    env, code = th.handle_toolkit_run({"operation": ECHO, "params": {"text": "a"}})
    assert code == 500 and env["error"]["code"] == "operation_failed"
    assert SECRET not in json.dumps(env)


@pytest.mark.parametrize("bad", [None, "ok", [], {"operation": ECHO}, {"ok": "yes"}, {"ok": 1}])
def test_run_malformed_envelope_is_500(calls, monkeypatch, bad):
    monkeypatch.setattr(toolkit, "run_operation", lambda *a, **k: bad)
    env, code = th.handle_toolkit_run({"operation": ECHO, "params": {"text": "a"}})
    assert code == 500 and env["ok"] is False and env["error"]["code"] == "operation_failed"


def test_run_hostile_strings_stay_data(calls):
    hostile = "<script>alert(1)</script>\r\nSet-Cookie: a=b\x00"
    env, code = th.handle_toolkit_run({"operation": ECHO, "params": {"text": hostile}})
    assert code == 200 and env["result"]["text"] == hostile
    assert json.loads(json.dumps(env))["result"]["text"] == hostile


def test_run_large_input_is_fast(calls):
    started = time.perf_counter()
    env, code = th.handle_toolkit_run({"operation": ECHO, "params": {"text": "A" * 1_000_000}})
    th.summarize_call({"operation": ECHO, "params": {"text": "A" * 1_000_000}}, env)
    assert code == 200
    assert time.perf_counter() - started < 2.0


# --------------------------------------------------------------------------- summary helper

def test_summary_of_success_has_ids_and_sizes_only(calls):
    payload = {"operation": ECHO, "params": {"text": SECRET, "n": 4}}
    env, _ = th.handle_toolkit_run(payload)
    summary = th.summarize_call(payload, env)
    assert summary["operation"] == ECHO and summary["ok"] is True
    assert summary["error_code"] is None and summary["status"] == 200
    assert isinstance(summary["elapsed_ms"], int)
    assert summary["param_count"] == 2
    assert summary["input_chars"] == len("text") + len(SECRET) + len("n") + 8
    assert summary["output_chars"] > len(SECRET)
    assert summary["truncated"] is False
    assert set(summary) == {"operation", "ok", "error_code", "status", "elapsed_ms",
                            "param_count", "input_chars", "output_chars", "truncated"}
    dumped = json.dumps(summary)
    assert SECRET not in dumped and "text" not in dumped


def test_summary_of_error_has_code_but_no_message(calls):
    payload = {"operation": REJECT, "params": {"text": SECRET}}
    env, code = th.handle_toolkit_run(payload)
    assert SECRET in env["error"]["message"]      # the envelope may echo input ...
    summary = th.summarize_call(payload, env)     # ... the summary never does
    assert summary["ok"] is False and summary["error_code"] == "invalid_input"
    assert summary["status"] == code == 400
    assert summary["elapsed_ms"] is None and summary["output_chars"] == 0
    assert SECRET not in json.dumps(summary)


def test_summary_leaks_no_parameter_names_or_values(calls):
    payload = {"operation": ECHO, "params": {"text": "a", SECRET: SECRET}}
    env, _ = th.handle_toolkit_run(payload)
    summary = th.summarize_call(payload, env)
    assert summary["error_code"] == "unknown_parameter" and summary["param_count"] == 2
    assert SECRET not in json.dumps(summary)


@pytest.mark.parametrize("op_id", [
    "reqlab.x\nINFO forged log line", SECRET, "<script>", "reqlab." + "a" * 100, "REQLAB.Echo",
])
def test_summary_replaces_unsafe_operation_ids(calls, op_id):
    payload = {"operation": op_id}
    env, _ = th.handle_toolkit_run(payload)
    summary = th.summarize_call(payload, env)
    assert summary["operation"] == "<invalid>"
    assert op_id not in json.dumps(summary)


def test_summary_keeps_a_well_formed_unknown_id(calls):
    payload = {"operation": "reqlab.not_registered"}
    env, _ = th.handle_toolkit_run(payload)
    summary = th.summarize_call(payload, env)
    assert summary == {"operation": "reqlab.not_registered", "ok": False,
                       "error_code": "unknown_operation", "status": 404, "elapsed_ms": None,
                       "param_count": 0, "input_chars": 0, "output_chars": 0, "truncated": False}


def test_summary_replaces_unsafe_error_codes(calls):
    payload = {"operation": CODED, "params": {"code": "bad code\n" + SECRET}}
    env, _ = th.handle_toolkit_run(payload)
    summary = th.summarize_call(payload, env)
    assert summary["error_code"] == "<invalid>"
    assert SECRET not in json.dumps(summary)


def test_summary_marks_truncation(calls):
    payload = {"operation": BIG}
    env, _ = th.handle_toolkit_run(payload)
    summary = th.summarize_call(payload, env)
    assert summary["truncated"] is True and summary["ok"] is True
    assert summary["output_chars"] < toolkit.MAX_OUTPUT_CHARS


@pytest.mark.parametrize("payload,envelope", [
    (None, None), ("x", "y"), ([], []), ({}, {}), ({"params": [1, 2]}, {"ok": False}),
    ({"operation": 5, "params": "p"}, {"ok": True, "elapsed_ms": True, "result": None}),
    ({"operation": ECHO}, {"ok": False, "error": {"code": None}}),
])
def test_summary_never_raises_on_odd_input(payload, envelope):
    summary = th.summarize_call(payload, envelope)
    assert isinstance(summary["ok"], bool) and isinstance(summary["status"], int)
    assert summary["elapsed_ms"] is None
    json.dumps(summary)


def test_summary_survives_deep_nesting():
    deep = current = {}
    for _ in range(5000):
        current["k"] = {}
        current = current["k"]
    summary = th.summarize_call({"operation": ECHO, "params": deep}, {"ok": True, "result": deep})
    assert summary["input_chars"] == 5000 and summary["output_chars"] == 5000


def test_summary_is_deterministic(calls):
    payload = {"operation": ECHO, "params": {"text": "abc"}}
    envelope = {"ok": True, "operation": ECHO, "elapsed_ms": 3, "result": {"a": "b"}}
    assert th.summarize_call(payload, envelope) == th.summarize_call(payload, envelope)


# --------------------------------------------------------------------------- module hygiene

def test_handlers_module_has_no_io_or_http_imports():
    tree = ast.parse(Path(th.__file__).read_text(encoding="utf-8"))
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            imported.add(node.module.split(".")[0] if node.module else "toolkit")
    assert imported <= {"__future__", "re", "typing", "toolkit"}
    names = {node.id for node in ast.walk(tree) if isinstance(node, ast.Name)}
    assert not names & {"open", "eval", "exec", "compile", "__import__"}


def test_handlers_public_names():
    for name in th.__all__:
        assert hasattr(th, name)
    assert th.ALLOWED_RUN_KEYS == ("operation", "params")
    assert th.STATUS_BY_ERROR_CODE == {"unknown_operation": 404, "operation_failed": 500,
                                       "too_large": 413}


# --------------------------------------------------------------------------- routes

@pytest.fixture(scope="module")
def live():
    """The real request handler on a loopback socket (pattern of test_api_security)."""
    server = pytest.importorskip("raven.api.server")
    saved = dict(server.STATE)
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), server.Handler)
    port = httpd.server_address[1]
    server.STATE["port"] = port
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()

    class Live:
        pass

    live_server = Live()
    live_server.server = server
    live_server.port = port
    live_server.origin = f"http://127.0.0.1:{port}"
    try:
        yield live_server
    finally:
        httpd.shutdown()
        httpd.server_close()
        thread.join(2)
        server.STATE.clear()
        server.STATE.update(saved)


def _call(live, method, path, headers=None, body=None):
    conn = http.client.HTTPConnection("127.0.0.1", live.port, timeout=5)
    try:
        conn.request(method, path, body=body, headers=headers or {})
        response = conn.getresponse()
        raw = response.read()
        try:
            data = json.loads(raw)
        except ValueError:
            data = None
        return response.status, data, dict(response.getheaders())
    finally:
        conn.close()


def _auth(live, **extra):
    headers = {"X-RAVEN-Token": live.server.SESSION_TOKEN}
    headers.update(extra)
    return headers


def _post(live, payload, **extra):
    headers = _auth(live, Origin=live.origin, **extra)
    headers["Content-Type"] = "application/json"
    body = payload if isinstance(payload, str) else json.dumps(payload)
    return _call(live, "POST", "/api/v7/toolkit/run", headers, body)


def test_route_operations_requires_token(live, calls):
    status, data, _ = _call(live, "GET", "/api/v7/toolkit/operations")
    assert status == 403 and "operations" not in (data or {})


def test_route_operations_rejects_wrong_token(live, calls):
    status, data, _ = _call(live, "GET", "/api/v7/toolkit/operations",
                            {"X-RAVEN-Token": "not-the-session-token"})
    assert status == 403 and "operations" not in (data or {})


def test_route_operations_rejects_bad_host(live, calls):
    status, data, _ = _call(live, "GET", "/api/v7/toolkit/operations", _auth(live, Host="evil.example"))
    assert status == 403 and "operations" not in (data or {})


def test_route_operations_authenticated(live, calls):
    status, data, headers = _call(live, "GET", "/api/v7/toolkit/operations", _auth(live))
    assert status == 200
    ids = [op["id"] for op in data["operations"]]
    assert ECHO in ids and BOOM in ids
    assert data["groups"] == list(toolkit.GROUPS) and isinstance(data["load_errors"], dict)
    assert headers.get("Content-Type") == "application/json"
    assert headers.get("Cache-Control") == "no-store"
    assert calls.count == 0


def test_route_operations_group_filter(live, calls):
    status, data, _ = _call(live, "GET", "/api/v7/toolkit/operations?group=reqlab", _auth(live))
    assert status == 200
    assert ECHO in [op["id"] for op in data["operations"]]
    assert all(op["group"] == "reqlab" for op in data["operations"])
    status, data, _ = _call(live, "GET", "/api/v7/toolkit/operations?group=reqlab&group=analyzers",
                            _auth(live))
    assert status == 400 and data["error"]["code"] == "invalid_request"


def test_route_run_requires_token(live, calls):
    status, data, _ = _call(live, "POST", "/api/v7/toolkit/run",
                            {"Origin": live.origin, "Content-Type": "application/json"},
                            json.dumps({"operation": ECHO, "params": {"text": "a"}}))
    assert status == 403 and calls.count == 0


def test_route_run_rejects_wrong_origin(live, calls):
    status, data, _ = _call(live, "POST", "/api/v7/toolkit/run",
                            _auth(live, Origin="http://evil.example"),
                            json.dumps({"operation": ECHO, "params": {"text": "a"}}))
    assert status == 403 and calls.count == 0


def test_route_run_rejects_bad_host(live, calls):
    status, data, _ = _post(live, {"operation": ECHO, "params": {"text": "a"}}, Host="evil.example")
    assert status == 403 and calls.count == 0
    status, data, _ = _post(live, {"operation": ECHO, "params": {"text": "a"}},
                            Host=f"127.0.0.1.evil.example:{live.port}")
    assert status == 403 and calls.count == 0


def test_route_run_authenticated(live, calls):
    status, data, headers = _post(live, {"operation": ECHO, "params": {"text": "hello", "n": 2}})
    assert status == 200
    assert data["ok"] is True and data["operation"] == ECHO
    assert data["result"] == {"text": "hello", "n": 2, "actor": "local", "has_scope": True}
    assert headers.get("Cache-Control") == "no-store"
    assert calls.count == 1


def test_route_run_without_origin_header_is_allowed_like_other_posts(live, calls):
    status, data, _ = _call(live, "POST", "/api/v7/toolkit/run",
                            _auth(live, **{"Content-Type": "application/json"}),
                            json.dumps({"operation": SLOW}))
    assert status == 200 and data["result"] == "done"


@pytest.mark.parametrize("payload,expected,code", [
    ({"operation": "reqlab.no_such_op"}, 404, "unknown_operation"),
    ({"operation": BOOM}, 500, "operation_failed"),
    ({"operation": CODED, "params": {"code": "too_large"}}, 413, "too_large"),
    ({"operation": REJECT, "params": {"text": "x"}}, 400, "invalid_input"),
    ({"operation": ECHO, "params": {}}, 400, "missing_parameter"),
    ({"operation": ECHO, "params": {"text": "a", "zz": 1}}, 400, "unknown_parameter"),
    ({"operation": ECHO, "params": ["text"]}, 400, "invalid_request"),
    ({"operation": 5}, 400, "invalid_request"),
    ({"operation": ECHO, "params": {"text": "a"}, "actor": "agent"}, 400, "invalid_request"),
    ({}, 400, "invalid_request"),
])
def test_route_run_status_mapping(live, calls, payload, expected, code):
    status, data, _ = _post(live, payload)
    assert status == expected
    assert data["ok"] is False and data["error"]["code"] == code


@pytest.mark.parametrize("body", ["NOT-JSON {{{", "[1, 2]", "\"text\"", "5"])
def test_route_run_rejects_non_object_bodies(live, calls, body):
    status, data, _ = _post(live, body)
    assert status == 400 and calls.count == 0


def test_route_run_uses_a_detached_copy_of_the_workspace_scope(live, calls):
    server = live.server
    previous = server.STATE["scope"]
    active = Scope(include=["example.com"], exclude=["admin.example.com"], ports=[443])
    server.STATE["scope"] = active
    try:
        urls = ["https://example.com/a", "https://admin.example.com/b", "https://other.test/c",
                "https://example.com:8443/d"]
        status, data, _ = _post(live, {"operation": SCOPED, "params": {"urls": urls}})
        assert status == 200
        assert data["result"] == {"kept": ["https://example.com/a"], "filtered": True}
        given = calls.contexts[-1].scope
        assert given is not active
        assert isinstance(given.include, tuple) and isinstance(given.ports, tuple)
        assert server.STATE["scope"] is active
        assert (active.include, active.exclude, active.ports) == (
            ["example.com"], ["admin.example.com"], [443])
    finally:
        server.STATE["scope"] = previous


def test_route_run_body_cannot_set_scope(live, calls):
    status, data, _ = _post(live, {"operation": SCOPED, "params": {"urls": ["https://other.test/"]},
                                   "scope": {"include": ["other.test"], "exclude": [], "ports": [443]}})
    assert status == 400 and calls.count == 0


@pytest.mark.parametrize("method,path", [
    ("GET", "/api/v7/toolkit/run"),
    ("GET", "/api/v7/toolkit"),
    ("GET", "/api/v7/toolkit/operations/"),
    ("POST", "/api/v7/toolkit/operations"),
    ("POST", "/api/v7/toolkit/run/"),
    ("PUT", "/api/v7/toolkit/run"),
])
def test_route_only_the_two_paths_exist(live, calls, method, path):
    headers = _auth(live, Origin=live.origin, **{"Content-Type": "application/json"})
    body = None if method == "GET" else json.dumps({"operation": ECHO, "params": {"text": "a"}})
    status, data, _ = _call(live, method, path, headers, body)
    assert status == 404 and calls.count == 0


def test_route_wrappers_return_data_and_code(live, calls):
    server = live.server
    data, code = server.api_toolkit_operations({"group": ["reqlab"]})
    assert code == 200 and all(op["group"] == "reqlab" for op in data["operations"])
    data, code = server.api_toolkit_operations(None)
    assert code == 200 and "load_errors" in data
    env, code = server.api_toolkit_run({"operation": ECHO, "params": {"text": "a"}})
    assert code == 200 and env["result"]["actor"] == "local" and env["result"]["has_scope"] is True


def test_route_run_fails_closed_when_scope_is_unavailable(live, calls, monkeypatch):
    def broken():
        raise RuntimeError("no scope")
    monkeypatch.setattr(live.server, "_toolkit_scope", broken)
    env, code = live.server.api_toolkit_run({"operation": ECHO, "params": {"text": "a"}})
    assert code == 500 and env["ok"] is False and env["error"]["code"] == "operation_failed"
    assert calls.count == 0
    data, code = live.server.api_toolkit_operations(None)
    assert code == 200
