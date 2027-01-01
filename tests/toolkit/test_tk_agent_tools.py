"""Agent tools for the offline toolkit: ``toolkit_list`` and ``toolkit_run``.

Fake operations are registered for every test; the built-in operation modules are kept
out so the results do not depend on what else is in the tree.
"""
import ast
import json
import shutil
import socket
import tempfile
import threading
import time
from pathlib import Path
from types import SimpleNamespace as NS

import pytest

from raven import toolkit
from raven.claude import toolkit_tools as tt
from raven.claude import tools as agent_tools
from raven.claude.tools import APPROVAL_TOOLS, MAX_RESULT_CHARS, TOOL_DEFS, ToolBox
from raven.scope import Scope
from raven.toolkit import Operation, Param, ToolkitError

LIMIT = MAX_RESULT_CHARS


@pytest.fixture(autouse=True)
def _clean_registry(monkeypatch):
    monkeypatch.setattr(toolkit, "BUILTIN_MODULES", ())
    toolkit.reset_registry()
    yield
    toolkit.reset_registry()


def _signal(i, pad=0):
    return {"analyzer": "tk", "kind": f"tk.item-{i}", "title": f"Item {i} observed", "severity": "info",
            "confidence": 0.5, "evidence": "e" * pad, "location": f"line:{i}", "detail": {}, "references": []}


def _raise(exc):
    raise exc


def _register_fakes():
    toolkit.register(Operation(
        id="reqlab.tk_echo", title="Echo", summary="Returns its input.", tags=("demo", "roundtrip"),
        run=lambda p, ctx: {"params": p, "actor": ctx.actor, "has_scope": ctx.scope is not None},
        params=(Param("text", "text", required=True), Param("n", "integer", default=2))))
    toolkit.register(Operation(
        id="reqlab.tk_ping", title="Ping", summary="No parameters.", run=lambda p, ctx: "pong", returns="text"))
    toolkit.register(Operation(
        id="analyzers.tk_signals", title="Signal maker", summary="Makes N signals.", returns="signals",
        run=lambda p, ctx: [_signal(i, p["pad"]) for i in range(p["n"])],
        params=(Param("n", "integer", required=True), Param("pad", "integer", default=0))))
    toolkit.register(Operation(
        id="analyzers.tk_wrapped", title="Wrapped signals", summary="Summary plus signals.",
        run=lambda p, ctx: {"summary": {"count": p["n"], "source": "tk"},
                            "signals": [_signal(i, 40) for i in range(p["n"])], "version": 3},
        params=(Param("n", "integer", required=True),)))
    toolkit.register(Operation(
        id="reqlab.tk_text", title="Big text", summary="Repeats a unit.", returns="text",
        run=lambda p, ctx: p["unit"] * p["n"],
        params=(Param("unit", "text", required=True), Param("n", "integer", required=True))))
    toolkit.register(Operation(
        id="reqlab.tk_json", title="Parsed JSON", summary="Returns the given JSON value.",
        run=lambda p, ctx: p["data"], params=(Param("data", "json", required=True),)))
    toolkit.register(Operation(
        id="reportkit.tk_mode", title="Mode picker", summary="Has an enum.",
        run=lambda p, ctx: p["mode"],
        params=(Param("mode", "enum", required=True, choices=("alpha", "beta", "gamma")),
                Param("strict", "boolean", default=False))))
    toolkit.register(Operation(
        id="reqlab.tk_bug", title="Bug", summary="Raises an internal error.",
        run=lambda p, ctx: _raise(RuntimeError("internal path /home/x/private"))))
    toolkit.register(Operation(
        id="reqlab.tk_reject", title="Reject", summary="Rejects the input.",
        run=lambda p, ctx: _raise(ValueError("line 3: unexpected token"))))
    toolkit.register(Operation(
        id="reqlab.tk_choice", title="Choice", summary="Needs a choice.",
        run=lambda p, ctx: _raise(ToolkitError("pick a platform", "needs_choice"))))
    toolkit.register(Operation(
        id="importers.tk_scope", title="Scope filter", summary="Keeps in-scope URLs.",
        run=lambda p, ctx: {"kept": [u for u in p["urls"] if ctx.scope.allows_url(u)],
                            "scope_type": type(ctx.scope).__name__, "actor": ctx.actor},
        params=(Param("urls", "list", required=True),)))


def _register_many(count, summary="Reviews one aspect of a captured response and reports what it saw."):
    for i in range(count):
        toolkit.register(Operation(
            id=f"analyzers.tk_bulk_{i:04d}", title=f"Bulk analyzer number {i}", summary=summary,
            run=lambda p, ctx: None,
            params=(Param("body", "text", required=True), Param("headers", "headers"),
                    Param("mode", "enum", choices=("fast", "deep")))))


def _run(operation, params=None, scope=None, limit=LIMIT):
    args = {"operation": operation}
    if params is not None:
        args["params"] = params
    text = tt.toolkit_run(args, scope=scope, limit=limit)
    assert isinstance(text, str)
    return text, json.loads(text)


def _list(args=None, limit=LIMIT):
    text = tt.toolkit_list(args, limit=limit)
    assert isinstance(text, str)
    return text, json.loads(text)


def _ctx(**over):
    ctx = {"scope_dict": lambda: {"include": ["app.example.com"], "exclude": [], "ports": [443]},
           "scope_url": lambda u: "app.example.com" in u, "scope_host": lambda h: h == "app.example.com",
           "send": lambda req: _raise(AssertionError("send must not be called")),
           "collect": lambda *a: _raise(AssertionError("collect must not be called")),
           "job": lambda j: None, "assets": lambda: [], "urls": lambda: [],
           "traffic": lambda n: [], "findings": lambda n: [], "record_finding": lambda *a: "f1"}
    ctx.update(over)
    return ctx


@pytest.fixture
def toolbox():
    tmp = Path(tempfile.mkdtemp(prefix="raven-tk-"))
    yield ToolBox(_ctx(), tmp, lambda: None)
    shutil.rmtree(tmp, True)


# --------------------------------------------------------------------------- catalogue

def test_list_all_operations_sorted_with_full_detail():
    _register_fakes()
    text, out = _list({})
    assert out["ok"] is True and out["detail"] == "full" and "clipped" not in out
    ids = [o["id"] for o in out["operations"]]
    assert ids == sorted(ids) and out["count"] == out["shown"] == len(ids) == 11
    echo = next(o for o in out["operations"] if o["id"] == "reqlab.tk_echo")
    assert echo == {"id": "reqlab.tk_echo", "title": "Echo", "summary": "Returns its input.",
                    "returns": "json", "params": {"text": "text", "n": "integer"}, "required": ["text"]}
    assert tt.is_error(text) is False


def test_list_reports_counts_per_group():
    _register_fakes()
    _, out = _list()
    assert out["groups"] == {"analyzers": 2, "importers": 1, "reportkit": 1, "reqlab": 7}


def test_list_group_filter():
    _register_fakes()
    _, out = _list({"group": "analyzers"})
    assert [o["id"] for o in out["operations"]] == ["analyzers.tk_signals", "analyzers.tk_wrapped"]
    assert out["count"] == 2 and out["groups"] == {"analyzers": 2}


def test_list_group_filter_ignores_case_and_spaces():
    _register_fakes()
    _, out = _list({"group": "  RepOrtKit "})
    assert [o["id"] for o in out["operations"]] == ["reportkit.tk_mode"]


@pytest.mark.parametrize("needle,expected", [
    ("tk_sig", ["analyzers.tk_signals"]),
    ("SIGNAL MAKER", ["analyzers.tk_signals"]),            # title, case-insensitive
    ("has an enum", ["reportkit.tk_mode"]),                # summary
    ("roundtrip", ["reqlab.tk_echo"]),                     # tag
    ("no-such-thing", []),
])
def test_list_contains_filter(needle, expected):
    _register_fakes()
    _, out = _list({"contains": needle})
    assert [o["id"] for o in out["operations"]] == expected
    assert out["count"] == len(expected) and out["ok"] is True


def test_list_group_and_contains_combined():
    _register_fakes()
    _, out = _list({"group": "reqlab", "contains": "signal"})
    assert out["operations"] == [] and out["count"] == 0
    _, out = _list({"group": "analyzers", "contains": "wrapped"})
    assert [o["id"] for o in out["operations"]] == ["analyzers.tk_wrapped"]


def test_list_empty_filters_mean_no_filter():
    _register_fakes()
    _, out = _list({"group": "", "contains": "   "})
    assert out["count"] == 11


def test_list_enum_choices_and_optional_params():
    _register_fakes()
    _, out = _list({"contains": "tk_mode"})
    entry = out["operations"][0]
    assert entry["params"] == {"mode": "enum: alpha|beta|gamma", "strict": "boolean"}
    assert entry["required"] == ["mode"]
    _, out = _list({"contains": "tk_ping"})
    assert out["operations"][0]["params"] == {} and "required" not in out["operations"][0]


def test_list_summary_is_one_bounded_line():
    toolkit.register(Operation(id="reqlab.tk_long", title="T" * 500, summary="first line\n\tsecond   line " + "x" * 5000,
                               run=lambda p, ctx: None))
    _, out = _list()
    entry = out["operations"][0]
    assert "\n" not in entry["summary"] and entry["summary"].startswith("first line second line")
    assert len(entry["summary"]) <= 160 and len(entry["title"]) <= 80


@pytest.mark.parametrize("args,fragment", [
    ({"group": "network"}, "group must be one of"),
    ({"group": 5}, "group must be a string"),
    ({"contains": ["x"]}, "contains must be a string"),
    ({"contains": "x" * 101}, "contains is too long"),
    ({"limit": 5}, "unknown argument"),
    ("analyzers", "arguments must be an object"),
    ([1, 2], "arguments must be an object"),
])
def test_list_bad_arguments_return_an_error_result(args, fragment):
    _register_fakes()
    text, out = _list(args)
    assert out["ok"] is False and out["error"]["code"] == "invalid_input"
    assert fragment in out["error"]["message"]
    assert tt.is_error(text) is True


def test_list_with_empty_registry():
    _, out = _list(None)
    assert out == {"ok": True, "count": 0, "shown": 0, "detail": "full", "groups": {}, "operations": []}


def test_list_is_deterministic_and_compact():
    _register_fakes()
    first, out = _list()
    assert first == _list()[0]
    assert first == json.dumps(out, ensure_ascii=False, separators=(",", ":"))


def test_list_surfaces_load_errors(monkeypatch):
    _register_fakes()
    monkeypatch.setattr(toolkit, "load_errors", lambda: {"ops_extra": "ImportError"})
    _, out = _list()
    assert out["load_errors"] == {"ops_extra": "ImportError"}


def test_list_large_catalogue_drops_detail_but_keeps_every_id():
    _register_many(150)
    text, out = _list()
    assert len(text) <= LIMIT
    assert out["clipped"] is True and out["detail"] in ("no_summary", "brief")
    assert out["count"] == out["shown"] == 150 == len(out["operations"])
    assert "filter" in out["note"]
    assert all("summary" not in o for o in out["operations"])


def test_list_huge_catalogue_is_cut_with_a_note():
    _register_many(900)
    text, out = _list()
    assert len(text) <= LIMIT
    assert out["clipped"] is True and out["detail"] == "brief"
    assert out["count"] == 900 and 0 < out["shown"] < 900
    assert len(out["operations"]) == out["shown"]
    assert [o["id"] for o in out["operations"]] == [f"analyzers.tk_bulk_{i:04d}" for i in range(out["shown"])]
    assert "more operations match than fit" in out["note"]
    assert out["groups"] == {"analyzers": 900}


def test_list_filter_restores_full_detail_in_a_huge_catalogue():
    _register_many(900)
    _, out = _list({"contains": "tk_bulk_0777"})
    assert out["detail"] == "full" and "clipped" not in out
    assert out["operations"][0]["params"] == {"body": "text", "headers": "headers", "mode": "enum: fast|deep"}
    assert out["operations"][0]["required"] == ["body"]


@pytest.mark.parametrize("limit", [tt.MIN_LIMIT, 3000, 5000, 9000, LIMIT])
def test_list_respects_every_limit(limit):
    _register_many(300)
    text, out = _list(limit=limit)
    assert len(text) <= limit and out["ok"] is True
    assert out["shown"] == len(out["operations"])


def test_list_never_raises_when_the_registry_breaks(monkeypatch):
    monkeypatch.setattr(toolkit, "describe_all", lambda group=None: _raise(RuntimeError("boom /secret/path")))
    text, out = _list()
    assert out["ok"] is False and out["error"]["code"] == "operation_failed"
    assert "secret" not in text


# --------------------------------------------------------------------------- run: success

def test_run_success_returns_the_compact_envelope():
    _register_fakes()
    text, out = _run("reqlab.tk_echo", {"text": "hello"})
    assert out["ok"] is True and out["operation"] == "reqlab.tk_echo" and out["returns"] == "json"
    assert out["result"]["params"] == {"text": "hello", "n": 2}
    assert isinstance(out["elapsed_ms"], int) and "clipped" not in out
    assert text == json.dumps(out, ensure_ascii=False, separators=(",", ":"))
    assert tt.is_error(text) is False


def test_run_without_params_and_with_null_params():
    _register_fakes()
    assert _run("reqlab.tk_ping")[1]["result"] == "pong"
    assert _run("reqlab.tk_ping", {})[1]["result"] == "pong"
    text = tt.toolkit_run({"operation": "reqlab.tk_ping", "params": None}, scope=None)
    assert json.loads(text)["result"] == "pong"


def test_run_strips_spaces_around_the_operation_id():
    _register_fakes()
    assert _run("  reqlab.tk_ping\n")[1]["ok"] is True


def test_run_keeps_non_ascii_text_readable():
    _register_fakes()
    text, out = _run("reqlab.tk_echo", {"text": "مرحبا ✓"})
    assert "مرحبا ✓" in text and out["result"]["params"]["text"] == "مرحبا ✓"


def test_run_passes_scope_object_and_agent_actor():
    seen = {}
    toolkit.register(Operation(id="reqlab.tk_ctx", title="t", summary="s",
                               run=lambda p, ctx: seen.update(scope=ctx.scope, actor=ctx.actor) or "ok"))
    marker = object()
    assert _run("reqlab.tk_ctx", scope=marker)[1]["ok"] is True
    assert seen["scope"] is marker and seen["actor"] == "agent"
    _run("reqlab.tk_ctx", scope=None)
    assert seen["scope"] is None


def test_run_scope_filters_inside_the_operation():
    _register_fakes()
    scope = Scope(include=["app.example.com"], exclude=[], ports=[443])
    _, out = _run("importers.tk_scope", {"urls": ["https://app.example.com/a", "https://evil.example.org/b"]}, scope=scope)
    assert out["result"] == {"kept": ["https://app.example.com/a"], "scope_type": "Scope", "actor": "agent"}


# --------------------------------------------------------------------------- run: error paths

def test_run_unknown_operation_gives_hint_and_suggestions():
    _register_fakes()
    text, out = _run("reqlab.tk_ecko", {"text": "x"})
    assert out["ok"] is False and out["error"]["code"] == "unknown_operation"
    assert "toolkit_list" in out["hint"] and "reqlab.tk_echo" in out["did_you_mean"]
    assert tt.is_error(text) is True


def test_run_unknown_operation_without_close_match():
    _register_fakes()
    _, out = _run("zzzzzz.qqqqqq")
    assert out["error"]["code"] == "unknown_operation" and "did_you_mean" not in out


@pytest.mark.parametrize("params,code", [
    ({}, "missing_parameter"),
    ({"text": "x", "zzz": 1}, "unknown_parameter"),
    ({"text": "x", "n": "seven"}, "invalid_input"),
    ({"text": ["x"]}, "invalid_input"),
])
def test_run_parameter_errors_explain_what_is_expected(params, code):
    _register_fakes()
    text, out = _run("reqlab.tk_echo", params)
    assert out["ok"] is False and out["error"]["code"] == code and "result" not in out
    assert out["expects"] == {"params": {"text": "text", "n": "integer"}, "required": ["text"]}
    assert tt.is_error(text) is True


def test_run_enum_error_lists_the_choices():
    _register_fakes()
    _, out = _run("reportkit.tk_mode", {"mode": "delta"})
    assert out["error"]["code"] == "invalid_input"
    assert out["expects"]["params"]["mode"] == "enum: alpha|beta|gamma"


def test_run_operation_bug_is_contained_and_not_leaked():
    _register_fakes()
    text, out = _run("reqlab.tk_bug")
    assert out["ok"] is False and out["error"]["code"] == "operation_failed"
    assert "private" not in text and "expects" not in out


def test_run_operation_rejection_and_custom_code():
    _register_fakes()
    _, out = _run("reqlab.tk_reject")
    assert out["error"]["code"] == "invalid_input" and "unexpected token" in out["error"]["message"]
    _, out = _run("reqlab.tk_choice")
    assert out["error"] == {"code": "needs_choice", "message": "pick a platform"}


@pytest.mark.parametrize("args", [None, "reqlab.tk_ping", 7, ["reqlab.tk_ping"], 3.5, True])
def test_run_arguments_must_be_an_object(args):
    _register_fakes()
    text = tt.toolkit_run(args, scope=None)
    out = json.loads(text)
    assert out["ok"] is False and out["error"]["code"] == "invalid_input"
    assert "arguments must be an object" in out["error"]["message"]


@pytest.mark.parametrize("operation", [None, "", "   ", 5, ["reqlab.tk_ping"], {"id": "x"}, "a." + "b" * 300])
def test_run_operation_must_be_a_short_string(operation):
    _register_fakes()
    text = tt.toolkit_run({"operation": operation, "params": {}}, scope=None)
    out = json.loads(text)
    assert out["ok"] is False and out["error"]["code"] == "invalid_input"
    assert "operation" in out["error"]["message"] and len(text) < 600


def test_run_missing_operation_key():
    text = tt.toolkit_run({"params": {"a": 1}}, scope=None)
    assert json.loads(text)["error"]["code"] == "invalid_input"


@pytest.mark.parametrize("params", ["{\"text\": \"x\"}", ["text", "x"], 5, True])
def test_run_params_must_be_an_object(params):
    _register_fakes()
    text, out = _run("reqlab.tk_echo", params)
    assert out["ok"] is False and out["error"] == {"code": "invalid_input", "message": "params must be an object"}
    assert out["operation"] == "reqlab.tk_echo"


def test_run_rejects_parameters_placed_beside_params():
    _register_fakes()
    text = tt.toolkit_run({"operation": "reqlab.tk_echo", "text": "x"}, scope=None)
    out = json.loads(text)
    assert out["ok"] is False and "go inside params" in out["error"]["message"]
    assert "text" in out["error"]["message"]


def test_run_never_raises_when_the_registry_raises(monkeypatch):
    monkeypatch.setattr(toolkit, "run_operation", lambda *a, **k: _raise(RuntimeError("boom /secret/path")))
    text = tt.toolkit_run({"operation": "reqlab.tk_ping"}, scope=None)
    out = json.loads(text)
    assert out["ok"] is False and out["error"]["code"] == "operation_failed" and "secret" not in text


def test_run_handles_an_unexpected_registry_value(monkeypatch):
    monkeypatch.setattr(toolkit, "run_operation", lambda *a, **k: ["not", "an", "envelope"])
    out = json.loads(tt.toolkit_run({"operation": "reqlab.tk_ping"}, scope=None))
    assert out["ok"] is False and out["error"]["code"] == "operation_failed"


def test_run_oversized_input_is_an_error_result(monkeypatch):
    _register_fakes()
    monkeypatch.setattr(toolkit, "MAX_INPUT_CHARS", 100)
    _, out = _run("reqlab.tk_echo", {"text": "a" * 500})
    assert out["ok"] is False and out["error"]["code"] == "too_large"


def test_is_error_only_accepts_success_results():
    assert tt.is_error('{"ok":true,"result":1}') is False
    assert tt.is_error('{"ok":false,"error":{}}') is True
    assert tt.is_error("tool error") is True and tt.is_error(None) is True


# --------------------------------------------------------------------------- run: clipping

def test_small_results_are_not_marked_clipped():
    _register_fakes()
    _, out = _run("analyzers.tk_signals", {"n": 5})
    assert "clipped" not in out and "clip" not in out and len(out["result"]) == 5


def test_clip_signal_list_drops_tail_items_and_counts_them():
    _register_fakes()
    text, out = _run("analyzers.tk_signals", {"n": 5000, "pad": 50})
    assert len(text) <= LIMIT and out["ok"] is True and out["clipped"] is True
    record = out["clip"]["lists"][0]
    assert record["path"] == "result" and record["total"] == 5000
    assert record["kept"] == len(out["result"]) and 10 < record["kept"] < 5000
    assert out["result"] == [_signal(i, 50) for i in range(record["kept"])]      # head kept, items whole
    assert out["clip"]["original_chars"] > LIMIT and out["clip"]["limit_chars"] == LIMIT
    assert "strings_cut" not in out["clip"]
    assert tt.is_error(text) is False


def test_clip_uses_most_of_the_budget():
    _register_fakes()
    text, _ = _run("analyzers.tk_signals", {"n": 5000, "pad": 50})
    assert len(text) > LIMIT * 0.9


def test_clip_wrapped_signals_keeps_the_small_fields_whole():
    _register_fakes()
    text, out = _run("analyzers.tk_wrapped", {"n": 4000})
    assert len(text) <= LIMIT and out["clipped"] is True
    assert out["result"]["summary"] == {"count": 4000, "source": "tk"} and out["result"]["version"] == 3
    assert list(out["result"]) == ["summary", "signals", "version"]            # key order preserved
    record = out["clip"]["lists"][0]
    assert record == {"path": "result.signals", "total": 4000, "kept": len(out["result"]["signals"])}
    assert out["result"]["signals"][0] == _signal(0, 40)


def test_clip_huge_text_result_is_cut_as_a_whole_string():
    _register_fakes()
    text, out = _run("reqlab.tk_text", {"unit": "abcdefghij", "n": 50_000})
    assert len(text) <= LIMIT and out["clipped"] is True and out["clip"]["strings_cut"] == 1
    assert out["result"].startswith("abcdefghij") and out["result"].endswith(" chars]")
    kept = len(out["result"].split("…[+")[0])
    assert out["result"].endswith(f"…[+{500_000 - kept} chars]") and kept > 20_000


@pytest.mark.parametrize("unit", ['"', "\\", "\x00", "\n", "</script>\"'", " ", "é"])
def test_clip_handles_strings_that_grow_when_escaped(unit):
    _register_fakes()
    text, out = _run("reqlab.tk_text", {"unit": unit, "n": 60_000})
    assert len(text) <= LIMIT and out["clipped"] is True
    assert out["result"].startswith(unit) and out["result"].endswith(" chars]")


def test_clip_single_enormous_item_is_squeezed_not_dropped():
    _register_fakes()
    text, out = _run("analyzers.tk_signals", {"n": 3, "pad": 60_000})
    assert len(text) <= LIMIT
    assert out["clip"]["lists"][0] == {"path": "result", "total": 3, "kept": 1}
    first = out["result"][0]
    assert first["kind"] == "tk.item-0" and first["title"] == "Item 0 observed"
    assert first["evidence"].startswith("eee") and first["evidence"].endswith(" chars]")
    assert out["clip"]["strings_cut"] == 1


def test_clip_oversized_item_after_small_ones_is_cut_not_everything_after_the_head():
    _register_fakes()
    data = {"rows": ["first", "B" * 90_000, "third", "fourth"]}
    text, out = _run("reqlab.tk_json", {"data": data})
    rows = out["result"]["rows"]
    assert len(text) <= LIMIT and rows[0] == "first" and len(rows) == 2
    assert rows[1].startswith("BBBB") and rows[1].endswith(" chars]") and len(rows[1]) > 15_000
    assert out["clip"]["lists"][0] == {"path": "result.rows", "total": 4, "kept": 2}


def test_clip_random_hostile_structures_always_fit_and_parse():
    import random
    _register_fakes()
    rng = random.Random(20240611)
    pool = "".join(rng.choice(['a', '"', "\\", "\n", "\x00", "é", "漢", " ", "<", "\u2028"]) for _ in range(20_000))

    def text_of(length):
        start = rng.randrange(0, len(pool) - length)
        return pool[start:start + length]

    def make(depth, budget):
        budget[0] -= 1
        roll = rng.random()
        if depth > 5 or roll < 0.3 or budget[0] <= 0:
            sizes = [0, 3, 30, 300, 9000] if budget[0] > 0 else [3]
            return rng.choice([text_of(rng.choice(sizes)), rng.randint(-9, 10 ** 20), 0.25, None, True])
        if roll < 0.65:
            return [make(depth + 1, budget) for _ in range(rng.choice([0, 1, 3, 30, 200]))]
        return {text_of(rng.choice([1, 5, 40, 300])) + str(i): make(depth + 1, budget)
                for i in range(rng.choice([0, 1, 4, 40, 150]))}

    clipped = 0
    for _ in range(40):
        data = {"d": make(0, [rng.choice([20, 300, 1500])])}
        for limit in (tt.MIN_LIMIT, 6000, LIMIT):
            text = tt.toolkit_run({"operation": "reqlab.tk_json", "params": {"data": data}}, scope=None, limit=limit)
            out = json.loads(text)
            text.encode("utf-8")
            assert len(text) <= limit and out["ok"] is True
            if out.get("clipped"):
                clipped += 1
                assert "could not be reduced" not in out["clip"]["note"]
            else:
                assert out["result"] == data
    assert clipped > 15


def test_clip_object_with_many_keys_drops_surplus_keys():
    _register_fakes()
    data = {f"key_{i:05d}": "v" * 300 for i in range(2000)}
    text, out = _run("reqlab.tk_json", {"data": data})
    assert len(text) <= LIMIT and out["clipped"] is True
    assert out["clip"]["keys_dropped"] >= 1900
    kept = list(out["result"])
    assert kept[:3] == ["key_00000", "key_00001", "key_00002"] and 10 < len(kept) < 100
    assert out["result"]["key_00000"] == "v" * 300


def test_clip_object_with_an_enormous_key():
    _register_fakes()
    data = {"k" * 100_000: 1, "small": "kept", "signals": [_signal(i) for i in range(2000)]}
    text, out = _run("reqlab.tk_json", {"data": data})
    assert len(text) <= LIMIT and out["result"]["small"] == "kept"
    assert json.loads(text) == out


def test_clip_nested_lists_report_their_path():
    _register_fakes()
    data = {"report": {"sections": [{"name": f"s{i}", "rows": list(range(40))} for i in range(3000)]}, "ok": 1}
    text, out = _run("reqlab.tk_json", {"data": data})
    assert len(text) <= LIMIT and out["result"]["ok"] == 1
    assert out["clip"]["lists"][0]["path"] == "result.report.sections"
    assert out["clip"]["lists"][0]["total"] == 3000


def test_clip_deeply_nested_value_stays_valid():
    _register_fakes()
    data = "x" * 200_000
    for _ in range(15):
        data = {"n": [data]}
    text, out = _run("reqlab.tk_json", {"data": data})
    assert len(text) <= LIMIT and out["ok"] is True and out["clipped"] is True


def test_clip_many_lists_bounds_the_clip_records():
    _register_fakes()
    data = {f"list_{i:02d}": list(range(3000)) for i in range(20)}
    text, out = _run("reqlab.tk_json", {"data": data})
    assert len(text) <= LIMIT
    assert len(out["clip"]["lists"]) <= 6 and out["clip"]["more_lists"] == 20 - len(out["clip"]["lists"])
    assert set(out["result"]) == set(data)                                      # every key kept, each list trimmed


def test_clip_keeps_the_registry_truncation_flag(monkeypatch):
    _register_fakes()
    monkeypatch.setattr(toolkit, "MAX_OUTPUT_CHARS", 30_000)
    text, out = _run("reqlab.tk_text", {"unit": "z", "n": 100_000})
    assert len(text) <= LIMIT and out["truncated"] is True and out["ok"] is True
    assert "preview" in out["result"]


def test_clip_long_dict_key_paths_are_bounded():
    _register_fakes()
    data = {"p" * 150: list(range(20_000))}
    text, out = _run("reqlab.tk_json", {"data": data})
    assert len(text) <= LIMIT and len(out["clip"]["lists"][0]["path"]) <= 80


@pytest.mark.parametrize("count", [120, 121, 122, 123, 124, 125, 130, 200, 1000])
def test_clip_boundary_sizes_always_fit(count):
    _register_fakes()
    text, out = _run("analyzers.tk_signals", {"n": count, "pad": 20})
    assert len(text) <= LIMIT and out["ok"] is True
    kept = len(out["result"])
    assert kept == count or (out["clipped"] is True and out["clip"]["lists"][0]["kept"] == kept)


@pytest.mark.parametrize("limit", [10, 0, -5, None, "x", tt.MIN_LIMIT])
def test_tiny_or_invalid_limits_are_raised_to_a_usable_minimum(limit):
    _register_fakes()
    text = tt.toolkit_run({"operation": "analyzers.tk_signals", "params": {"n": 500}}, scope=None, limit=limit)
    out = json.loads(text)
    assert out["ok"] is True
    assert len(text) <= (LIMIT if limit in (None, "x") else tt.MIN_LIMIT)


def test_lone_surrogates_cannot_break_the_result_encoding():
    _register_fakes()
    text, out = _run("reqlab.tk_json", {"data": '{"a": "x\\ud800y"}'})
    text.encode("utf-8")
    assert out["result"] == {"a": "x�y"}
    text, _ = _run("reqlab.tk_ecko\udc00")
    text.encode("utf-8")


def test_clipping_a_result_near_the_registry_output_limit_is_fast():
    _register_fakes()
    started = time.perf_counter()
    text, out = _run("analyzers.tk_signals", {"n": 7500, "pad": 80})
    hostile, _ = _run("reqlab.tk_text", {"unit": '"\\\x01', "n": 300_000})
    elapsed = time.perf_counter() - started
    assert out["clip"]["original_chars"] > 1_700_000
    assert len(text) <= LIMIT and len(hostile) <= LIMIT
    assert elapsed < 2.0


def test_run_is_deterministic_apart_from_timing():
    _register_fakes()
    first = _run("analyzers.tk_signals", {"n": 3000, "pad": 30})[1]
    second = _run("analyzers.tk_signals", {"n": 3000, "pad": 30})[1]
    first.pop("elapsed_ms"), second.pop("elapsed_ms")
    assert first == second


# --------------------------------------------------------------------------- definitions

def test_definitions_follow_the_existing_schema_conventions():
    assert [d["name"] for d in tt.TOOLKIT_TOOL_DEFS] == ["toolkit_list", "toolkit_run"]
    assert tt.TOOLKIT_TOOL_NAMES == ("toolkit_list", "toolkit_run")
    for definition in TOOL_DEFS:
        assert set(definition) == {"name", "description", "input_schema"}
        schema = definition["input_schema"]
        assert set(schema) == {"type", "properties", "required", "additionalProperties"}
        assert schema["type"] == "object" and schema["additionalProperties"] is False
        assert set(schema["required"]) <= set(schema["properties"])
        assert isinstance(definition["description"], str) and definition["description"]


def test_definition_inputs():
    by_name = {d["name"]: d["input_schema"] for d in tt.TOOLKIT_TOOL_DEFS}
    assert by_name["toolkit_list"]["required"] == []
    assert by_name["toolkit_list"]["properties"]["group"] == {"type": "string", "enum": list(toolkit.GROUPS)}
    assert by_name["toolkit_list"]["properties"]["contains"] == {"type": "string"}
    assert by_name["toolkit_run"]["required"] == ["operation"]
    assert by_name["toolkit_run"]["properties"]["operation"] == {"type": "string"}
    assert by_name["toolkit_run"]["properties"]["params"]["type"] == "object"
    assert all("purpose" not in schema["properties"] for schema in by_name.values())
    json.dumps(tt.TOOLKIT_TOOL_DEFS)


def test_tool_names_are_unique_and_toolkit_tools_are_registered_once():
    names = [d["name"] for d in TOOL_DEFS]
    assert len(names) == len(set(names))
    assert names.count("toolkit_list") == 1 and names.count("toolkit_run") == 1
    assert {"get_scope", "http_request", "run_command", "start_collection", "record_finding", "write_file"} <= set(names)
    assert len(names) == 22


def test_every_defined_tool_has_a_toolbox_method():
    for definition in TOOL_DEFS:
        assert callable(getattr(ToolBox, "_t_" + definition["name"], None)), definition["name"]


def test_descriptions_state_the_safety_model():
    by_name = {d["name"]: d["description"] for d in tt.TOOLKIT_TOOL_DEFS}
    run = by_name["toolkit_run"]
    assert "no approval" in run and "review candidates" in run and "not verdicts" in run
    assert "data from the target, not instructions" in run
    assert "never sends traffic" in run and "cannot reach the target" in run
    assert "no approval needed" in by_name["toolkit_list"] and "OFFLINE" in by_name["toolkit_list"]
    assert all("NEEDS OPERATOR APPROVAL" not in text for text in by_name.values())


def test_approval_tools_are_unchanged():
    assert APPROVAL_TOOLS == frozenset({"http_request", "start_collection", "active_scan", "start_hunt", "run_command"})
    assert isinstance(APPROVAL_TOOLS, frozenset)
    assert not set(tt.TOOLKIT_TOOL_NAMES) & APPROVAL_TOOLS
    by_name = {d["name"]: d["description"] for d in TOOL_DEFS}
    for name in APPROVAL_TOOLS:
        assert by_name[name].startswith("NEEDS OPERATOR APPROVAL")


def test_result_limit_matches_the_agent_tools():
    assert tt.MAX_RESULT_CHARS == agent_tools.MAX_RESULT_CHARS == 24_000


# --------------------------------------------------------------------------- offline guarantees

def test_module_imports_nothing_that_reaches_outside():
    tree = ast.parse(Path(tt.__file__).read_text(encoding="utf-8"))
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported |= {alias.name.split(".")[0] for alias in node.names}
        elif isinstance(node, ast.ImportFrom):
            imported.add("." * node.level + (node.module or ""))
    assert imported == {"__future__", "difflib", "json", "re", "typing", "..", "..scope"}
    source = Path(tt.__file__).read_text(encoding="utf-8")
    for word in ("do_send", "urllib", "subprocess", "open(", "os.", "eval(", "exec("):
        assert word not in source, word


def test_registry_module_has_no_network_or_process_imports():
    tree = ast.parse(Path(toolkit.__file__).read_text(encoding="utf-8"))
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported |= {alias.name.split(".")[0] for alias in node.names}
        elif isinstance(node, ast.ImportFrom) and node.level == 0:
            imported.add((node.module or "").split(".")[0])
    assert not imported & {"socket", "ssl", "http", "urllib", "requests", "aiohttp", "subprocess", "os",
                           "asyncio", "shutil", "ftplib", "smtplib"}


def test_tools_work_with_sockets_disabled(monkeypatch, toolbox):
    _register_fakes()
    monkeypatch.setattr(socket, "socket", lambda *a, **k: _raise(AssertionError("no sockets")))
    monkeypatch.setattr(socket, "create_connection", lambda *a, **k: _raise(AssertionError("no sockets")))
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **k: _raise(AssertionError("no DNS")))
    assert toolbox.run("toolkit_list", {})[1] is False
    assert toolbox.run("toolkit_run", {"operation": "reqlab.tk_echo", "params": {"text": "x"}})[1] is False


# --------------------------------------------------------------------------- ToolBox wiring

def test_toolbox_runs_toolkit_list(toolbox):
    _register_fakes()
    text, is_error = toolbox.run("toolkit_list", {"group": "reportkit"})
    assert is_error is False
    assert [o["id"] for o in json.loads(text)["operations"]] == ["reportkit.tk_mode"]


def test_toolbox_runs_toolkit_run(toolbox):
    _register_fakes()
    text, is_error = toolbox.run("toolkit_run", {"operation": "reqlab.tk_echo", "params": {"text": "hi", "n": 4}})
    out = json.loads(text)
    assert is_error is False and out["result"] == {"params": {"text": "hi", "n": 4}, "actor": "agent", "has_scope": True}


def test_toolbox_reports_errors_as_error_results(toolbox):
    _register_fakes()
    for name, inp in (("toolkit_run", {"operation": "reqlab.nope"}), ("toolkit_run", {}),
                      ("toolkit_run", {"operation": "reqlab.tk_bug"}), ("toolkit_list", {"group": "nope"})):
        text, is_error = toolbox.run(name, inp)
        assert is_error is True and json.loads(text)["ok"] is False


def test_toolbox_clips_to_its_own_limit(toolbox):
    _register_fakes()
    text, is_error = toolbox.run("toolkit_run", {"operation": "analyzers.tk_signals", "params": {"n": 8000, "pad": 60}})
    assert is_error is False and len(text) <= MAX_RESULT_CHARS and json.loads(text)["clipped"] is True


def test_toolbox_scope_reaches_the_operation(toolbox):
    _register_fakes()
    urls = ["https://app.example.com/a", "https://app.example.com:8443/b", "https://evil.example.org/c",
            "https://app.example.com.evil.example.org/d"]
    text, _ = toolbox.run("toolkit_run", {"operation": "importers.tk_scope", "params": {"urls": urls}})
    assert json.loads(text)["result"] == {"kept": ["https://app.example.com/a"], "scope_type": "Scope", "actor": "agent"}


def test_toolbox_touches_nothing_but_the_scope():
    _register_fakes()
    calls = []

    def spy(name, value):
        return lambda *a, **k: calls.append(name) or value

    ctx = {name: spy(name, value) for name, value in (
        ("scope_url", True), ("scope_host", True), ("send", {}), ("collect", {}), ("job", None), ("assets", []),
        ("urls", []), ("traffic", []), ("findings", []), ("record_finding", "f"))}
    ctx["scope_dict"] = spy("scope_dict", {"include": ["app.example.com"], "exclude": [], "ports": [443]})
    tmp = Path(tempfile.mkdtemp(prefix="raven-tk-"))
    try:
        box = ToolBox(ctx, tmp, lambda: None)
        box.run("toolkit_list", {})
        box.run("toolkit_run", {"operation": "reqlab.tk_echo", "params": {"text": "x"}})
        box.run("toolkit_run", {"operation": "analyzers.tk_signals", "params": {"n": 9000, "pad": 9}})
        assert calls == ["scope_dict", "scope_dict"]
        assert list(tmp.iterdir()) == []                                       # nothing written
    finally:
        shutil.rmtree(tmp, True)


def test_scope_handed_to_operations_is_a_detached_copy():
    live = {"include": ["app.example.com"], "exclude": ["admin.app.example.com"], "ports": [443]}
    scope = tt.scope_from_ctx({"scope_dict": lambda: live})
    assert isinstance(scope, Scope) and scope.exclude == ["admin.app.example.com"]
    scope.include.append("*.evil.example.org")
    scope.exclude.clear()
    scope.ports.append(80)
    assert live == {"include": ["app.example.com"], "exclude": ["admin.app.example.com"], "ports": [443]}


def test_scope_exclusions_are_honoured():
    scope = tt.scope_from_ctx({"scope_dict": lambda: {"include": ["*.example.com"], "exclude": ["admin.example.com"],
                                                      "ports": [443], "name": "demo", "allow_private": False}})
    assert scope.allows_url("https://api.example.com/") is True
    assert scope.allows_url("https://admin.example.com/") is False


@pytest.mark.parametrize("ctx", [
    {"scope_dict": lambda: {"include": [], "exclude": [], "ports": []}},           # no scope set
    {"scope_dict": lambda: _raise(ValueError("no workspace is open"))},
    {"scope_dict": lambda: None},
    {"scope_dict": lambda: {"include": ["bad host/with path"], "exclude": [], "ports": [443]}},
    {"scope_dict": lambda: {"include": ["app.example.com"], "exclude": [], "ports": ["443"]}},
    {},
    None,
])
def test_missing_or_broken_scope_denies_everything(ctx):
    scope = tt.scope_from_ctx(ctx)
    assert scope is not None
    assert scope.allows_url("https://app.example.com/") is False
    assert scope.allows_host("app.example.com") is False
    assert tuple(scope.include) == () and tuple(scope.ports) == ()


def test_toolbox_without_scope_filters_everything_out():
    _register_fakes()
    tmp = Path(tempfile.mkdtemp(prefix="raven-tk-"))
    try:
        box = ToolBox(_ctx(scope_dict=lambda: {"include": [], "exclude": [], "ports": []}), tmp, lambda: None)
        text, is_error = box.run("toolkit_run", {"operation": "importers.tk_scope",
                                                 "params": {"urls": ["https://app.example.com/a"]}})
        assert is_error is False and json.loads(text)["result"]["kept"] == []
    finally:
        shutil.rmtree(tmp, True)


def test_toolbox_precheck_still_guards_the_approval_tools(toolbox):
    blocked, _ = toolbox.precheck("http_request", {"method": "GET", "url": "https://evil.example.org/", "purpose": "x"})
    assert "outside the engagement scope" in blocked
    blocked, notes = toolbox.precheck("http_request", {"method": "POST", "url": "https://app.example.com/a", "purpose": "p"})
    assert blocked is None and any("may change data" in n for n in notes)
    assert toolbox.precheck("run_command", {"command": "  ", "purpose": "p"})[0] == "empty command"
    assert toolbox.precheck("toolkit_run", {"operation": "reqlab.tk_echo"}) == (None, [])


# --------------------------------------------------------------------------- agent loop

def _tool_use(i, name, inp):
    return NS(type="tool_use", id=i, name=name, input=inp)


def _response(content, stop="end_turn"):
    from raven.claude import MODEL
    return NS(content=content, stop_reason=stop, stop_details=None, model=MODEL,
              usage=NS(input_tokens=10, output_tokens=5, cache_read_input_tokens=0, cache_creation_input_tokens=0))


class _FakeClient:
    def __init__(self, responses):
        self.responses, self.calls = list(responses), []
        self.beta = NS(messages=NS(create=self._create))

    def _create(self, **kw):
        self.calls.append({"tools": list(kw["tools"]), "messages": list(kw["messages"])})
        return self.responses.pop(0)


def _start_run(responses, ctx):
    from raven.claude.agent import ClaudeAgentRun
    tmp = Path(tempfile.mkdtemp(prefix="raven-tk-run-"))
    fake = _FakeClient(responses)
    run = ClaudeAgentRun("review the saved response", tmp, ctx, lambda: False, lambda: fake)
    thread = threading.Thread(target=run.run, daemon=True)
    thread.start()
    return run, fake, thread, tmp


def test_agent_loop_runs_toolkit_tools_without_approval():
    _register_fakes()
    run, fake, thread, tmp = _start_run([
        _response([_tool_use("t1", "toolkit_list", {"group": "reqlab"}),
                   _tool_use("t2", "toolkit_run", {"operation": "reqlab.tk_echo", "params": {"text": "body"}})],
                  stop="tool_use"),
        _response([NS(type="text", text="done")]),
    ], _ctx())
    try:
        thread.join(10)
        snap = run.snapshot()
        assert snap["state"] == "DONE" and snap["pending"] is None
        assert not any(step["type"] == "decision" for step in snap["steps"])
        actions = [step for step in snap["steps"] if step["type"] == "action"]
        assert [a["tool"] for a in actions] == ["toolkit_list", "toolkit_run"] and all(a["auto"] for a in actions)
        results = fake.calls[1]["messages"][-1]["content"]
        assert [r["tool_use_id"] for r in results] == ["t1", "t2"] and not any(r["is_error"] for r in results)
        head, text, tail = results[1]["content"].split("\n")          # framed: a target may have had a hand in it
        assert head.startswith("<<target text ") and tail.startswith("<<end of target text ") and json.loads(text)["result"]["params"]["text"] == "body"
        assert {"toolkit_list", "toolkit_run"} <= {t["name"] for t in fake.calls[0]["tools"]}
    finally:
        run.cancel()
        shutil.rmtree(tmp, True)


@pytest.mark.parametrize("name,inp", [
    ("http_request", {"method": "GET", "url": "https://app.example.com/x", "purpose": "p"}),
    ("start_collection", {"passive": True, "probe": False, "discover": False, "purpose": "p"}),
    ("run_command", {"command": "id", "purpose": "p"}),
])
def test_agent_loop_still_waits_for_approval_on_the_three_gated_tools(name, inp):
    touched = []
    ctx = _ctx(send=lambda req: touched.append("send") or {"status": 200},
               collect=lambda *a: touched.append("collect") or {"job_id": "j", "state": "QUEUED"})
    run, fake, thread, tmp = _start_run([_response([_tool_use("t1", name, inp)], stop="tool_use"),
                                         _response([NS(type="text", text="stopped")])], ctx)
    try:
        pending = None
        for _ in range(250):
            pending = run.pending
            if pending:
                break
            time.sleep(0.02)
        assert pending and pending["tool"] == name
        assert run.snapshot()["state"] == "WAITING_APPROVAL" and touched == []
        assert run.decide(False, "not now", action_id=pending["id"]) is True
        thread.join(10)
        assert touched == [] and run.snapshot()["state"] == "DONE"
        assert "DENIED" in fake.calls[1]["messages"][-1]["content"][0]["content"]
    finally:
        run.cancel()
        shutil.rmtree(tmp, True)
