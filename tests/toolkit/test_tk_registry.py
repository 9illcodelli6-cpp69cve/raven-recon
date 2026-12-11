import dataclasses
import json

import pytest

from raven import toolkit
from raven.toolkit import OpContext, Operation, Param, ToolkitError


@pytest.fixture(autouse=True)
def _clean_registry():
    toolkit.reset_registry()
    yield
    toolkit.reset_registry()


def _echo_op(op_id="reqlab.tk_echo", **kw):
    return Operation(
        id=op_id, title="Echo", summary="Returns its input.",
        run=lambda p, ctx: {"params": p, "has_scope": ctx.scope is not None},
        params=(Param("text", "text", required=True), Param("n", "integer", default=2),
                Param("mode", "enum", choices=("a", "b"), default="a"),
                Param("flag", "boolean", default=False), Param("ratio", "number"),
                Param("data", "json"), Param("headers", "headers"), Param("items", "list")),
        **kw)


def test_register_list_get_unregister():
    op = toolkit.register(_echo_op())
    assert toolkit.get_operation(op.id) is op
    assert op in toolkit.list_operations()
    assert op in toolkit.list_operations("reqlab")
    assert op not in toolkit.list_operations("analyzers")
    with pytest.raises(ValueError):
        toolkit.register(_echo_op())
    toolkit.register(_echo_op(), replace_existing=True)
    assert toolkit.unregister(op.id) is True
    assert toolkit.unregister(op.id) is False
    assert toolkit.get_operation(op.id) is None


@pytest.mark.parametrize("bad", ["echo", "Reqlab.echo", "unknown.echo", "reqlab.", "reqlab.Echo", "", "reqlab.a b"])
def test_bad_operation_ids_rejected(bad):
    with pytest.raises(ValueError):
        _echo_op(bad)


def test_param_validation_at_definition():
    with pytest.raises(ValueError):
        Param("Bad Name")
    with pytest.raises(ValueError):
        Param("x", "nope")
    with pytest.raises(ValueError):
        Param("x", "enum")
    with pytest.raises(ValueError):
        Operation(id="reqlab.dup", title="t", summary="s", run=lambda p, c: 1,
                  params=(Param("a"), Param("a")))


def test_run_success_envelope_and_defaults():
    toolkit.register(_echo_op())
    out = toolkit.run_operation("reqlab.tk_echo", {"text": "hello"})
    assert out["ok"] is True and out["operation"] == "reqlab.tk_echo"
    assert out["result"]["params"]["text"] == "hello"
    assert out["result"]["params"]["n"] == 2
    assert out["result"]["params"]["mode"] == "a"
    assert out["result"]["has_scope"] is False
    assert isinstance(out["elapsed_ms"], int)
    json.dumps(out)


def test_coercion_of_each_type():
    toolkit.register(_echo_op())
    out = toolkit.run_operation("reqlab.tk_echo", {
        "text": "x", "n": "7", "mode": "b", "flag": "yes", "ratio": "0.5",
        "data": '{"a": [1, 2]}', "headers": "Content-Type: text/html\r\nX-A: 1\n",
        "items": "one\n\ntwo\n"})
    p = out["result"]["params"]
    assert p["n"] == 7 and p["mode"] == "b" and p["flag"] is True and p["ratio"] == 0.5
    assert p["data"] == {"a": [1, 2]}
    assert p["headers"] == [["Content-Type", "text/html"], ["X-A", "1"]]
    assert p["items"] == ["one", "two"]
    out = toolkit.run_operation("reqlab.tk_echo", {"text": "x", "headers": {"A": "b"}, "items": ["q", 3]})
    assert out["result"]["params"]["headers"] == [["A", "b"]]
    assert out["result"]["params"]["items"] == ["q", "3"]


@pytest.mark.parametrize("params,code", [
    ({}, "missing_parameter"),
    ({"text": "x", "zzz": 1}, "unknown_parameter"),
    ({"text": "x", "n": "seven"}, "invalid_input"),
    ({"text": "x", "n": True}, "invalid_input"),
    ({"text": "x", "mode": "c"}, "invalid_input"),
    ({"text": "x", "flag": "maybe"}, "invalid_input"),
    ({"text": "x", "ratio": "nan"}, "invalid_input"),
    ({"text": "x", "data": "{not json"}, "invalid_input"),
    ({"text": "x", "headers": 5}, "invalid_input"),
    ({"text": "x", "headers": [["a"]]}, "invalid_input"),
    ({"text": "x", "items": [{"a": 1}]}, "invalid_input"),
    ({"text": ["x"]}, "invalid_input"),
    ("not an object", "invalid_input"),
])
def test_bad_input_returns_error_envelope(params, code):
    toolkit.register(_echo_op())
    out = toolkit.run_operation("reqlab.tk_echo", params)
    assert out["ok"] is False
    assert out["error"]["code"] == code
    assert "result" not in out


def test_unknown_operation_and_non_string_id():
    assert toolkit.run_operation("reqlab.nope")["error"]["code"] == "unknown_operation"
    assert toolkit.run_operation(None)["error"]["code"] == "unknown_operation"
    assert toolkit.run_operation({"a": 1})["operation"] is None


def test_input_size_limit(monkeypatch):
    toolkit.register(_echo_op())
    monkeypatch.setattr(toolkit, "MAX_INPUT_CHARS", 100)
    out = toolkit.run_operation("reqlab.tk_echo", {"text": "a" * 500})
    assert out["ok"] is False and out["error"]["code"] == "too_large"


def test_string_param_cap():
    toolkit.register(Operation(id="reqlab.tk_short", title="t", summary="s",
                               run=lambda p, c: p, params=(Param("name"),)))
    out = toolkit.run_operation("reqlab.tk_short", {"name": "a" * (toolkit.MAX_STRING_PARAM + 1)})
    assert out["error"]["code"] == "too_large"


def test_operation_errors_are_contained():
    def boom_value(p, c):
        raise ValueError("line 3: unexpected token")

    def boom_bug(p, c):
        raise RuntimeError("secret internal path /home/x")

    def boom_toolkit(p, c):
        raise ToolkitError("pick a platform", "needs_choice")

    toolkit.register(Operation(id="reqlab.tk_a", title="t", summary="s", run=boom_value))
    toolkit.register(Operation(id="reqlab.tk_b", title="t", summary="s", run=boom_bug))
    toolkit.register(Operation(id="reqlab.tk_c", title="t", summary="s", run=boom_toolkit))
    a = toolkit.run_operation("reqlab.tk_a")
    assert a["error"]["code"] == "invalid_input" and "unexpected token" in a["error"]["message"]
    b = toolkit.run_operation("reqlab.tk_b")
    assert b["error"]["code"] == "operation_failed"
    assert "secret internal path" not in json.dumps(b)
    c = toolkit.run_operation("reqlab.tk_c")
    assert c["error"] == {"code": "needs_choice", "message": "pick a platform"}


def test_output_is_bounded(monkeypatch):
    toolkit.register(Operation(id="reqlab.tk_big", title="t", summary="s",
                               run=lambda p, c: "x" * 5000))
    monkeypatch.setattr(toolkit, "MAX_OUTPUT_CHARS", 1000)
    out = toolkit.run_operation("reqlab.tk_big")
    assert out["ok"] is True and out["truncated"] is True
    assert "preview" in out["result"]


def test_to_jsonable_shapes():
    @dataclasses.dataclass
    class Plain:
        a: int
        b: tuple

    class WithDict:
        def to_dict(self):
            return {"k": {1, 2}}

    value = toolkit.to_jsonable({
        "d": Plain(1, (2, 3)), "w": WithDict(), "s": {"b", "a"}, "f": float("inf"),
        "bytes": b"ok", "bin": b"\xff\xfe", 5: None, "gen": (i for i in range(2))})
    assert value["d"] == {"a": 1, "b": [2, 3]}
    assert value["w"] == {"k": [1, 2]}
    assert value["s"] == ["a", "b"]
    assert value["f"] is None
    assert value["bytes"] == "ok"
    assert value["bin"] == {"base64": "//4="}
    assert value["5"] is None and value["gen"] == [0, 1]
    json.dumps(value)


def test_to_jsonable_depth_guard():
    deep = current = []
    for _ in range(200):
        nxt = []
        current.append(nxt)
        current = nxt
    json.dumps(toolkit.to_jsonable(deep))


def test_signals_are_serialised():
    from raven.analyzers import Signal
    toolkit.register(Operation(id="analyzers.tk_sig", title="t", summary="s", returns="signals",
                               run=lambda p, c: [Signal("x", "x.kind", "A title", "low")]))
    out = toolkit.run_operation("analyzers.tk_sig")
    assert out["returns"] == "signals"
    assert out["result"][0]["kind"] == "x.kind" and out["result"][0]["severity"] == "low"


def test_context_scope_is_passed_through():
    toolkit.register(_echo_op())
    out = toolkit.run_operation("reqlab.tk_echo", {"text": "x"}, context=OpContext(scope=object()))
    assert out["result"]["has_scope"] is True


def test_describe_is_json_safe():
    op = toolkit.register(_echo_op(example={"text": "hi"}, tags=("demo",)))
    info = toolkit.describe(op)
    assert info["id"] == op.id and info["group"] == "reqlab" and info["example"] == {"text": "hi"}
    assert {p["name"] for p in info["params"]} >= {"text", "n", "mode"}
    everything = toolkit.describe_all()
    assert everything["count"] == len(everything["operations"]) >= 1
    json.dumps(everything)


def test_builtin_modules_load_without_errors_and_are_wellformed():
    ops = toolkit.list_operations()
    assert toolkit.load_errors() == {}
    for op in ops:
        assert op.group in toolkit.GROUPS
        assert op.title and op.summary
        json.dumps(toolkit.describe(op))


def test_broken_builtin_module_is_isolated(monkeypatch):
    import importlib
    real = importlib.import_module

    def fake(name, *a, **k):
        if name.endswith(".ops_extra"):
            raise RuntimeError("boom")
        return real(name, *a, **k)

    monkeypatch.setattr(toolkit.importlib, "import_module", fake)
    toolkit.reset_registry()
    toolkit.list_operations()
    assert toolkit.load_errors().get("ops_extra") == "RuntimeError"
