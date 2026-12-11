import argparse
import ast
import io
import json
import runpy
import sys
import time
import types
from pathlib import Path

import pytest

from raven import toolkit
from raven.toolkit import Operation, Param
from raven.toolkit import cli

ROOT = Path(__file__).resolve().parents[2]
ESC = "\x1b"
HOSTILE = f"{ESC}[31mred{ESC}[0m {ESC}]0;owned\x07title\x9b2Jcsi\x00nul\x7fdel\u202ebidi\rcr"
SIGNALS = {
    "info": {"analyzer": "tk", "kind": "tk.banner", "title": "Server banner observed", "severity": "info",
             "confidence": 0.9, "evidence": "Server: demo/1.0", "location": "Server", "detail": {},
             "references": []},
    "low": {"analyzer": "tk", "kind": "tk.cache", "title": "Cache-Control is missing", "severity": "low",
            "confidence": 0.5, "evidence": "", "location": "Cache-Control", "detail": {}, "references": []},
    "medium": {"analyzer": "tk", "kind": "tk.cookie", "title": "Cookie without Secure observed",
               "severity": "medium", "confidence": 0.7, "evidence": "sid=" + "x" * 300,
               "location": "Set-Cookie", "detail": {}, "references": []},
    "high": {"analyzer": "tk", "kind": "tk.hostile", "title": f"Reflected marker {ESC}[2Jobserved",
             "severity": "high", "confidence": 0.8, "evidence": HOSTILE, "location": "body\nline:2",
             "detail": {}, "references": []},
}


def _signals(params, ctx):
    return [dict(SIGNALS[name]) for name in params["levels"] or []]


def _scope_probe(params, ctx):
    return {"has_scope": ctx.scope is not None, "actor": ctx.actor,
            "allowed": bool(ctx.scope.allows_host(params["host"])) if ctx.scope is not None else None}


def _boom(params, ctx):
    raise RuntimeError("internal detail that must stay generic")


@pytest.fixture(autouse=True)
def _registry(monkeypatch):
    # Built-in modules are written by other authors; these tests use only their own operations.
    monkeypatch.setattr(toolkit, "BUILTIN_MODULES", ())
    toolkit.reset_registry()
    toolkit.register(Operation(
        id="reqlab.tk_cli_echo", title="Echo", summary="Returns its parameters.",
        run=lambda p, ctx: p, tags=("demo", "echo"), example={"text": "hi", "n": 3},
        params=(Param("text", "text", required=True, description="Any text"),
                Param("n", "integer", default=2), Param("mode", "enum", choices=("a", "b"), default="a"),
                Param("flag", "boolean", default=False), Param("items", "list"), Param("data", "json"))))
    toolkit.register(Operation(
        id="analyzers.tk_cli_signals", title="Fake signals", summary="Returns fixed signals.",
        run=_signals, returns="signals", params=(Param("levels", "list"),)))
    toolkit.register(Operation(
        id="analyzers.tk_cli_wrapped", title="Wrapped signals", summary="Signals inside an object.",
        run=lambda p, ctx: {"signals": _signals(p, ctx), "note": "n"}, params=(Param("levels", "list"),)))
    toolkit.register(Operation(
        id="reportkit.tk_cli_text", title="Text back", summary="Returns the text.",
        run=lambda p, ctx: p["text"], returns="text", params=(Param("text", "text", required=True),)))
    toolkit.register(Operation(
        id="reqlab.tk_cli_scope", title="Scope probe", summary="Reports the context.",
        run=_scope_probe, params=(Param("host", default="app.example.test"),)))
    toolkit.register(Operation(id="reqlab.tk_cli_boom", title="Boom", summary="Always fails.", run=_boom))
    toolkit.register(Operation(
        id="reqlab.tk_cli_big", title="Big", summary="Returns more than the output limit.",
        run=lambda p, ctx: "y" * (toolkit.MAX_OUTPUT_CHARS + 10), returns="signals"))
    yield
    toolkit.reset_registry()


def run_cli(*argv, stdin=""):
    out, err = io.StringIO(), io.StringIO()
    source = stdin if hasattr(stdin, "read") else io.StringIO(stdin)
    code = cli.main([str(a) for a in argv], stdin=source, stdout=out, stderr=err)
    return code, out.getvalue(), err.getvalue()


def assert_terminal_safe(text):
    bad = [c for c in text if (ord(c) < 0x20 and c not in "\n\t") or 0x7F <= ord(c) < 0xA0
           or 0x202A <= ord(c) <= 0x202E or 0x2066 <= ord(c) <= 0x2069]
    assert not bad, [hex(ord(c)) for c in bad]


def write_workspace(directory, include=("example.test", "*.example.test")):
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "scope.json").write_text(json.dumps(
        {"name": "demo", "roots": ["example.test"], "include": list(include)}), encoding="utf-8")
    return directory


# --------------------------------------------------------------------------- list / groups / describe

def test_list_shows_id_title_and_returns():
    code, out, err = run_cli("list")
    assert code == 0 and err == ""
    lines = out.splitlines()
    assert lines[0].split() == ["ID", "TITLE", "RETURNS"]
    row = next(line for line in lines if line.startswith("analyzers.tk_cli_signals"))
    assert "Fake signals" in row and row.rstrip().endswith("signals")
    assert lines[-1] == "7 operations"


def test_list_is_sorted_and_deterministic():
    first = run_cli("list")
    ids = [line.split()[0] for line in first[1].splitlines()[1:-1]]
    assert ids == sorted(ids) and first == run_cli("list")


def test_list_group_filter():
    code, out, _ = run_cli("list", "--group", "reportkit")
    assert code == 0 and "reportkit.tk_cli_text" in out and "reqlab." not in out
    assert out.splitlines()[-1] == "1 operation"


def test_list_unknown_group_is_usage_error():
    code, out, err = run_cli("list", "--group", "nope")
    assert code == 2 and out == "" and "invalid choice" in err


def test_list_json_matches_the_api_shape():
    code, out, _ = run_cli("list", "--json", "--group", "analyzers")
    data = json.loads(out)
    assert code == 0 and data["count"] == 2 and data["groups"] == list(toolkit.GROUPS)
    assert [op["id"] for op in data["operations"]] == ["analyzers.tk_cli_signals", "analyzers.tk_cli_wrapped"]
    assert data["load_errors"] == {}


def test_list_reports_a_builtin_module_that_did_not_load(monkeypatch):
    broken = types.ModuleType("raven.toolkit.ops_tk_cli_broken")
    broken.operations = lambda: 1 / 0
    monkeypatch.setitem(sys.modules, "raven.toolkit.ops_tk_cli_broken", broken)
    monkeypatch.setattr(toolkit, "BUILTIN_MODULES", ("ops_tk_cli_broken",))
    toolkit.reset_registry()
    code, out, err = run_cli("list")
    assert code == 0 and "0 operations" in out
    assert "warning: built-in module ops_tk_cli_broken did not load (ZeroDivisionError)" in err
    assert json.loads(run_cli("list", "--json")[1])["load_errors"] == {"ops_tk_cli_broken": "ZeroDivisionError"}


def test_groups_counts_every_group():
    code, out, _ = run_cli("groups")
    rows = dict(line.split() for line in out.splitlines()[1:])
    assert code == 0 and rows == {"analyzers": "2", "importers": "0", "reportkit": "1", "reqlab": "4"}


def test_groups_json():
    data = json.loads(run_cli("groups", "--json")[1])
    assert data["groups"][0] == {"group": "analyzers", "operations": 2}
    assert [g["group"] for g in data["groups"]] == list(toolkit.GROUPS)


def test_describe_lists_parameters_and_example():
    code, out, err = run_cli("describe", "reqlab.tk_cli_echo")
    assert code == 0 and err == ""
    assert "reqlab.tk_cli_echo  Echo" in out and "Returns its parameters." in out
    assert "group: reqlab   returns: json   tags: demo, echo" in out
    rows = {line.split()[0]: line.split() for line in out.splitlines() if line.startswith("  ")}
    assert rows["text"][:4] == ["text", "text", "yes", "-"]
    assert rows["n"][:4] == ["n", "integer", "no", "2"]
    assert rows["mode"][:6] == ["mode", "enum", "no", '"a"', "a,", "b"]
    assert rows["flag"][:4] == ["flag", "boolean", "no", "false"]
    assert "Example parameters" in out and '"text": "hi"' in out and '"n": 3' in out


def test_describe_without_parameters_or_example():
    out = run_cli("describe", "reqlab.tk_cli_boom")[1]
    assert "Parameters: none" in out and "Example" not in out


def test_describe_json_parses():
    code, out, _ = run_cli("describe", "reqlab.tk_cli_echo", "--json")
    data = json.loads(out)
    assert code == 0 and data["id"] == "reqlab.tk_cli_echo" and data["example"] == {"text": "hi", "n": 3}
    mode = next(p for p in data["params"] if p["name"] == "mode")
    assert mode == {"name": "mode", "type": "enum", "required": False, "description": "",
                    "default": "a", "choices": ["a", "b"]}


def test_describe_unknown_operation_suggests_a_close_id():
    code, out, err = run_cli("describe", "reqlab.tk_cli_ech")
    assert code == 1 and out == ""
    assert "unknown_operation" in err and "did you mean: reqlab.tk_cli_echo" in err


def test_describe_unknown_operation_does_not_echo_escapes():
    code, _, err = run_cli("describe", f"x{ESC}[2J.y")
    assert code == 1
    assert_terminal_safe(err)


# --------------------------------------------------------------------------- run: input modes

def test_run_literal_parameters_and_defaults():
    code, out, err = run_cli("run", "reqlab.tk_cli_echo", "-p", "text=hello", "-p", "n=7", "-p", "flag=yes",
                             "--format", "json")
    env = json.loads(out)
    assert code == 0 and err == "" and env["ok"] is True and env["operation"] == "reqlab.tk_cli_echo"
    assert env["result"] == {"text": "hello", "n": 7, "mode": "a", "flag": True, "items": None, "data": None}


def test_run_literal_value_may_be_empty_or_contain_equals():
    env = json.loads(run_cli("run", "reqlab.tk_cli_echo", "-p", "text=a=b=c", "--format", "json")[1])
    assert env["result"]["text"] == "a=b=c"
    env = json.loads(run_cli("run", "reqlab.tk_cli_echo", "--param", "text=", "--format", "json")[1])
    assert env["result"]["text"] == ""


def test_run_repeated_literal_builds_a_list_parameter():
    code, out, _ = run_cli("run", "reqlab.tk_cli_echo", "-p", "text=t", "-p", "items=a", "-p", "items=b",
                           "-p", "items=c", "--format", "json")
    assert code == 0 and json.loads(out)["result"]["items"] == ["a", "b", "c"]


def test_run_repeated_literal_for_a_scalar_is_usage_error():
    code, out, err = run_cli("run", "reqlab.tk_cli_echo", "-p", "text=a", "-p", "text=b")
    assert code == 2 and out == "" and "parameter text is given more than once" in err


def test_run_file_parameter(tmp_path):
    body = tmp_path / "body.txt"
    body.write_text("line one\nline two \u00e9\u0645\n", encoding="utf-8")
    code, out, _ = run_cli("run", "reqlab.tk_cli_echo", "-f", f"text={body}", "--format", "json")
    assert code == 0 and json.loads(out)["result"]["text"] == "line one\nline two \u00e9\u0645\n"


def test_run_file_parameter_accepts_bom_and_utf16(tmp_path):
    bom = tmp_path / "bom.txt"
    bom.write_bytes(b"\xef\xbb\xbfwith bom")
    wide = tmp_path / "wide.txt"
    wide.write_bytes("wide text".encode("utf-16"))
    for path, expected in ((bom, "with bom"), (wide, "wide text")):
        env = json.loads(run_cli("run", "reqlab.tk_cli_echo", "-f", f"text={path}", "--format", "json")[1])
        assert env["result"]["text"] == expected


def test_run_file_at_the_size_cap_is_read(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "MAX_FILE_BYTES", 64)
    path = tmp_path / "edge.txt"
    path.write_bytes(b"a" * 64)
    code, out, _ = run_cli("run", "reportkit.tk_cli_text", "-f", f"text={path}")
    assert code == 0 and out == "a" * 64 + "\n"


def test_run_file_over_the_size_cap_is_refused(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "MAX_FILE_BYTES", 64)
    path = tmp_path / "big.txt"
    path.write_bytes(b"a" * 65)
    code, out, err = run_cli("run", "reportkit.tk_cli_text", "-f", f"text={path}")
    assert code == 2 and out == "" and "too large (limit 64 bytes)" in err


def test_size_cap_equals_the_toolkit_input_limit():
    assert cli.MAX_FILE_BYTES == toolkit.MAX_INPUT_CHARS


@pytest.mark.parametrize("payload", [b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR", b"\xff\xd8\xff\xe0 not utf-8 \xfe",
                                      b"text\x00with nul"])
def test_run_binary_file_is_refused(tmp_path, payload):
    path = tmp_path / "blob.bin"
    path.write_bytes(payload)
    code, out, err = run_cli("run", "reportkit.tk_cli_text", "-f", f"text={path}")
    assert code == 2 and out == "" and "looks binary" in err


def test_run_missing_file_and_directory_are_clean_errors(tmp_path):
    code, _, err = run_cli("run", "reportkit.tk_cli_text", "-f", f"text={tmp_path / 'absent.txt'}")
    assert code == 2 and "cannot read the file" in err and "Traceback" not in err
    code, _, err = run_cli("run", "reportkit.tk_cli_text", "-f", f"text={tmp_path}")
    assert code == 2 and "is not a regular file" in err


def test_run_stdin_parameter():
    code, out, _ = run_cli("run", "reqlab.tk_cli_echo", "--stdin", "text", "-p", "n=1", "--format", "json",
                           stdin="from stdin\n")
    assert code == 0 and json.loads(out)["result"]["text"] == "from stdin\n"


def test_run_stdin_reads_bytes_from_a_buffered_stream():
    stream = io.TextIOWrapper(io.BytesIO("caf\u00e9".encode("utf-8")), encoding="ascii")
    code, out, _ = run_cli("run", "reportkit.tk_cli_text", "--stdin", "text", stdin=stream)
    assert code == 0 and out == "caf\u00e9\n"


def test_run_stdin_binary_and_oversized_are_refused(monkeypatch):
    stream = io.TextIOWrapper(io.BytesIO(b"\x00\x01\x02\xff"))
    code, _, err = run_cli("run", "reportkit.tk_cli_text", "--stdin", "text", stdin=stream)
    assert code == 2 and "standard input looks binary" in err
    monkeypatch.setattr(cli, "MAX_FILE_BYTES", 16)
    code, _, err = run_cli("run", "reportkit.tk_cli_text", "--stdin", "text", stdin="z" * 17)
    assert code == 2 and "standard input is too large" in err


def test_run_json_params_from_file(tmp_path):
    spec = tmp_path / "params.json"
    spec.write_text(json.dumps({"text": "t", "n": 5, "data": {"k": [1, 2]}, "items": ["x", "y"]}), encoding="utf-8")
    code, out, _ = run_cli("run", "reqlab.tk_cli_echo", "--json-params", spec, "--format", "json")
    result = json.loads(out)["result"]
    assert code == 0 and result["n"] == 5 and result["data"] == {"k": [1, 2]} and result["items"] == ["x", "y"]


def test_run_json_params_from_stdin_with_literal_override():
    code, out, _ = run_cli("run", "reqlab.tk_cli_echo", "--json-params", "-", "-p", "n=9", "--format", "json",
                           stdin='{"text": "base", "n": 1}')
    result = json.loads(out)["result"]
    assert code == 0 and result["text"] == "base" and result["n"] == 9


@pytest.mark.parametrize("content", ["{not json", "[1, 2]", '"text"', "[" * 100_000])
def test_run_json_params_must_be_a_json_object(content):
    code, out, err = run_cli("run", "reqlab.tk_cli_echo", "--json-params", "-", stdin=content)
    assert code == 2 and out == "" and err.startswith("error: --json-params:")


def test_run_two_stdin_readers_is_usage_error():
    code, _, err = run_cli("run", "reqlab.tk_cli_echo", "--json-params", "-", "--stdin", "text", stdin="{}")
    assert code == 2 and "both read standard input" in err


def test_run_same_parameter_from_two_sources_is_usage_error(tmp_path):
    path = tmp_path / "t.txt"
    path.write_text("x", encoding="utf-8")
    code, _, err = run_cli("run", "reqlab.tk_cli_echo", "-p", "text=a", "-f", f"text={path}")
    assert code == 2 and "given more than once (-p and -f)" in err


@pytest.mark.parametrize("argv", [
    ("run",), ("run", "reqlab.tk_cli_echo", "-p", "novalue"), ("run", "reqlab.tk_cli_echo", "-p", "Bad=1"),
    ("run", "reqlab.tk_cli_echo", "-f", "=path"), ("run", "reqlab.tk_cli_echo", "--stdin", "no-dash"),
    ("run", "reqlab.tk_cli_echo", "--format", "yaml"), ("run", "reqlab.tk_cli_echo", "--fail-on", "info"),
    ("run", "reqlab.tk_cli_echo", "--bogus"), ("describe",), ("frobnicate",), (),
])
def test_usage_errors_exit_2(argv):
    code, out, err = run_cli(*argv)
    assert code == 2 and out == "" and "usage:" in err


def test_help_exits_0_on_the_injected_stream():
    code, out, err = run_cli("--help")
    assert code == 0 and err == "" and "raven toolkit" in out and "exit codes" in out
    code, out, _ = run_cli("run", "--help")
    assert code == 0 and "--json-params" in out and "--fail-on" in out


# --------------------------------------------------------------------------- run: errors from the operation

def test_run_unknown_operation_exits_1():
    code, out, err = run_cli("run", "reqlab.tk_cli_eco", "-p", "text=x")
    assert code == 1 and out == ""
    assert "error [unknown_operation]" in err and "did you mean: reqlab.tk_cli_echo" in err


def test_run_unknown_operation_json_envelope_on_stdout():
    code, out, err = run_cli("run", "nope.nothing", "--format", "json")
    env = json.loads(out)
    assert code == 1 and err == "" and env["ok"] is False and env["error"]["code"] == "unknown_operation"


@pytest.mark.parametrize("argv,code_name", [
    (("-p", "n=1"), "missing_parameter"), (("-p", "text=x", "-p", "bogus=1"), "unknown_parameter"),
    (("-p", "text=x", "-p", "n=abc"), "invalid_input"), (("-p", "text=x", "-p", "mode=z"), "invalid_input"),
])
def test_run_invalid_parameters_exit_1(argv, code_name):
    code, out, err = run_cli("run", "reqlab.tk_cli_echo", *argv)
    assert code == 1 and out == "" and f"error [{code_name}]" in err


def test_run_failing_operation_is_reported_without_internal_detail():
    code, out, err = run_cli("run", "reqlab.tk_cli_boom")
    assert code == 1 and out == "" and "error [operation_failed]" in err
    assert "internal detail" not in err and "Traceback" not in err


# --------------------------------------------------------------------------- run: workspace scope

def test_run_without_workspace_has_no_scope_and_cli_actor():
    result = json.loads(run_cli("run", "reqlab.tk_cli_scope", "--format", "json")[1])["result"]
    assert result == {"has_scope": False, "actor": "cli", "allowed": None}


def test_run_with_workspace_passes_its_scope(tmp_path):
    workspace = write_workspace(tmp_path / "ws")
    for host, allowed in (("app.example.test", True), ("other.invalid", False)):
        code, out, _ = run_cli("run", "reqlab.tk_cli_scope", "-w", workspace, "-p", f"host={host}",
                               "--format", "json")
        assert code == 0 and json.loads(out)["result"] == {"has_scope": True, "actor": "cli", "allowed": allowed}


def test_workspace_is_only_read(tmp_path):
    workspace = write_workspace(tmp_path / "ws")
    before = (workspace / "scope.json").read_bytes()
    run_cli("run", "reqlab.tk_cli_scope", "-w", workspace)
    assert sorted(p.name for p in workspace.iterdir()) == ["scope.json"]
    assert (workspace / "scope.json").read_bytes() == before


def test_missing_workspace_is_a_clean_error(tmp_path):
    code, out, err = run_cli("run", "reqlab.tk_cli_scope", "-w", tmp_path / "absent")
    assert code == 2 and out == "" and "no scope.json found" in err and "Traceback" not in err


@pytest.mark.parametrize("content", ["{broken", "[]", '{"name": "x"}', '{"name": "x", "roots": [], "include": []}',
                                      '{"name": "x", "roots": ["a.test"], "include": ["a.test"], "extra": 1}'])
def test_invalid_workspace_is_a_clean_error(tmp_path, content):
    (tmp_path / "scope.json").write_text(content, encoding="utf-8")
    code, out, err = run_cli("run", "reqlab.tk_cli_scope", "-w", tmp_path)
    assert code == 2 and out == "" and "scope.json cannot be used" in err and "Traceback" not in err


# --------------------------------------------------------------------------- run: output formats

def test_pretty_signals_table_is_sorted_by_severity():
    code, out, err = run_cli("run", "analyzers.tk_cli_signals", "-p", "levels=low", "-p", "levels=high",
                             "-p", "levels=info", "-p", "levels=medium")
    lines = out.splitlines()
    assert code == 0 and err == ""
    assert lines[0].split() == ["SEVERITY", "TITLE", "LOCATION", "EVIDENCE"]
    assert [line.split()[0] for line in lines[1:5]] == ["high", "medium", "low", "info"]
    assert "Cookie without Secure observed" in lines[2] and "Set-Cookie" in lines[2]
    assert lines[-1] == ("4 signals: 1 high, 1 medium, 1 low, 1 info. "
                         "These are review priorities, not verdicts.")


def test_pretty_signals_table_clips_evidence():
    out = run_cli("run", "analyzers.tk_cli_signals", "-p", "levels=medium")[1]
    row = out.splitlines()[1]
    assert row.endswith("\u2026") and "x" * 61 not in row and "sid=xxxx" in row


def test_pretty_signals_table_strips_escapes_and_keeps_one_row_per_signal():
    out = run_cli("run", "analyzers.tk_cli_signals", "-p", "levels=high")[1]
    assert_terminal_safe(out)
    lines = out.splitlines()
    assert len(lines) == 4 and lines[1].startswith("high")
    assert "red" in lines[1] and "owned" not in lines[1] and "[31m" not in lines[1] and "[2J" not in lines[1]
    assert "body line:2" in lines[1]


def test_pretty_with_no_signals():
    code, out, _ = run_cli("run", "analyzers.tk_cli_signals")
    assert code == 0 and out == "No signals.\n"


def test_pretty_text_result_is_printed_as_text_without_escapes():
    code, out, _ = run_cli("run", "reportkit.tk_cli_text", "--json-params", "-",
                           stdin=json.dumps({"text": "# Title\n\n" + HOSTILE + "\n"}))
    assert code == 0
    assert_terminal_safe(out)
    assert out.startswith("# Title\n\nred titlecsinuldelbidi\ncr\n")


def test_text_keeps_tabs_newlines_and_non_latin_text():
    text = "a\tb\n\u0645\u0631\u062d\u0628\u0627 \u05e9\u05dc\u05d5\u05dd \u4f60\u597d\n"
    assert run_cli("run", "reportkit.tk_cli_text", "--stdin", "text", stdin=text)[1] == text


def test_pretty_json_result_is_indented_json_of_the_result():
    code, out, _ = run_cli("run", "reqlab.tk_cli_echo", "-p", "text=x")
    assert code == 0 and out.startswith("{\n  \"text\": \"x\"") and json.loads(out)["mode"] == "a"


def test_json_format_is_lossless_and_terminal_safe():
    code, out, _ = run_cli("run", "reportkit.tk_cli_text", "--json-params", "-", "--format", "json",
                           stdin=json.dumps({"text": HOSTILE}))
    assert code == 0
    assert_terminal_safe(out)
    env = json.loads(out)
    assert env["result"] == HOSTILE and env["returns"] == "text" and "elapsed_ms" in env


def test_json_format_keeps_readable_unicode():
    out = run_cli("run", "reportkit.tk_cli_text", "-p", "text=\u0645\u0631\u062d\u0628\u0627", "--format", "json")[1]
    assert "\u0645\u0631\u062d\u0628\u0627" in out


def test_signals_format_is_tab_separated_and_sorted():
    code, out, _ = run_cli("run", "analyzers.tk_cli_wrapped", "-p", "levels=low", "-p", "levels=high",
                           "--format", "signals")
    rows = [line.split("\t") for line in out.splitlines()]
    assert code == 0 and [r[0] for r in rows] == ["high", "low"] and all(len(r) == 4 for r in rows)
    assert rows[1] == ["low", "tk.cache", "Cache-Control", "Cache-Control is missing"]
    assert_terminal_safe(out)


def test_signals_format_with_no_signals_prints_nothing():
    assert run_cli("run", "analyzers.tk_cli_signals", "--format", "signals") == (0, "", "")


def test_signals_format_needs_a_signal_list():
    code, out, err = run_cli("run", "reqlab.tk_cli_echo", "-p", "text=x", "--format", "signals")
    assert code == 2 and out == "" and "no signal list" in err


def test_text_format_prints_the_bare_result():
    assert run_cli("run", "reportkit.tk_cli_text", "-p", "text=plain", "--format", "text")[1] == "plain\n"
    out = run_cli("run", "analyzers.tk_cli_signals", "-p", "levels=low", "--format", "text")[1]
    assert json.loads(out)[0]["kind"] == "tk.cache"


def test_truncated_result_is_flagged():
    code, out, err = run_cli("run", "reqlab.tk_cli_big")
    assert code == 0 and "larger than the output limit" in err and json.loads(out)["limit_chars"] > 0
    env = json.loads(run_cli("run", "reqlab.tk_cli_big", "--format", "json")[1])
    assert env["truncated"] is True


def test_safe_text_and_safe_json_helpers():
    assert cli.safe_text(HOSTILE) == "red titlecsinuldelbidi\ncr"
    assert cli.safe_text("\ud800x") == "\ufffdx" and cli.safe_text(12) == "12"
    encoded = cli.safe_json({"k": "\ud800\u2028\x9b\x7f"})
    assert_terminal_safe(encoded)
    assert encoded.encode("utf-8") and json.loads(encoded) == {"k": "\ud800\u2028\x9b\x7f"}


def test_unterminated_escape_sequences_are_still_neutralised():
    text = cli.safe_text(f"a{ESC}]0;never closed" + f"{ESC}[" + f"{ESC}P1$r{ESC}\\b")
    assert ESC not in text and text.startswith("a]0;never closed")


def test_output_survives_a_stream_that_cannot_encode_it():
    raw = io.BytesIO()
    stream = io.TextIOWrapper(raw, encoding="ascii", errors="strict")
    code = cli.main(["run", "reportkit.tk_cli_text", "-p", "text=caf\u00e9 \u0645"], stdin=io.StringIO(""),
                    stdout=stream, stderr=io.StringIO())
    stream.flush()
    assert code == 0 and raw.getvalue() == b"caf\\xe9 \\u0645\n"


# --------------------------------------------------------------------------- run: --fail-on

@pytest.mark.parametrize("levels,fail_on,expected", [
    (["info"], "low", 0), (["low"], "low", 3), (["low"], "medium", 0), (["medium", "info"], "medium", 3),
    (["medium"], "high", 0), (["high", "low"], "high", 3), ([], "low", 0),
])
def test_fail_on_threshold(levels, fail_on, expected):
    argv = ["run", "analyzers.tk_cli_signals", "--fail-on", fail_on]
    for level in levels:
        argv += ["-p", f"levels={level}"]
    code, out, err = run_cli(*argv)
    assert code == expected and out
    assert ("fail-on:" in err) is (expected == 3)


def test_fail_on_reads_signals_inside_an_object_and_keeps_json_output():
    code, out, err = run_cli("run", "analyzers.tk_cli_wrapped", "-p", "levels=high", "--fail-on", "medium",
                             "--format", "json")
    assert code == 3 and json.loads(out)["ok"] is True and "1 signal at or above medium" in err


def test_fail_on_treats_an_unknown_severity_as_blocking():
    toolkit.register(Operation(id="analyzers.tk_cli_odd", title="Odd", summary="s", returns="signals",
                               run=lambda p, ctx: [{"title": "t", "kind": "k", "severity": "critical"}]))
    assert run_cli("run", "analyzers.tk_cli_odd", "--fail-on", "high")[0] == 3


def test_fail_on_without_a_signal_list_fails_closed():
    code, _, err = run_cli("run", "reqlab.tk_cli_echo", "-p", "text=x", "--fail-on", "low")
    assert code == 2 and "--fail-on cannot be checked" in err
    code, _, err = run_cli("run", "reqlab.tk_cli_big", "--fail-on", "low")
    assert code == 2 and "the result was cut" in err


def test_operation_error_wins_over_fail_on():
    assert run_cli("run", "reqlab.tk_cli_boom", "--fail-on", "low")[0] == 1


# --------------------------------------------------------------------------- run: --output

def test_output_writes_the_document_and_reports_on_stderr(tmp_path):
    target = tmp_path / "result.json"
    code, out, err = run_cli("run", "reqlab.tk_cli_echo", "-p", "text=x", "--format", "json", "--output", target)
    assert code == 0 and out == "" and "wrote" in err and "result.json" in err
    assert json.loads(target.read_text(encoding="utf-8"))["result"]["text"] == "x"


def test_output_refuses_to_overwrite_and_leaves_the_file_alone(tmp_path):
    target = tmp_path / "keep.txt"
    target.write_text("precious", encoding="utf-8")
    code, out, err = run_cli("run", "reportkit.tk_cli_text", "-p", "text=new", "--output", target)
    assert code == 2 and out == "" and "already exists; use --force" in err
    assert target.read_text(encoding="utf-8") == "precious"


def test_output_force_replaces_the_file(tmp_path):
    target = tmp_path / "keep.txt"
    target.write_text("old content that is longer", encoding="utf-8")
    code, _, _ = run_cli("run", "reportkit.tk_cli_text", "-p", "text=new", "--output", target, "--force")
    assert code == 0 and target.read_text(encoding="utf-8") == "new\n"


def test_output_write_is_exclusive_even_if_the_file_appears_late(tmp_path):
    target = tmp_path / "race.txt"
    target.write_text("appeared", encoding="utf-8")
    with pytest.raises(cli._UsageError):
        cli._write_output(target, "new", force=False)
    assert target.read_text(encoding="utf-8") == "appeared"


def test_output_to_a_directory_or_missing_directory_is_usage_error(tmp_path):
    code, _, err = run_cli("run", "reportkit.tk_cli_text", "-p", "text=x", "--output", tmp_path)
    assert code == 2 and "is a directory" in err
    code, _, err = run_cli("run", "reportkit.tk_cli_text", "-p", "text=x", "--output", tmp_path / "no" / "f.txt")
    assert code == 2 and "does not exist" in err and not (tmp_path / "no").exists()


def test_output_file_has_no_terminal_escapes(tmp_path):
    target = tmp_path / "report.txt"
    code, _, _ = run_cli("run", "reportkit.tk_cli_text", "--json-params", "-", "--output", target,
                         stdin=json.dumps({"text": HOSTILE}))
    assert code == 0
    assert_terminal_safe(target.read_text(encoding="utf-8"))


def test_output_with_fail_on_still_writes_and_exits_3(tmp_path):
    target = tmp_path / "signals.tsv"
    code, out, _ = run_cli("run", "analyzers.tk_cli_signals", "-p", "levels=high", "--format", "signals",
                           "--output", target, "--fail-on", "high")
    assert code == 3 and out == "" and target.read_text(encoding="utf-8").startswith("high\ttk.hostile\t")


def test_operation_error_writes_no_file_unless_json(tmp_path):
    code, _, _ = run_cli("run", "reqlab.tk_cli_boom", "--output", tmp_path / "a.txt")
    assert code == 1 and not (tmp_path / "a.txt").exists()
    code, _, _ = run_cli("run", "reqlab.tk_cli_boom", "--output", tmp_path / "a.json", "--format", "json")
    assert code == 1 and json.loads((tmp_path / "a.json").read_text(encoding="utf-8"))["ok"] is False


def test_a_path_inside_a_result_is_never_opened(tmp_path):
    secret = tmp_path / "secret.txt"
    secret.write_text("do-not-read", encoding="utf-8")
    code, out, err = run_cli("run", "reqlab.tk_cli_echo", "-p", f"text={secret}", "-p",
                             'data={"output": "' + str(tmp_path / "made.txt") + '"}')
    assert code == 0 and "do-not-read" not in out + err and str(secret) in out
    assert sorted(p.name for p in tmp_path.iterdir()) == ["secret.txt"]


# --------------------------------------------------------------------------- entry points and mounting

def test_main_reads_sys_argv_and_default_streams(monkeypatch, capsys):
    monkeypatch.setattr(sys, "argv", ["raven-toolkit", "groups"])
    assert cli.main() == 0
    assert "analyzers  2" in capsys.readouterr().out


def test_python_m_raven_toolkit_list(monkeypatch, capsys):
    monkeypatch.setattr(sys, "argv", ["python -m raven.toolkit", "list"])
    monkeypatch.delitem(sys.modules, "raven.toolkit.__main__", raising=False)
    with pytest.raises(SystemExit) as stop:
        runpy.run_module("raven.toolkit", run_name="__main__")
    captured = capsys.readouterr()
    assert stop.value.code == 0 and captured.err == ""
    assert "reqlab.tk_cli_echo" in captured.out and captured.out.endswith("7 operations\n")


def test_python_m_raven_toolkit_propagates_the_exit_code(monkeypatch, capsys):
    monkeypatch.setattr(sys, "argv", ["python -m raven.toolkit", "run", "nope.nothing"])
    monkeypatch.delitem(sys.modules, "raven.toolkit.__main__", raising=False)
    with pytest.raises(SystemExit) as stop:
        runpy.run_module("raven.toolkit", run_name="__main__")
    assert stop.value.code == 1 and "unknown_operation" in capsys.readouterr().err


def test_build_parser_uses_the_given_prog():
    assert cli.build_parser().prog == "raven toolkit"
    assert cli.build_parser("python -m raven.toolkit").format_usage().startswith("usage: python -m raven.toolkit")


def test_add_subparser_mounts_under_another_parser():
    root = argparse.ArgumentParser(prog="raven")
    sub = root.add_subparsers(dest="command", required=True)
    other = sub.add_parser("list")
    other.add_argument("-w", "--workspace", required=True)
    mounted = cli.add_subparser(sub)
    assert mounted.prog == "raven toolkit"
    args = root.parse_args(["toolkit", "run", "reqlab.tk_cli_echo", "-p", "text=mounted", "--format", "json"])
    assert args.command == "toolkit" and args.toolkit_command == "run"
    out, err = io.StringIO(), io.StringIO()
    assert cli.run_parsed(args, stdin=io.StringIO(""), stdout=out, stderr=err) == 0
    assert json.loads(out.getvalue())["result"]["text"] == "mounted"
    assert root.parse_args(["list", "-w", "ws"]).command == "list"


def _imports(path):
    names = set()
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Import):
            names.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            names.add("." * node.level + (node.module or ""))
    return names


def test_toolkit_cli_needs_no_optional_dependency_and_no_egress():
    for name in ("cli.py", "__main__.py"):
        found = _imports(ROOT / "raven" / "toolkit" / name)
        assert not found & {"aiohttp", "textual", "anthropic", "sklearn", "socket", "subprocess", "urllib",
                            "urllib.request", "http.client", "ssl", "..cli", "..engine", "..network", "..tui"}, found
        assert all(n.startswith(".") or n in sys.stdlib_module_names for n in found), found


def test_raven_cli_mounts_and_dispatches_before_the_workspace_path():
    source = (ROOT / "raven" / "cli.py").read_text(encoding="utf-8")
    hook = source.index('if args.command == "toolkit":')
    assert "from .toolkit.cli import add_subparser" in source
    assert "from .toolkit.cli import run_parsed" in source
    assert source.index("def main():") < hook < source.index("Config.load(workspace)")
    assert hook < source.index('if args.command == "init":')


# --------------------------------------------------------------------------- performance guard

def test_hostile_megabyte_is_rendered_quickly():
    hostile = (f"{ESC}]" + "A" * 50 + f"{ESC}[" + "9;" * 20 + "\x9b" + "?" * 30) * 9000
    assert len(hostile) > 1_000_000
    started = time.perf_counter()
    code, out, _ = run_cli("run", "reportkit.tk_cli_text", "--stdin", "text", stdin=hostile)
    pretty = time.perf_counter() - started
    started = time.perf_counter()
    encoded = run_cli("run", "reportkit.tk_cli_text", "--stdin", "text", "--format", "json", stdin=hostile)[1]
    assert code == 0 and pretty < 2.0 and time.perf_counter() - started < 2.0
    assert_terminal_safe(out)
    assert_terminal_safe(encoded)
