"""Command line for the offline toolkit: ``raven toolkit ...`` and ``python -m raven.toolkit ...``.

Subcommands
-----------
* ``list [--group G] [--json]``     table of operation id, title and result kind
* ``groups [--json]``               the groups and how many operations each has
* ``describe <operation> [--json]`` parameters (type, required, default, choices) and the example
* ``run <operation> ...``           run one operation on data the operator supplies

Where ``run`` takes its input from
----------------------------------
``-p name=value`` is a literal, ``-f name=path`` reads a text file the operator
named, ``--stdin name`` reads one parameter from standard input and
``--json-params FILE|-`` supplies the whole params object (the other three
override keys from it).  These reads are the operator's own explicit choice on
their own machine.  A path is only ever taken from the command line: nothing in
an operation's parameters or result is used to open, read or write a file.

Limits
------
* Offline.  This module sends nothing, resolves nothing and starts no process.
  The only file it writes is the one named with ``--output``.
* ``-w WORKSPACE`` loads the workspace scope read-only and hands it to
  ``OpContext(scope=...)`` so operations can filter.  Scope is never edited,
  widened or saved here.
* Everything an operation returns can be target-controlled.  Before it reaches
  a terminal or an ``--output`` file, ANSI/OSC sequences, C0/C1 control
  characters, DEL and bidirectional override characters are removed (text) or
  written as ``\\uXXXX`` escapes (JSON, which therefore stays lossless).
  ``raven.analysis.clean`` is not used for this because it drops newlines and
  cuts at a fixed length; single-line cells use ``raven.analyzers.base.clip``.
* Signals are review priorities for a human, never verdicts.  ``--fail-on``
  is a gate on those priorities, for CI use.

Exit codes: 0 ok, 1 the operation returned an error, 2 usage error (bad
arguments, unreadable input, invalid workspace, output not writable), 3 a
signal at or above ``--fail-on`` is present.
"""
from __future__ import annotations

import argparse
import contextlib
import difflib
import json
import os
import re
import stat
import sys
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

from . import (GROUPS, MAX_INPUT_CHARS, OpContext, describe, describe_all, get_operation,
               list_operations, load_errors, run_operation)
from ..analyzers.base import SEVERITIES, clip

__all__ = [
    "EXIT_OK", "EXIT_OPERATION_ERROR", "EXIT_USAGE", "EXIT_SIGNALS", "FORMATS",
    "FAIL_ON_LEVELS", "MAX_FILE_BYTES", "build_parser", "add_subparser", "run_parsed",
    "main", "safe_text", "safe_json",
]

EXIT_OK = 0
EXIT_OPERATION_ERROR = 1
EXIT_USAGE = 2
EXIT_SIGNALS = 3

FORMATS: Tuple[str, ...] = ("pretty", "json", "signals", "text")
FAIL_ON_LEVELS: Tuple[str, ...] = tuple(s for s in SEVERITIES if s != "info")

# A file of N bytes never decodes to more than N characters, so the byte cap
# also enforces the toolkit's character limit for one call.
MAX_FILE_BYTES = MAX_INPUT_CHARS

_DESCRIPTION = "Offline analysis of data you supply. Nothing here sends traffic."
_EPILOG = ("exit codes: 0 ok; 1 the operation returned an error; 2 usage error; "
           "3 a signal at or above --fail-on is present")
_NAME_RE = re.compile(r"^[a-z][a-z0-9_]*$")

# OSC and CSI sequences (7-bit and 8-bit introducers).  Every quantifier is
# bounded and the OSC body cannot cross another ESC, so the scan stays linear
# on hostile input.
_ANSI_RE = re.compile(
    r"\x1b\][^\x07\x1b]{0,8192}(?:\x07|\x1b\\)"
    r"|\x1b\[[0-?]{0,256}[ -/]{0,16}[@-~]"
    r"|\x9b[0-?]{0,256}[ -/]{0,16}[@-~]"
)
_SURROGATE_RE = re.compile(r"[\ud800-\udfff]")
# Characters json.dumps(ensure_ascii=False) leaves raw but a terminal may act on.
_JSON_UNSAFE_RE = re.compile(r"[\x7f-\x9f\u2028\u2029\u202a-\u202e\u2066-\u2069\ufeff\ud800-\udfff]")

_STRIP: Dict[int, Optional[str]] = {c: None for c in range(0x20) if c not in (0x09, 0x0A)}
_STRIP.update({c: None for c in range(0x7F, 0xA0)})          # DEL and C1
_STRIP.update({c: None for c in range(0x202A, 0x202F)})      # bidi embeddings / overrides
_STRIP.update({c: None for c in range(0x2066, 0x206A)})      # bidi isolates
_STRIP.update({0x2028: " ", 0x2029: " ", 0xFEFF: None})


class _UsageError(Exception):
    """A problem with what the operator supplied; reported and mapped to exit code 2."""


# --------------------------------------------------------------------------- output safety

def safe_text(value: Any) -> str:
    """``value`` as text that is safe to print: keeps newlines and tabs, drops control characters."""
    text = value if isinstance(value, str) else str(value)
    text = _ANSI_RE.sub("", text)
    # A bare carriage return would let later text overwrite what was printed.
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    return _SURROGATE_RE.sub("\ufffd", text.translate(_STRIP))


def safe_json(value: Any) -> str:
    """Indented JSON that is terminal-safe and still parses back to the same value."""
    text = json.dumps(value, indent=2, ensure_ascii=False)
    return _JSON_UNSAFE_RE.sub(lambda m: "\\u%04x" % ord(m.group()), text)


def _cell(value: Any, limit: int) -> str:
    """One bounded, printable, single-line table cell."""
    text = value if isinstance(value, str) else ("" if value is None else str(value))
    return clip(_ANSI_RE.sub("", text[: max(limit * 8, 4096)]), limit)


def _emit(stream: Any, text: str) -> None:
    if not text.endswith("\n"):
        text += "\n"
    try:
        stream.write(text)
    except UnicodeEncodeError:
        # A console code page that cannot show a character must not lose the output.
        encoding = getattr(stream, "encoding", None) or "ascii"
        stream.write(text.encode(encoding, "backslashreplace").decode(encoding))


def _table(headers: Sequence[str], rows: Sequence[Sequence[str]]) -> str:
    widths = [len(h) for h in headers]
    for row in rows:
        for index, cell in enumerate(row):
            widths[index] = max(widths[index], len(cell))
    last = len(headers) - 1
    lines = []
    for row in [list(headers)] + [list(r) for r in rows]:
        cells = [cell if index == last else cell.ljust(widths[index]) for index, cell in enumerate(row)]
        lines.append("  ".join(cells).rstrip())
    return "\n".join(lines)


def _plural(count: int, noun: str) -> str:
    return f"{count} {noun}" if count == 1 else f"{count} {noun}s"


# --------------------------------------------------------------------------- parser

def _pair(value: str) -> Tuple[str, str]:
    name, sep, rest = value.partition("=")
    if not sep or not _NAME_RE.match(name):
        raise argparse.ArgumentTypeError("expected NAME=VALUE with a lowercase parameter name")
    return name, rest


def _param_name(value: str) -> str:
    if not _NAME_RE.match(value):
        raise argparse.ArgumentTypeError("expected a lowercase parameter name")
    return value


def _configure(parser: argparse.ArgumentParser) -> argparse.ArgumentParser:
    sub = parser.add_subparsers(dest="toolkit_command", metavar="COMMAND", required=True)

    listing = sub.add_parser("list", help="List operations (id, title, result kind)")
    listing.add_argument("--group", choices=GROUPS, help="Only this group")
    listing.add_argument("--json", action="store_true", help="Machine-readable output")

    groups = sub.add_parser("groups", help="List the operation groups")
    groups.add_argument("--json", action="store_true", help="Machine-readable output")

    desc = sub.add_parser("describe", help="Show one operation's parameters and example")
    desc.add_argument("operation", help="Operation id, for example reqlab.encode")
    desc.add_argument("--json", action="store_true", help="Machine-readable output")

    run = sub.add_parser(
        "run", help="Run one operation on data you supply", epilog=_EPILOG,
        description="Run one offline operation. Input comes only from the options below; "
                    "-p, -f and --stdin override keys given with --json-params.")
    run.add_argument("operation", help="Operation id (see: list)")
    run.add_argument("-p", "--param", dest="literal_params", action="append", default=[], type=_pair,
                     metavar="NAME=VALUE", help="Literal parameter value; repeat it for a list parameter")
    run.add_argument("-f", "--file", dest="file_params", action="append", default=[], type=_pair,
                     metavar="NAME=PATH", help="Read a local text file into a parameter")
    run.add_argument("--stdin", dest="stdin_param", type=_param_name, metavar="NAME",
                     help="Read one parameter from standard input")
    run.add_argument("--json-params", metavar="FILE|-",
                     help="JSON object with all parameters, from a file or standard input (-)")
    run.add_argument("-w", "--workspace", type=Path,
                     help="Workspace whose scope operations may filter by (read-only)")
    run.add_argument("--format", choices=FORMATS, default="pretty",
                     help="pretty: readable summary (default); json: the full envelope; "
                          "signals: one tab-separated line per signal; text: the bare result")
    run.add_argument("--output", type=Path, metavar="PATH",
                     help="Write the result to this file instead of standard output")
    run.add_argument("--force", action="store_true", help="Let --output replace an existing file")
    run.add_argument("--fail-on", choices=FAIL_ON_LEVELS, metavar="|".join(FAIL_ON_LEVELS),
                     help="Exit with code 3 when a signal at or above this severity is present")
    return parser


def build_parser(prog: str = "raven toolkit") -> argparse.ArgumentParser:
    return _configure(argparse.ArgumentParser(prog=prog, description=_DESCRIPTION, epilog=_EPILOG))


def add_subparser(subparsers: Any) -> argparse.ArgumentParser:
    """Mount the ``toolkit`` command on another parser's subparsers action."""
    return _configure(subparsers.add_parser(
        "toolkit", help="Offline analysis toolkit; no network", description=_DESCRIPTION, epilog=_EPILOG))


# --------------------------------------------------------------------------- list / groups / describe

def _warn_load_errors(err: Any) -> None:
    for name, kind in sorted(load_errors().items()):
        _emit(err, f"warning: built-in module {_cell(name, 60)} did not load ({_cell(kind, 60)})")


def _cmd_list(args: argparse.Namespace, out: Any, err: Any) -> int:
    info = describe_all(args.group)
    if args.json:
        info["load_errors"] = load_errors()
        _emit(out, safe_json(info))
        return EXIT_OK
    rows = [(_cell(op["id"], 80), _cell(op["title"], 70), _cell(op["returns"], 12))
            for op in info["operations"]]
    _emit(out, _table(("ID", "TITLE", "RETURNS"), rows))
    _emit(out, _plural(len(rows), "operation"))
    _warn_load_errors(err)
    return EXIT_OK


def _cmd_groups(args: argparse.Namespace, out: Any, err: Any) -> int:
    counts = {group: 0 for group in GROUPS}
    for op in list_operations():
        counts[op.group] = counts.get(op.group, 0) + 1
    if args.json:
        _emit(out, safe_json({"groups": [{"group": g, "operations": n} for g, n in counts.items()]}))
        return EXIT_OK
    _emit(out, _table(("GROUP", "OPERATIONS"), [(g, str(n)) for g, n in counts.items()]))
    _warn_load_errors(err)
    return EXIT_OK


def _suggest(op_id: str) -> str:
    close = difflib.get_close_matches(op_id[:200], [op.id for op in list_operations()], n=3, cutoff=0.6)
    return " (did you mean: " + ", ".join(close) + "?)" if close else ""


def _cmd_describe(args: argparse.Namespace, out: Any, err: Any) -> int:
    op = get_operation(args.operation)
    if op is None:
        _emit(err, f"error [unknown_operation]: unknown operation {_cell(args.operation, 120)}"
                   f"{_suggest(args.operation)}")
        return EXIT_OPERATION_ERROR
    info = describe(op)
    if args.json:
        _emit(out, safe_json(info))
        return EXIT_OK
    lines = [f"{info['id']}  {_cell(info['title'], 100)}"]
    if info["summary"]:
        lines.append(safe_text(info["summary"]))
    facts = f"group: {info['group']}   returns: {info['returns']}"
    if info["tags"]:
        facts += "   tags: " + _cell(", ".join(str(t) for t in info["tags"]), 120)
    lines += [facts, ""]
    if info["params"]:
        rows = []
        for param in info["params"]:
            default = json.dumps(param["default"], ensure_ascii=False) if "default" in param else "-"
            rows.append((param["name"], param["type"], "yes" if param["required"] else "no",
                         _cell(default, 30), _cell(", ".join(param.get("choices", ())) or "-", 60),
                         _cell(param["description"], 100)))
        lines.append("Parameters:")
        table = _table(("NAME", "TYPE", "REQUIRED", "DEFAULT", "CHOICES", "DESCRIPTION"), rows)
        lines += ["  " + line for line in table.split("\n")]
    else:
        lines.append("Parameters: none")
    if "example" in info:
        lines += ["", "Example parameters (pass them with --json-params):"]
        lines += ["  " + line for line in safe_json(info["example"]).split("\n")]
    _emit(out, "\n".join(lines))
    return EXIT_OK


# --------------------------------------------------------------------------- reading input

def _reason(exc: BaseException) -> str:
    return _cell(getattr(exc, "strerror", None) or str(exc) or type(exc).__name__, 200)


def _decode(raw: bytes, what: str) -> str:
    encoding = "utf-8"
    if raw.startswith(b"\xef\xbb\xbf"):
        raw = raw[3:]
    elif raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        encoding = "utf-16"       # what a Windows PowerShell redirect writes
    try:
        text = raw.decode(encoding)
    except UnicodeDecodeError:
        text = "\x00"
    if "\x00" in text:
        raise _UsageError(f"{what} looks binary; the toolkit reads UTF-8 text only")
    return text


def _too_large(what: str) -> _UsageError:
    return _UsageError(f"{what} is too large (limit {MAX_FILE_BYTES} bytes)")


def _read_text_file(path_text: str, option: str) -> str:
    what = f"{option}: {_cell(path_text, 200)}"
    if not path_text:
        raise _UsageError(f"{option}: a file path is required")
    path = Path(path_text).expanduser()
    try:
        info = os.stat(path)
        if not stat.S_ISREG(info.st_mode):
            raise _UsageError(f"{what} is not a regular file")
        if info.st_size > MAX_FILE_BYTES:
            raise _too_large(what)
        with open(path, "rb") as handle:
            raw = handle.read(MAX_FILE_BYTES + 1)
    except (OSError, ValueError) as exc:
        raise _UsageError(f"{what}: cannot read the file ({_reason(exc)})") from None
    if len(raw) > MAX_FILE_BYTES:
        raise _too_large(what)
    return _decode(raw, what)


def _read_stdin(stream: Any, option: str) -> str:
    what = f"{option}: standard input"
    source = getattr(stream, "buffer", None) or stream
    try:
        data = source.read(MAX_FILE_BYTES + 1)
    except (OSError, ValueError) as exc:      # UnicodeDecodeError is a ValueError
        raise _UsageError(f"{what}: cannot read it ({_reason(exc)})") from None
    if data is None:
        data = ""
    if len(data) > MAX_FILE_BYTES:
        raise _too_large(what)
    if isinstance(data, (bytes, bytearray)):
        return _decode(bytes(data), what)
    if "\x00" in data:
        raise _UsageError(f"{what} looks binary; the toolkit reads UTF-8 text only")
    return data


def _parse_params_object(text: str, option: str) -> Dict[str, Any]:
    try:
        value = json.loads(text)
    except (ValueError, RecursionError):
        raise _UsageError(f"{option}: not valid JSON") from None
    if not isinstance(value, dict):
        raise _UsageError(f"{option}: the JSON value must be an object of parameters")
    return value


def _collect_params(args: argparse.Namespace, stdin: Any) -> Dict[str, Any]:
    if args.json_params == "-" and args.stdin_param:
        raise _UsageError("--stdin and --json-params - both read standard input; use one of them")
    params: Dict[str, Any] = {}
    if args.json_params == "-":
        params = _parse_params_object(_read_stdin(stdin, "--json-params"), "--json-params")
    elif args.json_params is not None:
        params = _parse_params_object(_read_text_file(args.json_params, "--json-params"), "--json-params")

    op = get_operation(args.operation)
    list_params = {p.name for p in op.params if p.type == "list"} if op is not None else set()
    explicit: Dict[str, Any] = {}
    sources: Dict[str, str] = {}

    def claim(name: str, option: str) -> None:
        if name in sources:
            raise _UsageError(f"parameter {name} is given more than once ({sources[name]} and {option})")
        sources[name] = option

    for name, value in args.literal_params:
        if name in explicit and sources.get(name) == "-p" and name in list_params:
            if not isinstance(explicit[name], list):
                explicit[name] = [explicit[name]]
            explicit[name].append(value)
            continue
        claim(name, "-p")
        explicit[name] = value
    for name, path_text in args.file_params:
        claim(name, "-f")
        explicit[name] = _read_text_file(path_text, f"-f {name}")
    if args.stdin_param:
        claim(args.stdin_param, "--stdin")
        explicit[args.stdin_param] = _read_stdin(stdin, f"--stdin {args.stdin_param}")
    params.update(explicit)
    return params


def _load_scope(workspace: Path) -> Any:
    what = f"workspace {_cell(str(workspace), 200)}"
    try:
        from ..config import Config        # lazy: only -w needs it
        return Config.load(workspace.expanduser().resolve()).scope
    except FileNotFoundError:
        raise _UsageError(f"{what}: no scope.json found there") from None
    except (OSError, ValueError, TypeError) as exc:
        raise _UsageError(f"{what}: scope.json cannot be used ({_reason(exc)})") from None


# --------------------------------------------------------------------------- rendering a run

def _rank(severity: Any) -> int:
    # An unknown severity sorts above "high" so a gate never passes it by accident.
    text = str(severity).strip().lower()
    return SEVERITIES.index(text) if text in SEVERITIES else len(SEVERITIES)


def _find_signals(envelope: Mapping[str, Any]) -> Optional[List[Dict[str, Any]]]:
    """The signal list of a result, or ``None`` when the result has none to read."""
    if not envelope.get("ok") or envelope.get("truncated"):
        return None
    result = envelope.get("result")
    found = None
    if isinstance(result, dict) and isinstance(result.get("signals"), list):
        found = result["signals"]
    elif isinstance(result, list) and envelope.get("returns") == "signals":
        found = result
    if found is None or not all(isinstance(item, dict) for item in found):
        return None
    return found


def _sorted_signals(signals: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    def key(signal: Dict[str, Any]) -> Tuple[Any, ...]:
        confidence = signal.get("confidence")
        if isinstance(confidence, bool) or not isinstance(confidence, (int, float)) or confidence != confidence:
            confidence = 0.0
        return (-_rank(signal.get("severity")), -float(confidence),
                str(signal.get("kind", "")), str(signal.get("location", "")))
    return sorted(signals, key=key)


def _severity_label(signal: Mapping[str, Any]) -> str:
    return _cell(str(signal.get("severity", "")).strip().lower(), 12) or "?"


def _signals_summary(signals: List[Dict[str, Any]]) -> str:
    if not signals:
        return "No signals."
    counts: Dict[str, int] = {}
    for signal in _sorted_signals(signals):
        label = _severity_label(signal)
        counts[label] = counts.get(label, 0) + 1
    parts = ", ".join(f"{count} {label}" for label, count in counts.items())
    return f"{_plural(len(signals), 'signal')}: {parts}. These are review priorities, not verdicts."


def _signals_table(signals: List[Dict[str, Any]]) -> str:
    if not signals:
        return _signals_summary(signals)
    rows = [(_severity_label(s), _cell(s.get("title"), 70), _cell(s.get("location"), 40) or "-",
             _cell(s.get("evidence"), 60) or "-") for s in _sorted_signals(signals)]
    return _table(("SEVERITY", "TITLE", "LOCATION", "EVIDENCE"), rows) + "\n\n" + _signals_summary(signals)


def _signals_lines(signals: List[Dict[str, Any]]) -> str:
    return "\n".join("\t".join((_severity_label(s), _cell(s.get("kind"), 120), _cell(s.get("location"), 200),
                                _cell(s.get("title"), 200))) for s in _sorted_signals(signals))


def _render(envelope: Mapping[str, Any], fmt: str) -> Optional[str]:
    """The document for standard output or ``--output``; ``None`` when there is none."""
    if fmt == "json":
        return safe_json(envelope)
    if not envelope.get("ok"):
        return None
    result = envelope.get("result")
    signals = _find_signals(envelope)
    if fmt == "signals":
        if signals is None:
            raise _UsageError("--format signals: this result has no signal list; use --format pretty or json")
        return _signals_lines(signals)
    if fmt == "pretty" and signals is not None and envelope.get("returns") == "signals":
        return _signals_table(signals)
    if isinstance(result, str):
        return safe_text(result)
    return safe_json(result)


def _check_output_target(path: Path, force: bool) -> Path:
    path = path.expanduser()
    shown = _cell(str(path), 200)
    if path.is_dir():
        raise _UsageError(f"--output: {shown} is a directory")
    if not force and os.path.lexists(path):
        raise _UsageError(f"--output: {shown} already exists; use --force to replace it")
    if not path.parent.is_dir():
        raise _UsageError(f"--output: the directory of {shown} does not exist")
    return path


def _write_output(path: Path, text: str, force: bool) -> int:
    if text and not text.endswith("\n"):
        text += "\n"
    shown = _cell(str(path), 200)
    # O_EXCL makes "do not overwrite" hold even if the file appeared after the first check.
    flags = os.O_WRONLY | os.O_CREAT | (os.O_TRUNC if force else os.O_EXCL)
    try:
        descriptor = os.open(path, flags, 0o600)
        with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(text)
    except FileExistsError:
        raise _UsageError(f"--output: {shown} already exists; use --force to replace it") from None
    except OSError as exc:
        raise _UsageError(f"--output: cannot write {shown} ({_reason(exc)})") from None
    return len(text.encode("utf-8"))


def _cmd_run(args: argparse.Namespace, stdin: Any, out: Any, err: Any) -> int:
    output = _check_output_target(args.output, args.force) if args.output is not None else None
    params = _collect_params(args, stdin)
    scope = _load_scope(args.workspace) if args.workspace is not None else None
    envelope = run_operation(args.operation, params, context=OpContext(scope=scope, actor="cli"))

    ok = bool(envelope.get("ok"))
    if not ok and args.format != "json":
        error = envelope.get("error") or {}
        hint = _suggest(args.operation) if error.get("code") == "unknown_operation" else ""
        _emit(err, f"error [{_cell(error.get('code'), 40)}]: {_cell(error.get('message'), 400)}{hint}")
    document = _render(envelope, args.format)
    if document is not None:
        if output is not None:
            size = _write_output(output, document, args.force)
            _emit(err, f"wrote {_cell(str(output), 200)} ({_plural(size, 'byte')})")
        elif document:
            _emit(out, document)
    if not ok:
        return EXIT_OPERATION_ERROR
    if envelope.get("truncated") and args.format != "json":
        _emit(err, "note: the result was larger than the output limit and was cut")

    if args.fail_on:
        signals = _find_signals(envelope)
        if signals is None:
            why = "the result was cut" if envelope.get("truncated") else "this result has no signal list"
            raise _UsageError(f"--fail-on cannot be checked: {why}")
        threshold = SEVERITIES.index(args.fail_on)
        hits = sum(1 for signal in signals if _rank(signal.get("severity")) >= threshold)
        if hits:
            _emit(err, f"fail-on: {_plural(hits, 'signal')} at or above {args.fail_on}")
            return EXIT_SIGNALS
    return EXIT_OK


# --------------------------------------------------------------------------- entry points

def run_parsed(args: argparse.Namespace, *, stdin: Any = None, stdout: Any = None,
               stderr: Any = None) -> int:
    """Run an already parsed ``toolkit`` command and return its exit code."""
    stdin = sys.stdin if stdin is None else stdin
    out = sys.stdout if stdout is None else stdout
    err = sys.stderr if stderr is None else stderr
    try:
        command = args.toolkit_command
        if command == "list":
            return _cmd_list(args, out, err)
        if command == "groups":
            return _cmd_groups(args, out, err)
        if command == "describe":
            return _cmd_describe(args, out, err)
        return _cmd_run(args, stdin, out, err)
    except _UsageError as exc:
        _emit(err, f"error: {exc}")
        return EXIT_USAGE
    except BrokenPipeError:
        # The reader went away (for example ``| head``); that is not a failure.
        if out is sys.stdout:
            with contextlib.suppress(OSError, ValueError, AttributeError):
                os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        return EXIT_OK
    except KeyboardInterrupt:
        return 130


def main(argv: Optional[Sequence[str]] = None, *, stdin: Any = None, stdout: Any = None,
         stderr: Any = None, prog: str = "raven toolkit") -> int:
    """Parse ``argv`` (default ``sys.argv[1:]``), run the command, return the exit code."""
    out = sys.stdout if stdout is None else stdout
    err = sys.stderr if stderr is None else stderr
    parser = build_parser(prog)
    try:
        # argparse prints help and errors to sys.stdout / sys.stderr and then exits.
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            args = parser.parse_args(None if argv is None else list(argv))
    except SystemExit as exc:
        code = exc.code
        return code if isinstance(code, int) else (EXIT_OK if code is None else EXIT_USAGE)
    return run_parsed(args, stdin=stdin, stdout=out, stderr=err)
