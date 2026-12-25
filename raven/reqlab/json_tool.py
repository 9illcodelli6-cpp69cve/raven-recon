"""Offline JSON inspection and formatting bench for the Repeater/Decoder panels.

Signals are review priorities, never verdicts: this module emits no signals at
all. Like :mod:`raven.reqlab.encoders` and :mod:`raven.reqlab.query_builder` it
is a pure text/data transform — a bench where a researcher pretty-prints,
minifies, flattens and reads the JSON request/response bodies they ALREADY
captured against an authorized, in-scope target. It is a FORMATTER and inspector
only: it makes no security claim and renders no verdict. Nothing is ever sent,
resolved, fetched, read from disk or written, and no string is ever invented —
every byte handled is the researcher's own captured input.

What it does

* :func:`pretty` re-emits parsed JSON indented (optionally with sorted keys).
* :func:`minify` re-emits parsed JSON with no insignificant whitespace.
* :func:`flatten` lists every leaf as a dotted/bracketed path (``a.b[0].c``) with
  its value, masking any value whose key reads like a credential so a captured
  secret never sits in the output.
* :func:`get` reads the value at one simple dotted/bracketed path; a missing path
  returns ``found=False``.

Limits, by design

* Pure standard library (``json``, ``re``, ``dataclasses``, ``typing``) plus the
  ``raven`` package. No sockets, no filesystem, no subprocess, no ``eval`` /
  ``exec``, no ``pickle``, no XML, no network.
* **Defensive: nothing here raises.** Invalid JSON yields ``valid=False`` with a
  neutral, static message and the parser's error position — the captured body is
  never placed in the error. Wrongly typed, empty, junk or binary input is
  coerced to what can be handled and a result object is always returned.
* Bounded: :data:`MAX_INPUT` characters of input text per call,
  :data:`MAX_PATHS` leaf paths from :func:`flatten` and :data:`MAX_VALUE_CHARS`
  characters per rendered value. Anything past a cap is dropped or clipped and
  recorded (``valid=False`` for oversized input, ``truncated=True`` for paths).
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any, Union

from raven.analyzers.base import MAX_INPUT_CHARS, clip, redact

__all__ = [
    "MAX_INPUT",
    "MAX_PATHS",
    "MAX_VALUE_CHARS",
    "JsonResult",
    "JsonPaths",
    "pretty",
    "minify",
    "flatten",
    "get",
]

Text = Union[str, bytes, bytearray, memoryview]

MAX_INPUT = MAX_INPUT_CHARS        # characters of input text accepted per call
MAX_PATHS = 50_000                 # leaf paths flatten() will emit before truncating
MAX_VALUE_CHARS = 4096             # characters kept in one rendered value

# A neutral, static message for input past the size cap (never echoes the body).
_OVERSIZED = "input is larger than the maximum of {} characters and was not parsed"

# Substrings (already normalised: lower-case, letters/digits only) in a key that
# read like a credential. A value under such a key is masked in flatten/get output.
_SECRET_KEY_PARTS = (
    "password", "passwd", "passphrase", "pwd", "token", "secret", "authorization",
    "auth", "cookie", "apikey", "accesskey", "secretkey", "privatekey", "session",
    "sessionid", "credential", "signature", "bearer", "refresh", "clientsecret",
)
# Exact normalised names that read like a credential on their own.
_SECRET_KEY_EXACT = frozenset({"key", "pass", "sig", "pin", "jwt", "sid", "otp", "csrf", "xsrf"})
# Everything but ASCII letters and digits is dropped before a key is compared.
_KEY_STRIP = {code: None for code in range(128) if not chr(code).isalnum()}

# One path step: an optional leading dot then a key, or a [digit] index.
_PATH_STEP_RE = re.compile(r"\.?([^.\[\]]+)|\[(\d+)\]")


# --------------------------------------------------------------------------- data shapes

@dataclass(frozen=True)
class JsonResult:
    """Result of :func:`pretty`, :func:`minify` or :func:`get`.

    ``valid`` says whether the input parsed as JSON. ``output`` is the formatted
    JSON (for :func:`pretty` / :func:`minify`) or the rendered value at the path
    (for :func:`get`); it is empty when the input is not valid JSON. ``found``
    says whether a :func:`get` path existed (always ``True`` for a successful
    pretty/minify). On a parse failure ``error`` carries a neutral message and
    ``line`` / ``column`` / ``position`` the parser's error position; the
    captured body is never placed in ``error``.
    """

    valid: bool = False
    output: str = ""
    found: bool = True
    error: str = ""
    line: int = 0
    column: int = 0
    position: int = 0

    def to_dict(self) -> dict:
        return {
            "valid": self.valid,
            "output": self.output,
            "found": self.found,
            "error": self.error,
            "line": self.line,
            "column": self.column,
            "position": self.position,
        }


@dataclass(frozen=True)
class JsonPaths:
    """Result of :func:`flatten`.

    ``paths`` is an ordered tuple of ``(path, value)`` pairs, one per leaf, in the
    JSON's written order. A value whose key reads like a credential is masked.
    ``truncated`` is ``True`` when there were more than :data:`MAX_PATHS` leaves.
    ``valid`` / ``error`` / position fields behave as in :class:`JsonResult`.
    """

    valid: bool = False
    paths: tuple = ()           # ((path_str, value_str), ...)
    truncated: bool = False
    error: str = ""
    line: int = 0
    column: int = 0
    position: int = 0

    def to_dict(self) -> dict:
        return {
            "valid": self.valid,
            "paths": [{"path": p, "value": v} for (p, v) in self.paths],
            "truncated": self.truncated,
            "error": self.error,
            "line": self.line,
            "column": self.column,
            "position": self.position,
        }


# --------------------------------------------------------------------------- helpers

def _as_text(value: Any) -> str:
    """Lenient text view of any input; bytes are decoded UTF-8 with replacement."""
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value).decode("utf-8", "replace")
    return value if isinstance(value, str) else str(value)


class _ParseError:
    """Neutral, body-free record of why parsing failed."""

    __slots__ = ("message", "line", "column", "position")

    def __init__(self, message: str, line: int = 0, column: int = 0, position: int = 0) -> None:
        self.message = message
        self.line = line
        self.column = column
        self.position = position


def _prepare(value: Any) -> tuple:
    """Return ``(text, error_or_None)``; a too-large or unusable input gives an error."""
    text = _as_text(value)
    if len(text) > MAX_INPUT:
        return "", _ParseError(_OVERSIZED.format(MAX_INPUT))
    return text, None


def _load(text: str) -> tuple:
    """Parse ``text``; return ``(ok, value, error_or_None)`` and never raise."""
    try:
        return True, json.loads(text), None
    except RecursionError:
        return False, None, _ParseError("the JSON is nested too deeply to parse")
    except json.JSONDecodeError as exc:
        # exc.msg is one of json's fixed phrases ("Expecting value", …) and holds
        # none of the document; the body is never copied into the message.
        return False, None, _ParseError(str(exc.msg), exc.lineno, exc.colno, exc.pos)
    except ValueError:
        return False, None, _ParseError("the input is not valid JSON")


def _fail(error: _ParseError, found: bool = False) -> JsonResult:
    return JsonResult(valid=False, output="", found=found, error=error.message,
                      line=error.line, column=error.column, position=error.position)


def _leaf_text(value: Any) -> str:
    """Render one JSON scalar as plain text (``null`` / ``true`` / numbers / string)."""
    if value is None:
        return "null"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if isinstance(value, str):
        return value
    if isinstance(value, (int, float)):
        return json.dumps(value)
    # Unreachable for scalars; a compact dump keeps any stray container readable.
    return json.dumps(value, ensure_ascii=False)


def _norm_key(key: Any) -> str:
    return str(key)[:96].lower().translate(_KEY_STRIP)


def _secret_key(key: Any) -> bool:
    """True when a key name reads like a credential (so its value is masked)."""
    norm = _norm_key(key)
    if not norm:
        return False
    if norm in _SECRET_KEY_EXACT:
        return True
    return any(part in norm for part in _SECRET_KEY_PARTS)


def _render_value(value: Any, governing_key: Any) -> str:
    """Display text for a flatten/get leaf: masked under a credential key, else clipped."""
    text = _leaf_text(value)
    if _secret_key(governing_key):
        return redact(text, 0)      # whole value is the secret: reveal nothing of it
    return clip(text, MAX_VALUE_CHARS)


# --------------------------------------------------------------------------- pretty / minify

def pretty(text: Any, *, indent: int = 2, sort_keys: bool = False) -> JsonResult:
    """Parse JSON and re-emit it indented.

    ``indent`` is clamped to an integer 0–8 (any other value falls back to 2);
    ``sort_keys`` sorts object keys. On invalid JSON returns ``valid=False`` with
    a neutral message and the error position. Never raises.
    """
    prepared, error = _prepare(text)
    if error is not None:
        return _fail(error)
    ok, value, error = _load(prepared)
    if not ok:
        return _fail(error)
    step = indent if (isinstance(indent, int) and not isinstance(indent, bool) and 0 <= indent <= 8) else 2
    output = json.dumps(value, indent=step, sort_keys=bool(sort_keys), ensure_ascii=False)
    return JsonResult(valid=True, output=output, found=True)


def minify(text: Any) -> JsonResult:
    """Parse JSON and re-emit it compact (``","`` / ``":"`` separators).

    ``minify(pretty(x).output)`` reproduces the same document. On invalid JSON
    returns ``valid=False`` with a neutral message. Never raises.
    """
    prepared, error = _prepare(text)
    if error is not None:
        return _fail(error)
    ok, value, error = _load(prepared)
    if not ok:
        return _fail(error)
    output = json.dumps(value, separators=(",", ":"), ensure_ascii=False)
    return JsonResult(valid=True, output=output, found=True)


# --------------------------------------------------------------------------- flatten

def flatten(text: Any) -> JsonPaths:
    """List every leaf of parsed JSON as a dotted/bracketed path and its value.

    Objects contribute ``parent.key`` steps and arrays ``parent[i]`` steps; an
    empty object or array is reported as a ``{}`` / ``[]`` leaf. A value whose
    governing key reads like a credential is masked with
    :func:`~raven.analyzers.base.redact`, so a captured secret never appears
    verbatim. Output is bounded to :data:`MAX_PATHS` leaves. Never raises.
    """
    prepared, error = _prepare(text)
    if error is not None:
        return JsonPaths(valid=False, error=error.message,
                         line=error.line, column=error.column, position=error.position)
    ok, value, error = _load(prepared)
    if not ok:
        return JsonPaths(valid=False, error=error.message,
                         line=error.line, column=error.column, position=error.position)

    pairs: list = []
    truncated = False
    # Iterative walk (no Python recursion limit); children pushed reversed so the
    # LIFO stack emits them in written order. Each frame carries the governing
    # key — the nearest enclosing object key — used only for credential masking.
    stack: list = [("", value, "")]
    while stack:
        if len(pairs) >= MAX_PATHS:
            truncated = True
            break
        path, node, governing_key = stack.pop()
        if isinstance(node, dict):
            if not node:
                pairs.append((path, "{}"))
                continue
            children = []
            for key, child in node.items():
                step = str(key)
                child_path = step if not path else f"{path}.{step}"
                children.append((child_path, child, key))
            stack.extend(reversed(children))
        elif isinstance(node, list):
            if not node:
                pairs.append((path, "[]"))
                continue
            children = []
            for index, child in enumerate(node):
                child_path = f"{path}[{index}]" if path else f"[{index}]"
                children.append((child_path, child, governing_key))
            stack.extend(reversed(children))
        else:
            pairs.append((path, _render_value(node, governing_key)))

    return JsonPaths(valid=True, paths=tuple(pairs), truncated=truncated)


# --------------------------------------------------------------------------- get

def _parse_path(path: Any) -> Any:
    """Tokenise a simple ``a.b[0].c`` path into keys and indices, or ``None`` if malformed."""
    text = _as_text(path).strip()
    if text.startswith("$"):
        text = text[1:]            # tolerate a JSONPath-style leading root
    tokens: list = []
    position = 0
    for match in _PATH_STEP_RE.finditer(text):
        if match.start() != position:
            return None            # a gap means the path is malformed
        key, index = match.group(1), match.group(2)
        tokens.append(int(index) if index is not None else key)
        position = match.end()
    if position != len(text):
        return None
    return tokens


def get(text: Any, path: Any) -> JsonResult:
    """Read the value at one simple dotted/bracketed path (``a.b[0].c``).

    A key step needs an object; a ``[i]`` step needs an array in range. A missing
    or malformed path returns ``found=False`` (never raises); an empty path
    returns the whole document. Invalid JSON returns ``valid=False``. A value read
    through a credential-like final key is masked.
    """
    prepared, error = _prepare(text)
    if error is not None:
        return _fail(error)
    ok, value, error = _load(prepared)
    if not ok:
        return _fail(error)

    tokens = _parse_path(path)
    if tokens is None:
        return JsonResult(valid=True, found=False, error="the path could not be parsed")

    current = value
    final_key: Any = ""
    for token in tokens:
        if isinstance(token, int):
            if isinstance(current, list) and 0 <= token < len(current):
                current = current[token]
                final_key = ""
            else:
                return JsonResult(valid=True, found=False)
        else:
            if isinstance(current, dict) and token in current:
                current = current[token]
                final_key = token
            else:
                return JsonResult(valid=True, found=False)

    if isinstance(current, (dict, list)):
        rendered = clip(json.dumps(current, separators=(",", ":"), ensure_ascii=False), MAX_VALUE_CHARS)
        if final_key and _secret_key(final_key):
            rendered = redact(rendered, 0)
        output = rendered
    else:
        output = _render_value(current, final_key)
    return JsonResult(valid=True, found=True, output=output)
