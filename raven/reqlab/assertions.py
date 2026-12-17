"""Request Lab assertions: declarative checks over an already-captured response.

Purpose
    A researcher writes down what "the fix works" or "access was denied" means
    (``status == 403``, ``body not contains "invoice 4711"``) and re-evaluates
    the same list on later captures: for retests, and to document expected
    against actual results.  ``Assertion`` is one check, ``evaluate`` runs a
    list against one response ``{status, headers, body, elapsed_ms, url}`` and
    returns an ``AssertionReport``; ``evaluate_many`` and ``summarize`` cover a
    retest run over several captures.  ``parse_assertions`` and
    ``format_assertions`` turn the checks into a compact text form and back.
    ``PRESETS`` holds factories for common bundles.

Targets and the value they yield
    ``status`` (number), ``header <name>`` (text; several headers of one name
    are joined with ``", "``), ``cookie <name>`` (the value of the first
    ``Set-Cookie`` of that name), ``body`` (text), ``json <path>`` (the first
    node the path matches, with its JSON type), ``time_ms`` (``elapsed_ms``),
    ``size`` (body length in bytes; UTF-8 length for a text body),
    ``content_type`` (media type in lower case without parameters, or its
    ``charset``) and ``redirect`` (the ``Location`` of a 3xx response as sent,
    or one part of it - ``host``, ``path``, ``query.<name>`` ... - after it is
    resolved against the response URL).

Text syntax (one assertion per line, ``#`` starts a comment)
    ``[not] <target> [<selector>] <operator> [<value>] [@nocase]
    [@severity <level>] [@label <text>]``::

        status == 403
        header content-type contains json
        json $.user.id == 42
        json $.items length >= 1
        body not contains "stack trace"
        cookie session absent
        time_ms < 2000
        status in [401, 403, 404]
        json $.total between 1 and 99
        not header x-powered-by matches "^PHP" @nocase @severity low
        json $.user json_schema_lite {"type": "object", "required": ["id"]}

    Tokens are separated by spaces; an operator glued to its neighbour
    (``status==403``) is not recognised.  A value is a quoted string (``"..."``
    or ``'...'`` with ``\\n \\t \\r \\b \\f \\/ \\\\ \\" \\' \\uXXXX``), a
    number, ``true``, ``false``, ``null``, a JSON list or object, or a bare
    word (taken as text).  Quote a value to keep ``"403"`` or ``"true"`` text.
    A leading ``not`` sets the negate flag; ``not contains``, ``not in``,
    ``!=`` and ``absent`` are operators of their own.

Limits
    * Pure evaluation of data that was already captured.  Nothing is sent, no
      file is read or written and no user code runs: there is no ``eval``, no
      scripting and no callable inside an ``Assertion``.
    * Outcomes are measurements for a human.  ``pass`` / ``fail`` say whether
      a written expectation held on one capture; nothing here labels a
      response as vulnerable or as safe.  An empty list of assertions passes.
    * JSON paths are the subset of ``raven.reqlab.variables`` (also RFC 6901
      pointers).  A path that matches several nodes is compared through its
      first match and the outcome says so; to assert on every element, select
      the array itself or use a filter with ``absent``, for example
      ``json $.items[?(@.owner!="me")] absent``.  The typed evaluator is not
      part of that module's public names; if it cannot be imported every
      ``json`` assertion reports an error instead of guessing types.
    * ``json`` comparisons are typed: ``42`` is not ``"42"`` and ``true`` is
      not ``1``.  For text targets (header, cookie, body, content_type,
      redirect) a number is compared numerically when the text is a number.
    * ``matches`` is a search, not a full match, and follows the regular
      expression safety rules of ``variables.py`` (length cap, refusal of
      back-references and nested quantifier shapes, bounded repeats, a work
      budget that may scan only a leading part of a large body; the outcome
      notes say when).  Capture groups are made non-capturing first, which
      does not change what a pattern without back-references matches.
    * ``json_schema_lite`` is a small subset of JSON Schema: ``type``
      (including ``integer`` and a list of types), ``required``,
      ``properties``, ``items`` (one schema), ``enum``, ``minLength``,
      ``maxLength``, ``minimum``, ``maximum`` and ``pattern`` (safe regular
      expression, search semantics).  Annotations (``title``, ``description``,
      ``$schema``, ``$id``, ``$comment``, ``default``, ``examples``) are
      ignored; any other keyword is rejected so that nobody assumes it was
      enforced.
    * ``ignore_case`` folds the compared text and the members of an ``in``
      list; it does not reach into nested lists or objects.
    * Two operators beyond the classic set exist for the presets:
      ``no_error_text`` (``raven.analyzers.error_leak.scan_errors`` reports no
      signal, optionally limited to categories) and ``same_shape`` (the JSON
      value has the same paths, JSON types and required keys as the baseline
      according to ``raven.analyzers.api_schema``; string formats are
      ignored).  Both analyzers are optional: when one is missing or fails the
      assertion reports an error.
    * Shown values are clipped and redaction is heuristic.  Cookie values,
      sensitive headers and values under credential-like names are always
      masked; other values are masked when their shape looks like a token.
      Text excerpts also mask ``Cookie`` / ``Set-Cookie`` lines, ``Bearer`` /
      ``Basic`` credentials, private key blocks and ``name=value`` pairs with
      a credential-like name.  A short secret under an innocent name can
      still be shown.
    * Assertion definitions are data too and are capped: ``MAX_ASSERTIONS``
      per call, ``MAX_RESPONSES`` per run, and one expected value holds at
      most ``MAX_EXPECTED_NODES`` elements and ``MAX_EXPECTED_TOTAL_CHARS``
      characters.  An iterable is never drained past its cap.  One response
      pays for at most ``MAX_REGEX_RUNS`` pattern runs (``matches`` and schema
      ``pattern`` together); assertions after that report an error.  The
      total work of a call is still the number of assertions times the
      per-assertion bounds, so a maximal list over a maximal body is slow.
    * ``redirect`` only knows 3xx responses with a ``Location`` header; HTML
      or script redirects are not seen.  ``size`` of a text body longer than
      ``MAX_SIZE_CHARS`` is its character count.  Bodies are read up to
      ``MAX_INPUT_CHARS`` characters.
"""
from __future__ import annotations

import json
import math
import re
from dataclasses import dataclass, field
from itertools import islice
from typing import Any, Callable, Iterable, Mapping, Optional
from urllib.parse import urljoin, urlsplit

from raven.analyzers.base import MAX_INPUT_CHARS, SEVERITIES, bound, clip, redact
from raven.importers.base import SENSITIVE_HEADERS
from raven.reqlab.variables import (
    MAX_PATTERN_CHARS,
    ExtractError,
    Extractor,
    check_regex,
    extract,
    looks_secret_name,
)

try:
    # extract() returns text, which loses the JSON type that type_is and typed
    # equality need, so the path evaluator itself is reused rather than copied.
    from raven.reqlab.variables import _compile_json_expression as _compile_path
except ImportError:                       # json assertions then report an error each
    _compile_path = None

try:
    from raven.analyzers.error_leak import CATEGORIES as _LEAK_CATEGORIES
    from raven.analyzers.error_leak import scan_errors as _scan_errors
except Exception:                         # optional analyzer; other authors may be editing it
    _LEAK_CATEGORIES = None
    _scan_errors = None

try:
    from raven.analyzers.api_schema import diff_schemas as _diff_schemas
    from raven.analyzers.api_schema import infer_schema as _infer_schema
except Exception:                         # optional analyzer, same reason
    _diff_schemas = None
    _infer_schema = None

__all__ = [
    "Assertion",
    "AssertionOutcome",
    "AssertionReport",
    "AssertionSpecError",
    "AssertionSyntaxError",
    "COMPARISONS",
    "ERROR_CATEGORIES",
    "MAX_ASSERTIONS",
    "MAX_EXPECTED_NODES",
    "MAX_EXPECTED_TOTAL_CHARS",
    "MAX_REGEX_RUNS",
    "MAX_RESPONSES",
    "MAX_SIZE_CHARS",
    "OPERATORS",
    "OUTCOMES",
    "PRESETS",
    "SCHEMA_KEYWORDS",
    "TARGETS",
    "TYPE_NAMES",
    "access_denied",
    "evaluate",
    "evaluate_many",
    "format_assertions",
    "json_shape_unchanged",
    "no_server_error",
    "no_stack_trace",
    "not_cached",
    "parse_assertions",
    "preset",
    "security_headers_present",
    "summarize",
]

TARGETS = (
    "status", "header", "cookie", "body", "json", "time_ms", "size", "content_type", "redirect",
)
OPERATORS = (
    "equals", "not_equals", "contains", "not_contains", "matches", "starts_with", "ends_with",
    "in", "not_in", "exists", "absent", "lt", "lte", "gt", "gte", "between", "length",
    "type_is", "is_json", "is_empty", "json_schema_lite", "same_as",
    "no_error_text", "same_shape",
)
COMPARISONS = ("==", "!=", "<", "<=", ">", ">=")
TYPE_NAMES = ("string", "number", "boolean", "array", "object", "null")
OUTCOMES = ("pass", "fail", "error")
SCHEMA_KEYWORDS = (
    "type", "required", "properties", "items", "enum", "minLength", "maxLength",
    "minimum", "maximum", "pattern",
)
ERROR_CATEGORIES = tuple(_LEAK_CATEGORIES) if _LEAK_CATEGORIES else (
    "stack-trace", "database-error", "template-error", "xml-error", "path-disclosure",
    "internal-address", "debug-output", "error-page", "version-disclosure",
)

MAX_ASSERTIONS = 1000
MAX_RESPONSES = 2000
MAX_TEXT_CHARS = 400_000          # assertion text handed to parse_assertions
MAX_LINE_CHARS = 16_384
MAX_SELECTOR_CHARS = 512
MAX_LABEL_CHARS = 200
MAX_EXPECTED_CHARS = 65_536       # one expected string
MAX_EXPECTED_NODES = 5_000        # values inside one expected list or object
MAX_EXPECTED_TOTAL_CHARS = 262_144    # text and keys of one expected value together
MAX_EXPECTED_DEPTH = 32
MAX_LIST_ITEMS = 256              # members of an ``in`` list or an ``enum``
MAX_SCHEMA_DEPTH = 16
MAX_ACTUAL_CHARS = 160            # a shown value
MAX_SIZE_CHARS = 8_000_000        # longer text bodies are sized by character count
MAX_REGEX_RUNS = 4_000            # pattern runs one response pays for, all assertions together

_MAX_HEADER_VALUES = 16           # same-name headers joined for one header assertion
_EXCERPT_CHARS = 1200             # text looked at when a value is prepared for display
_PREVIEW_NODES = 40
_PREVIEW_ITEMS = 8
_PREVIEW_DEPTH = 4
_MAX_COMPARE_NODES = 1_000_000
_MAX_SCHEMA_WORK = 200_000
_MAX_SCHEMA_PATTERNS = 2_000
_MAX_SCHEMA_ERRORS = 5
_MAX_INT = 10 ** 40

_SCHEMA_TYPES = TYPE_NAMES + ("integer",)
_SCHEMA_ANNOTATIONS = frozenset({
    "$schema", "$id", "$comment", "title", "description", "default", "examples",
})
_TEXT_TARGETS = frozenset({"header", "cookie", "body", "content_type", "redirect"})
_NUMBER_TARGETS = frozenset({"status", "time_ms", "size"})
_SELECTOR_REQUIRED = frozenset({"header", "cookie", "json"})
_SELECTOR_OPTIONAL = frozenset({"content_type", "redirect"})
_NO_EXPECTED = frozenset({"exists", "absent", "is_json", "is_empty", "same_as", "same_shape"})
_FOLDING = frozenset({
    "equals", "not_equals", "contains", "not_contains", "matches", "starts_with", "ends_with",
    "in", "not_in", "same_as",
})
_ORDERING = {"lt": "<", "lte": "<=", "gt": ">", "gte": ">="}
_OPERATOR_TARGETS = {
    "lt": frozenset(TARGETS) - {"content_type", "redirect"},
    "lte": frozenset(TARGETS) - {"content_type", "redirect"},
    "gt": frozenset(TARGETS) - {"content_type", "redirect"},
    "gte": frozenset(TARGETS) - {"content_type", "redirect"},
    "between": frozenset(TARGETS) - {"content_type", "redirect"},
    "length": _TEXT_TARGETS | {"json"},
    "type_is": frozenset({"json"}),
    "is_json": frozenset({"body", "header", "cookie", "json"}),
    "is_empty": _TEXT_TARGETS | {"json"},
    "json_schema_lite": frozenset({"json", "body"}),
    "no_error_text": frozenset({"body"}),
    "same_shape": frozenset({"json"}),
}

_NUMBER_RE = re.compile(r"-?(?:0|[1-9][0-9]{0,39})(?:\.[0-9]{1,40})?(?:[eE][+-]?[0-9]{1,4})?\Z")
_INTEGER_RE = re.compile(r"-?[0-9]{1,40}\Z")
_STATUS_RE = re.compile(r"[0-9]{1,6}\Z")
_IDENT_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,63}\Z")
_FLAGS_RE = re.compile(r"\(\?([aimsu]{1,5})\)")
_GROUP_NAME_RE = re.compile(r"\(\?P<[A-Za-z_][A-Za-z0-9_]{0,63}>")
_FORMAT_RE = re.compile(r"<[^<>|]{0,40}>")
_XSSI_PREFIXES = (")]}',", ")]}'", "while(1);", "for(;;);")

# Value shapes that are masked wherever they are shown. Prefixes are assembled
# from pieces so that no credential-shaped literal exists in this file.
_TOKEN_PREFIXES = (
    "sk" + "_live_", "sk" + "_test_", "rk" + "_live_", "gh" + "p_", "gh" + "o_", "gh" + "s_",
    "github" + "_pat_", "xox" + "b-", "xox" + "p-", "xox" + "a-", "AK" + "IA", "AS" + "IA",
    "AI" + "za", "gl" + "pat-",
)
_PLAIN_TOKEN_RE = re.compile(r"[A-Za-z0-9_\-+=~]{20,4096}\Z")
_BASE64_TOKEN_RE = re.compile(r"[A-Za-z0-9+/]{32,4096}={0,2}\Z")
_UUID_RE = re.compile(r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}\Z")
_JWT_RE = re.compile(r"eyJ[A-Za-z0-9_\-]{6,2048}\.[A-Za-z0-9_\-]{4,4096}(?:\.[A-Za-z0-9_\-]{0,1024})?")
_INLINE_KV_RE = re.compile(
    r"(?i)((?:pass(?:word|wd)?|pwd|secret|token|api[_-]?key|session(?:id)?|sid|"
    r"auth(?:orization)?|csrf|xsrf|jwt|signature|credential)[A-Za-z0-9_\-]{0,24}"
    r"[\"']?\s{0,3}[:=]\s{0,3})"
    # A quoted value is taken up to its closing quote, so a secret with spaces is masked whole.
    r"(\"(?:[^\"\\\r\n]|\\.){0,512}\"?|'(?:[^'\\\r\n]|\\.){0,512}'?|[^\s\"'&;,<>]{1,512})"
)
_INLINE_COOKIE_RE = re.compile(r"(?i)\b((?:set-)?cookie\s{0,3}:\s{0,3})([^\r\n]{1,1024})")
_INLINE_KEY_BLOCK_RE = re.compile(
    "(" + "-" * 5 + r"BEGIN [A-Z0-9 ]{0,40}" + "PRIVATE " + "KEY" + "-" * 5 + r")[^\-]{1,4096}")
_INLINE_AUTH_RE = re.compile(r"(?i)\b((?:bearer|basic)\s{1,3})([A-Za-z0-9_\-+/=.~]{8,1024})")
_INLINE_RUN_RE = re.compile(r"[A-Za-z0-9_\-+=~]{24,512}")


class AssertionSpecError(ValueError):
    """An assertion is not well formed. ``field`` names the offending part when known."""

    def __init__(self, message: str, field: str = ""):
        super().__init__(message)
        self.field = field


class AssertionSyntaxError(AssertionSpecError):
    """Assertion text could not be parsed. ``line`` and ``column`` are 1-based."""

    def __init__(self, reason: str, line: int, column: int):
        super().__init__(f"line {line}, column {column}: {reason}")
        self.reason = reason
        self.line = line
        self.column = column


class _EvalError(Exception):
    """One assertion could not be evaluated; becomes an ``error`` outcome, never escapes."""


class _Absent:
    """Marker for "the response has no such value" (distinct from JSON null)."""

    def __repr__(self) -> str:
        return "(absent)"


_ABSENT = _Absent()


def _refuse(field_name: str, message: str) -> None:
    raise AssertionSpecError(message, field_name)


def _is_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _type_name(value: Any) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, (int, float)):
        return "number"
    if isinstance(value, str):
        return "string"
    if isinstance(value, list):
        return "array"
    if isinstance(value, dict):
        return "object"
    return "unknown"


# --------------------------------------------------------------------------- #
# Regular expressions (safety rules come from variables.py)
# --------------------------------------------------------------------------- #

def _noncapturing(pattern: str) -> str:
    """Turn capture groups into ``(?:...)`` so a match never depends on which group took part."""
    out: list = []
    i, n = 0, len(pattern)
    while i < n:
        c = pattern[i]
        if c == "\\":
            out.append(pattern[i:i + 2])
            i += 2
        elif c == "[":
            j = i + 1
            if pattern.startswith("^", j):
                j += 1
            if pattern.startswith("]", j):
                j += 1
            while j < n and pattern[j] != "]":
                j += 2 if pattern[j] == "\\" else 1
            out.append(pattern[i:j + 1])
            i = j + 1
        elif c == "(":
            named = _GROUP_NAME_RE.match(pattern, i)
            if named:
                out.append("(?:")
                i = named.end()
            elif pattern.startswith("(?", i):
                out.append(c)
                i += 1
            else:
                out.append("(?:")
                i += 1
        else:
            out.append(c)
            i += 1
    return "".join(out)


def _prepare_pattern(pattern: Any, ignore_case: bool) -> str:
    """The pattern as it is handed to variables.py, or ``AssertionSpecError``."""
    if not isinstance(pattern, str) or not pattern:
        _refuse("expected", "a pattern must be non-empty text")
    if len(pattern) > MAX_PATTERN_CHARS:
        _refuse("expected", f"pattern is longer than {MAX_PATTERN_CHARS} characters")
    prepared = _noncapturing(pattern)
    if ignore_case:
        flags = _FLAGS_RE.match(prepared)
        if flags is None:
            prepared = "(?i)" + prepared
        elif "i" not in flags.group(1):
            letters = "".join(sorted(set(flags.group(1)) | {"i"}))
            prepared = "(?" + letters + ")" + prepared[flags.end():]
    if len(prepared) > MAX_PATTERN_CHARS:
        _refuse("expected", f"pattern is longer than {MAX_PATTERN_CHARS} characters once its "
                            "capture groups are made non-capturing")
    try:
        check_regex(prepared)
    except ExtractError as exc:
        _refuse("expected", f"pattern refused: {exc}")
    return prepared


def _regex_search(pattern: str, ignore_case: bool, text: str, notes: list, budget: list) -> bool:
    """Search ``text`` through variables.extract so its bounds and budget apply unchanged.

    ``budget`` is the one-item list of pattern runs left for the response.
    """
    try:
        prepared = _prepare_pattern(pattern, ignore_case)
    except AssertionSpecError as exc:
        raise _EvalError(str(exc)) from None
    budget[0] -= 1
    if budget[0] < 0:
        raise _EvalError(f"the {MAX_REGEX_RUNS} pattern runs one response pays for are used up")
    try:
        result = extract([Extractor("m", "body-regex", prepared)],
                         status=None, headers=None, body=text)
    except ExtractError as exc:
        raise _EvalError(str(exc)) from None
    for note in result.notes:
        note = note[3:] if note.startswith("m: ") else note
        if note not in notes:
            notes.append(note)
    if "m" in result.values:
        return True
    problem = result.errors.get("m", "no match")
    if problem == "no match":
        return False
    raise _EvalError(problem)


# --------------------------------------------------------------------------- #
# Expected values and the schema subset
# --------------------------------------------------------------------------- #

def _clean_json(value: Any, depth: int, counter: list) -> Any:
    """A bounded copy of ``value`` made of JSON types only (tuples become lists)."""
    counter[0] += 1
    if counter[0] > MAX_EXPECTED_NODES:
        _refuse("expected", f"expected value holds more than {MAX_EXPECTED_NODES} elements")
    if isinstance(value, str):
        counter[1] += len(value)
    if counter[1] > MAX_EXPECTED_TOTAL_CHARS:
        _refuse("expected", "expected value holds more than "
                            f"{MAX_EXPECTED_TOTAL_CHARS} characters in all")
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, int):
        if abs(value) >= _MAX_INT:
            _refuse("expected", "expected number is out of range")
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            _refuse("expected", "expected number must be finite")
        return value
    if isinstance(value, str):
        if len(value) > MAX_EXPECTED_CHARS:
            _refuse("expected", f"expected text is longer than {MAX_EXPECTED_CHARS} characters")
        return value
    if depth >= MAX_EXPECTED_DEPTH:
        _refuse("expected", f"expected value nests deeper than {MAX_EXPECTED_DEPTH} levels")
    if isinstance(value, (list, tuple)):
        return [_clean_json(item, depth + 1, counter) for item in value]
    if isinstance(value, Mapping):
        out: dict = {}
        for key, item in value.items():
            if not isinstance(key, str) or len(key) > MAX_SELECTOR_CHARS:
                _refuse("expected", "object keys in an expected value must be short text")
            counter[1] += len(key)
            out[key] = _clean_json(item, depth + 1, counter)
        return out
    _refuse("expected", "expected value must be JSON data: text, number, true, false, null, "
                        "list or object")


def _check_schema(schema: Any, where: str, depth: int) -> None:
    here = where or "/"
    if not isinstance(schema, dict):
        _refuse("expected", f"schema at {here} must be an object")
    if depth > MAX_SCHEMA_DEPTH:
        _refuse("expected", f"schema nests deeper than {MAX_SCHEMA_DEPTH} levels")
    for key, value in schema.items():
        spot = f"{where}/{clip(key, 40)}"
        if key in _SCHEMA_ANNOTATIONS:
            continue
        if key == "type":
            names = value if isinstance(value, list) else [value]
            if not names or any(not isinstance(n, str) or n not in _SCHEMA_TYPES for n in names):
                _refuse("expected", f"schema at {spot}: type must be one of "
                                    f"{', '.join(_SCHEMA_TYPES)} (or a list of them)")
        elif key == "required":
            if not isinstance(value, list) or any(not isinstance(n, str) for n in value):
                _refuse("expected", f"schema at {spot}: required must be a list of property names")
        elif key == "properties":
            if not isinstance(value, dict):
                _refuse("expected", f"schema at {spot}: properties must be an object")
            for name, sub in value.items():
                _check_schema(sub, f"{spot}/{clip(name, 40)}", depth + 1)
        elif key == "items":
            _check_schema(value, spot, depth + 1)
        elif key == "enum":
            if not isinstance(value, list) or not 1 <= len(value) <= MAX_LIST_ITEMS:
                _refuse("expected", f"schema at {spot}: enum must be a list of 1 to "
                                    f"{MAX_LIST_ITEMS} values")
        elif key in ("minLength", "maxLength"):
            if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                _refuse("expected", f"schema at {spot}: {key} must be a non-negative integer")
        elif key in ("minimum", "maximum"):
            if not _is_number(value):
                _refuse("expected", f"schema at {spot}: {key} must be a number")
        elif key == "pattern":
            try:
                _prepare_pattern(value, False)
            except AssertionSpecError as exc:
                _refuse("expected", f"schema at {spot}: {exc}")
        else:
            _refuse("expected", f"schema at {spot}: keyword {clip(key, 40)!r} is not in the "
                                f"supported subset ({', '.join(SCHEMA_KEYWORDS)})")


def _check_expected(target: str, operator: str, expected: Any, ignore_case: bool) -> Any:
    """Validate ``expected`` for this operator and target; return the stored copy."""
    if operator in _NO_EXPECTED:
        if expected is not None:
            _refuse("expected", f"{operator} takes no expected value")
        return None
    value = _clean_json(expected, 0, [0, 0])
    numeric = target in _NUMBER_TARGETS
    textual = target in _TEXT_TARGETS
    if operator in ("equals", "not_equals"):
        if numeric and not _is_number(value):
            _refuse("expected", f"{target} is compared with a number")
        if textual and (value is None or isinstance(value, (list, dict))):
            _refuse("expected", f"{target} is text: compare it with text, a number, true or "
                                "false (use absent for a missing value)")
    elif operator in ("contains", "not_contains", "starts_with", "ends_with"):
        container_ok = target == "json" and operator in ("contains", "not_contains")
        if not container_ok and (isinstance(value, bool) or not isinstance(value, (str, int, float))):
            _refuse("expected", f"{operator} needs text or a number")
        if value == "" and not container_ok:
            _refuse("expected", f"{operator} with empty text always holds")
    elif operator == "matches":
        _prepare_pattern(value, ignore_case)
    elif operator in ("in", "not_in"):
        if not isinstance(value, list) or not 1 <= len(value) <= MAX_LIST_ITEMS:
            _refuse("expected", f"{operator} needs a list of 1 to {MAX_LIST_ITEMS} values")
        if numeric and not all(_is_number(item) for item in value):
            _refuse("expected", f"{target} is compared with numbers")
        if textual and any(item is None or isinstance(item, (list, dict)) for item in value):
            _refuse("expected", f"{target} is text: list text, numbers, true or false")
    elif operator in _ORDERING:
        if not _is_number(value):
            _refuse("expected", f"{operator} needs a number")
    elif operator == "between":
        if (not isinstance(value, list) or len(value) != 2
                or not all(_is_number(item) for item in value) or value[0] > value[1]):
            _refuse("expected", "between needs two numbers, the lower one first")
    elif operator == "length":
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            _refuse("expected", "length is compared with a non-negative integer")
    elif operator == "type_is":
        if not isinstance(value, str) or value not in TYPE_NAMES:
            _refuse("expected", f"type_is needs one of {', '.join(TYPE_NAMES)}")
    elif operator == "json_schema_lite":
        _check_schema(value, "", 0)
    elif operator == "no_error_text":
        if value is None:
            return None
        if (not isinstance(value, list) or not 1 <= len(value) <= MAX_LIST_ITEMS
                or any(not isinstance(item, str) or item not in ERROR_CATEGORIES for item in value)):
            _refuse("expected", "no_error_text takes no value or a list of categories: "
                                + ", ".join(ERROR_CATEGORIES))
    return value


def _copy_json(value: Any) -> Any:
    if isinstance(value, list):
        return [_copy_json(item) for item in value]
    if isinstance(value, dict):
        return {key: _copy_json(item) for key, item in value.items()}
    return value


# --------------------------------------------------------------------------- #
# Assertion
# --------------------------------------------------------------------------- #

_FIELDS = ("target", "selector", "operator", "expected", "negate", "label", "severity",
           "ignore_case", "comparison")


@dataclass(frozen=True)
class Assertion:
    """One declarative check. Construction validates everything and raises ``AssertionSpecError``.

    ``selector`` is a header name, a cookie name, a JSON path or pointer
    (``json``; empty means the root), ``""`` or ``charset`` (``content_type``),
    ``""`` or a URL part such as ``host`` or ``query.next`` (``redirect``), and
    empty for the other targets.  ``expected`` is JSON data: text, number,
    ``True``/``False``, ``None`` (JSON null), list or dict, as the operator
    requires.  ``negate`` inverts pass and fail (never an error).
    ``severity`` is the review priority of a failure.  ``ignore_case`` gives
    the case-insensitive variant of the text operators.  ``comparison`` is used
    by ``length`` only (one of ``COMPARISONS``, default ``==``).
    """

    target: str
    selector: str = ""
    operator: str = "exists"
    expected: Any = None
    negate: bool = False
    label: str = ""
    severity: str = "medium"
    ignore_case: bool = False
    comparison: str = ""

    def __post_init__(self):
        target, operator, selector = self.target, self.operator, self.selector
        if not isinstance(target, str) or target not in TARGETS:
            _refuse("target", f"target must be one of {', '.join(TARGETS)}")
        if not isinstance(operator, str) or operator not in OPERATORS:
            _refuse("operator", f"operator must be one of {', '.join(OPERATORS)}")
        if not isinstance(selector, str):
            _refuse("selector", "selector must be text")
        if len(selector) > MAX_SELECTOR_CHARS:
            _refuse("selector", f"selector is longer than {MAX_SELECTOR_CHARS} characters")
        if any(c in selector for c in "\r\n\x00"):
            _refuse("selector", "selector must not hold CR, LF or NUL")
        if target in ("header", "cookie"):
            if not selector.strip():
                _refuse("selector", f"{target} needs a {target} name as selector")
        elif target == "json":
            if not selector.strip():
                selector = "$"
                object.__setattr__(self, "selector", selector)
            if _compile_path is not None:
                try:
                    _compile_path(selector.strip())
                except ExtractError as exc:
                    _refuse("selector", f"selector: {exc}")
        elif target == "content_type":
            if selector not in ("", "charset"):
                _refuse("selector", "content_type takes no selector or 'charset'")
        elif target == "redirect":
            if selector:
                problems = Extractor("u", "url", selector).problems()
                if problems:
                    _refuse("selector", f"selector: {problems[0]}")
        elif selector:
            _refuse("selector", f"{target} takes no selector")
        if not isinstance(self.negate, bool):
            _refuse("negate", "negate must be true or false")
        if not isinstance(self.ignore_case, bool):
            _refuse("ignore_case", "ignore_case must be true or false")
        if not isinstance(self.label, str) or len(self.label) > MAX_LABEL_CHARS:
            _refuse("label", f"label must be text of at most {MAX_LABEL_CHARS} characters")
        if not isinstance(self.severity, str) or self.severity not in SEVERITIES:
            _refuse("severity", f"severity must be one of {', '.join(SEVERITIES)}")
        allowed = _OPERATOR_TARGETS.get(operator)
        if allowed is not None and target not in allowed:
            _refuse("operator", f"{operator} does not apply to {target} "
                                f"(it applies to {', '.join(t for t in TARGETS if t in allowed)})")
        if self.ignore_case and operator not in _FOLDING:
            _refuse("ignore_case", f"ignore_case has no meaning for {operator}")
        comparison = self.comparison
        if operator == "length":
            comparison = comparison or "=="
            if comparison not in COMPARISONS:
                _refuse("comparison", f"length is compared with one of {' '.join(COMPARISONS)}")
            object.__setattr__(self, "comparison", comparison)
        elif comparison != "":
            _refuse("comparison", "comparison is used by the length operator only")
        object.__setattr__(
            self, "expected", _check_expected(target, operator, self.expected, self.ignore_case))

    def to_dict(self) -> dict:
        return {
            "target": self.target,
            "selector": self.selector,
            "operator": self.operator,
            "expected": _copy_json(self.expected),
            "negate": self.negate,
            "label": self.label,
            "severity": self.severity,
            "ignore_case": self.ignore_case,
            "comparison": self.comparison,
        }

    @classmethod
    def from_dict(cls, data: Mapping) -> "Assertion":
        """Strict inverse of ``to_dict``: unknown keys and wrong types are refused, nothing is coerced."""
        if not isinstance(data, Mapping):
            raise AssertionSpecError("an assertion is described by a mapping")
        unknown = sorted(str(key) for key in data if key not in _FIELDS)
        if unknown:
            raise AssertionSpecError(
                f"unknown key {clip(unknown[0], 40)!r}; keys are {', '.join(_FIELDS)}")
        for key in ("target", "operator"):
            if key not in data:
                raise AssertionSpecError(f"an assertion needs {key!r}", key)
        operator = data["operator"]
        if (isinstance(operator, str) and operator in OPERATORS and "expected" not in data
                and operator not in _NO_EXPECTED and operator != "no_error_text"):
            raise AssertionSpecError(f"{operator} needs 'expected'", "expected")
        return cls(**{key: data[key] for key in _FIELDS if key in data})

    def to_text(self) -> str:
        """This assertion as one line of the text syntax."""
        return _format_one(self)


# --------------------------------------------------------------------------- #
# Showing values: clipped, and masked when they look like a credential
# --------------------------------------------------------------------------- #

def _token_shaped(text: str) -> bool:
    if _UUID_RE.match(text):
        return False
    if _PLAIN_TOKEN_RE.match(text):
        return (any(c.isdigit() for c in text) and any(c.isalpha() for c in text)
                and len(set(text)) >= 8)
    if _BASE64_TOKEN_RE.match(text) and not text.startswith("/"):
        return (any(c.isdigit() for c in text) and any(c.islower() for c in text)
                and any(c.isupper() for c in text))
    return False


def _looks_secret_value(text: str) -> bool:
    if not 16 <= len(text) <= 8192:
        return False                      # longer text is handled by inline masking
    head = text.strip()
    if head[:8].lower().startswith(("bearer ", "basic ")):
        return True
    if head.startswith(_TOKEN_PREFIXES):
        return True
    if "-----BEGIN" in head and "PRIVATE KEY" in head:
        return True
    if _JWT_RE.match(head):
        return True
    return _token_shaped(head)


def _mask_pair(match: Any) -> str:
    value = match.group(2)
    quote = value[0] if value[:1] in ("\"", "'") else ""
    if not quote:
        return match.group(1) + redact(value)
    closed = len(value) > 1 and value.endswith(quote)
    inner = value[1:-1] if closed else value[1:]
    return match.group(1) + quote + redact(inner) + (quote if closed else "")


def _mask_inline(text: str) -> str:
    """Mask credential-like pieces inside a short excerpt (never run on a whole body)."""
    text = _INLINE_KEY_BLOCK_RE.sub(lambda m: m.group(1) + " [redacted key material] ", text)
    text = _INLINE_COOKIE_RE.sub(lambda m: m.group(1) + redact(m.group(2)), text)
    # Before the name=value rule: that one would mask the word "Bearer" and stop at the space.
    text = _INLINE_AUTH_RE.sub(lambda m: m.group(1) + redact(m.group(2)), text)
    text = _INLINE_KV_RE.sub(_mask_pair, text)
    text = _JWT_RE.sub(lambda m: redact(m.group(0)), text)
    return _INLINE_RUN_RE.sub(
        lambda m: redact(m.group(0)) if _token_shaped(m.group(0)) else m.group(0), text)


def _number_text(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, float):
        return repr(value)
    try:
        return str(value)
    except ValueError:                    # an integer too long to print
        return "(very large number)"


def _preview(value: Any, hide: bool) -> str:
    """Compact, bounded rendering of a JSON value; values under credential-like keys are masked."""
    budget = [_PREVIEW_NODES]

    def walk(node: Any, depth: int, hidden: bool) -> str:
        budget[0] -= 1
        if budget[0] < 0:
            return "…"
        if isinstance(node, str):
            if hidden or _looks_secret_value(node):
                return redact(node)
            return json.dumps(clip(node, 60), ensure_ascii=False)
        if node is None:
            return "null"
        if isinstance(node, (bool, int, float)):
            text = _number_text(node)
            return redact(text) if hidden else clip(text, 40)
        if depth >= _PREVIEW_DEPTH:
            return "…"
        if isinstance(node, list):
            parts = [walk(item, depth + 1, hidden) for item in node[:_PREVIEW_ITEMS]]
            if len(node) > _PREVIEW_ITEMS:
                parts.append("…")
            return "[" + ", ".join(parts) + "]"
        if isinstance(node, dict):
            parts = []
            for index, (key, item) in enumerate(node.items()):
                if index >= _PREVIEW_ITEMS:
                    parts.append("…")
                    break
                name = str(key)
                shown = walk(item, depth + 1, hidden or looks_secret_name(name))
                parts.append(json.dumps(clip(name, 40), ensure_ascii=False) + ": " + shown)
            return "{" + ", ".join(parts) + "}"
        return "(unknown)"

    return walk(value, 0, hide)


def _show(value: Any, secret: bool = False) -> str:
    """One short printable line for a value; masked when the name or the shape asks for it."""
    if value is _ABSENT:
        return "(absent)"
    if isinstance(value, str):
        if secret or _looks_secret_value(value):
            return redact(value)
        shown = '"' + clip(_mask_inline(value[:_EXCERPT_CHARS]), MAX_ACTUAL_CHARS) + '"'
        if len(value) > MAX_ACTUAL_CHARS:
            shown += f" ({len(value)} characters)"
        return shown
    if value is None:
        return "null"
    if isinstance(value, (bool, int, float)):
        text = _number_text(value)
        return redact(text) if secret else clip(text, 60)
    if isinstance(value, (list, dict)):
        shown = clip(_mask_inline(_preview(value, secret)), MAX_ACTUAL_CHARS)
        unit = "items" if isinstance(value, list) else "keys"
        return f"{shown} ({len(value)} {unit})"
    return "(unknown)"


def _safe_url(url: Any) -> str:
    """Scheme, host and path only: the query, fragment and user info may carry credentials."""
    text = bound(url or "", 8192)
    if not text:
        return ""
    try:
        parts = urlsplit(text)
        host = parts.hostname or ""
        port = parts.port
    except ValueError:
        return "(unparsable URL)"
    shown = ""
    if parts.scheme and host:
        shown = f"{parts.scheme}://{host}" + (f":{port}" if port is not None else "")
    shown += parts.path
    if parts.query or parts.fragment:
        shown += "?…"
    return clip(shown, 200)


# --------------------------------------------------------------------------- #
# The captured response
# --------------------------------------------------------------------------- #

@dataclass
class _Subject:
    value: Any = _ABSENT
    what: str = ""                # "header x-cache", used in messages
    secret: bool = False          # mask the value wherever it is shown
    captured: bool = True         # False: the capture itself lacks the field
    text_like: bool = False       # numbers are compared numerically against this text
    notes: list = field(default_factory=list)


def _load_json(text: str) -> tuple:
    """(document, prefix skipped). NaN and Infinity are not JSON and are refused."""
    stripped = text.lstrip()
    prefixed = False
    for prefix in _XSSI_PREFIXES:         # anti-hijacking prefixes some APIs prepend
        if stripped.startswith(prefix):
            stripped, prefixed = stripped[len(prefix):], True
            break

    def refuse_constant(name: str) -> None:
        raise ValueError(name)

    try:
        return json.loads(stripped, parse_constant=refuse_constant), prefixed
    except (ValueError, RecursionError):
        raise _EvalError("not valid JSON") from None


class _Capture:
    """One response mapping, with each derived view built once."""

    def __init__(self, response: Any, role: str = "response"):
        self.problem = ""
        data: dict = {}
        if isinstance(response, Mapping):
            for name in ("status", "headers", "body", "elapsed_ms", "url"):
                try:
                    data[name] = response.get(name)
                except Exception:         # a hostile mapping must not stop the report
                    data[name] = None
        else:
            self.problem = (f"{role} must be a mapping with status, headers, body, "
                            "elapsed_ms and url")
        self._status = data.get("status")
        self._headers = data.get("headers")
        self._body = data.get("body")
        self._elapsed = data.get("elapsed_ms")
        url = data.get("url")
        # Only text is taken: str() of an arbitrary object must not end up in a report.
        self.url = bound(url, 8192) if isinstance(url, (str, bytes, bytearray)) else ""
        self.notes: list = []
        self.regex_budget = [MAX_REGEX_RUNS]
        self._cache: dict = {}

    def _note(self, note: str) -> None:
        if note not in self.notes:
            self.notes.append(note)

    def _memo(self, key: Any, build: Callable) -> Any:
        if key not in self._cache:
            try:
                self._cache[key] = (True, build())
            except _EvalError as exc:
                self._cache[key] = (False, str(exc))
        ok, value = self._cache[key]
        if not ok:
            raise _EvalError(value)
        return value

    def status(self) -> Any:
        raw = self._status
        if raw is None:
            return _ABSENT
        if isinstance(raw, bool):
            raise _EvalError("status is not a whole number")
        if isinstance(raw, int) and abs(raw) < 10 ** 6:
            return raw
        if isinstance(raw, float) and math.isfinite(raw) and raw.is_integer() and abs(raw) < 10 ** 6:
            return int(raw)
        if isinstance(raw, str) and _STATUS_RE.match(raw[:16].strip()):
            return int(raw[:16].strip())
        raise _EvalError("status is not a whole number")

    def status_or_none(self) -> Optional[int]:
        try:
            value = self.status()
        except _EvalError:
            return None
        return None if value is _ABSENT else value

    def header_values(self, name: str) -> list:
        def build() -> list:
            wanted = [Extractor(f"v{i}", "header", name, index=i, required=False)
                      for i in range(_MAX_HEADER_VALUES)]
            try:
                found = extract(wanted, status=None, headers=self._headers, body=None).values
            except ExtractError as exc:
                raise _EvalError(str(exc)) from None
            return [found[e.name] for e in wanted if e.name in found]

        return self._memo(("header", name.strip().lower()), build)

    def cookie(self, name: str) -> Any:
        def build() -> Any:
            try:
                found = extract([Extractor("v", "cookie", name)],
                                status=None, headers=self._headers, body=None).values
            except ExtractError as exc:
                raise _EvalError(str(exc)) from None
            return found.get("v", _ABSENT)

        return self._memo(("cookie", name), build)

    def text(self) -> Any:
        def build() -> Any:
            raw = self._body
            if raw is None:
                return _ABSENT
            if not isinstance(raw, (str, bytes, bytearray)):
                raise _EvalError("body must be text or bytes")
            if len(raw) > MAX_INPUT_CHARS:
                self._note(f"body was cut to {MAX_INPUT_CHARS} characters")
            return bound(raw)

        return self._memo("text", build)

    def document(self) -> Any:
        def build() -> Any:
            text = self.text()
            if text is _ABSENT:
                raise _EvalError("the capture has no body")
            try:
                document, prefixed = _load_json(text)
            except _EvalError:
                raise _EvalError("body is not valid JSON") from None
            if prefixed:
                self._note("an anti-hijacking prefix was skipped before the body was read as JSON")
            return document

        return self._memo("document", build)

    def size(self) -> int:
        raw = self._body
        if raw is None:
            return 0
        if isinstance(raw, (bytes, bytearray)):
            return len(raw)
        if not isinstance(raw, str):
            raise _EvalError("body must be text or bytes")
        if len(raw) > MAX_SIZE_CHARS:
            self._note("size is the character count: the text body is too large to encode")
            return len(raw)
        return self._memo("size", lambda: len(raw) if raw.isascii()
                          else len(raw.encode("utf-8", "replace")))

    def elapsed(self) -> Any:
        raw = self._elapsed
        if raw is None:
            return _ABSENT
        if not _is_number(raw) or not math.isfinite(raw) or raw < 0:
            raise _EvalError("elapsed_ms is not a non-negative number")
        return raw

    def content_type(self, selector: str = "") -> Any:
        values = self.header_values("content-type")
        if not values:
            return _ABSENT
        media, _, parameters = values[0][:1024].partition(";")
        if not selector:
            return media.strip().lower() or _ABSENT
        for piece in parameters.split(";")[:16]:
            name, sep, value = piece.partition("=")
            if sep and name.strip().lower() == selector:
                return value.strip().strip('"').strip().lower() or _ABSENT
        return _ABSENT

    def redirect(self, selector: str, notes: list) -> Any:
        status = self.status()
        if status is _ABSENT or not 300 <= status <= 399:
            notes.append("the response is not a 3xx redirect")
            return _ABSENT
        values = self.header_values("location")
        if not values:
            notes.append("the 3xx response has no Location header")
            return _ABSENT
        location = values[0][:8192]
        if not selector:
            return location
        try:
            absolute = urljoin(self.url, location) if self.url else location
            result = extract([Extractor("u", "url", selector)],
                             status=None, headers=None, body=None, url=absolute)
        except (ValueError, ExtractError):
            raise _EvalError("the Location header could not be read as a URL") from None
        if "u" in result.values:
            return result.values["u"]
        if result.errors.get("u", "no match") != "no match":
            raise _EvalError("the Location header could not be read as a URL")
        return _ABSENT

    def json_value(self, selector: str, notes: list) -> Any:
        if _compile_path is None:
            raise _EvalError("typed JSON path evaluation is not available in this build")
        document = self.document()
        try:
            matches, truncated = _compile_path(selector.strip())(document)
        except ExtractError as exc:
            raise _EvalError(str(exc)) from None
        if not matches:
            return _ABSENT
        if len(matches) > 1:
            count = f"more than {len(matches) - 1}" if truncated else str(len(matches))
            notes.append(f"the path matches {count} nodes; the first one is compared")
        return matches[0]

    def subject(self, assertion: Assertion) -> _Subject:
        target, selector = assertion.target, assertion.selector
        name = clip(selector, 80)
        if target == "status":
            return _Subject(self.status(), "status", captured=self._status is not None)
        if target == "header":
            subject = _Subject(what=f"header {name}", text_like=True)
            lowered = selector.strip().lower()
            subject.secret = lowered in SENSITIVE_HEADERS or looks_secret_name(lowered)
            values = self.header_values(selector)
            if values:
                subject.value = ", ".join(values)
            if len(values) > 1:
                more = "at least " if len(values) >= _MAX_HEADER_VALUES else ""
                subject.notes.append(f"{more}{len(values)} headers of this name were joined")
            return subject
        if target == "cookie":
            return _Subject(self.cookie(selector), f"cookie {name}", secret=True, text_like=True)
        if target == "body":
            return _Subject(self.text(), "body", text_like=True)
        if target == "json":
            subject = _Subject(what=f"json {name}", secret=looks_secret_name(selector))
            subject.value = self.json_value(selector, subject.notes)
            return subject
        if target == "time_ms":
            return _Subject(self.elapsed(), "elapsed_ms", captured=self._elapsed is not None)
        if target == "size":
            return _Subject(self.size(), "body size")
        if target == "content_type":
            what = "content type charset" if selector else "content type"
            return _Subject(self.content_type(selector), what, text_like=True)
        subject = _Subject(what=f"redirect {name}".strip(), text_like=True)
        subject.value = self.redirect(selector, subject.notes)
        return subject


# --------------------------------------------------------------------------- #
# Comparison primitives
# --------------------------------------------------------------------------- #

def _json_equal(left: Any, right: Any, fold: bool = False, work: Optional[list] = None) -> bool:
    """Typed deep equality (booleans are not numbers), iterative and bounded."""
    work = work if work is not None else [0]
    stack = [(left, right, True)]
    while stack:
        a, b, top = stack.pop()
        work[0] += 1
        if work[0] > _MAX_COMPARE_NODES:
            raise _EvalError("values are too large to compare")
        if isinstance(a, bool) or isinstance(b, bool):
            if not (isinstance(a, bool) and isinstance(b, bool) and a == b):
                return False
        elif isinstance(a, (int, float)) and isinstance(b, (int, float)):
            if a != b:
                return False
        elif isinstance(a, str) and isinstance(b, str):
            if (a.casefold() != b.casefold()) if (fold and top) else (a != b):
                return False
        elif a is None or b is None:
            if a is not b:
                return False
        elif isinstance(a, list) and isinstance(b, list):
            if len(a) != len(b):
                return False
            stack.extend((x, y, False) for x, y in zip(a, b))
        elif isinstance(a, dict) and isinstance(b, dict):
            if len(a) != len(b):
                return False
            for key, item in a.items():
                if key not in b:
                    return False
                stack.append((item, b[key], False))
        else:
            return False
    return True


def _as_number(text: str) -> Any:
    """The number a short text spells, or None."""
    head = text[:128].strip()
    if len(text) > 128 or not _NUMBER_RE.match(head):
        return None
    if _INTEGER_RE.match(head):
        return int(head)
    value = float(head)
    return value if math.isfinite(value) else None


def _same(value: Any, expected: Any, fold: bool, text_like: bool, work: Optional[list] = None) -> bool:
    if text_like and isinstance(value, str) and not isinstance(expected, str):
        if isinstance(expected, bool):
            return value.strip().lower() == ("true" if expected else "false")
        if _is_number(expected):
            number = _as_number(value)
            return number is not None and number == expected
    return _json_equal(value, expected, fold, work)


def _textual(value: Any, what: str) -> str:
    if isinstance(value, str):
        return value
    if value is None:
        return "null"
    if isinstance(value, (bool, int, float)):
        return _number_text(value)
    raise _EvalError(f"{what} is {_type_name(value)}, not text")


def _numeric(subject: _Subject) -> Any:
    value = subject.value
    if _is_number(value):
        return value
    if subject.text_like and isinstance(value, str):
        number = _as_number(value)
        if number is not None:
            return number
    raise _EvalError(f"{subject.what} is not a number")


_COMPARE: dict = {
    "==": lambda a, b: a == b, "!=": lambda a, b: a != b,
    "<": lambda a, b: a < b, "<=": lambda a, b: a <= b,
    ">": lambda a, b: a > b, ">=": lambda a, b: a >= b,
}


def _contains(subject: _Subject, expected: Any, fold: bool) -> bool:
    value = subject.value
    if isinstance(value, list):
        work = [0]
        return any(_json_equal(item, expected, fold, work) for item in value)
    if isinstance(value, dict):
        if not isinstance(expected, str):
            return False
        if expected in value:
            return True
        folded = expected.casefold()
        return fold and any(isinstance(k, str) and k.casefold() == folded for k in value)
    if isinstance(expected, (list, dict)) or expected is None:
        return False
    hay, needle = _textual(value, subject.what), _textual(expected, "expected value")
    return needle.casefold() in hay.casefold() if fold else needle in hay


# --------------------------------------------------------------------------- #
# json_schema_lite, no_error_text, same_shape
# --------------------------------------------------------------------------- #

def _is_type(value: Any, kind: str, name: str) -> bool:
    if name == "integer":
        return kind == "number" and (isinstance(value, int) or float(value).is_integer())
    return kind == name


def _child_path(path: str, name: str) -> str:
    if _IDENT_RE.match(name):
        return f"{path}.{name}"
    return path + "[" + json.dumps(clip(name, 40), ensure_ascii=False) + "]"


class _SchemaRun:
    """Checks one value against a validated schema; reports paths and reasons, never values."""

    def __init__(self, notes: list, budget: list):
        self.notes = notes
        self.budget = budget
        self.work = 0
        self.patterns = 0
        self.errors: list = []
        self.more = 0

    def problem(self, path: str, text: str) -> None:
        if len(self.errors) < _MAX_SCHEMA_ERRORS:
            self.errors.append(f"{path}: {text}")
        else:
            self.more += 1

    def check(self, value: Any, schema: dict, path: str) -> None:
        self.work += 1
        if self.work > _MAX_SCHEMA_WORK:
            raise _EvalError("the schema check visits too many values; narrow the selector")
        kind = _type_name(value)
        if "type" in schema:
            names = schema["type"] if isinstance(schema["type"], list) else [schema["type"]]
            if not any(_is_type(value, kind, name) for name in names):
                self.problem(path, f"type is {kind}, expected {' or '.join(names)}")
                return
        if "enum" in schema and not any(_json_equal(value, item) for item in schema["enum"]):
            self.problem(path, f"value is not one of the {len(schema['enum'])} allowed values")
        if kind == "string":
            if "minLength" in schema and len(value) < schema["minLength"]:
                self.problem(path, f"length {len(value)} is below minLength {schema['minLength']}")
            if "maxLength" in schema and len(value) > schema["maxLength"]:
                self.problem(path, f"length {len(value)} is above maxLength {schema['maxLength']}")
            if "pattern" in schema:
                self.patterns += 1
                if self.patterns > _MAX_SCHEMA_PATTERNS:
                    raise _EvalError("the schema check runs too many patterns; narrow the selector")
                if not _regex_search(schema["pattern"], False, value, self.notes, self.budget):
                    self.problem(path, "text does not match the pattern")
        elif kind == "number":
            if "minimum" in schema and value < schema["minimum"]:
                self.problem(path, f"value is below minimum {schema['minimum']}")
            if "maximum" in schema and value > schema["maximum"]:
                self.problem(path, f"value is above maximum {schema['maximum']}")
        elif kind == "object":
            for name in schema.get("required", ()):
                if name not in value:
                    self.problem(path, f"required property {clip(name, 40)!r} is missing")
            for name, sub in schema.get("properties", {}).items():
                if name in value:
                    self.check(value[name], sub, _child_path(path, name))
        elif kind == "array" and "items" in schema:
            for index, item in enumerate(value):
                self.check(item, schema["items"], f"{path}[{index}]")
                if self.more > 50:
                    break


def _error_signals(text: str, capture: _Capture, categories: Any) -> list:
    """(category, technology, location) of each error_leak signal in the wanted categories."""
    if _scan_errors is None:
        raise _EvalError("the error_leak analyzer is not available")
    try:
        content_types = capture.header_values("content-type")
    except _EvalError:
        content_types = []
    try:
        signals = _scan_errors(text, status=capture.status_or_none(),
                               content_type=content_types[0] if content_types else "",
                               url=capture.url)
        found: list = []
        for signal in signals or ():
            detail = getattr(signal, "detail", None)
            detail = detail if isinstance(detail, Mapping) else {}
            category = str(detail.get("category", ""))
            if categories is None or category in categories:
                found.append((category, str(detail.get("technology", "")),
                              str(getattr(signal, "location", ""))))
    except Exception as exc:              # a failing analyzer is reported, not raised
        raise _EvalError(f"the error_leak analyzer failed ({type(exc).__name__})") from None
    return found


def _shape_changes(current: Any, base: Any) -> list:
    """Readable differences in paths, JSON types and required keys (formats are ignored)."""
    if _infer_schema is None or _diff_schemas is None:
        raise _EvalError("the api_schema analyzer is not available")
    try:
        diff = _diff_schemas(_infer_schema(base), _infer_schema(current))
        changes = [f"{clip(path, 80)} is missing" for path in diff.only_in_a]
        changes += [f"{clip(path, 80)} is new" for path in diff.only_in_b]
        for path, before, after in diff.type_changes:
            before, after = _FORMAT_RE.sub("", str(before)), _FORMAT_RE.sub("", str(after))
            if before != after:
                changes.append(f"{clip(path, 80)}: {clip(before, 40)} became {clip(after, 40)}")
        for path, before, after in diff.required_changes:
            was = "required" if before else "optional"
            now = "required" if after else "optional"
            changes.append(f"{clip(path, 80)}: {was} became {now}")
    except Exception as exc:              # a failing analyzer is reported, not raised
        raise _EvalError(f"the api_schema analyzer failed ({type(exc).__name__})") from None
    return changes


def _few(items: list, limit: int = 3) -> str:
    text = "; ".join(items[:limit])
    return text + (f" (+{len(items) - limit} more)" if len(items) > limit else "")


# --------------------------------------------------------------------------- #
# Judging one assertion
# --------------------------------------------------------------------------- #

@dataclass
class _Verdict:
    held: bool = False
    message: str = ""             # why the plain (not negated) check did not hold
    actual: Optional[str] = None  # replaces the shown subject value
    expected: Optional[str] = None
    notes: list = field(default_factory=list)


def _baseline_subject(assertion: Assertion, baseline: Optional[_Capture]) -> _Subject:
    if baseline is None:
        raise _EvalError(f"{assertion.operator} needs a baseline response")
    if baseline.problem:
        raise _EvalError(baseline.problem)
    try:
        other = baseline.subject(assertion)
    except _EvalError as exc:
        raise _EvalError(f"baseline: {exc}") from None
    if other.value is _ABSENT and not other.captured:
        raise _EvalError(f"the baseline capture has no {other.what}")
    return other


def _judge(assertion: Assertion, subject: _Subject, capture: _Capture,
           baseline: Optional[_Capture]) -> _Verdict:
    op, expected, fold = assertion.operator, assertion.expected, assertion.ignore_case
    value, what = subject.value, subject.what
    absent = value is _ABSENT
    verdict = _Verdict()
    if op == "exists":
        verdict.held, verdict.message = not absent, f"{what} is absent"
        return verdict
    if op == "absent":
        verdict.held, verdict.message = absent, f"{what} is present"
        return verdict
    if absent and not subject.captured:
        raise _EvalError(f"the capture has no {what}")
    if op == "is_empty":
        verdict.held = (absent or value is None or (isinstance(value, str) and not value.strip())
                        or (isinstance(value, (list, dict)) and not value))
        verdict.message = f"{what} is not empty"
        return verdict
    if op in ("same_as", "same_shape"):
        other = _baseline_subject(assertion, baseline)
        verdict.expected = "baseline " + _show(other.value, subject.secret or other.secret)
        if absent or other.value is _ABSENT:
            verdict.held = absent and other.value is _ABSENT
            verdict.message = f"{what} is absent on one side only"
        elif op == "same_as":
            verdict.held = _json_equal(value, other.value, fold)
            verdict.message = "the value differs from the baseline"
        else:
            changes = _shape_changes(value, other.value)
            verdict.held = not changes
            verdict.expected = "the shape of the baseline value"
            verdict.actual = _few(changes) if changes else "same paths, types and required keys"
            verdict.message = f"{len(changes)} shape difference(s) from the baseline"
        return verdict
    if op == "no_error_text":
        found = [] if absent else _error_signals(value, capture, expected)
        verdict.held = not found
        verdict.actual = "no error text observed"
        if found:
            verdict.actual = f"{len(found)} signal(s): " + _few(
                [clip(f"{category} ({technology}) at {location}", 80)
                 for category, technology, location in found])
        verdict.message = "error text was observed in the body"
        return verdict
    if absent:
        verdict.held = op in ("not_equals", "not_contains", "not_in")
        verdict.message = f"{what} is absent"
        verdict.notes.append(f"{what} is absent")
        return verdict
    if op in ("equals", "not_equals"):
        same = _same(value, expected, fold, subject.text_like)
        verdict.held = same if op == "equals" else not same
        verdict.message = "the values differ" if op == "equals" else "the values are equal"
    elif op in ("contains", "not_contains"):
        found = _contains(subject, expected, fold)
        verdict.held = found if op == "contains" else not found
        verdict.message = "not found" if op == "contains" else "found"
    elif op in ("starts_with", "ends_with"):
        hay, needle = _textual(value, what), _textual(expected, "expected value")
        if fold:
            hay, needle = hay.casefold(), needle.casefold()
        verdict.held = hay.startswith(needle) if op == "starts_with" else hay.endswith(needle)
        verdict.message = "the text does not " + ("start" if op == "starts_with" else "end") + " with it"
    elif op == "matches":
        verdict.held = _regex_search(expected, fold, _textual(value, what), verdict.notes,
                                     capture.regex_budget)
        verdict.message = "the pattern was not found"
    elif op in ("in", "not_in"):
        work = [0]
        member = any(_same(value, item, fold, subject.text_like, work) for item in expected)
        verdict.held = member if op == "in" else not member
        verdict.message = "the value is not in the list" if op == "in" else "the value is in the list"
    elif op in _ORDERING:
        number = _numeric(subject)
        verdict.held = _COMPARE[_ORDERING[op]](number, expected)
        verdict.message = f"the value is not {_ORDERING[op]} {_number_text(expected)}"
    elif op == "between":
        number = _numeric(subject)
        verdict.held = expected[0] <= number <= expected[1]
        verdict.message = (f"the value is outside {_number_text(expected[0])} to "
                           f"{_number_text(expected[1])}")
    elif op == "length":
        if not isinstance(value, (str, list, dict)):
            raise _EvalError(f"{what} is {_type_name(value)} and has no length")
        verdict.held = _COMPARE[assertion.comparison](len(value), expected)
        verdict.actual = f"length {len(value)}"
        verdict.message = f"the length is not {assertion.comparison} {expected}"
    elif op == "type_is":
        verdict.held = _type_name(value) == expected
        verdict.actual = _type_name(value)
        verdict.message = f"the type is {_type_name(value)}"
    elif op == "is_json":
        verdict.message = f"{what} does not hold JSON text"
        if isinstance(value, str):
            try:
                _load_json(value)
                verdict.held = True
            except _EvalError:
                verdict.held = False
    elif op == "json_schema_lite":
        document = value
        if assertion.target == "body":
            document = capture.document()
        run = _SchemaRun(verdict.notes, capture.regex_budget)
        run.check(document, expected, "$")
        verdict.held = not run.errors
        total = len(run.errors) + run.more
        verdict.message = _few(run.errors, _MAX_SCHEMA_ERRORS) + (
            f" (+{run.more} more)" if run.more else "")
        if run.errors:
            verdict.notes.append(f"{total} schema difference(s)")
    return verdict


def _expected_text(assertion: Assertion, secret: bool) -> str:
    op, expected = assertion.operator, assertion.expected
    if op in _NO_EXPECTED:
        return ""
    if op == "between":
        return f"{_number_text(expected[0])} and {_number_text(expected[1])}"
    if op == "length":
        return f"{assertion.comparison} {expected}"
    if op == "type_is":
        return str(expected)
    if op == "json_schema_lite":
        return "schema"
    if op == "no_error_text":
        return "" if expected is None else "[" + ", ".join(expected) + "]"
    return _show(expected, secret)


_OPERATOR_WORDS = {"equals": "==", "not_equals": "!=", "lt": "<", "lte": "<=", "gt": ">", "gte": ">="}


def _secret_hint(assertion: Assertion) -> bool:
    if assertion.target == "cookie":
        return True
    name = assertion.selector.strip().lower()
    if assertion.target == "header":
        return name in SENSITIVE_HEADERS or looks_secret_name(name)
    return assertion.target == "json" and looks_secret_name(name)


def _describe(assertion: Assertion) -> str:
    """The assertion in words close to the text syntax, with a masked expected value."""
    parts = ["not"] if assertion.negate else []
    parts.append(assertion.target)
    if assertion.selector:
        parts.append(clip(assertion.selector, 80))
    parts.append(_OPERATOR_WORDS.get(assertion.operator, assertion.operator))
    expected = _expected_text(assertion, _secret_hint(assertion))
    if expected:
        parts.append(expected)
    if assertion.ignore_case:
        parts.append("(ignoring case)")
    return " ".join(parts)


# --------------------------------------------------------------------------- #
# Outcomes and the report
# --------------------------------------------------------------------------- #

@dataclass(frozen=True)
class AssertionOutcome:
    """What one assertion measured. ``actual`` and ``expected`` are clipped and masked."""

    index: int
    outcome: str                  # pass | fail | error
    description: str = ""
    label: str = ""
    severity: str = "medium"      # review priority of a failure, from the assertion
    actual: str = ""
    expected: str = ""
    message: str = ""
    notes: tuple = ()
    assertion: Optional[Assertion] = field(default=None, repr=False, compare=False)

    @property
    def passed(self) -> bool:
        return self.outcome == "pass"

    def to_dict(self) -> dict:
        spec = self.assertion
        return {
            "index": self.index,
            "outcome": self.outcome,
            "description": self.description,
            "label": self.label,
            "severity": self.severity,
            "target": spec.target if spec else "",
            "selector": spec.selector if spec else "",
            "operator": spec.operator if spec else "",
            "negate": spec.negate if spec else False,
            "actual": self.actual,
            "expected": self.expected,
            "message": self.message,
            "notes": list(self.notes),
        }


_SEVERITY_RANK = {name: rank for rank, name in enumerate(SEVERITIES)}
_TAGS = {"pass": "PASS ", "fail": "FAIL ", "error": "ERROR"}


@dataclass(frozen=True)
class AssertionReport:
    """Outcomes of one ``evaluate`` call, in the order of the assertions."""

    outcomes: tuple = ()
    url: str = ""                 # scheme, host and path of the response URL
    status: Optional[int] = None
    notes: tuple = ()

    @property
    def counts(self) -> dict:
        tally = {"total": len(self.outcomes), "pass": 0, "fail": 0, "error": 0}
        for outcome in self.outcomes:
            tally[outcome.outcome] += 1
        return tally

    @property
    def passed(self) -> bool:
        """True when no assertion failed or errored (also for an empty list)."""
        return all(outcome.outcome == "pass" for outcome in self.outcomes)

    @property
    def worst_severity(self) -> str:
        """Highest review priority among the assertions that did not pass, or ``""``."""
        ranks = [_SEVERITY_RANK[o.severity] for o in self.outcomes if o.outcome != "pass"]
        return SEVERITIES[max(ranks)] if ranks else ""

    def failures(self) -> tuple:
        return tuple(outcome for outcome in self.outcomes if outcome.outcome != "pass")

    def to_dict(self) -> dict:
        return {
            "passed": self.passed,
            "counts": self.counts,
            "worst_severity": self.worst_severity,
            "url": self.url,
            "status": self.status,
            "outcomes": [outcome.to_dict() for outcome in self.outcomes],
            "notes": list(self.notes),
        }

    def render_text(self) -> str:
        """A plain-text block for notes and reports. Masked exactly like ``to_dict``."""
        counts = self.counts
        where = self.url or "captured response"
        if self.status is not None:
            where += f" (status {self.status})"
        lines = [
            f"Assertions on {where}: {counts['pass']} passed, {counts['fail']} failed, "
            f"{counts['error']} errors, {counts['total']} total"
        ]
        for outcome in self.outcomes:
            title = outcome.description
            if outcome.label:
                title = f"{outcome.label} [{outcome.description}]"
            line = f"  {_TAGS[outcome.outcome]} {title}"
            if outcome.outcome == "fail":
                line += f" - {outcome.severity}: actual {outcome.actual or '(none)'}"
                if outcome.message:
                    line += f"; {outcome.message}"
            elif outcome.outcome == "error":
                line += f" - {outcome.severity}: {outcome.message}"
            lines.append(line)
            lines.extend(f"        note: {note}" for note in outcome.notes)
        lines.extend(f"  note: {note}" for note in self.notes)
        if not self.outcomes:
            lines.append("  (no assertions)")
        lines.append("Outcomes are measurements for review, not verdicts.")
        return "\n".join(lines)


def _coerce(item: Any) -> tuple:
    """(assertion or None, problem)."""
    if isinstance(item, Assertion):
        return item, ""
    if isinstance(item, Mapping):
        try:
            return Assertion.from_dict(item), ""
        except AssertionSpecError as exc:
            return None, f"not a valid assertion: {exc}"
        except Exception as exc:          # a hostile mapping must not stop the report
            return None, f"not a valid assertion ({type(exc).__name__})"
    return None, "not an Assertion"


def _bounded_list(values: Any, limit: int) -> list:
    """At most ``limit + 1`` items, so an endless iterable is never drained. TypeError if not iterable."""
    return list(islice(values, limit + 1))


def _assertion_list(assertions: Any) -> list:
    if isinstance(assertions, Assertion):
        return [assertions]
    if assertions is None or isinstance(assertions, (str, bytes, bytearray, Mapping)):
        raise AssertionSpecError("assertions must be a sequence of Assertion "
                                 "(use parse_assertions for text)")
    try:
        items = _bounded_list(assertions, MAX_ASSERTIONS)
    except TypeError:
        raise AssertionSpecError("assertions must be a sequence of Assertion") from None
    if len(items) > MAX_ASSERTIONS:
        raise AssertionSpecError(f"more than {MAX_ASSERTIONS} assertions")
    return items


def _run(index: int, prepared: tuple, capture: _Capture,
         baseline: Optional[_Capture]) -> AssertionOutcome:
    assertion, problem = prepared
    if assertion is None:
        return AssertionOutcome(index, "error", "(invalid assertion)", message=problem)
    secret = _secret_hint(assertion)
    common = {
        "description": _describe(assertion), "label": clip(assertion.label, MAX_LABEL_CHARS),
        "severity": assertion.severity, "expected": _expected_text(assertion, secret),
        "assertion": assertion,
    }
    if capture.problem:
        return AssertionOutcome(index, "error", message=capture.problem, **common)
    notes: list = []
    try:
        subject = capture.subject(assertion)
        notes.extend(subject.notes)
        verdict = _judge(assertion, subject, capture, baseline)
        notes.extend(note for note in verdict.notes if note not in notes)
        passed = verdict.held != assertion.negate
        message = ""
        if not passed:
            message = ("the check holds, and the assertion expects it not to"
                       if assertion.negate else verdict.message)
        if verdict.expected is not None:
            common["expected"] = verdict.expected
        actual = verdict.actual
        if actual is None:
            actual = _show(subject.value, subject.secret or secret)
        return AssertionOutcome(index, "pass" if passed else "fail", actual=actual,
                                message=clip(message, 300), notes=tuple(notes), **common)
    except _EvalError as exc:
        return AssertionOutcome(index, "error", message=clip(exc, 300), notes=tuple(notes), **common)
    except RecursionError:
        return AssertionOutcome(index, "error", message="the value nests too deeply",
                                notes=tuple(notes), **common)
    except Exception as exc:              # hostile data must never escape as a traceback
        return AssertionOutcome(index, "error", notes=tuple(notes),
                                message=f"unexpected {type(exc).__name__} during evaluation",
                                **common)


def _report(prepared: list, response: Any, baseline: Optional[_Capture]) -> AssertionReport:
    capture = _Capture(response)
    outcomes = tuple(_run(index, pair, capture, baseline) for index, pair in enumerate(prepared))
    return AssertionReport(outcomes=outcomes, url=_safe_url(capture.url),
                           status=capture.status_or_none(), notes=tuple(capture.notes))


def evaluate(assertions: Iterable, response: Any, *, baseline: Any = None) -> AssertionReport:
    """Evaluate ``assertions`` against one captured ``response``.

    ``response`` (and ``baseline``, used by ``same_as`` and ``same_shape``) is a
    mapping with ``status``, ``headers`` (mapping or pairs), ``body`` (text or
    bytes), ``elapsed_ms`` and ``url``; missing keys count as not captured.
    Items of ``assertions`` are ``Assertion`` objects or their ``to_dict()``
    form.  Nothing in the response data makes this raise: a bad path, a body
    that is not JSON, a missing baseline or a malformed item gives that
    assertion the outcome ``error``.  ``AssertionSpecError`` is raised only
    when ``assertions`` itself is not a sequence or holds more than
    ``MAX_ASSERTIONS`` items.  Only the data passed in is read: nothing is
    sent and nothing is fetched again.
    """
    prepared = [_coerce(item) for item in _assertion_list(assertions)]
    base = None if baseline is None else _Capture(baseline, "baseline")
    return _report(prepared, response, base)


def evaluate_many(assertions: Iterable, responses: Iterable, *, baseline: Any = None) -> list:
    """One ``AssertionReport`` per response, in order (the same ``baseline`` for all).

    Raises ``AssertionSpecError`` when ``responses`` is not a sequence or holds
    more than ``MAX_RESPONSES`` items.
    """
    prepared = [_coerce(item) for item in _assertion_list(assertions)]
    if responses is None or isinstance(responses, (str, bytes, bytearray, Mapping)):
        raise AssertionSpecError("responses must be a sequence of response mappings")
    try:
        captures = _bounded_list(responses, MAX_RESPONSES)
    except TypeError:
        raise AssertionSpecError("responses must be a sequence of response mappings") from None
    if len(captures) > MAX_RESPONSES:
        raise AssertionSpecError(f"more than {MAX_RESPONSES} responses")
    base = None if baseline is None else _Capture(baseline, "baseline")
    return [_report(prepared, response, base) for response in captures]


def summarize(reports: Iterable) -> dict:
    """Roll reports of one retest run up into a JSON-serialisable dict.

    Per assertion position it counts pass, fail and error over the reports and
    marks positions whose outcome was not the same in every report
    (``inconsistent``).  Items that are not ``AssertionReport`` are counted in
    ``skipped``.  ``all_passed`` is False for an empty run.  Raises
    ``AssertionSpecError`` for more than ``MAX_RESPONSES`` items.
    """
    rows: dict = {}
    per_report: list = []
    totals = {"total": 0, "pass": 0, "fail": 0, "error": 0}
    worst = -1
    skipped = 0
    if reports is None or isinstance(reports, (str, bytes, bytearray, Mapping, AssertionReport)):
        reports = [reports] if isinstance(reports, AssertionReport) else ()
    try:
        reports = _bounded_list(reports, MAX_RESPONSES)
    except TypeError:
        reports = []
    if len(reports) > MAX_RESPONSES:
        raise AssertionSpecError(f"more than {MAX_RESPONSES} reports")
    for report in reports:
        if not isinstance(report, AssertionReport):
            skipped += 1
            continue
        counts = report.counts
        for key in totals:
            totals[key] += counts[key]
        if report.worst_severity:
            worst = max(worst, _SEVERITY_RANK[report.worst_severity])
        per_report.append({
            "index": len(per_report), "url": report.url, "status": report.status,
            "passed": report.passed, "pass": counts["pass"], "fail": counts["fail"],
            "error": counts["error"],
        })
        for outcome in report.outcomes:
            row = rows.setdefault(outcome.index, {
                "index": outcome.index, "description": outcome.description,
                "label": outcome.label, "severity": outcome.severity,
                "pass": 0, "fail": 0, "error": 0,
            })
            row[outcome.outcome] += 1
    assertions = []
    for index in sorted(rows):
        row = rows[index]
        row["consistent"] = sum(1 for key in OUTCOMES if row[key]) <= 1
        assertions.append(row)
    passed = sum(1 for entry in per_report if entry["passed"])
    return {
        "reports": len(per_report),
        "passed": passed,
        "not_passed": len(per_report) - passed,
        "all_passed": bool(per_report) and passed == len(per_report),
        "skipped": skipped,
        "counts": totals,
        "worst_severity": SEVERITIES[worst] if worst >= 0 else "",
        "assertions": assertions,
        "inconsistent": [row["index"] for row in assertions if not row["consistent"]],
        "per_report": per_report,
    }


# --------------------------------------------------------------------------- #
# Text syntax: tokenizer
# --------------------------------------------------------------------------- #

@dataclass(frozen=True)
class _Token:
    kind: str                     # "word" | "string" | "option"
    text: str                     # as written
    value: str                    # decoded text of a string, else the same as ``text``
    column: int                   # 1-based

    @property
    def end(self) -> int:
        return self.column + len(self.text)


_ESCAPES = {"n": "\n", "t": "\t", "r": "\r", "b": "\b", "f": "\f", "/": "/", "\\": "\\",
            '"': '"', "'": "'"}
_HEX4_RE = re.compile(r"[0-9a-fA-F]{4}")
_CLOSERS = {"[": "]", "(": ")", "{": "}"}


def _read_string(line: str, start: int, number: int) -> tuple:
    """Decode the quoted string that opens at ``start``. Returns (value, index after it)."""
    quote = line[start]
    out: list = []
    i, n = start + 1, len(line)
    while True:
        if i >= n:
            raise AssertionSyntaxError(f"unterminated string (the {quote} is never closed)",
                                       number, start + 1)
        ch = line[i]
        if ch == quote:
            return "".join(out), i + 1
        if ch != "\\":
            out.append(ch)
            i += 1
            continue
        nxt = line[i + 1:i + 2]
        if nxt == "u" and _HEX4_RE.fullmatch(line[i + 2:i + 6]):
            code = int(line[i + 2:i + 6], 16)
            i += 6
            low = line[i + 2:i + 6] if line.startswith("\\u", i) else ""
            if 0xD800 <= code <= 0xDBFF and _HEX4_RE.fullmatch(low) and 0xDC00 <= int(low, 16) <= 0xDFFF:
                code = 0x10000 + ((code - 0xD800) << 10) + (int(low, 16) - 0xDC00)
                i += 6
            out.append(chr(code))
        elif nxt in _ESCAPES and nxt:
            out.append(_ESCAPES[nxt])
            i += 2
        else:
            shown = "\\" + nxt if nxt else "a backslash at the end of the line"
            raise AssertionSyntaxError(
                f"unknown escape {shown} (use \\\\ for a backslash)", number, i + 1)


def _read_word(line: str, start: int, number: int) -> int:
    """Index after the bare word at ``start``: spaces inside brackets or quotes belong to it."""
    stack: list = []                      # (closer, index of the opener)
    quote, quote_at = "", 0
    i, n = start, len(line)
    while i < n:
        ch = line[i]
        if quote:
            if ch == "\\":
                i += 2
                continue
            if ch == quote:
                quote = ""
        elif ch in " \t" and not stack:
            break
        elif ch in "\"'":
            quote, quote_at = ch, i
        elif ch in _CLOSERS:
            stack.append((_CLOSERS[ch], i))
        elif stack and ch == stack[-1][0]:
            stack.pop()
        i += 1
    if quote:
        raise AssertionSyntaxError(
            f"unterminated {quote} inside a bare value; put the whole value in quotes",
            number, quote_at + 1)
    if stack:
        opener_at = stack[-1][1]
        raise AssertionSyntaxError(
            f"unclosed {line[opener_at]} (put the value in quotes if the bracket is literal)",
            number, opener_at + 1)
    return min(i, n)


def _tokenize(line: str, number: int) -> list:
    """Tokens of one line. ``#`` at the start of a token begins a comment."""
    tokens: list = []
    i, n = 0, len(line)
    while i < n:
        ch = line[i]
        if ch in " \t":
            i += 1
            continue
        if ch == "#":
            break
        start = i
        if ch in "\"'":
            value, i = _read_string(line, i, number)
            if i < n and line[i] not in " \t":
                raise AssertionSyntaxError("expected a space after the closing quote",
                                           number, i + 1)
            tokens.append(_Token("string", line[start:i], value, start + 1))
            continue
        i = _read_word(line, i, number)
        text = line[start:i]
        tokens.append(_Token("option" if ch == "@" else "word", text, text, start + 1))
    return tokens


# --------------------------------------------------------------------------- #
# Text syntax: parser
# --------------------------------------------------------------------------- #

_SYMBOL_OPERATORS = {"==": "equals", "!=": "not_equals", "<": "lt", "<=": "lte",
                     ">": "gt", ">=": "gte"}
_SYMBOL_OF = {name: symbol for symbol, name in _SYMBOL_OPERATORS.items()}
_SUGAR_OPERATORS = {"=~": False, "!~": True}          # matches; the value says "negated"
_WORD_OPERATORS = {name: name for name in OPERATORS}
_WORD_OPERATORS["schema"] = "json_schema_lite"
_TWO_WORD_OPERATORS = {
    ("starts", "with"): "starts_with", ("ends", "with"): "ends_with", ("type", "is"): "type_is",
    ("is", "json"): "is_json", ("is", "empty"): "is_empty", ("same", "as"): "same_as",
    ("same", "shape"): "same_shape",
}
_NEGATIVE_OF = {"contains": "not_contains", "in": "not_in", "equals": "not_equals",
                "exists": "absent"}
_OPERATOR_STARTS = frozenset({"not"} | {first for first, _ in _TWO_WORD_OPERATORS})
_COMPARISON_WORDS = {"equals": "==", "not_equals": "!=", "lt": "<", "lte": "<=",
                     "gt": ">", "gte": ">="}
_OPTION_NAMES = {"nocase": "nocase", "i": "nocase", "ignore_case": "nocase",
                 "severity": "severity", "label": "label"}


def _word(text: str) -> str:
    return text.lower().replace("-", "_")


class _LineParser:
    """Recursive-descent parser for the tokens of one line."""

    def __init__(self, tokens: list, number: int):
        self.tokens = tokens
        self.number = number
        self.pos = 0

    def fail(self, reason: str, token: Optional[_Token] = None) -> None:
        column = token.column if token is not None else self.tokens[-1].end
        raise AssertionSyntaxError(reason, self.number, column)

    def peek(self) -> Optional[_Token]:
        return self.tokens[self.pos] if self.pos < len(self.tokens) else None

    def take(self) -> Optional[_Token]:
        token = self.peek()
        if token is not None:
            self.pos += 1
        return token

    def is_operator_start(self, token: _Token) -> bool:
        if token.kind != "word":
            return False
        word = _word(token.text)
        return (token.text in _SYMBOL_OPERATORS or token.text in _SUGAR_OPERATORS
                or word in _WORD_OPERATORS or word in _OPERATOR_STARTS)

    def operator(self, token: Optional[_Token], after: str, allow_not: bool = True) -> tuple:
        """(operator name, negated by sugar)."""
        if token is None:
            self.fail(f"expected an operator after {after}")
        if token.kind != "word":
            self.fail(f"expected an operator after {after}, found {clip(token.text, 40)}", token)
        if token.text in _SYMBOL_OPERATORS:
            return _SYMBOL_OPERATORS[token.text], False
        if token.text in _SUGAR_OPERATORS:
            return "matches", _SUGAR_OPERATORS[token.text]
        word = _word(token.text)
        following = self.peek()
        if following is not None and following.kind == "word":
            pair = (word, _word(following.text))
            if pair in _TWO_WORD_OPERATORS:
                self.take()
                return _TWO_WORD_OPERATORS[pair], False
        if word in _WORD_OPERATORS:
            return _WORD_OPERATORS[word], False
        if word == "not" and allow_not:
            name, flipped = self.operator(self.take(), "'not'", allow_not=False)
            if flipped:
                self.fail("the operator is negated twice", token)
            if name in _NEGATIVE_OF:
                return _NEGATIVE_OF[name], False
            return name, True
        hint = ""
        if any(c in token.text for c in "=<>!~") and token.text not in COMPARISONS:
            hint = " (put spaces around the operator)"
        self.fail(f"unknown operator {clip(token.text, 40)!r}{hint}", token)

    def operand(self, operator: str, what: str) -> _Token:
        token = self.peek()
        if token is None or token.kind == "option":
            self.fail(f"{operator} needs {what}", token)
        self.pos += 1
        return token

    def value(self, token: _Token) -> Any:
        """A typed value: quoted text, a JSON list or object, a number, true, false, null or a bare word."""
        if token.kind == "string":
            return token.value
        text = token.text
        if text[0] in "[{":
            return self.json_literal(token)
        if text in ("true", "false", "null"):
            return {"true": True, "false": False, "null": None}[text]
        if _NUMBER_RE.match(text):
            if _INTEGER_RE.match(text):
                return int(text)
            number = float(text)
            if not math.isfinite(number):
                self.fail("number is out of range", token)
            return number
        return text

    def json_literal(self, token: _Token) -> Any:
        def refuse_constant(name: str) -> None:
            raise ValueError(name)

        try:
            return json.loads(token.text, parse_constant=refuse_constant)
        except json.JSONDecodeError as exc:
            raise AssertionSyntaxError(f"invalid JSON value: {exc.msg}", self.number,
                                       token.column + exc.pos) from None
        except RecursionError:            # the same reason on every interpreter version
            self.fail(f"expected value nests deeper than {MAX_EXPECTED_DEPTH} levels", token)
        except ValueError:
            self.fail("invalid JSON value", token)

    def parse(self) -> Assertion:
        columns: dict = {}
        fields: dict = {}
        first = self.take()
        if first.kind == "word" and _word(first.text) == "not":
            fields["negate"] = True
            columns["negate"] = first.column
            first = self.take()
        if first is None or first.kind != "word":
            self.fail("expected a target: " + ", ".join(TARGETS), first)
        target = _word(first.text)
        if target not in TARGETS:
            hint = ""
            if any(c in first.text for c in "=<>!~"):
                hint = " (put spaces around the operator)"
            self.fail(f"unknown target {clip(first.text, 40)!r}{hint}; targets are "
                      + ", ".join(TARGETS), first)
        fields["target"] = target
        columns["target"] = first.column
        after = f"'{target}'"
        following = self.peek()
        if target in _SELECTOR_REQUIRED:
            kind = "JSON path" if target == "json" else f"{target} name"
            if following is None or following.kind == "option":
                self.fail(f"{target} needs a {kind}", following)
            if following.kind == "word" and following.text in _SYMBOL_OPERATORS:
                self.fail(f"{target} needs a {kind} before the operator", following)
            fields["selector"] = self.take().value
            columns["selector"] = following.column
            after = "the selector"
        elif (target in _SELECTOR_OPTIONAL and following is not None
              and following.kind != "option" and not self.is_operator_start(following)):
            fields["selector"] = self.take().value
            columns["selector"] = following.column
            after = "the selector"
        operator_token = self.peek()
        operator, flipped = self.operator(self.take(), after)
        fields["operator"] = operator
        columns["operator"] = operator_token.column
        if flipped:
            if fields.get("negate"):
                self.fail("the assertion is negated twice", operator_token)
            fields["negate"] = True
        self.operands(operator, fields, columns)
        self.options(fields, columns)
        try:
            return Assertion(**fields)
        except AssertionSpecError as exc:
            column = columns.get(exc.field) or columns["operator"]
            raise AssertionSyntaxError(str(exc), self.number, column) from None

    def operands(self, operator: str, fields: dict, columns: dict) -> None:
        if operator in _NO_EXPECTED:
            return
        if operator == "no_error_text":
            token = self.peek()
            if token is not None and token.kind == "word" and token.text[0] == "[":
                columns["expected"] = token.column
                fields["expected"] = self.value(self.take())
            return
        if operator == "length":
            token = self.operand(operator, "a comparison and a number, such as >= 1")
            columns["comparison"] = token.column
            symbol = token.text if token.kind == "word" else ""
            symbol = _COMPARISON_WORDS.get(_word(symbol), symbol)
            if symbol in COMPARISONS:
                fields["comparison"] = symbol
                token = self.operand(operator, "a number after the comparison")
            columns["expected"] = token.column
            fields["expected"] = self.value(token)
            return
        if operator == "between":
            token = self.operand(operator, "two numbers: between 1 and 5")
            columns["expected"] = token.column
            low = self.value(token)
            if isinstance(low, list):
                fields["expected"] = low
                return
            joiner = self.peek()
            if joiner is None or joiner.kind != "word" or joiner.text.lower() != "and":
                self.fail("between needs 'and' and a second number: between 1 and 5", joiner)
            self.take()
            fields["expected"] = [low, self.value(self.operand(operator, "a second number"))]
            return
        what = {
            "in": "a list such as [401, 403]", "not_in": "a list such as [401, 403]",
            "matches": "a pattern", "type_is": "a type name: " + ", ".join(TYPE_NAMES),
            "json_schema_lite": "a schema object such as {\"type\": \"object\"}",
        }.get(operator, "a value")
        token = self.operand(operator, what)
        columns["expected"] = token.column
        if operator in ("matches", "type_is"):
            fields["expected"] = token.value          # never typed: 4 stays the text "4"
        else:
            fields["expected"] = self.value(token)

    def options(self, fields: dict, columns: dict) -> None:
        seen: set = set()
        while True:
            token = self.take()
            if token is None:
                return
            if token.kind != "option":
                self.fail(f"unexpected {clip(token.text, 40)!r}; expected the end of the line "
                          "or an option (@nocase, @severity, @label)", token)
            name = _OPTION_NAMES.get(_word(token.text[1:]))
            if name is None:
                self.fail(f"unknown option {clip(token.text, 40)!r}; options are @nocase, "
                          "@severity <level> and @label <text>", token)
            if name in seen:
                self.fail(f"option @{name} is given twice", token)
            seen.add(name)
            if name == "nocase":
                fields["ignore_case"] = True
                columns["ignore_case"] = token.column
                continue
            argument = self.peek()
            if argument is None or argument.kind == "option":
                self.fail(f"@{name} needs a value", argument)
            self.take()
            columns[name] = argument.column
            fields[name] = argument.value


def parse_assertions(text: Any) -> list:
    """Parse the text syntax (see the module docstring) into ``Assertion`` objects.

    Blank lines and ``#`` comments are skipped.  Raises ``AssertionSyntaxError``
    with the 1-based line and column of the first problem, and
    ``AssertionSpecError`` when ``text`` is not text or is too long.
    """
    if isinstance(text, (bytes, bytearray)):
        text = bytes(text[:MAX_TEXT_CHARS * 4 + 4]).decode("utf-8", "replace")
    if not isinstance(text, str):
        raise AssertionSpecError("assertion text must be text")
    if len(text) > MAX_TEXT_CHARS:
        raise AssertionSpecError(f"assertion text is longer than {MAX_TEXT_CHARS} characters")
    if text.startswith("\ufeff"):
        text = text[1:]
    out: list = []
    for number, line in enumerate(text.replace("\r\n", "\n").replace("\r", "\n").split("\n"), 1):
        if len(line) > MAX_LINE_CHARS:
            raise AssertionSyntaxError(f"line is longer than {MAX_LINE_CHARS} characters",
                                       number, MAX_LINE_CHARS + 1)
        tokens = _tokenize(line, number)
        if not tokens:
            continue
        if len(out) >= MAX_ASSERTIONS:
            raise AssertionSyntaxError(f"more than {MAX_ASSERTIONS} assertions", number, 1)
        out.append(_LineParser(tokens, number).parse())
    return out


# --------------------------------------------------------------------------- #
# Text syntax: formatter
# --------------------------------------------------------------------------- #

def _quote(text: str) -> str:
    return json.dumps(text, ensure_ascii=False)


def _format_value(value: Any) -> str:
    if isinstance(value, str):
        return _quote(value)
    if isinstance(value, (list, dict)):
        return json.dumps(value, ensure_ascii=False, separators=(", ", ": "))
    return json.dumps(value)


def _format_selector(selector: str) -> str:
    """Bare when the tokenizer reads it back as the same single word, quoted otherwise."""
    if selector[:1] not in ("", "@", "#") and selector not in _SYMBOL_OPERATORS:
        try:
            tokens = _tokenize(selector, 1)
        except AssertionSyntaxError:
            tokens = []
        if len(tokens) == 1 and tokens[0].kind == "word" and tokens[0].text == selector:
            return selector
    return _quote(selector)


def _format_one(assertion: Assertion) -> str:
    operator, expected = assertion.operator, assertion.expected
    parts = ["not"] if assertion.negate else []
    parts.append(assertion.target)
    if assertion.selector:
        parts.append(_format_selector(assertion.selector))
    parts.append(_SYMBOL_OF.get(operator, operator))
    if operator == "length":
        parts += [assertion.comparison, _format_value(expected)]
    elif operator == "between":
        parts += [_format_value(expected[0]), "and", _format_value(expected[1])]
    elif operator == "type_is":
        parts.append(expected)
    elif operator == "no_error_text":
        if expected is not None:
            parts.append(_format_value(expected))
    elif operator not in _NO_EXPECTED:
        parts.append(_format_value(expected))
    if assertion.ignore_case:
        parts.append("@nocase")
    if assertion.severity != "medium":
        parts += ["@severity", assertion.severity]
    if assertion.label:
        parts += ["@label", _quote(assertion.label)]
    return " ".join(parts)


def format_assertions(assertions: Iterable) -> str:
    """The canonical text for ``assertions``: ``parse_assertions`` reads it back unchanged."""
    items = _assertion_list(assertions)
    for item in items:
        if not isinstance(item, Assertion):
            raise AssertionSpecError("format_assertions takes Assertion objects")
    return "\n".join(_format_one(item) for item in items)


# --------------------------------------------------------------------------- #
# Ready-made bundles
# --------------------------------------------------------------------------- #

def _names(values: Any, what: str) -> list:
    if isinstance(values, str):
        values = [values]
    try:
        items = _bounded_list(values or (), MAX_LIST_ITEMS)
    except TypeError:
        items = []
    if not items or len(items) > MAX_LIST_ITEMS or any(
            not isinstance(item, str) or not item.strip() for item in items):
        raise AssertionSpecError(f"{what} must be text or a short list of texts")
    return items


def access_denied(marker: Any, *, statuses: Iterable = (401, 403, 404),
                  ignore_case: bool = False, severity: str = "high") -> list:
    """Status is one of ``statuses`` and the body lacks every protected ``marker``.

    ``marker`` is text (or a list of texts) that only the protected resource
    shows, for example an invoice number of the researcher's other account.
    """
    markers = _names(marker, "marker")
    try:
        codes = _bounded_list(statuses, MAX_LIST_ITEMS)
    except TypeError:
        raise AssertionSpecError("statuses must be a list of numbers", "expected") from None
    out = [Assertion("status", "", "in", codes, severity=severity,
                     label="status says access was refused")]
    out += [Assertion("body", "", "not_contains", text, ignore_case=ignore_case,
                      severity=severity, label="body lacks the protected marker")
            for text in markers]
    return out


def no_server_error(*, severity: str = "medium") -> list:
    """Status is below 500."""
    return [Assertion("status", "", "lt", 500, severity=severity, label="status is below 500")]


def no_stack_trace(*, categories: Iterable = ("stack-trace",), severity: str = "medium") -> list:
    """``error_leak.scan_errors`` reports no signal of the given categories in the body.

    ``categories=None`` checks every category in ``ERROR_CATEGORIES``.
    """
    if isinstance(categories, str):
        categories = [categories]
    try:
        wanted = None if categories is None else _bounded_list(categories, MAX_LIST_ITEMS)
    except TypeError:
        raise AssertionSpecError("categories must be a list of category names", "expected") from None
    return [Assertion("body", "", "no_error_text", wanted, severity=severity,
                      label="no stack trace text in the body")]


def security_headers_present(headers: Iterable, *, severity: str = "low") -> list:
    """Each header of the caller's list is present."""
    return [Assertion("header", name, "exists", severity=severity,
                      label=f"{clip(name, 80)} header is present")
            for name in _names(headers, "headers")]


def not_cached(*, hit_headers: Iterable = ("x-cache", "cf-cache-status"),
               severity: str = "medium") -> list:
    """Cache-Control keeps shared caches out and no header reports a cache hit."""
    out = [
        Assertion("header", "cache-control", "matches",
                  "no-store|no-cache|private|max-age=0(?:[^0-9]|$)", ignore_case=True,
                  severity=severity,
                  label="Cache-Control has no-store, no-cache, private or max-age=0"),
        Assertion("header", "age", "absent", severity=severity, label="no Age header"),
    ]
    out += [Assertion("header", name, "not_contains", "hit", ignore_case=True, severity=severity,
                      label=f"{clip(name, 80)} does not report a hit")
            for name in _names(hit_headers, "hit_headers")]
    return out


def json_shape_unchanged(selector: str = "$", *, severity: str = "medium") -> list:
    """The JSON value has the paths, types and required keys of the baseline response."""
    return [Assertion("json", selector, "same_shape", severity=severity,
                      label="JSON shape matches the baseline")]


PRESETS: dict = {
    "access-denied": access_denied,
    "no-server-error": no_server_error,
    "no-stack-trace": no_stack_trace,
    "security-headers-present": security_headers_present,
    "not-cached": not_cached,
    "json-shape-unchanged": json_shape_unchanged,
}


def preset(name: str, *args: Any, **kwargs: Any) -> list:
    """Build the bundle ``name`` from ``PRESETS`` (arguments go to its factory)."""
    factory = PRESETS.get(name) if isinstance(name, str) else None
    if factory is None:
        raise AssertionSpecError("unknown preset; presets are " + ", ".join(sorted(PRESETS)))
    try:
        return factory(*args, **kwargs)
    except TypeError as exc:
        raise AssertionSpecError(f"preset {name}: {clip(exc, 160)}") from None
