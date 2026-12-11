"""Request Lab variables: extract values from a captured response, reuse them in the next request.

Purpose
    The data side of request chaining.  ``extract`` pulls named values (a CSRF
    token, an object id from the researcher's own account, a session cookie)
    out of one captured response.  ``Environment`` keeps them in ordered scopes
    and ``render_template`` / ``apply_to_request`` place them into the next
    request template through ``{{name}}`` placeholders.  ``suggest_extractors``
    proposes likely extractors for a response and ``chain_plan`` checks a
    sequence of templates and extractors for undefined or unused variables.

Template syntax
    ``{{name}}``, ``{{name|default}}``, ``{{name | urlencode}}`` and chains such
    as ``{{name|fallback|trim|upper}}``.  A segment after ``|`` that names a
    filter is a filter, anything else is the default (quote it to force a
    default: ``{{name|"lower"}}``).  ``\\{{`` writes a literal ``{{``.  Dynamic
    names: ``{{$timestamp}}``, ``{{$isoTimestamp}}``, ``{{$uuid}}``,
    ``{{$randomInt}}``; they are deterministic when the ``Environment`` is
    given ``now`` and ``seed``.

Limits
    * Pure data handling.  Nothing here sends a request, opens a socket, reads
      a file or spawns a process.  The scoped sender must check scope again
      after rendering, because a variable may change the host of a URL.
    * Everything extracted is target-controlled.  Extracted values are stored
      as literals: a response value that contains ``{{other}}`` is never
      expanded, so a hostile response cannot pull other variables into the
      next request.  Only values the researcher sets as templates are expanded
      (nesting is capped).
    * JSONPath is a subset: ``$``, dot and bracket children, quoted keys,
      unions, indexes, negative indexes, slices, ``*``, ``..`` and filters with
      one comparison or an existence test (``[?(@.k=="v")]``, ``[?(@.n>3)]``,
      ``[?(@.k)]``).  No script expressions, functions, ``&&`` or ``||``.
      RFC 6901 JSON Pointers (``/a/0/b``, ``#/a``) are accepted as well.
    * Regular expressions are compiled only after a static check.  Rejected:
      patterns longer than ``MAX_PATTERN_CHARS``, back-references, conditional
      groups, inline flag groups other than leading ``(?aimsu)``, and *nested
      quantifier shapes*: a group that may repeat more than once whose body
      holds a variable-width quantifier, an alternation or a look-around
      (``(a+)+``, ``(a|aa)*``, ``(a?){9}``).  Unbounded quantifiers are
      rewritten to at most ``MAX_REPEAT`` repetitions (fewer when several
      quantifiers can trade characters): a run longer than that is not
      matched, and a match long enough to have been cut by the cap is refused
      rather than returned in part.  A conservative cost estimate then bounds
      the work: a pattern that starts with a literal is tried at that
      literal's positions over the whole body until the budget is used; any
      other pattern scans only a leading part of the body.
      ``ExtractionResult.notes`` says when a cap or the budget was in play.
      The estimate is a static approximation, not a proof.
    * ``body-xpath-lite`` is not XPath: steps ``/tag`` and ``//tag`` (or ``*``),
      predicates ``[@a="v"]``, ``[@a]`` and ``[n]``, and a final ``text()`` or
      ``@attr``.  HTML is read with ``html.parser`` (no implied end tags, no
      error recovery beyond ignoring stray end tags).  XML is read with expat;
      a document with a DOCTYPE or ENTITY declaration is rejected and entities
      are never expanded.  Old ``html.parser`` releases are slow on some
      malformed input, so the number of tags and text runs read is capped.
    * URL rendering percent-encodes a substituted value for the component it
      lands in (path segment, query, fragment).  A value placed before the
      path (scheme, host, a leading ``{{base_url}}``) is inserted as is and
      only checked for control characters and spaces.  ``| raw`` switches the
      contextual encoding off for one placeholder.  Header names and the
      method are not templated.
    * Secrets are masked in every ``to_dict()`` by default.  The rendered
      request itself necessarily contains the real values.
"""
from __future__ import annotations

import base64
import binascii
import json
import random
import re
import uuid
import xml.parsers.expat
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from functools import lru_cache
from html.parser import HTMLParser
from typing import Any, Callable, Iterable, Mapping, Optional, Sequence
from urllib.parse import parse_qsl, quote, unquote, urlsplit

from raven.analyzers.base import MAX_INPUT_CHARS, bound, clip
from raven.analyzers.base import redact as _mask
from raven.importers.base import SENSITIVE_HEADERS, ImportedRequest

__all__ = [
    "BODY_MODES",
    "ChainPlan",
    "ChainStep",
    "DYNAMIC_VARIABLES",
    "Environment",
    "ExtractError",
    "ExtractionResult",
    "Extractor",
    "HeaderInjectionError",
    "MAX_PATTERN_CHARS",
    "MAX_REPEAT",
    "MAX_TEMPLATE_DEPTH",
    "MAX_VALUE_CHARS",
    "RenderResult",
    "RequestRender",
    "SCOPES",
    "SOURCES",
    "TRANSFORMS",
    "TemplateError",
    "UnsafePatternError",
    "VariableError",
    "apply_to_request",
    "chain_plan",
    "check_regex",
    "extract",
    "looks_secret_name",
    "render_request",
    "render_template",
    "suggest_extractors",
    "template_names",
]

SOURCES = (
    "body-json", "body-regex", "body-xpath-lite", "header", "cookie",
    "status", "url", "body-between", "html-input", "html-meta",
)
SCOPES = ("global", "collection", "request")          # later scopes override earlier ones
BODY_MODES = ("auto", "json", "form", "raw")
DYNAMIC_VARIABLES = ("$timestamp", "$isoTimestamp", "$uuid", "$randomInt")

MAX_VALUE_CHARS = 65_536          # one extracted or stored value
MAX_EXPRESSION_CHARS = 512        # JSONPath, selector, delimiter and header expressions
MAX_PATTERN_CHARS = 512           # regular expressions
MAX_REPEAT = 4096                 # ceiling substituted for unbounded regex quantifiers
MAX_EXTRACTORS = 500
MAX_TRANSFORMS = 16
MAX_MATCHES = 1000                # matches kept per extractor before picking ``index``
MAX_TEMPLATE_DEPTH = 8            # nested {{a}} -> {{b}} expansion
MAX_RENDER_CHARS = 8_000_000      # total characters one render may emit
MAX_PLACEHOLDER_CHARS = 256
MAX_CHAIN_STEPS = 500
MAX_SUGGESTIONS = 20

_MIN_REPEAT = 16                  # below this the repeat cap is useless: reject instead
_SOFT_REPEAT = 64                 # the cap is lowered this far to afford more start positions
_GOOD_ATTEMPTS = 256              # start positions worth lowering the repeat cap for
_ATTEMPT_BUDGET = 2_000_000       # estimated regex steps for one start position
_WORK_BUDGET = 20_000_000         # estimated regex steps for one extraction
_MAX_CANDIDATES = 250_000         # literal-prefix positions tried, however cheap each is
_COST_CEILING = 10 ** 18
_MAX_REGEX_NESTING = 24
_MAX_JSON_NODES = 100_000         # nodes carried between JSONPath segments
_MAX_JSON_WORK = 1_000_000        # nodes visited by one JSONPath evaluation
_MAX_MARKUP_EVENTS = 200_000      # tags and text runs read from one document
_MAX_MARKUP_NODES = 50_000        # elements kept in the selector tree
_MAX_MARKUP_DEPTH = 200
_MAX_SELECTOR_WORK = 1_000_000
_MAX_SELECTOR_STEPS = 32
_MAX_HEADER_VALUE = 65_536
_FEED_CHUNK = 16_384
_MAX_NESTED_EXPANSIONS = 50_000

_NAME_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_.\-]{0,63}\Z")
_JSON_SCALAR_RE = re.compile(
    r"(?:-?(?:0|[1-9][0-9]{0,30})(?:\.[0-9]{1,30})?(?:[eE][+-]?[0-9]{1,4})?|true|false|null)\Z"
)
_JSON_QUOTE_RE = re.compile(r'\\(?s:.)|"')
_CONTROL_RE = re.compile(r"[\x00-\x20\x7f]")
_XSSI_PREFIXES = (")]}',", ")]}'", "while(1);", "for(;;);")
_SECRET_FRAGMENTS = (
    "token", "secret", "password", "passwd", "apikey", "api_key", "api-key", "csrf", "xsrf",
    "jwt", "session", "bearer", "credential", "authorization", "nonce", "signature",
)
_SECRET_WORDS = frozenset({"auth", "key", "pwd", "pass", "sid", "cookie", "otp", "pin", "sig"})
_WORD_SPLIT_RE = re.compile(r"[^A-Za-z0-9]+|(?<=[a-z0-9])(?=[A-Z])")


class VariableError(ValueError):
    """Base class for every documented error raised by this module."""


class ExtractError(VariableError):
    """An extractor could not be evaluated (bad expression, no match, input too large)."""


class UnsafePatternError(ExtractError):
    """A regular expression was refused by the static safety check."""


class TemplateError(VariableError):
    """A template could not be rendered (strict mode, recursion or size limit, bad value)."""


class HeaderInjectionError(TemplateError):
    """A substituted value held CR, LF or NUL and was about to enter a header."""


def looks_secret_name(name: Any) -> bool:
    """True when a variable name suggests a credential (token, password, session, key...)."""
    return _secret_name(str(name)[:128])


@lru_cache(maxsize=4096)
def _secret_name(text: str) -> bool:
    lowered = text.lower()
    if any(fragment in lowered for fragment in _SECRET_FRAGMENTS):
        return True
    words = {w.lower() for w in _WORD_SPLIT_RE.split(text) if w}
    return bool(words & _SECRET_WORDS)


def _is_name(name: Any) -> bool:
    return isinstance(name, str) and bool(_NAME_RE.match(name))


def _check_name(name: Any) -> str:
    if not _is_name(name):
        raise VariableError("variable names are 1-64 characters: letters, digits, '_', '.', '-'")
    return name


def _text(value: Any) -> str:
    return "" if value is None else bound(value)


# --------------------------------------------------------------------------- #
# Transforms (shared by extractor chains and template filters)
# --------------------------------------------------------------------------- #

def _t_base64_decode(value: str, arg: str) -> str:
    raw = "".join(value.split()).replace("-", "+").replace("_", "/").rstrip("=")
    if not raw or not re.fullmatch(r"[A-Za-z0-9+/]+", raw) or len(raw) % 4 == 1:
        raise ValueError("value is not Base64")
    try:
        return base64.b64decode(raw + "=" * (-len(raw) % 4)).decode("utf-8")
    except (binascii.Error, UnicodeDecodeError) as exc:
        raise ValueError("value does not decode to UTF-8 text") from exc


def _t_json_unescape(value: str, arg: str) -> str:
    try:
        out = json.loads('"' + value + '"', strict=False)
    except (ValueError, RecursionError) as exc:
        raise ValueError("value is not the inside of a JSON string") from exc
    if not isinstance(out, str):
        raise ValueError("value is not the inside of a JSON string")
    return out


def _t_slice(value: str, arg: str) -> str:
    m = re.fullmatch(r"\s*(-?[0-9]{1,7})?\s*:\s*(-?[0-9]{1,7})?\s*", arg)
    if not m:
        raise ValueError("slice needs 'start:end' (either side may be empty)")
    start, end = (int(g) if g else None for g in m.groups())
    return value[start:end]


def _t_regex(value: str, arg: str) -> str:
    found, _ = _regex_values(arg, value, "", 1)
    if not found:
        raise ValueError("pattern did not match")
    return found[0]


def _utf8(value: str) -> bytes:
    return value.encode("utf-8", "replace")


TRANSFORMS: dict = {
    "trim": lambda v, a: v.strip(),
    "url-decode": lambda v, a: unquote(v, errors="replace"),
    "url-encode": lambda v, a: quote(_utf8(v), safe="-._~"),
    "base64-decode": _t_base64_decode,
    "base64-encode": lambda v, a: base64.b64encode(_utf8(v)).decode("ascii"),
    "json-unescape": _t_json_unescape,
    "json-escape": lambda v, a: json.dumps(v, ensure_ascii=False)[1:-1],
    "lower": lambda v, a: v.lower(),
    "upper": lambda v, a: v.upper(),
    "prefix": lambda v, a: a + v,
    "suffix": lambda v, a: v + a,
    "slice": _t_slice,
    "regex": _t_regex,
}
_TRANSFORM_ALIASES = {
    "strip": "trim", "urldecode": "url-decode", "urlencode": "url-encode",
    "b64decode": "base64-decode", "unbase64": "base64-decode", "base64": "base64-encode",
    "b64encode": "base64-encode", "jsonunescape": "json-unescape", "jsonescape": "json-escape",
    "lowercase": "lower", "uppercase": "upper",
}
_ARG_TRANSFORMS = frozenset({"prefix", "suffix", "slice", "regex"})


def _parse_transform(spec: Any) -> Optional[tuple]:
    """``"name"`` or ``"name:argument"`` -> (canonical name, argument), or None if unknown."""
    if not isinstance(spec, str) or len(spec) > MAX_PATTERN_CHARS + 16:
        return None
    head, sep, arg = spec.partition(":")
    name = head.strip().lower().replace("_", "-")
    name = _TRANSFORM_ALIASES.get(name, name)
    if name not in TRANSFORMS:
        return None
    if name in _ARG_TRANSFORMS:
        if not sep:
            return None
    elif sep:
        return None
    return name, arg


def _apply_transforms(value: str, chain: Sequence[tuple]) -> str:
    """Run a parsed chain. Raises ``ExtractError`` that names the failing step, never the value."""
    for name, arg in chain:
        try:
            value = TRANSFORMS[name](value, arg)
        except ExtractError as exc:
            raise ExtractError(f"transform {name}: {exc}") from None
        except (ValueError, TypeError, OverflowError) as exc:
            raise ExtractError(f"transform {name}: {exc}") from None
        if len(value) > MAX_VALUE_CHARS:
            raise ExtractError(f"transform {name}: result is longer than {MAX_VALUE_CHARS} characters")
    return value


# --------------------------------------------------------------------------- #
# JSONPath subset and JSON Pointer
# --------------------------------------------------------------------------- #

_JP_PUNCT = frozenset("$@[]():,?*")
_JP_ESCAPES = {"n": "\n", "t": "\t", "r": "\r", "b": "\b", "f": "\f", "/": "/", "\\": "\\",
               "'": "'", '"': '"'}
_JP_OPS = ("==", "!=", "<=", ">=", "<", ">")
_JP_NUMBER_RE = re.compile(r"-?[0-9]{1,18}(?:\.[0-9]{1,18})?(?:[eE][+-]?[0-9]{1,3})?")


def _jp_tokenize(expr: str) -> list:
    """Split a JSONPath into (kind, value, position) tokens."""
    tokens: list = []
    i, n = 0, len(expr)
    while i < n:
        c = expr[i]
        if c.isspace():
            i += 1
        elif c == ".":
            if expr.startswith("..", i):
                tokens.append(("..", "..", i))
                i += 2
            else:
                tokens.append((".", ".", i))
                i += 1
        elif c in _JP_PUNCT:
            tokens.append((c, c, i))
            i += 1
        elif c in "'\"":
            start, out = i, []
            i += 1
            while True:
                if i >= n:
                    raise ExtractError(f"JSONPath: unterminated string at {start}")
                ch = expr[i]
                if ch == c:
                    i += 1
                    break
                if ch == "\\":
                    nxt = expr[i + 1:i + 2]
                    if nxt == "u" and re.fullmatch(r"[0-9a-fA-F]{4}", expr[i + 2:i + 6]):
                        out.append(chr(int(expr[i + 2:i + 6], 16)))
                        i += 6
                        continue
                    if nxt not in _JP_ESCAPES:
                        raise ExtractError(f"JSONPath: bad escape at {i}")
                    out.append(_JP_ESCAPES[nxt])
                    i += 2
                    continue
                out.append(ch)
                i += 1
            tokens.append(("str", "".join(out), start))
        elif c in "=!<>&|":
            for op in _JP_OPS:
                if expr.startswith(op, i):
                    tokens.append(("op", op, i))
                    i += len(op)
                    break
            else:
                raise ExtractError(f"JSONPath: unsupported operator at {i}")
        elif c == "-" or c.isdigit():
            m = _JP_NUMBER_RE.match(expr, i)
            if not m:
                raise ExtractError(f"JSONPath: bad number at {i}")
            text = m.group(0)
            if re.fullmatch(r"-?[0-9]+", text):
                tokens.append(("int", int(text), i))
            else:
                tokens.append(("num", float(text), i))
            i = m.end()
        elif c.isalpha() or c == "_" or ord(c) >= 0x80:
            start = i
            while i < n and (expr[i].isalnum() or expr[i] in "_-" or ord(expr[i]) >= 0x80):
                i += 1
            tokens.append(("name", expr[start:i], start))
        else:
            raise ExtractError(f"JSONPath: unexpected character at {i}")
    return tokens


class _JsonPathParser:
    """Recursive-descent parser over the token list. Produces (descend, selectors) segments."""

    def __init__(self, tokens: list):
        self.tokens = tokens
        self.pos = 0

    def _peek(self) -> str:
        return self.tokens[self.pos][0] if self.pos < len(self.tokens) else ""

    def _take(self, kind: str = "") -> tuple:
        if self.pos >= len(self.tokens):
            raise ExtractError("JSONPath: unexpected end of expression")
        token = self.tokens[self.pos]
        if kind and token[0] != kind:
            raise ExtractError(f"JSONPath: expected {kind!r} at {token[2]}")
        self.pos += 1
        return token

    def parse(self) -> list:
        segments: list = []
        if self._peek() == "$":
            self._take()
        elif self._peek() in ("name", "*"):
            segments.append((False, [self._member()]))
        while self.pos < len(self.tokens):
            kind = self._take()[0]
            if kind == ".":
                segments.append((False, [self._member()]))
            elif kind == "..":
                if self._peek() == "[":
                    self._take()
                    segments.append((True, self._bracket()))
                else:
                    segments.append((True, [self._member()]))
            elif kind == "[":
                segments.append((False, self._bracket()))
            else:
                raise ExtractError(f"JSONPath: unexpected token at {self.tokens[self.pos - 1][2]}")
            if len(segments) > 64:
                raise ExtractError("JSONPath: too many segments")
        return segments

    def _member(self) -> tuple:
        kind, value, pos = self._take()
        if kind == "*":
            return ("wild",)
        if kind == "name":
            return ("name", value)
        raise ExtractError(f"JSONPath: expected a member name at {pos}")

    def _bracket(self) -> list:
        selectors: list = []
        while True:
            kind = self._peek()
            if kind == "*":
                self._take()
                selectors.append(("wild",))
            elif kind == "str":
                selectors.append(("name", self._take()[1]))
            elif kind in ("int", ":"):
                selectors.append(self._index_or_slice())
            elif kind == "?":
                self._take()
                selectors.append(self._filter())
            else:
                raise ExtractError("JSONPath: unsupported selector inside [ ]")
            if self._peek() == ",":
                self._take()
                continue
            self._take("]")
            return selectors

    def _index_or_slice(self) -> tuple:
        parts: list = [None, None, None]
        slot, is_slice = 0, False
        while self._peek() in ("int", ":"):
            kind, value, _ = self._take()
            if kind == ":":
                is_slice = True
                slot += 1
                if slot > 2:
                    raise ExtractError("JSONPath: a slice has at most three parts")
            else:
                if parts[slot] is not None:
                    raise ExtractError("JSONPath: bad index")
                parts[slot] = value
        if not is_slice:
            return ("index", parts[0])
        if parts[2] == 0:
            raise ExtractError("JSONPath: slice step cannot be 0")
        return ("slice", parts[0], parts[1], parts[2])

    def _filter(self) -> tuple:
        parens = self._peek() == "("
        if parens:
            self._take()
        self._take("@")
        path: list = []
        while self._peek() in (".", "["):
            if self._take()[0] == ".":
                path.append(self._take("name")[1])
            else:
                kind, value, pos = self._take()
                if kind not in ("str", "int"):
                    raise ExtractError(f"JSONPath: filter paths take a key or an index at {pos}")
                path.append(value)
                self._take("]")
        op, literal = None, None
        if self._peek() == "op":
            op = self._take()[1]
            kind, value, pos = self._take()
            if kind in ("str", "int", "num"):
                literal = value
            elif kind == "name" and value in ("true", "false", "null"):
                literal = {"true": True, "false": False, "null": None}[value]
            else:
                raise ExtractError(f"JSONPath: filters compare with a string, number, true, false or null at {pos}")
        if parens:
            self._take(")")
        return ("filter", tuple(path), op, literal)


def _jp_compare(left: Any, op: str, right: Any) -> bool:
    """The whole filter comparator: typed equality and ordering, nothing is evaluated."""
    def number(x: Any) -> bool:
        return isinstance(x, (int, float)) and not isinstance(x, bool)

    if op in ("==", "!="):
        if number(left) and number(right):
            equal = left == right
        else:
            equal = type(left) is type(right) and left == right
        return equal if op == "==" else not equal
    if not ((number(left) and number(right)) or (isinstance(left, str) and isinstance(right, str))):
        return False
    return {"<": left < right, "<=": left <= right, ">": left > right, ">=": left >= right}[op]


def _jp_children(node: Any) -> Iterable:
    if isinstance(node, dict):
        return node.values()
    if isinstance(node, list):
        return node
    return ()


def _jp_select(selector: tuple, node: Any, out: list) -> None:
    kind = selector[0]
    if kind == "name":
        if isinstance(node, dict) and selector[1] in node:
            out.append(node[selector[1]])
    elif kind == "index":
        if isinstance(node, list) and -len(node) <= selector[1] < len(node):
            out.append(node[selector[1]])
    elif kind == "slice":
        if isinstance(node, list):
            out.extend(node[slice(selector[1], selector[2], selector[3])])
    elif kind == "wild":
        out.extend(_jp_children(node))
    else:
        _, path, op, literal = selector
        for child in _jp_children(node):
            value, found = child, True
            for key in path:
                if isinstance(key, str) and isinstance(value, dict) and key in value:
                    value = value[key]
                elif (isinstance(key, int) and not isinstance(key, bool) and isinstance(value, list)
                      and -len(value) <= key < len(value)):
                    value = value[key]
                else:
                    found = False
                    break
            if found and (op is None or _jp_compare(value, op, literal)):
                out.append(child)


def _jp_evaluate(segments: list, document: Any) -> tuple:
    """Return (matches, truncated). Work is counted so a hostile document cannot stall it."""
    nodes, work, truncated = [document], 0, False
    for descend, selectors in segments:
        if descend:
            expanded: list = []
            stack = list(reversed(nodes))
            while stack:
                node = stack.pop()
                work += 1
                if work > _MAX_JSON_WORK:
                    raise ExtractError("JSONPath: expression visits too many nodes; narrow it")
                expanded.append(node)
                if isinstance(node, dict):
                    stack.extend(reversed(list(node.values())))
                elif isinstance(node, list):
                    stack.extend(reversed(node))
            nodes = expanded
        out: list = []
        for node in nodes:
            for selector in selectors:
                _jp_select(selector, node, out)
            work += 1
            if work > _MAX_JSON_WORK:
                raise ExtractError("JSONPath: expression visits too many nodes; narrow it")
            if len(out) > _MAX_JSON_NODES:
                del out[_MAX_JSON_NODES:]
                truncated = True
                break
        nodes = out
        if not nodes:
            break
    return nodes, truncated


def _json_pointer(pointer: str, document: Any) -> list:
    if pointer.startswith("#"):
        pointer = unquote(pointer[1:], errors="replace")
    if pointer == "":
        return [document]
    if not pointer.startswith("/"):
        raise ExtractError("JSON Pointer must start with '/'")
    node = document
    for raw in pointer.split("/")[1:]:
        key = raw.replace("~1", "/").replace("~0", "~")
        if isinstance(node, dict):
            if key not in node:
                return []
            node = node[key]
        elif isinstance(node, list):
            if not re.fullmatch(r"0|[1-9][0-9]{0,8}", key) or int(key) >= len(node):
                return []
            node = node[int(key)]
        else:
            return []
    return [node]


def _compile_json_expression(expr: str) -> Callable:
    """Parse once, return ``fn(document) -> (matches, truncated)``."""
    if expr == "" or expr.startswith("/") or expr.startswith("#"):
        _json_pointer(expr, {})                      # syntax check only
        return lambda document: (_json_pointer(expr, document), False)
    segments = _JsonPathParser(_jp_tokenize(expr)).parse()
    return lambda document: _jp_evaluate(segments, document)


def _load_json(text: str) -> Any:
    stripped = text.lstrip()
    for prefix in _XSSI_PREFIXES:                    # anti-hijacking prefixes some APIs prepend
        if stripped.startswith(prefix):
            stripped = stripped[len(prefix):]
            break
    try:
        return json.loads(stripped)
    except (ValueError, RecursionError):
        raise ExtractError("body is not valid JSON") from None


def _json_to_text(value: Any) -> str:
    if isinstance(value, str):
        return value
    if value is None:
        raise ExtractError("matched value is null")
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    try:
        return json.dumps(value, ensure_ascii=False, separators=(",", ":"))
    except (ValueError, RecursionError):
        raise ExtractError("matched value cannot be serialised") from None


# --------------------------------------------------------------------------- #
# Regular expressions: static check, bounded rewrite, budgeted search
# --------------------------------------------------------------------------- #

@dataclass
class _RxItem:
    kind: str                         # "lit" | "class" | "anchor" | "group"
    src: str = ""                     # atom source, or the group opener such as "(?:"
    char: str = ""                    # the literal character for kind "lit"
    opaque: bool = False              # character set cannot be reasoned about
    group: str = ""                   # "plain" | "look" | "atomic" for groups
    alts: list = field(default_factory=list)
    lo: int = 1
    hi: Optional[int] = 1             # None = unbounded
    mode: str = ""                    # "" greedy, "?" lazy, "+" possessive
    quant: bool = False


_RX_QUANT_RE = re.compile(r"\{([0-9]{0,6})(?:(,)([0-9]{0,6}))?\}")
_RX_GROUP_NAME_RE = re.compile(r"\(\?P<[A-Za-z_][A-Za-z0-9_]{0,63}>")
_RX_FLAGS_RE = re.compile(r"\(\?([aimsu]{1,5})\)")
_RX_ESCAPE_LENGTHS = {"x": 2, "u": 4, "U": 8}


def _rx_parse(pattern: str, pos: int, depth: int) -> tuple:
    """Parse alternatives until ``)`` or the end. Returns (alternatives, position)."""
    if depth > _MAX_REGEX_NESTING:
        raise UnsafePatternError("pattern nests groups too deeply")
    alts: list = [[]]
    n = len(pattern)
    while pos < n:
        c = pattern[pos]
        seq = alts[-1]
        if c == "|":
            alts.append([])
            pos += 1
        elif c == ")":
            if depth == 0:
                raise ExtractError("pattern has an unbalanced ')'")
            return alts, pos
        elif c == "(":
            pos = _rx_group(pattern, pos, depth, seq)
        elif c == "[":
            end = _rx_class_end(pattern, pos)
            src = pattern[pos:end]
            seq.append(_RxItem("class", src, opaque=_rx_opaque(src)))
            pos = end
        elif c == "\\":
            pos = _rx_escape(pattern, pos, seq)
        elif c in "*+?" or (c == "{" and _rx_is_quantifier(pattern, pos)):
            pos = _rx_quantify(pattern, pos, seq)
        elif c in "^$":
            seq.append(_RxItem("anchor", c))
            pos += 1
        elif c == ".":
            seq.append(_RxItem("class", c))
            pos += 1
        else:
            seq.append(_RxItem("lit", c, char=c, opaque=ord(c) >= 0x80))
            pos += 1
    if depth:
        raise ExtractError("pattern has an unclosed group")
    return alts, pos


def _rx_group(pattern: str, pos: int, depth: int, seq: list) -> int:
    kind, opener = "plain", "("
    if pattern.startswith("(?", pos):
        named = _RX_GROUP_NAME_RE.match(pattern, pos)
        if pattern.startswith("(?#", pos):
            end = pattern.find(")", pos)
            if end < 0:
                raise ExtractError("pattern has an unclosed comment")
            return end + 1
        if named:
            opener = named.group(0)
        elif pattern.startswith("(?:", pos):
            opener = "(?:"
        elif pattern.startswith("(?>", pos):
            kind, opener = "atomic", "(?>"
        elif pattern.startswith(("(?=", "(?!"), pos):
            kind, opener = "look", pattern[pos:pos + 3]
        elif pattern.startswith(("(?<=", "(?<!"), pos):
            kind, opener = "look", pattern[pos:pos + 4]
        elif pattern.startswith("(?P=", pos):
            raise UnsafePatternError("back-references are not accepted")
        elif pattern.startswith("(?(", pos):
            raise UnsafePatternError("conditional groups are not accepted")
        else:
            raise UnsafePatternError("inline flags are accepted only as a leading (?aimsu)")
    alts, end = _rx_parse(pattern, pos + len(opener), depth + 1)
    if end >= len(pattern):
        raise ExtractError("pattern has an unclosed group")
    seq.append(_RxItem("group", opener, group=kind, alts=alts))
    return end + 1


def _rx_class_end(pattern: str, pos: int) -> int:
    i = pos + 1
    if pattern.startswith("^", i):
        i += 1
    if pattern.startswith("]", i):
        i += 1
    while i < len(pattern):
        c = pattern[i]
        if c == "\\":
            i += 2
            continue
        if c == "]":
            return i + 1
        # These shapes make ``re`` warn about future set operations; refuse them outright.
        if c == "[" or (c in "-&~|" and pattern.startswith(c * 2, i)):
            raise UnsafePatternError("character class uses nested-set syntax; escape the character")
        i += 1
    raise ExtractError("pattern has an unterminated character class")


def _rx_opaque(src: str) -> bool:
    return any(ord(ch) >= 0x80 for ch in src) or bool(re.search(r"\\[xuUN0-7]", src))


def _rx_escape(pattern: str, pos: int, seq: list) -> int:
    nxt = pattern[pos + 1:pos + 2]
    if not nxt:
        raise ExtractError("pattern ends with a backslash")
    if nxt in "123456789":
        raise UnsafePatternError("back-references are not accepted")
    if nxt in "AZbB":
        seq.append(_RxItem("anchor", "\\" + nxt))
        return pos + 2
    end = pos + 2
    if nxt in _RX_ESCAPE_LENGTHS:
        end += _RX_ESCAPE_LENGTHS[nxt]
    elif nxt == "N":
        close = pattern.find("}", pos)
        end = close + 1 if close > 0 else len(pattern)
    elif nxt == "0":
        while end < len(pattern) and end < pos + 4 and pattern[end] in "01234567":
            end += 1
    src = pattern[pos:end]
    if nxt.isalnum() or ord(nxt) >= 0x80:
        seq.append(_RxItem("class", src, opaque=_rx_opaque(src)))
    else:
        seq.append(_RxItem("lit", src, char=nxt))
    return end


def _rx_is_quantifier(pattern: str, pos: int) -> bool:
    m = _RX_QUANT_RE.match(pattern, pos)
    return bool(m and (m.group(1) or m.group(3)))


def _rx_quantify(pattern: str, pos: int, seq: list) -> int:
    if not seq:
        raise ExtractError("pattern has a quantifier with nothing to repeat")
    item = seq[-1]
    if item.quant:
        raise ExtractError("pattern repeats a quantifier")
    if item.kind == "anchor" or item.group == "look":
        raise UnsafePatternError("a quantifier on an anchor or look-around is not accepted")
    c = pattern[pos]
    if c == "{":
        m = _RX_QUANT_RE.match(pattern, pos)
        lo = int(m.group(1) or 0)
        hi: Optional[int] = lo
        if m.group(2):
            hi = int(m.group(3)) if m.group(3) else None
        if lo > MAX_REPEAT or (hi is not None and (hi > MAX_REPEAT or lo > hi)):
            raise UnsafePatternError(f"repeat bounds must be ordered and at most {MAX_REPEAT}")
        pos = m.end()
    else:
        lo, hi = {"*": (0, None), "+": (1, None), "?": (0, 1)}[c]
        pos += 1
    if pattern.startswith(("?", "+"), pos):
        item.mode = pattern[pos]
        pos += 1
    item.lo, item.hi, item.quant = lo, hi, True
    return pos


def _rx_reject_nested(alts: list, inside_repeat: bool) -> None:
    """Refuse a repeatable group whose body can itself match in more than one way."""
    if inside_repeat and len(alts) > 1:
        raise UnsafePatternError("nested quantifier shape: alternation inside a repeated group")
    for seq in alts:
        for item in seq:
            if inside_repeat and (item.lo != item.hi or item.group == "look"):
                raise UnsafePatternError(
                    "nested quantifier shape: variable-width quantifier or look-around inside a repeated group"
                )
            if item.kind == "group":
                repeats = item.hi is None or item.hi > 1
                _rx_reject_nested(item.alts, inside_repeat or repeats)


# Characters every atom is tested against to decide whether two atoms can match the same
# character. Latin ranges are exhaustive; the tail stands for the classes ASCII-only
# pattern sources cannot tell apart elsewhere (digit, letter, space, mark, symbol).
_RX_UNIVERSE = [chr(i) for i in range(0x250)] + [
    "\u0660", "\u3000", "\u2028", "\u212a", "\u4e2d", "\u0301", "\U0001f600", "\ufeff",
]
_RX_MASKS: dict = {}


def _rx_mask(item: _RxItem, flags: int) -> Optional[int]:
    """Bit set of universe characters the atom matches, or None when unknown."""
    if item.opaque:
        return None
    if item.kind == "lit" and not flags & re.IGNORECASE and ord(item.char) < 0x250:
        return 1 << ord(item.char)
    key = (item.src, flags)
    if key not in _RX_MASKS:
        if len(_RX_MASKS) > 4096:
            _RX_MASKS.clear()
        try:
            rx = re.compile(item.src, flags)
        except (re.error, OverflowError, RecursionError):
            _RX_MASKS[key] = None
        else:
            mask = 0
            for bit, ch in enumerate(_RX_UNIVERSE):
                if rx.fullmatch(ch):
                    mask |= 1 << bit
            _RX_MASKS[key] = mask or None
    return _RX_MASKS[key]


def _rx_disjoint(a: Optional[int], b: Optional[int]) -> bool:
    return a is not None and b is not None and not a & b


def _rx_cost_alts(alts: list, follow: Optional[int], rest: int, cap: int, flags: int) -> tuple:
    """Estimated steps to try these alternatives and then ``rest``.

    Returns (first-character set or None, can match empty, cost).
    """
    results = [_rx_cost_seq(seq, follow, rest, cap, flags) for seq in alts]
    first: Optional[int] = 0
    for f, _, _ in results:
        first = None if first is None or f is None else first | f
    nullable = any(n for _, n, _ in results)
    exclusive = len(results) == 1 or (
        not nullable and all(
            _rx_disjoint(results[i][0], results[j][0])
            for i in range(len(results)) for j in range(i)
        )
    )
    if exclusive:
        cost = max(c for _, _, c in results) + len(results)
    else:
        cost = sum(c for _, _, c in results)
    return first, nullable, min(cost, _COST_CEILING)


def _rx_cost_seq(seq: list, follow: Optional[int], rest: int, cap: int, flags: int) -> tuple:
    """Walk a sequence right to left carrying what can follow each item.

    A variable-width quantifier is *settled* when nothing after it can start with a
    character it matches: only one length can lead to a match and wrong lengths fail
    at once, so its cost adds up.  Otherwise every length may reach the rest of the
    pattern and the costs multiply.
    """
    first: Optional[int] = 0          # first-character set of the part already walked
    nullable = True                   # ...and whether that part can match empty
    cost = rest
    for item in reversed(seq):
        if item.kind == "anchor":
            cost += 1
            continue
        after = first if not nullable else (None if first is None or follow is None else first | follow)
        hi = cap if item.hi is None else item.hi
        lo = min(item.lo, hi)
        if item.kind == "group" and item.group == "look":
            _, _, inner = _rx_cost_alts(item.alts, None, 0, cap, flags)
            cost = min(cost + inner + 1, _COST_CEILING)
            first, nullable = None, False        # unknown: makes earlier quantifiers multiply
            continue
        if item.kind == "group":
            if item.group == "atomic":
                own_first, own_null, inner = _rx_cost_alts(item.alts, 0, 0, cap, flags)
                body, through = inner, cost + inner
            elif hi > 1:
                own_first, own_null, inner = _rx_cost_alts(item.alts, 0, 0, cap, flags)
                body, through = inner, cost + inner * hi
            else:
                own_first, own_null, through = _rx_cost_alts(item.alts, after, cost, cap, flags)
                body = None
            if hi == 0:
                continue
            settled = item.mode == "+" or (not own_null and _rx_disjoint(own_first, after))
            if lo == hi:
                cost = through
            elif body is not None:        # body costed on its own: repeat counts are the choice
                cost = through if settled else body * hi + (hi - lo + 1) * cost
            else:                         # optional group: enter it or skip it
                cost = max(through, cost) + 1 if settled else through + cost
            own_null = own_null or lo == 0
        else:
            own_first, own_null = _rx_mask(item, flags), lo == 0
            if hi == 0:
                continue
            settled = lo == hi or item.mode == "+" or _rx_disjoint(own_first, after)
            cost = hi + cost if settled else hi + (hi - lo + 1) * cost
        cost = min(cost, _COST_CEILING)
        if own_null:
            first = None if first is None or own_first is None else first | own_first
        else:
            first, nullable = own_first, False
    return first, nullable, cost


def _rx_emit(alts: list, cap: int) -> str:
    out: list = []
    for i, seq in enumerate(alts):
        if i:
            out.append("|")
        for item in seq:
            if item.kind == "group":
                out.append(item.src + _rx_emit(item.alts, cap) + ")")
            else:
                out.append(item.src)
            if item.quant:
                hi = cap if item.hi is None else item.hi
                lo = min(item.lo, hi)
                out.append("{%d}" % lo if lo == hi else "{%d,%d}" % (lo, hi))
                out.append(item.mode)
    return "".join(out)


def _rx_prefix(alts: list) -> str:
    """Literal text every match must start with (empty when there is none)."""
    if len(alts) != 1:
        return ""
    chars: list = []
    for item in alts[0]:
        if item.kind != "lit" or item.quant or item.opaque:
            break
        chars.append(item.char)
    return "".join(chars)


@dataclass(frozen=True)
class _SafeRegex:
    compiled: Any
    finder: Any            # compiled leading literal, or None when the pattern has none
    repeat_cap: int        # what unbounded quantifiers were rewritten to
    unbounded: bool        # the pattern had an unbounded quantifier
    attempts: int          # start positions the work budget pays for


_RX_CACHE: dict = {}


def _rx_has_unbounded(alts: list) -> bool:
    return any(
        (item.quant and item.hi is None) or (item.kind == "group" and _rx_has_unbounded(item.alts))
        for seq in alts for item in seq
    )


def _safe_regex(pattern: Any) -> _SafeRegex:
    if not isinstance(pattern, str) or not pattern:
        raise ExtractError("pattern is empty")
    if len(pattern) > MAX_PATTERN_CHARS:
        raise UnsafePatternError(f"pattern is longer than {MAX_PATTERN_CHARS} characters")
    cached = _RX_CACHE.get(pattern)
    if cached is not None:
        return cached
    flags, body, lead = 0, pattern, ""
    m = _RX_FLAGS_RE.match(pattern)
    if m:
        lead, body = m.group(0), pattern[m.end():]
        for letter in m.group(1):
            flags |= {"a": re.ASCII, "i": re.IGNORECASE, "m": re.MULTILINE,
                      "s": re.DOTALL, "u": 0}[letter]
    alts, _ = _rx_parse(body, 0, 0)
    _rx_reject_nested(alts, False)
    cap = MAX_REPEAT
    cost = _rx_cost_alts(alts, 0, 1, cap, flags)[2]
    while cap > _MIN_REPEAT:
        # Shrink the repeat cap until the budget pays for a useful number of start
        # positions; below _SOFT_REPEAT only shrink further if one attempt is too dear.
        goal = _WORK_BUDGET // _GOOD_ATTEMPTS if cap > _SOFT_REPEAT else _ATTEMPT_BUDGET
        if cost <= goal:
            break
        smaller = _rx_cost_alts(alts, 0, 1, cap // 2, flags)[2]
        if smaller == cost:               # the cap is not what makes this pattern dear
            break
        cap, cost = cap // 2, smaller
    if cost > _ATTEMPT_BUDGET:
        raise UnsafePatternError(
            "pattern has too many quantifiers that can trade characters; bound them "
            "or separate them with a character they cannot match"
        )
    try:
        compiled = re.compile(lead + _rx_emit(alts, cap))
    except (re.error, OverflowError, RecursionError) as exc:
        raise ExtractError(f"pattern does not compile: {clip(exc, 120)}") from None
    prefix = _rx_prefix(alts)
    finder = re.compile(re.escape(prefix), flags & (re.IGNORECASE | re.ASCII)) if prefix else None
    safe = _SafeRegex(compiled, finder, cap, _rx_has_unbounded(alts),
                      max(1, _WORK_BUDGET // max(cost, 1)))
    if len(_RX_CACHE) > 512:
        _RX_CACHE.clear()
    _RX_CACHE[pattern] = safe
    return safe


def check_regex(pattern: str) -> None:
    """Raise ``UnsafePatternError`` / ``ExtractError`` when ``pattern`` would be refused."""
    _safe_regex(pattern)


def _rx_group_value(safe: _SafeRegex, match: Any, name: str) -> Optional[str]:
    """Named group (the extractor's name, ``value``, else the first named), else group 1, else all."""
    index = safe.compiled.groupindex
    if index:
        key = name if name in index else ("value" if "value" in index else min(index, key=index.get))
        return match.group(key)
    return match.group(1 if safe.compiled.groups else 0)


def _regex_values(pattern: str, text: str, name: str, wanted: int) -> tuple:
    """Return (values, notes). ``wanted`` matches are enough; 0 means collect them all."""
    safe = _safe_regex(pattern)
    values: list = []
    notes: list = []
    limit = wanted or MAX_MATCHES

    def keep(match: Any) -> None:
        # A run cut by the repeat cap would hand back part of a value; a match that long
        # cannot be told apart from one, so it is refused instead of returned.
        if safe.unbounded and match.end() - match.start() >= safe.repeat_cap:
            raise ExtractError(
                f"a match reaches the limit of {safe.repeat_cap} repeated characters; "
                "bound the quantifier or narrow the pattern"
            )
        value = _rx_group_value(safe, match, name)
        if value is not None:
            values.append(value)

    if safe.finder is not None:
        pos, attempts = 0, 0
        allowed = min(safe.attempts, _MAX_CANDIDATES)
        while len(values) < limit:
            candidate = safe.finder.search(text, pos)
            if candidate is None:
                break
            pos = candidate.start()
            attempts += 1
            if attempts > allowed:
                notes.append(f"regex work budget reached after {allowed} candidate "
                             "positions; make the leading literal more specific")
                break
            match = safe.compiled.match(text, pos)
            if match is None:
                pos += 1
                continue
            keep(match)
            pos = max(match.end(), pos + 1)
    else:
        window = text if len(text) <= safe.attempts else text[:safe.attempts]
        if len(window) < len(text):
            notes.append(f"regex scanned the first {len(window)} characters only; start the "
                         "pattern with a literal to scan the whole input")
        for match in safe.compiled.finditer(window):
            keep(match)
            if len(values) >= limit:
                break
    if safe.unbounded and (safe.repeat_cap < MAX_REPEAT or not values):
        notes.append(f"unbounded repeats are limited to {safe.repeat_cap} characters for this pattern")
    return values, notes


# --------------------------------------------------------------------------- #
# Markup: tag collection and the selector tree
# --------------------------------------------------------------------------- #

_VOID_TAGS = frozenset({
    "area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta",
    "param", "source", "track", "wbr",
})


class _Node:
    __slots__ = ("tag", "attrs", "children")

    def __init__(self, tag: str, attrs: dict):
        self.tag = tag
        self.attrs = attrs
        self.children: list = []          # _Node or str, in document order


class _TreeBuilder:
    """Builds a bounded element tree from start / end / text events."""

    def __init__(self):
        self.root = _Node("#document", {})
        self.stack = [self.root]
        self.count = 0
        self.overflow = 0                 # open elements deeper than the depth cap
        self.truncated = False

    def start(self, tag: str, attrs: dict, void: bool = False) -> None:
        if self.count >= _MAX_MARKUP_NODES:
            self.truncated = True
            return
        node = _Node(tag, attrs)
        self.count += 1
        self.stack[-1].children.append(node)
        if void:
            return
        if len(self.stack) >= _MAX_MARKUP_DEPTH:
            self.overflow += 1
        else:
            self.stack.append(node)

    def end(self, tag: str) -> None:
        if self.overflow:
            self.overflow -= 1
            return
        for i in range(len(self.stack) - 1, 0, -1):
            if self.stack[i].tag == tag:
                del self.stack[i:]
                return

    def text(self, data: str) -> None:
        if data and not self.truncated:
            self.stack[-1].children.append(data)


def _attr_dict(attrs: Iterable) -> dict:
    out: dict = {}
    for key, value in attrs:
        out.setdefault(key, "" if value is None else value)   # first one wins, as in browsers
    return out


class _HtmlDoc(HTMLParser):
    """One pass over an HTML document: the selector tree plus every input and meta tag."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.builder = _TreeBuilder()
        self.fields: list = []            # (tag, attrs) for <input> and <meta>
        self.events = 0
        self.cut = False

    def _start(self, tag: str, attrs: list, void: bool) -> None:
        self.events += 1
        mapped = _attr_dict(attrs)
        if tag in ("input", "meta") and len(self.fields) < _MAX_MARKUP_NODES:
            self.fields.append((tag, mapped))
        self.builder.start(tag, mapped, void)

    def handle_starttag(self, tag, attrs):
        self._start(tag, attrs, tag in _VOID_TAGS)

    def handle_startendtag(self, tag, attrs):
        self._start(tag, attrs, True)

    def handle_endtag(self, tag):
        self.events += 1
        if tag not in _VOID_TAGS:
            self.builder.end(tag)

    def handle_data(self, data):
        self.events += 1
        self.builder.text(data)

    def handle_comment(self, data):
        self.events += 1

    def handle_decl(self, decl):
        self.events += 1

    def handle_pi(self, data):
        self.events += 1

    def unknown_decl(self, data):
        self.events += 1


def _parse_html(text: str) -> _HtmlDoc:
    """Feed in chunks and stop at the event cap, so no document costs more than the cap."""
    doc = _HtmlDoc()
    try:
        for start in range(0, len(text), _FEED_CHUNK):
            if doc.events >= _MAX_MARKUP_EVENTS:
                doc.cut = True
                break
            doc.feed(text[start:start + _FEED_CHUNK])
        else:
            doc.close()
    except Exception:                     # html.parser may assert on malformed declarations
        raise ExtractError("body could not be parsed as HTML") from None
    doc.cut = doc.cut or doc.builder.truncated
    return doc


def _local(name: str) -> str:
    return name.rsplit(":", 1)[-1]


def _xml_tree(text: str) -> _TreeBuilder:
    if re.search(r"<!\s*(?:DOCTYPE|ENTITY)", text, re.IGNORECASE):
        raise ExtractError("XML with a DOCTYPE or ENTITY declaration is rejected")
    builder = _TreeBuilder()

    def refuse(*_args):
        raise ExtractError("XML with a DOCTYPE or ENTITY declaration is rejected")

    parser = xml.parsers.expat.ParserCreate()
    parser.buffer_text = True
    parser.StartDoctypeDeclHandler = refuse           # second line of defence
    parser.EntityDeclHandler = refuse
    parser.StartElementHandler = lambda tag, attrs: builder.start(
        _local(tag), {_local(k): v for k, v in attrs.items()})
    parser.EndElementHandler = lambda tag: builder.end(_local(tag))
    parser.CharacterDataHandler = builder.text
    try:
        parser.Parse(text, True)
    except xml.parsers.expat.ExpatError:
        raise ExtractError("body is not well-formed XML") from None
    except (ValueError, RecursionError):
        raise ExtractError("body is not well-formed XML") from None
    return builder


def _is_xml(text: str, content_type: str) -> bool:
    if text.lstrip()[:5].lower() == "<?xml":
        return True
    return "xml" in content_type and "html" not in content_type


_SEL_NAME_RE = re.compile(r"\*|[A-Za-z_][A-Za-z0-9_.:\-]{0,63}")
_SEL_ATTR_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_.:\-]{0,63}")
_SEL_PRED_RE = re.compile(
    r"\[\s*(?:([0-9]{1,6})|@([A-Za-z_][A-Za-z0-9_.:\-]{0,63})\s*"
    r"(?:=\s*(?:\"([^\"]{0,256})\"|'([^']{0,256})'))?)\s*\]"
)


def _parse_selector(expr: str) -> tuple:
    """Return (steps, terminal). A step is (descend, tag, predicates)."""
    expr = expr.strip()
    if not expr:
        raise ExtractError("selector is empty")
    steps: list = []
    terminal: tuple = ("string",)
    pos, n = 0, len(expr)
    while pos < n:
        if expr.startswith("//", pos):
            descend, pos = True, pos + 2
        elif expr[pos] == "/":
            descend, pos = False, pos + 1
        elif pos == 0:
            descend = True                # a bare "tag" selects it anywhere
        else:
            raise ExtractError(f"selector: expected '/' at {pos}")
        if expr.startswith("text()", pos):
            terminal, pos = ("text", descend), pos + 6
            break
        if expr.startswith("@", pos):
            m = _SEL_ATTR_RE.match(expr, pos + 1)
            if not m:
                raise ExtractError(f"selector: expected an attribute name at {pos}")
            terminal, pos = ("attr", descend, m.group(0)), m.end()
            break
        m = _SEL_NAME_RE.match(expr, pos)
        if not m:
            raise ExtractError(f"selector: expected a tag name at {pos}")
        tag, pos = m.group(0), m.end()
        predicates: list = []
        while expr.startswith("[", pos):
            p = _SEL_PRED_RE.match(expr, pos)
            if not p:
                raise ExtractError(f"selector: unsupported predicate at {pos}")
            if p.group(1) is not None:
                if int(p.group(1)) < 1:
                    raise ExtractError("selector: positions start at 1")
                predicates.append(("nth", int(p.group(1))))
            elif p.group(3) is not None or p.group(4) is not None:
                predicates.append(("eq", p.group(2), p.group(3) if p.group(3) is not None else p.group(4)))
            else:
                predicates.append(("has", p.group(2)))
            pos = p.end()
        steps.append((descend, tag, tuple(predicates)))
        if len(steps) > _MAX_SELECTOR_STEPS:
            raise ExtractError("selector has too many steps")
    if pos < n:
        raise ExtractError("selector: text() or @attr must come last")
    return steps, terminal


class _SelectorRun:
    def __init__(self, fold: bool):
        self.fold = fold                  # HTML names are case-insensitive
        self.work = 0

    def _name(self, name: str) -> str:
        name = _local(name)
        return name.lower() if self.fold else name

    def _spend(self, amount: int = 1) -> None:
        self.work += amount
        if self.work > _MAX_SELECTOR_WORK:
            raise ExtractError("selector visits too many nodes; narrow it")

    def descendants(self, node: _Node) -> Iterable:
        stack = [node]
        while stack:
            current = stack.pop()
            self._spend()
            yield current
            stack.extend(c for c in reversed(current.children) if isinstance(c, _Node))

    def children(self, node: _Node, tag: str, predicates: tuple) -> list:
        self._spend(len(node.children) + 1)
        found = [c for c in node.children if isinstance(c, _Node) and (tag == "*" or c.tag == tag)]
        for predicate in predicates:
            if predicate[0] == "nth":
                found = found[predicate[1] - 1:predicate[1]]
            elif predicate[0] == "has":
                found = [c for c in found if self._name(predicate[1]) in c.attrs]
            else:
                found = [c for c in found if c.attrs.get(self._name(predicate[1])) == predicate[2]]
        return found

    def unique(self, nodes: Iterable) -> list:
        seen: set = set()
        out: list = []
        for node in nodes:
            if id(node) not in seen:
                seen.add(id(node))
                out.append(node)
        return out

    def string(self, node: _Node) -> str:
        parts: list = []
        size = 0
        stack: list = [node]
        while stack:
            current = stack.pop()
            if isinstance(current, str):
                parts.append(current)
                size += len(current)
                if size > MAX_VALUE_CHARS:
                    raise ExtractError(f"value is longer than {MAX_VALUE_CHARS} characters")
            else:
                self._spend()
                stack.extend(reversed(current.children))
        return "".join(parts)

    def run(self, root: _Node, steps: list, terminal: tuple) -> list:
        nodes = [root]
        for descend, tag, predicates in steps:
            tag = tag if tag == "*" else self._name(tag)
            out: list = []
            for node in nodes:
                bases = self.descendants(node) if descend else (node,)
                for base in bases:
                    out.extend(self.children(base, tag, predicates))
            nodes = self.unique(out)
            if not nodes:
                return []
        if terminal[0] != "string" and terminal[1]:
            nodes = self.unique(d for node in nodes for d in self.descendants(node))
        if terminal[0] == "string":
            return [self.string(node) for node in nodes[:MAX_MATCHES]]
        if terminal[0] == "text":
            texts = ["".join(c for c in node.children if isinstance(c, str)) for node in nodes]
            return [t for t in texts if t][:MAX_MATCHES] if terminal[1] else texts[:MAX_MATCHES]
        attr = self._name(terminal[2])
        return [node.attrs[attr] for node in nodes if attr in node.attrs][:MAX_MATCHES]


# --------------------------------------------------------------------------- #
# Headers, cookies, URL parts, delimiters
# --------------------------------------------------------------------------- #

def _header_pairs(headers: Any) -> list:
    """Normalise a mapping or a sequence of pairs to ordered (name, value) strings."""
    if not headers:
        return []
    items = headers.items() if isinstance(headers, Mapping) else headers
    pairs: list = []
    try:
        for entry in items:
            name, value = entry
            values = value if isinstance(value, (list, tuple)) else [value]
            for one in values:
                if one is not None and len(pairs) < 2000:
                    pairs.append((str(name)[:256], bound(one, _MAX_HEADER_VALUE)))
    except (TypeError, ValueError):
        raise ExtractError("headers must be a mapping or a sequence of (name, value) pairs") from None
    return pairs


def _header_values(pairs: list, name: str) -> list:
    wanted = name.strip().lower()
    return [value.strip() for key, value in pairs if key.strip().lower() == wanted]


_COOKIE_SPLIT_RE = re.compile(r",(?=\s{0,8}[^\s;,=]{1,256}=)")


def _set_cookies(pairs: list) -> list:
    """(name, value) for every Set-Cookie, also when several were folded into one value."""
    cookies: list = []
    for raw in _header_values(pairs, "set-cookie"):
        for line in raw.replace("\r", "\n").split("\n"):
            for piece in _COOKIE_SPLIT_RE.split(line):
                name, sep, value = piece.split(";", 1)[0].partition("=")
                if not sep or not name.strip():
                    continue
                value = value.strip()
                if len(value) >= 2 and value[0] == value[-1] == '"':
                    value = value[1:-1]
                cookies.append((name.strip(), value))
    return cookies


_URL_PARTS = ("scheme", "host", "port", "path", "query", "fragment")


def _url_values(url: str, expression: str) -> list:
    expression = expression.strip()
    if not expression:
        return [url] if url else []
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError:
        raise ExtractError("URL could not be parsed") from None
    if expression in _URL_PARTS:
        value = {
            "scheme": parts.scheme, "host": parts.hostname or "",
            "port": "" if port is None else str(port), "path": parts.path,
            "query": parts.query, "fragment": parts.fragment,
        }[expression]
        return [value] if value else []
    head, _, tail = expression.partition(".")
    if head == "query" and tail:
        return [v for k, v in parse_qsl(parts.query, keep_blank_values=True, max_num_fields=None)
                if k == tail][:MAX_MATCHES]
    if head == "path" and re.fullmatch(r"-?[0-9]{1,4}", tail):
        segments = [unquote(s, errors="replace") for s in parts.path.split("/") if s]
        index = int(tail)
        return [segments[index]] if -len(segments) <= index < len(segments) else []
    raise ExtractError("url expression is '', scheme, host, port, path, query, fragment, query.<name> or path.<n>")


def _delimiters(expression: str) -> tuple:
    """``["left", "right"]`` as JSON, or ``left...right``."""
    if expression.lstrip().startswith("["):
        try:
            pair = json.loads(expression)
        except (ValueError, RecursionError):
            pair = None
        if (isinstance(pair, list) and len(pair) == 2
                and all(isinstance(p, str) for p in pair)):
            return pair[0], pair[1]
    left, sep, right = expression.partition("...")
    if not sep:
        raise ExtractError('body-between needs ["left", "right"] or left...right')
    return left, right


def _between_values(text: str, left: str, right: str, wanted: int) -> list:
    if not left and not right:
        raise ExtractError("body-between needs at least one delimiter")
    values: list = []
    pos = 0
    limit = wanted or MAX_MATCHES
    while len(values) < limit:
        start = text.find(left, pos) if left else pos
        if start < 0:
            break
        start += len(left)
        end = text.find(right, start) if right else len(text)
        if end < 0:
            break
        if end - start > MAX_VALUE_CHARS:
            raise ExtractError(f"value is longer than {MAX_VALUE_CHARS} characters")
        values.append(text[start:end])
        pos = end + len(right)
        if not left or not right:
            break
    return values


# --------------------------------------------------------------------------- #
# Extractors
# --------------------------------------------------------------------------- #

@dataclass(frozen=True)
class Extractor:
    """One named value to pull out of a response.

    ``expression`` by source: a JSONPath or JSON Pointer (``body-json``); a
    regular expression (``body-regex``); a selector (``body-xpath-lite``); a
    header name (``header``); a cookie name read from ``Set-Cookie``
    (``cookie``); nothing (``status``); ``''``, ``host``, ``path``,
    ``query.<name>``, ``path.<n>``... (``url``); ``["left", "right"]`` or
    ``left...right`` (``body-between``); an input name (``html-input``); a meta
    ``name`` / ``property`` / ``http-equiv`` (``html-meta``).

    ``index`` picks among several matches (0 = first, -1 = last).  ``transforms``
    is a chain of ``"name"`` / ``"name:argument"`` entries from ``TRANSFORMS``.
    """

    name: str
    source: str
    expression: str = ""
    index: int = 0
    required: bool = True
    secret: bool = False
    transforms: tuple = ()

    def __post_init__(self):
        chain = self.transforms
        if isinstance(chain, str) or not isinstance(chain, (tuple, list)):
            chain = (chain,) if chain else ()
        object.__setattr__(self, "transforms", tuple(chain))

    @classmethod
    def between(cls, name: str, left: str, right: str, **kwargs) -> "Extractor":
        """A ``body-between`` extractor with unambiguous delimiters."""
        return cls(name, "body-between", json.dumps([left, right], ensure_ascii=False), **kwargs)

    def problems(self) -> list:
        """Static problems with this extractor (empty when it can be evaluated)."""
        found: list = []
        if not _is_name(self.name):
            found.append("name must be 1-64 characters: letters, digits, '_', '.', '-'")
        if self.source not in SOURCES:
            found.append("unknown source")
            return found
        if isinstance(self.index, bool) or not isinstance(self.index, int):
            found.append("index must be an integer")
        if not isinstance(self.expression, str):
            found.append("expression must be text")
            return found
        if len(self.expression) > MAX_EXPRESSION_CHARS:
            found.append(f"expression is longer than {MAX_EXPRESSION_CHARS} characters")
            return found
        try:
            if self.source == "body-json":
                _compile_json_expression(self.expression.strip())
            elif self.source == "body-regex":
                _safe_regex(self.expression)
            elif self.source == "body-xpath-lite":
                _parse_selector(self.expression)
            elif self.source == "body-between":
                if not any(_delimiters(self.expression)):
                    found.append("body-between needs at least one delimiter")
            elif self.source == "url":
                _url_values("https://placeholder.invalid/", self.expression)
            elif self.source in ("header", "cookie", "html-input", "html-meta"):
                if not self.expression.strip():
                    found.append("expression (a name) is required")
        except ExtractError as exc:
            found.append(str(exc))
        if len(self.transforms) > MAX_TRANSFORMS:
            found.append(f"more than {MAX_TRANSFORMS} transforms")
        for spec in self.transforms:
            parsed = _parse_transform(spec)
            if parsed is None:
                found.append(f"unknown or malformed transform {clip(spec, 40)!r}")
            elif parsed[0] == "regex":
                try:
                    _safe_regex(parsed[1])
                except ExtractError as exc:
                    found.append(f"transform regex: {exc}")
        return found

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "source": self.source,
            "expression": self.expression,
            "index": self.index,
            "required": self.required,
            "secret": self.secret,
            "transforms": list(self.transforms),
        }

    @classmethod
    def from_dict(cls, data: Mapping) -> "Extractor":
        if not isinstance(data, Mapping):
            raise ExtractError("an extractor is described by a mapping")
        try:
            return cls(
                name=str(data["name"]),
                source=str(data["source"]),
                expression=str(data.get("expression", "")),
                index=int(data.get("index", 0)),
                required=bool(data.get("required", True)),
                secret=bool(data.get("secret", False)),
                transforms=tuple(str(t) for t in (data.get("transforms") or ())),
            )
        except (KeyError, TypeError, ValueError):
            raise ExtractError("an extractor needs at least 'name' and 'source'") from None


@dataclass
class ExtractionResult:
    """What ``extract`` found. ``errors`` holds one message per extractor name that failed."""

    values: dict = field(default_factory=dict)
    errors: dict = field(default_factory=dict)
    secret_names: tuple = ()
    missing_required: tuple = ()
    notes: tuple = ()

    @property
    def ok(self) -> bool:
        """True when every required extractor produced a value."""
        return not self.missing_required

    def apply_to(self, env: "Environment", scope: str = "collection") -> "Environment":
        """Store the values in ``env`` as literals (never expanded as templates)."""
        for name, value in self.values.items():
            env.set(name, value, scope=scope, literal=True,
                    secret=True if name in self.secret_names else None)
        return env

    def to_dict(self, redact: bool = True) -> dict:
        hidden = set(self.secret_names) if redact else set()
        return {
            "ok": self.ok,
            "values": {k: (_mask(v) if k in hidden else v) for k, v in self.values.items()},
            "errors": dict(self.errors),
            "secret": list(self.secret_names),
            "missing_required": list(self.missing_required),
            "notes": list(self.notes),
        }


class _Response:
    """The captured response, with each parsed view built once."""

    def __init__(self, status: Any, headers: Any, body: Any, url: Any):
        self.status = status
        self.pairs = _header_pairs(headers)
        self.oversize = isinstance(body, (str, bytes, bytearray)) and len(body) > MAX_INPUT_CHARS
        self.body = _text(body)
        self.url = bound(url or "", 65_536)
        self._json: Any = None
        self._html: Any = None
        self._xml: Any = None

    def json(self) -> Any:
        if self._json is None:
            try:
                self._json = ("ok", _load_json(self.body))
            except ExtractError as exc:
                self._json = ("error", str(exc))
        if self._json[0] == "error":
            raise ExtractError(self._json[1])
        return self._json[1]

    def html(self) -> _HtmlDoc:
        if self._html is None:
            try:
                self._html = ("ok", _parse_html(self.body))
            except ExtractError as exc:
                self._html = ("error", str(exc))
        if self._html[0] == "error":
            raise ExtractError(self._html[1])
        return self._html[1]

    def tree(self) -> tuple:
        """(root, case-insensitive names, cut short)."""
        content_type = " ".join(_header_values(self.pairs, "content-type")).lower()
        if not _is_xml(self.body, content_type):
            doc = self.html()
            return doc.builder.root, True, doc.cut
        if self._xml is None:
            try:
                self._xml = ("ok", _xml_tree(self.body))
            except ExtractError as exc:
                self._xml = ("error", str(exc))
        if self._xml[0] == "error":
            raise ExtractError(self._xml[1])
        return self._xml[1].root, False, self._xml[1].truncated


def _pick(values: list, index: int, truncated: bool = False) -> str:
    if not values:
        raise ExtractError("no match")
    if truncated and index < 0:
        raise ExtractError("too many matches for a negative index; narrow the expression")
    if not -len(values) <= index < len(values):
        raise ExtractError(f"index {index} is out of range ({len(values)} matches)")
    return values[index]


def _evaluate(extractor: Extractor, response: _Response, notes: list) -> str:
    source, expression, index = extractor.source, extractor.expression, extractor.index
    wanted = index + 1 if index >= 0 else 0          # matches needed; 0 = all of them
    if source.startswith(("body-", "html-")) and response.oversize:
        notes.append(f"{extractor.name}: body was cut to {MAX_INPUT_CHARS} characters")
    if source == "body-json":
        matches, truncated = _compile_json_expression(expression.strip())(response.json())
        return _json_to_text(_pick(matches, index, truncated))
    if source == "body-regex":
        values, found_notes = _regex_values(expression, response.body, extractor.name, wanted)
        notes.extend(f"{extractor.name}: {note}" for note in found_notes)
        return _pick(values, index, len(values) >= MAX_MATCHES)
    if source == "body-xpath-lite":
        steps, terminal = _parse_selector(expression)
        root, fold, cut = response.tree()
        if cut:
            notes.append(f"{extractor.name}: document was cut at the element limit")
        return _pick(_SelectorRun(fold).run(root, steps, terminal), index)
    if source == "header":
        return _pick(_header_values(response.pairs, expression), index)
    if source == "cookie":
        cookies = _set_cookies(response.pairs)
        wanted_name = expression.strip()
        values = [v for k, v in cookies if k == wanted_name]
        if not values:
            values = [v for k, v in cookies if k.lower() == wanted_name.lower()]
        return _pick(values, index)
    if source == "status":
        if isinstance(response.status, bool) or response.status is None:
            raise ExtractError("no status")
        try:
            return str(int(response.status))
        except (TypeError, ValueError, OverflowError):
            raise ExtractError("status is not a number") from None
    if source == "url":
        return _pick(_url_values(response.url, expression), index)
    if source == "body-between":
        left, right = _delimiters(expression)
        return _pick(_between_values(response.body, left, right, wanted), index)
    wanted_name = expression.strip()
    if response.html().cut:
        notes.append(f"{extractor.name}: document was cut at the element limit")
    if source == "html-input":
        values = [a.get("value", "") for tag, a in response.html().fields
                  if tag == "input" and a.get("name") == wanted_name]
        return _pick(values, index)
    folded = wanted_name.lower()
    values = [
        a.get("content", "") for tag, a in response.html().fields
        if tag == "meta" and folded in (a.get("name", "").lower(), a.get("property", "").lower(),
                                        a.get("http-equiv", "").lower()) and "content" in a
    ]
    return _pick(values, index)


def extract(extractors: Iterable[Extractor], *, status: Any, headers: Any, body: Any,
            url: str = "") -> ExtractionResult:
    """Evaluate ``extractors`` against one captured response.

    Never raises for hostile or malformed response data: each failure becomes an
    entry in ``errors``.  When two extractors share a name the first one that
    yields a value wins, so alternatives can be listed in order.  Error text
    never contains response content.
    """
    try:
        todo = list(extractors or ())[:MAX_EXTRACTORS + 1]
    except TypeError:
        raise ExtractError("extractors must be a sequence of Extractor") from None
    if len(todo) > MAX_EXTRACTORS:
        raise ExtractError(f"more than {MAX_EXTRACTORS} extractors")
    response = _Response(status, headers, body, url)
    values: dict = {}
    errors: dict = {}
    notes: list = []
    secrets: list = []
    required: list = []
    for extractor in todo:
        if not isinstance(extractor, Extractor):
            raise ExtractError("extractors must be a sequence of Extractor")
        name = extractor.name if isinstance(extractor.name, str) else repr(extractor.name)
        name = clip(name, 64)
        if extractor.required and name not in required:
            required.append(name)
        if name in values:
            continue
        problems = extractor.problems()
        if problems:
            errors[name] = problems[0]
            continue
        try:
            value = _evaluate(extractor, response, notes)
            if len(value) > MAX_VALUE_CHARS:
                raise ExtractError(f"value is longer than {MAX_VALUE_CHARS} characters")
            chain = [_parse_transform(spec) for spec in extractor.transforms]
            value = _apply_transforms(value, chain)
        except ExtractError as exc:
            errors[name] = str(exc)
            continue
        values[name] = value
        errors.pop(name, None)
        sensitive_header = (extractor.source == "header"
                            and extractor.expression.strip().lower() in SENSITIVE_HEADERS)
        if (extractor.secret or extractor.source == "cookie" or sensitive_header
                or looks_secret_name(name)) and name not in secrets:
            secrets.append(name)
    return ExtractionResult(
        values=values,
        errors=errors,
        secret_names=tuple(secrets),
        missing_required=tuple(n for n in required if n not in values),
        notes=tuple(dict.fromkeys(notes)),
    )


# --------------------------------------------------------------------------- #
# Environment
# --------------------------------------------------------------------------- #

class Environment:
    """Variables in ordered scopes: ``global`` < ``collection`` < ``request``.

    Values set here are templates by default (``{{other}}`` inside a value is
    expanded when it is used).  Values set with ``literal=True``, which is what
    ``ExtractionResult.apply_to`` does, are never expanded.  ``now`` (epoch
    seconds, ``datetime`` or a callable returning either) and ``seed`` make the
    dynamic variables reproducible; without them the clock and a fresh random
    generator are used.
    """

    def __init__(self, global_: Optional[Mapping] = None, collection: Optional[Mapping] = None,
                 request: Optional[Mapping] = None, *, secrets: Iterable[str] = (),
                 now: Any = None, seed: Optional[int] = None):
        self._scopes: dict = {scope: {} for scope in SCOPES}
        self._literal: set = set()        # (scope, name)
        self._secret: set = set()
        self._public: set = set()         # names the caller explicitly marked not secret
        self._now = now
        self._random = random.Random(seed)
        for scope, values in zip(SCOPES, (global_, collection, request)):
            for name, value in (values or {}).items():
                self.set(name, value, scope=scope)
        for name in secrets:
            self.mark_secret(name)

    def set(self, name: str, value: Any, *, scope: str = "collection",
            secret: Optional[bool] = None, literal: bool = False) -> None:
        """Store ``value``. ``secret=None`` leaves the decision to the name heuristic."""
        _check_name(name)
        if scope not in SCOPES:
            raise VariableError(f"scope must be one of {SCOPES}")
        text = "" if value is None else str(value)
        if len(text) > MAX_VALUE_CHARS:
            raise VariableError(f"value is longer than {MAX_VALUE_CHARS} characters")
        self._scopes[scope][name] = text
        if literal:
            self._literal.add((scope, name))
        else:
            self._literal.discard((scope, name))
        if secret is True:
            self.mark_secret(name)
        elif secret is False:
            self._secret.discard(name)
            self._public.add(name)

    def unset(self, name: str, scope: Optional[str] = None) -> None:
        for one in (SCOPES if scope is None else (scope,)):
            if one not in SCOPES:
                raise VariableError(f"scope must be one of {SCOPES}")
            self._scopes[one].pop(name, None)
            self._literal.discard((one, name))

    def mark_secret(self, name: str) -> None:
        self._secret.add(_check_name(name))
        self._public.discard(name)

    def is_secret(self, name: str) -> bool:
        if name in self._secret:
            return True
        return name not in self._public and looks_secret_name(name)

    def _lookup(self, name: str) -> Optional[tuple]:
        for scope in reversed(SCOPES):
            if name in self._scopes[scope]:
                return self._scopes[scope][name], (scope, name) in self._literal
        return None

    def get(self, name: str, default: Optional[str] = None) -> Optional[str]:
        """The stored value from the innermost scope that has it, not expanded."""
        hit = self._lookup(name)
        return default if hit is None else hit[0]

    def names(self) -> list:
        return sorted({name for values in self._scopes.values() for name in values})

    def __contains__(self, name: object) -> bool:
        return isinstance(name, str) and self._lookup(name) is not None

    def _clock(self) -> datetime:
        now = self._now() if callable(self._now) else self._now
        if now is None:
            return datetime.now(timezone.utc)
        if isinstance(now, datetime):
            return now if now.tzinfo else now.replace(tzinfo=timezone.utc)
        try:
            return datetime.fromtimestamp(float(now), timezone.utc)
        except (TypeError, ValueError, OverflowError, OSError):
            raise TemplateError("now must be epoch seconds or a datetime") from None

    def dynamic(self, name: str) -> Optional[str]:
        """Value of a ``$`` variable, or None for an unknown one."""
        if name in ("$timestamp", "$isoTimestamp"):
            try:
                moment = self._clock().astimezone(timezone.utc)
                if name == "$timestamp":
                    return str(int(moment.timestamp()))
                return moment.strftime("%Y-%m-%dT%H:%M:%S.") + "%03dZ" % (moment.microsecond // 1000)
            except (OverflowError, ValueError, OSError):
                raise TemplateError("now is outside the supported date range") from None
        if name == "$uuid":
            return str(uuid.UUID(int=self._random.getrandbits(128), version=4))
        if name == "$randomInt":
            return str(self._random.randint(0, 1000))
        return None

    def resolve(self, name: str) -> Optional[str]:
        """The value as it would be substituted: dynamic names and nested templates expanded.

        Returns None for an undefined name.  Raises ``TemplateError`` when the
        nesting limit or the output limit is hit.
        """
        state = _RenderState(self)
        value, _ = _resolve_name(name, state, 0)
        if state.errors:
            raise TemplateError(state.errors[0])
        return value

    def to_dict(self, redact: bool = True) -> dict:
        out: dict = {}
        for scope in SCOPES:
            out[scope] = {
                name: (_mask(value) if redact and self.is_secret(name) else value)
                for name, value in sorted(self._scopes[scope].items())
            }
        out["secret"] = sorted(name for name in self.names() if self.is_secret(name))
        return out


# --------------------------------------------------------------------------- #
# Templates
# --------------------------------------------------------------------------- #

@dataclass(frozen=True)
class _Placeholder:
    name: str
    default: Optional[str]
    filters: tuple            # ((name, argument), ...)
    raw: bool
    source: str               # the text as written, braces included
    problem: str = ""


def _parse_placeholder(inner: str, source: str) -> Optional[_Placeholder]:
    segments = inner.split("|")
    name = segments[0].strip()
    if not (_NAME_RE.match(name) or (name[:1] == "$" and _NAME_RE.match(name[1:]))):
        return None                       # not ours: left in the text untouched
    default: Optional[str] = None
    filters: list = []
    raw, problem = False, ""
    for segment in segments[1:]:
        text = segment.strip()
        lowered = text.lower()
        if lowered == "raw":
            raw = True
        elif lowered.startswith("default:"):
            default = text[8:].strip()
        elif len(text) >= 2 and text[0] == text[-1] and text[0] in "'\"":
            default = text[1:-1]
        elif _parse_transform(text) is not None:
            filters.append(_parse_transform(text))
        elif default is None and not filters and not raw:
            default = text
        else:
            problem = f"unknown filter {clip(text, 40)!r} for {name}"
    if len(filters) > MAX_TRANSFORMS:
        problem = f"more than {MAX_TRANSFORMS} filters for {name}"
    return _Placeholder(name, default, tuple(filters), raw, source, problem)


def _parse_template(text: str) -> list:
    """Split into literal strings and ``_Placeholder`` objects, in order."""
    parts: list = []
    literal: list = []
    known: dict = {}                      # templates tend to repeat the same placeholders
    i = 0
    while True:
        j = text.find("{{", i)
        if j < 0:
            literal.append(text[i:])
            break
        if j > 0 and text[j - 1] == "\\" and j - 1 >= i:
            literal.append(text[i:j - 1] + "{{")          # \{{ is a literal {{
            i = j + 2
            continue
        k = text.find("}}", j + 2, j + 2 + MAX_PLACEHOLDER_CHARS)
        spec = None
        if k >= 0:
            inner = text[j + 2:k]
            if inner not in known:
                known[inner] = _parse_placeholder(inner, text[j:k + 2])
            spec = known[inner]
        if spec is None:
            literal.append(text[i:j + 1])
            i = j + 1
            continue
        literal.append(text[i:j])
        parts.append("".join(literal))
        literal = []
        parts.append(spec)
        i = k + 2
    parts.append("".join(literal))
    return [part for part in parts if part != ""]


def template_names(text: Any) -> list:
    """Variable names a template refers to, in order of first use (dynamic names included)."""
    names: list = []
    for part in _parse_template(_text(text)):
        if isinstance(part, _Placeholder) and part.name not in names:
            names.append(part.name)
    return names


class _RenderState:
    def __init__(self, env: Environment):
        self.env = env
        self.used: list = []
        self.unresolved: list = []
        self.errors: list = []
        self.secrets: list = []
        self.budget = MAX_RENDER_CHARS
        self.nested = 0
        self.resolved: dict = {}          # name -> (value, secret) for this render

    def spend(self, amount: int) -> None:
        self.budget -= amount
        if self.budget < 0:
            raise TemplateError(f"rendered output is larger than {MAX_RENDER_CHARS} characters")

    def note(self, bucket: list, item: str) -> None:
        if item not in bucket:
            bucket.append(item)


def _resolve_name(name: str, state: _RenderState, depth: int) -> tuple:
    """Return (value or None, secret)."""
    if name.startswith("$"):
        return state.env.dynamic(name), False
    if name in state.resolved:
        state.spend(len(state.resolved[name][0]))
        return state.resolved[name]
    hit = state.env._lookup(name)
    if hit is None:
        return None, False
    value, literal = hit
    secret = state.env.is_secret(name)
    if literal or "{{" not in value:
        state.spend(len(value))
        state.resolved[name] = (value, secret)
        return value, secret
    if depth >= MAX_TEMPLATE_DEPTH:
        state.note(state.errors, f"nesting limit reached while resolving {name}")
        return None, secret
    before, missing = len(state.errors), len(state.unresolved)
    out: list = []
    for part in _parse_template(value):
        if isinstance(part, str):
            state.spend(len(part))
            out.append(part)
            continue
        state.nested += 1
        if state.nested > _MAX_NESTED_EXPANSIONS:
            raise TemplateError("too many nested variable expansions")
        inner, inner_secret = _evaluate_placeholder(part, state, depth + 1)
        secret = secret or inner_secret
        out.append(part.source if inner is None else inner)
    if len(state.errors) == before and len(state.unresolved) == missing:
        state.resolved[name] = ("".join(out), secret)
    return "".join(out), secret


def _evaluate_placeholder(spec: _Placeholder, state: _RenderState, depth: int) -> tuple:
    """Return (value or None, secret) and record use, misses and errors on ``state``."""
    if spec.problem:
        state.note(state.errors, spec.problem)
        return None, False
    before = len(state.errors)
    value, secret = _resolve_name(spec.name, state, depth)
    if value is None and len(state.errors) > before:
        return None, secret
    if value is None:
        if spec.default is None:
            state.note(state.unresolved, spec.name)
            return None, False
        value = spec.default
    else:
        state.note(state.used, spec.name)
        if secret:
            state.note(state.secrets, spec.name)
    try:
        value = _apply_transforms(value, spec.filters)
    except ExtractError as exc:
        state.note(state.errors, f"{spec.name}: {exc}")
        return None, secret
    return value, secret


def _render_parts(parts: list, state: _RenderState, encode: Callable) -> tuple:
    """Join parts. ``encode(position, spec, value)`` adapts a value to where it lands."""
    text: list = []
    shown: list = []
    position = 0
    for part in parts:
        if isinstance(part, str):
            state.spend(len(part))
            text.append(part)
            shown.append(part)
            continue
        value, secret = _evaluate_placeholder(part, state, 0)
        if value is None:
            text.append(part.source)
            shown.append(part.source)
        else:
            encoded = encode(position, part, value)
            state.spend(len(encoded))
            text.append(encoded)
            shown.append(_mask(value) if secret else encoded)
        position += 1
    return "".join(text), "".join(shown)


def _plain(position: int, spec: _Placeholder, value: str) -> str:
    return value


def _strict_check(state: _RenderState, strict: bool) -> None:
    if not strict:
        return
    if state.unresolved:
        raise TemplateError("unresolved variables: " + ", ".join(state.unresolved))
    if state.errors:
        raise TemplateError(state.errors[0])


def _template_text(value: Any) -> str:
    if isinstance(value, (bytes, bytearray)):
        value = bytes(value).decode("utf-8", "replace")
    text = "" if value is None else str(value)
    if len(text) > MAX_INPUT_CHARS:
        raise TemplateError(f"template is longer than {MAX_INPUT_CHARS} characters")
    return text


@dataclass(frozen=True)
class RenderResult:
    """A rendered template. ``redacted`` is the same text with secret values masked."""

    text: str
    redacted: str = ""
    used: tuple = ()
    unresolved: tuple = ()
    errors: tuple = ()
    secrets: tuple = ()

    @property
    def ok(self) -> bool:
        return not self.unresolved and not self.errors

    def to_dict(self, redact: bool = True) -> dict:
        return {
            "ok": self.ok,
            "text": self.redacted if redact else self.text,
            "used": list(self.used),
            "unresolved": list(self.unresolved),
            "errors": list(self.errors),
            "secrets": list(self.secrets),
        }


def render_template(text: Any, env: Environment, *, strict: bool = False) -> RenderResult:
    """Replace ``{{name}}`` placeholders in ``text`` with values from ``env``.

    Unresolved placeholders stay in the text and are listed in ``unresolved``;
    with ``strict=True`` they raise ``TemplateError`` instead.  No contextual
    encoding is applied here: use ``apply_to_request`` for URLs, headers and
    bodies.
    """
    if not isinstance(env, Environment):
        raise TemplateError("env must be an Environment")
    state = _RenderState(env)
    rendered, shown = _render_parts(_parse_template(_template_text(text)), state, _plain)
    _strict_check(state, strict)
    return RenderResult(rendered, shown, tuple(state.used), tuple(state.unresolved),
                        tuple(state.errors), tuple(state.secrets))


# --------------------------------------------------------------------------- #
# Request rendering
# --------------------------------------------------------------------------- #

_URL_ORIGIN_RE = re.compile(r"(?:[A-Za-z\x00][A-Za-z0-9+.\-\x00]{0,31}:)?//[^/?#]*")
_URL_LEAD_RE = re.compile(r"\x00[^/?#]*")


def _url_regions(parts: list) -> list:
    """Component ("origin", "path", "query", "fragment") each placeholder lands in."""
    skeleton = "".join(part if isinstance(part, str) else "\x00" for part in parts)
    m = _URL_ORIGIN_RE.match(skeleton) or _URL_LEAD_RE.match(skeleton)
    origin_end = m.end() if m else 0
    query_at = skeleton.find("?", origin_end)
    fragment_at = skeleton.find("#", origin_end)
    if fragment_at >= 0 and (query_at < 0 or query_at > fragment_at):
        query_at = -1
    regions: list = []
    offset = 0
    for part in parts:
        if isinstance(part, str):
            offset += len(part)
            continue
        if offset < origin_end:
            regions.append("origin")
        elif 0 <= fragment_at < offset:
            regions.append("fragment")
        elif 0 <= query_at < offset:
            regions.append("query")
        else:
            regions.append("path")
        offset += 1
    return regions


def _render_url(url: str, state: _RenderState) -> tuple:
    if "\x00" in url:
        raise TemplateError("URL contains a NUL character")
    parts = _parse_template(url)
    regions = _url_regions(parts)

    def encode(position: int, spec: _Placeholder, value: str) -> str:
        if _CONTROL_RE.search(value) and (regions[position] == "origin" or spec.raw):
            raise TemplateError(
                f"variable {spec.name} holds a space or control character and cannot be "
                f"placed unencoded in the URL"
            )
        if spec.raw or regions[position] == "origin":
            return value
        return quote(_utf8(value), safe="-._~")

    return _render_parts(parts, state, encode)


def _render_header(name: str, value: str, state: _RenderState) -> tuple:
    def encode(position: int, spec: _Placeholder, substituted: str) -> str:
        if "\r" in substituted or "\n" in substituted or "\x00" in substituted:
            raise HeaderInjectionError(
                f"variable {spec.name} holds CR, LF or NUL; refused for header {clip(name, 60)}"
            )
        return substituted

    return _render_parts(_parse_template(value), state, encode)


def _render_json_body(body: str, state: _RenderState) -> tuple:
    parts = _parse_template(body)
    inside: list = []                     # for each placeholder: is it inside a JSON string?
    in_string = False
    for part in parts:
        if isinstance(part, str):
            for m in _JSON_QUOTE_RE.finditer(part):
                if m.group(0) == '"':
                    in_string = not in_string
        else:
            inside.append(in_string)

    def encode(position: int, spec: _Placeholder, value: str) -> str:
        if spec.raw:
            return value
        if inside[position]:
            return json.dumps(value, ensure_ascii=False)[1:-1]
        if _JSON_SCALAR_RE.match(value):
            return value
        return json.dumps(value, ensure_ascii=False)       # anything else becomes one string

    return _render_parts(parts, state, encode)


def _render_form_body(body: str, state: _RenderState) -> tuple:
    def encode(position: int, spec: _Placeholder, value: str) -> str:
        return value if spec.raw else quote(_utf8(value), safe="-._~")

    return _render_parts(_parse_template(body), state, encode)


def _body_mode(mode: str, headers: Mapping, body: str) -> str:
    if mode != "auto":
        return mode
    content_type = ""
    for name, value in headers.items():
        if str(name).lower() == "content-type":
            content_type = str(value).lower()
    if "json" in content_type:
        return "json"
    if "x-www-form-urlencoded" in content_type:
        return "form"
    if content_type:
        return "raw"
    start = body.lstrip()[:2]
    return "json" if start[:1] in ("{", "[") and start != "{{" else "raw"


@dataclass(frozen=True)
class RequestRender:
    """A rendered request plus what the templates used and missed."""

    request: ImportedRequest
    used: tuple = ()
    unresolved: tuple = ()
    errors: tuple = ()
    secrets: tuple = ()
    body_mode: str = "raw"
    redacted_url: str = ""
    redacted_headers: dict = field(default_factory=dict)
    redacted_body: Optional[str] = None

    @property
    def ok(self) -> bool:
        return not self.unresolved and not self.errors

    def to_dict(self, redact: bool = True) -> dict:
        request = self.request
        return {
            "ok": self.ok,
            "method": request.method,
            "url": self.redacted_url if redact else request.url,
            "headers": dict(self.redacted_headers) if redact else dict(request.headers),
            "body": self.redacted_body if redact else request.body,
            "body_mode": self.body_mode,
            "used": list(self.used),
            "unresolved": list(self.unresolved),
            "errors": list(self.errors),
            "secrets": list(self.secrets),
        }


def render_request(request: ImportedRequest, env: Environment, *, strict: bool = False,
                   body_mode: str = "auto") -> RequestRender:
    """Render URL, header values and body of ``request``; the input is not modified.

    Raises ``HeaderInjectionError`` when a substituted header value holds CR, LF
    or NUL, and ``TemplateError`` for a control character in an unencoded URL
    position, in both modes.  ``strict=True`` also raises for unresolved names.
    """
    if not isinstance(request, ImportedRequest):
        raise TemplateError("request must be an ImportedRequest")
    if not isinstance(env, Environment):
        raise TemplateError("env must be an Environment")
    if body_mode not in BODY_MODES:
        raise TemplateError(f"body_mode must be one of {BODY_MODES}")
    state = _RenderState(env)
    url, shown_url = _render_url(_template_text(request.url), state)
    headers: dict = {}
    shown_headers: dict = {}
    for name, value in (request.headers or {}).items():
        rendered, shown = _render_header(str(name), _template_text(value), state)
        headers[name] = rendered
        shown_headers[name] = "[redacted]" if str(name).lower() in SENSITIVE_HEADERS else shown
    body, shown_body, mode = request.body, request.body, "raw"
    if request.body is not None:
        template = _template_text(request.body)
        mode = _body_mode(body_mode, request.headers or {}, template)
        if mode == "json":
            body, shown_body = _render_json_body(template, state)
        elif mode == "form":
            body, shown_body = _render_form_body(template, state)
        else:
            body, shown_body = _render_parts(_parse_template(template), state, _plain)
    _strict_check(state, strict)
    return RequestRender(
        request=replace(request, url=url, headers=headers, body=body),
        used=tuple(state.used), unresolved=tuple(state.unresolved), errors=tuple(state.errors),
        secrets=tuple(state.secrets), body_mode=mode, redacted_url=shown_url,
        redacted_headers=shown_headers, redacted_body=shown_body,
    )


def apply_to_request(request: ImportedRequest, env: Environment, *, strict: bool = False,
                     body_mode: str = "auto") -> ImportedRequest:
    """``render_request(...).request``: a new ``ImportedRequest`` with variables substituted."""
    return render_request(request, env, strict=strict, body_mode=body_mode).request


# --------------------------------------------------------------------------- #
# Suggestions
# --------------------------------------------------------------------------- #

_CSRF_NAME_RE = re.compile(
    r"csrf|xsrf|authenticity[_-]?token|requestverificationtoken|^_token$|anti[_-]?forgery",
    re.IGNORECASE,
)
_ID_KEY_RE = re.compile(r"(?:^|[a-z0-9]_)(?:id|uuid|guid)$|[a-z0-9](?:Id|ID|Uuid|UUID|Guid)$|^(?:Id|ID)$")
_TOKEN_KEY_RE = re.compile(
    r"^(?:(?:access|id|refresh|auth|session|bearer|api)[_-]?token|token|jwt|"
    r"(?:access|id|refresh|auth|session)Token|api[_-]?key|apiKey)$"
)
_JSON_MEMBER_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,63}\Z")
_LOCATION_ID = (
    "regex:/([0-9]{1,20}|[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}"
    "-[0-9a-fA-F]{12})/?(?:[?#]|$)"
)


def _variable_name(raw: str, taken: set) -> str:
    base = re.sub(r"[^A-Za-z0-9_]+", "_", raw[:48]).strip("_") or "value"
    if not base[0].isalpha() and base[0] != "_":
        base = "v_" + base
    name, n = base, 2
    while name in taken:
        name, n = f"{base}_{n}", n + 1
    taken.add(name)
    return name


def _json_member(prefix: str, key: str) -> str:
    if _JSON_MEMBER_RE.match(key):
        return f"{prefix}.{key}"
    return f"{prefix}[{json.dumps(key)}]"


def suggest_extractors(status: Any, headers: Any, body: Any) -> list:
    """Propose extractors for a response: CSRF fields, ids, bearer tokens, a Location id.

    Suggestions carry names and expressions only, never response values.  They
    are review aids: the researcher decides which ones belong in a chain.
    """
    try:
        pairs = _header_pairs(headers)
    except ExtractError:
        pairs = []
    text = _text(body)
    taken: set = set()
    out: list = []

    def add(raw_name: str, source: str, expression: str, **kwargs) -> None:
        if len(out) < MAX_SUGGESTIONS and len(expression) <= MAX_EXPRESSION_CHARS:
            out.append(Extractor(_variable_name(raw_name, taken), source, expression, **kwargs))

    document: Any = None
    stripped = text.lstrip()
    if stripped[:1] in ("{", "[") or stripped.startswith(_XSSI_PREFIXES):
        try:
            document = _load_json(text)
        except ExtractError:
            document = None
    if isinstance(document, list) and document and isinstance(document[0], dict):
        levels = [("$[0]", document[0])]
    elif isinstance(document, dict):
        levels = [("$", document)]
        levels += [(_json_member("$", key), document[key]) for key in ("data", "result")
                   if isinstance(document.get(key), dict)]
    else:
        levels = []
    if levels:
        for prefix, level in levels:
            for key, value in list(level.items())[:200]:
                if not isinstance(key, str) or len(key) > 64:
                    continue
                scalar = isinstance(value, (str, int)) and not isinstance(value, bool)
                if isinstance(value, str) and value and _TOKEN_KEY_RE.match(key):
                    add(key, "body-json", _json_member(prefix, key), secret=True)
                elif scalar and value != "" and _ID_KEY_RE.search(key):
                    add(key, "body-json", _json_member(prefix, key))
    elif document is None and "<" in text:
        try:
            tags = _parse_html(text).fields
        except ExtractError:
            tags = []
        seen: set = set()
        for tag, attrs in tags:
            if tag == "input":
                name = attrs.get("name", "")
                key = ("input", name)
                if (0 < len(name) <= 128 and key not in seen
                        and attrs.get("type", "").lower() == "hidden" and _CSRF_NAME_RE.search(name)):
                    seen.add(key)
                    add(name, "html-input", name, secret=True)
            else:
                name = attrs.get("name", "") or attrs.get("property", "")
                key = ("meta", name.lower())
                if (0 < len(name) <= 128 and key not in seen and "content" in attrs
                        and _CSRF_NAME_RE.search(name)):
                    seen.add(key)
                    secret = not name.lower().endswith(("param", "header", "name"))
                    add(name, "html-meta", name, secret=secret)
    location = _header_values(pairs, "location")
    if location:
        try:
            _apply_transforms(location[0][:MAX_VALUE_CHARS], [_parse_transform(_LOCATION_ID)])
        except ExtractError:
            pass
        else:
            add("location_id", "header", "Location", transforms=(_LOCATION_ID,))
    return out


# --------------------------------------------------------------------------- #
# Chain planning
# --------------------------------------------------------------------------- #

@dataclass(frozen=True)
class ChainStep:
    """One request template and the extractors run on its response."""

    name: str
    request: ImportedRequest
    extractors: tuple = ()

    def __post_init__(self):
        object.__setattr__(self, "extractors", tuple(self.extractors or ()))


@dataclass
class ChainPlan:
    """Static review of a chain. Nothing was rendered or sent to produce it."""

    steps: list = field(default_factory=list)        # {"index", "name", "uses", "defines"}
    undefined: list = field(default_factory=list)    # {"step", "index", "variable", "where", "hint"}
    unused: list = field(default_factory=list)       # {"step", "index", "variable"}
    invalid: list = field(default_factory=list)      # {"step", "index", "item", "problem"}

    @property
    def ok(self) -> bool:
        """True when no variable is undefined and every extractor is well formed."""
        return not self.undefined and not self.invalid

    def to_dict(self) -> dict:
        return {
            "ok": self.ok,
            "steps": [dict(step) for step in self.steps],
            "undefined": [dict(item) for item in self.undefined],
            "unused": [dict(item) for item in self.unused],
            "invalid": [dict(item) for item in self.invalid],
        }


def _coerce_step(step: Any, index: int) -> ChainStep:
    if isinstance(step, ChainStep):
        coerced = step
    elif isinstance(step, ImportedRequest):
        coerced = ChainStep(step.name, step)
    elif isinstance(step, Mapping):
        coerced = ChainStep(str(step.get("name", "")), step.get("request"),
                            tuple(step.get("extractors") or ()))
    elif isinstance(step, (tuple, list)) and len(step) == 2:
        coerced = ChainStep("", step[0], tuple(step[1] or ()))
    else:
        raise VariableError(f"step {index} is not a ChainStep, a request or (request, extractors)")
    if not isinstance(coerced.request, ImportedRequest):
        raise VariableError(f"step {index} has no ImportedRequest")
    if not all(isinstance(e, Extractor) for e in coerced.extractors):
        raise VariableError(f"step {index} has an extractor that is not an Extractor")
    label = coerced.name or coerced.request.name or f"step {index + 1}"
    return ChainStep(clip(label, 80), coerced.request, coerced.extractors)


def _placeholders(text: Any, where: str, out: list) -> None:
    try:
        parts = _parse_template(_template_text(text))
    except TemplateError:
        return
    out.extend((part, where) for part in parts if isinstance(part, _Placeholder))


def _env_references(name: str, env: Optional[Environment], seen: set, out: list, depth: int = 0) -> None:
    """Names an environment template value refers to, followed to the nesting limit."""
    if env is None or name in seen or depth > MAX_TEMPLATE_DEPTH:
        return
    seen.add(name)
    hit = env._lookup(name)
    if hit is None or hit[1]:
        return
    for part in _parse_template(hit[0]):
        if isinstance(part, _Placeholder):
            out.append(part)
            _env_references(part.name, env, seen, out, depth + 1)


def chain_plan(steps: Iterable, *, env: Optional[Environment] = None) -> ChainPlan:
    """Check request templates and extractors for undefined or unused variables.

    A step may use what ``env`` holds and what earlier steps extract.  A name
    with a default (``{{page|1}}``) is never reported as undefined.  A value an
    extractor defines is *unused* when no later step refers to it before it is
    redefined.  Raises ``VariableError`` for a malformed step list.
    """
    if env is not None and not isinstance(env, Environment):
        raise VariableError("env must be an Environment")
    try:
        raw_steps = list(steps or ())[:MAX_CHAIN_STEPS + 1]
    except TypeError:
        raise VariableError("steps must be a sequence") from None
    if len(raw_steps) > MAX_CHAIN_STEPS:
        raise VariableError(f"more than {MAX_CHAIN_STEPS} steps")
    chain = [_coerce_step(step, i) for i, step in enumerate(raw_steps)]
    plan = ChainPlan()
    first_definition: dict = {}
    for i, step in enumerate(chain):
        for extractor in step.extractors:
            if _is_name(extractor.name):
                first_definition.setdefault(extractor.name, i)
    live: dict = {}                       # name -> [step index, used?] for the latest definition
    for i, step in enumerate(chain):
        found: list = []
        request = step.request
        _placeholders(request.url, "url", found)
        for header, value in (request.headers or {}).items():
            _placeholders(value, f"header:{clip(header, 60)}", found)
        if request.body is not None:
            _placeholders(request.body, "body", found)
        uses: list = []
        reported: set = set()
        seen_env: set = set()
        queue = list(found)
        cursor = 0
        while cursor < len(queue):
            spec, where = queue[cursor]
            cursor += 1
            name = spec.name
            if name not in uses:
                uses.append(name)
            if spec.problem and (name, "problem") not in reported:
                reported.add((name, "problem"))
                plan.invalid.append({"step": step.name, "index": i, "item": f"template:{where}",
                                     "problem": spec.problem})
            if name.startswith("$"):
                defined = name in DYNAMIC_VARIABLES
                hint = "" if defined else "unknown dynamic variable"
            elif name in live:
                live[name][1] = True
                defined, hint = True, ""
            elif env is not None and name in env:
                nested: list = []
                _env_references(name, env, seen_env, nested)
                queue.extend((inner, where) for inner in nested)
                defined, hint = True, ""
            else:
                defined = spec.default is not None
                later = first_definition.get(name)
                hint = "" if later is None else f"defined only by step {later + 1} ({chain[later].name})"
            if not defined and name not in reported:
                reported.add(name)
                plan.undefined.append({"step": step.name, "index": i, "variable": name,
                                       "where": where, "hint": hint})
        defines: list = []
        for extractor in step.extractors:
            label = extractor.name if isinstance(extractor.name, str) else repr(extractor.name)
            for problem in extractor.problems():
                plan.invalid.append({"step": step.name, "index": i,
                                     "item": clip(label, 64), "problem": problem})
            if _is_name(extractor.name) and extractor.name not in defines:
                defines.append(extractor.name)
        for name in defines:
            previous = live.get(name)
            if previous is not None and not previous[1]:
                plan.unused.append({"step": chain[previous[0]].name, "index": previous[0],
                                    "variable": name})
            live[name] = [i, False]
        plan.steps.append({"index": i, "name": step.name, "uses": uses, "defines": defines})
    for name, (index, used) in live.items():
        if not used:
            plan.unused.append({"step": chain[index].name, "index": index, "variable": name})
    plan.unused.sort(key=lambda item: (item["index"], item["variable"]))
    return plan

