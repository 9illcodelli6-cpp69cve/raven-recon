"""Offline GraphQL intelligence: operations found in captured text and schema review.

What this module does, on data RAVEN has already captured:

* :func:`extract_operations` finds GraphQL documents embedded in JavaScript or
  other text (``gql`` tagged templates, ``"query": "..."`` strings, plain string
  literals that start with an operation keyword, persisted-query ``sha256Hash``
  values and ``operationName`` values) and parses each document with a small
  lexer and recursive-descent parser for *executable* GraphQL.
* :func:`parse_introspection` turns a standard introspection result into a
  :class:`GqlSchema`.
* :func:`analyze_schema` produces review signals (priorities, never verdicts).
* :func:`build_query_skeleton` writes a syntactically valid operation skeleton
  for manual use in the Repeater.
* :func:`schema_to_sdl` prints the schema as SDL.

Limits, stated plainly:

* The parser covers executable documents (operations and fragments). Type-system
  SDL is not parsed. Documents compiled to an AST object by a bundler
  (``{kind:"Document",definitions:[...]}``) are not recovered.
* Template interpolations (``${...}``) are blanked before parsing, so a fragment
  that is only interpolated is reported as a spread name, not expanded.
* JSON nested inside a JSON string is handled one level deep only.
* String literals inside operations are redacted when the argument name or the
  value looks credential-like; that is a heuristic, not a guarantee.
* Name-based schema signals are keyword heuristics. They say where to look
  first; a person confirms behaviour by hand before anything is reported.

Everything here is pure: no network, no filesystem, no subprocess.
"""
from __future__ import annotations

import bisect
import json
import re
from dataclasses import dataclass, field, replace
from typing import Any, Iterable

from .base import MAX_INPUT_CHARS, Signal, bound, clip, redact, sort_signals

__all__ = [
    "ANALYZER",
    "GraphqlError",
    "GqlArgument",
    "GqlEnumValue",
    "GqlField",
    "GqlInputValue",
    "GqlOperation",
    "GqlSchema",
    "GqlSchemaField",
    "GqlType",
    "GqlVariable",
    "analyze_schema",
    "build_query_skeleton",
    "extract_operations",
    "parse_introspection",
    "parse_operations",
    "schema_to_sdl",
]

ANALYZER = "graphql_intel"

# --- caps -----------------------------------------------------------------
MAX_DOC_CHARS = 100_000            # one embedded GraphQL document
MAX_TOKENS = 20_000                # tokens per document
MAX_NESTING = 60                   # selection / value / type nesting while parsing
MAX_DEFINITIONS = 500              # operations + fragments per document
MAX_NAME_CHARS = 256
MAX_OPERATIONS = 2_000             # operations returned by extract_operations
MAX_INTERPOLATION_CHARS = 2_000    # one ${...} inside a template literal
MAX_FAILED_CANDIDATES = 20_000     # candidate strings per source that may fail to parse
MAX_INTROSPECTION_CHARS = 16_000_000
MAX_TYPES = 5_000
MAX_FIELDS_PER_TYPE = 2_000
MAX_ARGS_PER_FIELD = 200
MAX_ENUM_VALUES = 5_000
MAX_TOTAL_FIELDS = 100_000
MAX_TOTAL_ARGS = 200_000
MAX_TYPE_WRAPPERS = 16             # NON_NULL / LIST wrappers around a named type
MAX_SIGNALS_PER_KIND = 200
MAX_SKELETON_DEPTH = 6
MAX_SKELETON_FIELDS = 30           # fields per selection set in a skeleton
MAX_SKELETON_NODES = 1_500         # fields in a whole skeleton
MAX_SKELETON_UNION_MEMBERS = 8
MAX_SDL_CHARS = 4_000_000
LARGE_SCHEMA_TYPES = 500
LARGE_SCHEMA_FIELDS = 5_000

_DESCRIPTION_CHARS = 200
_VALUE_CHARS = 200
_HASH_NAME_WINDOW = 512            # how far an operationName may sit from a hash
_MAX_WALK_FRAMES = 300             # recursion guard for depth computation

_REF_GRAPHQL = "https://cheatsheetseries.owasp.org/cheatsheets/GraphQL_Cheat_Sheet.html"
_REF_BOLA = "https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/"

_BUILTIN_SCALARS = frozenset({"Int", "Float", "String", "Boolean", "ID"})
_TYPE_KINDS = frozenset({"SCALAR", "OBJECT", "INTERFACE", "UNION", "ENUM", "INPUT_OBJECT"})
_COMPOSITE_KINDS = frozenset({"OBJECT", "INTERFACE", "UNION"})
_OPERATION_TYPES = ("query", "mutation", "subscription")


class GraphqlError(ValueError):
    """Raised for a malformed GraphQL document or introspection result."""


# --- result types ---------------------------------------------------------
@dataclass(frozen=True)
class GqlVariable:
    """One variable definition of an operation, e.g. ``$id: ID!``."""

    name: str
    type: str
    default: str = ""             # printable, redacted default value ("" when absent)

    def to_dict(self) -> dict:
        return {"name": self.name, "type": self.type, "default": self.default}


@dataclass(frozen=True)
class GqlArgument:
    """One argument passed to a field. ``value`` is printable and redacted."""

    name: str
    kind: str                     # variable | int | float | string | boolean | null | enum | list | object
    value: str

    def to_dict(self) -> dict:
        return {"name": self.name, "kind": self.kind, "value": self.value}


@dataclass(frozen=True)
class GqlField:
    """A top-level field selected by an operation."""

    name: str
    alias: str = ""
    arguments: tuple = ()         # tuple[GqlArgument, ...]
    has_selection: bool = False

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "alias": self.alias,
            "arguments": [a.to_dict() for a in self.arguments],
            "has_selection": self.has_selection,
        }


@dataclass(frozen=True)
class GqlOperation:
    """One operation (or fragment definition, or persisted-query hint) found in text."""

    type: str                     # query | mutation | subscription | fragment | unknown
    name: str = ""
    variables: tuple = ()         # tuple[GqlVariable, ...]
    fields: tuple = ()            # tuple[GqlField, ...] top-level fields
    fragments: tuple = ()         # fragment spread names used, sorted
    max_depth: int = 0            # deepest field nesting (document-local fragments resolved)
    source: str = "document"      # gql-tag | json-query | string | document | persisted-query | operation-name
    offset: int = 0               # character offset of the containing document in the input
    sha256_hash: str = ""         # persisted-query hash when one was observed
    type_condition: str = ""      # fragments only: the ``on Type`` name

    def to_dict(self) -> dict:
        return {
            "type": self.type,
            "name": self.name,
            "variables": [v.to_dict() for v in self.variables],
            "fields": [f.to_dict() for f in self.fields],
            "fragments": list(self.fragments),
            "max_depth": self.max_depth,
            "source": self.source,
            "offset": self.offset,
            "sha256_hash": self.sha256_hash,
            "type_condition": self.type_condition,
        }


@dataclass(frozen=True)
class GqlInputValue:
    """An argument or an input-object field of the schema."""

    name: str
    type: str                     # printable type, e.g. "[ID!]!"
    base_type: str                # named type with wrappers removed
    default_value: str = ""       # normalised, redacted literal ("" when absent or not printable)
    has_default: bool = False
    description: str = ""
    is_deprecated: bool = False
    deprecation_reason: str = ""

    @property
    def required(self) -> bool:
        return self.type.endswith("!") and not self.has_default

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "type": self.type,
            "base_type": self.base_type,
            "default_value": self.default_value,
            "has_default": self.has_default,
            "description": self.description,
            "is_deprecated": self.is_deprecated,
            "deprecation_reason": self.deprecation_reason,
        }


@dataclass(frozen=True)
class GqlSchemaField:
    """A field of an object or interface type."""

    name: str
    type: str
    base_type: str
    args: tuple = ()              # tuple[GqlInputValue, ...]
    description: str = ""
    is_deprecated: bool = False
    deprecation_reason: str = ""

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "type": self.type,
            "base_type": self.base_type,
            "args": [a.to_dict() for a in self.args],
            "description": self.description,
            "is_deprecated": self.is_deprecated,
            "deprecation_reason": self.deprecation_reason,
        }


@dataclass(frozen=True)
class GqlEnumValue:
    name: str
    is_deprecated: bool = False
    deprecation_reason: str = ""

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "is_deprecated": self.is_deprecated,
            "deprecation_reason": self.deprecation_reason,
        }


@dataclass(frozen=True)
class GqlType:
    """A named schema type."""

    kind: str                     # SCALAR | OBJECT | INTERFACE | UNION | ENUM | INPUT_OBJECT
    name: str
    description: str = ""
    fields: tuple = ()            # tuple[GqlSchemaField, ...]
    input_fields: tuple = ()      # tuple[GqlInputValue, ...]
    enum_values: tuple = ()       # tuple[GqlEnumValue, ...]
    interfaces: tuple = ()        # tuple[str, ...]
    possible_types: tuple = ()    # tuple[str, ...]

    def get_field(self, name: str) -> GqlSchemaField | None:
        for item in self.fields:
            if item.name == name:
                return item
        return None

    def to_dict(self) -> dict:
        return {
            "kind": self.kind,
            "name": self.name,
            "description": self.description,
            "fields": [f.to_dict() for f in self.fields],
            "input_fields": [f.to_dict() for f in self.input_fields],
            "enum_values": [v.to_dict() for v in self.enum_values],
            "interfaces": list(self.interfaces),
            "possible_types": list(self.possible_types),
        }


@dataclass(frozen=True)
class GqlSchema:
    """A schema rebuilt from an introspection result. Types are sorted by name."""

    query_type: str = ""
    mutation_type: str = ""
    subscription_type: str = ""
    types: tuple = ()             # tuple[GqlType, ...]
    directives: tuple = ()        # tuple[str, ...] directive names, sorted
    truncated: bool = False       # a size cap was reached while building
    _index: dict = field(default_factory=dict, repr=False, compare=False)

    def __post_init__(self):
        object.__setattr__(self, "_index", {t.name: t for t in self.types})

    def get_type(self, name: str) -> GqlType | None:
        return self._index.get(name)

    @property
    def type_count(self) -> int:
        return len(self.types)

    @property
    def field_count(self) -> int:
        return sum(len(t.fields) + len(t.input_fields) for t in self.types)

    def root_kind(self, type_name: str) -> str:
        """``query`` / ``mutation`` / ``subscription`` for a root type name, else ``""``."""
        if not type_name:
            return ""
        if type_name == self.query_type:
            return "query"
        if type_name == self.mutation_type:
            return "mutation"
        if type_name == self.subscription_type:
            return "subscription"
        return ""

    def to_dict(self) -> dict:
        return {
            "query_type": self.query_type,
            "mutation_type": self.mutation_type,
            "subscription_type": self.subscription_type,
            "types": [t.to_dict() for t in self.types],
            "directives": list(self.directives),
            "truncated": self.truncated,
        }


# --- redaction helpers ----------------------------------------------------
_SENSITIVE_HINT_RE = re.compile(
    r"pass(?:word|wd|phrase|code)?|secret|token|api_?key|auth|cookie|session|credential|otp|ssn|signature|private",
    re.IGNORECASE,
)
_SCRUB_RE = re.compile(
    r"(?P<scheme>(?i:bearer|basic)\s{1,4})(?P<cred>[A-Za-z0-9._~+/=-]{8,512})"
    r"|(?P<jwt>eyJ[A-Za-z0-9_-]{8,512}(?:\.[A-Za-z0-9_-]{4,512}){0,2})"
    r"|(?P<kw>(?i:password|passwd|secret|token|api[_-]?key))(?P<sep>\s{0,3}[=:]\s{0,3})(?P<val>[^\s\"',;]{4,256})"
    r"|(?P<blob>[A-Za-z0-9+/_-]{32,512}={0,2})"
)


def _scrub_match(match: re.Match) -> str:
    if match.group("cred") is not None:
        return match.group("scheme") + redact(match.group("cred"))
    if match.group("val") is not None:
        return match.group("kw") + match.group("sep") + redact(match.group("val"))
    return redact(match.group(0))


def _scrub(text: Any, limit: int = _DESCRIPTION_CHARS) -> str:
    """Clip free text and mask credential-looking substrings inside it."""
    if text is None:
        return ""
    return clip(_SCRUB_RE.sub(_scrub_match, str(text)[:2000]), limit)


def _quote(text: str) -> str:
    """A GraphQL string literal (GraphQL string escapes are JSON compatible)."""
    return json.dumps(clip(text, _VALUE_CHARS), ensure_ascii=False)


def _looks_secret(value: str) -> bool:
    return len(value) >= 20 and not any(c.isspace() for c in value)


# --- lexer ----------------------------------------------------------------
_IGNORED_RE = re.compile(r"[ \t\n\r,\ufeff]+")
_NAME_RE = re.compile(r"[_A-Za-z][_0-9A-Za-z]*")
_NUMBER_RE = re.compile(r"-?(?:0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?")
_STRING_BODY_RE = re.compile(r'(?:[^"\\\n\r]|\\.)*')
_PUNCTUATORS = frozenset("!$&():=@[]{}|")
_VALID_NAME_RE = re.compile(r"[_A-Za-z][_0-9A-Za-z]{0,255}\Z")
_EOF = ("eof", "", -1)

_ESCAPE_RE = re.compile(r"\\(u\{[0-9a-fA-F]{1,6}\}|u[0-9a-fA-F]{4}|x[0-9a-fA-F]{2}|[\s\S])")
_SIMPLE_ESCAPES = {"n": "\n", "r": "\r", "t": "\t", "b": "\b", "f": "\f", "v": "\v", "0": "\0", "\n": ""}


def _unescape_match(match: re.Match) -> str:
    esc = match.group(1)
    if len(esc) > 1:
        digits = esc[2:-1] if esc[1] == "{" else esc[1:]
        code = int(digits, 16)
        return chr(code) if code <= 0x10FFFF else "\ufffd"
    return _SIMPLE_ESCAPES.get(esc, esc)


def _unescape(text: str) -> str:
    """Decode JavaScript / JSON / GraphQL string escapes."""
    if "\\" not in text:
        return text
    return _ESCAPE_RE.sub(_unescape_match, text)


def _lex(text: str) -> list:
    """Tokenise an executable GraphQL document into ``(kind, value, pos)`` tuples."""
    tokens: list = []
    pos, size = 0, len(text)
    while pos < size:
        ch = text[pos]
        if ch in " \t\n\r,\ufeff":
            pos = _IGNORED_RE.match(text, pos).end()
            continue
        if ch == "#":
            end = text.find("\n", pos)
            pos = size if end < 0 else end + 1
            continue
        if ch in _PUNCTUATORS:
            tokens.append(("punct", ch, pos))
            pos += 1
        elif ch == ".":
            if not text.startswith("...", pos):
                raise GraphqlError(f"unexpected '.' at offset {pos}")
            tokens.append(("punct", "...", pos))
            pos += 3
        elif ch == '"':
            if text.startswith('"""', pos):
                end = pos + 3
                while True:
                    end = text.find('"""', end)
                    if end < 0:
                        raise GraphqlError(f"unterminated block string at offset {pos}")
                    if text[end - 1] != "\\":
                        break
                    end += 1
                tokens.append(("string", text[pos + 3:end], pos))
                pos = end + 3
            else:
                end = _STRING_BODY_RE.match(text, pos + 1).end()
                if end >= size or text[end] != '"':
                    raise GraphqlError(f"unterminated string at offset {pos}")
                tokens.append(("string", _unescape(text[pos + 1:end]), pos))
                pos = end + 1
        elif ch == "_" or ("a" <= ch <= "z") or ("A" <= ch <= "Z"):
            end = _NAME_RE.match(text, pos).end()
            if end - pos > MAX_NAME_CHARS:
                raise GraphqlError(f"name too long at offset {pos}")
            tokens.append(("name", text[pos:end], pos))
            pos = end
        elif ch == "-" or ("0" <= ch <= "9"):
            match = _NUMBER_RE.match(text, pos)
            if match is None:
                raise GraphqlError(f"malformed number at offset {pos}")
            kind = "float" if (match.group(1) or match.group(2)) else "int"
            tokens.append((kind, match.group(0), pos))
            pos = match.end()
        else:
            raise GraphqlError(f"unexpected character at offset {pos}")
        if len(tokens) > MAX_TOKENS:
            raise GraphqlError("document has too many tokens")
    return tokens


# --- parser ---------------------------------------------------------------
class _Selection:
    __slots__ = ("kind", "name", "alias", "args", "selections", "has_selection")

    def __init__(self, kind: str, name: str = "", alias: str = "", args: tuple = (),
                 selections: tuple = (), has_selection: bool = False):
        self.kind = kind              # field | spread | inline
        self.name = name              # field name, fragment name or type condition
        self.alias = alias
        self.args = args              # tuple[(name, value), ...]
        self.selections = selections
        self.has_selection = has_selection


class _Definition:
    __slots__ = ("type", "name", "variables", "selections", "type_condition")

    def __init__(self, type_: str, name: str, variables: tuple, selections: tuple,
                 type_condition: str = ""):
        self.type = type_
        self.name = name
        self.variables = variables    # tuple[(name, type_text, default_value | None), ...]
        self.selections = selections
        self.type_condition = type_condition


class _Parser:
    """Recursive-descent parser for executable documents, with a nesting cap."""

    def __init__(self, tokens: list):
        self.tokens = tokens
        self.index = 0
        self.depth = 0

    def peek(self) -> tuple:
        return self.tokens[self.index] if self.index < len(self.tokens) else _EOF

    def advance(self) -> tuple:
        token = self.peek()
        self.index += 1
        return token

    def fail(self, expected: str) -> GraphqlError:
        kind, value, pos = self.peek()
        seen = "end of document" if kind == "eof" else f"{kind} {clip(value, 24)!r} at offset {pos}"
        return GraphqlError(f"expected {expected}, found {seen}")

    def at_punct(self, value: str) -> bool:
        token = self.peek()
        return token[0] == "punct" and token[1] == value

    def expect_punct(self, value: str) -> None:
        if not self.at_punct(value):
            raise self.fail(repr(value))
        self.index += 1

    def expect_name(self) -> str:
        token = self.peek()
        if token[0] != "name":
            raise self.fail("a name")
        self.index += 1
        return token[1]

    def enter(self) -> None:
        self.depth += 1
        if self.depth > MAX_NESTING:
            raise GraphqlError("document is nested too deeply")

    def leave(self) -> None:
        self.depth -= 1

    def parse_document(self) -> list:
        definitions: list = []
        while self.peek()[0] != "eof":
            if len(definitions) >= MAX_DEFINITIONS:
                raise GraphqlError("document has too many definitions")
            token = self.peek()
            if token[0] == "punct" and token[1] == "{":
                definitions.append(_Definition("query", "", (), self.parse_selection_set()))
            elif token[0] == "name" and token[1] in _OPERATION_TYPES:
                definitions.append(self.parse_operation())
            elif token[0] == "name" and token[1] == "fragment":
                definitions.append(self.parse_fragment())
            else:
                raise self.fail("an operation or fragment definition")
        if not definitions:
            raise GraphqlError("document is empty")
        return definitions

    def parse_operation(self) -> _Definition:
        op_type = self.advance()[1]
        name = self.advance()[1] if self.peek()[0] == "name" else ""
        variables = self.parse_variable_definitions() if self.at_punct("(") else ()
        self.parse_directives()
        return _Definition(op_type, name, variables, self.parse_selection_set())

    def parse_fragment(self) -> _Definition:
        self.advance()
        name = self.expect_name()
        if name == "on":
            raise GraphqlError("fragment name must not be 'on'")
        if self.expect_name() != "on":
            raise GraphqlError(f"fragment {clip(name, 40)} is missing its type condition")
        condition = self.expect_name()
        self.parse_directives()
        return _Definition("fragment", name, (), self.parse_selection_set(), condition)

    def parse_variable_definitions(self) -> tuple:
        self.expect_punct("(")
        variables: list = []
        while not self.at_punct(")"):
            self.expect_punct("$")
            name = self.expect_name()
            self.expect_punct(":")
            type_text = self.parse_type()
            default = None
            if self.at_punct("="):
                self.advance()
                default = self.parse_value(const=True)
            self.parse_directives()
            variables.append((name, type_text, default))
        self.advance()
        return tuple(variables)

    def parse_type(self) -> str:
        self.enter()
        if self.at_punct("["):
            self.advance()
            text = "[" + self.parse_type() + "]"
            self.expect_punct("]")
        else:
            text = self.expect_name()
        if self.at_punct("!"):
            self.advance()
            text += "!"
        self.leave()
        return text

    def parse_directives(self) -> None:
        while self.at_punct("@"):
            self.advance()
            self.expect_name()
            if self.at_punct("("):
                self.parse_arguments()

    def parse_arguments(self) -> tuple:
        self.expect_punct("(")
        arguments: list = []
        while not self.at_punct(")"):
            name = self.expect_name()
            self.expect_punct(":")
            arguments.append((name, self.parse_value()))
        self.advance()
        return tuple(arguments)

    def parse_value(self, const: bool = False) -> tuple:
        kind, value, _pos = self.peek()
        if kind == "punct":
            if value == "$":
                if const:
                    raise self.fail("a constant value")
                self.advance()
                return ("variable", self.expect_name())
            if value == "[":
                self.enter()
                self.advance()
                items: list = []
                while not self.at_punct("]"):
                    items.append(self.parse_value(const))
                self.advance()
                self.leave()
                return ("list", tuple(items))
            if value == "{":
                self.enter()
                self.advance()
                pairs: list = []
                while not self.at_punct("}"):
                    key = self.expect_name()
                    self.expect_punct(":")
                    pairs.append((key, self.parse_value(const)))
                self.advance()
                self.leave()
                return ("object", tuple(pairs))
            raise self.fail("a value")
        if kind in ("int", "float", "string"):
            self.advance()
            return (kind, value)
        if kind == "name":
            self.advance()
            if value in ("true", "false"):
                return ("boolean", value)
            if value == "null":
                return ("null", "null")
            return ("enum", value)
        raise self.fail("a value")

    def parse_selection_set(self) -> tuple:
        self.expect_punct("{")
        self.enter()
        selections: list = []
        while not self.at_punct("}"):
            if self.peek()[0] == "eof":
                raise self.fail("'}'")
            selections.append(self.parse_selection())
        self.advance()
        self.leave()
        return tuple(selections)

    def parse_selection(self) -> _Selection:
        if self.at_punct("..."):
            self.advance()
            token = self.peek()
            if token[0] == "name" and token[1] != "on":
                self.advance()
                self.parse_directives()
                return _Selection("spread", token[1])
            condition = ""
            if token[0] == "name":
                self.advance()
                condition = self.expect_name()
            self.parse_directives()
            return _Selection("inline", condition, selections=self.parse_selection_set(),
                              has_selection=True)
        name = self.expect_name()
        alias = ""
        if self.at_punct(":"):
            self.advance()
            alias, name = name, self.expect_name()
        arguments = self.parse_arguments() if self.at_punct("(") else ()
        self.parse_directives()
        if self.at_punct("{"):
            return _Selection("field", name, alias, arguments, self.parse_selection_set(), True)
        return _Selection("field", name, alias, arguments)


def _parse_definitions(text: str) -> list:
    if len(text) > MAX_DOC_CHARS:
        raise GraphqlError("document is too large")
    parser = _Parser(_lex(text))
    return parser.parse_document()


# --- value printing -------------------------------------------------------
class _ValuePrinter:
    """Print a parsed value. ``lossy`` is set when the text no longer equals the input."""

    def __init__(self) -> None:
        self.lossy = False

    def render(self, value: tuple, sensitive: bool) -> str:
        kind = value[0]
        if kind == "variable":
            return "$" + value[1]
        if kind == "string":
            raw = value[1]
            if sensitive or _looks_secret(raw):
                self.lossy = True
                return _quote(redact(raw))
            if len(raw) > 80 or not raw.isprintable():
                self.lossy = True
            return _quote(_scrub(raw, 80))
        if kind in ("int", "float"):
            if sensitive or len(value[1]) > 40:
                self.lossy = True
                return redact(value[1]) if sensitive else clip(value[1], 40)
            return value[1]
        if kind == "list":
            return "[" + ", ".join(self.render(item, sensitive) for item in value[1]) + "]"
        if kind == "object":
            parts = [
                f"{key}: {self.render(item, sensitive or bool(_SENSITIVE_HINT_RE.search(key)))}"
                for key, item in value[1]
            ]
            return "{" + ", ".join(parts) + "}"
        return value[1]               # boolean | null | enum


def _render_value(name: str, value: tuple) -> str:
    printer = _ValuePrinter()
    return clip(printer.render(value, bool(_SENSITIVE_HINT_RE.search(name))), _VALUE_CHARS)


def _normalise_default(name: str, raw: Any) -> str:
    """Re-print an introspection ``defaultValue`` literal, or ``""`` when it is not safe to print."""
    if not isinstance(raw, str) or not raw.strip() or len(raw) > 2000:
        return ""
    try:
        parser = _Parser(_lex(raw))
        value = parser.parse_value(const=True)
        if parser.peek()[0] != "eof":
            return ""
    except GraphqlError:
        return ""
    printer = _ValuePrinter()
    text = printer.render(value, bool(_SENSITIVE_HINT_RE.search(name)))
    if len(text) > _VALUE_CHARS:
        return ""
    return text


# --- operations from parsed definitions -----------------------------------
def _top_fields(selections: Iterable[_Selection], out: list) -> None:
    for sel in selections:
        if sel.kind == "field":
            arguments = tuple(
                GqlArgument(name, value[0], _render_value(name, value)) for name, value in sel.args
            )
            out.append(GqlField(sel.name, sel.alias, arguments, sel.has_selection))
        elif sel.kind == "inline":
            _top_fields(sel.selections, out)


def _spread_names(selections: Iterable[_Selection], out: set) -> None:
    for sel in selections:
        if sel.kind == "spread":
            out.add(sel.name)
        elif sel.selections:
            _spread_names(sel.selections, out)


def _selection_depth(selections: Iterable[_Selection], fragments: dict, memo: dict,
                     active: set, frames: int) -> int:
    if frames > _MAX_WALK_FRAMES:
        return 0
    best = 0
    for sel in selections:
        if sel.kind == "field":
            depth = 1 + _selection_depth(sel.selections, fragments, memo, active, frames + 1)
        elif sel.kind == "inline":
            depth = _selection_depth(sel.selections, fragments, memo, active, frames + 1)
        elif sel.name in memo:
            depth = memo[sel.name]
        elif sel.name in fragments and sel.name not in active:
            active.add(sel.name)
            depth = _selection_depth(fragments[sel.name].selections, fragments, memo, active, frames + 1)
            active.discard(sel.name)
            memo[sel.name] = depth
        else:
            depth = 0                 # unknown fragment or a cycle: contributes nothing
        if depth > best:
            best = depth
    return best


def _operations_from(definitions: list, source: str, offset: int) -> list:
    fragments: dict = {}
    for definition in definitions:
        if definition.type == "fragment":
            fragments.setdefault(definition.name, definition)
    memo: dict = {}
    operations: list = []
    for definition in definitions:
        fields: list = []
        _top_fields(definition.selections, fields)
        spreads: set = set()
        _spread_names(definition.selections, spreads)
        variables = tuple(
            GqlVariable(name, type_text, "" if default is None else _render_value(name, default))
            for name, type_text, default in definition.variables
        )
        operations.append(GqlOperation(
            type=definition.type,
            name=definition.name,
            variables=variables,
            fields=tuple(fields),
            fragments=tuple(sorted(spreads)),
            max_depth=_selection_depth(definition.selections, fragments, memo, set(), 0),
            source=source,
            offset=offset,
            type_condition=definition.type_condition,
        ))
    return operations


def parse_operations(document: Any) -> list[GqlOperation]:
    """Parse one executable GraphQL document into its operations and fragments.

    Raises :class:`GraphqlError` when the text is not a valid executable document
    or exceeds a size or nesting cap.
    """
    text = bound(document, MAX_DOC_CHARS + 1)
    return _operations_from(_parse_definitions(text), "document", 0)


# --- finding documents in text --------------------------------------------
_TAG_RE = re.compile(
    r"(?:(?<![A-Za-z0-9_$])(?:gql|graphql)\s{0,8}(?:\(\s{0,8})?"
    r"|/\*\s{0,4}[Gg]raph[Qq][Ll]\s{0,4}\*/\s{0,8})`"
)
_KEY_QUERY_RE = re.compile(
    r"""(?<![A-Za-z0-9_$.])\\?["']?query\\?["']?\s{0,8}:\s{0,8}(\\?)(["'`])"""
)
_STRING_START_RE = re.compile(
    r"""(["'`])\s{0,64}(?:query|mutation|subscription|fragment)(?![_0-9A-Za-z])"""
)
_HASH_RE = re.compile(
    r"""sha256Hash(?:\\?["']|%22)?\s{0,8}(?::|=|%3[Aa])\s{0,8}(?:\\?["']|%22)([0-9a-fA-F]{64})(?![0-9a-fA-F])"""
)
_OPNAME_RE = re.compile(
    r"""operationName\\?["']?\s{0,8}:\s{0,8}\\?["']([_A-Za-z][_0-9A-Za-z]{0,127})\\?["']"""
    r"""|[?&]operationName=([_A-Za-z][_0-9A-Za-z]{0,127})(?![_0-9A-Za-z])"""
)
_TEMPLATE_CHUNK_RE = re.compile(r"(?:[^`\\$]|\\.|\$(?!\{))*", re.DOTALL)
_DQ_CHUNK_RE = re.compile(r'(?:[^"\\\n]|\\.)*', re.DOTALL)
_SQ_CHUNK_RE = re.compile(r"(?:[^'\\\n]|\\.)*", re.DOTALL)
# Body of a string that is itself inside a JSON string: it ends at an escaped quote (\").
_NESTED_CHUNK_RE = re.compile(r'(?:[^"\\\n]|\\\\\\.|\\[^"])*', re.DOTALL)
_BRACE_RE = re.compile(r"[{}]")
_DOC_START_RE = re.compile(r"\s{0,256}(?:query|mutation|subscription|fragment)(?![_0-9A-Za-z])|\s{0,256}[{#]")


def _scan_template(text: str, start: int) -> tuple:
    """Read a template literal body from ``start``. Returns ``(body | None, end, scanned)``.

    ``${...}`` interpolations are replaced by a space so the rest still parses.
    """
    limit = min(len(text), start + MAX_DOC_CHARS)
    parts: list = []
    pos = start
    while True:
        end = _TEMPLATE_CHUNK_RE.match(text, pos, limit).end()
        parts.append(text[pos:end])
        if end >= limit:
            return None, end, end - start
        if text[end] == "`":
            return "".join(parts), end + 1, end + 1 - start
        if not text.startswith("${", end):
            return None, end, end - start     # dangling backslash at the scan limit
        # "${": skip to the matching brace, within a small bound
        depth = 1
        cursor = end + 2
        stop = min(limit, cursor + MAX_INTERPOLATION_CHARS)
        while depth:
            match = _BRACE_RE.search(text, cursor, stop)
            if match is None:
                return None, stop, stop - start
            depth += 1 if match.group(0) == "{" else -1
            cursor = match.end()
        parts.append(" ")
        pos = cursor


def _scan_quoted(text: str, start: int, quote: str, nested: bool = False) -> tuple:
    """Read a quoted string body from ``start``. Returns ``(body | None, end, scanned)``."""
    if quote == "`":
        return _scan_template(text, start)
    limit = min(len(text), start + MAX_DOC_CHARS)
    if nested:
        end = _NESTED_CHUNK_RE.match(text, start, limit).end()
        if text.startswith('\\"', end) and end + 1 < limit:
            return _unescape(text[start:end]), end + 2, end + 2 - start
        return None, end, end - start
    pattern = _DQ_CHUNK_RE if quote == '"' else _SQ_CHUNK_RE
    end = pattern.match(text, start, limit).end()
    if end < limit and text[end] == quote:
        return text[start:end], end + 1, end + 1 - start
    return None, end, end - start


def _try_document(raw: str, source: str, offset: int) -> list:
    """Parse a candidate string as a document; an unparsable candidate yields nothing."""
    body = _unescape(raw)
    if "{" not in body:
        return []
    try:
        return _operations_from(_parse_definitions(body), source, offset)
    except GraphqlError:
        pass
    if "\\" in body:
        # one more decoding level, for documents captured inside an escaped string
        try:
            return _operations_from(_parse_definitions(_unescape(body)), source, offset)
        except GraphqlError:
            pass
    return []


def _covered(spans: list, starts: list, position: int) -> int:
    """End of the span covering ``position``, or ``-1``."""
    index = bisect.bisect_right(starts, position) - 1
    if index >= 0 and spans[index][1] > position:
        return spans[index][1]
    return -1


def _find_documents(text: str) -> list:
    """Return ``[(offset, source, operations)]`` for every document that parses."""
    found: list = []
    spans: list = []
    budget = max(4 * len(text), 4 * MAX_DOC_CHARS)   # total characters string scanners may read

    def scan(pattern: re.Pattern, source: str, skip_covered: bool) -> None:
        nonlocal budget
        starts = [span[0] for span in spans]
        frozen = list(spans)
        pos = 0
        failures = 0
        while budget > 0 and failures < MAX_FAILED_CANDIDATES:
            match = pattern.search(text, pos)
            if match is None:
                return
            if skip_covered:
                covered_end = _covered(frozen, starts, match.start())
                if covered_end >= 0:
                    pos = max(covered_end, match.start() + 1)
                    continue
            if source == "gql-tag":
                quote, nested, body_start = "`", False, match.end()
            elif source == "json-query":
                quote = match.group(2)
                nested = bool(match.group(1)) and quote == '"'
                body_start = match.end()
            else:
                quote, nested, body_start = match.group(1), False, match.start() + 1
            body, end, scanned = _scan_quoted(text, body_start, quote, nested)
            budget -= scanned + 16
            if body is None:
                failures += 1
                pos = body_start
                continue
            operations = _try_document(body, source, body_start)
            if operations:
                found.append((body_start, source, operations))
                spans.append((match.start(), end))
                pos = end
            else:
                # not GraphQL: for a bare string the closing quote may open the next one
                failures += 1
                pos = end if source != "string" else body_start

    scan(_TAG_RE, "gql-tag", False)
    spans.sort()
    scan(_KEY_QUERY_RE, "json-query", True)
    spans.sort()
    scan(_STRING_START_RE, "string", True)
    found.sort(key=lambda item: item[0])
    return found


def extract_operations(text: Any) -> list[GqlOperation]:
    """Find and parse GraphQL operations embedded in JavaScript or other text.

    Returns operations ordered by where they appear. Candidates that do not parse
    are skipped, so this never raises for hostile input. Entries with source
    ``persisted-query`` or ``operation-name`` are hints that carry no parsed body
    (type ``unknown``).
    """
    text = bound(text, MAX_INPUT_CHARS)
    if not text.strip():
        return []

    operations: list = []
    whole = _DOC_START_RE.match(text)
    if whole is not None and len(text) <= MAX_DOC_CHARS:
        try:
            operations = _operations_from(_parse_definitions(text), "document", 0)
        except GraphqlError:
            operations = []
    if not operations:
        seen_bodies: set = set()
        for _offset, _source, parsed in _find_documents(text):
            key = tuple((op.type, op.name, op.variables, op.fields, op.fragments, op.max_depth)
                        for op in parsed)
            if key in seen_bodies:
                continue
            seen_bodies.add(key)
            operations.extend(parsed)

    names = [(m.start(), m.group(1) or m.group(2)) for m in _OPNAME_RE.finditer(text)]
    name_positions = [position for position, _name in names]
    by_name: dict = {}
    for index, op in enumerate(operations):
        if op.name and op.type != "fragment":
            by_name.setdefault(op.name, index)

    used_names: set = set()
    seen_hashes: set = set()
    for match in _HASH_RE.finditer(text):
        digest = match.group(1).lower()
        if digest in seen_hashes:
            continue
        seen_hashes.add(digest)
        name = ""
        at = bisect.bisect_left(name_positions, match.start())
        best = _HASH_NAME_WINDOW + 1
        for candidate in (at - 1, at):
            if 0 <= candidate < len(names):
                distance = abs(names[candidate][0] - match.start())
                if distance < best:
                    best, name = distance, names[candidate][1]
        if name:
            used_names.add(name)
        if name in by_name and not operations[by_name[name]].sha256_hash:
            operations[by_name[name]] = replace(operations[by_name[name]], sha256_hash=digest)
        else:
            operations.append(GqlOperation(type="unknown", name=name, source="persisted-query",
                                           offset=match.start(), sha256_hash=digest))

    for position, name in names:
        if name in used_names or name in by_name:
            continue
        used_names.add(name)
        operations.append(GqlOperation(type="unknown", name=name, source="operation-name",
                                       offset=position))

    operations.sort(key=lambda op: op.offset)     # stable: document order is kept within a document
    return operations[:MAX_OPERATIONS]


# --- introspection --------------------------------------------------------
def _valid_name(value: Any, what: str) -> str:
    if not isinstance(value, str) or _VALID_NAME_RE.match(value) is None:
        raise GraphqlError(f"{what} has an invalid name: {clip(repr(value), 40)}")
    return value


def _type_ref(ref: Any, what: str) -> tuple:
    """Unwrap NON_NULL / LIST wrappers. Returns ``(printable, base_name)``."""
    wrappers: list = []
    current = ref
    for _ in range(MAX_TYPE_WRAPPERS + 1):
        if not isinstance(current, dict):
            raise GraphqlError(f"{what} has a missing or truncated type reference")
        kind = current.get("kind")
        if kind == "NON_NULL":
            if wrappers and wrappers[-1] == "!":
                raise GraphqlError(f"{what} has a NON_NULL wrapper inside NON_NULL")
            wrappers.append("!")
        elif kind == "LIST":
            wrappers.append("[")
        elif isinstance(kind, str) and kind in _TYPE_KINDS:
            name = _valid_name(current.get("name"), f"{what} type")
            text = name
            for wrapper in reversed(wrappers):
                text = text + "!" if wrapper == "!" else "[" + text + "]"
            return text, name
        else:
            raise GraphqlError(f"{what} has an unknown type kind: {clip(repr(kind), 40)}")
        current = current.get("ofType")
    raise GraphqlError(f"{what} type reference is wrapped too deeply")


def _optional_list(value: Any, what: str) -> list:
    if value is None:
        return []
    if not isinstance(value, list):
        raise GraphqlError(f"{what} must be a list")
    return value


class _Counter:
    def __init__(self) -> None:
        self.fields = 0
        self.args = 0
        self.truncated = False


def _input_values(raw: Any, what: str, counter: _Counter) -> tuple:
    values: list = []
    seen: set = set()
    items = _optional_list(raw, what)
    if len(items) > MAX_ARGS_PER_FIELD:
        counter.truncated = True
    for item in items[:MAX_ARGS_PER_FIELD]:
        if counter.args >= MAX_TOTAL_ARGS:
            counter.truncated = True
            break
        if not isinstance(item, dict):
            raise GraphqlError(f"{what} contains a non-object entry")
        name = _valid_name(item.get("name"), what)
        if name in seen:
            continue
        seen.add(name)
        counter.args += 1
        type_text, base = _type_ref(item.get("type"), f"{what}.{name}")
        raw_default = item.get("defaultValue")
        values.append(GqlInputValue(
            name=name,
            type=type_text,
            base_type=base,
            default_value=_normalise_default(name, raw_default),
            has_default=raw_default is not None,
            description=_scrub(item.get("description")),
            is_deprecated=bool(item.get("isDeprecated")),
            deprecation_reason=_scrub(item.get("deprecationReason")),
        ))
    return tuple(values)


def _schema_fields(raw: Any, type_name: str, counter: _Counter) -> tuple:
    fields: list = []
    seen: set = set()
    items = _optional_list(raw, f"{type_name}.fields")
    if len(items) > MAX_FIELDS_PER_TYPE:
        counter.truncated = True
    for item in items[:MAX_FIELDS_PER_TYPE]:
        if counter.fields >= MAX_TOTAL_FIELDS:
            counter.truncated = True
            break
        if not isinstance(item, dict):
            raise GraphqlError(f"{type_name}.fields contains a non-object entry")
        name = _valid_name(item.get("name"), f"{type_name} field")
        if name in seen:
            continue
        seen.add(name)
        counter.fields += 1
        where = f"{type_name}.{name}"
        type_text, base = _type_ref(item.get("type"), where)
        fields.append(GqlSchemaField(
            name=name,
            type=type_text,
            base_type=base,
            args=_input_values(item.get("args"), f"{where} args", counter),
            description=_scrub(item.get("description")),
            is_deprecated=bool(item.get("isDeprecated")),
            deprecation_reason=_scrub(item.get("deprecationReason")),
        ))
    return tuple(fields)


def _named_refs(raw: Any, what: str) -> tuple:
    names: list = []
    for item in _optional_list(raw, what)[:MAX_FIELDS_PER_TYPE]:
        _text, base = _type_ref(item, what)
        if base not in names:
            names.append(base)
    return tuple(names)


def _root_name(schema: dict, key: str) -> str:
    value = schema.get(key)
    if value is None:
        return ""
    if not isinstance(value, dict):
        raise GraphqlError(f"{key} must be an object or null")
    return _valid_name(value.get("name"), key)


def _locate_schema(obj: Any) -> dict:
    if isinstance(obj, list) and len(obj) == 1:
        obj = obj[0]                  # single-element batched response
    if not isinstance(obj, dict):
        raise GraphqlError("introspection result must be a JSON object")
    container = obj
    if "__schema" not in container and isinstance(obj.get("data"), dict):
        container = obj["data"]
    schema = container.get("__schema")
    if not isinstance(schema, dict):
        suffix = " (the response carries errors)" if obj.get("errors") else ""
        raise GraphqlError("introspection result has no __schema object" + suffix)
    return schema


def parse_introspection(result: Any) -> GqlSchema:
    """Build a :class:`GqlSchema` from an introspection result.

    Accepts a ``dict`` or JSON text/bytes shaped ``{"data": {"__schema": ...}}`` or
    ``{"__schema": ...}``. Anything malformed raises :class:`GraphqlError`. Size
    caps truncate the schema (``truncated`` is set) instead of raising.
    """
    if isinstance(result, (str, bytes, bytearray)):
        if len(result) > MAX_INTROSPECTION_CHARS:
            raise GraphqlError("introspection text is too large")
        try:
            result = json.loads(bound(result, MAX_INTROSPECTION_CHARS))
        except (ValueError, RecursionError):
            raise GraphqlError("introspection text is not valid JSON") from None
    schema = _locate_schema(result)
    raw_types = schema.get("types")
    if not isinstance(raw_types, list):
        raise GraphqlError("__schema.types must be a list")

    counter = _Counter()
    if len(raw_types) > MAX_TYPES:
        counter.truncated = True
    types: dict = {}
    for index, item in enumerate(raw_types[:MAX_TYPES]):
        if not isinstance(item, dict):
            raise GraphqlError(f"__schema.types[{index}] is not an object")
        kind = item.get("kind")
        if not isinstance(kind, str) or kind not in _TYPE_KINDS:
            raise GraphqlError(f"__schema.types[{index}] has an unknown kind: {clip(repr(kind), 40)}")
        name = _valid_name(item.get("name"), f"__schema.types[{index}]")
        if name in types:
            continue
        raw_enum = _optional_list(item.get("enumValues"), f"{name}.enumValues")
        if len(raw_enum) > MAX_ENUM_VALUES:
            counter.truncated = True
        enum_values: list = []
        for entry in raw_enum[:MAX_ENUM_VALUES]:
            if not isinstance(entry, dict):
                raise GraphqlError(f"{name}.enumValues contains a non-object entry")
            enum_values.append(GqlEnumValue(
                name=_valid_name(entry.get("name"), f"{name} enum value"),
                is_deprecated=bool(entry.get("isDeprecated")),
                deprecation_reason=_scrub(entry.get("deprecationReason")),
            ))
        types[name] = GqlType(
            kind=kind,
            name=name,
            description=_scrub(item.get("description")),
            fields=_schema_fields(item.get("fields"), name, counter),
            input_fields=_input_values(item.get("inputFields"), f"{name} inputFields", counter),
            enum_values=tuple(enum_values),
            interfaces=_named_refs(item.get("interfaces"), f"{name}.interfaces"),
            possible_types=_named_refs(item.get("possibleTypes"), f"{name}.possibleTypes"),
        )

    directives: set = set()
    for entry in _optional_list(schema.get("directives"), "__schema.directives")[:MAX_TYPES]:
        if isinstance(entry, dict) and isinstance(entry.get("name"), str) \
                and _VALID_NAME_RE.match(entry["name"]):
            directives.add(entry["name"])

    return GqlSchema(
        query_type=_root_name(schema, "queryType"),
        mutation_type=_root_name(schema, "mutationType"),
        subscription_type=_root_name(schema, "subscriptionType"),
        types=tuple(types[name] for name in sorted(types)),
        directives=tuple(sorted(directives)),
        truncated=counter.truncated,
    )


# --- schema review signals ------------------------------------------------
_WORD_RE = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|[0-9]+")

_MUTATION_WORDS_MEDIUM = frozenset({
    "role", "roles", "permission", "permissions", "password", "passwd", "transfer",
    "grant", "withdraw", "sudo",
})
_MUTATION_WORDS_LOW = frozenset({
    "delete", "destroy", "purge", "token", "tokens", "export", "revoke", "refund",
})
_MUTATION_PREFIXES_MEDIUM = ("admin", "impersonat")
_MUTATION_SUBSTRINGS = ("delete", "admin", "password", "token", "impersonat", "export", "transfer")

_FIELD_WORDS_MEDIUM = frozenset({
    "password", "passwd", "secret", "ssn", "credential", "apikey", "privatekey",
})
_FIELD_WORDS_LOW = frozenset({"token", "internal", "accesskey"})
_FIELD_PAIRS_MEDIUM = frozenset({"apikey", "privatekey", "secretkey"})
_FIELD_PAIRS_LOW = frozenset({"accesskey"})
_FIELD_SUBSTRINGS = ("password", "secret", "apikey", "token")

_DEBUG_WORDS = frozenset({
    "debug", "test", "testing", "mock", "dummy", "sandbox", "staging", "tmp", "temp", "dev",
    "playground", "fixture", "experimental",
})
_ID_WORDS = frozenset({"id", "ids", "uuid", "guid"})


def _words(name: str) -> list:
    """Split ``camelCase`` / ``snake_case`` into lower-case words."""
    return [word.lower() for word in _WORD_RE.findall(name[:MAX_NAME_CHARS])]


def _mutation_keyword(name: str) -> tuple:
    """``(keyword, severity)`` for a mutation name that suggests a sensitive action."""
    words = _words(name)
    for word in words:
        if word in _MUTATION_WORDS_MEDIUM or word.startswith(_MUTATION_PREFIXES_MEDIUM):
            return word, "medium"
    for word in words:
        if word in _MUTATION_WORDS_LOW:
            return word, "low"
    if len(words) == 1:               # all-lowercase names cannot be split into words
        for needle in _MUTATION_SUBSTRINGS:
            if needle in words[0]:
                return needle, "low"
    return "", ""


def _singular(word: str) -> str:
    return word[:-1] if len(word) > 3 and word.endswith("s") else word


def _field_keyword(name: str) -> tuple:
    words = [_singular(word) for word in _words(name)]
    pairs = [words[i] + words[i + 1] for i in range(len(words) - 1)]
    for word in words + pairs:
        if word in _FIELD_WORDS_MEDIUM or word in _FIELD_PAIRS_MEDIUM:
            return word, "medium"
    for word in words + pairs:
        if word in _FIELD_WORDS_LOW or word in _FIELD_PAIRS_LOW:
            return word, "low"
    if len(words) == 1:
        for needle in _FIELD_SUBSTRINGS:
            if needle in words[0]:
                return needle, "low"
    return "", ""


def _is_id_name(name: str) -> bool:
    words = _words(name)
    return bool(words) and words[-1] in _ID_WORDS


def _signature(type_name: str, item: GqlSchemaField) -> str:
    args = ", ".join(f"{arg.name}: {arg.type}" for arg in item.args[:12])
    if len(item.args) > 12:
        args += ", …"
    return f"{type_name}.{item.name}" + (f"({args})" if args else "") + f": {item.type}"


def _id_arguments(schema: GqlSchema, item: GqlSchemaField) -> list:
    """Identifier-like arguments of a field, including one level of input-object fields."""
    found: list = []
    for arg in item.args:
        if _is_id_name(arg.name) or arg.base_type == "ID":
            found.append(arg.name)
            continue
        input_type = schema.get_type(arg.base_type)
        if input_type is not None and input_type.kind == "INPUT_OBJECT":
            for inner in input_type.input_fields:
                if _is_id_name(inner.name) or inner.base_type == "ID":
                    found.append(f"{arg.name}.{inner.name}")
    return found[:20]


def analyze_schema(schema: GqlSchema) -> list[Signal]:
    """Review signals for a schema: where to look first, never a verdict."""
    if not isinstance(schema, GqlSchema):
        raise GraphqlError("analyze_schema expects a GqlSchema")
    signals: list = []
    omitted: dict = {}
    counts: dict = {}

    def emit(kind: str, title: str, severity: str, confidence: float, evidence: str,
             location: str, detail: dict, reference: str = _REF_GRAPHQL) -> None:
        counts[kind] = counts.get(kind, 0) + 1
        if counts[kind] > MAX_SIGNALS_PER_KIND:
            omitted[kind] = omitted.get(kind, 0) + 1
            return
        signals.append(Signal(
            analyzer=ANALYZER, kind=kind, title=title, severity=severity, confidence=confidence,
            evidence=evidence, location=location, detail=detail, references=(reference,),
        ))

    user_types = [t for t in schema.types if not t.name.startswith("__")]
    total_fields = sum(len(t.fields) + len(t.input_fields) for t in user_types)
    mutation_type = schema.get_type(schema.mutation_type) if schema.mutation_type else None

    emit(
        "graphql.introspection-enabled",
        "Introspection enabled: the full schema was returned",
        "info", 0.9,
        f"query={schema.query_type or '-'} mutation={schema.mutation_type or '-'} "
        f"subscription={schema.subscription_type or '-'} types={len(user_types)} fields={total_fields}",
        "__schema",
        {
            "types": len(user_types),
            "fields": total_fields,
            "mutations": len(mutation_type.fields) if mutation_type else 0,
            "directives": list(schema.directives),
        },
    )
    if schema.truncated:
        emit("graphql.schema-truncated", "Schema exceeded a size cap and was truncated for review",
             "info", 0.9, f"types={schema.type_count}", "__schema", {"types": schema.type_count})
    if len(user_types) >= LARGE_SCHEMA_TYPES or total_fields >= LARGE_SCHEMA_FIELDS:
        emit("graphql.large-schema",
             f"Very large schema observed ({len(user_types)} types, {total_fields} fields)",
             "info", 0.8, f"types={len(user_types)} fields={total_fields}", "__schema",
             {"types": len(user_types), "fields": total_fields})

    deprecated_other: list = []
    for gql_type in user_types:
        root = schema.root_kind(gql_type.name)
        if gql_type.kind == "ENUM":
            deprecated_other.extend(
                f"{gql_type.name}.{value.name}" for value in gql_type.enum_values if value.is_deprecated
            )
        deprecated_other.extend(
            f"{gql_type.name}.{value.name}" for value in gql_type.input_fields if value.is_deprecated
        )
        if gql_type.kind not in ("OBJECT", "INTERFACE"):
            continue
        for item in gql_type.fields:
            location = f"{gql_type.name}.{item.name}"
            signature = _signature(gql_type.name, item)
            words = _words(item.name)

            if root == "mutation":
                keyword, severity = _mutation_keyword(item.name)
                if keyword:
                    emit("graphql.sensitive-mutation",
                         f"Mutation name suggests a sensitive action: {item.name}",
                         severity, 0.4, signature, location,
                         {"keyword": keyword, "arguments": [a.name for a in item.args[:20]]})
            elif root != "subscription":
                keyword, severity = _field_keyword(item.name)
                if keyword:
                    emit("graphql.sensitive-field",
                         f"Field with a sensitive name is exposed: {location}",
                         severity, 0.4, signature, location, {"keyword": keyword})

            id_args = _id_arguments(schema, item)
            if id_args:
                returned = schema.get_type(item.base_type)
                if returned is None:      # type not listed in the result
                    composite = item.base_type not in _BUILTIN_SCALARS
                else:
                    composite = returned.kind in _COMPOSITE_KINDS
                if root == "mutation" or composite:
                    emit("graphql.id-argument",
                         f"Identifier argument on {location}: authorisation boundary review candidate",
                         "low", 0.5 if root in ("query", "mutation") else 0.3, signature, location,
                         {"arguments": id_args, "root": root or "nested", "returns": item.base_type},
                         _REF_BOLA)

            if item.is_deprecated:
                emit("graphql.deprecated-field",
                     f"Deprecated field is still exposed: {location}",
                     "low", 0.9, f"{signature} reason: {item.deprecation_reason or '-'}", location,
                     {"reason": item.deprecation_reason})
            deprecated_other.extend(
                f"{location}({arg.name})" for arg in item.args if arg.is_deprecated
            )

            debug_words = sorted(set(words) & _DEBUG_WORDS)
            if debug_words:
                emit("graphql.debug-field",
                     f"Debug or test style field name observed: {location}",
                     "low", 0.4, signature, location, {"keywords": debug_words})

    if deprecated_other:
        emit("graphql.deprecated-other",
             f"Deprecated arguments, input fields or enum values are still exposed ({len(deprecated_other)})",
             "info", 0.9, ", ".join(deprecated_other[:8]), "__schema",
             {"count": len(deprecated_other), "locations": deprecated_other[:50]})
    if omitted:
        signals.append(Signal(
            analyzer=ANALYZER, kind="graphql.signals-capped",
            title="Some signals were omitted because a per-kind cap was reached",
            severity="info", confidence=0.9,
            evidence=", ".join(f"{kind}: {count} omitted" for kind, count in sorted(omitted.items())),
            location="__schema", detail={"omitted": dict(sorted(omitted.items()))},
        ))
    return sort_signals(signals)


# --- query skeleton -------------------------------------------------------
class _SkeletonBuilder:
    def __init__(self, schema: GqlSchema):
        self.schema = schema
        self.nodes = 0

    def selection(self, type_name: str, depth_left: int, path: tuple, indent: int) -> list:
        """Lines of a selection set body for ``type_name`` (never empty)."""
        pad = "  " * indent
        gql_type = self.schema.get_type(type_name)
        if gql_type is None or gql_type.kind not in _COMPOSITE_KINDS or depth_left <= 0:
            return [pad + "__typename"]
        lines: list = []
        if gql_type.kind != "OBJECT":
            lines.append(pad + "__typename")
        path = path + (type_name,)
        for item in gql_type.fields[:MAX_SKELETON_FIELDS]:
            if self.nodes >= MAX_SKELETON_NODES:
                break
            if any(arg.required for arg in item.args):
                continue              # nested fields that need arguments are left to the tester
            target = self.schema.get_type(item.base_type)
            if target is not None and target.kind in _COMPOSITE_KINDS:
                if depth_left <= 1 or item.base_type in path:
                    continue
                self.nodes += 1
                lines.append(pad + item.name + " {")
                lines.extend(self.selection(item.base_type, depth_left - 1, path, indent + 1))
                lines.append(pad + "}")
            else:
                self.nodes += 1
                lines.append(pad + item.name)
        if gql_type.kind == "UNION":
            for member in gql_type.possible_types[:MAX_SKELETON_UNION_MEMBERS]:
                if member in path or self.nodes >= MAX_SKELETON_NODES:
                    continue
                member_type = self.schema.get_type(member)
                if member_type is None or member_type.kind != "OBJECT":
                    continue
                self.nodes += 1
                lines.append(pad + f"... on {member} {{")
                lines.extend(self.selection(member, depth_left, path, indent + 1))
                lines.append(pad + "}")
        return lines or [pad + "__typename"]


def build_query_skeleton(schema: GqlSchema, type_name: str, field_name: str, *,
                         max_depth: int = 2) -> str:
    """Write an operation skeleton for ``type_name.field_name`` with variable placeholders.

    For a root type the result is a ``query`` / ``mutation`` / ``subscription``
    operation. For any other type it is a fragment on that type, with the
    variables it uses listed in a leading comment. ``max_depth`` is the number of
    selection levels below the field (clamped to ``0..MAX_SKELETON_DEPTH``);
    recursion through a type already on the path is skipped.
    """
    if not isinstance(schema, GqlSchema):
        raise GraphqlError("build_query_skeleton expects a GqlSchema")
    if isinstance(max_depth, bool) or not isinstance(max_depth, int):
        raise GraphqlError("max_depth must be an integer")
    max_depth = max(0, min(max_depth, MAX_SKELETON_DEPTH))
    owner = schema.get_type(type_name) if isinstance(type_name, str) else None
    if owner is None or owner.kind not in ("OBJECT", "INTERFACE"):
        raise GraphqlError(f"unknown object type: {clip(repr(type_name), 60)}")
    target = owner.get_field(field_name) if isinstance(field_name, str) else None
    if target is None:
        raise GraphqlError(f"type {owner.name} has no field {clip(repr(field_name), 60)}")

    variables = ", ".join(f"${arg.name}: {arg.type}" for arg in target.args)
    call = target.name
    if target.args:
        call += "(" + ", ".join(f"{arg.name}: ${arg.name}" for arg in target.args) + ")"
    title = target.name[:1].upper() + target.name[1:]

    root = schema.root_kind(owner.name)
    lines: list = []
    if root:
        lines.append(f"{root} {title}" + (f"({variables})" if variables else "") + " {")
    else:
        lines.append(f"# {owner.name} is not a root operation type: fragment skeleton only.")
        if variables:
            lines.append(f"# Variables to declare in the operation: {variables}")
        lines.append(f"fragment {owner.name}{title} on {owner.name} {{")

    returned = schema.get_type(target.base_type)
    if returned is not None and returned.kind in _COMPOSITE_KINDS:
        builder = _SkeletonBuilder(schema)
        lines.append("  " + call + " {")
        lines.extend(builder.selection(target.base_type, max_depth, (owner.name,), 2))
        lines.append("  }")
    else:
        lines.append("  " + call)
    lines.append("}")
    return "\n".join(lines) + "\n"


# --- SDL ------------------------------------------------------------------
def _deprecation(is_deprecated: bool, reason: str) -> str:
    if not is_deprecated:
        return ""
    return f" @deprecated(reason: {_quote(reason)})" if reason else " @deprecated"


def _input_value_sdl(value: GqlInputValue) -> str:
    text = f"{value.name}: {value.type}"
    if value.default_value:
        text += f" = {value.default_value}"
    return text + _deprecation(value.is_deprecated, value.deprecation_reason)


def _description_lines(text: str, pad: str, enabled: bool) -> list:
    return [pad + _quote(text)] if enabled and text else []


def _type_sdl(gql_type: GqlType, descriptions: bool) -> list:
    lines = _description_lines(gql_type.description, "", descriptions)
    name = gql_type.name
    if gql_type.kind == "SCALAR":
        lines.append(f"scalar {name}")
    elif gql_type.kind == "UNION":
        members = " | ".join(gql_type.possible_types)
        lines.append(f"union {name}" + (f" = {members}" if members else ""))
    elif gql_type.kind == "ENUM":
        lines.append(f"enum {name}" + (" {" if gql_type.enum_values else ""))
        for value in gql_type.enum_values:
            lines.append(f"  {value.name}" + _deprecation(value.is_deprecated, value.deprecation_reason))
        if gql_type.enum_values:
            lines.append("}")
    elif gql_type.kind == "INPUT_OBJECT":
        lines.append(f"input {name}" + (" {" if gql_type.input_fields else ""))
        for value in gql_type.input_fields:
            lines.extend(_description_lines(value.description, "  ", descriptions))
            lines.append("  " + _input_value_sdl(value))
        if gql_type.input_fields:
            lines.append("}")
    else:
        keyword = "interface" if gql_type.kind == "INTERFACE" else "type"
        header = f"{keyword} {name}"
        if gql_type.interfaces:
            header += " implements " + " & ".join(gql_type.interfaces)
        lines.append(header + (" {" if gql_type.fields else ""))
        for item in gql_type.fields:
            lines.extend(_description_lines(item.description, "  ", descriptions))
            args = ""
            if item.args:
                args = "(" + ", ".join(_input_value_sdl(arg) for arg in item.args) + ")"
            lines.append(f"  {item.name}{args}: {item.type}"
                         + _deprecation(item.is_deprecated, item.deprecation_reason))
        if gql_type.fields:
            lines.append("}")
    return lines


def schema_to_sdl(schema: GqlSchema, *, include_descriptions: bool = False) -> str:
    """Print the schema as SDL. Built-in scalars and introspection types are left out."""
    if not isinstance(schema, GqlSchema):
        raise GraphqlError("schema_to_sdl expects a GqlSchema")
    blocks: list = []
    roots = (("query", schema.query_type, "Query"), ("mutation", schema.mutation_type, "Mutation"),
             ("subscription", schema.subscription_type, "Subscription"))
    if any(name and name != default for _op, name, default in roots):
        lines = ["schema {"] + [f"  {op}: {name}" for op, name, _default in roots if name] + ["}"]
        blocks.append("\n".join(lines))
    size = sum(len(block) for block in blocks)
    for gql_type in schema.types:
        if gql_type.name.startswith("__"):
            continue
        if gql_type.kind == "SCALAR" and gql_type.name in _BUILTIN_SCALARS:
            continue
        block = "\n".join(_type_sdl(gql_type, include_descriptions))
        size += len(block) + 2
        if size > MAX_SDL_CHARS:
            blocks.append("# output truncated: schema is larger than the SDL size cap")
            break
        blocks.append(block)
    return "\n\n".join(blocks) + "\n" if blocks else ""
