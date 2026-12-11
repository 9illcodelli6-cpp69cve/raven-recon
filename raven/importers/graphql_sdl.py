"""Offline GraphQL SDL importer.

The counterpart of the introspection-JSON reader in
:mod:`raven.analyzers.graphql_intel`: it turns a ``schema.graphql`` file the
researcher already has (a public repository, the program's documentation, a
gateway's published supergraph) into the same :class:`GqlSchema` objects, so
``analyze_schema``, ``build_query_skeleton`` and ``schema_to_sdl`` work on it.

What it does:

* :func:`parse_sdl` / :func:`parse_sdl_document` lex and parse type-system SDL
  per the October 2021 specification with a recursive-descent parser: ``schema``
  definition and extension, scalars, object types (``implements`` with ``&`` and
  the legacy space / comma form), interfaces (also implementing interfaces),
  unions, enums, input objects, directive definitions, string and block-string
  descriptions, default values of every literal kind, list / non-null type
  references, applied directives and every ``extend`` form, merged into the
  base definition.
* :func:`merge_sdl` parses a multi-file schema as one.
* :func:`import_graphql_sdl` returns an :class:`ImportResult`: an inventory in
  ``meta`` and, when an in-scope ``endpoint_url`` is given, one ready-to-edit
  POST request template per root query and mutation field.
* :func:`sdl_summary` summarises any :class:`GqlSchema`.
* :func:`detect_schema_format` / :func:`load_schema` dispatch between SDL text
  and an introspection JSON result.

Limits, stated plainly:

* Nothing is fetched and nothing is sent. ``@link`` and ``@specifiedBy`` URLs
  are recorded as text only. Request templates are data for the Repeater.
* The document is untrusted input. Its size, token count, nesting, the number
  of types / fields / arguments and the number of skipped constructs are capped.
  Moderate overflow truncates the schema (``truncated`` is set); a document that
  keeps overflowing raises :class:`ImportError_`.
* The parser checks syntax, not validity: unknown type references, missing
  interface fields and similar schema errors are reported as warnings at most.
* ``GqlSchema`` has no slot for applied directives, so those live on
  :class:`SdlDocument` and in ``meta``. ``GqlSchema.directives`` holds the names
  of directives that are defined *or* applied in the document.
* A bare ``@deprecated`` keeps an empty reason (the document states none).
* Descriptions, default values and directive arguments are clipped and passed
  through a credential heuristic before they are stored. It is a heuristic.
* The auth-directive inventory is a name heuristic. A field without an auth
  directive is a review priority; a person confirms behaviour by hand.
* Request templates give every argument a typed placeholder, including optional
  ones; subscriptions are inventoried but get no HTTP template.
* For round trips with ``graphql_intel.schema_to_sdl`` the lexer also accepts
  the redaction placeholders that printer can emit in a default-value position.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any, Optional

from ..analyzers import graphql_intel
from ..analyzers.base import clip, redact
from ..analyzers.graphql_intel import (
    GqlEnumValue,
    GqlInputValue,
    GqlSchema,
    GqlSchemaField,
    GqlType,
    GraphqlError,
    build_query_skeleton,
    parse_introspection,
)
from ..scope import canonical_url
from .base import ImportError_, ImportResult, ImportedRequest, MAX_IMPORT_BYTES, in_scope

__all__ = [
    "SOURCE",
    "MAX_SDL_INPUT_CHARS",
    "SdlSyntaxError",
    "SdlDirectiveDefinition",
    "SdlDirectiveUse",
    "SdlDocument",
    "parse_sdl",
    "parse_sdl_document",
    "merge_sdl",
    "sdl_summary",
    "import_graphql_sdl",
    "detect_schema_format",
    "load_schema",
]

SOURCE = "graphql-sdl"

# --- caps -----------------------------------------------------------------
MAX_SDL_INPUT_CHARS = min(8_000_000, MAX_IMPORT_BYTES)   # all documents of one schema together
MAX_DOCUMENTS = 500
MAX_TOKENS = 2_000_000             # per schema (all documents)
MAX_NAME_CHARS = graphql_intel.MAX_NAME_CHARS
MAX_TYPES = graphql_intel.MAX_TYPES
MAX_FIELDS_PER_TYPE = graphql_intel.MAX_FIELDS_PER_TYPE
MAX_ARGS_PER_FIELD = graphql_intel.MAX_ARGS_PER_FIELD
MAX_ENUM_VALUES = graphql_intel.MAX_ENUM_VALUES
MAX_INTERFACES_PER_TYPE = 200
MAX_TOTAL_FIELDS = graphql_intel.MAX_TOTAL_FIELDS
MAX_TOTAL_ARGS = graphql_intel.MAX_TOTAL_ARGS
MAX_TYPE_WRAPPERS = graphql_intel.MAX_TYPE_WRAPPERS
MAX_VALUE_DEPTH = 32               # nested list / object literals
MAX_VALUE_NODES = 2_000            # literals inside one value
MAX_DIRECTIVE_DEFINITIONS = 1_000
MAX_DIRECTIVE_USES = 50_000
MAX_DIRECTIVE_ARGS = 50            # arguments kept per applied directive
MAX_RECOVERIES = 50                # unrecognised top-level constructs skipped per schema
MAX_SKIPPED_TOKENS = 50_000        # tokens of one skipped construct
MAX_DISCARDED = 100_000            # duplicate / over-cap items tolerated before giving up
MAX_WARNINGS = 200
MAX_TOTAL_BODY_CHARS = 8_000_000   # request templates of one import
MAX_PLACEHOLDER_DEPTH = 3          # nested input objects in a variables placeholder
MAX_PLACEHOLDER_FIELDS = 30
MAX_PLACEHOLDER_NODES = 300
MAX_META_ITEMS = 1_000             # entries per inventory list in ``meta``
MAX_DETECT_CHARS = 2_000_000

_DESCRIPTION_CHARS = 200
_VALUE_CHARS = 200

_BUILTIN_SCALARS = frozenset({"Int", "Float", "String", "Boolean", "ID"})
_BUILTIN_DIRECTIVES = frozenset({"deprecated", "specifiedBy", "skip", "include", "oneOf", "defer", "stream"})
_ROOT_DEFAULTS = (("query", "Query"), ("mutation", "Mutation"), ("subscription", "Subscription"))
_DEFINITION_KEYWORDS = frozenset({
    "schema", "scalar", "type", "interface", "union", "enum", "input", "directive", "extend",
})
_EXTENDABLE = frozenset({"schema", "scalar", "type", "interface", "union", "enum", "input"})
_DIRECTIVE_LOCATIONS = frozenset({
    "QUERY", "MUTATION", "SUBSCRIPTION", "FIELD", "FRAGMENT_DEFINITION", "FRAGMENT_SPREAD",
    "INLINE_FRAGMENT", "VARIABLE_DEFINITION", "SCHEMA", "SCALAR", "OBJECT", "FIELD_DEFINITION",
    "ARGUMENT_DEFINITION", "INTERFACE", "UNION", "ENUM", "ENUM_VALUE", "INPUT_OBJECT",
    "INPUT_FIELD_DEFINITION",
})

# Directive names that mark access control, by keyword. Names in _NOT_AUTH never count.
_AUTH_NAME_RE = re.compile(
    r"auth|role|permission|scope|polic|guard|protect|restrict|login|loggedin|admin|owner"
    r"|private|public|allow|deny|access|aws_"
)
_AUTH_EXACT = frozenset({"acl", "rbac", "abac"})
_NOT_AUTH = frozenset({
    "deprecated", "specifiedby", "skip", "include", "oneof", "defer", "stream", "key", "external",
    "provides", "extends", "shareable", "inaccessible", "override", "tag", "link",
    "composedirective", "interfaceobject", "cachecontrol",
})
# Directives that only Apollo Federation subgraph / supergraph schemas use.
_FEDERATION_MARKERS = frozenset({
    "key", "external", "provides", "extends", "shareable", "interfaceObject", "composeDirective",
    "join__type", "join__field", "join__graph", "join__implements",
})
_FEDERATION_DIRECTIVES = _FEDERATION_MARKERS | frozenset({
    "requires", "inaccessible", "override", "tag", "link", "authenticated", "requiresScopes", "policy",
})
_FEDERATION_TYPES = frozenset({"_Any", "_Entity", "_Service", "_FieldSet", "FieldSet", "link__Import"})


class SdlSyntaxError(ImportError_):
    """A syntax error in an SDL document, with its position (1-based line and column)."""

    def __init__(self, message: str, line: int = 0, column: int = 0, document: int = 0):
        super().__init__(message)
        self.line = line
        self.column = column
        self.document = document      # 1-based index in a multi-document schema, else 0


# --- result types ---------------------------------------------------------
@dataclass(frozen=True)
class SdlDirectiveDefinition:
    """One ``directive @name(...) on ...`` definition."""

    name: str
    locations: tuple = ()         # tuple[str, ...] in document order
    repeatable: bool = False
    args: tuple = ()              # tuple[GqlInputValue, ...]
    description: str = ""

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "locations": list(self.locations),
            "repeatable": self.repeatable,
            "args": [a.to_dict() for a in self.args],
            "description": self.description,
        }


@dataclass(frozen=True)
class SdlDirectiveUse:
    """One directive applied in the document. Argument values are printable and redacted."""

    name: str                     # without the leading "@"
    target: str                   # schema | Type | Type.field | Type.field(arg) | Enum.VALUE | @dir(arg)
    location: str                 # SCHEMA | OBJECT | FIELD_DEFINITION | ARGUMENT_DEFINITION | ...
    arguments: tuple = ()         # tuple[(name, printed value), ...]

    @property
    def text(self) -> str:
        if not self.arguments:
            return "@" + self.name
        return "@" + self.name + "(" + ", ".join(f"{k}: {v}" for k, v in self.arguments) + ")"

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "target": self.target,
            "location": self.location,
            "arguments": [{"name": k, "value": v} for k, v in self.arguments],
        }


@dataclass(frozen=True)
class SdlDocument:
    """Everything recovered from one schema: the :class:`GqlSchema` plus what it cannot hold."""

    schema: GqlSchema
    directive_definitions: tuple = ()     # tuple[SdlDirectiveDefinition, ...] sorted by name
    directive_uses: tuple = ()            # tuple[SdlDirectiveUse, ...] in document order
    warnings: tuple = ()                  # tuple[str, ...]
    undefined_types: tuple = ()           # referenced but not defined, sorted
    extension_only_types: tuple = ()      # created from ``extend`` without a base definition
    has_schema_definition: bool = False

    def to_dict(self) -> dict:
        return {
            "schema": self.schema.to_dict(),
            "directive_definitions": [d.to_dict() for d in self.directive_definitions],
            "directive_uses": [u.to_dict() for u in self.directive_uses],
            "warnings": list(self.warnings),
            "undefined_types": list(self.undefined_types),
            "extension_only_types": list(self.extension_only_types),
            "has_schema_definition": self.has_schema_definition,
        }


# --- redaction helpers ----------------------------------------------------
_SENSITIVE_HINT_RE = re.compile(
    r"pass(?:word|wd|phrase|code)?|secret|token|api_?key|auth|cookie|session|credential|otp|ssn|signature|private",
    re.IGNORECASE,
)
# Same shapes graphql_intel masks in free text, plus the password of a URL with userinfo.
_SCRUB_RE = re.compile(
    r"(?P<scheme>(?i:bearer|basic)\s{1,4})(?P<cred>[A-Za-z0-9._~+/=-]{8,512})"
    r"|(?P<jwt>eyJ[A-Za-z0-9_-]{8,512}(?:\.[A-Za-z0-9_-]{4,512}){0,2})"
    r"|(?P<kw>(?i:password|passwd|secret|token|api[_-]?key))(?P<sep>\s{0,3}[=:]\s{0,3})(?P<val>[^\s\"',;]{4,256})"
    r"|(?P<user>://[^/\s:@]{1,64}:)(?P<pw>[^/\s@]{1,128})(?=@)"
    r"|(?P<blob>[A-Za-z0-9+/_-]{32,512}={0,2})"
)
_REDACTED_MARK = "…[redacted"
_REDACTED_FULL_RE = re.compile(r".{0,4}…\[redacted [0-9]{1,9} chars\]\Z", re.DOTALL)


def _mask(value: str) -> str:
    """``redact`` that leaves an already redacted value alone, so round trips are stable."""
    if _REDACTED_FULL_RE.match(value):
        return value
    return redact(value)


def _scrub_match(match: re.Match) -> str:
    if _REDACTED_MARK in match.group(0):
        return match.group(0)
    if match.group("cred") is not None:
        return match.group("scheme") + redact(match.group("cred"))
    if match.group("val") is not None:
        return match.group("kw") + match.group("sep") + redact(match.group("val"))
    if match.group("pw") is not None:
        return match.group("user") + redact(match.group("pw"))
    return redact(match.group(0))


def _scrub(text: str, limit: int = _DESCRIPTION_CHARS) -> str:
    """Clip free text and mask credential-looking substrings inside it."""
    if not text:
        return ""
    return clip(_SCRUB_RE.sub(_scrub_match, text[:2000]), limit)


def _quote(text: str) -> str:
    return json.dumps(clip(text, _VALUE_CHARS), ensure_ascii=False)


def _looks_secret(value: str) -> bool:
    return len(value) >= 20 and not any(c.isspace() for c in value)


def _render(value: tuple, sensitive: bool, strict: bool) -> str:
    """Print a parsed constant value.

    ``strict`` mirrors how graphql_intel prints introspection defaults (any long
    unbroken string is masked). Directive arguments use the looser free-text
    heuristic so URLs and field sets stay readable.
    """
    kind = value[0]
    if kind == "string":
        raw = value[1]
        if sensitive or (strict and _looks_secret(raw)):
            return _quote(_mask(raw))
        return _quote(_scrub(raw, 80))
    if kind in ("int", "float"):
        if sensitive:
            return _mask(value[1])
        return value[1] if len(value[1]) <= 40 else clip(value[1], 40)
    if kind == "list":
        return "[" + ", ".join(_render(item, sensitive, strict) for item in value[1]) + "]"
    if kind == "object":
        return "{" + ", ".join(
            f"{key}: {_render(item, sensitive or bool(_SENSITIVE_HINT_RE.search(key)), strict)}"
            for key, item in value[1]
        ) + "}"
    return value[1]                   # boolean | null | enum | redacted


def _render_default(name: str, value: tuple) -> str:
    text = _render(value, bool(_SENSITIVE_HINT_RE.search(name)), True)
    return text if len(text) <= _VALUE_CHARS else ""


def _render_argument(name: str, value: tuple) -> str:
    return clip(_render(value, bool(_SENSITIVE_HINT_RE.search(name)), False), _VALUE_CHARS)


# --- lexer ----------------------------------------------------------------
_IGNORED_RE = re.compile("[ \t\n\r,\ufeff]*")
# Ignored characters first, then exactly one token (or the end of the text).
_TOKEN_RE = re.compile(
    "[ \t\n\r,\ufeff]*(?:"
    r"(?P<name>[_A-Za-z][_0-9A-Za-z]*)"
    r"|(?P<punct>[!$&():=@\[\]{}|]|\.\.\.)"
    r"|(?P<comment>#[^\n\r]*)"
    r'|(?P<quote>")'
    r"|(?P<redacted>\*{1,8}|[-0-9][-+.0-9eE]{0,3}…\[redacted [0-9]{1,9} chars\])"
    r"|(?P<number>-?(?:0|[1-9][0-9]*)(?P<frac>\.[0-9]+)?(?P<exp>[eE][+-]?[0-9]+)?)"
    r"|(?P<eof>\Z)"
    ")"
)
_STRING_BODY_RE = re.compile(r'(?:[^"\\\n\r]|\\.)*')
_ESCAPE_RE = re.compile(r"\\(u\{[0-9a-fA-F]{1,8}\}|u[0-9a-fA-F]{4}|[\s\S])")
_SIMPLE_ESCAPES = {'"': '"', "\\": "\\", "/": "/", "b": "\b", "f": "\f", "n": "\n", "r": "\r", "t": "\t"}
_SURROGATE_RE = re.compile("[\ud800-\udfff]")
_LINE_BREAK_RE = re.compile(r"\r\n|[\n\r]")
_NUMBER_FOLLOW = frozenset("0123456789._abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ")


def _show_char(ch: str) -> str:
    return repr(ch) if " " <= ch <= "~" else f"U+{ord(ch):04X}"


def _unescape(body: str, base: int, error) -> str:
    """Decode the escapes of a quoted string; an unknown escape is a syntax error."""

    def replace(match: re.Match) -> str:
        esc = match.group(1)
        if len(esc) > 1:
            code = int(esc[2:-1] if esc[1] == "{" else esc[1:], 16)
            if code > 0x10FFFF:
                raise error("Unicode escape is out of range", base + match.start())
            return chr(code)
        ch = _SIMPLE_ESCAPES.get(esc)
        if ch is None:
            raise error("invalid escape sequence in string", base + match.start())
        return ch

    text = _ESCAPE_RE.sub(replace, body)
    if _SURROGATE_RE.search(text):
        # \uD83D\uDE00 style pairs become one character; a lone half becomes U+FFFD
        text = text.encode("utf-16-le", "surrogatepass").decode("utf-16-le", "replace")
    return text


def _block_string_value(raw: str) -> str:
    """The specification's BlockStringValue(): common indentation and blank edge lines removed."""
    lines = _LINE_BREAK_RE.split(raw.replace('\\"""', '"""'))
    common = -1
    for line in lines[1:]:
        indent = len(line) - len(line.lstrip(" \t"))
        if indent < len(line) and (common < 0 or indent < common):
            common = indent
    if common > 0:
        lines[1:] = [line[common:] for line in lines[1:]]
    start, end = 0, len(lines)
    while start < end and not lines[start].strip(" \t"):
        start += 1
    while end > start and not lines[end - 1].strip(" \t"):
        end -= 1
    return "\n".join(lines[start:end])


def _tokens(text: str, state: "_Builder", error):
    """Yield ``(kind, value, pos)`` tokens lazily, then end-of-document tokens forever."""
    pos, size = 0, len(text)
    match = _TOKEN_RE.match
    while True:
        found = match(text, pos)
        if found is None:
            bad = _IGNORED_RE.match(text, pos).end()
            raise error("unexpected character " + _show_char(text[bad]), bad)
        kind = found.lastgroup
        pos = found.end()
        if kind == "comment":
            continue
        if kind == "eof":
            break
        state.tokens += 1
        if state.tokens > MAX_TOKENS:
            raise error("document has too many tokens", pos)
        if kind == "name":
            value = found.group("name")
            if len(value) > MAX_NAME_CHARS:
                raise error(f"name is longer than {MAX_NAME_CHARS} characters", pos - len(value))
            yield ("name", value, pos - len(value))
        elif kind == "punct":
            value = found.group("punct")
            yield ("punct", value, pos - len(value))
        elif kind == "quote":
            start = pos - 1
            if text.startswith('""', pos):
                end = pos + 2
                while True:
                    end = text.find('"""', end)
                    if end < 0:
                        raise error("unterminated block string", start)
                    if text[end - 1] != "\\":
                        break
                    end += 1
                pos = end + 3
                yield ("string", _block_string_value(text[start + 3:end]), start)
            else:
                end = _STRING_BODY_RE.match(text, pos).end()
                if end >= size or text[end] != '"':
                    raise error("unterminated string", start)
                body = text[pos:end]
                if "\\" in body:
                    body = _unescape(body, pos, error)
                pos = end + 1
                yield ("string", body, start)
        elif kind == "number":
            value = found.group("number")
            if pos < size and text[pos] in _NUMBER_FOLLOW:
                raise error("malformed number", pos - len(value))
            is_float = found.group("frac") is not None or found.group("exp") is not None
            yield ("float" if is_float else "int", value, pos - len(value))
        else:
            value = found.group("redacted")
            yield ("redacted", value, pos - len(value))
    eof = ("eof", "", size)
    while True:
        yield eof


# --- parser ---------------------------------------------------------------
class _TypeBuilder:
    __slots__ = ("kind", "name", "description", "fields", "input_fields", "enum_values",
                 "interfaces", "members", "defined", "extended")

    def __init__(self, kind: str, name: str):
        self.kind = kind
        self.name = name
        self.description = ""
        self.fields: dict = {}            # name -> GqlSchemaField
        self.input_fields: dict = {}      # name -> GqlInputValue
        self.enum_values: dict = {}       # name -> GqlEnumValue
        self.interfaces: dict = {}        # ordered set of names
        self.members: dict = {}           # ordered set of names
        self.defined = False
        self.extended = False


class _Builder:
    """State shared by every document of one schema."""

    def __init__(self) -> None:
        self.types: dict = {}             # name -> _TypeBuilder
        self.roots: dict = {}             # operation -> declared root type name
        self.schema_defined = False
        self.directive_definitions: dict = {}
        self.uses: list = []
        self.warnings: list = []
        self.omitted_warnings = 0
        self.truncated = False
        self.tokens = 0
        self.definitions = 0
        self.recoveries = 0
        self.discarded = 0
        self.total_fields = 0
        self.total_args = 0


class _Parser:
    """Recursive-descent parser for one type-system document.

    Only constant values recurse, to a fixed depth; type references and skipped
    constructs are handled with counters, so hostile nesting cannot exhaust the
    interpreter stack.
    """

    def __init__(self, text: str, builder: _Builder, document: int):
        self.text = text
        self.builder = builder
        self.document = document          # 1-based, 0 for a single-document schema
        self.newline = "\n" if "\n" in text else "\r"
        self.seen_pos = 0                 # line cache: positions are mostly asked in order
        self.seen_line = 1
        self.value_nodes = 0              # literals in the value being parsed
        self.stream = _tokens(text, builder, self.error)
        self.kind, self.value, self.pos = "eof", "", 0
        self.advance()

    # -- positions, errors, warnings --
    def locate(self, pos: int) -> tuple:
        pos = max(0, min(pos, len(self.text)))
        if pos >= self.seen_pos:
            line = self.seen_line + self.text.count(self.newline, self.seen_pos, pos)
            self.seen_pos, self.seen_line = pos, line
        else:
            line = 1 + self.text.count(self.newline, 0, pos)
        column = pos - self.text.rfind(self.newline, 0, pos)
        return line, column

    def where(self, pos: int) -> str:
        line, column = self.locate(pos)
        prefix = f"document {self.document}, " if self.document else ""
        return f"{prefix}line {line}, column {column}"

    def error(self, message: str, pos: Optional[int] = None) -> SdlSyntaxError:
        at = self.pos if pos is None else pos
        line, column = self.locate(at)
        return SdlSyntaxError(f"{self.where(at)}: {message}", line, column, self.document)

    def unexpected(self, expected: str) -> SdlSyntaxError:
        if self.kind == "eof":
            found = "end of document"
        elif self.kind == "string":
            found = "a string"
        elif self.kind == "redacted":
            found = "a redacted literal"
        else:
            found = f"{self.kind} {clip(self.value, 40)!r}"
        return self.error(f"expected {expected}, found {found}")

    def warn(self, message: str, pos: int) -> None:
        builder = self.builder
        if len(builder.warnings) >= MAX_WARNINGS:
            builder.omitted_warnings += 1
            return
        builder.warnings.append(f"{self.where(pos)}: {message}")

    def discard(self, pos: int) -> None:
        """Count an item dropped as a duplicate or for a cap; too many end the import."""
        self.builder.discarded += 1
        if self.builder.discarded > MAX_DISCARDED:
            raise self.error(
                "document exceeds the importer's size caps (too many duplicate or over-limit items)", pos)

    # -- token helpers --
    def advance(self) -> None:
        self.kind, self.value, self.pos = next(self.stream)

    def at(self, punct: str) -> bool:
        return self.kind == "punct" and self.value == punct

    def at_name(self, name: str) -> bool:
        return self.kind == "name" and self.value == name

    def expect(self, punct: str) -> None:
        if self.kind != "punct" or self.value != punct:
            raise self.unexpected(repr(punct))
        self.advance()

    def expect_name(self, what: str) -> str:
        if self.kind != "name":
            raise self.unexpected(what)
        value = self.value
        self.advance()
        return value

    def take_description(self) -> str:
        if self.kind != "string":
            return ""
        value = self.value
        self.advance()
        return value

    # -- document --
    def parse_document(self) -> None:
        builder = self.builder
        while self.kind != "eof":
            start = self.pos
            description = self.take_description()
            if self.kind == "eof":
                raise self.error("expected a definition after the description, found end of document")
            keyword = self.value if self.kind == "name" else ""
            extension = False
            if keyword == "extend":
                self.advance()
                if description:
                    self.warn("a description before 'extend' is not allowed and is ignored", start)
                    description = ""
                keyword = self.value if self.kind == "name" and self.value in _EXTENDABLE else ""
                extension = True
                if not keyword and self.kind == "eof":
                    raise self.unexpected("a definition after 'extend'")
            if keyword == "type":
                self.parse_composite("OBJECT", description, extension)
            elif keyword == "input":
                self.parse_input(description, extension)
            elif keyword == "enum":
                self.parse_enum(description, extension)
            elif keyword == "interface":
                self.parse_composite("INTERFACE", description, extension)
            elif keyword == "union":
                self.parse_union(description, extension)
            elif keyword == "scalar":
                self.parse_scalar(description, extension)
            elif keyword == "schema":
                self.parse_schema(extension)
            elif keyword == "directive" and not extension:
                self.parse_directive_definition(description)
            else:
                self.recover(start)
                continue
            builder.definitions += 1

    def recover(self, start: int) -> None:
        """Skip an unrecognised top-level construct up to the next definition keyword."""
        builder = self.builder
        builder.recoveries += 1
        if builder.recoveries > MAX_RECOVERIES:
            raise self.error("too many unrecognised constructs: this does not look like GraphQL SDL")
        if self.kind == "name":
            label = f"'{clip(self.value, 40)}'"
        elif self.kind == "punct":
            label = f"'{self.value}'"
        else:
            label = "a " + self.kind
        depth, skipped = 0, 0
        while self.kind != "eof":
            if self.kind == "punct":
                if self.value in ("{", "[", "("):
                    depth += 1
                elif self.value in ("}", "]", ")"):
                    depth -= 1
                    if depth < 0:
                        raise self.error(f"unexpected '{self.value}'")
            elif depth == 0 and skipped and (
                    self.kind == "string"
                    or (self.kind == "name" and self.value in _DEFINITION_KEYWORDS)):
                break
            skipped += 1
            if skipped > MAX_SKIPPED_TOKENS:
                raise self.error("an unrecognised construct is too large to skip", start)
            self.advance()
        if depth:
            raise self.error("unbalanced brackets in an unrecognised construct", start)
        self.warn(f"skipped an unrecognised construct starting with {label}", start)

    # -- schema definition --
    def parse_schema(self, extension: bool) -> None:
        builder = self.builder
        start = self.pos
        self.advance()
        self.parse_directives("schema", "SCHEMA")
        if not extension:
            if builder.schema_defined:
                self.warn("more than one schema definition; root operations are merged", start)
            builder.schema_defined = True
            if not self.at("{"):
                raise self.unexpected("'{'")
        if not self.at("{"):
            return
        self.advance()
        while not self.at("}"):
            at = self.pos
            operation = self.expect_name("an operation type")
            self.expect(":")
            name = self.expect_name("a type name")
            if operation not in ("query", "mutation", "subscription"):
                self.warn(f"unknown root operation type '{clip(operation, 40)}' skipped", at)
            elif operation in builder.roots and builder.roots[operation] != name:
                self.warn(f"root operation '{operation}' is declared more than once; the first is kept", at)
            else:
                builder.roots[operation] = name
        self.advance()

    # -- named types --
    def open_type(self, kind: str, name: str, description: str, extension: bool, pos: int) -> _TypeBuilder:
        """The builder that receives this definition (a detached one when it must be dropped)."""
        builder = self.builder
        if kind == "SCALAR" and name in _BUILTIN_SCALARS:
            return _TypeBuilder(kind, name)
        target = builder.types.get(name)
        if target is None:
            if len(builder.types) >= MAX_TYPES:
                builder.truncated = True
                self.discard(pos)
                return _TypeBuilder(kind, name)
            target = builder.types[name] = _TypeBuilder(kind, name)
        elif target.kind != kind:
            self.warn(f"{name} is already defined as {target.kind}; this {kind} definition is skipped", pos)
            self.discard(pos)
            return _TypeBuilder(kind, name)
        elif not extension and target.defined:
            self.warn(f"duplicate definition of {name} merged into the earlier one", pos)
            self.discard(pos)
        if extension:
            target.extended = True
        else:
            target.defined = True
            if description and not target.description:
                target.description = _scrub(description)
        return target

    def parse_scalar(self, description: str, extension: bool) -> None:
        self.advance()
        pos = self.pos
        name = self.expect_name("a scalar name")
        self.open_type("SCALAR", name, description, extension, pos)
        self.parse_directives(name, "SCALAR")

    def parse_implements(self, target: _TypeBuilder) -> None:
        self.advance()
        if self.at("&"):
            self.advance()
        while True:
            pos = self.pos
            name = self.expect_name("an interface name")
            if name in target.interfaces:
                self.discard(pos)
            elif len(target.interfaces) < MAX_INTERFACES_PER_TYPE:
                target.interfaces[name] = None
            else:
                self.builder.truncated = True
                self.discard(pos)
            if self.at("&"):
                self.advance()
            elif self.kind != "name" or self.value in _DEFINITION_KEYWORDS:
                # legacy "implements A B": a definition keyword starts the next definition
                return

    def parse_composite(self, kind: str, description: str, extension: bool) -> None:
        builder = self.builder
        self.advance()
        pos = self.pos
        name = self.expect_name("a type name")
        target = self.open_type(kind, name, description, extension, pos)
        if self.at_name("implements"):
            self.parse_implements(target)
        self.parse_directives(name, kind)
        if not self.at("{"):
            return
        brace = self.pos
        self.advance()
        fields = target.fields
        if self.at("}"):
            self.warn(f"{name} has an empty field list", brace)
        while not self.at("}"):
            field_description = self.take_description()
            at = self.pos
            field_name = self.expect_name("a field name")
            where = f"{name}.{field_name}"
            args = self.parse_arguments_definition(where) if self.at("(") else ()
            self.expect(":")
            type_text, base = self.parse_type()
            deprecated, reason = self.parse_directives(where, "FIELD_DEFINITION")
            if field_name in fields:
                self.warn(f"duplicate field {where} ignored", at)
                self.discard(at)
            elif len(fields) >= MAX_FIELDS_PER_TYPE or builder.total_fields >= MAX_TOTAL_FIELDS:
                builder.truncated = True
                self.discard(at)
            else:
                builder.total_fields += 1
                fields[field_name] = GqlSchemaField(
                    name=field_name, type=type_text, base_type=base, args=args,
                    description=_scrub(field_description), is_deprecated=deprecated,
                    deprecation_reason=_scrub(reason))
        self.advance()

    def parse_union(self, description: str, extension: bool) -> None:
        self.advance()
        pos = self.pos
        name = self.expect_name("a union name")
        target = self.open_type("UNION", name, description, extension, pos)
        self.parse_directives(name, "UNION")
        if not self.at("="):
            return
        self.advance()
        if self.at("|"):
            self.advance()
        while True:
            at = self.pos
            member = self.expect_name("a union member type")
            if member in target.members:
                self.discard(at)
            elif len(target.members) < MAX_FIELDS_PER_TYPE:
                target.members[member] = None
            else:
                self.builder.truncated = True
                self.discard(at)
            if not self.at("|"):
                return
            self.advance()

    def parse_enum(self, description: str, extension: bool) -> None:
        self.advance()
        pos = self.pos
        name = self.expect_name("an enum name")
        target = self.open_type("ENUM", name, description, extension, pos)
        self.parse_directives(name, "ENUM")
        if not self.at("{"):
            return
        brace = self.pos
        self.advance()
        values = target.enum_values
        if self.at("}"):
            self.warn(f"{name} has an empty value list", brace)
        while not self.at("}"):
            self.take_description()
            at = self.pos
            value = self.expect_name("an enum value")
            if value in ("true", "false", "null"):
                raise self.error(f"'{value}' cannot be used as an enum value", at)
            deprecated, reason = self.parse_directives(f"{name}.{value}", "ENUM_VALUE")
            if value in values:
                self.warn(f"duplicate enum value {name}.{value} ignored", at)
                self.discard(at)
            elif len(values) >= MAX_ENUM_VALUES:
                self.builder.truncated = True
                self.discard(at)
            else:
                values[value] = GqlEnumValue(value, deprecated, _scrub(reason))
        self.advance()

    def parse_input(self, description: str, extension: bool) -> None:
        builder = self.builder
        self.advance()
        pos = self.pos
        name = self.expect_name("an input type name")
        target = self.open_type("INPUT_OBJECT", name, description, extension, pos)
        self.parse_directives(name, "INPUT_OBJECT")
        if not self.at("{"):
            return
        brace = self.pos
        self.advance()
        fields = target.input_fields
        if self.at("}"):
            self.warn(f"{name} has an empty field list", brace)
        while not self.at("}"):
            at = self.pos
            value = self.parse_input_value(name, "INPUT_FIELD_DEFINITION")
            if value.name in fields:
                self.warn(f"duplicate input field {name}.{value.name} ignored", at)
                self.discard(at)
            elif len(fields) >= MAX_FIELDS_PER_TYPE or builder.total_fields >= MAX_TOTAL_FIELDS:
                builder.truncated = True
                self.discard(at)
            else:
                builder.total_fields += 1
                fields[value.name] = value
        self.advance()

    # -- directive definitions --
    def parse_directive_definition(self, description: str) -> None:
        builder = self.builder
        start = self.pos
        self.advance()
        self.expect("@")
        name = self.expect_name("a directive name")
        args = self.parse_arguments_definition("@" + name) if self.at("(") else ()
        repeatable = False
        if self.at_name("repeatable"):
            repeatable = True
            self.advance()
        if not self.at_name("on"):
            raise self.unexpected("'on'")
        self.advance()
        if self.at("|"):
            self.advance()
        locations: list = []
        while True:
            at = self.pos
            location = self.expect_name("a directive location")
            if location not in _DIRECTIVE_LOCATIONS:
                self.warn(f"unknown directive location '{clip(location, 40)}' skipped", at)
            elif location not in locations:
                locations.append(location)
            if not self.at("|"):
                break
            self.advance()
        if name in builder.directive_definitions:
            self.warn(f"duplicate definition of directive @{name} ignored", start)
            self.discard(start)
        elif len(builder.directive_definitions) >= MAX_DIRECTIVE_DEFINITIONS:
            builder.truncated = True
            self.discard(start)
        else:
            builder.directive_definitions[name] = SdlDirectiveDefinition(
                name=name, locations=tuple(locations), repeatable=repeatable, args=args,
                description=_scrub(description))

    # -- shared pieces --
    def parse_arguments_definition(self, owner: str) -> tuple:
        builder = self.builder
        paren = self.pos
        self.advance()
        if self.at(")"):
            self.warn(f"{owner} has an empty argument list", paren)
        arguments: dict = {}
        while not self.at(")"):
            at = self.pos
            value = self.parse_input_value(owner, "ARGUMENT_DEFINITION")
            if value.name in arguments:
                self.warn(f"duplicate argument {owner}({value.name}) ignored", at)
                self.discard(at)
            elif len(arguments) >= MAX_ARGS_PER_FIELD or builder.total_args >= MAX_TOTAL_ARGS:
                builder.truncated = True
                self.discard(at)
            else:
                builder.total_args += 1
                arguments[value.name] = value
        self.advance()
        return tuple(arguments.values())

    def parse_input_value(self, owner: str, location: str) -> GqlInputValue:
        description = self.take_description()
        name = self.expect_name("an argument name" if location == "ARGUMENT_DEFINITION"
                                else "an input field name")
        self.expect(":")
        type_text, base = self.parse_type()
        default, has_default = "", False
        if self.at("="):
            self.advance()
            has_default = True
            default = _render_default(name, self.parse_value())
        target = f"{owner}({name})" if location == "ARGUMENT_DEFINITION" else f"{owner}.{name}"
        deprecated, reason = self.parse_directives(target, location)
        return GqlInputValue(
            name=name, type=type_text, base_type=base, default_value=default,
            has_default=has_default, description=_scrub(description), is_deprecated=deprecated,
            deprecation_reason=_scrub(reason))

    def parse_type(self) -> tuple:
        """A type reference as ``(printable, base name)``; wrappers are counted, not recursed."""
        start = self.pos
        lists = 0
        while self.at("["):
            lists += 1
            if lists > MAX_TYPE_WRAPPERS:
                raise self.error("type reference is wrapped too deeply", start)
            self.advance()
        name = self.expect_name("a type name")
        text = name
        wrappers = lists
        if self.at("!"):
            self.advance()
            text += "!"
            wrappers += 1
        for _ in range(lists):
            self.expect("]")
            text = "[" + text + "]"
            if self.at("!"):
                self.advance()
                text += "!"
                wrappers += 1
        if wrappers > MAX_TYPE_WRAPPERS:
            raise self.error("type reference is wrapped too deeply", start)
        return text, name

    def parse_directives(self, target: str, location: str) -> tuple:
        """Applied directives. Returns ``(is_deprecated, reason)`` from ``@deprecated``."""
        deprecated, reason = False, ""
        while self.kind == "punct" and self.value == "@":
            builder = self.builder
            at = self.pos
            self.advance()
            name = self.expect_name("a directive name")
            arguments: list = []
            if self.at("("):
                self.advance()
                while not self.at(")"):
                    key = self.expect_name("an argument name")
                    self.expect(":")
                    value = self.parse_value()
                    if name == "deprecated" and key == "reason" and value[0] == "string":
                        reason = value[1]
                    if len(arguments) < MAX_DIRECTIVE_ARGS:
                        arguments.append((key, _render_argument(key, value)))
                self.advance()
            if name == "deprecated":
                deprecated = True
            if len(builder.uses) >= MAX_DIRECTIVE_USES:
                builder.truncated = True
                self.discard(at)
            else:
                builder.uses.append(SdlDirectiveUse(name, target, location, tuple(arguments)))
        return deprecated, reason

    def parse_value(self) -> tuple:
        self.value_nodes = 0
        return self.parse_value_at(0)

    def parse_value_at(self, depth: int) -> tuple:
        kind, value = self.kind, self.value
        self.value_nodes += 1
        if self.value_nodes > MAX_VALUE_NODES:
            raise self.error("constant value is too large")
        if kind == "punct":
            if value == "[" or value == "{":
                if depth >= MAX_VALUE_DEPTH:
                    raise self.error("constant value is nested too deeply")
                self.advance()
                items: list = []
                if value == "[":
                    while not self.at("]"):
                        items.append(self.parse_value_at(depth + 1))
                    self.advance()
                    return ("list", tuple(items))
                while not self.at("}"):
                    key = self.expect_name("an object field name")
                    self.expect(":")
                    items.append((key, self.parse_value_at(depth + 1)))
                self.advance()
                return ("object", tuple(items))
            if value == "$":
                raise self.error("variables are not allowed in a constant value")
            raise self.unexpected("a value")
        if kind == "name":
            self.advance()
            if value == "true" or value == "false":
                return ("boolean", value)
            if value == "null":
                return ("null", "null")
            return ("enum", value)
        if kind == "eof":
            raise self.unexpected("a value")
        self.advance()
        return (kind, value)          # int | float | string | redacted


# --- building the schema --------------------------------------------------
def _coerce_text(text: Any) -> str:
    if isinstance(text, (bytes, bytearray)):
        if len(text) > MAX_SDL_INPUT_CHARS * 4:
            raise ImportError_("SDL document is too large")
        text = bytes(text).decode("utf-8", "replace")
    if not isinstance(text, str):
        raise ImportError_("SDL input must be text")
    if len(text) > MAX_SDL_INPUT_CHARS:
        raise ImportError_(f"SDL document is larger than {MAX_SDL_INPUT_CHARS} characters")
    return text


def _name_list(names: list, limit: int = 12) -> str:
    shown = ", ".join(names[:limit])
    return shown + (f" and {len(names) - limit} more" if len(names) > limit else "")


def _finish(builder: _Builder) -> SdlDocument:
    types = builder.types
    names = sorted(types)
    implementers: dict = {}
    for name in names:
        if types[name].kind == "OBJECT":
            for interface in types[name].interfaces:
                implementers.setdefault(interface, []).append(name)

    built: list = []
    referenced: set = set()
    for name in names:
        item = types[name]
        if item.kind == "UNION":
            possible = tuple(item.members)
        elif item.kind == "INTERFACE":
            possible = tuple(implementers.get(name, ()))
        else:
            possible = ()
        gql_type = GqlType(
            kind=item.kind, name=name, description=item.description,
            fields=tuple(item.fields.values()), input_fields=tuple(item.input_fields.values()),
            enum_values=tuple(item.enum_values.values()), interfaces=tuple(item.interfaces),
            possible_types=possible)
        built.append(gql_type)
        referenced.update(item.interfaces)
        referenced.update(item.members)
        for entry in gql_type.fields:
            referenced.add(entry.base_type)
            for arg in entry.args:
                referenced.add(arg.base_type)
        for value in gql_type.input_fields:
            referenced.add(value.base_type)
    for definition in builder.directive_definitions.values():
        for arg in definition.args:
            referenced.add(arg.base_type)

    roots: dict = {}
    if not builder.schema_defined:
        for operation, default in _ROOT_DEFAULTS:
            if default in types and types[default].kind == "OBJECT":
                roots[operation] = default
    roots.update(builder.roots)
    referenced.update(roots.values())

    warnings = list(builder.warnings)

    def note(message: str) -> None:
        if len(warnings) < MAX_WARNINGS + 8:      # summary notes always fit
            warnings.append(message)

    for operation, _default in _ROOT_DEFAULTS:
        name = roots.get(operation, "")
        if name and name in types and types[name].kind != "OBJECT":
            note(f"root {operation} type {name} is not an object type")
    undefined = sorted(n for n in referenced if n not in types and n not in _BUILTIN_SCALARS)
    if undefined:
        note(f"{len(undefined)} referenced type(s) are not defined in the document: "
             + _name_list(undefined))
    extension_only = [n for n in names if types[n].extended and not types[n].defined]
    if extension_only:
        note(f"{len(extension_only)} type(s) are extended without a base definition and were "
             "treated as definitions: " + _name_list(extension_only))
    if builder.truncated:
        note("a size cap was reached: the schema is truncated")
    if builder.omitted_warnings:
        note(f"{builder.omitted_warnings} more warning(s) omitted")

    directive_names = set(builder.directive_definitions)
    directive_names.update(use.name for use in builder.uses)
    schema = GqlSchema(
        query_type=roots.get("query", ""),
        mutation_type=roots.get("mutation", ""),
        subscription_type=roots.get("subscription", ""),
        types=tuple(built),
        directives=tuple(sorted(directive_names)),
        truncated=builder.truncated,
    )
    return SdlDocument(
        schema=schema,
        directive_definitions=tuple(
            builder.directive_definitions[n] for n in sorted(builder.directive_definitions)),
        directive_uses=tuple(builder.uses),
        warnings=tuple(warnings),
        undefined_types=tuple(undefined),
        extension_only_types=tuple(extension_only),
        has_schema_definition=builder.schema_defined,
    )


def _parse_documents(documents: Any) -> SdlDocument:
    if isinstance(documents, (str, bytes, bytearray)):
        documents = [documents]
        numbered = False
    elif isinstance(documents, (list, tuple)):
        numbered = len(documents) != 1
    else:
        raise ImportError_("SDL input must be text or a list of texts")
    if not documents:
        raise ImportError_("no SDL documents were given")
    if len(documents) > MAX_DOCUMENTS:
        raise ImportError_(f"more than {MAX_DOCUMENTS} SDL documents")
    texts = [_coerce_text(document) for document in documents]
    if sum(len(text) for text in texts) > MAX_SDL_INPUT_CHARS:
        raise ImportError_(f"SDL documents are larger than {MAX_SDL_INPUT_CHARS} characters together")

    builder = _Builder()
    for index, text in enumerate(texts, 1):
        _Parser(text, builder, index if numbered else 0).parse_document()
    if not builder.definitions:
        if builder.recoveries:
            raise ImportError_(
                "no GraphQL type-system definitions found "
                f"({builder.recoveries} unrecognised construct(s) skipped)")
        raise ImportError_("SDL document is empty")
    return _finish(builder)


def parse_sdl_document(text: Any) -> SdlDocument:
    """Parse SDL text (or a list of SDL texts forming one schema) with everything recovered.

    Raises :class:`ImportError_` for input that is not text, is empty or exceeds a
    cap, and its subclass :class:`SdlSyntaxError` (``line`` / ``column`` set) for a
    syntax error. Unrecognised top-level constructs, such as executable
    operations, are skipped with a warning.
    """
    return _parse_documents(text)


def parse_sdl(text: Any) -> GqlSchema:
    """Parse SDL text into a :class:`GqlSchema`.

    Root operation types come from the ``schema`` definition, or from the default
    names ``Query`` / ``Mutation`` / ``Subscription`` when there is none. Errors
    are those of :func:`parse_sdl_document`.
    """
    return _parse_documents(text).schema


def merge_sdl(documents: list) -> GqlSchema:
    """Parse several SDL documents (a multi-file schema) as one schema.

    Definitions and extensions may be spread over the files in any order.
    Positions in errors and warnings name the document by its 1-based index.
    """
    if isinstance(documents, (str, bytes, bytearray)):
        documents = [documents]
    return _parse_documents(documents).schema


# --- summaries ------------------------------------------------------------
def _is_auth_directive(name: str, federation: bool) -> bool:
    lower = name.lower()
    if lower in _NOT_AUTH:
        return False
    if lower == "requires":
        return not federation          # Federation's @requires(fields:) is not access control
    return lower in _AUTH_EXACT or bool(_AUTH_NAME_RE.search(lower[:64]))


def _field_summary(item: GqlSchemaField) -> dict:
    return {
        "name": item.name,
        "type": item.type,
        "args": [{"name": a.name, "type": a.type, "required": a.required} for a in item.args],
        "deprecated": item.is_deprecated,
    }


def _root_types(schema: GqlSchema) -> list:
    out: list = []
    for operation, name in (("query", schema.query_type), ("mutation", schema.mutation_type),
                            ("subscription", schema.subscription_type)):
        gql_type = schema.get_type(name) if name else None
        if gql_type is not None and gql_type.kind == "OBJECT":
            out.append((operation, gql_type))
    return out


def sdl_summary(schema: GqlSchema) -> dict:
    """Counts, root fields, custom scalars, directive names and federation hints of a schema.

    Works on any :class:`GqlSchema` (from SDL or from introspection). Built-in
    scalars and introspection (``__``) types are left out. Raises ``TypeError``
    for anything else.
    """
    if not isinstance(schema, GqlSchema):
        raise TypeError("sdl_summary expects a GqlSchema")
    user_types = [t for t in schema.types
                  if not t.name.startswith("__") and not (t.kind == "SCALAR" and t.name in _BUILTIN_SCALARS)]
    by_kind: dict = {}
    deprecated = arguments = fields = input_fields = enum_values = 0
    for gql_type in user_types:
        by_kind[gql_type.kind] = by_kind.get(gql_type.kind, 0) + 1
        fields += len(gql_type.fields)
        input_fields += len(gql_type.input_fields)
        enum_values += len(gql_type.enum_values)
        deprecated += sum(1 for v in gql_type.enum_values if v.is_deprecated)
        deprecated += sum(1 for v in gql_type.input_fields if v.is_deprecated)
        for item in gql_type.fields:
            arguments += len(item.args)
            deprecated += int(item.is_deprecated) + sum(1 for a in item.args if a.is_deprecated)

    roots = dict(_root_types(schema))
    root_fields = {
        operation: [_field_summary(item) for item in roots[operation].fields] if operation in roots else []
        for operation, _default in _ROOT_DEFAULTS
    }
    query_fields = {item["name"] for item in root_fields["query"]}
    type_names = {t.name for t in user_types}
    federation_directives = sorted(d for d in schema.directives if d in _FEDERATION_DIRECTIVES)
    federation = {
        "detected": bool(
            "_entities" in query_fields or "_service" in query_fields
            or type_names & {"_Any", "_Entity", "_Service"}
            or any(d in _FEDERATION_MARKERS for d in schema.directives)),
        "entities_field": "_entities" in query_fields,
        "service_field": "_service" in query_fields,
        "types": sorted(type_names & _FEDERATION_TYPES),
        "directives": federation_directives,
    }
    return {
        "counts": {
            "types": len(user_types),
            "objects": by_kind.get("OBJECT", 0),
            "interfaces": by_kind.get("INTERFACE", 0),
            "unions": by_kind.get("UNION", 0),
            "enums": by_kind.get("ENUM", 0),
            "input_objects": by_kind.get("INPUT_OBJECT", 0),
            "scalars": by_kind.get("SCALAR", 0),
            "fields": fields,
            "input_fields": input_fields,
            "arguments": arguments,
            "enum_values": enum_values,
            "deprecated": deprecated,
            "queries": len(root_fields["query"]),
            "mutations": len(root_fields["mutation"]),
            "subscriptions": len(root_fields["subscription"]),
            "directives": len(schema.directives),
        },
        "root_types": {
            "query": schema.query_type,
            "mutation": schema.mutation_type,
            "subscription": schema.subscription_type,
        },
        "root_fields": root_fields,
        "custom_scalars": [t.name for t in user_types if t.kind == "SCALAR"],
        "directive_names": list(schema.directives),
        "auth_directive_names": [
            d for d in schema.directives if _is_auth_directive(d, federation["detected"])],
        "federation": federation,
        "truncated": schema.truncated,
    }


def _string_argument(use: SdlDirectiveUse, name: str) -> str:
    """The value of a string argument of an applied directive (already redacted), else ``""``."""
    for key, printed in use.arguments:
        if key == name and printed.startswith('"'):
            try:
                value = json.loads(printed)
            except ValueError:
                return ""
            return value if isinstance(value, str) else ""
    return ""


def _capped(items: list) -> list:
    return items[:MAX_META_ITEMS]


def _document_meta(document: SdlDocument) -> dict:
    """The inventory placed in ``ImportResult.meta``."""
    schema = document.schema
    meta = sdl_summary(schema)
    uses = document.directive_uses
    defined = {d.name for d in document.directive_definitions}

    applied: dict = {}
    for use in uses:
        entry = applied.setdefault(use.name, {"name": use.name, "count": 0, "locations": set()})
        entry["count"] += 1
        entry["locations"].add(use.location)
    meta["directive_inventory"] = {
        "defined": [d.to_dict() for d in document.directive_definitions],
        "applied": [
            {"name": name, "count": applied[name]["count"], "locations": sorted(applied[name]["locations"])}
            for name in sorted(applied)
        ],
        "undefined": sorted(n for n in applied if n not in defined and n not in _BUILTIN_DIRECTIVES),
    }

    # federation: add what only the document knows
    federation = dict(meta["federation"])
    link_urls = sorted({url for url in (_string_argument(u, "url") for u in uses if u.name == "link") if url})
    if any("federation" in url for url in link_urls):
        federation["detected"] = True
    federation["keys"] = _capped([
        {"type": u.target, "fields": _string_argument(u, "fields")} for u in uses if u.name == "key"])
    federation["link_urls"] = _capped(link_urls)
    federation["extension_only_types"] = _capped(list(document.extension_only_types))
    meta["federation"] = federation
    is_federation = federation["detected"]

    # auth directives: who carries one, and which root fields do not
    auth_uses = [u for u in uses if _is_auth_directive(u.name, is_federation)]
    auth_names = {u.name for u in auth_uses}
    auth_names.update(n for n in defined if _is_auth_directive(n, is_federation))
    carriers: dict = {}
    for use in auth_uses:
        carriers.setdefault((use.target, use.location), []).append(use.text)
    field_targets = {u.target for u in auth_uses if u.location == "FIELD_DEFINITION"}
    type_targets = {u.target for u in auth_uses if u.location in ("OBJECT", "INTERFACE")}
    candidates: list = []
    partial: list = []
    if auth_uses:
        root_names = set()
        for operation, root in _root_types(schema):
            root_names.add(root.name)
            if root.name in type_targets:
                continue
            for item in root.fields:
                if f"{root.name}.{item.name}" not in field_targets:
                    candidates.append({
                        "field": f"{root.name}.{item.name}",
                        "root": operation,
                        "returns": item.base_type,
                        "return_type_carries_auth_directive": item.base_type in type_targets,
                    })
        for gql_type in schema.types:
            if gql_type.kind not in ("OBJECT", "INTERFACE") or gql_type.name in root_names \
                    or gql_type.name in type_targets:
                continue
            with_directive = [f.name for f in gql_type.fields if f"{gql_type.name}.{f.name}" in field_targets]
            if with_directive and len(with_directive) < len(gql_type.fields):
                partial.append({
                    "type": gql_type.name,
                    "with_auth_directive": with_directive[:50],
                    "without_auth_directive": [
                        f.name for f in gql_type.fields
                        if f"{gql_type.name}.{f.name}" not in field_targets][:50],
                })
    meta["auth"] = {
        "in_use": bool(auth_uses),
        "directives": sorted(auth_names),
        "carriers": _capped([
            {"target": target, "location": location, "directives": texts[:10]}
            for (target, location), texts in carriers.items()
        ]),
        "fields": _capped(sorted(field_targets)),
        "types": _capped(sorted(type_targets)),
        "root_fields_without_auth_directive": _capped(candidates),
        "root_fields_without_auth_directive_total": len(candidates),
        "partially_annotated_types": _capped(partial),
        "note": "Directive names are matched by keyword. A field without an auth directive is a "
                "review priority, not a finding: resolvers may enforce access in code.",
    }
    meta["auth_directive_names"] = sorted(auth_names)

    specified = {}
    for use in uses:
        if use.name == "specifiedBy" and use.location == "SCALAR":
            specified.setdefault(use.target, _string_argument(use, "url"))
    meta["scalar_specifications"] = {name: specified[name] for name in sorted(specified)}
    meta["undefined_types"] = _capped(list(document.undefined_types))
    meta["has_schema_definition"] = document.has_schema_definition
    return meta


# --- request templates ----------------------------------------------------
_PLACEHOLDER_SCALARS = {"Int": 0, "Float": 0.0, "Boolean": False}
_OPERATION_NAME_RE = re.compile(r"(?:query|mutation|subscription) ([_A-Za-z][_0-9A-Za-z]{0,300})")


class _Placeholders:
    """Typed placeholder values for the variables of one request template."""

    def __init__(self, schema: GqlSchema):
        self.schema = schema
        self.nodes = 0

    def value(self, type_text: str, depth: int = 0, path: tuple = ()) -> Any:
        self.nodes += 1
        text = type_text[:-1] if type_text.endswith("!") else type_text
        if text.startswith("[") and text.endswith("]"):
            if depth > MAX_TYPE_WRAPPERS + MAX_PLACEHOLDER_DEPTH:
                return []
            return [self.value(text[1:-1], depth + 1, path)]
        if text in _PLACEHOLDER_SCALARS:
            return _PLACEHOLDER_SCALARS[text]
        gql_type = self.schema.get_type(text)
        if gql_type is not None and gql_type.kind == "ENUM" and gql_type.enum_values:
            return gql_type.enum_values[0].name
        if gql_type is not None and gql_type.kind == "INPUT_OBJECT":
            if text in path or len(path) >= MAX_PLACEHOLDER_DEPTH or self.nodes > MAX_PLACEHOLDER_NODES:
                return {}
            inner = path + (text,)
            return {
                item.name: self.value(item.type, depth, inner)
                for item in gql_type.input_fields[:MAX_PLACEHOLDER_FIELDS]
            }
        return f"<{text}>"            # String, ID, custom scalars, unknown types


def _endpoint(endpoint_url: Any) -> str:
    if not isinstance(endpoint_url, str):
        raise ValueError("endpoint_url must be a string")
    try:
        return canonical_url(endpoint_url)
    except (ValueError, UnicodeError):
        raise ValueError(
            "endpoint_url must be an absolute http(s) URL without credentials") from None


def import_graphql_sdl(text: Any, *, endpoint_url: Optional[str] = None, scope=None,
                       max_depth: int = 2) -> ImportResult:
    """Import a GraphQL schema given as SDL text (or a list of SDL texts forming one schema).

    ``meta`` always carries the inventory: counts, root fields, directive
    inventory with the auth-directive review list, federation hints and custom
    scalars. Request templates are built only when ``endpoint_url`` is given and
    allowed by ``scope``: one POST per root query and mutation field, with a JSON
    body holding the ``query`` from ``graphql_intel.build_query_skeleton``
    (``max_depth`` selection levels), a ``variables`` object of typed
    placeholders and the ``operationName``. Nothing is sent.

    Raises :class:`ImportError_` (or :class:`SdlSyntaxError`) for a document that
    cannot be parsed and ``ValueError`` for an invalid ``endpoint_url`` or
    ``max_depth``.
    """
    if isinstance(max_depth, bool) or not isinstance(max_depth, int):
        raise ValueError("max_depth must be an integer")
    url = _endpoint(endpoint_url) if endpoint_url is not None else ""

    document = _parse_documents(text)
    schema = document.schema
    result = ImportResult(source=SOURCE)
    result.warnings.extend(document.warnings)
    meta = _document_meta(document)
    meta["format"] = "sdl"
    meta["endpoint_url"] = url.split("?", 1)[0] or None      # a query string may carry a key
    result.meta = meta

    roots = [(operation, root) for operation, root in _root_types(schema) if operation != "subscription"]
    if meta["counts"]["subscriptions"]:
        result.warnings.append(
            f"{meta['counts']['subscriptions']} subscription field(s) are listed in meta only: "
            "no HTTP request template is built for subscriptions")
    if not url:
        result.warnings.append(
            "no endpoint_url was given, so no request templates were built; "
            "the schema inventory is in meta")
        return result
    if not in_scope(url, scope):
        result.skip(f"POST {url}", "out of scope")
        result.warnings.append(
            "endpoint_url is out of scope, so no request templates were built; "
            "the schema inventory is in meta")
        return result
    if not any(root.fields for _operation, root in roots):
        result.warnings.append("the schema has no root query or mutation fields: no request templates")
        return result

    budget = MAX_TOTAL_BODY_CHARS
    exhausted = 0
    for operation, root in roots:
        for item in root.fields:
            label = f"{operation} {item.name}"
            if budget <= 0:
                exhausted += 1
                continue
            try:
                query = build_query_skeleton(schema, root.name, item.name, max_depth=max_depth)
            except GraphqlError as exc:
                result.skip(label, clip(str(exc), 200))
                continue
            placeholders = _Placeholders(schema)
            payload = {
                "query": query,
                "variables": {arg.name: placeholders.value(arg.type) for arg in item.args},
            }
            named = _OPERATION_NAME_RE.match(query)
            if named is not None:
                payload["operationName"] = named.group(1)
            body = json.dumps(payload)
            budget -= len(body)
            tags = ("graphql", operation) + (("deprecated",) if item.is_deprecated else ())
            result.requests.append(ImportedRequest(
                method="POST", url=url, headers={"Content-Type": "application/json"}, body=body,
                name=label, source=SOURCE, tags=tags))
    if exhausted:
        result.skip(f"{exhausted} root field(s)", "request template size budget reached")
    return result


# --- format detection -----------------------------------------------------
_LEADING_RE = re.compile("[ \t\n\r\ufeff]*")
_SCHEMA_KEY_RE = re.compile(r'"__schema"\s{0,8}:')
_SDL_HINT_RE = re.compile(
    r"^[ \t\ufeff]{0,64}(?:extend[ \t]{1,16})?(?:"
    r"(?:type|interface|union|enum|input|scalar)[ \t]{1,16}[_A-Za-z][_0-9A-Za-z]{0,255}"
    r"[ \t]{0,16}(?:[{@=#\r]|implements\b|$)"
    r"|schema\s{0,16}[{@]"
    r"|directive[ \t]{0,16}@[ \t]{0,4}[_A-Za-z]"
    r")",
    re.MULTILINE,
)


def detect_schema_format(text: Any) -> Optional[str]:
    """``"sdl"``, ``"introspection-json"`` or ``None`` for text that looks like neither.

    A cheap shape check, not validation: :func:`load_schema` still raises for a
    document that only resembles one of the formats.
    """
    if isinstance(text, (bytes, bytearray)):
        text = bytes(text[:graphql_intel.MAX_INTROSPECTION_CHARS]).decode("utf-8", "replace")
    if not isinstance(text, str):
        return None
    start = _LEADING_RE.match(text).end()
    if text[start:start + 1] in ("{", "["):
        if _SCHEMA_KEY_RE.search(text, start, start + graphql_intel.MAX_INTROSPECTION_CHARS):
            return "introspection-json"
        return None
    if _SDL_HINT_RE.search(text, 0, MAX_DETECT_CHARS):
        return "sdl"
    return None


def load_schema(text: Any) -> GqlSchema:
    """Load a schema from SDL text or from an introspection JSON result.

    A ``dict`` is taken as an already decoded introspection result. Every failure
    is an :class:`ImportError_`.
    """
    if isinstance(text, dict):
        kind = "introspection-json"
    else:
        kind = detect_schema_format(text)
    if kind == "sdl":
        return parse_sdl(text)
    if kind == "introspection-json":
        try:
            return parse_introspection(text)
        except GraphqlError as exc:
            raise ImportError_(clip(str(exc), 300)) from None
    raise ImportError_("unrecognised schema format: expected GraphQL SDL or an introspection JSON result")
