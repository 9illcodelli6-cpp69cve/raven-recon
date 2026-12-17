"""Offline Protocol Buffers importer and wire-format codec.

Turns ``.proto`` files the researcher already has (a public repository, an
application bundle, the program's documentation) into a gRPC service inventory
and ready-to-edit request templates, and decodes / re-encodes captured protobuf
payloads. Everything is a pure transformation of the data passed in.

What it does:

* :func:`parse_proto` tokenises and parses one proto2 / proto3 file with a
  recursive-descent parser: ``syntax`` / ``edition``, ``package``, imports,
  options (including text-format aggregate values), messages with nested
  messages and enums, fields with labels, scalar and named types, ``map``
  fields, ``oneof`` groups, proto2 groups, ``reserved`` and ``extensions``
  ranges, ``extend`` blocks, default values, field options (``deprecated``,
  ``json_name``, ``packed``), enums with aliases, services, rpc methods with
  streaming flags and options, and ``google.api.http`` annotations with
  ``body`` and ``additional_bindings``.
* :func:`merge_protos` parses several files as one :class:`ProtoSet` and
  resolves type references across them by fully qualified name.
* :func:`import_proto` returns an :class:`ImportResult`: a service inventory,
  a per-method field checklist and counts in ``meta`` and, when an in-scope
  ``base_url`` is given, REST templates for annotated methods and
  gRPC-Web / Connect-style JSON templates for the other unary methods.
* :func:`decode_message` decodes protobuf wire data, with a schema (field
  names and types) or without one (heuristic string / bytes / nested-message
  detection). :func:`encode_message` is its schema-driven inverse.
* :func:`decode_grpc_frames` splits a captured gRPC / gRPC-Web body into its
  length-prefixed frames.

Limits, stated plainly:

* Nothing is fetched and nothing is sent. Imports are listed, never read from
  disk; a file name is a label only. The ``grpcurl`` line in ``meta`` is text
  for the researcher to run; this module never runs anything.
* All input is untrusted. File size, token count, nesting, literal sizes, the
  amount of example data, the number of decoded wire fields, the number of
  frames and the size of inflated payloads are capped. A file over a cap raises
  :class:`ProtoSyntaxError`; wire data over a cap raises
  :class:`ProtoDecodeError`. Compressed frames are inflated under a hard
  output cap per frame and per body; output that had to be discarded counts
  against the body cap too.
* The parser checks syntax, not validity. Unknown type references, duplicate
  field numbers and similar schema errors are warnings at most. Type lookup is
  slightly more lenient than ``protoc`` (it keeps searching outer scopes).
  A handful of ``google.protobuf`` well-known types are built in, so they
  resolve without their files.
* String constants in options and default values pass through a credential
  heuristic before they are stored; comments are never kept. The heuristic
  knows common token shapes and sensitive option / field names, nothing more,
  and identifiers (message, field and enum value names) are kept as written.
  Decoded payloads, on the other hand, are returned verbatim: they are the
  researcher's own capture and have to survive an edit. Redact them before
  display. Only gRPC-Web trailer values are masked.
* Re-encoding is canonical, not byte-preserving: a schema-less decode
  re-encodes to the same bytes unless the capture used over-long varints at
  its top level, and a schema-driven decode re-encodes known fields in
  field-number order with the schema's packing.
* The dictionaries used by :func:`decode_message` and :func:`encode_message`
  are wire-oriented, not proto3 JSON: keys are proto field names, 64-bit
  integers are ``int``, well-known types appear in their message form.
  ``bytes`` values are base64 text and non-finite floats are the strings
  ``"NaN"`` / ``"Infinity"`` / ``"-Infinity"``, so results are JSON-safe.
* Without a schema the decoder guesses: a length-delimited value that parses
  as a message (shortest-form varints only) and holds control bytes is shown
  as a message, valid UTF-8 text as a string, anything else as bytes. The
  guess can be wrong either way.
* Groups (wire types 3 and 4) are parsed in ``.proto`` text but are rejected
  by the wire decoder and encoder.
* Request templates use placeholder values, include only the first member of
  each ``oneof`` and carry no credentials. Streaming methods are listed but
  get no template. Only gzip and zlib frame compression is inflated.
"""
from __future__ import annotations

import base64
import binascii
import json
import re
import shlex
import struct
import zlib
from dataclasses import dataclass, field
from typing import Any, Optional
from urllib.parse import quote, unquote, urlencode, urlsplit

from ..analyzers.base import clip, redact
from .base import (
    ImportError_, ImportResult, ImportedRequest, MAX_IMPORT_BYTES, SENSITIVE_HEADERS, in_scope,
)

__all__ = [
    "SOURCE",
    "MAX_PROTO_CHARS",
    "MAX_TOKENS",
    "MAX_WIRE_BYTES",
    "MAX_DECODE_FIELDS",
    "ProtoSyntaxError",
    "ProtoDecodeError",
    "ProtoEncodeError",
    "ProtoField",
    "ProtoEnumValue",
    "ProtoEnum",
    "ProtoMessage",
    "HttpRule",
    "ProtoMethod",
    "ProtoService",
    "ProtoFile",
    "ProtoSet",
    "parse_proto",
    "merge_protos",
    "import_proto",
    "decode_message",
    "decode_grpc_frames",
    "encode_message",
]

SOURCE = "proto"

MAX_PROTO_CHARS = min(4 * 1024 * 1024, MAX_IMPORT_BYTES)      # one file
MAX_TOTAL_PROTO_CHARS = min(16 * 1024 * 1024, MAX_IMPORT_BYTES)
MAX_FILES = 500
MAX_TOKENS = 250_000               # per file, comments included
MAX_NESTING = 32                   # nested messages / groups
MAX_VALUE_DEPTH = 16               # nested aggregate option values
MAX_VALUE_ITEMS = 1_000            # entries of one aggregate or list value
MAX_OPTIONS = 200                  # options of one bracketed list
MAX_IMPORTS = 2_000                # import statements kept per file
MAX_IDENT_CHARS = 255
MAX_NAME_PARTS = 32                # components of a dotted name
MAX_STRING_LITERAL = 65_536
MAX_NUMBER_CHARS = 64
MAX_TEXT_CHARS = 2_000             # stored option / default strings
MAX_WARNINGS = 200
MAX_UNRESOLVED = 500
MAX_FIELD_NUMBER = 536_870_911     # 2**29 - 1

MODES = ("auto", "rest", "grpc", "both")
MAX_TEMPLATES = 10_000
MAX_BINDINGS = 20                  # additional_bindings of one method
MAX_PATH_CHARS = 2_048
MAX_URL_CHARS = 8_000
MAX_QUERY_PARAMS = 50
MAX_QUERY_DEPTH = 3
MAX_SKELETON_DEPTH = 8
MAX_SKELETON_NODES = 2_000         # per method
MAX_TOTAL_SKELETON_NODES = 200_000  # per import
MAX_CHECKLIST_ITEMS = 100          # per list
MAX_CHECKLIST_DEPTH = 4
MAX_TOTAL_CHECKLIST_NODES = 200_000  # fields visited for checklists, per import
MAX_META_NAMES = 2_000

MAX_WIRE_BYTES = min(32 * 1024 * 1024, MAX_IMPORT_BYTES)
MAX_DECODE_FIELDS = 250_000        # wire fields and packed elements of one decode
MAX_DEPTH_LIMIT = 100              # upper bound for ``max_depth``
MAX_GRPC_FRAMES = 10_000
MAX_INFLATED_BYTES = 8 * 1024 * 1024          # one frame
MAX_TOTAL_INFLATED_BYTES = 32 * 1024 * 1024   # one body
MAX_TRAILERS = 100
_INFLATE_STEP = 1_024              # compressed bytes handed to the inflater per call
_MAX_DEFLATE_RATIO = 1_032         # deflate cannot expand its input further than this
MAX_ENCODE_DEPTH = 64
MAX_ENCODE_VALUES = 1_000_000
MAX_ENCODED_BYTES = 32 * 1024 * 1024

_MASK64 = 0xFFFFFFFFFFFFFFFF
_MASK32 = 0xFFFFFFFF
_HTTP_OPTION = "(google.api.http)"
_HTTP_VERBS = ("get", "put", "post", "delete", "patch")
_RAW_KEY = "@raw"
_BAD = object()

_WIRE_OF = {
    "int32": 0, "int64": 0, "uint32": 0, "uint64": 0, "sint32": 0, "sint64": 0,
    "bool": 0, "enum": 0,
    "fixed64": 1, "sfixed64": 1, "double": 1,
    "string": 2, "bytes": 2,
    "fixed32": 5, "sfixed32": 5, "float": 5,
}
_SCALARS = frozenset(_WIRE_OF) - {"enum"}
_INT_RANGES = {
    "int32": (-2 ** 31, 2 ** 31 - 1), "sint32": (-2 ** 31, 2 ** 31 - 1),
    "sfixed32": (-2 ** 31, 2 ** 31 - 1),
    "uint32": (0, 2 ** 32 - 1), "fixed32": (0, 2 ** 32 - 1),
    "int64": (-2 ** 63, 2 ** 63 - 1), "sint64": (-2 ** 63, 2 ** 63 - 1),
    "sfixed64": (-2 ** 63, 2 ** 63 - 1),
    "uint64": (0, 2 ** 64 - 1), "fixed64": (0, 2 ** 64 - 1),
}
_MAP_KEY_TYPES = _SCALARS - {"float", "double", "bytes"}
_LABELS = frozenset({"optional", "repeated", "required"})
_WIRE_NAMES = {0: "varint", 1: "i64", 2: "len", 5: "i32"}
_WIRE_NUMBERS = {name: number for number, name in _WIRE_NAMES.items()}
_F32 = struct.Struct("<f")
_F64 = struct.Struct("<d")

# proto3 JSON placeholders: 64-bit integers are strings, bytes are base64 text.
_SCALAR_JSON = {
    "double": 0.0, "float": 0.0,
    "int32": 0, "uint32": 0, "sint32": 0, "fixed32": 0, "sfixed32": 0,
    "int64": "0", "uint64": "0", "sint64": "0", "fixed64": "0", "sfixed64": "0",
    "bool": False, "string": "string", "bytes": "",
}
_MAP_KEY_JSON = {"string": "key", "bool": "false"}
# JSON forms the proto3 mapping gives to well-known types (factories: fresh values).
_WKT_JSON = {
    "google.protobuf.Timestamp": lambda: "1970-01-01T00:00:00Z",
    "google.protobuf.Duration": lambda: "0s",
    "google.protobuf.FieldMask": lambda: "",
    "google.protobuf.Empty": dict,
    "google.protobuf.Struct": dict,
    "google.protobuf.Value": lambda: None,
    "google.protobuf.ListValue": list,
    "google.protobuf.Any": lambda: {"@type": ""},
    "google.protobuf.DoubleValue": lambda: 0.0,
    "google.protobuf.FloatValue": lambda: 0.0,
    "google.protobuf.Int64Value": lambda: "0",
    "google.protobuf.UInt64Value": lambda: "0",
    "google.protobuf.Int32Value": lambda: 0,
    "google.protobuf.UInt32Value": lambda: 0,
    "google.protobuf.BoolValue": lambda: False,
    "google.protobuf.StringValue": lambda: "string",
    "google.protobuf.BytesValue": lambda: "",
}
_WELL_KNOWN_FILE = "google/protobuf/well_known.proto"
_WELL_KNOWN_SOURCE = """
syntax = "proto3";
package google.protobuf;
message Any { string type_url = 1; bytes value = 2; }
message Duration { int64 seconds = 1; int32 nanos = 2; }
message Timestamp { int64 seconds = 1; int32 nanos = 2; }
message Empty {}
message FieldMask { repeated string paths = 1; }
enum NullValue { NULL_VALUE = 0; }
message Struct { map<string, Value> fields = 1; }
message Value {
  oneof kind {
    NullValue null_value = 1; double number_value = 2; string string_value = 3;
    bool bool_value = 4; Struct struct_value = 5; ListValue list_value = 6;
  }
}
message ListValue { repeated Value values = 1; }
message DoubleValue { double value = 1; }
message FloatValue { float value = 1; }
message Int64Value { int64 value = 1; }
message UInt64Value { uint64 value = 1; }
message Int32Value { int32 value = 1; }
message UInt32Value { uint32 value = 1; }
message BoolValue { bool value = 1; }
message StringValue { string value = 1; }
message BytesValue { bytes value = 1; }
"""

_TOKEN = re.compile(
    r"(?P<ws>[ \t\r\n\f\v]+)"
    r"|(?P<lc>//[^\n]*)"
    r"|(?P<ident>[A-Za-z_][A-Za-z0-9_]*)"
    r"|(?P<num>0[xX][0-9A-Fa-f]+|(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:[eE][+-]?[0-9]+)?)"
    r"|(?P<sym>[{}\[\]()<>;=,.:+\-])"
)
_STRING_STOP = {'"': re.compile(r'["\\\n]'), "'": re.compile(r"['\\\n]")}
_SIMPLE_ESCAPES = {
    "n": b"\n", "t": b"\t", "r": b"\r", "a": b"\a", "b": b"\b", "f": b"\f", "v": b"\v",
    "\\": b"\\", "'": b"'", '"': b'"', "?": b"?",
}
_OCTAL = re.compile(r"[0-7]{1,3}")
_HEX2 = re.compile(r"[0-9A-Fa-f]{1,2}")
_HEX4 = re.compile(r"[0-9A-Fa-f]{4}")
_HEX8 = re.compile(r"[0-9A-Fa-f]{8}")

_PATH_VAR = re.compile(r"\{([A-Za-z_][A-Za-z0-9_.]{0,127})(?:=([^{}]{0,256}))?\}")
_PATH_SAFE = "/:@!$&'()+,;=-._~%"
_HTTP_METHOD = re.compile(r"[A-Z]{1,16}")
_WORD = re.compile(r"[A-Z]?[a-z]{1,40}|[A-Z]{1,40}|[0-9]{1,20}")
_INT_TEXT = re.compile(r"-?[0-9]{1,20}")
_FLOAT_TEXT = re.compile(
    r"-?(?:[0-9]{1,40}(?:\.[0-9]{0,40})?|\.[0-9]{1,40})(?:[eE][+-]?[0-9]{1,4})?")
_ANY_CONTROL = re.compile(rb"[\x00-\x1f\x7f]")
_NON_TEXT = re.compile(rb"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_B64_BODY = re.compile(rb"[A-Za-z0-9+/=\r\n\t ]+")
_B64_URLSAFE_TO_STD = bytes.maketrans(b"-_", b"+/")
_B64_SEGMENT = re.compile(rb"[A-Za-z0-9+/]+={0,2}")

_SENSITIVE_SUFFIXES = (
    "password", "passwd", "pwd", "passphrase", "secret", "token", "apikey",
    "privatekey", "accesskey", "secretkey", "authorization", "credential",
    "credentials", "sessionid", "cookie", "signature",
)
_SENSITIVE_EXACT = frozenset({"auth", "pin", "otp", "jwt", "sid", "pass"})
# Pagination cursors end in "token" but are not credentials.
_NOT_SENSITIVE_SUFFIXES = ("pagetoken", "nexttoken", "continuationtoken", "synctoken")
# Assembled from pieces so no credential-shaped text appears in this file. Every
# alternative is bounded; the JWT one starts only at a token boundary, so a long
# run of token characters is scanned once instead of once per offset.
_SECRET_RE = re.compile(
    r"(?:sk|rk)_" r"(?:live|test)_[0-9A-Za-z]{8}"
    r"|(?<![0-9A-Z])(?:AK|AS)" r"IA[0-9A-Z]{16}(?![0-9A-Z])"
    r"|gh[pousr]" r"_[0-9A-Za-z]{20}"
    r"|github" r"_pat_[0-9A-Za-z_]{20}"
    r"|gl" r"pat-[0-9A-Za-z_-]{16}"
    r"|xox" r"[abprs]-[0-9A-Za-z-]{10}"
    r"|AI" r"za[0-9A-Za-z_-]{30}"
    r"|(?<![0-9A-Za-z_-])eyJ[0-9A-Za-z_-]{8,2000}\.[0-9A-Za-z_-]{8,2000}\."
    r"|-----BEGIN" r" [A-Z ]{0,40}PRIVATE " r"KEY-----"
    r"|\b(?:Bearer|Basic) {1,8}[0-9A-Za-z._~+/=-]{16}"
)
_ID_WORDS = frozenset({
    "id", "ids", "uuid", "uuids", "guid", "uid", "slug", "number", "ref", "handle", "urn", "arn",
})
_RESOURCE_NAMES = frozenset({"name", "parent", "resource"})   # resource-name fields (AIP-122)
_INT_TYPES = frozenset(_INT_RANGES)


# --------------------------------------------------------------------------- errors

class ProtoSyntaxError(ImportError_):
    """A ``.proto`` file could not be parsed. Carries a 1-based line and column."""

    def __init__(self, message: str, line: int = 0, column: int = 0, filename: str = ""):
        self.message = message
        self.line = line
        self.column = column
        self.filename = filename
        super().__init__(f"{clip(filename, 120) or '<proto>'}:{line}:{column}: {message}")


class ProtoDecodeError(ImportError_):
    """Wire data (a message or a framed gRPC body) is malformed or over a cap."""

    def __init__(self, message: str, offset: int = -1):
        self.offset = offset
        super().__init__(message)


class ProtoEncodeError(ValueError):
    """A value does not fit the message type it is being encoded as."""


class _WireError(Exception):
    """Internal: a byte range is not a well-formed message."""

    def __init__(self, message: str, offset: int):
        super().__init__(message)
        self.message = message
        self.offset = offset


# --------------------------------------------------------------------------- model

def _pairs(options: list) -> list:
    return [{"name": name, "value": value} for name, value in options]


def _option(options: list, name: str, default: Any = None) -> Any:
    for key, value in options:
        if key == name:
            return value
    return default


@dataclass
class ProtoField:
    """One message field, map field, group or extension field."""

    name: str
    number: int
    type_name: str                  # as written: "string", "Book", ".pkg.Book", "map<string, Book>"
    label: str = ""                 # "" | "optional" | "repeated" | "required"
    kind: str = "unresolved"        # scalar | message | enum | map | group | unresolved
    resolved_type: str = ""         # fully qualified message / enum name, once resolved
    json_name: str = ""             # explicit json_name option or lowerCamelCase of the name
    has_default: bool = False
    default: Any = None
    deprecated: bool = False
    packed: Optional[bool] = None   # explicit packed option; None follows the file syntax
    oneof: str = ""
    map_key_type: str = ""
    map_value_type: str = ""        # as written
    map_value_kind: str = ""        # scalar | message | enum | unresolved
    map_value_resolved: str = ""
    extendee: str = ""              # set on fields declared in an ``extend`` block
    options: list = field(default_factory=list)   # (name, value) pairs in declared order
    line: int = 0

    def to_dict(self) -> dict:
        out = {
            "name": self.name,
            "number": self.number,
            "type": self.type_name,
            "label": self.label,
            "kind": self.kind,
            "resolved_type": self.resolved_type,
            "json_name": self.json_name,
            "deprecated": self.deprecated,
            "oneof": self.oneof,
            "options": _pairs(self.options),
            "line": self.line,
        }
        if self.has_default:
            out["default"] = self.default
        if self.packed is not None:
            out["packed"] = self.packed
        if self.kind == "map":
            out["map"] = {
                "key_type": self.map_key_type,
                "value_type": self.map_value_type,
                "value_kind": self.map_value_kind,
                "value_resolved_type": self.map_value_resolved,
            }
        if self.extendee:
            out["extendee"] = self.extendee
        return out


@dataclass
class ProtoEnumValue:
    name: str
    number: int
    deprecated: bool = False
    options: list = field(default_factory=list)

    def to_dict(self) -> dict:
        return {"name": self.name, "number": self.number, "deprecated": self.deprecated,
                "options": _pairs(self.options)}


@dataclass
class ProtoEnum:
    name: str
    full_name: str
    values: list = field(default_factory=list)            # list[ProtoEnumValue]
    allow_alias: bool = False
    deprecated: bool = False
    reserved_ranges: list = field(default_factory=list)   # (start, end) inclusive
    reserved_names: list = field(default_factory=list)
    options: list = field(default_factory=list)
    line: int = 0

    def aliases(self) -> dict:
        """Numbers that carry more than one name, mapped to those names in order."""
        names: dict[int, list] = {}
        for value in self.values:
            names.setdefault(value.number, []).append(value.name)
        return {number: found for number, found in names.items() if len(found) > 1}

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "full_name": self.full_name,
            "values": [v.to_dict() for v in self.values],
            "allow_alias": self.allow_alias,
            "aliases": {str(number): list(names) for number, names in self.aliases().items()},
            "deprecated": self.deprecated,
            "reserved_ranges": [list(r) for r in self.reserved_ranges],
            "reserved_names": list(self.reserved_names),
            "options": _pairs(self.options),
            "line": self.line,
        }


@dataclass
class ProtoMessage:
    name: str
    full_name: str
    syntax: str = "proto2"
    fields: list = field(default_factory=list)             # list[ProtoField], oneof members included
    oneofs: dict = field(default_factory=dict)             # oneof name -> member field names
    messages: list = field(default_factory=list)           # nested ProtoMessage
    enums: list = field(default_factory=list)              # nested ProtoEnum
    reserved_ranges: list = field(default_factory=list)    # (start, end) inclusive
    reserved_names: list = field(default_factory=list)
    extension_ranges: list = field(default_factory=list)   # (start, end) inclusive
    deprecated: bool = False
    is_group: bool = False
    options: list = field(default_factory=list)
    line: int = 0

    def field_by_name(self, name: str) -> Optional[ProtoField]:
        for candidate in self.fields:
            if candidate.name == name:
                return candidate
        return None

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "full_name": self.full_name,
            "syntax": self.syntax,
            "fields": [f.to_dict() for f in self.fields],
            "oneofs": {name: list(members) for name, members in self.oneofs.items()},
            "messages": [m.to_dict() for m in self.messages],
            "enums": [e.to_dict() for e in self.enums],
            "reserved_ranges": [list(r) for r in self.reserved_ranges],
            "reserved_names": list(self.reserved_names),
            "extension_ranges": [list(r) for r in self.extension_ranges],
            "deprecated": self.deprecated,
            "is_group": self.is_group,
            "options": _pairs(self.options),
            "line": self.line,
        }


@dataclass(frozen=True)
class HttpRule:
    """One ``google.api.http`` binding (the primary rule or an additional binding)."""

    method: str                     # GET, POST, PUT, DELETE, PATCH or the custom kind
    path: str                       # path template exactly as written
    body: str = ""                  # "", "*" or a top-level request field name
    response_body: str = ""
    custom: bool = False

    def to_dict(self) -> dict:
        return {"method": self.method, "path": self.path, "body": self.body,
                "response_body": self.response_body, "custom": self.custom}


@dataclass
class ProtoMethod:
    name: str
    full_name: str                  # package.Service.Method
    input_type: str                 # as written
    output_type: str
    input_resolved: str = ""        # fully qualified message name, "" when unknown
    output_resolved: str = ""
    client_streaming: bool = False
    server_streaming: bool = False
    deprecated: bool = False
    http: list = field(default_factory=list)      # list[HttpRule], primary binding first
    options: list = field(default_factory=list)
    line: int = 0

    @property
    def streaming(self) -> bool:
        return self.client_streaming or self.server_streaming

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "full_name": self.full_name,
            "input_type": self.input_type,
            "output_type": self.output_type,
            "input_resolved": self.input_resolved,
            "output_resolved": self.output_resolved,
            "client_streaming": self.client_streaming,
            "server_streaming": self.server_streaming,
            "deprecated": self.deprecated,
            "http": [rule.to_dict() for rule in self.http],
            "options": _pairs(self.options),
            "line": self.line,
        }


@dataclass
class ProtoService:
    name: str
    full_name: str
    methods: list = field(default_factory=list)   # list[ProtoMethod]
    deprecated: bool = False
    options: list = field(default_factory=list)
    line: int = 0

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "full_name": self.full_name,
            "methods": [m.to_dict() for m in self.methods],
            "deprecated": self.deprecated,
            "options": _pairs(self.options),
            "line": self.line,
        }


@dataclass
class ProtoFile:
    """One parsed ``.proto`` file."""

    filename: str = ""
    syntax: str = "proto2"          # "proto2" | "proto3" | "editions"
    edition: str = ""
    package: str = ""
    imports: list = field(default_factory=list)      # {"path": str, "kind": "" | "public" | "weak" | "option"}
    options: list = field(default_factory=list)
    messages: list = field(default_factory=list)     # top-level ProtoMessage
    enums: list = field(default_factory=list)        # top-level ProtoEnum
    services: list = field(default_factory=list)     # ProtoService
    extensions: list = field(default_factory=list)   # ProtoField with ``extendee`` set
    warnings: list = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "filename": self.filename,
            "syntax": self.syntax,
            "edition": self.edition,
            "package": self.package,
            "imports": [dict(i) for i in self.imports],
            "options": _pairs(self.options),
            "messages": [m.to_dict() for m in self.messages],
            "enums": [e.to_dict() for e in self.enums],
            "services": [s.to_dict() for s in self.services],
            "extensions": [f.to_dict() for f in self.extensions],
            "warnings": list(self.warnings),
        }


@dataclass
class ProtoSet:
    """Several files indexed by fully qualified name (no leading dot)."""

    files: dict = field(default_factory=dict)        # filename -> ProtoFile
    messages: dict = field(default_factory=dict)     # full name -> ProtoMessage
    enums: dict = field(default_factory=dict)        # full name -> ProtoEnum
    services: dict = field(default_factory=dict)     # full name -> ProtoService
    unresolved_types: list = field(default_factory=list)
    missing_imports: list = field(default_factory=list)
    warnings: list = field(default_factory=list)
    use_builtin: bool = field(default=True, repr=False)

    def find_message(self, name: str) -> Optional[ProtoMessage]:
        """The message with this fully qualified name (a leading dot is ignored).

        Falls back to the built-in ``google.protobuf`` well-known types.
        """
        if not isinstance(name, str):
            return None
        name = name[1:] if name.startswith(".") else name
        found = self.messages.get(name)
        if found is None and self.use_builtin and name.startswith("google.protobuf."):
            found = _builtin().messages.get(name)
        return found

    def find_enum(self, name: str) -> Optional[ProtoEnum]:
        if not isinstance(name, str):
            return None
        name = name[1:] if name.startswith(".") else name
        found = self.enums.get(name)
        if found is None and self.use_builtin and name.startswith("google.protobuf."):
            found = _builtin().enums.get(name)
        return found

    def to_dict(self) -> dict:
        return {
            "files": {name: parsed.to_dict() for name, parsed in self.files.items()},
            "messages": list(self.messages),
            "enums": list(self.enums),
            "services": list(self.services),
            "unresolved_types": list(self.unresolved_types),
            "missing_imports": list(self.missing_imports),
            "warnings": list(self.warnings),
        }


# --------------------------------------------------------------------------- text helpers

def _safe_str(value: str) -> str:
    """``value`` with lone surrogates replaced, so it can always be encoded later."""
    try:
        value.encode("utf-8")
        return value
    except UnicodeEncodeError:
        return value.encode("utf-8", "replace").decode("utf-8")


def _is_sensitive_name(name: Any) -> bool:
    if not isinstance(name, str):
        return False
    norm = "".join(c for c in name[:100].lower() if c.isalnum())
    if norm.endswith(_NOT_SENSITIVE_SUFFIXES):
        return False
    return norm in _SENSITIVE_EXACT or norm.endswith(_SENSITIVE_SUFFIXES)


def _looks_secret(value: str) -> bool:
    return len(value) >= 16 and _SECRET_RE.search(value[:8192]) is not None


def _clean_text(value: str, sensitive: bool = False) -> str:
    """A stored copy of a string constant: bounded, with credentials masked."""
    if value and (sensitive or _looks_secret(value)):
        return redact(value)
    return value[:MAX_TEXT_CHARS]


def _clean_value(value: Any, sensitive: bool = False) -> Any:
    """JSON-safe copy of an option value with secret-looking strings masked.

    The parser already bounds depth and size, so no further budget is needed.
    """
    if isinstance(value, str):
        return _clean_text(value, sensitive)
    if isinstance(value, bool) or value is None:
        return value
    if isinstance(value, float):
        if value != value:
            return "nan"
        if value in (float("inf"), float("-inf")):
            return "inf" if value > 0 else "-inf"
        return value
    if isinstance(value, int):
        return "[redacted]" if sensitive else value
    if isinstance(value, dict):
        return {key: _clean_value(item, sensitive or _is_sensitive_name(key.strip("[]")))
                for key, item in value.items()}
    if isinstance(value, list):
        return [_clean_value(item, sensitive) for item in value]
    return clip(value, 100)


def _option_leaf(name: str) -> str:
    """The last component of an option name, without extension parentheses."""
    return name.replace("(", "").replace(")", "").rsplit(".", 1)[-1]


def _camel(name: str) -> str:
    """lowerCamelCase JSON name of a field, as ``protoc`` derives it."""
    out: list[str] = []
    upper = False
    for char in name:
        if char == "_":
            upper = True
        elif upper:
            out.append(char.upper())
            upper = False
        else:
            out.append(char)
    return "".join(out)


def _join(scope: str, name: str) -> str:
    return f"{scope}.{name}" if scope else name


def _decode_text(value: Any, label: str) -> str:
    """Proto source as ``str``. Size is checked before anything is decoded or scanned."""
    if isinstance(value, (bytes, bytearray)):
        if len(value) > MAX_PROTO_CHARS:
            raise ProtoSyntaxError(f"file exceeds {MAX_PROTO_CHARS} bytes", 0, 0, label)
        try:
            text = bytes(value).decode("utf-8-sig")
        except UnicodeDecodeError:
            raise ProtoSyntaxError("file is not valid UTF-8 text", 0, 0, label) from None
    elif isinstance(value, str):
        text = value
    else:
        what = f"proto file {label!r}" if label else "proto text"
        raise ImportError_(f"{what}: expected proto text (str or bytes), got {type(value).__name__}")
    if len(text) > MAX_PROTO_CHARS:
        raise ProtoSyntaxError(f"file exceeds {MAX_PROTO_CHARS} characters", 0, 0, label)
    if text.startswith("\ufeff"):
        text = text[1:]
    return _safe_str(text)


# --------------------------------------------------------------------------- lexer

class _Lexer:
    """On-demand tokenizer. Tokens are ``(kind, value, line, column)`` tuples."""

    __slots__ = ("text", "pos", "line", "line_start", "count", "filename")

    def __init__(self, text: str, filename: str):
        self.text = text
        self.pos = 0
        self.line = 1
        self.line_start = 0
        self.count = 0
        self.filename = filename

    def _fail(self, message: str, pos: int) -> None:
        raise ProtoSyntaxError(message, self.line, pos - self.line_start + 1, self.filename)

    def _tick(self, pos: int) -> None:
        self.count += 1
        if self.count > MAX_TOKENS:
            self._fail(f"file has more than {MAX_TOKENS} tokens", pos)

    def next(self) -> tuple:
        text = self.text
        pos = self.pos
        match = _TOKEN.match
        while True:
            found = match(text, pos)
            if found is None:
                if pos >= len(text):
                    self.pos = pos
                    return ("eof", "", self.line, pos - self.line_start + 1)
                char = text[pos]
                if char == "/":
                    if not text.startswith("/*", pos):
                        self._tick(pos)
                        self.pos = pos + 1
                        return ("sym", "/", self.line, pos - self.line_start + 1)
                    close = text.find("*/", pos + 2)
                    if close < 0:
                        self._fail("block comment is not closed", pos)
                    newlines = text.count("\n", pos, close)
                    if newlines:
                        self.line += newlines
                        self.line_start = text.rfind("\n", pos, close) + 1
                    pos = close + 2
                    self._tick(pos)
                    continue
                if char == '"' or char == "'":
                    self._tick(pos)
                    return self._string(pos)
                self._fail(f"unexpected character {char!r}", pos)
            kind = found.lastgroup
            end = found.end()
            if kind == "ws":
                newlines = text.count("\n", pos, end)
                if newlines:
                    self.line += newlines
                    self.line_start = text.rfind("\n", pos, end) + 1
                pos = end
                continue
            self._tick(pos)
            if kind == "lc":
                pos = end
                continue
            self.pos = end
            column = pos - self.line_start + 1
            if kind == "sym":
                return ("sym", text[pos], self.line, column)
            if kind == "ident":
                if end - pos > MAX_IDENT_CHARS:
                    self._fail(f"identifier is longer than {MAX_IDENT_CHARS} characters", pos)
                return ("ident", text[pos:end], self.line, column)
            return self._number(pos, end, column)

    def _number(self, pos: int, end: int, column: int) -> tuple:
        if end - pos > MAX_NUMBER_CHARS:
            self._fail(f"numeric literal is longer than {MAX_NUMBER_CHARS} characters", pos)
        literal = self.text[pos:end]
        try:
            if literal[:2] in ("0x", "0X"):
                return ("int", int(literal, 16), self.line, column)
            if "." in literal or "e" in literal or "E" in literal:
                return ("float", float(literal), self.line, column)
            if len(literal) > 1 and literal[0] == "0":
                return ("int", int(literal, 8), self.line, column)
            return ("int", int(literal), self.line, column)
        except ValueError:
            self._fail("invalid numeric literal", pos)
        raise AssertionError("unreachable")

    def _string(self, start: int) -> tuple:
        text = self.text
        quote_char = text[start]
        stop = _STRING_STOP[quote_char]
        column = start - self.line_start + 1
        pos = start + 1
        chunks: Optional[list] = None      # bytes pieces, used only once an escape is seen
        while True:
            found = stop.search(text, pos)
            if found is None or text[found.start()] == "\n":
                self._fail("string literal is not closed on its line", start)
            index = found.start()
            if index - start > MAX_STRING_LITERAL:
                self._fail(f"string literal is longer than {MAX_STRING_LITERAL} characters", start)
            if text[index] == quote_char:
                self.pos = index + 1
                if chunks is None:
                    return ("str", text[pos:index], self.line, column)
                chunks.append(text[pos:index].encode("utf-8"))
                return ("str", b"".join(chunks).decode("utf-8", "replace"), self.line, column)
            if chunks is None:
                chunks = []
            chunks.append(text[pos:index].encode("utf-8"))
            pos = self._escape(index, chunks)

    def _escape(self, index: int, chunks: list) -> int:
        """Decode the escape whose backslash is at ``index``; return the next position."""
        text = self.text
        if index + 1 >= len(text) or text[index + 1] == "\n":
            self._fail("string literal is not closed on its line", index)
        char = text[index + 1]
        simple = _SIMPLE_ESCAPES.get(char)
        if simple is not None:
            chunks.append(simple)
            return index + 2
        if char in "01234567":
            digits = _OCTAL.match(text, index + 1)
            chunks.append(bytes((int(digits.group(), 8) & 0xFF,)))
            return digits.end()
        if char in "xX":
            digits = _HEX2.match(text, index + 2)
            if digits is None:
                self._fail("invalid \\x escape in a string literal", index)
            chunks.append(bytes((int(digits.group(), 16),)))
            return digits.end()
        if char in "uU":
            digits = (_HEX4 if char == "u" else _HEX8).match(text, index + 2)
            code = int(digits.group(), 16) if digits is not None else -1
            if not 0 <= code <= 0x10FFFF or 0xD800 <= code <= 0xDFFF:
                self._fail("invalid unicode escape in a string literal", index)
            chunks.append(chr(code).encode("utf-8"))
            return digits.end()
        # Unknown escape: keep the character, as lenient parsers do.
        chunks.append(char.encode("utf-8"))
        return index + 2


def _describe(token: tuple) -> str:
    kind, value = token[0], token[1]
    if kind == "eof":
        return "end of file"
    if kind == "str":
        return "a string literal"      # never echoed: it may hold a credential
    if kind in ("int", "float"):
        return f"number {clip(value, 40)}"
    if kind == "ident" and _looks_secret(value):
        return f"identifier '{redact(value)}'"   # a bare token pasted into the file
    return f"'{clip(value, 40)}'"


# --------------------------------------------------------------------------- parser

class _Parser:
    def __init__(self, text: str, filename: str):
        self.filename = filename
        self.lex = _Lexer(text, filename)
        self.file = ProtoFile(filename=filename)
        self._ahead: Optional[tuple] = None
        self._has_definitions = False
        self._has_syntax = False
        self._has_package = False
        self._dropped_imports = 0
        self.tok = self.lex.next()

    # -- token plumbing

    def _advance(self) -> None:
        ahead = self._ahead
        if ahead is not None:
            self.tok = ahead
            self._ahead = None
        else:
            self.tok = self.lex.next()

    def _peek(self) -> tuple:
        if self._ahead is None:
            self._ahead = self.lex.next()
        return self._ahead

    def _fail(self, message: str, token: Optional[tuple] = None) -> None:
        token = token or self.tok
        raise ProtoSyntaxError(message, token[2], token[3], self.filename)

    def _unexpected(self, wanted: str) -> None:
        self._fail(f"expected {wanted}, found {_describe(self.tok)}")

    def _warn(self, message: str) -> None:
        if len(self.file.warnings) < MAX_WARNINGS:
            self.file.warnings.append(clip(message, 300))

    def _sym(self, value: str) -> bool:
        return self.tok[0] == "sym" and self.tok[1] == value

    def _kw(self, value: str) -> bool:
        return self.tok[0] == "ident" and self.tok[1] == value

    def _expect_sym(self, value: str) -> None:
        if not self._sym(value):
            self._unexpected(f"'{value}'")
        self._advance()

    def _expect_ident(self, what: str = "an identifier") -> str:
        if self.tok[0] != "ident":
            self._unexpected(what)
        value = self.tok[1]
        self._advance()
        return value

    def _expect_int(self, what: str = "an integer") -> int:
        if self.tok[0] != "int":
            self._unexpected(what)
        value = self.tok[1]
        self._advance()
        return value

    def _signed_int(self, what: str) -> int:
        if self._sym("-"):
            self._advance()
            return -self._expect_int(what)
        return self._expect_int(what)

    def _string_value(self) -> str:
        """One or more adjacent string literals, concatenated."""
        if self.tok[0] != "str":
            self._unexpected("a string literal")
        start = self.tok
        value = self.tok[1]
        self._advance()
        if self.tok[0] == "str":
            parts = [value]
            size = len(value)
            while self.tok[0] == "str":
                size += len(self.tok[1])
                if size > MAX_STRING_LITERAL:
                    self._fail(f"string literal is longer than {MAX_STRING_LITERAL} characters",
                               start)
                parts.append(self.tok[1])
                self._advance()
            value = "".join(parts)
        return value

    def _full_ident(self, what: str) -> str:
        parts = [self._expect_ident(what)]
        while self._sym("."):
            self._advance()
            parts.append(self._expect_ident(what))
            if len(parts) > MAX_NAME_PARTS:
                self._fail(f"name has more than {MAX_NAME_PARTS} components")
        return ".".join(parts)

    def _type_name(self) -> str:
        if self._sym("."):
            self._advance()
            return "." + self._full_ident("a type name")
        return self._full_ident("a type name")

    # -- options and constants

    def _option_name(self) -> str:
        parts: list[str] = []
        while True:
            if self._sym("("):
                self._advance()
                if self._sym("."):
                    self._advance()
                parts.append("(" + self._full_ident("an option name") + ")")
                self._expect_sym(")")
            else:
                parts.append(self._expect_ident("an option name"))
            if len(parts) > MAX_NAME_PARTS:
                self._fail(f"option name has more than {MAX_NAME_PARTS} components")
            if not self._sym("."):
                return ".".join(parts)
            self._advance()

    def _signed_scalar(self) -> Any:
        negative = self.tok[1] == "-"
        self._advance()
        kind, value = self.tok[0], self.tok[1]
        if kind in ("int", "float"):
            self._advance()
            return -value if negative else value
        if kind == "ident" and value in ("inf", "infinity", "nan"):
            self._advance()
            number = float("nan") if value == "nan" else float("inf")
            return -number if negative else number
        self._unexpected("a number")
        return None

    def _scalar(self) -> Any:
        kind, value = self.tok[0], self.tok[1]
        if kind == "str":
            return self._string_value()
        if kind in ("int", "float"):
            self._advance()
            return value
        if kind == "sym" and value in "+-":
            return self._signed_scalar()
        if kind == "ident":
            name = self._full_ident("a value")
            if name == "true":
                return True
            if name == "false":
                return False
            if name in ("inf", "nan"):
                return float(name)
            return name
        self._unexpected("a value")
        return None

    def _constant(self) -> Any:
        if self._sym("{"):
            return self._aggregate("}", 1)
        return self._scalar()

    def _bracket_name(self) -> str:
        """``[pkg.ext]`` or ``[type.example.com/pkg.Type]`` inside an aggregate."""
        self._advance()
        parts: list[str] = []
        while not self._sym("]"):
            kind, value = self.tok[0], self.tok[1]
            if kind == "ident" or (kind == "sym" and value in "./"):
                parts.append(value)
            else:
                self._unexpected("an extension name")
            if len(parts) > MAX_NAME_PARTS * 2:
                self._fail("extension name is too long")
            self._advance()
        self._advance()
        return "[" + "".join(parts) + "]"

    def _aggregate_value(self, depth: int) -> Any:
        if self._sym("{"):
            return self._aggregate("}", depth + 1)
        if self._sym("<"):
            return self._aggregate(">", depth + 1)
        if self._sym("["):
            if depth >= MAX_VALUE_DEPTH:
                self._fail(f"option value is nested deeper than {MAX_VALUE_DEPTH} levels")
            self._advance()
            items: list = []
            while not self._sym("]"):
                items.append(self._aggregate_value(depth + 1))
                if len(items) > MAX_VALUE_ITEMS:
                    self._fail(f"list value has more than {MAX_VALUE_ITEMS} items")
                if self._sym(","):
                    self._advance()
                elif not self._sym("]"):
                    self._unexpected("',' or ']'")
            self._advance()
            return items
        return self._scalar()

    def _aggregate(self, close: str, depth: int) -> dict:
        """A text-format message literal. Repeated names and list values become lists."""
        if depth > MAX_VALUE_DEPTH:
            self._fail(f"option value is nested deeper than {MAX_VALUE_DEPTH} levels")
        self._advance()
        out: dict = {}
        repeated: set[str] = set()
        count = 0
        while True:
            if self._sym(close):
                self._advance()
                return out
            if self._sym("["):
                name = self._bracket_name()
            elif self.tok[0] == "ident":
                name = self.tok[1]
                self._advance()
            else:
                self._unexpected(f"a field name or '{close}'")
            if self._sym(":"):
                self._advance()
                value = self._aggregate_value(depth)
            elif self._sym("{"):
                value = self._aggregate("}", depth + 1)
            elif self._sym("<"):
                value = self._aggregate(">", depth + 1)
            else:
                self._unexpected("':' or '{'")
            if self._sym(",") or self._sym(";"):
                self._advance()
            count += 1
            if count > MAX_VALUE_ITEMS:
                self._fail(f"aggregate value has more than {MAX_VALUE_ITEMS} entries")
            if name not in out:
                out[name] = value
                if isinstance(value, list):
                    repeated.add(name)
                continue
            if name not in repeated:
                out[name] = [out[name]]
                repeated.add(name)
            if isinstance(value, list):
                out[name].extend(value)
            else:
                out[name].append(value)

    def _option_statement(self) -> tuple:
        """``option name = value;`` with the current token on ``option``."""
        self._advance()
        name = self._option_name()
        self._expect_sym("=")
        value = self._constant()
        self._expect_sym(";")
        return name, _clean_value(value, _is_sensitive_name(_option_leaf(name)))

    def _bracket_options(self) -> list:
        """``[name = value, ...]`` with the current token on ``[``; values are raw."""
        self._advance()
        options: list = []
        if self._sym("]"):
            self._advance()
            return options
        while True:
            name = self._option_name()
            self._expect_sym("=")
            options.append((name, self._constant()))
            if len(options) > MAX_OPTIONS:
                self._fail(f"more than {MAX_OPTIONS} options in one list")
            if self._sym(","):
                self._advance()
                continue
            self._expect_sym("]")
            return options

    @staticmethod
    def _clean_options(raw: list, owner: str = "") -> list:
        owner_sensitive = _is_sensitive_name(owner)
        return [
            (name, _clean_value(
                value,
                _is_sensitive_name(_option_leaf(name)) or (owner_sensitive and name == "default")))
            for name, value in raw
        ]

    # -- file level

    def parse(self) -> ProtoFile:
        parsed = self.file
        while True:
            kind, value = self.tok[0], self.tok[1]
            if kind == "eof":
                break
            if kind == "sym" and value == ";":
                self._advance()
                continue
            if kind != "ident":
                self._unexpected("a top-level statement")
            if value in ("syntax", "edition"):
                self._syntax(value)
            elif value == "package":
                self._package()
            elif value == "import":
                self._import()
            elif value == "option":
                parsed.options.append(self._option_statement())
            elif value == "message":
                self._has_definitions = True
                parsed.messages.append(self._message(parsed.package, 1))
            elif value == "enum":
                self._has_definitions = True
                parsed.enums.append(self._enum(parsed.package))
            elif value == "service":
                self._has_definitions = True
                parsed.services.append(self._service())
            elif value == "extend":
                self._has_definitions = True
                self._extend(parsed.package, 1)
            else:
                self._unexpected("a top-level statement")
        if not self._has_syntax and self._has_definitions:
            self._warn("no syntax statement; parsed as proto2")
        if self._dropped_imports:
            self._warn(f"more than {MAX_IMPORTS} import statements; "
                       f"{self._dropped_imports} were not recorded")
        return parsed

    def _syntax(self, keyword: str) -> None:
        start = self.tok
        if self._has_syntax or self._has_definitions:
            self._fail(f"'{keyword}' must be the first statement of the file")
        self._advance()
        self._expect_sym("=")
        value = self._string_value()
        self._expect_sym(";")
        self._has_syntax = True
        if keyword == "edition":
            self.file.syntax = "editions"
            self.file.edition = clip(value, 20)
        elif value in ("proto2", "proto3"):
            self.file.syntax = value
        else:
            self._fail("unsupported syntax (expected \"proto2\" or \"proto3\")", start)

    def _package(self) -> None:
        start = self.tok
        if self._has_package:
            self._fail("package is declared more than once")
        if self._has_definitions:
            self._fail("package must be declared before any definition", start)
        self._advance()
        self.file.package = self._full_ident("a package name")
        self._expect_sym(";")
        self._has_package = True

    def _import(self) -> None:
        self._advance()
        kind = ""
        if self.tok[0] == "ident" and self.tok[1] in ("public", "weak", "option"):
            kind = self.tok[1]
            self._advance()
        path = self._string_value()
        self._expect_sym(";")
        if len(self.file.imports) >= MAX_IMPORTS:
            self._dropped_imports += 1
            return
        self.file.imports.append({"path": clip(_clean_text(path), 300), "kind": kind})

    # -- messages

    def _message(self, scope: str, depth: int) -> ProtoMessage:
        line = self.tok[2]
        self._advance()
        name = self._expect_ident("a message name")
        message = ProtoMessage(name=name, full_name=_join(scope, name),
                               syntax=self.file.syntax, line=line)
        self._message_body(message, depth)
        return message

    def _message_body(self, message: ProtoMessage, depth: int) -> None:
        if depth > MAX_NESTING:
            self._fail(f"messages are nested deeper than {MAX_NESTING} levels")
        self._expect_sym("{")
        while True:
            kind, value = self.tok[0], self.tok[1]
            if kind == "sym":
                if value == "}":
                    self._advance()
                    return
                if value == ";":
                    self._advance()
                    continue
                if value == ".":
                    self._field(message, "", "", depth)
                    continue
                self._unexpected("a field or '}'")
            if kind != "ident":
                self._unexpected("a field or '}'")
            if value == "message":
                message.messages.append(self._message(message.full_name, depth + 1))
            elif value == "enum":
                message.enums.append(self._enum(message.full_name))
            elif value == "option":
                option = self._option_statement()
                message.options.append(option)
                if option[0] == "deprecated":
                    message.deprecated = option[1] is True
            elif value == "oneof":
                self._oneof(message, depth)
            elif value == "reserved":
                self._reserved(message.reserved_ranges, message.reserved_names, False)
            elif value == "extensions":
                self._advance()
                self._ranges(message.extension_ranges, False)
                if self._sym("["):
                    self._bracket_options()
                self._expect_sym(";")
            elif value == "extend":
                self._extend(message.full_name, depth + 1)
            elif value in _LABELS:
                self._advance()
                self._field(message, value, "", depth)
            else:
                self._field(message, "", "", depth)

    def _field(self, message: Optional[ProtoMessage], label: str, oneof: str, depth: int,
               extendee: str = "", scope: str = "") -> None:
        """One field statement; the label, if any, is already consumed."""
        start = self.tok
        scope = message.full_name if message is not None else scope
        if self._kw("map") and self._peek()[0] == "sym" and self._peek()[1] == "<":
            parsed = self._map_field(label)
        elif self._kw("group"):
            parsed = self._group(message, label, scope, depth)
        else:
            type_name = self._type_name()
            name = self._expect_ident("a field name")
            self._expect_sym("=")
            number = self._expect_int("a field number")
            parsed = ProtoField(name=name, number=number, type_name=type_name, label=label,
                                kind="scalar" if type_name in _SCALARS else "unresolved",
                                line=start[2])
            raw = self._bracket_options() if self._sym("[") else []
            self._expect_sym(";")
            self._apply_field_options(parsed, raw)
        parsed.oneof = oneof
        parsed.extendee = extendee
        if not 1 <= parsed.number <= MAX_FIELD_NUMBER:
            self._warn(f"field '{parsed.name}' of {scope or 'the file'} has number "
                       f"{clip(parsed.number, 30)} outside 1..{MAX_FIELD_NUMBER}")
        if message is None:      # declared in an ``extend`` block
            self.file.extensions.append(parsed)
            return
        if any(existing.number == parsed.number for existing in message.fields[-64:]):
            self._warn(f"field number {clip(parsed.number, 30)} is used more than once "
                       f"in {message.full_name}")
        message.fields.append(parsed)
        if oneof:
            message.oneofs[oneof].append(parsed.name)

    def _apply_field_options(self, parsed: ProtoField, raw: list) -> None:
        parsed.options = self._clean_options(raw, parsed.name)
        for name, value in parsed.options:
            if name == "json_name" and isinstance(value, str):
                parsed.json_name = value[:MAX_IDENT_CHARS]
            elif name == "deprecated":
                parsed.deprecated = value is True
            elif name == "default":
                parsed.has_default = True
                parsed.default = value
            elif name == "packed" and isinstance(value, bool):
                parsed.packed = value
            elif name == "features.repeated_field_encoding" and isinstance(value, str):
                parsed.packed = value == "PACKED"
        if not parsed.json_name:
            parsed.json_name = _camel(parsed.name)

    def _map_field(self, label: str) -> ProtoField:
        start = self.tok
        self._advance()
        self._expect_sym("<")
        key_token = self.tok
        key_type = self._type_name()
        if key_type not in _MAP_KEY_TYPES:
            self._fail("map key type must be an integral, bool or string scalar", key_token)
        self._expect_sym(",")
        value_type = self._type_name()
        self._expect_sym(">")
        name = self._expect_ident("a field name")
        self._expect_sym("=")
        number = self._expect_int("a field number")
        parsed = ProtoField(
            name=name, number=number, type_name=f"map<{key_type}, {value_type}>", label="",
            kind="map", map_key_type=key_type, map_value_type=value_type,
            map_value_kind="scalar" if value_type in _SCALARS else "unresolved", line=start[2])
        raw = self._bracket_options() if self._sym("[") else []
        self._expect_sym(";")
        self._apply_field_options(parsed, raw)
        if label:
            self._warn(f"label '{label}' on map field '{name}' ignored")
        return parsed

    def _group(self, message: Optional[ProtoMessage], label: str, scope: str,
               depth: int) -> ProtoField:
        start = self.tok
        self._advance()
        name = self._expect_ident("a group name")
        self._expect_sym("=")
        number = self._expect_int("a field number")
        raw = self._bracket_options() if self._sym("[") else []
        group = ProtoMessage(name=name, full_name=_join(scope, name), syntax=self.file.syntax,
                             is_group=True, line=start[2])
        self._message_body(group, depth + 1)
        if message is not None:
            message.messages.append(group)
        parsed = ProtoField(name=name.lower(), number=number, type_name=name, label=label,
                            kind="group", resolved_type=group.full_name, line=start[2])
        self._apply_field_options(parsed, raw)
        return parsed

    def _oneof(self, message: ProtoMessage, depth: int) -> None:
        self._advance()
        name = self._expect_ident("a oneof name")
        message.oneofs.setdefault(name, [])
        self._expect_sym("{")
        while True:
            if self._sym("}"):
                self._advance()
                return
            if self._sym(";"):
                self._advance()
            elif self._kw("option"):
                self._option_statement()
            elif self.tok[0] == "ident" or self._sym("."):
                self._field(message, "", name, depth)
            else:
                self._unexpected("a oneof member or '}'")

    def _ranges(self, target: list, signed: bool) -> None:
        while True:
            start = self._signed_int("a number") if signed else self._expect_int("a number")
            end = start
            if self._kw("to"):
                self._advance()
                if self._kw("max"):
                    self._advance()
                    end = 2 ** 31 - 1 if signed else MAX_FIELD_NUMBER
                else:
                    end = self._signed_int("a number") if signed else self._expect_int("a number")
            target.append((start, end))
            if not self._sym(","):
                return
            self._advance()

    def _reserved(self, ranges: list, names: list, signed: bool) -> None:
        self._advance()
        if self.tok[0] == "int" or self._sym("-"):
            self._ranges(ranges, signed)
        else:
            while True:
                if self.tok[0] == "str":
                    names.append(clip(_clean_text(self._string_value()), MAX_IDENT_CHARS))
                else:
                    names.append(self._expect_ident("a reserved name or number"))
                if not self._sym(","):
                    break
                self._advance()
        self._expect_sym(";")

    def _extend(self, scope: str, depth: int) -> None:
        if depth > MAX_NESTING:
            self._fail(f"messages are nested deeper than {MAX_NESTING} levels")
        self._advance()
        extendee = self._type_name()
        self._expect_sym("{")
        while True:
            if self._sym("}"):
                self._advance()
                return
            if self._sym(";"):
                self._advance()
                continue
            if self.tok[0] != "ident" and not self._sym("."):
                self._unexpected("an extension field or '}'")
            label = ""
            if self.tok[1] in _LABELS:
                label = self.tok[1]
                self._advance()
            self._field(None, label, "", depth, extendee=extendee, scope=scope)

    # -- enums

    def _enum(self, scope: str) -> ProtoEnum:
        line = self.tok[2]
        self._advance()
        name = self._expect_ident("an enum name")
        parsed = ProtoEnum(name=name, full_name=_join(scope, name), line=line)
        self._expect_sym("{")
        seen: set[int] = set()
        aliased = False
        while True:
            if self._sym("}"):
                self._advance()
                break
            if self._sym(";"):
                self._advance()
                continue
            if self._kw("option"):
                option = self._option_statement()
                parsed.options.append(option)
                if option[0] == "allow_alias":
                    parsed.allow_alias = option[1] is True
                elif option[0] == "deprecated":
                    parsed.deprecated = option[1] is True
                continue
            if self._kw("reserved"):
                self._reserved(parsed.reserved_ranges, parsed.reserved_names, True)
                continue
            value_name = self._expect_ident("an enum value or '}'")
            self._expect_sym("=")
            number = self._signed_int("an enum number")
            options = self._clean_options(self._bracket_options()) if self._sym("[") else []
            self._expect_sym(";")
            aliased = aliased or number in seen
            seen.add(number)
            parsed.values.append(ProtoEnumValue(
                name=value_name, number=number,
                deprecated=_option(options, "deprecated") is True, options=options))
        if aliased and not parsed.allow_alias:
            self._warn(f"enum {parsed.full_name} reuses a number without allow_alias")
        return parsed

    # -- services

    def _service(self) -> ProtoService:
        line = self.tok[2]
        self._advance()
        name = self._expect_ident("a service name")
        service = ProtoService(name=name, full_name=_join(self.file.package, name), line=line)
        self._expect_sym("{")
        while True:
            if self._sym("}"):
                self._advance()
                return service
            if self._sym(";"):
                self._advance()
            elif self._kw("option"):
                option = self._option_statement()
                service.options.append(option)
                if option[0] == "deprecated":
                    service.deprecated = option[1] is True
            elif self._kw("rpc"):
                service.methods.append(self._rpc(service))
            else:
                self._unexpected("'rpc', 'option' or '}'")

    def _stream_flag(self) -> bool:
        if self._kw("stream"):
            ahead = self._peek()
            if ahead[0] == "ident" or (ahead[0] == "sym" and ahead[1] == "."):
                self._advance()
                return True
        return False

    def _rpc(self, service: ProtoService) -> ProtoMethod:
        line = self.tok[2]
        self._advance()
        name = self._expect_ident("a method name")
        self._expect_sym("(")
        client_streaming = self._stream_flag()
        input_type = self._type_name()
        self._expect_sym(")")
        if not self._kw("returns"):
            self._unexpected("'returns'")
        self._advance()
        self._expect_sym("(")
        server_streaming = self._stream_flag()
        output_type = self._type_name()
        self._expect_sym(")")
        method = ProtoMethod(
            name=name, full_name=_join(service.full_name, name), input_type=input_type,
            output_type=output_type, client_streaming=client_streaming,
            server_streaming=server_streaming, line=line)
        if self._sym("{"):
            self._advance()
            while True:
                if self._sym("}"):
                    self._advance()
                    break
                if self._sym(";"):
                    self._advance()
                elif self._kw("option"):
                    method.options.append(self._option_statement())
                else:
                    self._unexpected("'option' or '}'")
        else:
            self._expect_sym(";")
        method.deprecated = _option(method.options, "deprecated") is True
        method.http = self._http_rules(method)
        return method

    def _http_rules(self, method: ProtoMethod) -> list:
        """Flatten the method's ``google.api.http`` option into bindings."""
        merged: dict = {}
        for name, value in method.options:
            if name == _HTTP_OPTION and isinstance(value, dict):
                merged.update(value)
            elif name.startswith(_HTTP_OPTION + "."):
                key = name[len(_HTTP_OPTION) + 1:]
                if key in ("custom.kind", "custom.path"):
                    custom = merged.get("custom")
                    custom = dict(custom) if isinstance(custom, dict) else {}
                    custom[key[7:]] = value
                    merged["custom"] = custom
                else:
                    merged[key] = value
        if not merged:
            return []
        rules: list = []
        primary = _http_rule(merged)
        if primary is None:
            self._warn(f"google.api.http option of {method.full_name} has no usable pattern")
        else:
            rules.append(primary)
        extra = merged.get("additional_bindings")
        if isinstance(extra, dict):
            extra = [extra]
        if isinstance(extra, list):
            for item in extra[:MAX_BINDINGS]:
                rule = _http_rule(item) if isinstance(item, dict) else None
                if rule is None:
                    self._warn(f"an additional binding of {method.full_name} has no usable pattern")
                else:
                    rules.append(rule)
            if len(extra) > MAX_BINDINGS:
                self._warn(f"{method.full_name} has more than {MAX_BINDINGS} additional bindings; "
                           "the rest were ignored")
        return rules


def _http_rule(spec: dict) -> Optional[HttpRule]:
    body = spec.get("body")
    body = body[:MAX_IDENT_CHARS] if isinstance(body, str) else ""
    response_body = spec.get("response_body")
    response_body = response_body[:MAX_IDENT_CHARS] if isinstance(response_body, str) else ""
    for verb in _HTTP_VERBS:
        path = spec.get(verb)
        if isinstance(path, str) and path:
            return HttpRule(verb.upper(), path[:MAX_PATH_CHARS], body, response_body)
    custom = spec.get("custom")
    if isinstance(custom, dict):
        kind, path = custom.get("kind"), custom.get("path")
        if isinstance(kind, str) and isinstance(path, str) and path:
            kind = kind.strip().upper()
            if _HTTP_METHOD.fullmatch(kind):
                return HttpRule(kind, path[:MAX_PATH_CHARS], body, response_body, True)
    return None


# --------------------------------------------------------------------------- resolution

_BUILTIN: Optional[ProtoSet] = None


def _builtin() -> ProtoSet:
    """The built-in well-known types, parsed once from text embedded in this module."""
    global _BUILTIN
    if _BUILTIN is None:
        parsed = _Parser(_WELL_KNOWN_SOURCE, _WELL_KNOWN_FILE).parse()
        _BUILTIN = _build_set([parsed], use_builtin=False)
    return _BUILTIN


def _prefixes(scope: str) -> list:
    """Name prefixes to try for a reference made inside ``scope``, innermost first."""
    out = []
    while scope:
        out.append(scope + ".")
        scope = scope.rpartition(".")[0]
    out.append("")
    return out


def _slash_suffixes(path: str) -> list:
    """What follows each "/" of ``path`` (labels and import paths are short)."""
    out = []
    position = path.find("/")
    while position >= 0:
        out.append(path[position + 1:])
        position = path.find("/", position + 1)
    return out


def _all_messages(parsed: ProtoFile) -> list:
    """Every message of a file in declaration order, nested ones after their parent."""
    out: list = []
    stack = list(reversed(parsed.messages))
    while stack:
        message = stack.pop()
        out.append(message)
        stack.extend(reversed(message.messages))
    return out


def _build_set(files: list, use_builtin: bool = True) -> ProtoSet:
    proto_set = ProtoSet(use_builtin=use_builtin)
    seen_warnings: set[str] = set()

    def warn(message: str) -> None:
        message = clip(message, 300)
        if len(proto_set.warnings) < MAX_WARNINGS and message not in seen_warnings:
            seen_warnings.add(message)
            proto_set.warnings.append(message)

    per_file: list = []
    for parsed in files:
        proto_set.files[parsed.filename] = parsed
        label = parsed.filename or "<proto>"
        for message in parsed.warnings:
            warn(f"{label}: {message}")
        messages = _all_messages(parsed)
        per_file.append(messages)
        for message in messages:
            if message.full_name in proto_set.messages or message.full_name in proto_set.enums:
                warn(f"{message.full_name} is defined more than once; the first definition is used")
            else:
                proto_set.messages[message.full_name] = message
        for enum in parsed.enums + [e for message in messages for e in message.enums]:
            if enum.full_name in proto_set.messages or enum.full_name in proto_set.enums:
                warn(f"{enum.full_name} is defined more than once; the first definition is used")
            else:
                proto_set.enums[enum.full_name] = enum
        for service in parsed.services:
            if service.full_name in proto_set.services:
                warn(f"service {service.full_name} is defined more than once; "
                     "the first definition is used")
            else:
                proto_set.services[service.full_name] = service

    unresolved: set[str] = set()

    def resolve(ref: str, prefixes: list) -> tuple:
        if ref.startswith("."):
            candidates = (ref[1:],)
        else:
            candidates = [prefix + ref for prefix in prefixes]
        for candidate in candidates:
            if candidate in proto_set.messages:
                return "message", candidate
            if candidate in proto_set.enums:
                return "enum", candidate
        if use_builtin and candidates[-1].startswith("google.protobuf."):
            builtin = _builtin()
            name = candidates[-1]
            if name in builtin.messages:
                return "message", name
            if name in builtin.enums:
                return "enum", name
        if len(unresolved) < MAX_UNRESOLVED:
            unresolved.add(ref)
        return "unresolved", ""

    def resolve_field(target: ProtoField, prefixes: list) -> None:
        if target.kind == "map":
            if target.map_value_type not in _SCALARS:
                target.map_value_kind, target.map_value_resolved = resolve(
                    target.map_value_type, prefixes)
        elif target.kind not in ("scalar", "group"):
            target.kind, target.resolved_type = resolve(target.type_name, prefixes)

    for parsed, messages in zip(files, per_file):
        for message in messages:
            prefixes = _prefixes(message.full_name)
            for target in message.fields:
                resolve_field(target, prefixes)
        package_prefixes = _prefixes(parsed.package)
        for target in parsed.extensions:
            resolve_field(target, package_prefixes)
        for service in parsed.services:
            for method in service.methods:
                kind, name = resolve(method.input_type, package_prefixes)
                method.input_resolved = name if kind == "message" else ""
                kind, name = resolve(method.output_type, package_prefixes)
                method.output_resolved = name if kind == "message" else ""

    proto_set.unresolved_types = sorted(unresolved)
    if unresolved:
        shown = ", ".join(clip(name, 80) for name in proto_set.unresolved_types[:5])
        warn(f"{len(unresolved)} type reference(s) could not be resolved "
             f"(their files were not supplied): {shown}")
    # An import is satisfied when its path and a supplied name are equal or one is
    # a "/"-suffix of the other. Suffix sets keep this linear in the input.
    names = {name for name in proto_set.files if name}
    tails = set(names)
    for name in names:
        tails.update(_slash_suffixes(name))
    missing: set[str] = set()
    for parsed in files:
        for item in parsed.imports:
            path = item["path"]
            if path in tails or path in missing:
                continue
            if not any(tail in names for tail in _slash_suffixes(path)):
                missing.add(path)
    proto_set.missing_imports = sorted(missing)[:MAX_UNRESOLVED]
    return proto_set


def _as_proto_set(value: Any) -> ProtoSet:
    if isinstance(value, ProtoSet):
        return value
    if isinstance(value, ProtoFile):
        return _build_set([value])
    raise ValueError("proto_set must be a ProtoSet (from merge_protos) or a ProtoFile")


def _find_message(proto_set: ProtoSet, name: Any) -> ProtoMessage:
    """Look a message up by full name, or by an unambiguous trailing name."""
    if not isinstance(name, str) or not name:
        raise ValueError("message_type must be a non-empty string")
    found = proto_set.find_message(name)
    if found is not None:
        return found
    suffix = "." + name.lstrip(".")
    matches = [full for full in proto_set.messages if full.endswith(suffix)]
    if len(matches) == 1:
        return proto_set.messages[matches[0]]
    if matches:
        raise ValueError(f"message type {clip(name, 80)!r} is ambiguous; use the full name")
    raise ValueError(f"message type {clip(name, 80)!r} is not defined in the proto set")


# --------------------------------------------------------------------------- public parsing

def parse_proto(text: Any, *, filename: str = "") -> ProtoFile:
    """Parse one ``.proto`` file (``str`` or UTF-8 ``bytes``).

    Type references that the file itself (or the built-in well-known types) can
    satisfy are resolved; the rest keep ``kind == "unresolved"`` until the file is
    merged with its imports by :func:`merge_protos`. ``filename`` is a label for
    error messages only; nothing is read from disk.

    Raises :class:`ProtoSyntaxError` (an :class:`ImportError_` with ``line`` and
    ``column``; both are 0 for a whole-file problem) for text that does not
    parse, is not UTF-8 or exceeds a cap, and a plain :class:`ImportError_` for
    input that is not text at all.
    """
    parsed = _parse(text, filename)
    _build_set([parsed])
    return parsed


def _parse(text: Any, filename: Any) -> ProtoFile:
    label = clip(filename, 200) if isinstance(filename, str) else ""
    source = _decode_text(text, label)
    try:
        return _Parser(source, label).parse()
    except RecursionError:  # pragma: no cover - nesting caps keep the parser shallow
        raise ProtoSyntaxError("file is nested too deeply", 0, 0, label) from None


def merge_protos(files: Any) -> ProtoSet:
    """Parse ``{name: text}`` as one set and resolve types across the files.

    Files are processed in name order, so the result does not depend on the
    order of the mapping. Imports are matched against the supplied names for
    the ``missing_imports`` list only. Raises :class:`ImportError_` for an
    unusable mapping and :class:`ProtoSyntaxError` for a file that does not parse.
    """
    if not isinstance(files, dict):
        raise ImportError_("expected a mapping of file name to proto text")
    if len(files) > MAX_FILES:
        raise ImportError_(f"more than {MAX_FILES} proto files")
    total = 0
    labelled: dict[str, Any] = {}
    for name, text in files.items():
        if not isinstance(name, str):
            raise ImportError_("proto file names must be strings")
        label = clip(name, 200)
        if label in labelled:
            raise ImportError_(f"duplicate proto file name {label!r}")
        if not isinstance(text, (str, bytes, bytearray)):
            raise ImportError_(f"proto file {label!r}: expected text, got {type(text).__name__}")
        total += len(text)
        if total > MAX_TOTAL_PROTO_CHARS:
            raise ImportError_(f"proto files exceed {MAX_TOTAL_PROTO_CHARS} characters in total")
        labelled[label] = text
    return _build_set([_parse(labelled[name], name) for name in sorted(labelled)])


# --------------------------------------------------------------------------- templates

def _base_url(base_url: Any) -> str:
    if base_url is None:
        return ""
    if not isinstance(base_url, str):
        raise ValueError("base_url must be a string")
    text = base_url.strip()
    problem = "base_url must be an absolute http(s) URL without credentials, query or fragment"
    if (not text or len(text) > MAX_URL_CHARS or "\\" in text
            or any(ord(c) <= 32 or ord(c) == 127 for c in text)):
        raise ValueError(problem)
    try:
        text.encode("utf-8")
        parts = urlsplit(text)
        host = parts.hostname
        parts.port  # raises ValueError when the port is not numeric
    except ValueError:  # includes UnicodeEncodeError for lone surrogates
        raise ValueError(problem) from None
    if (parts.scheme.lower() not in ("http", "https") or not host or "@" in parts.netloc
            or "?" in text or "#" in text or any(c in host for c in "{}<>\"'|^`%")):
        raise ValueError(problem)
    path = quote(parts.path, safe=_PATH_SAFE, errors="replace").rstrip("/")
    return f"{parts.scheme.lower()}://{parts.netloc}{path}"


def _dump(value: Any, indent: Optional[int] = 2) -> str:
    separators = (",", ":") if indent is None else None
    return json.dumps(value, indent=indent, separators=separators)


def _words(name: str) -> list:
    return [word.lower() for word in _WORD.findall(name[:200])]


def _is_identifier(name: str, type_name: str) -> bool:
    if type_name not in _INT_TYPES and type_name != "string":
        return False
    words = _words(name)
    if words and words[-1] in _ID_WORDS:
        return True
    return type_name == "string" and name.lower() in _RESOURCE_NAMES


def _by_parent(paths: Any) -> dict:
    """Field paths grouped as ``parent path -> names of its bound children``."""
    out: dict = {}
    for path in paths:
        out.setdefault(path[:-1], set()).add(path[-1])
    return out


def _placeholder_text(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if value is None:
        return ""
    if isinstance(value, float):
        return "0"
    return str(value)


class _Templater:
    """Builds request templates and the per-method inventory for one import."""

    def __init__(self, proto_set: ProtoSet, result: ImportResult, base: str, scope: Any,
                 mode: str):
        self.proto_set = proto_set
        self.result = result
        self.base = base
        self.scope = scope
        self.mode = mode
        self.nodes_left = 0                 # example-data budget of the current method
        self._granted = 0
        self.total_nodes_left = MAX_TOTAL_SKELETON_NODES
        self.checklist_left = MAX_TOTAL_CHECKLIST_NODES
        self.out_of_scope = 0
        self.rest_templates = 0
        self.grpc_templates = 0
        self._warned: set[str] = set(result.warnings)
        self._names: dict[int, dict] = {}

    def warn(self, message: str) -> None:
        message = clip(message, 300)
        if len(self._warned) < MAX_WARNINGS and message not in self._warned:
            self._warned.add(message)
            self.result.warnings.append(message)

    def names(self, message: ProtoMessage) -> dict:
        found = self._names.get(id(message))
        if found is None:
            found = {}
            for candidate in message.fields:
                found.setdefault(candidate.name, candidate)
            self._names[id(message)] = found
        return found

    def spend(self) -> bool:
        self.nodes_left -= 1
        return self.nodes_left >= 0

    def settle_budget(self) -> None:
        """Charge what the last method used against the per-import total."""
        self.total_nodes_left -= self._granted - max(self.nodes_left, 0)
        self._granted = self.nodes_left = 0

    def start_budget(self) -> None:
        """Give the next method its share of what is left of the per-import total."""
        self.settle_budget()
        self._granted = self.nodes_left = min(MAX_SKELETON_NODES, self.total_nodes_left)

    # -- JSON skeletons

    def message_skeleton(self, message: Optional[ProtoMessage], depth: int, active: frozenset,
                         exclude: Any, path: tuple) -> Any:
        if message is None:
            return {}
        special = _WKT_JSON.get(message.full_name)
        if special is not None:
            return special()
        if depth >= MAX_SKELETON_DEPTH or message.full_name in active:
            return {}
        active = active | {message.full_name}
        hidden, used_oneofs = self.bound_here(message, exclude, path)
        out: dict = {}
        for candidate in message.fields:
            if not self.spend():        # charged first: skipped fields cost a visit too
                break
            if candidate.kind == "group" or candidate.name in hidden:
                continue
            if candidate.oneof:
                if candidate.oneof in used_oneofs:
                    continue
                used_oneofs.add(candidate.oneof)
            out[candidate.json_name] = self.field_skeleton(candidate, depth, active, exclude,
                                                           path + (candidate.name,))
        return out

    def bound_here(self, message: ProtoMessage, exclude: Any, path: tuple) -> tuple:
        """(names bound elsewhere, oneofs they belong to) for the message at ``path``.

        ``exclude`` maps a parent path to the child names already carried by the
        URL path or the body field.
        """
        hidden = exclude.get(path, ()) if exclude else ()
        used_oneofs: set = set()
        if hidden:
            names = self.names(message)
            for name in hidden:
                found = names.get(name)
                if found is not None and found.oneof:
                    used_oneofs.add(found.oneof)
        return hidden, used_oneofs

    def field_skeleton(self, target: ProtoField, depth: int, active: frozenset, exclude: Any,
                       path: tuple) -> Any:
        if target.kind == "map":
            value = self.single(target.map_value_kind, target.map_value_type,
                                target.map_value_resolved, depth, active, None, path)
            return {_MAP_KEY_JSON.get(target.map_key_type, "0"): value}
        value = self.single(target.kind, target.type_name, target.resolved_type, depth, active,
                            exclude, path)
        return [value] if target.label == "repeated" else value

    def single(self, kind: str, type_name: str, resolved: str, depth: int, active: frozenset,
               exclude: Any, path: tuple) -> Any:
        if kind == "scalar":
            return _SCALAR_JSON[type_name]
        if kind == "enum":
            return self.enum_placeholder(resolved)
        if kind == "message":
            return self.message_skeleton(self.proto_set.find_message(resolved), depth + 1, active,
                                         exclude, path)
        return None      # unresolved type: its shape is unknown

    def enum_placeholder(self, resolved: str) -> Any:
        if resolved == "google.protobuf.NullValue":
            return None
        enum = self.proto_set.find_enum(resolved)
        if enum is None or not enum.values:
            return 0
        for value in enum.values:
            if value.number == 0:
                return value.name
        return enum.values[0].name

    # -- HTTP rule templates

    def field_at(self, message: Optional[ProtoMessage], parts: tuple) -> Optional[ProtoField]:
        current = message
        found = None
        for index, part in enumerate(parts):
            if current is None:
                return None
            found = self.names(current).get(part)
            if found is None:
                return None
            if index < len(parts) - 1:
                current = (self.proto_set.find_message(found.resolved_type)
                           if found.kind == "message" else None)
        return found

    def path_placeholder(self, message: Optional[ProtoMessage], parts: tuple) -> tuple:
        """(placeholder text, numbered?) for a path variable bound to ``parts``."""
        target = self.field_at(message, parts)
        if target is not None and target.label != "repeated":
            if target.kind == "scalar":
                if target.type_name in _INT_TYPES:
                    return "1", False
                if target.type_name == "bool":
                    return "true", False
            elif target.kind == "enum":
                return _placeholder_text(self.enum_placeholder(target.resolved_type)), False
        return "_".join(parts).upper()[:80], True

    def fill_path(self, template: str, message: Optional[ProtoMessage],
                  label: str) -> Optional[tuple]:
        """(filled path, bound field paths, placeholder records) or None when unusable."""
        if (not template.startswith("/") or len(template) > MAX_PATH_CHARS
                or any(ord(c) <= 32 or ord(c) == 127 for c in template)):
            return None
        out: list[str] = []
        bound: list[tuple] = []
        records: list[dict] = []
        position = 0
        for found in _PATH_VAR.finditer(template):
            literal = template[position:found.start()]
            if "{" in literal or "}" in literal:
                return None
            out.append(self.literal(literal))
            parts = tuple(found.group(1).split("."))
            if not all(parts) or len(parts) > MAX_NAME_PARTS:
                return None
            if message is not None and self.field_at(message, parts) is None:
                self.warn(f"HTTP path variable '{found.group(1)}' of {label} is not a field "
                          f"of {message.full_name}")
            base, numbered = self.path_placeholder(message, parts)
            pattern = found.group(2)
            if pattern is None:
                text = base
            else:
                segments = pattern.split("/")
                wildcards = sum(1 for segment in segments if segment in ("*", "**"))
                index = 0
                filled = []
                for segment in segments:
                    if segment in ("*", "**"):
                        index += 1
                        filled.append(f"{base}_{index}" if numbered and wildcards > 1 else base)
                    else:
                        filled.append(quote(segment, safe=_PATH_SAFE, errors="replace"))
                text = "/".join(filled)
            out.append(text)
            bound.append(parts)
            records.append({"field": found.group(1), "pattern": pattern or "", "placeholder": text})
            position = found.end()
        tail = template[position:]
        if "{" in tail or "}" in tail:
            return None
        out.append(self.literal(tail))
        return "".join(out), bound, records

    @staticmethod
    def literal(text: str) -> str:
        if "*" in text:      # unbound wildcards outside a variable
            text = "/".join("ANY" if segment in ("*", "**") else segment
                            for segment in text.split("/"))
        return quote(text, safe=_PATH_SAFE, errors="replace")

    def query_params(self, message: Optional[ProtoMessage], exclude: dict) -> list:
        out: list[tuple] = []
        if message is None:
            return out

        def walk(current: ProtoMessage, prefix: str, path: tuple, depth: int,
                 active: frozenset) -> None:
            hidden, used = self.bound_here(current, exclude, path)
            for candidate in current.fields:
                if len(out) >= MAX_QUERY_PARAMS or not self.spend():
                    return
                field_path = path + (candidate.name,)
                if candidate.name in hidden or candidate.kind in ("map", "group", "unresolved"):
                    continue
                if candidate.oneof:
                    if candidate.oneof in used:
                        continue
                    used.add(candidate.oneof)
                name = prefix + candidate.json_name
                if candidate.kind == "message":
                    special = _WKT_JSON.get(candidate.resolved_type)
                    if special is not None:
                        value = special()
                        if isinstance(value, (str, int, float)):      # scalar JSON forms only
                            out.append((name, _placeholder_text(value)))
                        continue
                    nested = self.proto_set.find_message(candidate.resolved_type)
                    if (nested is not None and depth < MAX_QUERY_DEPTH
                            and nested.full_name not in active):
                        walk(nested, name + ".", field_path, depth + 1,
                             active | {nested.full_name})
                    continue
                if candidate.kind == "enum":
                    value = self.enum_placeholder(candidate.resolved_type)
                else:
                    value = _SCALAR_JSON[candidate.type_name]
                out.append((name, _placeholder_text(value)))

        walk(message, "", (), 1, frozenset({message.full_name}))
        return out

    def rest_request(self, method: ProtoMethod, service: ProtoService, rule: HttpRule,
                     index: int, message: Optional[ProtoMessage]) -> Optional[tuple]:
        """(request, binding record) for one HTTP binding, or None when it is unusable."""
        label = f"{service.full_name}/{method.name}"
        filled = self.fill_path(rule.path, message, label)
        if filled is None:
            self.result.skip(f"{rule.method} {rule.path}", "invalid HTTP path template")
            return None
        path, bound, records = filled
        exclude = _by_parent(bound)
        body: Optional[str] = None
        if rule.body == "*":
            body = _dump(self.message_skeleton(message, 0, frozenset(), exclude, ()))
        elif rule.body:
            target = self.names(message).get(rule.body) if message is not None else None
            if target is None:
                if message is not None:
                    self.warn(f"HTTP body field '{clip(rule.body, 60)}' of {label} is not a "
                              f"field of {message.full_name}")
                body = "{}"
            else:
                body = _dump(self.field_skeleton(target, 0, frozenset(), exclude, (target.name,)))
            exclude.setdefault((), set()).add(rule.body)
        query = [] if rule.body == "*" else self.query_params(message, exclude)
        url = self.base + path
        if query:
            with_query = f"{url}?{urlencode(query, errors='replace')}"
            if len(with_query) <= MAX_URL_CHARS:
                url = with_query
            else:
                self.warn(f"query string of {label} exceeded the URL cap and was dropped")
        headers = {"Content-Type": "application/json"} if body is not None else {}
        name = label if index == 0 else f"{label} (binding {index + 1})"
        tags = (service.name, "rest") + (("deprecated",) if method.deprecated else ())
        request = ImportedRequest(method=rule.method, url=url, headers=headers, body=body,
                                  name=name, source=SOURCE, tags=tags)
        record = {"kind": "rest", "method": rule.method, "url": clip(url, 2000),
                  "path_parameters": records, "query_parameters": [key for key, _ in query]}
        return request, record

    def grpc_request(self, method: ProtoMethod, service: ProtoService,
                     message: Optional[ProtoMessage], filename: str) -> tuple:
        label = f"{service.full_name}/{method.name}"
        skeleton = self.message_skeleton(message, 0, frozenset(), None, ())
        url = f"{self.base}/{label}"
        tags = (service.name, "grpc-web") + (("deprecated",) if method.deprecated else ())
        request = ImportedRequest(
            method="POST", url=url, headers={"Content-Type": "application/json"},
            body=_dump(skeleton), name=label, source=SOURCE, tags=tags)
        return request, {"kind": "grpc-web", "method": "POST", "url": clip(url, 2000)}, \
            self.grpcurl(label, skeleton, filename)

    def grpcurl(self, label: str, skeleton: Any, filename: str) -> str:
        """The equivalent ``grpcurl`` command, quoted for a POSIX shell. Text only."""
        parts = urlsplit(self.base)
        host = parts.hostname or ""
        host = f"[{host}]" if ":" in host else host
        port = parts.port or (443 if parts.scheme == "https" else 80)
        command = ["grpcurl"]
        if parts.scheme == "http":
            command.append("-plaintext")
        if filename:
            command += ["-import-path", ".", "-proto", filename]
        command += ["-d", _dump(skeleton, None), f"{host}:{port}", label]
        return " ".join(shlex.quote(part) for part in command)

    # -- checklist

    def checklist(self, message: Optional[ProtoMessage], bound: set) -> dict:
        out: dict = {"identifier_fields": [], "free_text_fields": [], "bytes_fields": [],
                     "deprecated_fields": [], "oneof_groups": [], "truncated": False}
        if message is None:
            return out
        granted = min(MAX_SKELETON_NODES, self.checklist_left)
        budget = [granted]

        def add(key: str, path: str, type_name: str) -> None:
            if len(out[key]) < MAX_CHECKLIST_ITEMS:
                out[key].append({"field": path, "type": type_name})
            else:
                out["truncated"] = True

        def classify(path: str, raw_path: tuple, name: str, kind: str, type_name: str) -> None:
            if kind != "scalar":
                return
            if type_name == "bytes":
                add("bytes_fields", path, type_name)
            elif raw_path in bound or _is_identifier(name, type_name):
                add("identifier_fields", path, type_name)
            elif type_name == "string":
                add("free_text_fields", path, type_name)

        def walk(current: ProtoMessage, prefix: str, raw: tuple, depth: int,
                 active: frozenset) -> None:
            for name, members in current.oneofs.items():
                budget[0] -= 1
                if budget[0] < 0:
                    return
                if not members:
                    continue
                if len(out["oneof_groups"]) < MAX_CHECKLIST_ITEMS:
                    out["oneof_groups"].append(
                        {"oneof": prefix + name, "fields": list(members[:MAX_CHECKLIST_ITEMS])})
                else:
                    out["truncated"] = True
            for candidate in current.fields:
                budget[0] -= 1
                if budget[0] < 0:
                    return
                suffix = "[]" if candidate.label == "repeated" else (
                    "{}" if candidate.kind == "map" else "")
                path = prefix + candidate.name + suffix
                raw_path = raw + (candidate.name,)
                if candidate.deprecated:
                    add("deprecated_fields", path, candidate.type_name)
                if candidate.kind == "map":
                    kind, type_name, resolved = (candidate.map_value_kind,
                                                 candidate.map_value_type,
                                                 candidate.map_value_resolved)
                else:
                    kind, type_name, resolved = (candidate.kind, candidate.type_name,
                                                 candidate.resolved_type)
                if kind == "message":
                    nested = self.proto_set.find_message(resolved)
                    if (nested is not None and depth < MAX_CHECKLIST_DEPTH
                            and nested.full_name not in active
                            and nested.full_name not in _WKT_JSON):
                        walk(nested, path + ".", raw_path, depth + 1,
                             active | {nested.full_name})
                else:
                    classify(path, raw_path, candidate.name, kind, type_name)

        walk(message, "", (), 1, frozenset({message.full_name}))
        self.checklist_left -= granted - max(budget[0], 0)
        if budget[0] < 0:
            out["truncated"] = True
            if self.checklist_left <= 0:
                self.warn("field checklist budget exhausted; later checklists are incomplete")
        return out

    # -- one method

    def method_entry(self, method: ProtoMethod, service: ProtoService, filename: str) -> dict:
        label = f"{service.full_name}/{method.name}"
        message = (self.proto_set.find_message(method.input_resolved)
                   if method.input_resolved else None)
        entry = method.to_dict()
        entry["grpc_path"] = "/" + label
        entry["streaming"] = method.streaming
        entry["templates"] = []
        entry["skip_reason"] = ""
        bound: set = set()
        for rule in method.http:
            for found in _PATH_VAR.finditer(rule.path[:MAX_PATH_CHARS]):
                bound.add(tuple(found.group(1).split(".")))
        entry["checklist"] = self.checklist(message, bound)
        if not method.input_resolved:
            self.warn(f"request type '{clip(method.input_type, 80)}' of {label} is not defined "
                      "in the supplied files; its template body is empty")

        if not self.base:
            entry["skip_reason"] = "no base_url"
            return entry
        if method.streaming:
            entry["skip_reason"] = "streaming method"
            self.result.skip(label, "streaming method: listed without a template")
            return entry

        self.start_budget()
        want_rest = self.mode in ("auto", "rest", "both") and bool(method.http)
        want_grpc = self.mode in ("grpc", "both") or (self.mode == "auto" and not method.http)
        candidates: list = []
        if want_rest:
            for index, rule in enumerate(method.http):
                built = self.rest_request(method, service, rule, index, message)
                if built is not None:
                    candidates.append(built + ("",))
        if want_grpc:
            candidates.append(self.grpc_request(method, service, message, filename))
        if not candidates:
            entry["skip_reason"] = "no usable template" if method.http else "no HTTP annotation"
            return entry

        reasons: list[str] = []
        for request, record, grpcurl in candidates:
            if len(request.url) > MAX_URL_CHARS:
                self.result.skip(f"{request.method} {request.url}", "URL could not be built")
                reasons.append("URL could not be built")
            elif not in_scope(request.url, self.scope):
                self.out_of_scope += 1
                self.result.skip(f"{request.method} {request.url}", "out of scope")
                reasons.append("out of scope")
            elif len(self.result.requests) >= MAX_TEMPLATES:
                reasons.append("template limit reached")
            else:
                self.result.requests.append(request)
                entry["templates"].append(record)
                if record["kind"] == "rest":
                    self.rest_templates += 1
                else:
                    self.grpc_templates += 1
                    entry["grpcurl"] = grpcurl
        if not entry["templates"] and reasons:
            entry["skip_reason"] = reasons[0]
        return entry


def import_proto(text_or_files: Any, *, base_url: Optional[str] = None, scope: Any = None,
                 mode: str = "auto") -> ImportResult:
    """Build a gRPC service inventory and request templates from proto text.

    ``text_or_files`` is one file (``str`` / ``bytes``), a ``{name: text}`` mapping,
    or an already built :class:`ProtoSet`. The inventory in ``meta`` is always
    produced. Request templates are produced only when ``base_url`` is given; with
    a ``scope``, a template whose URL it does not allow goes to ``skipped``.

    ``mode`` selects the templates for unary methods:

    * ``"auto"`` - a REST request per ``google.api.http`` binding where a method
      has one, otherwise a gRPC-Web / Connect-style JSON request
      (``POST <base_url>/<package.Service>/<Method>``);
    * ``"rest"`` - REST requests only;
    * ``"grpc"`` - the JSON gRPC request for every unary method;
    * ``"both"`` - both kinds.

    Streaming methods are listed without a template. Each method entry carries a
    ``checklist`` of request fields to look at first (identifiers, free text,
    bytes, deprecated fields, oneof groups); these are review priorities, not
    findings, and ``checklist["truncated"]`` says when a list or the per-import
    budget was cut short. Raises :class:`ImportError_` (usually a
    :class:`ProtoSyntaxError`) for unusable input and ``ValueError`` for an
    invalid ``base_url`` or ``mode``.
    """
    if mode not in MODES:
        raise ValueError(f"mode must be one of {', '.join(MODES)}")
    base = _base_url(base_url)
    if isinstance(text_or_files, ProtoSet):
        proto_set = text_or_files
    elif isinstance(text_or_files, dict):
        proto_set = merge_protos(text_or_files)
    elif isinstance(text_or_files, (str, bytes, bytearray)):
        proto_set = merge_protos({"": text_or_files})
    else:
        raise ImportError_("expected proto text (str or bytes) or a mapping of file name to text")
    files = list(proto_set.files.values())
    if not any(f.messages or f.enums or f.services or f.imports or f.options or f.package
               or f.extensions for f in files):
        raise ImportError_("proto text is empty")

    result = ImportResult(source=SOURCE)
    result.warnings.extend(proto_set.warnings[:MAX_WARNINGS])
    templater = _Templater(proto_set, result, base, scope, mode)
    services: list = []
    counts = {"methods": 0, "unary_methods": 0, "streaming_methods": 0, "http_bindings": 0,
              "deprecated_methods": 0}
    for parsed in files:
        for service in parsed.services:
            methods = []
            for method in service.methods:
                methods.append(templater.method_entry(method, service, parsed.filename))
                counts["methods"] += 1
                counts["streaming_methods" if method.streaming else "unary_methods"] += 1
                counts["http_bindings"] += len(method.http)
                counts["deprecated_methods"] += 1 if method.deprecated else 0
            services.append({
                "name": service.name,
                "full_name": service.full_name,
                "file": parsed.filename,
                "deprecated": service.deprecated,
                "options": _pairs(service.options),
                "line": service.line,
                "methods": methods,
            })
    if not services:
        templater.warn("no service definitions found")
    if base and len(result.requests) >= MAX_TEMPLATES:
        templater.warn(f"template limit of {MAX_TEMPLATES} reached; later methods have none")
    templater.settle_budget()
    if templater.total_nodes_left <= 0:
        templater.warn("example data budget exhausted; later request bodies are shallow")

    total_fields = 0
    deprecated_fields = 0
    for message in proto_set.messages.values():
        total_fields += len(message.fields)
        deprecated_fields += sum(1 for f in message.fields if f.deprecated)
    counts.update({
        "files": len(files),
        "messages": len(proto_set.messages),
        "enums": len(proto_set.enums),
        "services": len(services),
        "fields": total_fields,
        "deprecated_fields": deprecated_fields,
        "imported": len(result.requests),
        "rest_templates": templater.rest_templates,
        "grpc_templates": templater.grpc_templates,
        "out_of_scope": templater.out_of_scope,
    })
    result.meta = {
        "format": "proto",
        "mode": mode,
        "base_url": base,
        "files": [{
            "name": parsed.filename,
            "syntax": parsed.syntax,
            "edition": parsed.edition,
            "package": parsed.package,
            "imports": [dict(item) for item in parsed.imports],
            "options": _pairs(parsed.options),
        } for parsed in files],
        "services": services,
        "messages": list(proto_set.messages)[:MAX_META_NAMES],
        "enums": list(proto_set.enums)[:MAX_META_NAMES],
        "unresolved_types": [clip(name, 200) for name in proto_set.unresolved_types],
        "missing_imports": list(proto_set.missing_imports),
        "counts": dict(sorted(counts.items())),
    }
    return result


# --------------------------------------------------------------------------- wire decoding

class _DecodeContext:
    __slots__ = ("left", "max_depth", "proto_set", "_numbers", "_enum_names")

    def __init__(self, max_depth: int, proto_set: Optional[ProtoSet]):
        self.left = MAX_DECODE_FIELDS
        self.max_depth = max_depth
        self.proto_set = proto_set
        self._numbers: dict[int, dict] = {}
        self._enum_names: dict[str, dict] = {}

    def numbers(self, message: ProtoMessage) -> dict:
        found = self._numbers.get(id(message))
        if found is None:
            found = {}
            for candidate in message.fields:
                found.setdefault(candidate.number, candidate)
            self._numbers[id(message)] = found
        return found

    def enum_name(self, resolved: str, number: int) -> Any:
        names = self._enum_names.get(resolved)
        if names is None:
            names = {}
            enum = self.proto_set.find_enum(resolved) if self.proto_set is not None else None
            for value in enum.values if enum is not None else ():
                names.setdefault(value.number, value.name)
            self._enum_names[resolved] = names
        return names.get(number, number)

    def spend(self, amount: int) -> None:
        self.left -= amount
        if self.left < 0:
            raise ProtoDecodeError(
                f"message has more than {MAX_DECODE_FIELDS} wire fields; decode a smaller part")


def _split(data: bytes, pos: int, end: int, ctx: _DecodeContext, strict: bool = False) -> list:
    """Split ``data[pos:end]`` into ``(number, wire_type, a, b)`` records.

    For varint and fixed-width fields ``a`` is the unsigned value; for
    length-delimited fields ``a`` and ``b`` delimit the payload. Raises
    :class:`_WireError` when the range is not a well-formed message; nothing is
    allocated for a declared length, which is only compared with what is left.

    ``strict`` also rejects varints that are not in their shortest form. The
    schema-less guess uses it, so bytes it presents as a nested message always
    re-encode to the same bytes.
    """
    out: list = []
    append = out.append
    limit = ctx.left
    try:
        while pos < end:
            start = pos
            byte = data[pos]
            pos += 1
            if byte < 0x80:
                tag = byte
            else:
                tag = byte & 0x7F
                shift = 7
                while True:
                    if pos >= end:
                        raise _WireError("truncated field tag", start)
                    byte = data[pos]
                    pos += 1
                    tag |= (byte & 0x7F) << shift
                    if byte < 0x80:
                        break
                    shift += 7
                    if shift > 28:
                        raise _WireError("field tag is too long", start)
                if strict and byte == 0:
                    raise _WireError("field tag is not in its shortest form", start)
            number = tag >> 3
            wire_type = tag & 7
            if number == 0 or number > MAX_FIELD_NUMBER:
                raise _WireError(f"invalid field number {number}", start)
            if wire_type == 0:
                value = 0
                shift = 0
                while True:
                    if pos >= end:
                        raise _WireError("truncated varint", start)
                    byte = data[pos]
                    pos += 1
                    value |= (byte & 0x7F) << shift
                    if byte < 0x80:
                        break
                    shift += 7
                    if shift > 63:
                        raise _WireError("varint is longer than 10 bytes", start)
                if strict and ((byte == 0 and shift) or value > _MASK64):
                    raise _WireError("varint is not in its shortest form", start)
                append((number, 0, value & _MASK64, 0))
            elif wire_type == 2:
                length = 0
                shift = 0
                while True:
                    if pos >= end:
                        raise _WireError("truncated length", start)
                    byte = data[pos]
                    pos += 1
                    length |= (byte & 0x7F) << shift
                    if byte < 0x80:
                        break
                    shift += 7
                    if shift > 63:
                        raise _WireError("length varint is longer than 10 bytes", start)
                if strict and byte == 0 and shift:
                    raise _WireError("length is not in its shortest form", start)
                if length > end - pos:
                    raise _WireError(
                        f"declared length {length} exceeds the {end - pos} bytes remaining", start)
                append((number, 2, pos, pos + length))
                pos += length
            elif wire_type == 1:
                if end - pos < 8:
                    raise _WireError("truncated 64-bit value", start)
                append((number, 1, int.from_bytes(data[pos:pos + 8], "little"), 0))
                pos += 8
            elif wire_type == 5:
                if end - pos < 4:
                    raise _WireError("truncated 32-bit value", start)
                append((number, 5, int.from_bytes(data[pos:pos + 4], "little"), 0))
                pos += 4
            elif wire_type in (3, 4):
                raise _WireError("group wire type (3/4) is not supported", start)
            else:
                raise _WireError(f"invalid wire type {wire_type}", start)
            if len(out) > limit:
                break
    finally:
        ctx.spend(len(out))
    return out


def _float_json(value: float) -> Any:
    if value != value:
        return "NaN"
    if value == float("inf"):
        return "Infinity"
    if value == float("-inf"):
        return "-Infinity"
    return value


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _raw_len(data: bytes, start: int, stop: int, depth: int, ctx: _DecodeContext) -> dict:
    """Guess what a length-delimited payload is when no schema describes it."""
    size = stop - start
    if size == 0:
        return {"kind": "bytes", "value": "", "length": 0}
    chunk = data[start:stop]
    try:
        text: Optional[str] = chunk.decode("utf-8")
    except UnicodeDecodeError:
        text = None
    # Plain text wins over a message reading; real messages almost always carry
    # control bytes (small tags, lengths and values).
    if text is None or _ANY_CONTROL.search(chunk) is not None:
        try:
            items = _split(data, start, stop, ctx, True)
        except _WireError:
            items = None
        if items:
            if depth < ctx.max_depth:
                return {"kind": "message",
                        "value": {_RAW_KEY: [_raw_entry(data, item, depth + 1, ctx)
                                             for item in items]}}
            return {"kind": "bytes", "value": _b64(chunk), "length": size,
                    "note": "looks like a nested message; not expanded because max_depth "
                            "was reached"}
    if text is not None and _NON_TEXT.search(chunk) is None:
        return {"kind": "string", "value": text}
    return {"kind": "bytes", "value": _b64(chunk), "length": size}


def _raw_entry(data: bytes, item: tuple, depth: int, ctx: _DecodeContext, note: str = "",
               name: str = "") -> dict:
    """One field decoded without a schema, in a form :func:`encode_message` accepts back."""
    number, wire_type, a, b = item
    entry: dict = {"number": number, "wire_type": _WIRE_NAMES[wire_type]}
    if name:
        entry["name"] = name
    if wire_type == 0:
        entry["value"] = a
        if a > 0x7FFFFFFFFFFFFFFF:
            entry["signed"] = a - (1 << 64)
    elif wire_type == 1:
        entry["value"] = a
        entry["double"] = _float_json(_F64.unpack(a.to_bytes(8, "little"))[0])
    elif wire_type == 5:
        entry["value"] = a
        entry["float"] = _float_json(_F32.unpack(a.to_bytes(4, "little"))[0])
    else:
        entry.update(_raw_len(data, a, b, depth, ctx))
    if note:
        entry["note"] = note
    return entry


def _scalar_from_wire(type_name: str, resolved: str, item: tuple, data: bytes,
                      ctx: _DecodeContext) -> Any:
    """Typed value of one field whose wire type already matches ``type_name``."""
    a = item[2]
    if type_name == "string":
        try:
            return data[a:item[3]].decode("utf-8")
        except UnicodeDecodeError:
            return _BAD
    if type_name == "bytes":
        return _b64(data[a:item[3]])
    if type_name == "int64":
        return a - (1 << 64) if a > 0x7FFFFFFFFFFFFFFF else a
    if type_name == "uint64" or type_name == "fixed64" or type_name == "fixed32":
        return a
    if type_name == "bool":
        return a != 0
    if type_name == "sint64":
        return (a >> 1) ^ -(a & 1)
    if type_name == "double":
        return _float_json(_F64.unpack(a.to_bytes(8, "little"))[0])
    if type_name == "float":
        return _float_json(_F32.unpack(a.to_bytes(4, "little"))[0])
    if type_name == "sfixed64":
        return a - (1 << 64) if a > 0x7FFFFFFFFFFFFFFF else a
    a &= _MASK32
    if type_name == "uint32":
        return a
    if type_name == "sint32":
        return (a >> 1) ^ -(a & 1)
    signed = a - (1 << 32) if a > 0x7FFFFFFF else a     # int32, sfixed32, enum
    if type_name == "enum":
        return ctx.enum_name(resolved, signed)
    return signed


def _unpack(data: bytes, start: int, stop: int, type_name: str, resolved: str,
            ctx: _DecodeContext) -> Optional[list]:
    """Elements of a packed repeated field, or None when the payload does not fit."""
    wire_type = _WIRE_OF[type_name]
    values: list = []
    if wire_type == 0:
        pos = start
        while pos < stop:
            value = 0
            shift = 0
            while True:
                if pos >= stop or shift > 63:
                    return None
                byte = data[pos]
                pos += 1
                value |= (byte & 0x7F) << shift
                if byte < 0x80:
                    break
                shift += 7
            values.append(value & _MASK64)
            if len(values) > ctx.left:
                break
    else:
        width = 8 if wire_type == 1 else 4
        if (stop - start) % width:
            return None
        if (stop - start) // width > ctx.left:
            ctx.spend(ctx.left + 1)
        values = [int.from_bytes(data[pos:pos + width], "little")
                  for pos in range(start, stop, width)]
    ctx.spend(len(values))
    return [_scalar_from_wire(type_name, resolved, (0, wire_type, value, 0), data, ctx)
            for value in values]


def _zero_value(kind: str, type_name: str, resolved: str, ctx: _DecodeContext) -> Any:
    if kind == "enum":
        return ctx.enum_name(resolved, 0)
    if kind == "message":
        return {}
    if type_name in ("string", "bytes"):
        return ""
    if type_name == "bool":
        return False
    if type_name in ("float", "double"):
        return 0.0
    return 0


def _decode_single(data: bytes, item: tuple, kind: str, type_name: str, resolved: str,
                   depth: int, ctx: _DecodeContext) -> tuple:
    """(value, "") for one non-repeated occurrence, or (_BAD, reason)."""
    wire_type = item[1]
    if kind == "message":
        message = ctx.proto_set.find_message(resolved) if ctx.proto_set is not None else None
        if message is None:
            return _BAD, f"type {resolved} is not in the schema"
        if wire_type != 2:
            return _BAD, f"wire type does not match declared type {resolved}"
        if depth >= ctx.max_depth:
            return _BAD, "nested message not expanded because max_depth was reached"
        try:
            items = _split(data, item[2], item[3], ctx)
        except _WireError:
            return _BAD, f"payload does not parse as {resolved}"
        return _decode_fields(data, items, message, depth + 1, ctx), ""
    wire_name = "enum" if kind == "enum" else type_name
    if kind not in ("scalar", "enum") or wire_name not in _WIRE_OF:
        return _BAD, f"declared type {clip(type_name, 80)} is not resolved in the schema"
    if wire_type != _WIRE_OF[wire_name]:
        return _BAD, f"wire type does not match declared type {type_name}"
    value = _scalar_from_wire(wire_name, resolved, item, data, ctx)
    if value is _BAD:
        return _BAD, "string field does not hold valid UTF-8"
    return value, ""


def _map_key_text(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)


def _decode_map_entry(data: bytes, item: tuple, target: ProtoField, depth: int,
                      ctx: _DecodeContext) -> Optional[tuple]:
    if target.map_value_kind not in ("scalar", "enum", "message"):
        return None      # value type unknown: an absent value has no zero to show
    try:
        items = _split(data, item[2], item[3], ctx)
    except _WireError:
        return None
    key = _zero_value("scalar", target.map_key_type, "", ctx)
    value = _zero_value(target.map_value_kind, target.map_value_type, target.map_value_resolved,
                        ctx)
    for sub in items:
        if sub[0] == 1:
            key, problem = _decode_single(data, sub, "scalar", target.map_key_type, "", depth, ctx)
        elif sub[0] == 2:
            value, problem = _decode_single(data, sub, target.map_value_kind,
                                            target.map_value_type, target.map_value_resolved,
                                            depth, ctx)
        else:
            return None
        if problem:
            return None
    return _map_key_text(key), value


def _decode_fields(data: bytes, items: list, message: ProtoMessage, depth: int,
                   ctx: _DecodeContext) -> dict:
    fields = ctx.numbers(message)
    out: dict = {}
    raw: list = []
    for item in items:
        target = fields.get(item[0])
        if target is None:
            raw.append(_raw_entry(data, item, depth, ctx))
            continue
        name = target.name
        kind = target.kind
        if kind == "map":
            pair = _decode_map_entry(data, item, target, depth, ctx) if item[1] == 2 else None
            if pair is None:
                raw.append(_raw_entry(data, item, depth, ctx,
                                      "does not parse as an entry of the declared map", name))
            else:
                out.setdefault(name, {})[pair[0]] = pair[1]
            continue
        repeated = target.label == "repeated"
        if repeated and item[1] == 2 and kind in ("scalar", "enum"):
            wire_name = "enum" if kind == "enum" else target.type_name
            if _WIRE_OF.get(wire_name, 2) != 2:
                values = _unpack(data, item[2], item[3], wire_name, target.resolved_type, ctx)
                if values is None:
                    raw.append(_raw_entry(data, item, depth, ctx,
                                          "does not parse as a packed repeated field", name))
                else:
                    out.setdefault(name, []).extend(values)
                continue
        value, problem = _decode_single(data, item, kind, target.type_name,
                                        target.resolved_type, depth, ctx)
        if problem:
            raw.append(_raw_entry(data, item, depth, ctx, problem, name))
        elif repeated:
            out.setdefault(name, []).append(value)
        else:
            out[name] = value
    if raw:
        out[_RAW_KEY] = raw
    return out


def _as_bytes(data: Any, what: str) -> bytes:
    if isinstance(data, (bytearray, memoryview)):
        data = bytes(data)
    if not isinstance(data, bytes):
        raise ProtoDecodeError(f"{what}: expected bytes, got {type(data).__name__}")
    if len(data) > MAX_WIRE_BYTES:
        raise ProtoDecodeError(f"{what} exceeds {MAX_WIRE_BYTES} bytes")
    return data


def decode_message(data: bytes, message_type: Optional[str] = None,
                   proto_set: Optional[ProtoSet] = None, *, max_depth: int = 16) -> dict:
    """Decode one protobuf message from its wire format.

    Without ``message_type`` the result is ``{"@raw": [entry, ...]}``. Each entry
    has ``number``, ``wire_type`` (``varint`` / ``i64`` / ``len`` / ``i32``) and
    ``value``; length-delimited entries also have ``kind`` (``message`` with a
    nested ``{"@raw": [...]}``, ``string``, or ``bytes`` as base64 text), guessed
    from the content.

    With ``message_type`` (a full name, or an unambiguous trailing name) and a
    ``proto_set``, the result maps proto field names to typed values: enum value
    names, lists for repeated fields (packed or not), string-keyed mappings for
    map fields, nested mappings for messages. A singular field that occurs more
    than once keeps its last value. Fields the schema does not describe, or whose
    wire type contradicts it, are kept as raw entries under ``"@raw"``.

    Messages nested deeper than ``max_depth`` (1 to 100, the top level is 1) are
    left as bytes. Raises :class:`ProtoDecodeError` for malformed data (truncated
    values, a declared length past the end, group wire types) and for data over
    the size or field caps, and ``ValueError`` for an unknown ``message_type``.
    """
    data = _as_bytes(data, "message data")
    if isinstance(max_depth, bool) or not isinstance(max_depth, int) or max_depth < 1:
        raise ValueError("max_depth must be a positive integer")
    message = None
    schema = None
    if message_type is not None:
        if proto_set is None:
            raise ValueError("message_type needs a proto_set to look it up in")
        schema = _as_proto_set(proto_set)
        message = _find_message(schema, message_type)
    ctx = _DecodeContext(min(max_depth, MAX_DEPTH_LIMIT), schema)
    try:
        items = _split(data, 0, len(data), ctx)
    except _WireError as exc:
        raise ProtoDecodeError(f"{exc.message} at byte offset {exc.offset}", exc.offset) from None
    if message is None:
        return {_RAW_KEY: [_raw_entry(data, item, 1, ctx) for item in items]}
    return _decode_fields(data, items, message, 1, ctx)


# --------------------------------------------------------------------------- gRPC framing

def _b64_stream(raw: bytes) -> bytes:
    """Decode grpc-web-text: base64 chunks, each possibly padded, back to back."""
    compact = raw.translate(None, b"\r\n\t ")
    out = bytearray()
    consumed = 0
    for segment in _B64_SEGMENT.findall(compact):
        consumed += len(segment)
        try:
            out += base64.b64decode(segment, validate=True)
        except (binascii.Error, ValueError):
            raise ProtoDecodeError("body is not valid base64 (grpc-web-text)") from None
    if consumed != len(compact):
        raise ProtoDecodeError("body is not valid base64 (grpc-web-text)")
    return bytes(out)


def _inflate(payload: bytes, limit: int) -> tuple:
    """(inflated bytes or None, algorithm, error text, output bytes to charge).

    The inflater is never asked for more than ``limit + 1`` bytes of output in
    total, whatever the payload claims. The last element counts output that was
    produced and thrown away as well (over the cap, truncated or corrupt), so the
    caller can stop inflating a body that is made of many small bombs.
    """
    if payload[:2] == b"\x1f\x8b":
        wbits, algorithm = 31, "gzip"
    elif (len(payload) >= 2 and payload[0] & 0x0F == 8
            and int.from_bytes(payload[:2], "big") % 31 == 0):
        wbits, algorithm = 15, "deflate"
    else:
        return (None, "unknown",
                "compressed flag is set but the payload is neither gzip nor zlib", 0)
    inflater = zlib.decompressobj(wbits)
    pieces: list = []
    produced = 0
    for offset in range(0, len(payload), _INFLATE_STEP):
        piece = payload[offset:offset + _INFLATE_STEP]
        room = limit + 1 - produced
        try:
            chunk = inflater.decompress(piece, room)
        except zlib.error:
            # What the failed call produced is unknown: charge its worst case.
            return (None, algorithm, "payload does not inflate",
                    produced + min(room, len(piece) * _MAX_DEFLATE_RATIO))
        produced += len(chunk)
        if produced > limit:
            return None, algorithm, f"inflated payload exceeds the {limit}-byte cap", produced
        pieces.append(chunk)
        if inflater.eof:
            break
    if not inflater.eof:
        return None, algorithm, "compressed payload is truncated", produced
    return b"".join(pieces), algorithm, "", produced


def _parse_trailers(payload: bytes) -> dict:
    """Trailer block of a gRPC-Web trailers frame, with credential values masked."""
    out: dict = {}
    text = payload[:65_536].decode("utf-8", "replace")
    for line in text.split("\n")[:MAX_TRAILERS]:
        name, separator, value = line.strip().partition(":")
        name = clip(name.strip().lower(), 100)
        if not separator or not name:
            continue
        value = value.strip()[:4_000]
        if name == "grpc-message":
            value = unquote(value, errors="replace")
        if name in SENSITIVE_HEADERS or _is_sensitive_name(name) or _looks_secret(value):
            shown = redact(value)
        else:
            shown = clip(value, 1_000)
        out[name] = f"{out[name]}, {shown}" if name in out else shown
    return out


def decode_grpc_frames(data: Any) -> list:
    """Split a captured gRPC or gRPC-Web body into its length-prefixed frames.

    ``data`` is the raw body (``bytes``), or a ``grpc-web-text`` body (base64, as
    ``str`` or ``bytes``; detected when the whole body is base64 text). Each frame
    is a JSON-safe dictionary:

    * ``index``, ``offset``, ``flags``, ``length`` (declared), ``encoding``
      (``"binary"`` or ``"base64"``);
    * ``kind`` - ``"data"``, or ``"trailers"`` for a gRPC-Web trailers frame
      (flag ``0x80``), whose parsed block is in ``trailers`` (credential-bearing
      values masked);
    * ``compressed`` - the compressed flag. A gzip or zlib payload is inflated
      (``compression``, ``inflated: true``) under a hard output cap per frame
      and per body. A frame that does not inflate, or that would pass a cap,
      keeps its compressed bytes in ``payload_b64`` and says why in ``error``;
    * ``payload_b64`` - the message bytes of a data frame as base64 text, ready
      for :func:`decode_message` after ``base64.b64decode``;
    * ``error`` - why the frame is incomplete (truncated prefix, a declared
      length past the end of the body, a payload that does not inflate). Parsing
      stops at the first frame that cannot be delimited.

    Raises :class:`ProtoDecodeError` for a body of the wrong type, over the size
    cap, or that is neither binary framing nor valid base64.
    """
    encoding = "binary"
    if isinstance(data, str):
        if len(data) > MAX_WIRE_BYTES:
            raise ProtoDecodeError(f"gRPC body exceeds {MAX_WIRE_BYTES} bytes")
        try:
            raw = data.encode("ascii")
        except UnicodeEncodeError:
            raise ProtoDecodeError("body is not valid base64 (grpc-web-text)") from None
        raw = _b64_stream(raw)
        encoding = "base64"
    else:
        raw = _as_bytes(data, "gRPC body")
        if raw and _B64_BODY.fullmatch(raw) is not None:
            raw = _b64_stream(raw)
            encoding = "base64"
    frames: list = []
    inflate_left = MAX_TOTAL_INFLATED_BYTES
    pos = 0
    size = len(raw)
    while pos < size:
        frame: dict = {"index": len(frames), "offset": pos}
        frames.append(frame)
        if len(frames) > MAX_GRPC_FRAMES:
            frame["error"] = (f"frame limit of {MAX_GRPC_FRAMES} reached; "
                              f"{size - pos} bytes were not read")
            break
        if size - pos < 5:
            frame["error"] = f"truncated frame prefix: {size - pos} of 5 bytes"
            break
        flags = raw[pos]
        length = int.from_bytes(raw[pos + 1:pos + 5], "big")
        frame.update({
            "flags": flags,
            "kind": "trailers" if flags & 0x80 else "data",
            "compressed": bool(flags & 0x01),
            "length": length,
            "encoding": encoding,
        })
        if flags & 0x7E:
            frame["note"] = "reserved flag bits are set; the body may not be gRPC framing"
        available = size - pos - 5
        if length > available:
            frame["error"] = f"declared length {length} exceeds the {available} bytes remaining"
            break
        payload = raw[pos + 5:pos + 5 + length]
        pos += 5 + length
        if flags & 0x01:
            if inflate_left <= 0:
                frame["inflated"] = False
                frame["error"] = (f"not inflated: the {MAX_TOTAL_INFLATED_BYTES}-byte inflation "
                                  "budget of this body is used up")
            else:
                limit = min(MAX_INFLATED_BYTES, inflate_left)
                inflated, algorithm, problem, charged = _inflate(payload, limit)
                if charged > limit < MAX_INFLATED_BYTES:
                    problem += " (what was left of the per-body inflation budget)"
                inflate_left -= charged
                frame["compression"] = algorithm
                frame["inflated"] = inflated is not None
                if inflated is None:
                    frame["error"] = problem
                else:
                    payload = inflated
        if flags & 0x80:
            if "error" not in frame:
                frame["trailers"] = _parse_trailers(payload)
        else:
            frame["payload_b64"] = _b64(payload)
    return frames


# --------------------------------------------------------------------------- wire encoding

class _EncodeContext:
    __slots__ = ("proto_set", "left", "_names")

    def __init__(self, proto_set: ProtoSet):
        self.proto_set = proto_set
        self.left = MAX_ENCODE_VALUES
        self._names: dict[int, dict] = {}

    def names(self, message: ProtoMessage) -> dict:
        found = self._names.get(id(message))
        if found is None:
            found = {}
            for candidate in message.fields:
                found.setdefault(candidate.json_name, candidate)
            first: dict = {}
            for candidate in message.fields:
                first.setdefault(candidate.name, candidate)
            found.update(first)      # a proto name wins over another field's JSON name
            self._names[id(message)] = found
        return found

    def spend(self, path: str) -> None:
        self.left -= 1
        if self.left < 0:
            raise ProtoEncodeError(f"{path}: more than {MAX_ENCODE_VALUES} values to encode")


def _varint(value: int) -> bytes:
    """Unsigned LEB128 of a value in 0 .. 2**64 - 1."""
    if value < 0x80:
        return bytes((value,))
    out = bytearray()
    while value > 0x7F:
        out.append((value & 0x7F) | 0x80)
        value >>= 7
    out.append(value)
    return bytes(out)


def _tag(number: int, wire_type: int) -> bytes:
    return _varint((number << 3) | wire_type)


def _type_label(value: Any) -> str:
    return type(value).__name__


def _int_in(value: Any, type_name: str, path: str) -> int:
    if isinstance(value, bool):
        raise ProtoEncodeError(f"{path}: expected an integer for {type_name}, got bool")
    if isinstance(value, int):
        number = value
    elif isinstance(value, float) and value.is_integer() and abs(value) < 2.0 ** 64:
        number = int(value)
    elif isinstance(value, str) and _INT_TEXT.fullmatch(value):
        number = int(value)
    else:
        raise ProtoEncodeError(
            f"{path}: expected an integer for {type_name}, got {_type_label(value)}")
    low, high = _INT_RANGES[type_name]
    if not low <= number <= high:
        raise ProtoEncodeError(f"{path}: value is out of range for {type_name}")
    return number


def _float_in(value: Any, type_name: str, path: str) -> float:
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        try:
            return float(value)
        except OverflowError:
            raise ProtoEncodeError(f"{path}: value is out of range for {type_name}") from None
    if isinstance(value, str):
        special = {"NaN": float("nan"), "Infinity": float("inf"),
                   "-Infinity": float("-inf")}.get(value)
        if special is not None:
            return special
        if _FLOAT_TEXT.fullmatch(value):
            return float(value)
    raise ProtoEncodeError(f"{path}: expected a number for {type_name}, got {_type_label(value)}")


def _bytes_in(value: Any, path: str) -> bytes:
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value)
    if isinstance(value, str):
        try:
            raw = value.encode("ascii")
        except UnicodeEncodeError:
            raw = None
        if raw is not None:
            # Standard or URL-safe alphabet, padding optional; nothing else is skipped.
            padded = (raw + b"=" * (-len(raw) % 4)).translate(_B64_URLSAFE_TO_STD)
            try:
                return base64.b64decode(padded, validate=True)
            except (binascii.Error, ValueError):
                pass
        raise ProtoEncodeError(f"{path}: bytes value is not valid base64")
    raise ProtoEncodeError(f"{path}: expected base64 text or bytes, got {_type_label(value)}")


def _scalar_to_wire(type_name: str, resolved: str, value: Any, path: str,
                    ctx: _EncodeContext) -> bytes:
    """Payload of one scalar or enum value, without tag and without length prefix."""
    if type_name == "string":
        if not isinstance(value, str):
            raise ProtoEncodeError(f"{path}: expected a string, got {_type_label(value)}")
        try:
            return value.encode("utf-8")
        except UnicodeEncodeError:
            raise ProtoEncodeError(f"{path}: string is not valid Unicode text") from None
    if type_name == "bytes":
        return _bytes_in(value, path)
    if type_name == "bool":
        if not isinstance(value, bool):
            raise ProtoEncodeError(f"{path}: expected true or false, got {_type_label(value)}")
        return b"\x01" if value else b"\x00"
    if type_name == "enum":
        if isinstance(value, str):
            enum = ctx.proto_set.find_enum(resolved)
            number = None
            for candidate in enum.values if enum is not None else ():
                if candidate.name == value:
                    number = candidate.number
                    break
            if number is None:
                raise ProtoEncodeError(f"{path}: {clip(value, 60)!r} is not a value of {resolved}")
        else:
            number = _int_in(value, "int32", path)
        return _varint(number & _MASK64)
    if type_name == "double":
        return _F64.pack(_float_in(value, type_name, path))
    if type_name == "float":
        try:
            return _F32.pack(_float_in(value, type_name, path))
        except OverflowError:
            raise ProtoEncodeError(f"{path}: value is out of range for float") from None
    number = _int_in(value, type_name, path)
    if type_name in ("int32", "int64", "uint32", "uint64"):
        return _varint(number & _MASK64)
    if type_name == "sint32":
        return _varint(((number << 1) ^ (number >> 31)) & _MASK32)
    if type_name == "sint64":
        return _varint(((number << 1) ^ (number >> 63)) & _MASK64)
    if type_name in ("fixed32", "sfixed32"):
        return (number & _MASK32).to_bytes(4, "little")
    return (number & _MASK64).to_bytes(8, "little")      # fixed64, sfixed64


def _encode_single(out: bytearray, number: int, kind: str, type_name: str, resolved: str,
                   value: Any, depth: int, ctx: _EncodeContext, path: str) -> None:
    ctx.spend(path)
    if kind == "message":
        message = ctx.proto_set.find_message(resolved)
        if message is None:
            raise ProtoEncodeError(f"{path}: type {resolved} is not in the schema")
        payload = _encode_fields(value, message, depth + 1, ctx, path)
        out += _tag(number, 2) + _varint(len(payload)) + payload
        return
    wire_name = "enum" if kind == "enum" else type_name
    if kind not in ("scalar", "enum") or wire_name not in _WIRE_OF:
        raise ProtoEncodeError(
            f"{path}: declared type {clip(type_name, 80)} is not resolved in the schema "
            "(groups and missing imports cannot be encoded)")
    payload = _scalar_to_wire(wire_name, resolved, value, path, ctx)
    wire_type = _WIRE_OF[wire_name]
    if wire_type == 2:
        out += _tag(number, 2) + _varint(len(payload)) + payload
    else:
        out += _tag(number, wire_type) + payload


def _map_key_in(key: Any, key_type: str, path: str) -> Any:
    if key_type == "string":
        if not isinstance(key, str):
            raise ProtoEncodeError(f"{path}: map keys must be strings")
        return key
    if key_type == "bool":
        if key in ("true", "false"):
            return key == "true"
        if isinstance(key, bool):
            return key
        raise ProtoEncodeError(f"{path}: bool map keys must be \"true\" or \"false\"")
    return key      # integer keys: validated by the scalar encoder (text or int)


def _encode_field(out: bytearray, target: ProtoField, value: Any, message: ProtoMessage,
                  depth: int, ctx: _EncodeContext, path: str) -> None:
    kind = target.kind
    if kind == "map":
        if not isinstance(value, dict):
            raise ProtoEncodeError(f"{path}: expected a mapping for a map field, "
                                   f"got {_type_label(value)}")
        for key, item in value.items():
            entry = bytearray()
            entry_path = f"{path}[{clip(key, 40)}]"
            _encode_single(entry, 1, "scalar", target.map_key_type, "",
                           _map_key_in(key, target.map_key_type, entry_path), depth, ctx,
                           entry_path)
            if item is None:
                raise ProtoEncodeError(f"{entry_path}: map values cannot be null")
            _encode_single(entry, 2, target.map_value_kind, target.map_value_type,
                           target.map_value_resolved, item, depth, ctx, entry_path)
            out += _tag(target.number, 2) + _varint(len(entry)) + entry
        return
    if target.label != "repeated":
        _encode_single(out, target.number, kind, target.type_name, target.resolved_type, value,
                       depth, ctx, path)
        return
    if not isinstance(value, (list, tuple)):
        raise ProtoEncodeError(f"{path}: expected a list for a repeated field, "
                               f"got {_type_label(value)}")
    wire_name = "enum" if kind == "enum" else target.type_name
    packable = kind in ("scalar", "enum") and _WIRE_OF.get(wire_name, 2) != 2
    packed = target.packed if target.packed is not None else message.syntax != "proto2"
    if packable and packed:
        payload = bytearray()
        for index, item in enumerate(value):
            ctx.spend(path)
            payload += _scalar_to_wire(wire_name, target.resolved_type, item, f"{path}[{index}]",
                                       ctx)
        if value:
            out += _tag(target.number, 2) + _varint(len(payload)) + payload
        return
    for index, item in enumerate(value):
        if item is None:
            raise ProtoEncodeError(f"{path}[{index}]: repeated values cannot be null")
        _encode_single(out, target.number, kind, target.type_name, target.resolved_type, item,
                       depth, ctx, f"{path}[{index}]")


def _encode_raw(out: bytearray, entries: Any, depth: int, ctx: _EncodeContext, path: str) -> None:
    """Re-encode schema-less entries as produced by :func:`decode_message`."""
    if depth > MAX_ENCODE_DEPTH:
        raise ProtoEncodeError(f"{path}: values are nested deeper than {MAX_ENCODE_DEPTH} levels")
    if not isinstance(entries, (list, tuple)):
        raise ProtoEncodeError(f"{path}: '{_RAW_KEY}' must be a list of raw field entries")
    for index, entry in enumerate(entries):
        where = f"{path}{_RAW_KEY}[{index}]"
        ctx.spend(where)
        if not isinstance(entry, dict):
            raise ProtoEncodeError(f"{where}: expected a mapping, got {_type_label(entry)}")
        number = entry.get("number")
        if isinstance(number, bool) or not isinstance(number, int) \
                or not 1 <= number <= MAX_FIELD_NUMBER:
            raise ProtoEncodeError(f"{where}: 'number' must be a field number")
        wire_type = _WIRE_NUMBERS.get(entry.get("wire_type"))
        value = entry.get("value")
        if wire_type is None:
            raise ProtoEncodeError(f"{where}: 'wire_type' must be varint, i64, len or i32")
        if wire_type == 2:
            kind = entry.get("kind", "bytes")
            if kind == "string":
                payload = _scalar_to_wire("string", "", value, where, ctx)
            elif kind == "bytes":
                payload = _bytes_in(value, where)
            elif kind == "message":
                if not isinstance(value, dict) or set(value) - {_RAW_KEY}:
                    raise ProtoEncodeError(
                        f"{where}: a raw message value must be a mapping with only '{_RAW_KEY}'")
                nested = bytearray()
                _encode_raw(nested, value.get(_RAW_KEY, []), depth + 1, ctx, where + ".")
                payload = bytes(nested)
            else:
                raise ProtoEncodeError(f"{where}: 'kind' must be string, bytes or message")
            out += _tag(number, 2) + _varint(len(payload)) + payload
            continue
        if isinstance(value, bool) or not isinstance(value, int):
            raise ProtoEncodeError(f"{where}: 'value' must be an integer")
        bits = 32 if wire_type == 5 else 64
        if not -(1 << (bits - 1)) <= value < (1 << bits):
            raise ProtoEncodeError(f"{where}: 'value' does not fit in {bits} bits")
        value &= (1 << bits) - 1
        if wire_type == 0:
            out += _tag(number, 0) + _varint(value)
        else:
            out += _tag(number, wire_type) + value.to_bytes(bits // 8, "little")


def _encode_fields(obj: Any, message: ProtoMessage, depth: int, ctx: _EncodeContext,
                   path: str) -> bytearray:
    where = path or message.full_name
    if not isinstance(obj, dict):
        raise ProtoEncodeError(f"{where}: expected a mapping for message {message.full_name}, "
                               f"got {_type_label(obj)}")
    if depth > MAX_ENCODE_DEPTH:
        raise ProtoEncodeError(f"{where}: values are nested deeper than {MAX_ENCODE_DEPTH} levels")
    names = ctx.names(message)
    chosen: dict = {}
    oneofs: dict = {}
    raw = None
    for key, value in obj.items():
        if key == _RAW_KEY:
            raw = value
            continue
        target = names.get(key) if isinstance(key, str) else None
        if target is None:
            raise ProtoEncodeError(
                f"{where}: message {message.full_name} has no field named {clip(key, 60)!r}")
        if value is None:
            continue
        if target.number in chosen:
            raise ProtoEncodeError(f"{where}: field '{target.name}' is given more than once")
        if target.oneof:
            if target.oneof in oneofs:
                raise ProtoEncodeError(
                    f"{where}: '{oneofs[target.oneof]}' and '{target.name}' are both members "
                    f"of oneof '{target.oneof}'")
            oneofs[target.oneof] = target.name
        if not 1 <= target.number <= MAX_FIELD_NUMBER:
            raise ProtoEncodeError(f"{where}: field '{target.name}' has an invalid number")
        chosen[target.number] = (target, value)
    out = bytearray()
    prefix = f"{path}." if path else ""
    for number in sorted(chosen):
        target, value = chosen[number]
        _encode_field(out, target, value, message, depth, ctx, prefix + target.name)
    if raw is not None:
        _encode_raw(out, raw, depth, ctx, prefix)
    if len(out) > MAX_ENCODED_BYTES:
        raise ProtoEncodeError(f"{where}: encoded message exceeds {MAX_ENCODED_BYTES} bytes")
    return out


def encode_message(obj: dict, message_type: str, proto_set: ProtoSet) -> bytes:
    """Encode a mapping as one protobuf message of ``message_type``.

    ``obj`` uses the shape :func:`decode_message` returns with a schema: keys are
    proto field names (JSON names are accepted too), values are typed and
    validated - integers in range for their type (decimal text is accepted),
    ``bool`` for bool, text for string, base64 text or ``bytes`` for bytes, a value
    name or number for enums, lists for repeated fields, mappings for map and
    message fields. ``None`` means "not set". At most one member of a ``oneof`` may
    be set. An ``"@raw"`` list of schema-less entries is appended verbatim, so
    fields the schema does not know survive an edit.

    Known fields are written in field-number order, repeated numeric fields packed
    as the file syntax (or an explicit ``packed`` option) says. proto2 ``required``
    fields are not enforced and zero values are written when given. The output
    carries no gRPC frame prefix. Raises :class:`ProtoEncodeError` (a
    ``ValueError``) naming the offending field, and ``ValueError`` for an unknown
    ``message_type`` or a missing schema.
    """
    if proto_set is None:
        raise ValueError("encode_message needs a proto_set: the schema is required")
    schema = _as_proto_set(proto_set)
    message = _find_message(schema, message_type)
    try:
        return bytes(_encode_fields(obj, message, 1, _EncodeContext(schema), ""))
    except RecursionError:  # pragma: no cover - the depth cap keeps recursion shallow
        raise ProtoEncodeError("value is nested too deeply") from None
