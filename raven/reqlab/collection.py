"""Request Lab collections: saved requests in folders, environments and a versioned JSON form.

Purpose
    The in-memory model behind the Request Lab's "saved requests" tree.  A
    ``Collection`` owns a root ``Folder``; folders hold sub-folders and
    ``SavedRequest`` items in display order, plus folder-level variables and
    default headers that every request below inherits.  An ``EnvironmentSet``
    keeps named variable sets ("account A", "account B").  Items are addressed
    by path (``"Auth/Login"``; ``\\/`` writes a literal slash, a tuple of names
    works as well).  ``resolve`` and ``plan_run`` describe what a request would
    look like with one environment applied, ``coverage`` counts test status,
    ``merge`` and ``diff`` combine and compare collections, ``to_json`` /
    ``from_json`` write and read the document, ``from_import_result`` builds a
    collection from an importer result and ``to_postman`` hands the requests
    to the Postman exporter.

Limits
    * Data only.  Nothing here sends a request, opens a socket, reads or
      writes a file or spawns a process; callers pass and receive strings.
      ``plan_run`` is a dry-run description for a person to review: it says
      ``"sent": false`` because nothing was sent.  Whatever sends a request
      later must check scope again on what it really sends.
    * Scope is only read.  ``plan_run`` labels each request with
      ``raven.importers.base.in_scope`` against the scope it is given; this
      module never builds, edits or widens a scope.
    * Names are labels, never locations.  A collection, folder, request or
      environment name that reads as a filesystem path (absolute, ``~`` or a
      drive prefix, a ``file:`` URL, a ``.`` / ``..`` segment, also percent
      encoded) is refused, and an id made only of dots is refused.  Names taken
      from an importer are rewritten instead (``from_import_result`` and the
      request label in ``add_request``).  A ``/`` inside a name is allowed.
    * Variable precedence in ``resolve``: folder variables from the root down
      (inner folders win), then the named environment, then ``overrides``.
      Default headers are inherited the same way and a request's own header
      wins (names compare case-insensitively).  Header names and the method
      are not templated.
    * ``{{$timestamp}}`` / ``{{$isoTimestamp}}`` are substituted only when
      ``now`` is given and ``{{$uuid}}`` / ``{{$randomInt}}`` only when
      ``seed`` is given; otherwise they stay in the text and are listed under
      ``dynamic``, so the output never depends on the clock.
    * Unresolved names come from ``variables.chain_plan``, a static review: a
      placeholder with a default is never reported, and a value that fails a
      filter is reported under ``errors`` instead.
    * Sibling names are unique within a folder, request ids are unique within
      a collection.  A missing id is derived from a hash of the request
      (name, method, URL, headers, body); the same operations therefore give
      the same ids and byte-identical JSON.
    * Mutate through ``Collection`` methods.  After changing ``Folder.items``
      or an item's fields directly, call ``Collection.validate()``.
    * A saved template keeps method, URL, headers, body, source and response
      status.  Response headers and bodies of an imported request are not
      stored.
    * Redaction (the default in ``to_json`` and every ``to_dict``) replaces:
      values of variables flagged secret or with a credential-like name;
      values of credential headers; URL userinfo; query, fragment, form and
      JSON string fields with a credential-like name; and every occurrence of
      a known secret variable value (at least ``MIN_SECRET_CHARS`` long) in
      any text field.  At most ``MAX_MASKED_SECRETS`` known values are masked
      this way, environments first; when there are more, or a value is too
      large, the output says so (``"redaction_partial": true`` in a document
      or a diff, a warning on a resolved request).  A value that is only a
      reference such as ``Bearer {{token}}`` is kept.  Free text is
      not otherwise scanned: a secret pasted into a note or an unusual body
      format is not recognised.  Redaction is by name and by known value, so
      review a document before it leaves the machine.
    * A redacted document loads back with its secret variables unset (they
      keep their flag and show up as unresolved) and the placeholder
      ``[redacted]`` in credential headers.
    * ``from_json`` is strict about every field it knows.  Unknown fields of
      the document, the collection, a folder, a request, a request template
      and an environment are kept and written back; unknown fields of a
      header, variable or extractor entry are rejected.  A document with a
      newer major version is refused, a newer minor version is read.
    * ``merge`` pairs items by path, ``diff`` pairs requests by id first and
      by path second.  Folder metadata and environments are merged but not
      diffed.
    * ``to_postman`` flattens inherited headers into each request and writes
      root-level variables only; empty folders, nested folder variables,
      extractors, assertions and notes are not part of that format.
    * Work is capped.  A request whose template (with the variable values it
      reaches) holds more than ``MAX_PLACEHOLDERS`` ``{{`` is not rendered,
      one plan renders at most ``MAX_PLAN_CHARS`` characters, and a document
      carries at most ``MAX_DOCUMENT_NODES`` values of free-form data; each
      case is reported in ``errors`` or raised, never silently cut.
    * ``Entry.to_dict`` masks a URL by field name only; it does not know the
      collection's secret values.
"""
from __future__ import annotations

import hashlib
import json
import math
import re
from dataclasses import dataclass, field
from typing import Any, Iterable, Iterator, Mapping, Optional
from urllib.parse import quote, unquote_plus

from raven.analyzers.base import MAX_INPUT_CHARS, clip
from raven.importers.base import (
    MAX_IMPORT_BYTES,
    MAX_ITEMS,
    SENSITIVE_HEADERS,
    ImportedRequest,
    in_scope,
)
from raven.reqlab.variables import (
    DYNAMIC_VARIABLES,
    MAX_VALUE_CHARS,
    SOURCES,
    Environment,
    Extractor,
    VariableError,
    chain_plan,
    looks_secret_name,
    render_request,
)

__all__ = [
    "Collection",
    "CollectionError",
    "Coverage",
    "DiffResult",
    "Entry",
    "EnvironmentSet",
    "FORMAT_VERSION",
    "Folder",
    "MAX_DOCUMENT_CHARS",
    "MAX_DOCUMENT_NODES",
    "MAX_FOLDER_DEPTH",
    "MAX_MASKED_SECRETS",
    "MAX_PLACEHOLDERS",
    "MAX_PLAN_CHARS",
    "MAX_REQUESTS",
    "MERGE_STRATEGIES",
    "MIN_SECRET_CHARS",
    "MergeResult",
    "PathError",
    "PlanStep",
    "REDACTED",
    "ResolvedRequest",
    "RunPlan",
    "SCHEMA",
    "STATUSES",
    "SavedRequest",
    "SchemaError",
    "VERDICT_BLOCKED",
    "VERDICT_IN_SCOPE",
    "VERDICT_UNCHECKED",
    "VERDICT_UNRESOLVED",
    "Variables",
    "from_import_result",
    "from_json",
    "join_path",
    "split_path",
    "to_json",
    "to_postman",
]

SCHEMA = "raven.reqlab.collection"
FORMAT_MAJOR = 1
FORMAT_MINOR = 0
FORMAT_VERSION = f"{FORMAT_MAJOR}.{FORMAT_MINOR}"
STATUSES = ("untested", "in-progress", "tested", "finding", "retest")
MERGE_STRATEGIES = ("keep-both", "prefer-ours", "prefer-theirs")
REDACTED = "[redacted]"

VERDICT_IN_SCOPE = "in scope"
VERDICT_BLOCKED = "blocked: out of scope"
VERDICT_UNRESOLVED = "blocked: scope cannot be checked (unresolved URL)"
VERDICT_UNCHECKED = "not checked: no scope given"

MAX_DOCUMENT_CHARS = min(32 * 1024 * 1024, MAX_IMPORT_BYTES)
MAX_REQUESTS = MAX_ITEMS
MAX_FOLDERS = 20_000
MAX_FOLDER_DEPTH = 32
MAX_NAME_CHARS = 200
MAX_PATH_CHARS = 16_384
MAX_TEXT_CHARS = 100_000           # description, notes, expected, one free-form string
MAX_TAGS = 64
MAX_TAG_CHARS = 64
MAX_HEADERS = 200
MAX_HEADER_VALUE_CHARS = 8_192
MAX_URL_CHARS = 16_384
MAX_BODY_CHARS = MAX_INPUT_CHARS   # variables.render_request refuses longer templates
MAX_VARIABLES = 5_000              # per folder or environment
MAX_ENVIRONMENTS = 200
MAX_EXTRACTORS = 100
MAX_ASSERTIONS = 100
MAX_TREE_DEPTH = 16                # assertions, result summaries, unknown fields
MAX_TREE_NODES = 200_000           # ...and their node count, per value
MAX_DOCUMENT_NODES = 2_000_000     # free-form values in one whole collection
MAX_MASKED_SECRETS = 256           # known secret values masked wherever they occur
MIN_SECRET_CHARS = 4               # shorter values are not masked by substring
MAX_QUERY_CHARS = 1_000
MAX_PLACEHOLDERS = 1_000           # "{{" in one request template and the values it reaches
MAX_PLAN_CHARS = 32_000_000        # rendered text (and comparable work) in one plan

_REGEX_SECRET_CHARS = 128          # longer known values are replaced one by one, not compiled
_MAX_LONG_SECRETS = 32
_MAX_SECRET_RESOLVES = 64          # nested secret values expanded for one context
_MAX_SECRET_EXPANSION_CHARS = 4_000_000
_FAILED_RENDER_CHARGE = 1_000_000  # plan budget taken by a render that raised
_VARIABLE_CHARGE = 128             # ...and by each variable a new context loads

_MISSING = object()
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")
_HEADER_BREAK_RE = re.compile(r"[\r\n\x00]")
_TOKEN_RE = re.compile(r"[A-Za-z0-9!#$%&'*+.^_`|~-]{1,256}\Z")
_METHOD_RE = re.compile(r"[A-Za-z0-9!#$%&'*+.^_`|~-]{1,32}\Z")
_ID_RE = re.compile(r"[A-Za-z0-9_.:\-]{1,128}\Z")
_VARIABLE_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_.\-]{0,63}\Z")   # same rule as variables.Environment
_VERSION_RE = re.compile(r"([0-9]{1,4})\.([0-9]{1,4})\Z")
_TIMESTAMP_RE = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}"
    r"(?:[T ][0-9]{2}:[0-9]{2}(?::[0-9]{2}(?:\.[0-9]{1,9})?)?(?:Z|[+-][0-9]{2}:?[0-9]{2})?)?\Z"
)
_DRIVE_RE = re.compile(r"[A-Za-z]:(?:[\\/]|\Z)")
_HOME_RE = re.compile(r"~(?:\Z|[^\\/\s]{0,64}[\\/])")
_SEPARATOR_RE = re.compile(r"[\\/]")
# Every "{{ name" start: a superset of the names variables.py would substitute.
_PLACEHOLDER_NAME_RE = re.compile(r"\{\{\s{0,256}(\$?[A-Za-z_][A-Za-z0-9_.\-]{0,63})")
_REF = r"\{\{\s{0,8}\$?[A-Za-z_][A-Za-z0-9_.\-]{0,63}\s{0,8}\}\}"
# An optional scheme word and one or two bare placeholders: nothing in it is a credential.
_REFERENCE_ONLY_RE = re.compile(r"(?:[A-Za-z][A-Za-z0-9\-]{0,15} )?" + _REF + r"(?::" + _REF + r")?\Z")
_JSON_FIELD_RE = re.compile(
    r'"([^"\\\r\n]{1,64})"(\s{0,8}:\s{0,8})'
    r'(?:"((?:[^"\\]|\\.){0,4096})"|(-?[0-9][0-9.eE+\-]{0,40}))',
    re.DOTALL,
)
# Pagination cursors end in "token" but are not credentials.
_NOT_SECRET_SUFFIXES = ("pagetoken", "nexttoken", "continuationtoken", "synctoken")
_QUERY_KEYS = ("name", "url", "method", "tag", "status", "id")


class CollectionError(ValueError):
    """A collection operation was given something it cannot accept."""


class SchemaError(CollectionError):
    """A JSON document is not a valid collection document."""


class PathError(CollectionError):
    """A path does not parse or does not lead to the expected kind of item."""


# --------------------------------------------------------------------------- #
# Paths
# --------------------------------------------------------------------------- #

def split_path(path: Any) -> tuple:
    """``"Auth/Login"`` -> ``("Auth", "Login")``; ``""`` and ``"/"`` are the root.

    ``\\/`` is a literal slash and ``\\\\`` a literal backslash.  A tuple or list
    of names is accepted as is.  Raises ``PathError``.
    """
    if path is None:
        return ()
    if isinstance(path, (tuple, list)):
        raw = list(path)
    elif isinstance(path, str):
        if len(path) > MAX_PATH_CHARS:
            raise PathError("path is too long")
        text = path[1:] if path.startswith("/") else path
        if text.endswith("/") and not text.endswith("\\/"):
            text = text[:-1]
        if not text.strip():
            return ()
        if "\\" not in text:
            raw = text.split("/")
        else:
            raw, current, i = [], [], 0
            while i < len(text):
                c = text[i]
                if c == "\\" and text[i + 1:i + 2] in ("/", "\\"):
                    current.append(text[i + 1])
                    i += 2
                elif c == "/":
                    raw.append("".join(current))
                    current = []
                    i += 1
                else:
                    current.append(c)
                    i += 1
            raw.append("".join(current))
    else:
        raise PathError("a path is text or a sequence of names")
    if len(raw) > MAX_FOLDER_DEPTH + 1:
        raise PathError("path has too many segments")
    parts = []
    for segment in raw:
        if not isinstance(segment, str) or not segment.strip():
            raise PathError("path has an empty segment")
        parts.append(segment.strip())
    return tuple(parts)


def join_path(parts: Iterable) -> str:
    """Inverse of ``split_path``: names joined with ``/``, slashes inside a name escaped."""
    out = []
    for part in parts:
        text = str(part)
        if "/" in text or "\\" in text:
            text = text.replace("\\", "\\\\").replace("/", "\\/")
        out.append(text)
    return "/".join(out)


# --------------------------------------------------------------------------- #
# Field checks (strict: wrong types are refused, never coerced)
# --------------------------------------------------------------------------- #

def _looks_like_path(name: str) -> bool:
    """True when a name reads as a filesystem location rather than a label.

    Absolute (leading ``/`` or ``\\``, which covers UNC), home-relative
    (``~``, ``~user/``), a drive prefix, a ``file:`` URL, or any segment made
    only of dots.  Percent-encoded separators and dots count as well.
    """
    probe = name[:MAX_PATH_CHARS].strip().lower()
    if "%" in probe:
        probe = probe.replace("%2f", "/").replace("%5c", "\\").replace("%2e", ".")
    if not probe:
        return False
    if probe[0] in "/\\" or probe.startswith("file:"):
        return True
    if _DRIVE_RE.match(probe) or _HOME_RE.match(probe):
        return True
    if "." not in probe:
        return False
    for segment in _SEPARATOR_RE.split(probe):
        segment = segment.strip()
        if segment and not segment.strip(". "):
            return True
    return False


def _neutral_name(value: Any) -> str:
    """Importer text as a label: path-like text is rewritten, never refused or followed.

    Returns ``""`` when nothing usable is left; the caller supplies a fallback.
    """
    if not isinstance(value, str):
        return ""
    text = value.strip()
    if not _looks_like_path(text):
        return text
    trimmed = text.lstrip("/\\ ")
    if trimmed and not _looks_like_path(trimmed):
        return trimmed
    # Blunt but predictable: no separators and no escapes are left to form a path.
    text = _SEPARATOR_RE.sub(" ", text).replace("%", " ")
    while text[:5].lower() == "file:":
        text = text[5:]
    text = " ".join(text.split()).lstrip("~.: ")
    return "" if _looks_like_path(text) else text


def _clean_name(value: Any, what: str = "name") -> str:
    if not isinstance(value, str):
        raise CollectionError(f"{what} must be text")
    name = value.strip()
    if not name:
        raise CollectionError(f"{what} is empty")
    if len(name) > MAX_NAME_CHARS:
        raise CollectionError(f"{what} is longer than {MAX_NAME_CHARS} characters")
    if _CONTROL_RE.search(name):
        raise CollectionError(f"{what} holds a control character")
    if _looks_like_path(name):
        raise CollectionError(f"{what} reads as a filesystem path; use a plain label")
    return name


def _clean_text(value: Any, what: str, limit: int = MAX_TEXT_CHARS) -> str:
    if not isinstance(value, str):
        raise CollectionError(f"{what} must be text")
    if len(value) > limit:
        raise CollectionError(f"{what} is longer than {limit} characters")
    return value


def _clean_id(value: Any, what: str = "id") -> str:
    if not isinstance(value, str) or not _ID_RE.match(value):
        raise CollectionError(f"{what} must be 1-128 characters: letters, digits, '_', '.', ':', '-'")
    if not value.strip("."):
        raise CollectionError(f"{what} cannot be made only of dots")
    return value


def _clean_timestamp(value: Any, what: str) -> str:
    if not isinstance(value, str) or (value and not _TIMESTAMP_RE.match(value)):
        raise CollectionError(f"{what} must be an ISO 8601 date or date-time, or empty")
    return value


def _clean_tags(value: Any, what: str = "tags") -> tuple:
    if isinstance(value, str) or not isinstance(value, (tuple, list)):
        raise CollectionError(f"{what} must be a list of text")
    out: list = []
    for tag in value:
        if not isinstance(tag, str):
            raise CollectionError(f"{what} must be a list of text")
        tag = tag.strip()
        if not tag or len(tag) > MAX_TAG_CHARS or _CONTROL_RE.search(tag):
            raise CollectionError(f"a tag is 1-{MAX_TAG_CHARS} characters without control characters")
        if tag not in out:
            out.append(tag)
    if len(out) > MAX_TAGS:
        raise CollectionError(f"more than {MAX_TAGS} {what}")
    return tuple(out)


def _clean_names(value: Any, what: str) -> tuple:
    """Lower-cased header or parameter names flagged as credentials."""
    if isinstance(value, str) or not isinstance(value, (tuple, list)):
        raise CollectionError(f"{what} must be a list of names")
    out: list = []
    for name in value:
        if not isinstance(name, str) or not name or len(name) > 256 or _CONTROL_RE.search(name):
            raise CollectionError(f"{what} must be a list of names")
        if name.lower() not in out:
            out.append(name.lower())
    if len(out) > MAX_HEADERS:
        raise CollectionError(f"more than {MAX_HEADERS} {what}")
    return tuple(out)


def _clean_headers(value: Any, what: str = "headers") -> dict:
    if not isinstance(value, Mapping):
        raise CollectionError(f"{what} must be a mapping of name to value")
    if len(value) > MAX_HEADERS:
        raise CollectionError(f"more than {MAX_HEADERS} {what}")
    out: dict = {}
    seen: set = set()
    for name, text in value.items():
        if not isinstance(name, str) or not _TOKEN_RE.match(name):
            raise CollectionError("a header name must be an HTTP token")
        if not isinstance(text, str):
            raise CollectionError(f"header {name} must have a text value")
        if len(text) > MAX_HEADER_VALUE_CHARS:
            raise CollectionError(f"header {name} is longer than {MAX_HEADER_VALUE_CHARS} characters")
        if _HEADER_BREAK_RE.search(text):
            raise CollectionError(f"header {name} holds CR, LF or NUL")
        if name.lower() in seen:
            raise CollectionError(f"header {name} is repeated")
        seen.add(name.lower())
        out[name] = text
    return out


def _clean_tree(value: Any, what: str, budget: list, depth: int = 0) -> Any:
    """A bounded copy of JSON-like data (also stops cycles through the depth cap)."""
    budget[0] -= 1
    if budget[0] < 0:
        raise CollectionError(f"{what} holds too many values")
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, str):
        if len(value) > MAX_TEXT_CHARS:
            raise CollectionError(f"{what} holds a text longer than {MAX_TEXT_CHARS} characters")
        return value
    if isinstance(value, int):
        if abs(value) >= 1 << 63:
            raise CollectionError(f"{what} holds an integer outside the 64-bit range")
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise CollectionError(f"{what} holds a number that is not finite")
        return value
    if depth >= MAX_TREE_DEPTH:
        raise CollectionError(f"{what} is nested too deeply")
    if isinstance(value, Mapping):
        out: dict = {}
        for key, item in value.items():
            if not isinstance(key, str) or len(key) > MAX_NAME_CHARS:
                raise CollectionError(f"{what} has a key that is not short text")
            out[key] = _clean_tree(item, what, budget, depth + 1)
        return out
    if isinstance(value, (list, tuple)):
        return [_clean_tree(item, what, budget, depth + 1) for item in value]
    raise CollectionError(f"{what} holds a value that is not JSON data")


def _clean_mapping(value: Any, what: str, budget: Optional[list] = None) -> dict:
    if not isinstance(value, Mapping):
        raise CollectionError(f"{what} must be a mapping")
    if not value:
        return {}
    return _clean_tree(value, what, [MAX_TREE_NODES] if budget is None else budget)


def _clean_assertions(value: Any, budget: Optional[list] = None) -> tuple:
    if isinstance(value, (str, Mapping)) or not isinstance(value, (tuple, list)):
        raise CollectionError("assertions must be a list of mappings")
    if len(value) > MAX_ASSERTIONS:
        raise CollectionError(f"more than {MAX_ASSERTIONS} assertions")
    shared = [MAX_TREE_NODES] if budget is None else budget
    return tuple(_clean_mapping(item, "an assertion", shared) for item in value)


_EXTRACTOR_KEYS = ("name", "source", "expression", "index", "required", "secret", "transforms")


def _clean_extractor(value: Any) -> Extractor:
    if isinstance(value, Mapping):
        unknown = [key for key in value if key not in _EXTRACTOR_KEYS]
        if unknown or "name" not in value or "source" not in value:
            raise CollectionError("an extractor needs 'name' and 'source' and has no unknown fields")
        transforms = value.get("transforms", ())
        if isinstance(transforms, str) or not isinstance(transforms, (tuple, list)):
            raise CollectionError("extractor transforms must be a list of text")
        value = Extractor(
            name=value["name"], source=value["source"], expression=value.get("expression", ""),
            index=value.get("index", 0), required=value.get("required", True),
            secret=value.get("secret", False), transforms=tuple(transforms),
        )
    if not isinstance(value, Extractor):
        raise CollectionError("an extractor is a variables.Extractor or a mapping")
    if not isinstance(value.name, str) or not _VARIABLE_RE.match(value.name):
        raise CollectionError("an extractor name is a variable name")
    if value.source not in SOURCES:
        raise CollectionError("an extractor has an unknown source")
    if not isinstance(value.expression, str) or len(value.expression) > 1024:
        raise CollectionError("an extractor expression must be short text")
    if isinstance(value.index, bool) or not isinstance(value.index, int) or abs(value.index) > 1_000_000:
        raise CollectionError("an extractor index must be a small integer")
    if not isinstance(value.required, bool) or not isinstance(value.secret, bool):
        raise CollectionError("extractor 'required' and 'secret' must be true or false")
    if len(value.transforms) > 16 or not all(
        isinstance(t, str) and len(t) <= 1024 for t in value.transforms
    ):
        raise CollectionError("extractor transforms must be at most 16 short texts")
    return value


def _clean_extractors(value: Any) -> tuple:
    if isinstance(value, (str, Mapping)) or not isinstance(value, (tuple, list)):
        raise CollectionError("extractors must be a list")
    if len(value) > MAX_EXTRACTORS:
        raise CollectionError(f"more than {MAX_EXTRACTORS} extractors")
    return tuple(_clean_extractor(item) for item in value)


def _clean_template(request: Any) -> ImportedRequest:
    """The stored form of a request: a plain ``ImportedRequest`` without name, tags or response."""
    if not isinstance(request, ImportedRequest):
        raise CollectionError("a request template must be an ImportedRequest")
    if not isinstance(request.method, str) or not _METHOD_RE.match(request.method):
        raise CollectionError("method must be an HTTP token of at most 32 characters")
    url = request.url
    if not isinstance(url, str) or not url.strip():
        raise CollectionError("URL must be non-empty text")
    if len(url) > MAX_URL_CHARS:
        raise CollectionError(f"URL is longer than {MAX_URL_CHARS} characters")
    if _CONTROL_RE.search(url):
        raise CollectionError("URL holds a control character")
    body = request.body
    if body is not None:
        body = _clean_text(body, "body", MAX_BODY_CHARS)
    source = request.source
    if not isinstance(source, str) or len(source) > 64 or _CONTROL_RE.search(source):
        raise CollectionError("source must be short text")
    status = request.response_status
    if status is not None and (isinstance(status, bool) or not isinstance(status, int)
                               or not 100 <= status <= 599):
        raise CollectionError("response status must be an integer from 100 to 599")
    return ImportedRequest(
        method=request.method.upper(), url=url, headers=_clean_headers(request.headers or {}),
        body=body, source=source, response_status=status,
    )


def _secret_field(name: Any) -> bool:
    """True when a header, parameter or JSON field name suggests a credential."""
    text = str(name)[:256]
    if not looks_secret_name(text):
        return False
    compact = "".join(c for c in text.lower() if c.isalnum())
    return not compact.endswith(_NOT_SECRET_SUFFIXES)


def _is_form(headers: Mapping, body: Optional[str]) -> bool:
    for name, value in headers.items():
        if str(name).lower() == "content-type":
            return "x-www-form-urlencoded" in str(value).lower()
    if not body or len(body) > MAX_BODY_CHARS:
        return False
    head = body.lstrip()[:1]
    return "=" in body and head not in ("{", "[", "<") and not any(c.isspace() for c in body[:2048])


# --------------------------------------------------------------------------- #
# Variables and environments
# --------------------------------------------------------------------------- #

class Variables(dict):
    """A ``name -> value`` mapping with secret flags.

    It is a plain ``dict`` of text values, so it can be passed wherever
    ``variables.Environment`` takes a mapping.  ``secrets`` holds names flagged
    secret (a flagged name may have no value: that is how a redacted variable
    loads back) and ``public`` holds names the caller declared not secret even
    though the name looks like a credential.
    """

    def __init__(self, values: Optional[Mapping] = None, *, secrets: Iterable = (),
                 public: Iterable = ()):
        super().__init__()
        self.secrets: set = set()
        self.public: set = set()
        if values is not None and not isinstance(values, Mapping):
            raise CollectionError("variables must be a mapping of name to value")
        for name, value in (values or {}).items():
            self.set(name, value)
        for name in secrets:
            self.mark_secret(name)
        for name in public:
            self.mark_secret(name, False)

    def set(self, name: str, value: Any, *, secret: Optional[bool] = None) -> None:
        """Store ``value`` as text; ``secret=None`` leaves the flag as it is."""
        if not isinstance(name, str) or not _VARIABLE_RE.match(name):
            raise CollectionError("variable names are 1-64 characters: letters, digits, '_', '.', '-'")
        if value is None:
            text = ""
        elif isinstance(value, bool):
            text = "true" if value else "false"
        elif isinstance(value, (str, int, float)):
            text = str(value)
        else:
            raise CollectionError(f"variable {name} must have a text or number value")
        if len(text) > MAX_VALUE_CHARS:
            raise CollectionError(f"variable {name} is longer than {MAX_VALUE_CHARS} characters")
        if name not in self and len(self) >= MAX_VARIABLES:
            raise CollectionError(f"more than {MAX_VARIABLES} variables")
        dict.__setitem__(self, name, text)
        if secret is not None:
            self.mark_secret(name, secret)

    def unset(self, name: str) -> None:
        self.pop(name, None)
        self.secrets.discard(name)
        self.public.discard(name)

    def mark_secret(self, name: str, secret: bool = True) -> None:
        if not isinstance(name, str) or not _VARIABLE_RE.match(name):
            raise CollectionError("variable names are 1-64 characters: letters, digits, '_', '.', '-'")
        if secret:
            self.secrets.add(name)
            self.public.discard(name)
        else:
            self.secrets.discard(name)
            if looks_secret_name(name):
                self.public.add(name)

    def flag(self, name: str) -> Optional[bool]:
        """True / False for an explicit flag, None when only the name heuristic applies."""
        if name in self.secrets:
            return True
        return False if name in self.public else None

    def is_secret(self, name: str) -> bool:
        return name in self.secrets or (name not in self.public and looks_secret_name(name))

    def secret_names(self) -> list:
        return sorted(name for name in set(self) | self.secrets if self.is_secret(name))

    def missing(self) -> list:
        """Secret names that carry no value (redacted in the document they came from)."""
        return sorted(name for name in self.secrets if name not in self)

    def copy(self) -> "Variables":
        return Variables(self, secrets=self.secrets, public=self.public)

    def check(self) -> None:
        """Re-validate after direct ``dict`` mutation. Raises ``CollectionError``."""
        fresh = Variables(dict(self))
        for name in self.secrets | self.public:
            fresh.mark_secret(name, name in self.secrets)
        if len(self.secrets) > MAX_VARIABLES:
            raise CollectionError(f"more than {MAX_VARIABLES} variables")
        dict.clear(self)
        dict.update(self, fresh)
        self.secrets, self.public = fresh.secrets, fresh.public

    def to_dict(self, redact: bool = True) -> dict:
        return {
            "variables": {
                name: (REDACTED if _masking(redact) and self.is_secret(name) else value)
                for name, value in sorted(self.items())
            },
            "secret": self.secret_names(),
        }

    def __eq__(self, other: object) -> bool:
        if isinstance(other, Variables):
            return (dict.__eq__(self, other) and self.secrets == other.secrets
                    and self.public == other.public)
        return dict.__eq__(self, other)

    def __ne__(self, other: object) -> bool:
        return not self.__eq__(other)

    __hash__ = None  # type: ignore[assignment]

    def __repr__(self) -> str:
        return f"Variables({self.to_dict()['variables']!r})"


def _as_variables(value: Any) -> Variables:
    if isinstance(value, Variables):
        return value
    return Variables(value)


@dataclass
class EnvironmentSet:
    """Named environments in display order, each a ``Variables`` mapping."""

    environments: dict = field(default_factory=dict)      # name -> Variables
    extra: dict = field(default_factory=dict)             # name -> unknown fields, kept for round trips

    def __post_init__(self):
        self.check()

    def check(self) -> None:
        if not isinstance(self.environments, dict) or not isinstance(self.extra, dict):
            raise CollectionError("environments must be a mapping of name to variables")
        if len(self.environments) > MAX_ENVIRONMENTS:
            raise CollectionError(f"more than {MAX_ENVIRONMENTS} environments")
        fresh: dict = {}
        for name, values in self.environments.items():
            clean = _clean_name(name, "environment name")
            if clean in fresh:
                raise CollectionError(f"environment {clean!r} is repeated")
            values = _as_variables(values)
            values.check()
            fresh[clean] = values
        self.environments = fresh
        self.extra = {
            name: _clean_mapping(value, "unknown environment fields")
            for name, value in self.extra.items() if name in fresh
        }

    def names(self) -> list:
        return list(self.environments)

    def __contains__(self, name: object) -> bool:
        return name in self.environments

    def __len__(self) -> int:
        return len(self.environments)

    def get(self, name: str) -> Variables:
        if not isinstance(name, str) or name.strip() not in self.environments:
            raise CollectionError(f"no environment named {clip(name, 80)!r}")
        return self.environments[name.strip()]

    def add(self, name: str, variables: Optional[Mapping] = None, *, secrets: Iterable = (),
            public: Iterable = ()) -> Variables:
        name = _clean_name(name, "environment name")
        if name in self.environments:
            raise CollectionError(f"environment {name!r} already exists")
        if len(self.environments) >= MAX_ENVIRONMENTS:
            raise CollectionError(f"more than {MAX_ENVIRONMENTS} environments")
        values = Variables(variables, secrets=secrets, public=public)
        if isinstance(variables, Variables):
            values = variables.copy()
            for flagged in secrets:
                values.mark_secret(flagged)
            for flagged in public:
                values.mark_secret(flagged, False)
        self.environments[name] = values
        return values

    def remove(self, name: str) -> Variables:
        values = self.get(name)
        del self.environments[name.strip()]
        self.extra.pop(name.strip(), None)
        return values

    def rename(self, name: str, new_name: str) -> Variables:
        values = self.get(name)
        new_name = _clean_name(new_name, "environment name")
        if new_name != name.strip() and new_name in self.environments:
            raise CollectionError(f"environment {new_name!r} already exists")
        old = name.strip()
        self.environments = {(new_name if key == old else key): item
                             for key, item in self.environments.items()}
        if old in self.extra:
            self.extra[new_name] = self.extra.pop(old)
        return values

    def duplicate(self, name: str, new_name: str) -> Variables:
        """A copy of one environment under a new name (start "account B" from "account A")."""
        return self.add(new_name, self.get(name).copy())

    def environment(self, name: str, *, base: Optional[Mapping] = None,
                    overrides: Optional[Mapping] = None, now: Any = None,
                    seed: Optional[int] = None) -> Environment:
        """A ``variables.Environment``: ``base`` < the named environment < ``overrides``."""
        chosen = self.get(name)
        try:
            env = Environment(base, chosen, overrides, now=now, seed=seed)
            for variable in chosen:
                if chosen.flag(variable) is not None:
                    env.set(variable, chosen[variable], secret=chosen.flag(variable))
        except VariableError as exc:
            raise CollectionError(f"environment {name!r}: {exc}") from None
        return env

    def copy(self) -> "EnvironmentSet":
        return EnvironmentSet(
            {name: values.copy() for name, values in self.environments.items()},
            {name: _clean_mapping(value, "unknown environment fields")
             for name, value in self.extra.items()},
        )

    def to_dict(self, redact: bool = True) -> dict:
        return {name: values.to_dict(redact) for name, values in self.environments.items()}


class _LabEnvironment(Environment):
    """Leaves ``$`` variables in the text unless the caller pinned ``now`` / ``seed``."""

    def __init__(self, now: Any = None, seed: Optional[int] = None):
        super().__init__(now=now, seed=seed)
        self._pinned = {
            "$timestamp": now is not None, "$isoTimestamp": now is not None,
            "$uuid": seed is not None, "$randomInt": seed is not None,
        }

    def left_for_sender(self, name: str) -> bool:
        return name in DYNAMIC_VARIABLES and not self._pinned.get(name, False)

    def dynamic(self, name: str) -> Optional[str]:
        if self.left_for_sender(name):
            return None
        return super().dynamic(name)


# --------------------------------------------------------------------------- #
# Redaction
# --------------------------------------------------------------------------- #

def _longest_first(item: str) -> tuple:
    return (-len(item), item)


class _Redactor:
    """Masks by field name and by known secret value. Never raises on odd text.

    ``secrets`` are taken in the order given, so the caller lists the values
    that matter most first.  ``truncated`` is True when a value was left out:
    more than ``MAX_MASKED_SECRETS`` of them, too many long ones, or one longer
    than a variable value can be.
    """

    def __init__(self, secrets: Iterable = ()):
        seen: set = set()
        short: set = set()
        lengthy: set = set()
        kept = long_kept = 0
        self.truncated = False
        for value in secrets:
            # A piece of the placeholder itself cannot be masked: it is in every placeholder.
            if (not isinstance(value, str) or len(value) < MIN_SECRET_CHARS or value in seen
                    or value in REDACTED):
                continue
            seen.add(value)
            is_long = len(value) > _REGEX_SECRET_CHARS
            if (kept >= MAX_MASKED_SECRETS or len(value) > MAX_VALUE_CHARS
                    or (is_long and long_kept >= _MAX_LONG_SECRETS)):
                self.truncated = True
                continue
            kept += 1
            long_kept += is_long
            for form in (value, quote(value.encode("utf-8", "replace"), safe="-._~"),
                         json.dumps(value, ensure_ascii=False)[1:-1]):
                (lengthy if len(form) > _REGEX_SECRET_CHARS else short).add(form)
        ordered = sorted(short, key=_longest_first)
        self._known = re.compile("|".join(re.escape(item) for item in ordered)) if ordered else None
        # Compiling a pattern from long values costs far more than searching for them.
        self._long = tuple(sorted(lengthy, key=_longest_first))

    def text(self, value: Any) -> Any:
        if not isinstance(value, str) or not value:
            return value
        for needle in self._long:
            if len(needle) <= len(value) and needle in value:
                value = value.replace(needle, REDACTED)
        if self._known is not None:
            value = self._known.sub(REDACTED, value)
        return value

    def _pairs(self, text: str, extra: tuple, separator: str = "&") -> str:
        if "=" not in text:
            return text
        pieces = []
        for piece in text.split(separator):
            key, has_value, value = piece.partition("=")
            if has_value and value and value != REDACTED and not _REFERENCE_ONLY_RE.match(value):
                plain = unquote_plus(key, errors="replace").strip().lower()
                if plain in extra or _secret_field(plain):
                    piece = key + "=" + REDACTED
            pieces.append(piece)
        return separator.join(pieces)

    def header(self, name: str, value: str, extra: tuple = ()) -> str:
        lowered = str(name).lower()
        if lowered in ("cookie", "set-cookie"):
            pieces = []
            for piece in str(value).split(";"):
                key, has_value, item = piece.partition("=")
                item = item.strip()
                if has_value and item and item != REDACTED and not _REFERENCE_ONLY_RE.match(item):
                    piece = key + "=" + REDACTED
                elif not has_value and piece.strip() and not _REFERENCE_ONLY_RE.match(piece.strip()):
                    piece = " " + REDACTED if piece.startswith(" ") else REDACTED
                pieces.append(piece)
            return ";".join(pieces)
        if lowered in SENSITIVE_HEADERS or lowered in extra or _secret_field(lowered):
            return value if _REFERENCE_ONLY_RE.match(str(value)) else REDACTED
        return self.text(value)

    def url(self, url: str, extra: tuple = ()) -> str:
        head, has_fragment, fragment = str(url).partition("#")
        head, has_query, query = head.partition("?")
        start = head.find("://")
        if start >= 0:
            end = head.find("/", start + 3)
            end = len(head) if end < 0 else end
            authority = head[start + 3:end]
            if "@" in authority:
                userinfo, host = authority.rsplit("@", 1)
                if not _REFERENCE_ONLY_RE.match(userinfo):
                    userinfo = REDACTED
                head = head[:start + 3] + userinfo + "@" + host + head[end:]
        out = head
        if has_query:
            out += "?" + self._pairs(query, extra)
        if has_fragment:
            out += "#" + self._pairs(fragment, extra)
        return self.text(out)

    def body(self, body: Optional[str], form: bool, extra: tuple = ()) -> Optional[str]:
        if body is None or not isinstance(body, str):
            return None
        text = body
        if form:
            text = self._pairs(text, extra)
        elif '"' in text:
            def hide(match: "re.Match") -> str:
                if not _secret_field(match.group(1)):
                    return match.group(0)
                quoted = match.group(3)
                if quoted is not None and (quoted == REDACTED or _REFERENCE_ONLY_RE.match(quoted)):
                    return match.group(0)
                return '"' + match.group(1) + '"' + match.group(2) + '"' + REDACTED + '"'
            text = _JSON_FIELD_RE.sub(hide, text)
        return self.text(text)

    def tree(self, value: Any, key: str = "") -> Any:
        """Free-form data: secret-named members and known values masked (depth is capped on entry)."""
        if isinstance(value, str):
            if key and _secret_field(key) and not _REFERENCE_ONLY_RE.match(value):
                return REDACTED
            return self.text(value)
        if isinstance(value, dict):
            return {name: self.tree(item, name) for name, item in value.items()}
        if isinstance(value, (list, tuple)):
            return [self.tree(item, key) for item in value]
        if key and _secret_field(key) and isinstance(value, (int, float)) and not isinstance(value, bool):
            return REDACTED
        return value


_PLAIN = _Redactor()


def _masking(redact: Any) -> bool:
    """Masking is the default and stays on unless the caller passes exactly ``False``."""
    return redact is not False


def _headers_out(headers: Mapping, redactor: Optional[_Redactor], extra: tuple = ()) -> list:
    if redactor is None:
        return [{"name": name, "value": value} for name, value in headers.items()]
    return [{"name": name, "value": redactor.header(name, value, extra)}
            for name, value in headers.items()]


def _variables_out(values: Variables, redactor: Optional[_Redactor]) -> list:
    out = []
    for name in sorted(set(values) | values.secrets):
        secret = values.is_secret(name)
        entry: dict = {"name": name, "secret": secret}
        if name not in values or (redactor is not None and secret):
            entry["redacted"] = True
        else:
            entry["value"] = values[name] if redactor is None else redactor.text(values[name])
        out.append(entry)
    return out


def _with_extra(known: dict, extra: Mapping, redactor: Optional[_Redactor]) -> dict:
    for key, value in extra.items():
        if key not in known:
            known[key] = value if redactor is None else redactor.tree(value, key)
    return known


# --------------------------------------------------------------------------- #
# Model
# --------------------------------------------------------------------------- #

@dataclass
class SavedRequest:
    """One saved request: the template plus what the researcher knows about it.

    ``request`` is the template (``{{name}}`` placeholders allowed); its
    ``name`` and ``tags`` are kept empty, the saved request's own are used.
    ``assertions`` are plain mappings this module stores but does not run.
    ``secret_headers`` / ``secret_params`` name extra headers and parameters
    to treat as credentials when redacting.
    """

    id: str
    name: str
    request: ImportedRequest = field(repr=False)
    description: str = field(default="", repr=False)   # free text is kept out of repr():
    notes: str = field(default="", repr=False)         # it may hold a pasted credential
    tags: tuple = ()
    extractors: tuple = ()
    assertions: tuple = field(default=(), repr=False)
    expected: str = field(default="", repr=False)
    status: str = "untested"
    last_result: dict = field(default_factory=dict, repr=False)
    secret_headers: tuple = ()
    secret_params: tuple = ()
    extra: dict = field(default_factory=dict, repr=False)
    template_extra: dict = field(default_factory=dict, repr=False)

    def __post_init__(self):
        self.check()

    def check(self, budget: Optional[list] = None) -> None:
        """Validate and normalise every field. Raises ``CollectionError``."""
        if self.id != "":
            self.id = _clean_id(self.id)
        self.name = _clean_name(self.name, "request name")
        self.request = _clean_template(self.request)
        self.description = _clean_text(self.description, "description")
        self.notes = _clean_text(self.notes, "notes")
        self.expected = _clean_text(self.expected, "expected")
        self.tags = _clean_tags(self.tags)
        self.extractors = _clean_extractors(self.extractors)
        self.assertions = _clean_assertions(self.assertions, budget)
        if self.status not in STATUSES:
            raise CollectionError(f"status must be one of {', '.join(STATUSES)}")
        self.last_result = _clean_mapping(self.last_result, "last result", budget)
        self.secret_headers = _clean_names(self.secret_headers, "secret headers")
        self.secret_params = _clean_names(self.secret_params, "secret parameters")
        self.extra = _clean_mapping(self.extra, "unknown request fields", budget)
        self.template_extra = _clean_mapping(self.template_extra, "unknown template fields", budget)

    @property
    def method(self) -> str:
        return self.request.method

    @property
    def url(self) -> str:
        return self.request.url

    def fingerprint(self) -> str:
        """SHA-256 over name, method, URL, headers and body: the source of a derived id."""
        template = self.request
        payload = json.dumps(
            [self.name, template.method, template.url, list(template.headers.items()), template.body],
            ensure_ascii=True, separators=(",", ":"),
        )
        return hashlib.sha256(payload.encode("ascii")).hexdigest()

    def as_imported(self, headers: Optional[Mapping] = None) -> ImportedRequest:
        """The template as an ``ImportedRequest`` carrying this request's name and tags."""
        template = self.request
        return ImportedRequest(
            method=template.method, url=template.url,
            headers=dict(template.headers if headers is None else headers), body=template.body,
            name=self.name, source=template.source, response_status=template.response_status,
            tags=self.tags,
        )

    def copy(self) -> "SavedRequest":
        return SavedRequest(
            id=self.id, name=self.name, request=self.request, description=self.description,
            notes=self.notes, tags=self.tags, extractors=self.extractors,
            assertions=self.assertions, expected=self.expected, status=self.status,
            last_result=self.last_result, secret_headers=self.secret_headers,
            secret_params=self.secret_params, extra=self.extra, template_extra=self.template_extra,
        )

    def _out(self, redactor: Optional[_Redactor]) -> dict:
        template = self.request
        shown = _PLAIN if redactor is None else redactor
        raw = redactor is None
        request: dict = {
            "method": template.method,
            "url": template.url if raw else shown.url(template.url, self.secret_params),
            "headers": _headers_out(template.headers, redactor, self.secret_headers),
        }
        if template.body is not None:
            request["body"] = template.body if raw else shown.body(
                template.body, _is_form(template.headers, template.body), self.secret_params)
        if template.source:
            request["source"] = template.source
        if template.response_status is not None:
            request["response_status"] = template.response_status
        out: dict = {
            "type": "request", "id": self.id, "name": self.name, "status": self.status,
            "request": _with_extra(request, self.template_extra, redactor),
        }
        for key, value in (("description", self.description), ("notes", self.notes),
                           ("expected", self.expected)):
            if value:
                out[key] = value if raw else shown.text(value)
        if self.tags:
            out["tags"] = list(self.tags)
        if self.extractors:
            out["extractors"] = [extractor.to_dict() for extractor in self.extractors]
        if self.assertions:
            out["assertions"] = [dict(a) if raw else shown.tree(a) for a in self.assertions]
        if self.last_result:
            out["last_result"] = dict(self.last_result) if raw else shown.tree(self.last_result)
        if self.secret_headers:
            out["secret_headers"] = list(self.secret_headers)
        if self.secret_params:
            out["secret_params"] = list(self.secret_params)
        return _with_extra(out, self.extra, redactor)

    def to_dict(self, redact: bool = True) -> dict:
        """This request alone, masked by field name unless ``redact`` is exactly ``False``.

        A request does not know the collection's variables: use
        ``Collection.to_dict`` to also mask their values where they are repeated.
        """
        return self._out(_PLAIN if _masking(redact) else None)


@dataclass
class Folder:
    """A named group of folders and requests with variables and default headers to inherit."""

    name: str = ""
    description: str = field(default="", repr=False)
    items: list = field(default_factory=list)             # Folder | SavedRequest, display order
    variables: Variables = field(default_factory=Variables)
    headers: dict = field(default_factory=dict, repr=False)   # may hold credentials
    extra: dict = field(default_factory=dict, repr=False)
    _names: Optional[dict] = field(default=None, init=False, repr=False, compare=False)

    def __post_init__(self):
        self.check()

    def check(self, budget: Optional[list] = None) -> None:
        """Validate this folder's own fields and its direct children's names."""
        if self.name != "":
            self.name = _clean_name(self.name, "folder name")
        self.description = _clean_text(self.description, "description")
        if not isinstance(self.items, list):
            raise CollectionError("folder items must be a list")
        self.variables = _as_variables(self.variables)
        self.variables.check()
        self.headers = _clean_headers(self.headers, "default headers")
        self.extra = _clean_mapping(self.extra, "unknown folder fields", budget)
        self._names = None
        self._lookup()

    def _lookup(self) -> dict:
        """Child name -> child; rebuilt when the list changed behind our back."""
        if self._names is None or len(self._names) != len(self.items):
            names: dict = {}
            for item in self.items:
                if not isinstance(item, (Folder, SavedRequest)):
                    raise CollectionError("a folder holds only folders and saved requests")
                if not item.name or item.name in names:
                    raise CollectionError(
                        f"folder {self.name!r} holds an unnamed item or two items named {item.name!r}"
                    )
                names[item.name] = item
            self._names = names
        return self._names

    def child(self, name: str) -> Any:
        """The direct child with that name, or None."""
        return self._lookup().get(name)

    def folders(self) -> list:
        return [item for item in self.items if isinstance(item, Folder)]

    def requests(self) -> list:
        return [item for item in self.items if isinstance(item, SavedRequest)]

    def copy(self, _depth: int = 0) -> "Folder":
        if _depth > MAX_FOLDER_DEPTH:
            raise CollectionError(f"folders are nested deeper than {MAX_FOLDER_DEPTH} levels")
        return Folder(
            name=self.name, description=self.description,
            items=[item.copy(_depth + 1) if isinstance(item, Folder) else item.copy()
                   for item in self.items],
            variables=self.variables.copy(), headers=dict(self.headers), extra=self.extra,
        )

    def _out(self, redactor: Optional[_Redactor], depth: int = 0) -> dict:
        if depth > MAX_FOLDER_DEPTH:
            raise CollectionError(f"folders are nested deeper than {MAX_FOLDER_DEPTH} levels")
        out: dict = {
            "type": "folder", "name": self.name,
            "items": [item._out(redactor, depth + 1) if isinstance(item, Folder)
                      else item._out(redactor) for item in self.items],
        }
        if self.description:
            out["description"] = self.description if redactor is None else redactor.text(self.description)
        if self.variables or self.variables.secrets:
            out["variables"] = _variables_out(self.variables, redactor)
        if self.headers:
            out["headers"] = _headers_out(self.headers, redactor)
        return _with_extra(out, self.extra, redactor)

    def _secret_values(self, _depth: int = 0) -> list:
        """Secret variable values of this folder and the folders below it."""
        if _depth > MAX_FOLDER_DEPTH:
            raise CollectionError(f"folders are nested deeper than {MAX_FOLDER_DEPTH} levels")
        values = [value for name, value in self.variables.items() if self.variables.is_secret(name)]
        for item in self.items:
            if isinstance(item, Folder):
                values.extend(item._secret_values(_depth + 1))
        return values

    def to_dict(self, redact: bool = True) -> dict:
        """This folder and everything below it.

        Masked unless ``redact`` is exactly ``False``; the secret values of the
        variables in this subtree are also masked where they are repeated.
        """
        if not _masking(redact):
            return self._out(None)
        return self._out(_Redactor(self._secret_values()))


@dataclass(frozen=True)
class Entry:
    """One row of ``Collection.walk()``: where an item sits and the item itself."""

    parts: tuple
    kind: str                         # "folder" | "request"
    item: Any = field(repr=False)

    @property
    def path(self) -> str:
        return join_path(self.parts)

    @property
    def depth(self) -> int:
        return len(self.parts)

    @property
    def name(self) -> str:
        return self.parts[-1] if self.parts else ""

    def to_dict(self, redact: bool = True) -> dict:
        out = {"path": self.path, "depth": self.depth, "kind": self.kind, "name": self.name}
        if self.kind == "request":
            item = self.item
            out.update({
                "id": item.id, "method": item.method,
                "url": _PLAIN.url(item.url, item.secret_params) if _masking(redact) else item.url,
                "status": item.status, "tags": list(item.tags),
            })
        return out


@dataclass
class ResolvedRequest:
    """The effective request for one environment. ``request`` holds the real values."""

    path: str
    id: str
    name: str
    environment: str
    request: ImportedRequest = field(repr=False)
    rendered: bool = True             # False when rendering failed and ``request`` is the template
    unresolved: tuple = ()
    dynamic: tuple = ()               # $ variables left for the sender
    inherited_headers: tuple = ()     # header names that came from a folder
    errors: tuple = ()
    warnings: tuple = ()
    _redactor: Any = field(default=None, repr=False, compare=False)
    _secret_headers: tuple = field(default=(), repr=False, compare=False)
    _secret_params: tuple = field(default=(), repr=False, compare=False)
    _cost: int = field(default=0, repr=False, compare=False)    # share of a plan's budget

    @property
    def ok(self) -> bool:
        """True when the request rendered and no variable is unresolved."""
        return self.rendered and not self.unresolved and not self.errors

    def to_dict(self, redact: bool = True) -> dict:
        request = self.request
        url, headers, body = request.url, dict(request.headers), request.body
        if _masking(redact):
            shown = self._redactor or _PLAIN
            url = shown.url(url, self._secret_params)
            headers = {name: shown.header(name, value, self._secret_headers)
                       for name, value in headers.items()}
            body = shown.body(body, _is_form(request.headers, body), self._secret_params)
        return {
            "ok": self.ok, "path": self.path, "id": self.id, "name": self.name,
            "environment": self.environment, "method": request.method, "url": url,
            "headers": headers, "body": body, "rendered": self.rendered,
            "unresolved": list(self.unresolved), "dynamic": list(self.dynamic),
            "inherited_headers": list(self.inherited_headers),
            "errors": list(self.errors), "warnings": list(self.warnings),
        }


@dataclass
class PlanStep:
    """One request of a dry-run plan with its scope verdict. Nothing was sent to produce it."""

    index: int
    resolved: ResolvedRequest
    verdict: str = VERDICT_UNCHECKED
    pending: tuple = ()               # unresolved names an earlier step's extractor provides
    missing: tuple = ()               # unresolved names nothing in the plan provides
    defines: tuple = ()               # names this step's extractors define
    invalid: tuple = ()               # extractor problems
    assertions: int = 0
    expected: str = field(default="", repr=False)

    @property
    def blocked(self) -> bool:
        return self.verdict.startswith("blocked") or bool(self.resolved.errors)

    @property
    def state(self) -> str:
        if self.resolved.errors:
            return "blocked: template error"
        if self.verdict.startswith("blocked"):
            return self.verdict
        if self.missing:
            return "needs variables"
        if self.pending:
            return "waits on earlier steps"
        return "ready"

    def to_dict(self, redact: bool = True) -> dict:
        out = self.resolved.to_dict(redact)
        expected = self.expected
        if _masking(redact):
            expected = (self.resolved._redactor or _PLAIN).text(expected)
        out.update({
            "index": self.index, "verdict": self.verdict, "state": self.state,
            "blocked": self.blocked, "pending": list(self.pending), "missing": list(self.missing),
            "defines": list(self.defines), "invalid": list(self.invalid),
            "assertions": self.assertions, "expected": expected,
        })
        return out


@dataclass
class RunPlan:
    """The requests below a folder, rendered in order for a person to review.

    Nothing was sent to build it and nothing here can send it: ``to_dict()``
    says ``"sent": false``.  ``truncated`` is True when the plan reached
    ``MAX_PLAN_CHARS`` and its later steps were left unrendered.
    """

    folder: str
    environment: str
    scope_checked: bool
    steps: list = field(default_factory=list)
    truncated: bool = False

    def sendable(self) -> list:
        """Steps that are not blocked by scope or by a template error (still only a list)."""
        return [step for step in self.steps if not step.blocked]

    def counts(self) -> dict:
        out = {"total": len(self.steps), "ready": 0, "waiting": 0, "needs_variables": 0, "blocked": 0}
        for step in self.steps:
            state = step.state
            key = ("ready" if state == "ready" else "waiting" if state == "waits on earlier steps"
                   else "needs_variables" if state == "needs variables" else "blocked")
            out[key] += 1
        return out

    def to_dict(self, redact: bool = True) -> dict:
        return {
            "dry_run": True, "sent": False, "note": "review only: nothing was sent",
            "folder": self.folder, "environment": self.environment,
            "scope_checked": self.scope_checked, "truncated": self.truncated,
            "counts": self.counts(),
            "steps": [step.to_dict(redact) for step in self.steps],
        }


@dataclass
class Coverage:
    """Test-status counts for the requests under a folder."""

    total: int = 0
    by_status: dict = field(default_factory=dict)
    untested: list = field(default_factory=list)              # paths
    without_assertions: list = field(default_factory=list)    # paths

    @property
    def done(self) -> int:
        return self.by_status.get("tested", 0) + self.by_status.get("finding", 0)

    @property
    def ratio(self) -> float:
        return round(self.done / self.total, 4) if self.total else 0.0

    def to_dict(self, limit: int = 1000) -> dict:
        return {
            "total": self.total, "by_status": dict(self.by_status), "done": self.done,
            "ratio": self.ratio,
            "untested_count": len(self.untested), "untested": self.untested[:limit],
            "without_assertions_count": len(self.without_assertions),
            "without_assertions": self.without_assertions[:limit],
        }


@dataclass
class MergeResult:
    """The merged collection and what happened on the way. Carries field names, no values."""

    collection: Any
    strategy: str
    added: list = field(default_factory=list)                 # request paths taken from the other side
    identical: int = 0
    conflicts: list = field(default_factory=list)             # {"path", "kind", "fields", "resolution"}
    reassigned_ids: list = field(default_factory=list)        # {"path", "old", "new"}
    environments_added: list = field(default_factory=list)

    @property
    def ok(self) -> bool:
        """True when nothing conflicted."""
        return not self.conflicts

    def to_dict(self) -> dict:
        return {
            "ok": self.ok, "strategy": self.strategy, "added": list(self.added),
            "identical": self.identical,
            "conflicts": [dict(item, fields=list(item["fields"])) for item in self.conflicts],
            "reassigned_ids": [dict(item) for item in self.reassigned_ids],
            "environments_added": list(self.environments_added),
        }


@dataclass
class DiffResult:
    """Requests added, removed and changed between two collections.

    ``changed`` items are ``{"path", "id", "old_path", "old_id", "matched_by",
    "changes"}`` and a change is ``{"field", "old", "new"}`` with the real
    values; ``to_dict()`` redacts and shortens them.
    """

    added: list = field(default_factory=list)                 # {"path", "id", "name"}
    removed: list = field(default_factory=list)
    changed: list = field(default_factory=list)
    unchanged: int = 0
    _redactor: Any = field(default=None, repr=False, compare=False)

    @property
    def same(self) -> bool:
        return not (self.added or self.removed or self.changed)

    def _show(self, name: str, value: Any, redact: bool, limit: int) -> Any:
        if _masking(redact):
            shown = self._redactor or _PLAIN
            if name == "url" and isinstance(value, str):
                value = shown.url(value)
            elif name == "body" and isinstance(value, str):
                value = shown.body(value, _is_form({}, value))
            elif name.startswith("header:") and isinstance(value, str):
                value = shown.header(name[7:], value)
            else:
                value = shown.tree(value)
        if isinstance(value, str) and len(value) > limit:
            value = value[:limit] + "…"
        return value

    def to_dict(self, redact: bool = True, limit: int = 500) -> dict:
        changed = []
        for item in self.changed:
            entry = {key: value for key, value in item.items() if key != "changes"}
            entry["changes"] = [
                {"field": change["field"],
                 "old": self._show(change["field"], change["old"], redact, limit),
                 "new": self._show(change["field"], change["new"], redact, limit)}
                for change in item["changes"]
            ]
            changed.append(entry)
        out = {
            "same": self.same, "added": [dict(item) for item in self.added],
            "removed": [dict(item) for item in self.removed], "changed": changed,
            "unchanged": self.unchanged,
        }
        if _masking(redact) and self._redactor is not None and self._redactor.truncated:
            out["redaction_partial"] = True
        return out


_COMPARED = ("name", "method", "url", "body", "description", "notes", "expected", "status",
             "tags", "extractors", "assertions", "last_result")


def _request_changes(old: SavedRequest, new: SavedRequest) -> list:
    """Field-level differences between two saved requests (ids and paths aside)."""
    def view(saved: SavedRequest) -> dict:
        return {
            "name": saved.name, "method": saved.request.method, "url": saved.request.url,
            "body": saved.request.body, "description": saved.description, "notes": saved.notes,
            "expected": saved.expected, "status": saved.status, "tags": list(saved.tags),
            "extractors": [extractor.to_dict() for extractor in saved.extractors],
            "assertions": [dict(a) for a in saved.assertions], "last_result": dict(saved.last_result),
        }

    before, after = view(old), view(new)
    changes = [{"field": key, "old": before[key], "new": after[key]}
               for key in _COMPARED if before[key] != after[key]]
    old_headers = {name.lower(): (name, value) for name, value in old.request.headers.items()}
    new_headers = {name.lower(): (name, value) for name, value in new.request.headers.items()}
    for lowered in list(old_headers) + [name for name in new_headers if name not in old_headers]:
        mine, theirs = old_headers.get(lowered), new_headers.get(lowered)
        if (mine and mine[1]) != (theirs and theirs[1]) or (mine is None) != (theirs is None):
            changes.append({"field": "header:" + (theirs or mine)[0],
                            "old": mine[1] if mine else None, "new": theirs[1] if theirs else None})
    return changes


def _default_name(request: ImportedRequest) -> str:
    url = str(request.url or "")
    start = url.find("://")
    slash = url.find("/", start + 3 if start >= 0 else 0)
    path = (url[slash:] if slash >= 0 else url).split("?", 1)[0].split("#", 1)[0]
    label = clip(f"{str(request.method or 'GET').upper()} {path or '/'}", MAX_NAME_CHARS)
    return _neutral_name(label) or "Untitled request"


def _safe_name(value: Any, fallback: str) -> str:
    """A usable item name from importer text: printable, single line, bounded, not a path."""
    text = _neutral_name(clip(value, MAX_NAME_CHARS)) if isinstance(value, str) else ""
    return text or fallback


def _placeholder_load(template: ImportedRequest, env: Environment) -> int:
    """``{{`` occurrences in a request template and in every variable value it can reach.

    Each variable counts once.  The count may be high (a ``{{`` that is not a
    placeholder) but never low, and it stops just past ``MAX_PLACEHOLDERS``.
    Rendering and the static review compare names pairwise, so this is checked
    before either runs.
    """
    texts = [template.url, template.body or ""]
    texts += [value for value in template.headers.values() if isinstance(value, str)]
    count = 0
    for text in texts:
        count += text.count("{{")
        if count > MAX_PLACEHOLDERS:
            return count
    names: set = set()
    for text in texts:
        if "{{" in text:
            names.update(_PLACEHOLDER_NAME_RE.findall(text))
    queue = sorted(names)
    while queue:
        value = env.get(queue.pop())
        if not value or "{{" not in value:
            continue
        count += value.count("{{")
        if count > MAX_PLACEHOLDERS:
            return count
        for inner in _PLACEHOLDER_NAME_RE.findall(value):
            if inner not in names:
                names.add(inner)
                queue.append(inner)
    return count


@dataclass
class _Context:
    """What a folder chain and an environment contribute to every request below it."""

    env: _LabEnvironment
    headers: dict                     # lower-case name -> (name, value)
    redactor: _Redactor
    environment: str
    partial: bool = False             # not every secret value could be collected for masking
    cost: int = 0                     # share of a plan's budget spent building this context


@dataclass
class Collection:
    """A saved request collection: metadata, a root folder and named environments.

    ``created`` and ``updated`` are ISO 8601 strings supplied by the caller;
    nothing here reads the clock.  An empty ``id`` is derived from the name and
    ``created``.
    """

    id: str = ""
    name: str = ""
    description: str = field(default="", repr=False)
    created: str = ""
    updated: str = ""
    root: Folder = field(default_factory=Folder)
    environments: EnvironmentSet = field(default_factory=EnvironmentSet)
    origin: dict = field(default_factory=dict, repr=False)   # where it came from (importer summary)
    extra: dict = field(default_factory=dict, repr=False)
    document_extra: dict = field(default_factory=dict, repr=False)
    format_minor: int = FORMAT_MINOR
    _ids: Optional[dict] = field(default=None, init=False, repr=False, compare=False)
    _salts: dict = field(default_factory=dict, init=False, repr=False, compare=False)
    _folders: int = field(default=0, init=False, repr=False, compare=False)

    def __post_init__(self):
        self._check_meta()
        self.reindex()

    # -- invariants --------------------------------------------------------- #

    def _check_meta(self, budget: Optional[list] = None) -> None:
        self.name = _clean_name(self.name, "collection name")
        self.description = _clean_text(self.description, "description")
        self.created = _clean_timestamp(self.created, "created")
        self.updated = _clean_timestamp(self.updated, "updated")
        if not isinstance(self.root, Folder):
            raise CollectionError("root must be a Folder")
        if not isinstance(self.environments, EnvironmentSet):
            raise CollectionError("environments must be an EnvironmentSet")
        self.origin = _clean_mapping(self.origin, "origin", budget)
        self.extra = _clean_mapping(self.extra, "unknown collection fields", budget)
        self.document_extra = _clean_mapping(self.document_extra, "unknown document fields", budget)
        if isinstance(self.format_minor, bool) or not isinstance(self.format_minor, int) \
                or not 0 <= self.format_minor <= 9999:
            raise CollectionError("format_minor must be a small non-negative integer")
        if self.id == "":
            digest = hashlib.sha256(f"{self.name}\x00{self.created}".encode("utf-8", "replace"))
            self.id = "col-" + digest.hexdigest()[:16]
        self.id = _clean_id(self.id, "collection id")

    def _entries(self, folder: Folder, parts: tuple) -> Iterator:
        """Depth-first ``(parts, item)`` below ``folder`` in display order, without recursion."""
        stack = [(parts, iter(folder.items))]
        while stack:
            prefix, pending = stack[-1]
            item = next(pending, None)
            if item is None:
                stack.pop()
                continue
            here = prefix + (item.name,)
            yield here, item
            if isinstance(item, Folder):
                if len(stack) > MAX_FOLDER_DEPTH:
                    raise CollectionError(f"folders are nested deeper than {MAX_FOLDER_DEPTH} levels")
                stack.append((here, iter(item.items)))

    def reindex(self) -> "Collection":
        """Rebuild the id index after direct changes: checks nesting, counts, names and ids."""
        ids: dict = {}
        unassigned: list = []
        folders = 0
        self.root._lookup()
        for _, item in self._entries(self.root, ()):
            if isinstance(item, Folder):
                folders += 1
                if folders > MAX_FOLDERS:
                    raise CollectionError(f"more than {MAX_FOLDERS} folders")
                item._names = None
                item._lookup()
            elif isinstance(item, SavedRequest):
                if item.id == "":
                    unassigned.append(item)
                elif item.id in ids:
                    raise CollectionError(f"request id {item.id!r} is used twice")
                else:
                    ids[item.id] = item
            else:
                raise CollectionError("a folder holds only folders and saved requests")
            if len(ids) + len(unassigned) > MAX_REQUESTS:
                raise CollectionError(f"more than {MAX_REQUESTS} requests")
        self._ids, self._salts, self._folders = ids, {}, folders
        for item in unassigned:
            self._register(item)
        return self

    def validate(self) -> "Collection":
        """Re-check every field of every item, then ``reindex``. Raises ``CollectionError``."""
        budget = [MAX_DOCUMENT_NODES]
        self._check_meta(budget)
        self.environments.check()
        self.root.check(budget)
        if self.root.name != "":
            raise CollectionError("the root folder has no name")
        for _, item in self._entries(self.root, ()):
            if not isinstance(item, (Folder, SavedRequest)):
                raise CollectionError("a folder holds only folders and saved requests")
            item.check(budget)
        return self.reindex()

    def _index(self) -> dict:
        if self._ids is None:
            self.reindex()
        return self._ids

    def _derive_id(self, saved: SavedRequest) -> str:
        ids = self._index()
        base = saved.fingerprint()
        salt = self._salts.get(base, 0)

        def salted(number: int) -> str:
            if not number:
                return "req-" + base[:16]
            return "req-" + hashlib.sha256(f"{base}#{number}".encode("ascii")).hexdigest()[:16]

        candidate = salted(salt)
        while candidate in ids:
            salt += 1
            candidate = salted(salt)
        self._salts[base] = salt
        return candidate

    def _register(self, saved: SavedRequest) -> None:
        ids = self._index()
        if saved.id == "" or (saved.id in ids and ids[saved.id] is not saved):
            saved.id = self._derive_id(saved)
        ids[saved.id] = saved

    # -- addressing --------------------------------------------------------- #

    def _locate(self, path: Any) -> tuple:
        """``(parts, parent folder or None, item)`` for a path. Raises ``PathError``."""
        parts = split_path(path)
        parent: Optional[Folder] = None
        item: Any = self.root
        for index, name in enumerate(parts):
            if not isinstance(item, Folder):
                raise PathError(f"{join_path(parts[:index])!r} is a request, not a folder")
            parent, item = item, item.child(name)
            if item is None:
                raise PathError(f"nothing at {clip(join_path(parts[:index + 1]), 200)!r}")
        return parts, parent, item

    def get(self, path: Any) -> Any:
        """The folder or request at ``path`` (the root for an empty path)."""
        return self._locate(path)[2]

    def folder(self, path: Any = "") -> Folder:
        parts, _, item = self._locate(path)
        if not isinstance(item, Folder):
            raise PathError(f"{join_path(parts)!r} is a request, not a folder")
        return item

    def request(self, path: Any) -> SavedRequest:
        parts, _, item = self._locate(path)
        if not isinstance(item, SavedRequest):
            raise PathError(f"{join_path(parts) or '/'!r} is a folder, not a request")
        return item

    def by_id(self, request_id: str) -> SavedRequest:
        found = self._index().get(request_id) if isinstance(request_id, str) else None
        if found is None:
            raise CollectionError(f"no request with id {clip(request_id, 80)!r}")
        return found

    def path_of(self, item: Any) -> str:
        """The path of a request (or its id) or of a folder object."""
        if isinstance(item, str):
            item = self.by_id(item)
        if item is self.root:
            return ""
        for parts, found in self._entries(self.root, ()):
            if found is item:
                return join_path(parts)
        raise CollectionError("the item is not part of this collection")

    def _chain(self, parts: tuple) -> list:
        """The folders from the root down to the parent of ``parts``."""
        chain = [self.root]
        for name in parts[:-1]:
            chain.append(chain[-1].child(name))
        return chain

    # -- structure ---------------------------------------------------------- #

    @staticmethod
    def _position(folder: Folder, index: Optional[int]) -> int:
        if index is None:
            return len(folder.items)
        if isinstance(index, bool) or not isinstance(index, int) or not 0 <= index <= len(folder.items):
            raise CollectionError(f"index must be between 0 and {len(folder.items)}")
        return index

    def _insert(self, folder: Folder, item: Any, index: Optional[int] = None) -> None:
        position = self._position(folder, index)
        names = folder._lookup()
        if item.name in names:
            raise CollectionError(
                f"an item named {item.name!r} already exists in {self.path_of(folder) or '/'!r}"
            )
        ids = self._index()
        if isinstance(item, SavedRequest):
            if len(ids) >= MAX_REQUESTS:
                raise CollectionError(f"more than {MAX_REQUESTS} requests")
            self._register(item)
        else:
            inner = [found for _, found in self._entries(item, ())]
            requests = [found for found in inner if isinstance(found, SavedRequest)]
            folders = len(inner) - len(requests) + 1
            if len(ids) + len(requests) > MAX_REQUESTS:
                raise CollectionError(f"more than {MAX_REQUESTS} requests")
            if self._folders + folders > MAX_FOLDERS:
                raise CollectionError(f"more than {MAX_FOLDERS} folders")
            for found in requests:
                self._register(found)
            self._folders += folders
        folder.items.insert(position, item)
        names[item.name] = item

    def _detach(self, folder: Folder, item: Any, forget: bool = True) -> int:
        position = next(i for i, found in enumerate(folder.items) if found is item)
        names = folder._lookup()
        del folder.items[position]
        names.pop(item.name, None)
        if forget:
            self._forget(item)
        return position

    def _forget(self, item: Any) -> None:
        """Drop a detached item (and everything below it) from the id index."""
        ids = self._index()
        if isinstance(item, SavedRequest):
            ids.pop(item.id, None)
            return
        inner = [found for _, found in self._entries(item, ())]
        for found in inner:
            if isinstance(found, SavedRequest):
                ids.pop(found.id, None)
        self._folders -= sum(1 for found in inner if isinstance(found, Folder)) + 1

    def _height(self, item: Any) -> int:
        if not isinstance(item, Folder):
            return 0
        deepest = 0
        for parts, found in self._entries(item, ()):
            if isinstance(found, Folder):
                deepest = max(deepest, len(parts))
        return deepest + 1

    def add_folder(self, path: Any, *, description: str = "", variables: Optional[Mapping] = None,
                   secrets: Iterable = (), headers: Optional[Mapping] = None,
                   index: Optional[int] = None, parents: bool = False) -> Folder:
        """Create the folder at ``path``. ``parents=True`` also creates missing folders above it."""
        parts = split_path(path)
        if not parts:
            raise PathError("the root folder already exists")
        if len(parts) > MAX_FOLDER_DEPTH:
            raise CollectionError(f"folders are nested deeper than {MAX_FOLDER_DEPTH} levels")
        parent = self.root
        for depth, name in enumerate(parts[:-1]):
            child = parent.child(name)
            if child is None and parents:
                child = Folder(name=name)
                self._insert(parent, child)
            if not isinstance(child, Folder):
                raise PathError(f"no folder at {join_path(parts[:depth + 1])!r}")
            parent = child
        values = Variables(variables, secrets=secrets)
        if isinstance(variables, Variables):
            values = variables.copy()
            for name in secrets:
                values.mark_secret(name)
        created = Folder(name=parts[-1], description=description, variables=values,
                         headers=dict(headers or {}))
        self._insert(parent, created, index)
        return created

    def add_request(self, folder_path: Any, request: Any, *, name: Optional[str] = None,
                    id: Optional[str] = None, index: Optional[int] = None,
                    **fields: Any) -> SavedRequest:
        """Save ``request`` (an ``ImportedRequest`` or a ``SavedRequest``) in a folder.

        ``fields`` are ``SavedRequest`` fields (description, notes, tags,
        extractors, assertions, expected, status, last_result, secret_headers,
        secret_params).  Without ``id`` one is derived from the content.
        """
        folder = self.folder(folder_path)
        allowed = ("description", "notes", "tags", "extractors", "assertions", "expected",
                   "status", "last_result", "secret_headers", "secret_params")
        unknown = [key for key in fields if key not in allowed]
        if unknown:
            raise CollectionError(f"unknown request field {clip(unknown[0], 40)!r}")
        if isinstance(request, SavedRequest):
            saved = request.copy()
            if name is not None:
                saved.name = name
            if id is not None:
                saved.id = id
            for key, value in fields.items():
                setattr(saved, key, value)
            saved.check()
        elif isinstance(request, ImportedRequest):
            # The label an importer recovered is data: a path-like one is rewritten, not refused.
            label = name if name is not None else (_neutral_name(request.name)
                                                   or _default_name(request))
            fields.setdefault("tags", tuple(request.tags or ()))
            saved = SavedRequest(id="" if id is None else id, name=label, request=request, **fields)
        else:
            raise CollectionError("add_request takes an ImportedRequest or a SavedRequest")
        if id is not None and saved.id in self._index():
            raise CollectionError(f"request id {saved.id!r} is already used")
        self._insert(folder, saved, index)
        return saved

    def rename(self, path: Any, new_name: str) -> Any:
        parts, parent, item = self._locate(path)
        if parent is None:
            raise PathError("the root folder cannot be renamed")
        kind = "folder name" if isinstance(item, Folder) else "request name"
        new_name = _clean_name(new_name, kind)
        if new_name != item.name:
            names = parent._lookup()
            if new_name in names:
                raise CollectionError(f"an item named {new_name!r} already exists in that folder")
            del names[item.name]
            item.name = new_name
            names[new_name] = item
        return item

    def remove(self, path: Any) -> Any:
        """Detach and return the item at ``path`` (a folder goes with everything below it)."""
        _, parent, item = self._locate(path)
        if parent is None:
            raise PathError("the root folder cannot be removed")
        self._detach(parent, item)
        return item

    def move(self, path: Any, to_folder: Any, *, index: Optional[int] = None) -> Any:
        """Move an item into another folder, or to another position in its own folder."""
        _, parent, item = self._locate(path)
        if parent is None:
            raise PathError("the root folder cannot be moved")
        target_parts, _, target = self._locate(to_folder)
        if not isinstance(target, Folder):
            raise PathError(f"{join_path(target_parts)!r} is a request, not a folder")
        if isinstance(item, Folder):
            if target is item or any(found is target for _, found in self._entries(item, ())):
                raise CollectionError("a folder cannot be moved into itself")
            if len(target_parts) + self._height(item) > MAX_FOLDER_DEPTH:
                raise CollectionError(f"folders are nested deeper than {MAX_FOLDER_DEPTH} levels")
        if target is not parent and item.name in target._lookup():
            raise CollectionError(f"an item named {item.name!r} already exists in the target folder")
        origin = self._detach(parent, item, forget=False)
        try:
            position = self._position(target, index)
        except CollectionError:
            parent.items.insert(origin, item)
            parent._lookup()[item.name] = item
            raise
        target.items.insert(position, item)
        target._lookup()[item.name] = item
        return item

    def duplicate(self, path: Any, *, name: Optional[str] = None) -> Any:
        """Copy an item next to the original. Copied requests get new derived ids."""
        _, parent, item = self._locate(path)
        if parent is None:
            raise PathError("the root folder cannot be duplicated")
        copy = item.copy()
        if name is None:
            base = clip(item.name, MAX_NAME_CHARS - 16)
            name, number = base + " copy", 1
            while name in parent._lookup():
                number += 1
                name = f"{base} copy {number}"
        copy.name = _clean_name(name, "name")
        if isinstance(copy, SavedRequest):
            copy.id = ""
        else:
            for _, found in self._entries(copy, ()):
                if isinstance(found, SavedRequest):
                    found.id = ""
        position = next(i for i, found in enumerate(parent.items) if found is item) + 1
        self._insert(parent, copy, position)
        return copy

    def reorder(self, folder_path: Any, names: Iterable) -> Folder:
        """Put the named children first, in that order; the others keep their relative order."""
        folder = self.folder(folder_path)
        lookup = folder._lookup()
        if isinstance(names, str):
            raise CollectionError("reorder takes a list of child names")
        wanted: list = []
        seen: set = set()
        for name in names:
            name = name.strip() if isinstance(name, str) else name
            if not isinstance(name, str) or name not in lookup:
                raise CollectionError(f"no child named {clip(name, 80)!r} in that folder")
            if name in seen:
                raise CollectionError(f"{name!r} is listed twice")
            seen.add(name)
            wanted.append(lookup[name])
        folder.items[:] = wanted + [item for item in folder.items if item.name not in seen]
        return folder

    def _selected(self, selection: Any) -> list:
        """Requests named by paths, entries, requests or folders, in order, each once."""
        if isinstance(selection, (str, Entry, SavedRequest, Folder)):
            selection = [selection]
        out: list = []
        seen: set = set()
        for one in selection:
            if isinstance(one, Entry):
                one = one.item
            if isinstance(one, (str, tuple)):
                one = self.get(one)
            if isinstance(one, SavedRequest):
                found = [one]
            elif isinstance(one, Folder):
                found = [item for _, item in self._entries(one, ()) if isinstance(item, SavedRequest)]
            else:
                raise CollectionError("select requests by path, entry, request or folder")
            for request in found:
                if self._index().get(request.id) is not request:
                    raise CollectionError("a selected request is not part of this collection")
                if request.id not in seen:
                    seen.add(request.id)
                    out.append(request)
        return out

    def bulk_tag(self, selection: Any, *, add: Iterable = (), remove: Iterable = ()) -> list:
        """Add and remove tags on many requests. Returns the ids of the requests that changed."""
        adding = _clean_tags(list(add), "tags to add")
        removing = set(_clean_tags(list(remove), "tags to remove"))
        changed: list = []
        for request in self._selected(selection):
            tags = [tag for tag in request.tags if tag not in removing]
            tags += [tag for tag in adding if tag not in tags]
            if tuple(tags) != request.tags:
                request.tags = _clean_tags(tags)
                changed.append(request.id)
        return changed

    def set_status(self, path: Any, status: str, *, last_result: Optional[Mapping] = None) -> SavedRequest:
        """Set a request's test status and, optionally, its last result summary."""
        request = self.request(path)
        if status not in STATUSES:
            raise CollectionError(f"status must be one of {', '.join(STATUSES)}")
        summary = None if last_result is None else _clean_mapping(last_result, "last result")
        request.status = status
        if summary is not None:
            request.last_result = summary
        return request

    def touch(self, updated: str) -> "Collection":
        """Record the caller's ``updated`` timestamp."""
        self.updated = _clean_timestamp(updated, "updated")
        return self

    def copy(self) -> "Collection":
        return Collection(
            id=self.id, name=self.name, description=self.description, created=self.created,
            updated=self.updated, root=self.root.copy(), environments=self.environments.copy(),
            origin=self.origin, extra=self.extra, document_extra=self.document_extra,
            format_minor=self.format_minor,
        )

    # -- reading ------------------------------------------------------------ #

    def walk(self, folder_path: Any = "") -> list:
        """Every folder and request below ``folder_path`` as ``Entry`` rows in display order."""
        parts, _, start = self._locate(folder_path)
        if not isinstance(start, Folder):
            return [Entry(parts, "request", start)]
        return [Entry(here, "folder" if isinstance(item, Folder) else "request", item)
                for here, item in self._entries(start, parts)]

    def requests(self, folder_path: Any = "") -> list:
        """The request rows of ``walk``."""
        return [entry for entry in self.walk(folder_path) if entry.kind == "request"]

    def find(self, query: str = "", *, name: Optional[str] = None, url: Optional[str] = None,
             method: Optional[str] = None, tag: Any = None, status: Optional[str] = None,
             folder: Any = "") -> list:
        """Requests matching every condition, in display order.

        ``query`` is free text matched against name and URL (case-insensitive
        substrings); words such as ``method:POST``, ``tag:idor``,
        ``status:untested``, ``url:/api``, ``name:login`` and ``id:...`` narrow
        it.  The keyword arguments do the same for values with spaces.
        """
        if not isinstance(query, str) or len(query) > MAX_QUERY_CHARS:
            raise CollectionError(f"a query is text of at most {MAX_QUERY_CHARS} characters")
        wanted: dict = {key: [] for key in _QUERY_KEYS}
        words: list = []
        for token in query.split():
            key, has_value, value = token.partition(":")
            if has_value and value and key.lower() in wanted:
                wanted[key.lower()].append(value)
            else:
                words.append(token.casefold())
        for key, value in (("name", name), ("url", url), ("method", method), ("status", status)):
            if value is not None:
                if not isinstance(value, str):
                    raise CollectionError(f"{key} must be text")
                wanted[key].append(value)
        if tag is not None:
            tags = [tag] if isinstance(tag, str) else list(tag)
            if not all(isinstance(one, str) for one in tags):
                raise CollectionError("tag must be text or a list of text")
            wanted["tag"].extend(tags)
        for value in wanted["status"]:
            if value not in STATUSES:
                raise CollectionError(f"status must be one of {', '.join(STATUSES)}")
        names = [value.casefold() for value in wanted["name"]]
        urls = [value.casefold() for value in wanted["url"]]
        methods = {value.upper() for value in wanted["method"]}
        tags_wanted = [value.strip().casefold() for value in wanted["tag"]]
        if len(methods) > 1 or len(set(wanted["status"])) > 1 or len(set(wanted["id"])) > 1:
            return []
        found: list = []
        for entry in self.requests(folder):
            item = entry.item
            if methods and item.method not in methods:
                continue
            if wanted["status"] and item.status != wanted["status"][0]:
                continue
            if wanted["id"] and item.id != wanted["id"][0]:
                continue
            label, address = item.name.casefold(), item.url.casefold()
            if any(value not in label for value in names) or any(value not in address for value in urls):
                continue
            if any(word not in label and word not in address for word in words):
                continue
            if tags_wanted:
                own = {one.casefold() for one in item.tags}
                if any(value not in own for value in tags_wanted):
                    continue
            found.append(entry)
        return found

    def coverage(self, folder_path: Any = "") -> Coverage:
        """Counts by status, untested requests and requests without assertions."""
        report = Coverage(by_status={status: 0 for status in STATUSES})
        for entry in self.requests(folder_path):
            report.total += 1
            report.by_status[entry.item.status] = report.by_status.get(entry.item.status, 0) + 1
            if entry.item.status == "untested":
                report.untested.append(entry.path)
            if not entry.item.assertions:
                report.without_assertions.append(entry.path)
        return report

    # -- resolving ---------------------------------------------------------- #

    def _context(self, chain: list, env_name: Optional[str], overrides: Optional[Mapping],
                 now: Any, seed: Optional[int]) -> _Context:
        if overrides is not None and not isinstance(overrides, Mapping):
            raise CollectionError("overrides must be a mapping of name to value")
        headers: dict = {}
        env = _LabEnvironment(now=now, seed=seed)
        layers: list = []                 # variable mappings, outermost first
        loaded = 0

        def load(values: Mapping, scope: str) -> None:
            # A flag belongs to the layer that set it: a name that looks like a credential is
            # secret here even when an outer layer declared the same name public.
            flagged = isinstance(values, Variables)
            for name, value in values.items():
                secret = None
                if flagged:
                    secret = True if values.is_secret(name) else values.flag(name)
                env.set(name, value, scope=scope, secret=secret)
            if flagged:
                for name in values.secrets:
                    env.mark_secret(name)       # also when redaction left it without a value
            layers.append(values)

        try:
            for folder in chain:
                load(folder.variables, "global")
                loaded += len(folder.variables)
                for name, value in folder.headers.items():
                    headers[name.lower()] = (name, value)
            if env_name is not None:
                chosen = self.environments.get(env_name)
                load(chosen, "collection")
                loaded += len(chosen)
            if overrides:
                load(overrides, "request")
                loaded += len(overrides)
        except VariableError as exc:
            raise CollectionError(f"variables cannot be used: {exc}") from None
        # Innermost layer first: when there are more secret values than can be masked by
        # value, the caller's overrides and environment are kept before folder variables.
        secrets: list = []
        seen: set = set()
        partial = False
        resolves = expanded = 0
        for values in reversed(layers):
            flagged = isinstance(values, Variables)
            for name, stored in values.items():
                if not (env.is_secret(name) or (flagged and values.is_secret(name))):
                    continue
                # A value another layer overrides may still be pasted into a note or a template.
                secrets.append("" if stored is None else str(stored))
                if name in seen:
                    continue
                seen.add(name)
                if "{{" not in (env.get(name) or ""):
                    continue
                if resolves >= _MAX_SECRET_RESOLVES or expanded >= _MAX_SECRET_EXPANSION_CHARS:
                    partial = True
                    continue
                resolves += 1
                try:
                    value = env.resolve(name)
                except VariableError:
                    # It may have hit a size limit on the way, so it is charged as a large one.
                    partial = True
                    expanded += _FAILED_RENDER_CHARGE
                    continue
                if value is None:
                    continue
                expanded += len(value)
                if len(value) > MAX_VALUE_CHARS:
                    partial = True
                else:
                    secrets.append(value)
        redactor = _Redactor(secrets)
        return _Context(env, headers, redactor, env_name.strip() if env_name else "",
                        partial=partial or redactor.truncated,
                        cost=loaded * _VARIABLE_CHARGE + expanded)

    def _resolve(self, parts: tuple, saved: SavedRequest, context: _Context,
                 strict: bool) -> ResolvedRequest:
        own = {name.lower() for name in saved.request.headers}
        headers = {name: value for lowered, (name, value) in context.headers.items()
                   if lowered not in own}
        inherited = tuple(headers)
        headers.update(saved.request.headers)
        template = saved.as_imported(headers)
        errors: list = []
        rendered = True
        unresolved: tuple = ()
        dynamic: tuple = ()
        size = len(template.url) + len(template.body or "") + sum(map(len, template.headers.values()))
        load = _placeholder_load(template, context.env)
        if load > MAX_PLACEHOLDERS:
            problem = (f"not rendered: the template and the variables it uses hold more than "
                       f"{MAX_PLACEHOLDERS} placeholders")
            if strict:
                raise CollectionError(problem)
            request, rendered, cost = template, False, size
            errors.append(problem)
        else:
            try:
                render = render_request(template, context.env, strict=strict)
                request = render.request
                cost = (len(request.url) + len(request.body or "")
                        + sum(map(len, request.headers.values())))
                # A nesting limit or a failed filter leaves the placeholder in the text.
                errors.extend(clip(problem, 300) for problem in render.errors)
            except VariableError as exc:
                if strict:
                    raise
                request, rendered, cost = template, False, size + _FAILED_RENDER_CHARGE
                errors.append(clip(exc, 300))
            cost += load * load           # names are compared pairwise further down
            try:
                review = chain_plan([template], env=context.env)
                unresolved = tuple(item["variable"] for item in review.undefined)
                dynamic = tuple(name for name in review.steps[0]["uses"]
                                if context.env.left_for_sender(name))
                for item in review.invalid:
                    problem = clip(item.get("problem", ""), 300)
                    if problem not in errors:
                        errors.append(problem)
            except VariableError as exc:
                errors.append(clip(exc, 300))
        warnings: list = []
        if context.partial:
            warnings.append("not every secret value could be masked by value; "
                            "review this output before sharing it")
        holders = [f"header {name}" for name, value in template.headers.items() if REDACTED in value]
        if REDACTED in template.url:
            holders.insert(0, "URL")
        if template.body and REDACTED in template.body:
            holders.append("body")
        if holders:
            warnings.append("redaction placeholders are still in the template: "
                            + ", ".join(clip(holder, 80) for holder in holders[:10]))
        return ResolvedRequest(
            path=join_path(parts), id=saved.id, name=saved.name, environment=context.environment,
            request=request, rendered=rendered, unresolved=unresolved, dynamic=dynamic,
            inherited_headers=inherited, errors=tuple(errors), warnings=tuple(warnings),
            _redactor=context.redactor, _secret_headers=saved.secret_headers,
            _secret_params=saved.secret_params, _cost=cost,
        )

    def resolve(self, request_path: Any, env_name: Optional[str] = None, *,
                overrides: Optional[Mapping] = None, now: Any = None,
                seed: Optional[int] = None, strict: bool = False) -> ResolvedRequest:
        """The effective request: folder variables and default headers inherited, environment applied.

        Unresolved variables are listed, not raised, unless ``strict=True``
        (then ``variables.TemplateError`` propagates, and a template over
        ``MAX_PLACEHOLDERS`` raises ``CollectionError``).  Raises ``PathError``
        / ``CollectionError`` for an unknown path or environment.
        """
        parts, _, saved = self._locate(request_path)
        if not isinstance(saved, SavedRequest):
            raise PathError(f"{join_path(parts) or '/'!r} is a folder, not a request")
        context = self._context(self._chain(parts), env_name, overrides, now, seed)
        return self._resolve(parts, saved, context, strict)

    def plan_run(self, folder_path: Any = "", env_name: Optional[str] = None, *,
                 scope: Any = None, overrides: Optional[Mapping] = None, now: Any = None,
                 seed: Optional[int] = None) -> RunPlan:
        """The requests below a folder rendered in order for review, each with a scope verdict.

        Nothing is sent, now or later, by this module: the plan is a
        description.  With a ``raven.scope.Scope`` every rendered URL goes
        through ``raven.importers.base.in_scope``; a request the scope does not
        allow is marked ``"blocked: out of scope"``.  The scope is only read.
        A name an earlier step's extractor defines is listed as ``pending``.
        Once the rendered text passes ``MAX_PLAN_CHARS`` the remaining steps are
        listed unrendered with an error and ``truncated`` is set.
        """
        start_parts, _, start = self._locate(folder_path)
        if env_name is not None:
            self.environments.get(env_name)
        plan = RunPlan(folder=join_path(start_parts), environment=env_name.strip() if env_name else "",
                       scope_checked=scope is not None)
        contexts: dict = {}
        provided: set = set()
        spent = 0
        for entry in self.walk(start_parts):
            if entry.kind != "request":
                continue
            saved, parts = entry.item, entry.parts
            if spent > MAX_PLAN_CHARS:
                plan.truncated = True
                resolved = ResolvedRequest(
                    path=join_path(parts), id=saved.id, name=saved.name,
                    environment=plan.environment, request=saved.as_imported(), rendered=False,
                    errors=(f"not rendered: the plan reached its limit of {MAX_PLAN_CHARS} "
                            f"characters; plan a smaller folder",),
                    _secret_headers=saved.secret_headers, _secret_params=saved.secret_params,
                )
            else:
                context = contexts.get(parts[:-1])
                if context is None:
                    context = self._context(self._chain(parts), env_name, overrides, now, seed)
                    contexts[parts[:-1]] = context
                    spent += context.cost
                resolved = self._resolve(parts, saved, context, False)
                spent += resolved._cost
            verdict = _scope_verdict(resolved.request.url, scope)
            pending = tuple(name for name in resolved.unresolved if name in provided)
            invalid: list = []
            defines: list = []
            for extractor in saved.extractors:
                for problem in extractor.problems():
                    invalid.append(f"{extractor.name}: {clip(problem, 200)}")
                if extractor.name not in defines:
                    defines.append(extractor.name)
            step = PlanStep(
                index=len(plan.steps), resolved=resolved, verdict=verdict, pending=pending,
                missing=tuple(name for name in resolved.unresolved if name not in provided),
                defines=tuple(defines), invalid=tuple(invalid),
                assertions=len(saved.assertions), expected=saved.expected,
            )
            if not step.blocked:
                provided.update(defines)
            plan.steps.append(step)
        return plan

    # -- combining ---------------------------------------------------------- #

    def _secret_values(self) -> list:
        # Environments first: they hold the operator's own credentials, and the order
        # decides which values are masked when there are more than can be.
        values: list = []
        scopes = list(self.environments.environments.values()) + [self.root.variables]
        scopes += [item.variables for _, item in self._entries(self.root, ()) if isinstance(item, Folder)]
        for scope in scopes:
            values.extend(value for name, value in scope.items() if scope.is_secret(name))
        return values

    @staticmethod
    def _merge_values(ours: Variables, theirs: Variables, take_theirs: bool) -> list:
        fields: list = []
        for name, value in theirs.items():
            if name not in ours:
                ours.set(name, value, secret=theirs.flag(name))
            elif ours[name] != value:
                fields.append(f"variable:{name}")
                if take_theirs:
                    ours.set(name, value, secret=theirs.flag(name))
        # A flagged name without a value (redacted on their side) never replaces a value.
        for name in theirs.secrets:
            ours.mark_secret(name)
        return fields

    def _merge_scope(self, ours: Folder, theirs: Folder, parts: tuple, strategy: str,
                     report: MergeResult) -> None:
        take = strategy == "prefer-theirs"
        fields: list = []
        if theirs.description and theirs.description != ours.description:
            if not ours.description:
                ours.description = theirs.description
            else:
                fields.append("description")
                if take:
                    ours.description = theirs.description
        fields += self._merge_values(ours.variables, theirs.variables, take)
        known = {name.lower(): name for name in ours.headers}
        for name, value in theirs.headers.items():
            mine = known.get(name.lower())
            if mine is None:
                if len(ours.headers) < MAX_HEADERS:
                    ours.headers[name] = value
            elif ours.headers[mine] != value:
                fields.append(f"header:{name}")
                if take:
                    ours.headers[mine] = value
        if fields:
            report.conflicts.append({
                "path": join_path(parts) or "/", "kind": "folder", "fields": fields,
                "resolution": "took theirs" if take else "kept ours",
            })

    def _adopt(self, folder: Folder, item: Any, here: tuple, report: MergeResult,
               index: Optional[int] = None) -> None:
        copy = item.copy()
        copy.name = here[-1]
        if isinstance(copy, SavedRequest):
            inner = [(here, copy)]
        else:
            inner = [(parts, found) for parts, found in self._entries(copy, here)
                     if isinstance(found, SavedRequest)]
        before = [found.id for _, found in inner]
        self._insert(folder, copy, index)
        for (parts, found), old in zip(inner, before):
            report.added.append(join_path(parts))
            if old and found.id != old:
                report.reassigned_ids.append({"path": join_path(parts), "old": old, "new": found.id})

    def _merge_folder(self, ours: Folder, theirs: Folder, parts: tuple, strategy: str,
                      report: MergeResult) -> None:
        if len(parts) > MAX_FOLDER_DEPTH:
            raise CollectionError(f"folders are nested deeper than {MAX_FOLDER_DEPTH} levels")
        self._merge_scope(ours, theirs, parts, strategy, report)
        # Positions stay valid: items are replaced in place or appended, never removed.
        positions = {item.name: index for index, item in enumerate(ours.items)}
        for item in theirs.items:
            here = parts + (item.name,)
            mine = ours.child(item.name)
            if mine is None:
                self._adopt(ours, item, here, report)
                continue
            if isinstance(mine, Folder) and isinstance(item, Folder):
                self._merge_folder(mine, item, here, strategy, report)
                continue
            if isinstance(mine, SavedRequest) and isinstance(item, SavedRequest):
                fields = [change["field"] for change in _request_changes(mine, item)]
                if not fields:
                    report.identical += 1
                    continue
                kind = "request"
            else:
                kind, fields = "type", ["type"]
            if strategy == "prefer-ours":
                resolution = "kept ours"
            elif strategy == "prefer-theirs":
                index = positions.get(item.name)
                if index is None or ours.items[index] is not mine:
                    index = next(i for i, found in enumerate(ours.items) if found is mine)
                names = ours._lookup()
                del ours.items[index]
                names.pop(mine.name, None)
                self._forget(mine)
                mark = len(report.added)
                self._adopt(ours, item, here, report, index)
                if kind == "request":
                    del report.added[mark:]      # a replacement, not an addition
                resolution = "replaced ours with theirs"
            else:
                base = clip(item.name, MAX_NAME_CHARS - 24)
                name, number = base + " (imported)", 1
                while ours.child(name) is not None:
                    number += 1
                    name = f"{base} (imported {number})"
                self._adopt(ours, item, parts + (name,), report)
                resolution = f"kept both; theirs added as {name!r}"
            report.conflicts.append({"path": join_path(here), "kind": kind, "fields": fields,
                                     "resolution": resolution})

    def merge(self, other: "Collection", *, strategy: str = "keep-both") -> MergeResult:
        """Combine ``other`` (for example a fresh import) into a copy of this collection.

        Items are paired by path.  A request found on both sides with different
        content is a conflict: ``keep-both`` adds theirs under a new name,
        ``prefer-ours`` drops theirs, ``prefer-theirs`` replaces ours in place.
        Folder variables, default headers and environments are united; a
        differing value is a conflict that only ``prefer-theirs`` overwrites.
        Neither input is modified.
        """
        if strategy not in MERGE_STRATEGIES:
            raise CollectionError(f"strategy must be one of {', '.join(MERGE_STRATEGIES)}")
        if not isinstance(other, Collection):
            raise CollectionError("merge takes another Collection")
        merged = self.copy()
        report = MergeResult(collection=merged, strategy=strategy)
        merged._merge_folder(merged.root, other.root, (), strategy, report)
        take = strategy == "prefer-theirs"
        for name, values in other.environments.environments.items():
            if name not in merged.environments:
                merged.environments.add(name, values.copy())
                report.environments_added.append(name)
                continue
            fields = self._merge_values(merged.environments.get(name), values, take)
            if fields:
                report.conflicts.append({
                    "path": name, "kind": "environment", "fields": fields,
                    "resolution": "took theirs" if take else "kept ours",
                })
        merged.validate()
        return report

    def diff(self, other: "Collection") -> DiffResult:
        """What changed from this collection to ``other``, request by request.

        Requests are paired by id, then the rest by path.  A move or a rename
        of a request paired by id shows up as a ``path`` change.
        """
        if not isinstance(other, Collection):
            raise CollectionError("diff takes another Collection")
        old = self.requests()
        new = other.requests()
        result = DiffResult(_redactor=_Redactor(self._secret_values() + other._secret_values()))
        old_by_id = {entry.item.id: entry for entry in old}
        pairs: dict = {}
        used: set = set()
        for entry in new:
            match = old_by_id.get(entry.item.id)
            if match is not None:
                pairs[entry.parts] = (match, "id")
                used.add(match.parts)
        old_by_path = {entry.parts: entry for entry in old if entry.parts not in used}
        for entry in new:
            if entry.parts not in pairs and entry.parts in old_by_path:
                match = old_by_path.pop(entry.parts)
                pairs[entry.parts] = (match, "path")
                used.add(match.parts)
        for entry in new:
            pair = pairs.get(entry.parts)
            if pair is None:
                result.added.append({"path": entry.path, "id": entry.item.id, "name": entry.name})
                continue
            match, how = pair
            changes = _request_changes(match.item, entry.item)
            if match.parts != entry.parts:
                changes.insert(0, {"field": "path", "old": match.path, "new": entry.path})
            if not changes:
                result.unchanged += 1
                continue
            result.changed.append({
                "path": entry.path, "id": entry.item.id, "old_path": match.path,
                "old_id": match.item.id, "matched_by": how, "changes": changes,
            })
        for entry in old:
            if entry.parts not in used:
                result.removed.append({"path": entry.path, "id": entry.item.id, "name": entry.name})
        return result

    # -- output ------------------------------------------------------------- #

    def to_dict(self, redact: bool = True) -> dict:
        """The document ``to_json`` writes, as a plain mapping."""
        self.validate()
        redact = _masking(redact)
        redactor = _Redactor(self._secret_values()) if redact else None
        environments = []
        for name, values in self.environments.environments.items():
            entry = {"name": name, "variables": _variables_out(values, redactor)}
            environments.append(_with_extra(entry, self.environments.extra.get(name, {}), redactor))
        body: dict = {
            "id": self.id, "name": self.name, "environments": environments,
            "root": self.root._out(redactor),
        }
        for key, value in (("description", self.description), ("created", self.created),
                           ("updated", self.updated)):
            if value:
                body[key] = value if redactor is None or key != "description" else redactor.text(value)
        if self.origin:
            body["origin"] = dict(self.origin) if redactor is None else redactor.tree(self.origin)
        # Partial: some known secret value was not masked where it is repeated in free text.
        partial = redactor is not None and redactor.truncated
        document = {
            "schema": SCHEMA,
            "version": f"{FORMAT_MAJOR}.{max(self.format_minor, FORMAT_MINOR)}",
            "redacted": redact,
            "redaction_partial": partial,
            "contains_secrets": not redact or partial,
            "collection": _with_extra(body, self.extra, redactor),
        }
        return _with_extra(document, self.document_extra, redactor)


def _scope_verdict(url: str, scope: Any) -> str:
    if scope is None:
        return VERDICT_UNCHECKED
    if in_scope(url, scope):
        return VERDICT_IN_SCOPE
    head = url.split("?", 1)[0].split("#", 1)[0]
    start = head.find("://")
    slash = head.find("/", start + 3 if start >= 0 else 0)
    origin = head if slash < 0 else head[:slash]
    return VERDICT_UNRESOLVED if "{{" in origin else VERDICT_BLOCKED


# --------------------------------------------------------------------------- #
# JSON
# --------------------------------------------------------------------------- #

def to_json(collection: Collection, *, redact: bool = True, indent: Optional[int] = None) -> str:
    """The collection as a versioned JSON document (deterministic: same state, same bytes).

    With ``redact`` (the default) secret variables and credential headers are
    replaced by placeholders so the text can be shared or attached to a report.
    ``redact=False`` must be asked for by keyword and marks the document
    ``"contains_secrets": true``; so does a redaction that could not cover
    every known value (``"redaction_partial": true``).  Raises
    ``CollectionError`` when the collection is not valid.
    """
    if not isinstance(collection, Collection):
        raise CollectionError("to_json takes a Collection")
    if redact is not True and redact is not False:
        raise CollectionError("redact must be True or False")
    if indent is not None and (isinstance(indent, bool) or not isinstance(indent, int)
                               or not 0 <= indent <= 8):
        raise CollectionError("indent must be None or an integer from 0 to 8")
    try:
        return json.dumps(
            collection.to_dict(redact), ensure_ascii=True, sort_keys=True, allow_nan=False,
            indent=indent, separators=(",", ":") if indent is None else (",", ": "),
        )
    except RecursionError:
        raise CollectionError("the collection is nested too deeply to serialise") from None


def _unique_object(pairs: list) -> dict:
    out = dict(pairs)
    if len(out) != len(pairs):
        raise SchemaError("an object repeats a key")
    return out


def _no_constant(name: str) -> Any:
    raise SchemaError("NaN and Infinity are not JSON")


_KINDS = {"str": (str, "text"), "bool": (bool, "true or false"), "list": (list, "a list"),
          "dict": (dict, "an object"), "int": (int, "an integer")}


def _take(obj: dict, key: str, kind: str, where: str, default: Any = _MISSING) -> Any:
    if key not in obj:
        if default is _MISSING:
            raise SchemaError(f"{where}.{key} is required")
        return default
    value = obj[key]
    wanted, label = _KINDS[kind]
    if not isinstance(value, wanted) or (kind == "int" and isinstance(value, bool)):
        raise SchemaError(f"{where}.{key} must be {label}")
    return value


def _unknown(obj: dict, known: tuple) -> dict:
    return {key: value for key, value in obj.items() if key not in known}


def _headers_in(entries: list, where: str) -> dict:
    out: dict = {}
    if len(entries) > MAX_HEADERS:
        raise SchemaError(f"{where} has more than {MAX_HEADERS} entries")
    for index, entry in enumerate(entries):
        spot = f"{where}[{index}]"
        if not isinstance(entry, dict) or set(entry) != {"name", "value"}:
            raise SchemaError(f"{spot} must be an object with exactly 'name' and 'value'")
        name = _take(entry, "name", "str", spot)
        if name in out:
            raise SchemaError(f"{spot} repeats a header")
        out[name] = _take(entry, "value", "str", spot)
    return out


def _variables_in(entries: list, where: str) -> Variables:
    if len(entries) > MAX_VARIABLES:
        raise SchemaError(f"{where} has more than {MAX_VARIABLES} entries")
    values = Variables()
    seen: set = set()
    for index, entry in enumerate(entries):
        spot = f"{where}[{index}]"
        if not isinstance(entry, dict) or _unknown(entry, ("name", "value", "secret", "redacted")):
            raise SchemaError(f"{spot} must be an object with 'name', 'value', 'secret', 'redacted'")
        name = _take(entry, "name", "str", spot)
        secret = _take(entry, "secret", "bool", spot, None)
        redacted = _take(entry, "redacted", "bool", spot, False)
        if name in seen:
            raise SchemaError(f"{spot} repeats a variable")
        seen.add(name)
        try:
            if redacted:
                if "value" in entry or secret is False:
                    raise SchemaError(f"{spot}: a redacted variable is secret and carries no value")
                values.mark_secret(name)
            else:
                values.set(name, _take(entry, "value", "str", spot), secret=secret)
        except SchemaError:
            raise
        except CollectionError as exc:
            raise SchemaError(f"{spot}: {exc}") from None
    return values


_REQUEST_KEYS = ("type", "id", "name", "status", "request", "description", "notes", "expected",
                 "tags", "extractors", "assertions", "last_result", "secret_headers", "secret_params")
_TEMPLATE_KEYS = ("method", "url", "headers", "body", "source", "response_status")
_FOLDER_KEYS = ("type", "name", "items", "description", "variables", "headers")


def _request_in(obj: dict, where: str, state: dict) -> SavedRequest:
    state["requests"] += 1
    if state["requests"] > MAX_REQUESTS:
        raise SchemaError(f"the document holds more than {MAX_REQUESTS} requests")
    raw = _take(obj, "request", "dict", where)
    spot = where + ".request"
    body = raw.get("body")
    if body is not None and not isinstance(body, str):
        raise SchemaError(f"{spot}.body must be text or null")
    status = raw.get("response_status")
    if status is not None and (isinstance(status, bool) or not isinstance(status, int)):
        raise SchemaError(f"{spot}.response_status must be an integer or null")
    template = ImportedRequest(
        method=_take(raw, "method", "str", spot), url=_take(raw, "url", "str", spot),
        headers=_headers_in(_take(raw, "headers", "list", spot, []), spot + ".headers"),
        body=body, source=_take(raw, "source", "str", spot, ""), response_status=status,
    )
    try:
        return SavedRequest(
            id=_take(obj, "id", "str", where, ""), name=_take(obj, "name", "str", where),
            request=template,
            description=_take(obj, "description", "str", where, ""),
            notes=_take(obj, "notes", "str", where, ""),
            tags=_take(obj, "tags", "list", where, []),
            extractors=_take(obj, "extractors", "list", where, []),
            assertions=_take(obj, "assertions", "list", where, []),
            expected=_take(obj, "expected", "str", where, ""),
            status=_take(obj, "status", "str", where, "untested"),
            last_result=_take(obj, "last_result", "dict", where, {}),
            secret_headers=_take(obj, "secret_headers", "list", where, []),
            secret_params=_take(obj, "secret_params", "list", where, []),
            extra=_unknown(obj, _REQUEST_KEYS), template_extra=_unknown(raw, _TEMPLATE_KEYS),
        )
    except SchemaError:
        raise
    except CollectionError as exc:
        raise SchemaError(f"{where}: {exc}") from None


def _folder_in(obj: dict, where: str, depth: int, state: dict) -> Folder:
    if depth > MAX_FOLDER_DEPTH:
        raise SchemaError(f"{where}: folders are nested deeper than {MAX_FOLDER_DEPTH} levels")
    state["folders"] += 1
    if state["folders"] > MAX_FOLDERS + 1:
        raise SchemaError(f"the document holds more than {MAX_FOLDERS} folders")
    items: list = []
    for index, raw in enumerate(_take(obj, "items", "list", where)):
        spot = f"{where}.items[{index}]"
        if not isinstance(raw, dict):
            raise SchemaError(f"{spot} must be an object")
        kind = _take(raw, "type", "str", spot)
        if kind == "folder":
            if _take(raw, "name", "str", spot).strip() == "":
                raise SchemaError(f"{spot}.name is empty")
            items.append(_folder_in(raw, spot, depth + 1, state))
        elif kind == "request":
            items.append(_request_in(raw, spot, state))
        else:
            raise SchemaError(f"{spot}.type must be 'folder' or 'request'")
    try:
        return Folder(
            name=_take(obj, "name", "str", where), description=_take(obj, "description", "str", where, ""),
            items=items,
            variables=_variables_in(_take(obj, "variables", "list", where, []), where + ".variables"),
            headers=_headers_in(_take(obj, "headers", "list", where, []), where + ".headers"),
            extra=_unknown(obj, _FOLDER_KEYS),
        )
    except SchemaError:
        raise
    except CollectionError as exc:
        raise SchemaError(f"{where}: {exc}") from None


def from_json(text: Any) -> Collection:
    """Read a document written by ``to_json``. Raises ``SchemaError`` for anything else.

    The text is treated as hostile.  It is bounded (``MAX_DOCUMENT_CHARS``),
    duplicate object keys, NaN and Infinity are refused, every known field is
    type-checked and bounded, folder nesting, item counts and free-form data
    are capped, names that read as filesystem paths are refused, and unknown
    fields are kept (see the module limits).  Loading expands no variable; that
    happens in ``resolve`` / ``plan_run`` under their own caps.  A redacted
    document loads with its secret variables unset.
    """
    if isinstance(text, (bytes, bytearray)):
        if len(text) > MAX_DOCUMENT_CHARS:
            raise SchemaError(f"the document exceeds the {MAX_DOCUMENT_CHARS} byte limit")
        try:
            text = bytes(text).decode("utf-8-sig")
        except UnicodeDecodeError:
            raise SchemaError("the document is not UTF-8 text") from None
    if not isinstance(text, str):
        raise SchemaError("a collection document is JSON text")
    if len(text) > MAX_DOCUMENT_CHARS:
        raise SchemaError(f"the document exceeds the {MAX_DOCUMENT_CHARS} character limit")
    try:
        document = json.loads(text.lstrip("\ufeff"), object_pairs_hook=_unique_object,
                              parse_constant=_no_constant)
    except RecursionError:
        raise SchemaError("the document is nested too deeply") from None
    except SchemaError:
        raise
    except ValueError as exc:
        raise SchemaError(f"the document is not valid JSON: {clip(exc, 120)}") from None
    if not isinstance(document, dict):
        raise SchemaError("the document must be a JSON object")
    if document.get("schema") != SCHEMA:
        raise SchemaError(f"schema must be {SCHEMA!r}")
    version = document.get("version")
    match = _VERSION_RE.match(version) if isinstance(version, str) else None
    if match:
        major, minor = int(match.group(1)), int(match.group(2))
    elif isinstance(version, int) and not isinstance(version, bool) and 0 <= version <= 9999:
        major, minor = version, 0
    else:
        raise SchemaError("version must be text such as '1.0'")
    if major != FORMAT_MAJOR:
        raise SchemaError(f"document format {major}.x is not supported; this build reads {FORMAT_MAJOR}.x")
    _take(document, "redacted", "bool", "document", False)
    _take(document, "contains_secrets", "bool", "document", False)
    _take(document, "redaction_partial", "bool", "document", False)
    body = _take(document, "collection", "dict", "document")
    where = "collection"
    state = {"requests": 0, "folders": 0}
    root_raw = _take(body, "root", "dict", where)
    if _take(root_raw, "type", "str", where + ".root", "folder") != "folder" \
            or _take(root_raw, "name", "str", where + ".root") != "":
        raise SchemaError("collection.root must be a folder with an empty name")
    root = _folder_in(root_raw, where + ".root", 0, state)
    environments: dict = {}
    extras: dict = {}
    listed = _take(body, "environments", "list", where, [])
    if len(listed) > MAX_ENVIRONMENTS:
        raise SchemaError(f"more than {MAX_ENVIRONMENTS} environments")
    for index, entry in enumerate(listed):
        spot = f"{where}.environments[{index}]"
        if not isinstance(entry, dict):
            raise SchemaError(f"{spot} must be an object")
        name = _take(entry, "name", "str", spot).strip()
        if name in environments:
            raise SchemaError(f"{spot} repeats an environment name")
        environments[name] = _variables_in(_take(entry, "variables", "list", spot, []),
                                           spot + ".variables")
        unknown = _unknown(entry, ("name", "variables"))
        if unknown:
            extras[name] = unknown
    try:
        collection = Collection(
            id=_take(body, "id", "str", where, ""), name=_take(body, "name", "str", where),
            description=_take(body, "description", "str", where, ""),
            created=_take(body, "created", "str", where, ""),
            updated=_take(body, "updated", "str", where, ""),
            root=root, environments=EnvironmentSet(environments, extras),
            origin=_take(body, "origin", "dict", where, {}),
            extra=_unknown(body, ("id", "name", "description", "created", "updated", "root",
                                  "environments", "origin")),
            document_extra=_unknown(document, ("schema", "version", "redacted", "contains_secrets",
                                               "redaction_partial", "collection")),
            format_minor=max(minor, FORMAT_MINOR),
        )
        # One budget for all free-form data, so unknown fields cannot multiply the caps.
        return collection.validate()
    except SchemaError:
        raise
    except CollectionError as exc:
        raise SchemaError(f"{where}: {exc}") from None


# --------------------------------------------------------------------------- #
# Importers and exporters
# --------------------------------------------------------------------------- #

def from_import_result(result: Any, *, name: str, id: str = "", description: str = "",
                       created: str = "", updated: str = "") -> Collection:
    """A collection from an importer's ``ImportResult`` (or a list of ``ImportedRequest``).

    Folders come from tags and names: when a request's name starts with its
    tags joined by ``" / "`` (the Postman importer's shape) the tags are the
    folder path; otherwise the first tag is the folder; a request without tags
    whose name contains ``" / "`` is filed under the leading parts.  The
    request keeps all its tags.  A header an HTTP client could not send (bad
    name, line break) is dropped and a request that still is not a valid
    template is skipped; both are counted in ``Collection.origin``.
    """
    requests = getattr(result, "requests", result)
    if isinstance(requests, (str, bytes, Mapping)) or not isinstance(requests, (list, tuple)):
        raise CollectionError("from_import_result takes an ImportResult or a list of requests")
    collection = Collection(id=id, name=name, description=description, created=created,
                            updated=updated)
    counters: dict = {}
    imported = skipped = dropped = 0

    def unique(folder: Folder, key: tuple, base: str) -> str:
        label, number = base, counters.get((key, base), 1)
        while folder.child(label) is not None:
            number += 1
            label = f"{clip(base, MAX_NAME_CHARS - 12)} ({number})"
        counters[(key, base)] = number
        return label

    for request in requests[:MAX_REQUESTS + 1]:
        if not isinstance(request, ImportedRequest) or imported >= MAX_REQUESTS:
            skipped += 1
            continue
        listed = request.tags if isinstance(request.tags, (tuple, list)) else ()
        tags = tuple(tag for tag in listed if isinstance(tag, str) and tag.strip())
        label = request.name if isinstance(request.name, str) else ""
        lead = " / ".join(tags) + " / "
        if tags and label.startswith(lead) and len(label) > len(lead):
            folders, leaf = tags, label[len(lead):]
        elif tags:
            folders, leaf = tags[:1], label
        elif " / " in label:
            pieces = [piece for piece in label.split(" / ") if piece.strip()]
            folders, leaf = tuple(pieces[:-1]), (pieces[-1] if pieces else "")
        else:
            folders, leaf = (), label
        folder, key = collection.root, ()
        try:
            for part in folders[:MAX_FOLDER_DEPTH]:
                wanted = _safe_name(part, "(unnamed folder)")
                child = folder.child(wanted)
                if not isinstance(child, Folder):
                    child = Folder(name=unique(folder, key, wanted) if child is not None else wanted)
                    collection._insert(folder, child)
                folder, key = child, key + (child.name,)
            headers: dict = {}
            seen: set = set()
            given = request.headers if isinstance(request.headers, Mapping) else {}
            for header, value in list(given.items())[:MAX_HEADERS]:
                value = str(value) if isinstance(value, (str, int, float)) else None
                if (isinstance(header, str) and _TOKEN_RE.match(header) and value is not None
                        and header.lower() not in seen and len(value) <= MAX_HEADER_VALUE_CHARS
                        and not _HEADER_BREAK_RE.search(value)):
                    headers[header] = value
                    seen.add(header.lower())
                else:
                    dropped += 1
            status = request.response_status
            template = ImportedRequest(
                method=request.method, url=request.url, headers=headers, body=request.body,
                source=request.source if isinstance(request.source, str) else "",
                response_status=status if isinstance(status, int) and not isinstance(status, bool)
                and 100 <= status <= 599 else None,
            )
            kept = []
            for tag in tags:
                tag = clip(tag, MAX_TAG_CHARS).strip()
                if tag and tag not in kept and len(kept) < MAX_TAGS:
                    kept.append(tag)
            saved = SavedRequest(
                id="", name=unique(folder, key, _safe_name(leaf, _default_name(request))),
                request=template, tags=tuple(kept),
                secret_headers=tuple(str(item) for item in getattr(request, "sensitive_headers", ())),
                secret_params=tuple(str(item) for item in getattr(request, "sensitive_query", ())),
            )
            collection._insert(folder, saved)
            imported += 1
        except CollectionError:
            skipped += 1
    source = getattr(result, "source", "")
    collection.origin = {
        "source": clip(source, 64) if isinstance(source, str) else "",
        "imported": imported, "skipped": skipped, "dropped_headers": dropped,
    }
    return collection


def to_postman(collection: Collection, *, redact: bool = True) -> dict:
    """A Postman Collection v2.1 object through ``raven.importers.postman.export_postman``.

    Each request carries the default headers it inherits; folders become
    Postman folders.  With ``redact`` this module's redaction runs first and
    the exporter's second.  Raises ``CollectionError`` when the exporter is not
    available or refuses the data.
    """
    if not isinstance(collection, Collection):
        raise CollectionError("to_postman takes a Collection")
    try:
        from raven.importers.postman import export_postman
    except ImportError:
        raise CollectionError("the Postman exporter is not available") from None
    collection.validate()
    redact = _masking(redact)
    redactor = _Redactor(collection._secret_values()) if redact else None
    inherited: dict = {(): dict(collection.root.headers)}
    requests: list = []
    for parts, item in collection._entries(collection.root, ()):
        if isinstance(item, Folder):
            merged = {name.lower(): (name, value) for name, value in inherited[parts[:-1]].items()}
            merged.update({name.lower(): (name, value) for name, value in item.headers.items()})
            inherited[parts] = dict(merged.values())
            continue
        own = {name.lower() for name in item.request.headers}
        headers = {name: value for name, value in inherited[parts[:-1]].items()
                   if name.lower() not in own}
        headers.update(item.request.headers)
        url, body = item.request.url, item.request.body
        if redactor is not None:
            form = _is_form(headers, body)
            headers = {name: redactor.header(name, value, item.secret_headers)
                       for name, value in headers.items()}
            url = redactor.url(url, item.secret_params)
            body = redactor.body(body, form, item.secret_params)
        requests.append(ImportedRequest(
            method=item.request.method, url=url, headers=headers, body=body,
            name=" / ".join(parts), source=item.request.source, tags=parts[:-1],
        ))
    try:
        exported = export_postman(requests, name=collection.name, redact=redact)
    except (TypeError, ValueError) as exc:
        raise CollectionError(f"the Postman exporter refused the collection: {clip(exc, 200)}") from None
    variables = []
    for name in sorted(collection.root.variables):
        secret = collection.root.variables.is_secret(name)
        entry = {"key": name, "value": collection.root.variables[name]}
        if secret:
            entry["type"] = "secret"
            if redact:
                entry["value"] = ""
        elif redactor is not None:
            entry["value"] = redactor.text(entry["value"])
        variables.append(entry)
    if variables:
        exported["variable"] = variables
    return exported
