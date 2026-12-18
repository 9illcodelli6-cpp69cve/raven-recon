"""Documented-versus-observed API comparison for manual review.

Purpose
    A hunter usually holds two views of one API: what the vendor documents
    (an OpenAPI / Swagger document, or a plain list of ``{"method", "path"}``
    entries) and what was actually observed (proxy history, endpoints read out
    of JavaScript, archive listings, a mobile build).  This module compares the
    two offline and ranks the differences that deserve a manual look:

    * observed endpoints the documentation does not list;
    * documented operations never observed (still to review);
    * methods answering on a path the documentation lists for other methods;
    * the same resource under several API versions;
    * documented-as-authenticated operations observed answering 2xx in an
      entry the hunter labelled ``"authenticated": false``;
    * observed hosts the document's servers do not list;
    * observed query parameter names the operation does not document.

Limits
    * Offline and pure: nothing is requested, resolved or written, and no
      request is built.  Only data passed in is transformed.
    * Every row is a *review candidate*: a difference between two data sets.
      It says nothing about access control, impact or intent.
    * The OpenAPI reader is deliberately small.  ``$ref`` is followed only for
      local path-item references (depth capped); parameter and schema
      references are not resolved.  YAML text is not parsed: pass a parsed
      ``dict`` (or JSON text).
    * Path templates are a heuristic.  Numeric, UUID, hex, date-like and long
      token segments collapse to ``{id}``; a short opaque value in a path can
      stay visible.
    * Query strings are reduced to parameter *names*; values are dropped.
    * Authentication state is never inferred.  Only an explicit boolean
      ``authenticated`` label on an observed entry is used.
    * A supplied ``raven.scope.Scope`` is read-only and only labels hosts.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from itertools import islice
from typing import Any, Optional, Sequence
from urllib.parse import unquote_plus, urlsplit

from raven.analyzers.base import MAX_INPUT_CHARS, Signal, clip, sort_signals
from raven.importers.base import ImportedRequest, in_scope
from raven.scope import Scope, hostname

__all__ = [
    "ANALYZER",
    "AUTH_NONE",
    "AUTH_REQUIRED",
    "AUTH_UNSPECIFIED",
    "CANDIDATE_KINDS",
    "MAX_CANDIDATES",
    "MAX_DOCUMENTED",
    "MAX_OBSERVED",
    "MAX_TEMPLATES",
    "Candidate",
    "Coverage",
    "DocumentedApi",
    "DocumentedOperation",
    "ShadowApiReport",
    "collapse_path",
    "compare",
    "match_template",
    "read_openapi",
    "render_markdown",
    "to_signals",
]

ANALYZER = "shadow_api"

MAX_OBSERVED = 20_000
MAX_DOCUMENTED = 5_000
MAX_TEMPLATES = 5_000
MAX_CANDIDATES = 2_000

MAX_URL_CHARS = 8192
MAX_SEGMENTS = 32
MAX_SEGMENT_CHARS = 64
MAX_PATH_ITEMS = 20_000
MAX_REF_DEPTH = 5
MAX_BASE_PATHS = 4
MAX_SERVERS = 16
MAX_PARAM_NAMES = 50
MAX_NOTES = 40

AUTH_REQUIRED = "authenticated"
AUTH_NONE = "unauthenticated"
AUTH_UNSPECIFIED = "unspecified"
_AUTH_LABELS = (AUTH_REQUIRED, AUTH_NONE, AUTH_UNSPECIFIED)

KIND_UNDOCUMENTED = "undocumented_endpoint"
KIND_NOT_OBSERVED = "documented_not_observed"
KIND_METHOD_GAP = "method_gap"
KIND_VERSION_SIBLING = "version_sibling"
KIND_AUTH_MISMATCH = "auth_label_mismatch"
KIND_UNLISTED_HOST = "unlisted_host"
KIND_PARAM_GAP = "undocumented_parameter"
CANDIDATE_KINDS = (
    KIND_AUTH_MISMATCH,
    KIND_METHOD_GAP,
    KIND_VERSION_SIBLING,
    KIND_UNDOCUMENTED,
    KIND_PARAM_GAP,
    KIND_UNLISTED_HOST,
    KIND_NOT_OBSERVED,
)

_PRIORITIES = ("info", "low", "medium", "high")
_PRIORITY_RANK = {name: rank for rank, name in enumerate(_PRIORITIES)}

_HTTP_METHODS = ("get", "put", "post", "delete", "options", "head", "patch", "trace")
_STATE_CHANGING = frozenset({"POST", "PUT", "PATCH", "DELETE"})
_BASE_WORDS = frozenset({"api", "rest"})
_UI_SOURCES = frozenset({"traffic", "proxy", "browser", "har", "burp"})
_SENSITIVE_WORDS = frozenset({
    "admin", "administrator", "internal", "debug", "actuator", "graphql",
    "graphiql", "export", "exports", "backup", "backups", "dump", "private",
    "management", "console",
})
_SENSITIVE_PARAMS = frozenset({"debug", "admin", "internal", "test"})
_STATIC_EXTENSIONS = frozenset({
    "js", "mjs", "css", "map", "png", "jpg", "jpeg", "gif", "svg", "ico",
    "webp", "avif", "woff", "woff2", "ttf", "eot", "mp4", "webm",
})

_MATCH_BUDGET = 1_000          # trie nodes visited per observed path
_TOTAL_MATCH_BUDGET = 2_000_000  # trie nodes visited per comparison
_MAX_PARTIALS_PER_NODE = 16
_MAX_STATUSES = 12
_MAX_SOURCES = 8

# All patterns are anchored and used with fullmatch on length-bounded segments.
_METHOD_RE = re.compile(r"[A-Za-z]{1,12}")
_UUID_RE = re.compile(
    r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
)
_HEX_RE = re.compile(r"[0-9a-fA-F]{8,64}")
_DATEISH_RE = re.compile(r"[0-9][0-9._:\-]{0,63}")
_V_VERSION_RE = re.compile(r"[vV]([0-9]{1,3})(?:\.([0-9]{1,3}))?(?:(?:alpha|beta)[0-9]{0,3})?")
_NUM_VERSION_RE = re.compile(r"([0-9]{1,2})\.([0-9]{1,2})")
_DATE_VERSION_RE = re.compile(r"([0-9]{4})-([0-9]{2})(?:-([0-9]{2}))?")
_PARAM_NAME_RE = re.compile(r"[A-Za-z0-9_.\-\[\]]{1,64}")
_BARE_PARAM_RE = re.compile(r"[A-Za-z_][A-Za-z_.\-\[\]]{0,31}")
_PLACEHOLDER_NAME_RE = re.compile(r"[A-Za-z0-9_.\-]{1,32}")
_SOURCE_RE = re.compile(r"[a-z0-9_\-]{1,24}")
_EXTENSION_RE = re.compile(r"([^.]{1,64})\.([A-Za-z0-9]{1,5})")
_WORD_SPLIT_RE = re.compile(r"[^a-z0-9]+")
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")

_LIMITS = (
    "Offline comparison of supplied data only: nothing was requested from any host.",
    "A candidate is a difference between documentation and observations; it is not a "
    "statement about access control or impact.",
    "Path templates are heuristic: numeric, UUID, hex, date-like and long token segments "
    "collapse to {id}; a short opaque value in a path can stay visible.",
    "Query strings are reduced to parameter names; values are dropped and never reported.",
    "$ref is followed only for local path-item references; parameter and schema references "
    "are not resolved, so documented parameter lists can be incomplete.",
    "Authentication state is never inferred: only an explicit boolean 'authenticated' label "
    "on an observed entry is used.",
    "Status codes are the ones recorded by the hunter; a 3xx can be a redirect to sign-in.",
    "Paths are compared across all observed hosts; whether a host is listed by the document "
    "is reported separately.",
)

_VERIFY = {
    KIND_UNDOCUMENTED: (
        "Check by hand whether this endpoint is meant to be reachable and whether it applies "
        "the same access rules as its documented neighbours, within the programme rules."
    ),
    KIND_NOT_OBSERVED: (
        "Not exercised yet: read the documentation for this operation and review it by hand "
        "within the programme rules."
    ),
    KIND_METHOD_GAP: (
        "Repeat the recorded request by hand and compare the response with the documented "
        "method; a 3xx may only be a redirect to sign-in."
    ),
    KIND_VERSION_SIBLING: (
        "Compare by hand the responses of the two versions for the same resource and the "
        "same identity, and note any difference in fields or access rules."
    ),
    KIND_AUTH_MISMATCH: (
        "Check by hand that the recorded request really carried no credentials, then compare "
        "its response body with one from an authenticated request."
    ),
    KIND_UNLISTED_HOST: (
        "Check that the host belongs to the programme scope before any testing, then check "
        "by hand whether it serves the same API as the documented servers."
    ),
    KIND_PARAM_GAP: (
        "Check by hand, with your own test account, what the parameter changes in the response."
    ),
}
_OUT_OF_SCOPE_VERIFY = (
    "The host is outside the supplied scope: do not test it; read the programme rules first."
)


# --------------------------------------------------------------------------- #
# Result types
# --------------------------------------------------------------------------- #
@dataclass(frozen=True)
class DocumentedOperation:
    """One documented method + path, as read from the document."""

    method: str
    path: str                              # as documented, without the base path
    auth: str = AUTH_UNSPECIFIED           # authenticated | unauthenticated | unspecified
    deprecated: bool = False
    query_params: tuple = ()
    params_complete: bool = False          # parameters were listed inline and are closed

    def to_dict(self) -> dict:
        return {
            "method": self.method,
            "path": self.path,
            "auth": self.auth,
            "deprecated": self.deprecated,
            "query_params": list(self.query_params),
            "params_complete": self.params_complete,
        }


@dataclass(frozen=True)
class DocumentedApi:
    """What the reader recovered from a document, with notes on what it skipped."""

    format: str = "unknown"                # openapi3 | swagger2 | list | unknown
    operations: tuple = ()                 # tuple[DocumentedOperation, ...]
    hosts: tuple = ()                      # hostnames; "*.suffix" for templated servers
    base_paths: tuple = ()
    base_known: bool = False               # the document states its base path(s)
    hosts_complete: bool = True            # False when a server URL could not be read
    notes: tuple = ()
    truncated: bool = False

    def to_dict(self) -> dict:
        return {
            "format": self.format,
            "operations": [op.to_dict() for op in self.operations],
            "hosts": list(self.hosts),
            "base_paths": list(self.base_paths),
            "base_known": self.base_known,
            "hosts_complete": self.hosts_complete,
            "notes": list(self.notes),
            "truncated": self.truncated,
        }


@dataclass(frozen=True)
class Candidate:
    """One neutral review candidate: a documented/observed difference."""

    kind: str
    title: str
    priority: str = "info"                 # review priority, not a severity verdict
    score: int = 0
    reason: str = ""
    evidence: str = ""
    verify: str = ""                       # what to verify by hand
    method: str = ""
    host: str = ""
    template: str = ""
    in_scope: Optional[bool] = None        # None: no scope supplied or host unknown
    detail: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "kind": self.kind,
            "title": self.title,
            "priority": self.priority,
            "score": self.score,
            "reason": self.reason,
            "evidence": self.evidence,
            "verify": self.verify,
            "method": self.method,
            "host": self.host,
            "template": self.template,
            "in_scope": self.in_scope,
            "detail": dict(self.detail),
        }


@dataclass(frozen=True)
class Coverage:
    """Counts describing how much of the documentation the observations touch."""

    documented_operations: int = 0
    documented_seen: int = 0
    documented_not_seen: int = 0
    deprecated_seen: int = 0
    observed_entries: int = 0              # accepted entries
    observed_skipped: int = 0              # malformed entries
    static_skipped: int = 0                # static assets left out of the comparison
    observed_templates: int = 0
    undocumented_templates: int = 0

    @property
    def seen_ratio(self) -> float:
        if not self.documented_operations:
            return 0.0
        return round(self.documented_seen / self.documented_operations, 4)

    def to_dict(self) -> dict:
        return {
            "documented_operations": self.documented_operations,
            "documented_seen": self.documented_seen,
            "documented_not_seen": self.documented_not_seen,
            "deprecated_seen": self.deprecated_seen,
            "observed_entries": self.observed_entries,
            "observed_skipped": self.observed_skipped,
            "static_skipped": self.static_skipped,
            "observed_templates": self.observed_templates,
            "undocumented_templates": self.undocumented_templates,
            "seen_ratio": self.seen_ratio,
        }


@dataclass(frozen=True)
class ShadowApiReport:
    """Ranked review candidates plus a coverage summary."""

    measured: str = ""
    candidates: tuple = ()                 # tuple[Candidate, ...], highest priority first
    coverage: Coverage = field(default_factory=Coverage)
    documented_format: str = "unknown"
    documented_hosts: tuple = ()
    observed_hosts: tuple = ()             # tuple[dict, ...]
    notes: tuple = ()
    limits: tuple = _LIMITS
    truncated: bool = False
    truncated_parts: tuple = ()            # which caps were hit

    def to_dict(self) -> dict:
        rows = []
        for rank, candidate in enumerate(self.candidates, 1):
            row = candidate.to_dict()
            row["rank"] = rank
            rows.append(row)
        return {
            "analyzer": ANALYZER,
            "measured": self.measured,
            "coverage": self.coverage.to_dict(),
            "candidates": rows,
            "documented_format": self.documented_format,
            "documented_hosts": list(self.documented_hosts),
            "observed_hosts": [dict(row) for row in self.observed_hosts],
            "notes": list(self.notes),
            "limits": list(self.limits),
            "truncated": self.truncated,
            "truncated_parts": list(self.truncated_parts),
        }


# --------------------------------------------------------------------------- #
# Small helpers
# --------------------------------------------------------------------------- #
class _Notes:
    """Bounded, de-duplicated notes with a repeat counter."""

    def __init__(self) -> None:
        self._counts: dict = {}

    def add(self, message: str, count: int = 1) -> None:
        if count <= 0:
            return
        if message in self._counts or len(self._counts) < MAX_NOTES:
            self._counts[message] = self._counts.get(message, 0) + count

    def extend(self, messages: Sequence[str]) -> None:
        for message in messages:
            self.add(str(message))

    def result(self) -> tuple:
        return tuple(
            message if count == 1 else f"{message} (x{count})"
            for message, count in sorted(self._counts.items())
        )


def _version_key(version: Optional[str]) -> Optional[tuple]:
    """Comparable key for a version segment, or None when it is not one."""
    if not isinstance(version, str) or len(version) > 16:
        return None
    match = _V_VERSION_RE.fullmatch(version)
    if match:
        return ("v", int(match.group(1)), int(match.group(2) or 0), 0)
    match = _NUM_VERSION_RE.fullmatch(version)
    if match:
        return ("v", int(match.group(1)), int(match.group(2)), 0)
    match = _DATE_VERSION_RE.fullmatch(version)
    if match:
        return ("d", int(match.group(1)), int(match.group(2)), int(match.group(3) or 0))
    return None


def _split_prefix(segments: Sequence[str]) -> tuple:
    """Return ``(resource_start, version)`` for a list of path segments.

    The prefix is up to two base words (``api``, ``rest``) and one version
    segment (``v1``, ``v2.1``, ``1.1``, ``2023-10-01``), in the usual orders.
    """
    index = 0
    count = len(segments)
    while index < count and index < 2 and segments[index].lower() in _BASE_WORDS:
        index += 1
    version = None
    if index < count and _version_key(segments[index]) is not None:
        version = segments[index].lower()
        index += 1
        if index < count and segments[index].lower() in _BASE_WORDS:
            index += 1
    return index, version


def _looks_like_token(segment: str) -> bool:
    size = len(segment)
    if size < 20:
        return False
    if size >= 40:
        return True
    digits = sum(1 for c in segment if c.isdigit())
    if not digits:
        return False
    mixed_case = any(c.islower() for c in segment) and any(c.isupper() for c in segment)
    return mixed_case or digits * 5 >= size


def _is_identifier(segment: str) -> bool:
    if segment.isascii() and segment.isdigit():
        return True
    if _UUID_RE.fullmatch(segment):
        return True
    if _HEX_RE.fullmatch(segment) and (len(segment) >= 16 or any(c.isdigit() for c in segment)):
        return True
    return bool(_DATEISH_RE.fullmatch(segment))


def _collapse_segment(segment: str) -> str:
    """Template form of one observed path segment."""
    if len(segment) > MAX_SEGMENT_CHARS:
        return "{id}"
    # str.isprintable() already rejects every whitespace character except the ASCII space.
    if not segment.isprintable() or " " in segment:
        return "{id}"
    if "@" in segment or "%40" in segment:
        return "{id}"
    if _is_identifier(segment) or _looks_like_token(segment):
        return "{id}"
    match = _EXTENSION_RE.fullmatch(segment)
    if match and _is_identifier(match.group(1)):
        return "{id}." + match.group(2)
    return segment


def _observed_segments(path: str) -> Optional[list]:
    """Raw path segments (matrix parameters removed), or None when out of bounds."""
    if len(path) > MAX_URL_CHARS:
        return None
    segments = []
    for raw in path.split("/"):
        # ";jsessionid=..." style matrix parameters can carry session values.
        raw = raw.split(";", 1)[0]
        if not raw or raw == ".":
            continue
        segments.append(raw)
        if len(segments) > MAX_SEGMENTS:
            return None
    return segments


def _collapsed_template(segments: Sequence[str]) -> str:
    start, _ = _split_prefix(segments)
    parts = list(segments[:start]) + [_collapse_segment(s) for s in segments[start:]]
    return "/" + "/".join(parts)


def _has_sensitive_word(template: str) -> bool:
    for segment in template.split("/"):
        if not segment or segment.startswith("{"):
            continue
        for word in _WORD_SPLIT_RE.split(segment.lower()):
            if word in _SENSITIVE_WORDS:
                return True
    return False


def _query_names(query: str) -> tuple:
    """Return ``(names, dropped)``: parameter names only, values never kept."""
    names: set = set()
    dropped = 0
    if not query:
        return names, dropped
    for part in query[:4096].split("&")[:100]:
        if not part:
            continue
        raw_name, has_value, _ = part.partition("=")
        if len(raw_name) > 192:
            dropped += 1
            continue
        name = unquote_plus(raw_name)
        if has_value:
            keep = bool(_PARAM_NAME_RE.fullmatch(name)) and _collapse_segment(name) == name
        else:
            # A bare "?abc123" may be a value, not a name: keep only plain words.
            keep = bool(_BARE_PARAM_RE.fullmatch(name))
        if keep and len(names) < MAX_PARAM_NAMES:
            names.add(name)
        elif not keep:
            dropped += 1
    return names, dropped


def _param_documented(name: str, documented: Sequence[str]) -> bool:
    if name in documented:
        return True
    base = name.split("[", 1)[0]
    return bool(base) and base in documented


# --------------------------------------------------------------------------- #
# Documented path templates
# --------------------------------------------------------------------------- #
def _doc_segment(segment: str) -> tuple:
    """``(kind, prefix, suffix, display)`` with kind ``s`` static, ``w`` wildcard, ``p`` partial."""
    if segment.startswith(":") and _PLACEHOLDER_NAME_RE.fullmatch(segment[1:]):
        return ("w", "", "", "{" + segment[1:] + "}")
    first = segment.find("{")
    last = segment.rfind("}")
    if first != -1 and last > first:
        prefix, suffix = segment[:first], segment[last + 1:]
        if not prefix and not suffix:
            name = segment[1:-1]
            safe = name if _PLACEHOLDER_NAME_RE.fullmatch(name) else "id"
            return ("w", "", "", "{" + safe + "}")
        return ("p", prefix, suffix, prefix + "{id}" + suffix)
    return ("s", segment, "", segment)


def _doc_segments(path: str) -> Optional[list]:
    if len(path) > 1024:
        return None
    path = path.split("?", 1)[0].split("#", 1)[0]
    out = []
    for raw in path.split("/"):
        if not raw:
            continue
        if len(raw) > 128 or not raw.isprintable() or any(c.isspace() for c in raw):
            return None
        out.append(_doc_segment(raw))
        if len(out) > MAX_SEGMENTS:
            return None
    return out


def _segment_matches(doc_segment: tuple, observed: str) -> bool:
    kind, prefix, suffix, _ = doc_segment
    if kind == "s":
        return observed == prefix
    if kind == "w":
        return bool(observed)
    return (
        len(observed) > len(prefix) + len(suffix)
        and observed.startswith(prefix)
        and observed.endswith(suffix)
    )


class _Node:
    __slots__ = ("static", "partial", "wild", "ops", "display", "version", "rnode")

    def __init__(self) -> None:
        self.static: dict = {}
        self.partial: dict = {}
        self.wild: Optional[_Node] = None
        self.ops: dict = {}
        self.display: tuple = ()
        self.version: Optional[str] = None
        self.rnode: Optional[_Node] = None


def _trie_insert(root: _Node, segments: Sequence[tuple]) -> Optional[_Node]:
    node = root
    for kind, prefix, suffix, _ in segments:
        if kind == "s":
            child = node.static.get(prefix)
            if child is None:
                child = node.static[prefix] = _Node()
        elif kind == "w":
            if node.wild is None:
                node.wild = _Node()
            child = node.wild
        else:
            child = node.partial.get((prefix, suffix))
            if child is None:
                if len(node.partial) >= _MAX_PARTIALS_PER_NODE:
                    return None
                child = node.partial[(prefix, suffix)] = _Node()
        node = child
    if not node.display:
        node.display = tuple(segment[3] for segment in segments)
    return node


def _trie_walk(root: _Node, segments: Sequence[str], state: dict) -> Optional[_Node]:
    """Most specific terminal for ``segments`` (static before partial before wildcard)."""
    stack = [(root, 0)]
    steps = 0
    count = len(segments)
    total = state.get("steps", 0)
    while stack:
        node, index = stack.pop()
        steps += 1
        if steps > _MATCH_BUDGET or total + steps > _TOTAL_MATCH_BUDGET:
            # A hostile document can make every path ambiguous: give up on this one.
            state["steps"] = total + steps
            state["budget_hits"] = state.get("budget_hits", 0) + 1
            return None
        if index == count:
            if node.ops:
                state["steps"] = total + steps
                return node
            continue
        segment = segments[index]
        # Pushed in reverse preference so the static child is tried first.
        if node.wild is not None:
            stack.append((node.wild, index + 1))
        for (prefix, suffix), child in node.partial.items():
            if _segment_matches(("p", prefix, suffix, ""), segment):
                stack.append((child, index + 1))
        child = node.static.get(segment)
        if child is not None:
            stack.append((child, index + 1))
    state["steps"] = total + steps
    return None


class _Index:
    """Lookup structure built from a :class:`DocumentedApi`."""

    def __init__(self, api: DocumentedApi, notes: _Notes) -> None:
        self.api = api
        self.exact = _Node()
        self.relaxed = _Node()
        self.templates: dict = {}          # op index -> display template
        self.state: dict = {}
        bases = []
        for base in api.base_paths or ("",):
            segments = _doc_segments(base)
            bases.append(segments if segments is not None else [])
        for op_index, op in enumerate(api.operations):
            op_segments = _doc_segments(op.path)
            if op_segments is None:
                continue
            for base_segments in bases:
                full = list(base_segments) + op_segments
                if len(full) > MAX_SEGMENTS:
                    notes.add("documented path with base path exceeds the segment cap; not indexed")
                    continue
                node = _trie_insert(self.exact, full)
                if node is None:
                    notes.add("too many partial-placeholder siblings in the document; some not indexed")
                    continue
                node.ops.setdefault(op.method, op_index)
                texts = [segment[1] if segment[0] == "s" else "" for segment in full]
                start, version = _split_prefix(texts)
                node.version = version
                rnode = _trie_insert(self.relaxed, full[start:])
                if rnode is not None:
                    rnode.ops.setdefault(version, {}).setdefault(op.method, op_index)
                    node.rnode = rnode
                self.templates.setdefault(op_index, "/" + "/".join(node.display))


class _PathInfo:
    __slots__ = ("template", "ops", "match", "version", "resource", "doc_versions", "elsewhere")

    def __init__(self) -> None:
        self.template = "/"
        self.ops: Optional[dict] = None
        self.match = ""
        self.version: Optional[str] = None
        self.resource = ""
        self.doc_versions: tuple = ()
        self.elsewhere = False


def _path_info(index: _Index, segments: Sequence[str]) -> _PathInfo:
    info = _PathInfo()
    start, version = _split_prefix(segments)
    info.version = version
    node = _trie_walk(index.exact, segments, index.state)
    if node is not None:
        info.template = "/" + "/".join(node.display)
        info.ops = node.ops
        info.match = "exact"
        info.version = node.version
        rnode = node.rnode
    else:
        rnode = _trie_walk(index.relaxed, segments[start:], index.state)
        if rnode is not None:
            info.template = "/" + "/".join(list(segments[:start]) + list(rnode.display))
            if not index.api.base_known:
                # No base path stated by the document: accept a differing prefix.
                variant = rnode.ops.get(version)
                if variant is None and version is not None:
                    variant = rnode.ops.get(None)
                if variant:
                    info.ops = variant
                    info.match = "relaxed"
            info.elsewhere = info.ops is None and version in rnode.ops
        else:
            info.template = _collapsed_template(segments)
    if rnode is not None:
        info.resource = "/" + "/".join(rnode.display)
        info.doc_versions = tuple(sorted(v for v in rnode.ops if v is not None))
    else:
        info.resource = "/" + "/".join(_collapse_segment(s) for s in segments[start:])
    return info


# --------------------------------------------------------------------------- #
# OpenAPI / Swagger reader
# --------------------------------------------------------------------------- #
def _auth_label(value: Any, notes: _Notes) -> Optional[str]:
    """Label for a ``security`` value, or None when it cannot be read."""
    if not isinstance(value, list):
        notes.add("a 'security' value is not a list; treated as unspecified")
        return None
    if not value:
        return AUTH_NONE
    saw_scheme = False
    for requirement in value[:32]:
        if isinstance(requirement, dict):
            if not requirement:
                # An empty requirement object documents anonymous access.
                return AUTH_NONE
            saw_scheme = True
    return AUTH_REQUIRED if saw_scheme else None


def _read_params(value: Any, names: set, notes: _Notes) -> tuple:
    """Collect inline query parameter names; return ``(listed, complete)``."""
    if value is None:
        return False, True
    if not isinstance(value, list):
        notes.add("a 'parameters' value is not a list; ignored")
        return False, False
    complete = len(value) <= 200
    for param in value[:200]:
        if not isinstance(param, dict) or "$ref" in param:
            complete = False
            continue
        if param.get("in") != "query":
            continue
        name = param.get("name")
        if not isinstance(name, str) or not _PARAM_NAME_RE.fullmatch(name):
            complete = False
            continue
        schema = param.get("schema")
        if "content" in param or (
            isinstance(schema, dict)
            and (schema.get("type") == "object" or "additionalProperties" in schema)
        ):
            complete = False       # free-form object: property names are open
        if len(names) < MAX_PARAM_NAMES * 2:
            names.add(name)
        else:
            complete = False
    return True, complete


def _resolve_path_item(document: dict, item: Any, notes: _Notes) -> Optional[dict]:
    depth = 0
    while isinstance(item, dict) and "$ref" in item:
        ref = item.get("$ref")
        if depth >= MAX_REF_DEPTH:
            notes.add("path-item $ref chain deeper than the cap; path skipped")
            return None
        if not isinstance(ref, str) or not ref.startswith("#/") or len(ref) > 512:
            notes.add("external or malformed path-item $ref not followed; path skipped")
            return None
        tokens = ref[2:].split("/")
        target: Any = document
        if len(tokens) > 8:
            target = None
        else:
            for token in tokens:
                token = token.replace("~1", "/").replace("~0", "~")
                if not isinstance(target, dict) or token not in target:
                    target = None
                    break
                target = target[token]
        if target is None:
            notes.add("path-item $ref target not found; path skipped")
            return None
        item = target
        depth += 1
    return item if isinstance(item, dict) else None


def _clean_host(value: str) -> Optional[str]:
    try:
        return hostname(value)
    except (ValueError, UnicodeError):
        return None


def _server_urls(server: dict) -> list:
    """Expand one OpenAPI 3 server entry into concrete URL strings (bounded)."""
    url = server.get("url")
    if not isinstance(url, str) or not url or len(url) > 2048:
        return []
    variables = server.get("variables")
    defaults: dict = {}
    enums: dict = {}
    if isinstance(variables, dict):
        for name, spec in islice(variables.items(), 8):
            if not isinstance(name, str) or not isinstance(spec, dict):
                continue
            default = spec.get("default")
            if isinstance(default, str) and len(default) <= 128:
                defaults[name] = default
            values = spec.get("enum")
            if isinstance(values, list):
                enums[name] = [v for v in values[:16] if isinstance(v, str) and len(v) <= 128]

    def substitute(extra: dict) -> str:
        text = url
        for name, value in {**defaults, **extra}.items():
            text = text.replace("{" + name + "}", value)
        return text

    urls = [substitute({})]
    for name, values in sorted(enums.items()):
        for value in values:
            candidate = substitute({name: value})
            if candidate not in urls and len(urls) < 32:
                urls.append(candidate)
    return urls


def _read_server_url(url: str, hosts: set, bases: set, notes: _Notes) -> bool:
    """Add host and base path of one server URL; False when the host is unreadable."""
    url = url.strip()
    if _CONTROL_RE.search(url):
        notes.add("server URL with control characters ignored")
        return False
    if not (url.startswith("http://") or url.startswith("https://") or url.startswith("//")):
        # Relative server URL: only a base path, the host is where the document lives.
        path = url.split("?", 1)[0].split("#", 1)[0]
        bases.add("/" + path.strip("/") if path.strip("/") not in ("", ".") else "")
        return True
    try:
        parts = urlsplit(url)
        raw_host = parts.hostname or ""
    except ValueError:
        notes.add("server URL could not be parsed; ignored")
        return False
    bases.add("/" + parts.path.strip("/") if parts.path.strip("/") else "")
    if "{" in raw_host or "}" in raw_host:
        labels = raw_host.split(".")
        while labels and ("{" in labels[0] or "}" in labels[0]):
            labels.pop(0)
        rest = ".".join(labels)
        suffix = _clean_host(rest) if len(labels) >= 2 and "{" not in rest and "}" not in rest else None
        if suffix is None:
            notes.add("server host with an unresolved variable; documented hosts are incomplete")
            return False
        hosts.add("*." + suffix)
        return True
    host = _clean_host(raw_host)
    if host is None:
        notes.add("server host is not a valid hostname; ignored")
        return False
    hosts.add(host)
    return True


def _normal_path(path: Any) -> Optional[str]:
    if not isinstance(path, str) or not path.startswith("/"):
        return None
    segments = _doc_segments(path)
    if segments is None:
        return None
    return "/" + "/".join(
        "{id}" if kind == "w" else display for kind, _, _, display in segments
    )


def _finish_api(fmt: str, operations: list, hosts: set, bases: set, base_known: bool,
                hosts_complete: bool, notes: _Notes, truncated: bool) -> DocumentedApi:
    ordered_bases = sorted(bases)
    if len(ordered_bases) > MAX_BASE_PATHS:
        notes.add("more base paths than the cap; only the first few are used")
        ordered_bases = ordered_bases[:MAX_BASE_PATHS]
    operations.sort(key=lambda op: (op.path, op.method))
    return DocumentedApi(
        format=fmt,
        operations=tuple(operations),
        hosts=tuple(sorted(hosts)),
        base_paths=tuple(ordered_bases),
        base_known=base_known,
        hosts_complete=hosts_complete,
        notes=notes.result(),
        truncated=truncated,
    )


def _read_plain_list(entries: Sequence[Any]) -> DocumentedApi:
    notes = _Notes()
    operations: list = []
    seen: set = set()
    hosts: set = set()
    truncated = False
    for position, entry in enumerate(entries):
        if position >= MAX_DOCUMENTED * 4 or len(operations) >= MAX_DOCUMENTED:
            truncated = True
            break
        if not isinstance(entry, dict):
            notes.add("documented entry is not an object; skipped")
            continue
        method = entry.get("method")
        path = entry.get("path")
        if not isinstance(method, str) or not _METHOD_RE.fullmatch(method.strip()):
            notes.add("documented entry without a valid method; skipped")
            continue
        if isinstance(path, str) and (path.startswith("http://") or path.startswith("https://")):
            try:
                parts = urlsplit(path[:MAX_URL_CHARS])
                host = _clean_host(parts.hostname or "")
            except ValueError:
                host = None
            if host is None:
                notes.add("documented entry with an unreadable URL; skipped")
                continue
            hosts.add(host)
            path = parts.path or "/"
        normal = _normal_path(path)
        if normal is None:
            notes.add("documented entry without a valid path; skipped")
            continue
        method = method.strip().upper()
        if (method, normal) in seen:
            notes.add("duplicate documented operation; first kept")
            continue
        seen.add((method, normal))
        auth = entry.get("auth")
        if auth not in _AUTH_LABELS:
            flag = entry.get("authenticated")
            auth = AUTH_REQUIRED if flag is True else AUTH_NONE if flag is False else AUTH_UNSPECIFIED
        query = entry.get("query")
        names: tuple = ()
        complete = False
        if isinstance(query, (list, tuple)):
            names = tuple(sorted({
                q for q in query[:MAX_PARAM_NAMES * 2]
                if isinstance(q, str) and _PARAM_NAME_RE.fullmatch(q)
            }))
            complete = len(query) <= MAX_PARAM_NAMES * 2
        operations.append(DocumentedOperation(
            method=method,
            path=path.split("?", 1)[0].split("#", 1)[0],
            auth=auth,
            deprecated=entry.get("deprecated") is True,
            query_params=names,
            params_complete=complete,
        ))
    if truncated:
        notes.add("documented list larger than the cap; the rest was not read")
    if not operations:
        notes.add("the documented list holds no usable operation")
    return _finish_api("list", operations, hosts, set(), False, True, notes, truncated)


def read_openapi(document: Any) -> DocumentedApi:
    """Read the parts of an OpenAPI 3.x / Swagger 2 document this comparison needs.

    ``document`` is a parsed ``dict``, JSON text, a plain list of
    ``{"method", "path"}`` entries (optional ``deprecated``, ``auth``,
    ``query``), or an existing :class:`DocumentedApi` (returned unchanged).
    Raises ``ValueError`` when no path listing can be read at all; smaller
    problems are skipped and reported in ``notes``.
    """
    if isinstance(document, DocumentedApi):
        return document
    if isinstance(document, (str, bytes, bytearray)):
        if len(document) > MAX_INPUT_CHARS:
            raise ValueError("document text is too large")
        try:
            document = json.loads(document)
        except (ValueError, RecursionError):
            raise ValueError("document text is not valid JSON") from None
    if isinstance(document, (list, tuple)):
        return _read_plain_list(document)
    if not isinstance(document, dict):
        raise ValueError("document must be a dict, JSON text or a list of {method, path} entries")
    paths = document.get("paths")
    if not isinstance(paths, dict):
        raise ValueError("document has no 'paths' object")

    notes = _Notes()
    hosts: set = set()
    bases: set = set()
    hosts_complete = True
    base_known = False
    swagger = document.get("swagger")
    openapi = document.get("openapi")
    if isinstance(swagger, str) and swagger.startswith("2"):
        fmt = "swagger2"
    elif isinstance(openapi, str) and openapi.startswith("3"):
        fmt = "openapi3"
    else:
        fmt = "unknown"
        notes.add("no recognised 'openapi' or 'swagger' version field; read on a best-effort basis")

    host = document.get("host")
    if host is not None:
        clean = None
        if isinstance(host, str) and len(host) <= 300:
            try:
                clean = _clean_host(urlsplit("//" + host).hostname or "")
            except ValueError:
                clean = None
        if clean is None:
            notes.add("'host' is not a valid hostname; ignored")
            hosts_complete = False
        else:
            hosts.add(clean)
    base_path = document.get("basePath")
    if base_path is not None:
        if isinstance(base_path, str) and base_path.startswith("/") and len(base_path) <= 512:
            bases.add("/" + base_path.strip("/") if base_path.strip("/") else "")
            base_known = True
        else:
            notes.add("'basePath' is not a valid path; ignored")
    servers = document.get("servers")
    if servers is not None:
        if not isinstance(servers, list):
            notes.add("'servers' is not a list; ignored")
        else:
            if len(servers) > MAX_SERVERS:
                notes.add("more servers than the cap; the rest was not read")
                hosts_complete = False
            for server in servers[:MAX_SERVERS]:
                if not isinstance(server, dict):
                    notes.add("server entry is not an object; ignored")
                    hosts_complete = False
                    continue
                urls = _server_urls(server)
                if not urls:
                    notes.add("server entry without a usable URL; ignored")
                    hosts_complete = False
                for url in urls:
                    if _read_server_url(url, hosts, bases, notes):
                        base_known = True
                    else:
                        hosts_complete = False

    default_auth = None
    if "security" in document:
        default_auth = _auth_label(document.get("security"), notes)

    operations: list = []
    seen: set = set()
    truncated = False
    for position, (path, item) in enumerate(paths.items()):
        if position >= MAX_PATH_ITEMS or len(operations) >= MAX_DOCUMENTED:
            truncated = True
            break
        if isinstance(path, str) and path.startswith("x-"):
            continue
        normal = _normal_path(path)
        if normal is None:
            notes.add("path key is not a usable path; skipped")
            continue
        if not isinstance(item, dict):
            notes.add("path item is not an object; skipped")
            continue
        item = _resolve_path_item(document, item, notes)
        if item is None:
            continue
        if "servers" in item:
            notes.add("path-level 'servers' are not read; the document-level servers are used")
        shared_names: set = set()
        shared_listed, shared_complete = _read_params(item.get("parameters"), shared_names, notes)
        for verb in _HTTP_METHODS:
            operation = item.get(verb)
            if operation is None:
                continue
            if not isinstance(operation, dict):
                notes.add("operation is not an object; skipped")
                continue
            if len(operations) >= MAX_DOCUMENTED:
                truncated = True
                break
            method = verb.upper()
            if (method, normal) in seen:
                notes.add("duplicate documented operation; first kept")
                continue
            seen.add((method, normal))
            auth = default_auth
            if "security" in operation:
                auth = _auth_label(operation.get("security"), notes)
            names = set(shared_names)
            listed, complete = _read_params(operation.get("parameters"), names, notes)
            operations.append(DocumentedOperation(
                method=method,
                path=path.split("?", 1)[0].split("#", 1)[0],
                auth=auth or AUTH_UNSPECIFIED,
                deprecated=operation.get("deprecated") is True,
                query_params=tuple(sorted(names)),
                params_complete=(listed or shared_listed) and complete and shared_complete,
            ))
    if truncated:
        notes.add("document larger than the caps; the rest of 'paths' was not read")
    if not operations:
        notes.add("the document lists no usable operation")
    return _finish_api(fmt, operations, hosts, bases, base_known, hosts_complete, notes, truncated)


# --------------------------------------------------------------------------- #
# Public path helpers
# --------------------------------------------------------------------------- #
def collapse_path(path: str) -> str:
    """Template form of an observed path: identifier-like segments become ``{id}``.

    A leading base/version prefix (``/api/v1``, ``/v2``, ``/2023-10-01``) is
    kept as written.  Any query string or fragment is dropped.
    """
    if not isinstance(path, str):
        raise ValueError("path must be a string")
    if len(path) > MAX_URL_CHARS:
        raise ValueError("path is too long")
    segments = _observed_segments(path.split("?", 1)[0].split("#", 1)[0])
    if segments is None:
        raise ValueError("path has too many segments")
    return _collapsed_template(segments)


def match_template(documented: str, observed_path: str) -> bool:
    """True when ``observed_path`` fits the documented template segment by segment."""
    if not isinstance(documented, str) or not isinstance(observed_path, str):
        raise ValueError("documented and observed_path must be strings")
    doc_segments = _doc_segments(documented)
    if doc_segments is None or len(observed_path) > MAX_URL_CHARS:
        return False
    observed = _observed_segments(observed_path.split("?", 1)[0].split("#", 1)[0])
    if observed is None or len(observed) != len(doc_segments):
        return False
    return all(_segment_matches(d, o) for d, o in zip(doc_segments, observed))


# --------------------------------------------------------------------------- #
# Observed entries
# --------------------------------------------------------------------------- #
class _Stats:
    __slots__ = ("count", "statuses", "sources", "params", "unauth_2xx")

    def __init__(self) -> None:
        self.count = 0
        self.statuses: set = set()
        self.sources: set = set()
        self.params: set = set()
        self.unauth_2xx = 0

    @property
    def ok_2xx(self) -> bool:
        return any(200 <= s <= 299 for s in self.statuses)

    @property
    def ok_2xx_3xx(self) -> bool:
        return any(200 <= s <= 399 for s in self.statuses)


class _Group:
    __slots__ = ("host", "template", "info", "methods")

    def __init__(self, host: str, info: _PathInfo) -> None:
        self.host = host
        self.template = info.template
        self.info = info
        self.methods: dict = {}


class _Host:
    __slots__ = ("label", "name", "urls", "entries", "templates", "matched", "sources", "success")

    def __init__(self, label: str, name: str) -> None:
        self.label = label
        self.name = name
        self.urls: set = set()
        self.entries = 0
        self.templates = 0
        self.matched = 0
        self.sources: set = set()
        self.success = False


def _parse_observed(entry: Any, host_cache: dict) -> Optional[tuple]:
    """``(method, defaulted, host_label, host_name, scope_url, path, query, status, source, auth)``."""
    if isinstance(entry, ImportedRequest):
        method, url, status, source, auth = (
            entry.method, entry.url, entry.response_status, entry.source, None,
        )
    elif isinstance(entry, dict):
        method, url, status, source, auth = (
            entry.get("method"), entry.get("url"), entry.get("status"),
            entry.get("source"), entry.get("authenticated"),
        )
    else:
        return None
    if not isinstance(url, str) or not url or len(url) > MAX_URL_CHARS:
        return None
    url = url.strip()
    if not url or _CONTROL_RE.search(url):
        return None
    defaulted = False
    if method is None or method == "":
        method, defaulted = "GET", True
    if not isinstance(method, str) or not _METHOD_RE.fullmatch(method.strip()):
        return None
    method = method.strip().upper()

    host_label = host_name = scope_url = ""
    try:
        if url.startswith("/") and not url.startswith("//"):
            parts = urlsplit("//placeholder.invalid" + url)
        else:
            parts = urlsplit(url)
            scheme = parts.scheme.lower()
            if scheme not in ("http", "https") and not (scheme == "" and url.startswith("//")):
                return None
            scheme = scheme or "https"
            raw_host = parts.hostname or ""
            host_name = host_cache.get(raw_host)
            if host_name is None:
                host_name = hostname(raw_host)
                if len(host_cache) < MAX_TEMPLATES:
                    host_cache[raw_host] = host_name
            port = parts.port
            authority = f"[{host_name}]" if ":" in host_name else host_name
            if port is not None and port != (443 if scheme == "https" else 80):
                authority += f":{port}"
            host_label = authority
            scope_url = f"{scheme}://{authority}/"
        path, query = parts.path, parts.query
    except (ValueError, UnicodeError):
        return None

    if isinstance(status, bool) or not isinstance(status, int) or not 100 <= status <= 599:
        status = None
    if isinstance(source, str) and _SOURCE_RE.fullmatch(source.strip().lower()):
        source = source.strip().lower()
    else:
        source = "traffic" if source is None or source == "" else "other"
    if not isinstance(auth, bool):
        auth = None
    return method, defaulted, host_label, host_name, scope_url, path, query, status, source, auth


def _is_static_asset(segments: Sequence[str]) -> bool:
    if not segments:
        return False
    last = segments[-1]
    dot = last.rfind(".")
    return dot > 0 and last[dot + 1:].lower() in _STATIC_EXTENSIONS


def _join(values: Sequence[Any], limit: int = 8) -> str:
    values = list(values)
    text = ",".join(str(v) for v in values[:limit])
    return text + (f",+{len(values) - limit}" if len(values) > limit else "")


def _evidence(group: _Group, methods: Sequence[str], extra: str = "") -> str:
    stats = [group.methods[m] for m in methods if m in group.methods]
    statuses = sorted({s for st in stats for s in st.statuses})
    sources = sorted({s for st in stats for s in st.sources})
    parts = [
        f"{_join(methods)} {group.host}{group.template}",
        f"seen {sum(st.count for st in stats)}x",
    ]
    if statuses:
        parts.append("status " + _join(statuses))
    if sources:
        parts.append("sources " + _join(sources))
    if extra:
        parts.append(extra)
    return clip(" | ".join(parts))


def _host_listed(name: str, documented_hosts: Sequence[str]) -> bool:
    for pattern in documented_hosts:
        if pattern.startswith("*."):
            if name.endswith(pattern[1:]):
                return True
        elif name == pattern:
            return True
    return False


def _relation(version: Optional[str], documented: Sequence[str]) -> str:
    key = _version_key(version)
    keys = [k for k in (_version_key(v) for v in documented) if k is not None]
    comparable = [k for k in keys if key is not None and k[0] == key[0]]
    if not comparable:
        return "other"
    if key < max(comparable):
        return "older"
    if key > max(comparable):
        return "newer"
    return "other"


def _candidate(**fields: Any) -> Candidate:
    """Build a candidate with bounded text; out-of-scope ones are labelled and ranked last."""
    fields["title"] = clip(fields.get("title", ""), 300)
    fields["reason"] = clip(fields.get("reason", ""), 600)
    if fields.get("in_scope") is False:
        fields["title"] = clip(fields["title"] + " (host outside the supplied scope)", 340)
        fields["priority"] = "info"
        fields["score"] = min(fields.get("score", 0), 10)
        fields["verify"] = _OUT_OF_SCOPE_VERIFY
    return Candidate(**fields)


def compare(documented: Any, observed: Any, *, scope: Optional[Scope] = None,
            max_candidates: int = MAX_CANDIDATES) -> ShadowApiReport:
    """Compare documented operations with observed entries and rank the differences.

    ``documented``: anything :func:`read_openapi` accepts.
    ``observed``: a list of ``{"method", "url", "status"?, "source"?,
    "authenticated"?}`` dicts (or ``ImportedRequest`` objects).  ``url`` is an
    absolute http(s) URL or a path starting with ``/``.
    ``scope``: optional ``raven.scope.Scope``; it only labels hosts.

    Nothing is requested: the function only transforms the data passed in.
    """
    if not isinstance(observed, (list, tuple)):
        raise ValueError("observed must be a list of entries")
    if scope is not None and not isinstance(scope, Scope):
        raise ValueError("scope must be a raven.scope.Scope or None")
    if isinstance(max_candidates, bool) or not isinstance(max_candidates, int):
        raise ValueError("max_candidates must be an integer")
    max_candidates = max(1, min(max_candidates, MAX_CANDIDATES))
    api = read_openapi(documented)

    notes = _Notes()
    notes.extend(api.notes)
    truncated_parts: list = []
    if api.truncated:
        truncated_parts.append("documented")
    index = _Index(api, notes)

    groups: dict = {}
    hosts: dict = {}
    path_cache: dict = {}
    host_cache: dict = {}
    accepted = skipped = static_skipped = defaulted_methods = dropped_params = 0
    templates_full = False
    if len(observed) > MAX_OBSERVED:
        truncated_parts.append("observed")
        notes.add("more observed entries than the cap; the rest was not read")

    for entry in islice(observed, MAX_OBSERVED):
        parsed = _parse_observed(entry, host_cache)
        if parsed is None:
            skipped += 1
            continue
        (method, defaulted, host_label, host_name, scope_url,
         path, query, status, source, auth) = parsed
        segments = _observed_segments(path)
        if segments is None:
            skipped += 1
            continue
        cache_key = "/".join(segments)
        info = path_cache.get(cache_key)
        if info is None:
            if len(path_cache) >= MAX_TEMPLATES * 4:
                path_cache.clear()
            info = path_cache[cache_key] = _path_info(index, segments)
        if info.ops is None and _is_static_asset(segments):
            static_skipped += 1
            continue
        key = (host_label, info.template)
        group = groups.get(key)
        if group is None:
            if len(groups) >= MAX_TEMPLATES:
                templates_full = True
                continue
            group = groups[key] = _Group(host_label, info)
        elif group.info.ops is None and info.ops is not None:
            group.info = info
        accepted += 1
        defaulted_methods += defaulted
        stats = group.methods.get(method)
        if stats is None:
            if len(group.methods) >= 16:
                continue
            stats = group.methods[method] = _Stats()
        stats.count += 1
        if status is not None and (status in stats.statuses or len(stats.statuses) < _MAX_STATUSES):
            stats.statuses.add(status)
        if source in stats.sources or len(stats.sources) < _MAX_SOURCES:
            stats.sources.add(source)
        names, dropped = _query_names(query)
        dropped_params += dropped
        for name in names:
            if len(stats.params) < MAX_PARAM_NAMES:
                stats.params.add(name)
        if auth is False and status is not None and 200 <= status <= 299:
            stats.unauth_2xx += 1
        if host_label:
            host = hosts.get(host_label)
            if host is None:
                host = hosts[host_label] = _Host(host_label, host_name)
            host.entries += 1
            if len(host.urls) < 4:
                host.urls.add(scope_url)
            if len(host.sources) < _MAX_SOURCES:
                host.sources.add(source)
            if status is not None and 200 <= status <= 399:
                host.success = True

    if templates_full:
        truncated_parts.append("templates")
        notes.add("more observed path templates than the cap; later ones were not grouped")
    notes.add("observed entries skipped as malformed", skipped)
    notes.add("observed static assets left out of the comparison", static_skipped)
    notes.add("observed entries without a method counted as GET", defaulted_methods)
    notes.add("query parameter names dropped because they looked like values", dropped_params)
    notes.add("path lookups stopped early on a very ambiguous document and were treated as unmatched",
              index.state.get("budget_hits", 0))

    host_scope: dict = {}
    for label, host in hosts.items():
        if scope is None:
            host_scope[label] = None
        else:
            host_scope[label] = all(in_scope(url, scope) for url in sorted(host.urls))

    observed_versions: dict = {}
    for (host_label, _), group in groups.items():
        if group.info.version is not None:
            observed_versions.setdefault((host_label, group.info.resource), set()).add(
                group.info.version
            )

    candidates: list = []
    seen_ops: set = set()
    undocumented_templates = 0
    relaxed_matches = 0
    for key in sorted(groups):
        group = groups[key]
        info = group.info
        host = hosts.get(group.host)
        if host is not None:
            host.templates += 1
            host.matched += info.ops is not None
        scoped = host_scope.get(group.host)
        methods = sorted(group.methods)
        versions_seen = sorted(observed_versions.get((group.host, info.resource), ()))
        common = {"host": group.host, "template": group.template, "in_scope": scoped}

        if info.ops is None:
            undocumented_templates += 1
            all_stats = list(group.methods.values())
            statuses = sorted({s for st in all_stats for s in st.statuses})
            sources = sorted({s for st in all_stats for s in st.sources})
            sensitive = _has_sensitive_word(group.template)
            other_source = any(s not in _UI_SOURCES for s in sources)
            success = any(st.ok_2xx_3xx for st in all_stats)
            detail = {
                "methods": methods,
                "statuses": statuses,
                "sources": sources,
                "count": sum(st.count for st in all_stats),
                "params": sorted({p for st in all_stats for p in st.params}),
                "sensitive_word": sensitive,
                "documented_versions": list(info.doc_versions),
                "observed_versions": versions_seen,
                "documented_under_other_base": info.elsewhere,
            }
            if info.doc_versions and info.version is not None and not info.elsewhere \
                    and any(st.ok_2xx for st in all_stats):
                relation = _relation(info.version, info.doc_versions)
                detail["relation"] = relation + "_version_not_documented"
                score = (70 if relation == "older" else 55) + (10 if sensitive else 0)
                word = {"older": "Older", "newer": "Newer", "other": "Other"}[relation]
                candidates.append(_candidate(
                    kind=KIND_VERSION_SIBLING,
                    title=(f"{word} API version answered 2xx; documentation lists only "
                           f"{_join(info.doc_versions, 4)}: {group.template}"),
                    priority="medium" if relation == "older" else "low",
                    score=score,
                    reason=(f"The resource {info.resource} is documented under "
                            f"{_join(info.doc_versions, 4)} only, and version {info.version} "
                            "was observed answering 2xx."),
                    evidence=_evidence(group, methods),
                    verify=_VERIFY[KIND_VERSION_SIBLING],
                    method=_join(methods),
                    detail=detail,
                    **common,
                ))
                continue
            score = 40 + (25 if sensitive else 0) + (10 if other_source else 0)
            score += 10 if success else 0
            score += 5 if any(m in _STATE_CHANGING for m in methods) else 0
            if statuses and all(s in (404, 410) for s in statuses):
                score -= 15
            reasons = ["No documented operation matches this path template."]
            if sensitive:
                reasons.append("The path holds an admin/internal/debug-looking word.")
            if other_source:
                reasons.append("Seen in a source other than normal UI traffic.")
            if success:
                reasons.append("A 2xx/3xx status was recorded.")
            if info.elsewhere:
                reasons.append("The same resource is documented under a different base path.")
            candidates.append(_candidate(
                kind=KIND_UNDOCUMENTED,
                title=f"Observed endpoint not in the documentation: {_join(methods)} {group.template}",
                priority="medium" if score >= 65 else "low" if score >= 50 else "info",
                score=score,
                reason=" ".join(reasons),
                evidence=_evidence(group, methods),
                verify=_VERIFY[KIND_UNDOCUMENTED],
                method=_join(methods),
                detail=detail,
                **common,
            ))
            continue

        relaxed_matches += info.match == "relaxed"
        documented_methods = sorted(info.ops)
        for method in methods:
            stats = group.methods[method]
            op_index = info.ops.get(method)
            if op_index is None:
                if not stats.ok_2xx_3xx or method == "OPTIONS":
                    continue
                if method == "HEAD" and "GET" in info.ops:
                    continue
                score = 60 + (15 if method in _STATE_CHANGING else 0) - (0 if stats.ok_2xx else 10)
                candidates.append(_candidate(
                    kind=KIND_METHOD_GAP,
                    title=(f"Method not documented for this path answered "
                           f"{_join(sorted(s for s in stats.statuses if 200 <= s <= 399), 4)}: "
                           f"{method} {group.template}"),
                    priority="medium" if score >= 65 else "low",
                    score=score,
                    reason=(f"The documentation lists {_join(documented_methods)} for this path; "
                            f"{method} was observed with a 2xx/3xx status."),
                    evidence=_evidence(group, [method]),
                    verify=_VERIFY[KIND_METHOD_GAP],
                    method=method,
                    detail={
                        "documented_methods": documented_methods,
                        "statuses": sorted(stats.statuses),
                        "sources": sorted(stats.sources),
                        "count": stats.count,
                        "match": info.match,
                    },
                    **common,
                ))
                continue
            seen_ops.add(op_index)
            op = api.operations[op_index]
            if op.auth == AUTH_REQUIRED and stats.unauth_2xx:
                candidates.append(_candidate(
                    kind=KIND_AUTH_MISMATCH,
                    title=("Documented as authenticated; 2xx observed in an entry labelled "
                           f"unauthenticated: {method} {group.template}"),
                    priority="high",
                    score=90,
                    reason=("The document lists a security requirement for this operation and "
                            f"{stats.unauth_2xx} observed entr"
                            f"{'y' if stats.unauth_2xx == 1 else 'ies'} labelled "
                            "'authenticated: false' recorded a 2xx status."),
                    evidence=_evidence(group, [method], f"labelled unauthenticated 2xx: {stats.unauth_2xx}"),
                    verify=_VERIFY[KIND_AUTH_MISMATCH],
                    method=method,
                    detail={
                        "documented_auth": op.auth,
                        "unauthenticated_2xx": stats.unauth_2xx,
                        "statuses": sorted(stats.statuses),
                        "match": info.match,
                    },
                    **common,
                ))
            if op.deprecated and stats.ok_2xx and info.version is not None:
                others = sorted(
                    (set(info.doc_versions) | set(versions_seen)) - {info.version}
                )
                candidates.append(_candidate(
                    kind=KIND_VERSION_SIBLING,
                    title=("Version documented as deprecated answered 2xx: "
                           f"{method} {group.template}"),
                    priority="low",
                    score=55 + (5 if others else 0),
                    reason=("The document marks this operation deprecated and it was observed "
                            "answering 2xx"
                            + (f"; the resource also exists under {_join(others, 4)}." if others else ".")),
                    evidence=_evidence(group, [method]),
                    verify=_VERIFY[KIND_VERSION_SIBLING],
                    method=method,
                    detail={
                        "relation": "deprecated_version_observed",
                        "documented_versions": list(info.doc_versions),
                        "observed_versions": versions_seen,
                        "statuses": sorted(stats.statuses),
                    },
                    **common,
                ))
            if op.params_complete and stats.params:
                extra = sorted(p for p in stats.params if not _param_documented(p, op.query_params))
                if extra:
                    flagged = any(
                        w in _SENSITIVE_PARAMS
                        for p in extra for w in _WORD_SPLIT_RE.split(p.lower())
                    )
                    candidates.append(_candidate(
                        kind=KIND_PARAM_GAP,
                        title=("Query parameter names not documented for this operation: "
                               f"{method} {group.template}"),
                        priority="low",
                        score=60 if flagged else 50,
                        reason=(f"Observed parameter name(s) {_join(extra)} are not among the "
                                "parameters the document lists inline for this operation "
                                "(references are not resolved)."),
                        evidence=_evidence(group, [method], "undocumented params " + _join(extra)),
                        verify=_VERIFY[KIND_PARAM_GAP],
                        method=method,
                        detail={
                            "undocumented_params": extra,
                            "documented_params": list(op.query_params),
                        },
                        **common,
                    ))

    notes.add("observed templates matched after ignoring a differing base prefix "
              "(the document states no base path)", relaxed_matches)

    deprecated_seen = sum(1 for i in seen_ops if api.operations[i].deprecated)
    for op_index, op in enumerate(api.operations):
        if op_index in seen_ops:
            continue
        template = index.templates.get(op_index, op.path)
        score = 20 + (10 if op.deprecated else 0) + (10 if _has_sensitive_word(template) else 0)
        score += 5 if op.method in _STATE_CHANGING else 0
        candidates.append(_candidate(
            kind=KIND_NOT_OBSERVED,
            title=f"Documented operation not seen in the observations: {op.method} {template}",
            priority="info",
            score=score,
            reason="The operation is documented and no observed entry matches it.",
            evidence=clip(f"{op.method} {template} | documented auth: {op.auth}"
                          + (" | deprecated" if op.deprecated else "")),
            verify=_VERIFY[KIND_NOT_OBSERVED],
            method=op.method,
            template=template,
            detail={"documented_auth": op.auth, "deprecated": op.deprecated},
        ))

    observed_hosts = []
    for label in sorted(hosts):
        host = hosts[label]
        listed = _host_listed(host.name, api.hosts) if api.hosts else None
        observed_hosts.append({
            "host": label,
            "listed": listed,
            "in_scope": host_scope[label],
            "entries": host.entries,
            "templates": host.templates,
            "matched_templates": host.matched,
        })
        if listed is not False or not api.hosts_complete:
            continue
        other_source = any(s not in _UI_SOURCES for s in host.sources)
        score = 50 + (10 if host.matched else 0) + (5 if host.success else 0)
        score += 5 if other_source else 0
        candidates.append(_candidate(
            kind=KIND_UNLISTED_HOST,
            title=f"Observed host not listed in the document's servers: {label}",
            priority="low",
            score=score,
            reason=(f"{host.matched} of {host.templates} path template(s) observed on this host "
                    "match documented paths; the document lists "
                    f"{_join(api.hosts, 4)}."),
            evidence=clip(f"{label} | entries {host.entries} | templates {host.templates} | "
                          f"matching documented {host.matched} | sources {_join(sorted(host.sources))}"),
            verify=_VERIFY[KIND_UNLISTED_HOST],
            host=label,
            in_scope=host_scope[label],
            detail={
                "documented_hosts": list(api.hosts[:16]),
                "entries": host.entries,
                "templates": host.templates,
                "matched_templates": host.matched,
                "sources": sorted(host.sources),
            },
        ))
    if api.hosts and not api.hosts_complete:
        notes.add("documented hosts could not be read completely; hosts are not compared")

    candidates.sort(key=lambda c: (
        -_PRIORITY_RANK[c.priority], -c.score, c.kind, c.host, c.template, c.method, c.title,
    ))
    if len(candidates) > max_candidates:
        truncated_parts.append("candidates")
        notes.add("more candidates than the output cap; the lowest ranked were dropped")
        candidates = candidates[:max_candidates]

    coverage = Coverage(
        documented_operations=len(api.operations),
        documented_seen=len(seen_ops),
        documented_not_seen=len(api.operations) - len(seen_ops),
        deprecated_seen=deprecated_seen,
        observed_entries=accepted,
        observed_skipped=skipped,
        static_skipped=static_skipped,
        observed_templates=len(groups),
        undocumented_templates=undocumented_templates,
    )
    measured = (
        f"Compared {len(api.operations)} documented operation(s) with {accepted} observed "
        f"entr{'y' if accepted == 1 else 'ies'} grouped into {len(groups)} host/path "
        "template(s), offline; nothing was requested from any host."
    )
    return ShadowApiReport(
        measured=measured,
        candidates=tuple(candidates),
        coverage=coverage,
        documented_format=api.format,
        documented_hosts=api.hosts,
        observed_hosts=tuple(observed_hosts),
        notes=notes.result(),
        limits=_LIMITS,
        truncated=bool(truncated_parts),
        truncated_parts=tuple(truncated_parts),
    )


# --------------------------------------------------------------------------- #
# Output helpers
# --------------------------------------------------------------------------- #
def _text(value: Any, limit: int) -> str:
    return clip(value, limit) if isinstance(value, str) else ""


def _coerce_report(report: Any) -> ShadowApiReport:
    """Accept a report object or the dict produced by ``ShadowApiReport.to_dict()``."""
    if isinstance(report, ShadowApiReport):
        return report
    if not isinstance(report, dict):
        raise ValueError("report must be a ShadowApiReport or its to_dict() form")
    rows = report.get("candidates", [])
    coverage = report.get("coverage", {})
    if not isinstance(rows, list) or not isinstance(coverage, dict):
        raise ValueError("report dict has no usable 'candidates' / 'coverage'")
    candidates = []
    for row in rows[:MAX_CANDIDATES]:
        if not isinstance(row, dict):
            raise ValueError("candidate rows must be objects")
        kind, priority = row.get("kind"), row.get("priority")
        if kind not in CANDIDATE_KINDS or priority not in _PRIORITY_RANK:
            raise ValueError("candidate row has an unknown kind or priority")
        score = row.get("score", 0)
        scoped = row.get("in_scope")
        detail = row.get("detail")
        candidates.append(_candidate(
            kind=kind,
            title=_text(row.get("title"), 400) or kind,
            priority=priority,
            score=score if isinstance(score, int) and not isinstance(score, bool) else 0,
            reason=_text(row.get("reason"), 600),
            evidence=_text(row.get("evidence"), 300),
            verify=_text(row.get("verify"), 400),
            method=_text(row.get("method"), 120),
            host=_text(row.get("host"), 300),
            template=_text(row.get("template"), 2200),
            in_scope=scoped if isinstance(scoped, bool) else None,
            detail=dict(detail) if isinstance(detail, dict) else {},
        ))
    counts = {}
    for name in Coverage.__dataclass_fields__:
        value = coverage.get(name, 0)
        counts[name] = value if isinstance(value, int) and not isinstance(value, bool) and value >= 0 else 0

    def strings(key: str, limit: int) -> tuple:
        values = report.get(key, [])
        if not isinstance(values, list):
            return ()
        return tuple(_text(v, 400) for v in values[:limit] if isinstance(v, str))

    raw_hosts = report.get("observed_hosts", [])
    host_rows = tuple(
        dict(row) for row in (raw_hosts[:MAX_TEMPLATES] if isinstance(raw_hosts, list) else [])
        if isinstance(row, dict)
    )
    return ShadowApiReport(
        measured=_text(report.get("measured"), 400),
        candidates=tuple(candidates),
        coverage=Coverage(**counts),
        documented_format=_text(report.get("documented_format"), 16) or "unknown",
        documented_hosts=strings("documented_hosts", 64),
        observed_hosts=host_rows,
        notes=strings("notes", MAX_NOTES + 10),
        limits=strings("limits", 20) or _LIMITS,
        truncated=report.get("truncated") is True,
        truncated_parts=strings("truncated_parts", 8),
    )


_CONFIDENCE = {
    KIND_AUTH_MISMATCH: 0.6,
    KIND_METHOD_GAP: 0.6,
    KIND_VERSION_SIBLING: 0.5,
    KIND_UNDOCUMENTED: 0.5,
    KIND_PARAM_GAP: 0.5,
    KIND_UNLISTED_HOST: 0.5,
    KIND_NOT_OBSERVED: 0.9,
}


def to_signals(report: Any, limit: int = 200) -> list:
    """Turn a report into a bounded, sorted list of ``Signal`` review priorities."""
    report = _coerce_report(report)
    if isinstance(limit, bool) or not isinstance(limit, int):
        raise ValueError("limit must be an integer")
    limit = max(1, min(limit, MAX_CANDIDATES))
    signals = []
    for rank, candidate in enumerate(report.candidates[: max(limit - 1, 0)], 1):
        endpoint = f"{candidate.host}{candidate.template}"
        signals.append(Signal(
            analyzer=ANALYZER,
            kind=f"{ANALYZER}.{candidate.kind}",
            title=clip(candidate.title, 240),
            severity=candidate.priority,
            confidence=_CONFIDENCE.get(candidate.kind, 0.5),
            evidence=candidate.evidence,
            location=clip(f"{candidate.method} {endpoint}".strip(), 300),
            detail={
                "rank": rank,
                "score": candidate.score,
                "reason": candidate.reason,
                "verify": candidate.verify,
                "in_scope": candidate.in_scope,
                "review_candidate": True,
            },
        ))
    coverage = report.coverage
    signals.append(Signal(
        analyzer=ANALYZER,
        kind=f"{ANALYZER}.coverage",
        title=(f"Documentation coverage: {coverage.documented_seen} of "
               f"{coverage.documented_operations} documented operations observed, "
               f"{coverage.undocumented_templates} undocumented path template(s)"),
        severity="info",
        confidence=0.9,
        evidence=report.measured,
        location="coverage",
        detail={**coverage.to_dict(), "truncated": report.truncated},
    ))
    return sort_signals(signals)[:limit]


def _code(value: Any, limit: int = 120) -> str:
    """Inline-code cell: no backticks, pipes or line breaks survive."""
    text = clip(value, limit).replace("`", "'").replace("|", "%7C")
    return f"`{text}`" if text else ""


def _cell(value: Any, limit: int = 160) -> str:
    text = clip(value, limit)
    for char in ("\\", "|", "`", "<", ">", "[", "]", "*"):
        text = text.replace(char, "\\" + char)
    return text


def render_markdown(report: Any, max_rows: int = 40) -> str:
    """Compact Markdown rendering of a report (top ``max_rows`` candidates)."""
    report = _coerce_report(report)
    if isinstance(max_rows, bool) or not isinstance(max_rows, int):
        raise ValueError("max_rows must be an integer")
    max_rows = max(1, min(max_rows, 500))
    coverage = report.coverage
    lines = [
        "# Documented versus observed API",
        "",
        _cell(report.measured, 400),
        "",
        "## Coverage",
        "",
        f"- Documented operations: {coverage.documented_operations} "
        f"(seen {coverage.documented_seen}, not seen {coverage.documented_not_seen})",
        f"- Observed entries: {coverage.observed_entries} "
        f"(skipped {coverage.observed_skipped}, static assets left out {coverage.static_skipped})",
        f"- Observed path templates: {coverage.observed_templates} "
        f"(undocumented {coverage.undocumented_templates})",
        f"- Deprecated documented operations observed: {coverage.deprecated_seen}",
    ]
    if report.truncated:
        lines.append(f"- Truncated: {_cell(', '.join(report.truncated_parts), 120)}")
    lines += ["", f"## Review candidates (top {min(max_rows, len(report.candidates))} "
                  f"of {len(report.candidates)})", ""]
    if report.candidates:
        lines += [
            "| # | Priority | Kind | Endpoint | Scope | Reason | Verify by hand |",
            "|---|----------|------|----------|-------|--------|----------------|",
        ]
        for rank, candidate in enumerate(report.candidates[:max_rows], 1):
            endpoint = f"{candidate.method} {candidate.host}{candidate.template}".strip()
            scoped = {True: "in", False: "out", None: "-"}[candidate.in_scope]
            lines.append(
                f"| {rank} | {candidate.priority} | {candidate.kind} | {_code(endpoint)} | "
                f"{scoped} | {_cell(candidate.reason, 200)} | {_cell(candidate.verify, 200)} |"
            )
    else:
        lines.append("No difference between the documentation and the observations was found "
                     "in the supplied data.")
    if report.notes:
        lines += ["", "## Notes", ""]
        lines += [f"- {_cell(note, 300)}" for note in report.notes[:MAX_NOTES]]
    lines += ["", "## Limits", ""]
    lines += [f"- {_cell(limit, 300)}" for limit in report.limits[:20]]
    return "\n".join(lines) + "\n"
