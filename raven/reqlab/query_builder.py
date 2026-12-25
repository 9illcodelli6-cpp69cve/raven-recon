"""Offline URL query-string workbench for the Repeater/Decoder panels.

Signals are review priorities, never verdicts: this module emits no signals at
all. Like :mod:`raven.reqlab.encoders` and :mod:`raven.reqlab.cookie_editor` it
is a pure text/data transform — a bench where a researcher takes apart the URLs
and query strings they ALREADY captured against an authorized, in-scope target,
edits the parameters, and reassembles them. Nothing is ever sent, resolved,
fetched, read from disk or written, and no attack string is ever invented: every
value handled is the researcher's own captured input.

What it does

* :func:`parse` splits a full URL or a raw query string into ordered
  ``name``/``value`` parameters, preserving their written order and any
  duplicates. When a full (or relative) URL is given it also returns the URL's
  ``scheme``, ``host`` and ``path``. Any credentials written into the URL's
  userinfo (``user:pass@host``) are dropped from the reported host, never shown.
* :func:`build` rebuilds a query string from an ordered list of ``{name, value}``
  pairs, percent-encoding each field correctly, and — when a ``base`` URL is
  given — splices that query onto the base to return a full URL.
* :func:`diff` compares two URLs/query strings and reports which parameters were
  added, removed or changed, grouping duplicate names into multi-valued lists.
  Its output is a neutral structural comparison for a human reviewer, never a
  statement that either request is right or wrong.

Limits, by design

* Pure standard library (``urllib.parse`` string parsing, ``dataclasses``,
  ``typing``, ``re``) plus the ``raven`` package. No sockets, no filesystem, no
  subprocess, no ``eval`` or ``exec``, no ``pickle``, no network.
* **Defensive: nothing here raises on bad input.** Malformed, wrongly typed or
  oversized input is coerced to what can be handled and the reason is recorded as
  a ``kind: message`` note (kinds come from :data:`NOTE_KINDS`); a result object
  is always returned.
* Everything is bounded: :data:`MAX_PARAMS` parameters per call,
  :data:`MAX_NAME_CHARS` / :data:`MAX_VALUE_CHARS` per field and
  :data:`MAX_INPUT` characters of input text. Anything past a cap is dropped or
  clipped and a note records it.
* The round trip is semantic, not byte-exact: :func:`parse` decodes percent- and
  ``+``-escapes into the real characters, and :func:`build` re-encodes them, so a
  canonically written query reproduces and any other reduces to its canonical
  form. ``build`` percent-encodes every field, so a rebuilt URL can never carry a
  raw line break.
* A parameter value that looks like a credential (a token, key or long opaque
  string) or whose name reads like one is masked with the base ``redact`` helper
  in ``to_dict(redact=True)`` (the default) and in :func:`diff` output. The
  dataclass fields always keep the real value so it stays editable. ``build``
  output is the deliverable the researcher pastes, so it is never redacted.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Mapping, Optional, Union
from urllib.parse import parse_qsl, quote_plus, urlsplit, urlunsplit

from raven.analyzers.base import MAX_INPUT_CHARS, clip, redact

__all__ = [
    "DISCLAIMER",
    "MAX_PARAMS",
    "MAX_NAME_CHARS",
    "MAX_VALUE_CHARS",
    "MAX_INPUT",
    "NOTE_KINDS",
    "QueryParam",
    "ParseResult",
    "BuildResult",
    "ParamChange",
    "ParamDiff",
    "parse",
    "build",
    "diff",
]

Text = Union[str, bytes, bytearray]

MAX_PARAMS = 10_000                 # name/value parameters parsed or built per call
MAX_NAME_CHARS = 4096               # characters kept in one parameter name
MAX_VALUE_CHARS = 65_536            # characters kept in one parameter value
MAX_INPUT = MAX_INPUT_CHARS         # characters of input text accepted per item

DISCLAIMER = (
    "Structural comparison of two captured query strings, for a human reviewer; "
    "not a verdict about either request."
)

# Every machine id that can start a note ("kind: message"). A note never contains
# a parameter name, value, host or path — only structural facts and counts, so the
# notes stay safe to log even though the parameters do not.
NOTE_KINDS = frozenset({
    "input-ignored", "empty-input", "input-truncated",
    "name-truncated", "value-truncated", "no-parameters",
    "userinfo-removed", "malformed-base",
})

# A control character (CR, LF, NUL and friends) that must never reach a rebuilt URL.
_CTL_RE = re.compile(r"[\x00-\x1f\x7f]")
# Token characters an opaque credential value is built from.
_TOKEN_VALUE_RE = re.compile(r"[A-Za-z0-9._~+/=-]+")
# Substrings in a parameter name that read like a credential.
_SECRET_NAME_PARTS = (
    "token", "secret", "passw", "pwd", "apikey", "api-key", "api_key",
    "session", "sessid", "auth", "credential", "signature", "sig", "jwt",
    "access", "refresh", "bearer", "private",
)
# Exact names that read like a credential on their own.
_SECRET_NAME_EXACT = frozenset({"key", "code", "otp", "pin"})
_NAME_STRIP = {code: None for code in range(128) if not chr(code).isalnum()}


# --------------------------------------------------------------------------- notes

class _Notes:
    """Ordered, de-duplicated and bounded list of ``kind: message`` strings.

    A parameter name, value, host or path is never passed in here — only
    structural facts, so the notes stay safe to log.
    """

    _MAX = 128

    def __init__(self) -> None:
        self.items: list = []
        self._seen: set = set()

    def add(self, kind: str, message: str) -> None:
        text = f"{kind}: {message}"
        if text in self._seen or len(self.items) >= self._MAX:
            return
        self._seen.add(text)
        self.items.append(text)

    def result(self) -> tuple:
        return tuple(self.items)


# --------------------------------------------------------------------------- helpers

def _as_text(value: Any) -> str:
    """Lenient text view of any input; bytes are decoded UTF-8 with replacement."""
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value).decode("utf-8", "replace")
    return str(value)


def _norm_name(name: str) -> str:
    return name[:96].lower().translate(_NAME_STRIP)


def _secret_name(name: str) -> bool:
    norm = _norm_name(name)
    if not norm:
        return False
    if norm in _SECRET_NAME_EXACT:
        return True
    return any(part.replace("-", "").replace("_", "") in norm
               for part in _SECRET_NAME_PARTS)


def _secret_value(value: str) -> bool:
    """A value that looks like a token/key, kept conservative so plain values pass."""
    text = value.strip()
    length = len(text)
    if length < 16 or " " in text:
        return False
    if _TOKEN_VALUE_RE.fullmatch(text) is None:
        return False
    # A JWT-shaped value (three dot-separated base64url-ish segments).
    if text.startswith("eyJ") and text.count(".") == 2:
        return True
    has_digit = any(c.isdigit() for c in text)
    has_alpha = any(c.isalpha() for c in text)
    # A long, opaque run that mixes letters and digits reads as a credential; a
    # long run of only hex digits reads as a digest/token.
    if length >= 32 and has_alpha and has_digit:
        return True
    if length >= 32 and not has_alpha and has_digit:
        return True
    if length >= 20 and has_alpha and has_digit and any(c in "+/=_-" for c in text):
        return True
    return False


def _is_secret(name: str, value: str) -> bool:
    return _secret_name(name) or _secret_value(value)


def _display_value(name: str, value: str, redact_secrets: bool) -> str:
    """Mask a credential-shaped value for display; otherwise clip it for safety."""
    if redact_secrets and _is_secret(name, value):
        return redact(value, 0)   # whole value is the secret: reveal nothing of it
    return clip(value, MAX_VALUE_CHARS)


def _cap(text: str, limit: int, kind: str, where: str, notes: _Notes) -> str:
    if len(text) > limit:
        notes.add(f"{kind}-truncated", f"{where}: the {kind} was clipped to {limit} characters")
        return text[:limit]
    return text


# --------------------------------------------------------------------------- data shapes

@dataclass(frozen=True)
class QueryParam:
    """One ``name=value`` parameter from a URL query string, value kept verbatim."""

    name: str = ""
    value: str = ""

    def to_dict(self, redact: bool = True) -> dict:
        return {"name": self.name, "value": _display_value(self.name, self.value, redact)}


@dataclass(frozen=True)
class ParseResult:
    """Result of :func:`parse`.

    ``params`` holds the parameters in written order (duplicates kept).
    ``is_url`` says whether the input was a URL (rather than a bare query
    string); ``scheme`` / ``host`` / ``path`` are filled from the URL and are
    empty for a bare query string. Any userinfo credentials in the URL are
    dropped from ``host``.
    """

    params: tuple = ()
    scheme: str = ""
    host: str = ""
    path: str = ""
    is_url: bool = False
    notes: tuple = ()

    def to_dict(self, redact: bool = True) -> dict:
        return {
            "params": [p.to_dict(redact) for p in self.params],
            "scheme": self.scheme,
            "host": self.host,
            "path": self.path,
            "is_url": self.is_url,
            "notes": list(self.notes),
        }


@dataclass(frozen=True)
class BuildResult:
    """Result of :func:`build`.

    ``query`` is the rebuilt query string (without a leading ``?``). ``url`` is
    the full URL when a ``base`` was given, otherwise empty. Both are the
    deliverable the researcher pastes, so they are kept verbatim (not redacted).
    """

    query: str = ""
    url: str = ""
    notes: tuple = ()

    def to_dict(self) -> dict:
        return {"query": self.query, "url": self.url, "notes": list(self.notes)}


@dataclass(frozen=True)
class ParamChange:
    """One parameter that was added, removed or changed between two query strings.

    ``old`` / ``new`` are the ordered value lists on each side (a parameter may
    appear more than once). Values are kept verbatim in the fields and masked in
    :meth:`to_dict` when they look like a credential.
    """

    name: str = ""
    kind: str = ""        # added | removed | changed
    old: tuple = ()
    new: tuple = ()

    def to_dict(self, redact: bool = True) -> dict:
        return {
            "name": self.name,
            "kind": self.kind,
            "old": [_display_value(self.name, v, redact) for v in self.old],
            "new": [_display_value(self.name, v, redact) for v in self.new],
        }


@dataclass(frozen=True)
class ParamDiff:
    """Result of :func:`diff`.

    ``added`` / ``removed`` / ``changed`` are tuples of :class:`ParamChange`.
    ``unchanged`` counts the parameter names whose value lists were identical.
    ``identical`` is true when nothing was added, removed or changed.
    """

    added: tuple = ()
    removed: tuple = ()
    changed: tuple = ()
    unchanged: int = 0
    notes: tuple = ()
    disclaimer: str = DISCLAIMER

    @property
    def total(self) -> int:
        return len(self.added) + len(self.removed) + len(self.changed)

    @property
    def identical(self) -> bool:
        return self.total == 0

    def to_dict(self, redact: bool = True) -> dict:
        return {
            "added": [c.to_dict(redact) for c in self.added],
            "removed": [c.to_dict(redact) for c in self.removed],
            "changed": [c.to_dict(redact) for c in self.changed],
            "unchanged": self.unchanged,
            "total": self.total,
            "identical": self.identical,
            "notes": list(self.notes),
            "disclaimer": self.disclaimer,
        }


# --------------------------------------------------------------------------- parse

def _split_location(text: str, notes: _Notes) -> tuple:
    """Return ``(scheme, host, path, query, is_url)`` for a URL or bare query string."""
    if text.startswith("?"):
        return "", "", "", text[1:], False
    try:
        split = urlsplit(text)
    except ValueError:
        # urlsplit is near-total, but a pathological port/bracket can trip it.
        notes.add("input-ignored", "the input could not be parsed as a URL; treated as a query string")
        head, sep, tail = text.partition("?")
        return "", "", "", tail if sep else text, False

    host = split.netloc
    if "@" in host:
        host = host.rsplit("@", 1)[-1]
        notes.add("userinfo-removed", "credentials in the URL's userinfo were dropped from the host")

    if split.scheme and split.netloc:
        return split.scheme, host, split.path, split.query, True
    if "?" in text and (split.query or split.path):
        # A relative URL or a path carrying a query string.
        return split.scheme, host, split.path, split.query, True
    # No scheme and no '?': the whole text is a bare query string.
    return "", "", "", text, False


def _parse_query(query: str, notes: _Notes) -> tuple:
    """Parse ``query`` into ordered ``QueryParam`` objects, bounded and defensive."""
    if not query:
        return ()
    try:
        pairs = parse_qsl(query, keep_blank_values=True, max_num_fields=MAX_PARAMS)
    except ValueError:
        notes.add("input-truncated", f"more than {MAX_PARAMS} parameters; the rest were ignored")
        pairs = parse_qsl(query, keep_blank_values=True)[:MAX_PARAMS]
    params: list = []
    for name, value in pairs:
        name = _cap(name, MAX_NAME_CHARS, "name", "parameter", notes)
        value = _cap(value, MAX_VALUE_CHARS, "value", "parameter", notes)
        params.append(QueryParam(name=name, value=value))
    return tuple(params)


def parse(url_or_query: Any) -> ParseResult:
    """Split a URL or raw query string into ordered name/value parameters.

    ``url_or_query`` may be a full URL (``https://host/path?a=1&a=2``), a
    relative URL with a query (``/path?a=1``), a bare query string
    (``a=1&b=2`` or ``?a=1``), or ``bytes`` of any of these. Order and duplicate
    names are preserved. When the input is a URL, ``scheme`` / ``host`` / ``path``
    are returned as well (userinfo credentials are dropped from ``host``). Never
    raises: unusable input yields an empty or partial result with a note saying
    why.
    """
    notes = _Notes()
    if url_or_query is None:
        notes.add("empty-input", "no URL or query string was given")
        return ParseResult(notes=notes.result())
    if not isinstance(url_or_query, (str, bytes, bytearray, memoryview)):
        notes.add("input-ignored", "input is not a URL or query string")
        return ParseResult(notes=notes.result())

    text = _as_text(url_or_query)
    if len(text) > MAX_INPUT:
        text = text[:MAX_INPUT]
        notes.add("input-truncated", f"the input was clipped to {MAX_INPUT} characters")
    text = text.strip()
    if not text:
        notes.add("empty-input", "the input is empty")
        return ParseResult(notes=notes.result())

    scheme, host, path, query, is_url = _split_location(text, notes)
    params = _parse_query(query, notes)
    if query and not params:
        notes.add("no-parameters", "no name=value parameters were found in the query")
    return ParseResult(params=params, scheme=scheme, host=host, path=path,
                       is_url=is_url, notes=notes.result())


# --------------------------------------------------------------------------- build

def _coerce_rows(pairs: Any, notes: _Notes) -> list:
    """Normalise the input into a list of ``(name, value)`` rows."""
    if pairs is None:
        return []
    if isinstance(pairs, Mapping):
        return list(pairs.items())
    if isinstance(pairs, (str, bytes, bytearray)):
        notes.add("input-ignored", "a string is not a sequence of parameter pairs")
        return []
    try:
        items = list(pairs)
    except TypeError:
        notes.add("input-ignored", "input is not a sequence of parameter pairs")
        return []
    rows: list = []
    for item in items:
        if isinstance(item, QueryParam):
            rows.append((item.name, item.value))
        elif isinstance(item, Mapping):
            rows.append((item.get("name", ""), item.get("value", "")))
        elif isinstance(item, (list, tuple)) and 1 <= len(item) <= 2:
            rows.append((item[0], item[1] if len(item) > 1 else ""))
        else:
            notes.add("input-ignored", "a pair entry was not a (name, value) row")
    return rows


def _encode_field(raw: Any, limit: int, kind: str, where: str, notes: _Notes) -> str:
    """Text of one field, control characters removed, clipped, ready to encode."""
    text = _as_text(raw)
    cleaned = _CTL_RE.sub("", text)
    return _cap(cleaned, limit, kind, where, notes)


def build(pairs: Any, *, base: Any = None) -> BuildResult:
    """Rebuild a query string (and a full URL when ``base`` is given) from pairs.

    ``pairs`` is a sequence of :class:`QueryParam` objects, mappings with
    ``name`` / ``value`` keys, or ``(name, value)`` rows, or a ``name -> value``
    mapping. Every name and value is percent-encoded (spaces become ``+``), so
    the result can carry no raw line break. When ``base`` is a URL string, its
    query is replaced with the rebuilt one and the full URL is returned in
    ``url``; the base's scheme, host, path and fragment are kept. Never raises;
    unusable rows are skipped and recorded in ``notes``.
    """
    notes = _Notes()
    rows = _coerce_rows(pairs, notes)
    if len(rows) > MAX_PARAMS:
        notes.add("input-truncated", f"more than {MAX_PARAMS} parameters; the rest were dropped")
        rows = rows[:MAX_PARAMS]

    encoded: list = []
    for position, row in enumerate(rows, start=1):
        where = f"parameter {position}"
        raw_name, raw_value = row
        name = _encode_field(raw_name, MAX_NAME_CHARS, "name", where, notes)
        value = _encode_field(raw_value, MAX_VALUE_CHARS, "value", where, notes)
        if not name:
            notes.add("empty-input", f"{where}: a pair with an empty name was skipped")
            continue
        encoded.append(quote_plus(name) + "=" + quote_plus(value))
    query = "&".join(encoded)

    url = ""
    if base is not None:
        url = _splice_base(base, query, notes)
    return BuildResult(query=query, url=url, notes=notes.result())


def _splice_base(base: Any, query: str, notes: _Notes) -> str:
    if isinstance(base, (str, bytes, bytearray, memoryview)):
        base_text = _CTL_RE.sub("", _as_text(base))
    else:
        notes.add("malformed-base", "base is not a URL string; no full URL was built")
        return ""
    try:
        split = urlsplit(base_text)
    except ValueError:
        notes.add("malformed-base", "base could not be parsed as a URL; no full URL was built")
        return ""
    return urlunsplit((split.scheme, split.netloc, split.path, query, split.fragment))


# --------------------------------------------------------------------------- diff

def _grouped(result: ParseResult) -> tuple:
    """(name -> ordered value list, first-seen name order) for a parsed side."""
    ordered: dict = {}
    for param in result.params:
        ordered.setdefault(param.name, []).append(param.value)
    return ordered, tuple(ordered.keys())


def diff(a: Any, b: Any) -> ParamDiff:
    """Compare two URLs/query strings and report added, removed and changed params.

    Each side is parsed with :func:`parse`; parameters are grouped by name so a
    multi-valued name (``a=1&a=2``) is compared as an ordered value list. A name
    only in ``b`` is *added*, a name only in ``a`` is *removed*, and a name whose
    value list differs is *changed*. The output is a neutral structural
    comparison for a human reviewer (``disclaimer``), never a verdict about either
    request. Credential-shaped values are masked in ``to_dict``. Never raises.
    """
    notes = _Notes()
    parsed_a = parse(a)
    parsed_b = parse(b)
    for side, parsed in (("left", parsed_a), ("right", parsed_b)):
        for item in parsed.notes:
            kind, _, message = item.partition(": ")
            notes.add(kind, f"{side} input: {message}")

    group_a, order_a = _grouped(parsed_a)
    group_b, order_b = _grouped(parsed_b)

    added: list = []
    removed: list = []
    changed: list = []
    unchanged = 0

    for name in order_a:
        if name not in group_b:
            removed.append(ParamChange(name=name, kind="removed", old=tuple(group_a[name])))
        elif group_a[name] != group_b[name]:
            changed.append(ParamChange(name=name, kind="changed",
                                       old=tuple(group_a[name]), new=tuple(group_b[name])))
        else:
            unchanged += 1
    for name in order_b:
        if name not in group_a:
            added.append(ParamChange(name=name, kind="added", new=tuple(group_b[name])))

    return ParamDiff(added=tuple(added), removed=tuple(removed), changed=tuple(changed),
                     unchanged=unchanged, notes=notes.result())
