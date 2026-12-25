"""Offline cookie workbench for the Repeater/Decoder panels.

Signals are review priorities, never verdicts: this module emits no signals at
all. Like :mod:`raven.reqlab.encoders` and :mod:`raven.reqlab.multipart_builder`
it is a pure text/data transform — a bench where a researcher takes apart the
``Set-Cookie`` and ``Cookie`` headers they ALREADY captured against an
authorized, in-scope target, and reassembles them after editing. Nothing is ever
sent, resolved, read from disk or written.

What it does

* :func:`parse_set_cookie` splits one or more ``Set-Cookie`` header lines into
  structured cookies: the name, the value exactly as written, and the ordered
  attributes (``Domain``, ``Path``, ``Expires``, ``Max-Age``, ``Secure``,
  ``HttpOnly``, ``SameSite``, ``Priority`` and any others, kept verbatim). It
  adds plain, neutral *review notes* — never verdicts — for attribute hygiene a
  human may want to check: no ``Secure``, no ``HttpOnly``, ``SameSite=None``
  without ``Secure``, and a broad ``Domain`` or ``Path``. A note is a review
  priority, not a statement that anything is wrong.
* :func:`parse_cookie` splits a request ``Cookie`` header into name/value pairs.
* :func:`build_cookie` rebuilds a ``Cookie`` header from name/value pairs the
  researcher supplies.
* :func:`build_set_cookie` rebuilds a ``Set-Cookie`` line from a name/value plus
  attributes the researcher supplies (a :class:`SetCookie`, a mapping, or a
  name/value with an attributes dict).

Limits, by design

* Pure standard library (``re``, ``dataclasses``, ``typing``) plus the ``raven``
  package. No sockets, no filesystem, no subprocess, no ``eval`` or ``exec``, no
  ``pickle``, no network.
* **Defensive: nothing here raises on bad input.** Malformed, wrongly typed or
  oversized input is coerced to what can be handled and the reason is recorded as
  a ``kind: message`` note (kinds come from :data:`NOTE_KINDS`); a result object
  is always returned.
* Everything is bounded: :data:`MAX_COOKIES` cookies / :data:`MAX_PAIRS` pairs per
  call, :data:`MAX_ATTRIBUTES` attributes per cookie, :data:`MAX_NAME_CHARS`,
  :data:`MAX_VALUE_CHARS` and :data:`MAX_ATTR_CHARS` per field, and
  :data:`MAX_INPUT` characters of input text. Anything past a cap is dropped or
  clipped and a note records it.
* CR, LF and NUL are removed from every field so a rebuilt header can never carry
  a line break; the removal is noted. A round trip is otherwise exact for a
  canonically written header (``name=value; Attr=val; Flag``): parsing then
  building reproduces it byte for byte.
* This bench formats the researcher's OWN captured values and keeps them verbatim
  in the structured result so they can be edited. It never writes a name, value
  or attribute value into a note, so the notes stay safe to log even though the
  cookies do not. ``to_dict(redact=True)`` (the default) masks cookie values with
  the base ``redact`` helper for safe display; the dataclass fields keep the real
  value for rebuilding.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Mapping, Optional, Union

from raven.analyzers.base import MAX_INPUT_CHARS, bound, redact

__all__ = [
    "MAX_COOKIES",
    "MAX_PAIRS",
    "MAX_ATTRIBUTES",
    "MAX_NAME_CHARS",
    "MAX_VALUE_CHARS",
    "MAX_ATTR_CHARS",
    "MAX_INPUT",
    "KNOWN_ATTRIBUTES",
    "NOTE_KINDS",
    "CookiePair",
    "SetCookie",
    "SetCookieResult",
    "CookieResult",
    "BuildResult",
    "parse_set_cookie",
    "parse_cookie",
    "build_cookie",
    "build_set_cookie",
]

Text = Union[str, bytes, bytearray]

MAX_COOKIES = 1000                   # Set-Cookie lines / cookies parsed per call
MAX_PAIRS = 10_000                   # request Cookie pairs parsed / built per call
MAX_ATTRIBUTES = 64                  # attributes kept per cookie
MAX_NAME_CHARS = 4096                # characters kept in a cookie or attribute name
MAX_VALUE_CHARS = 65_536             # characters kept in one cookie value
MAX_ATTR_CHARS = 4096                # characters kept in one attribute value
MAX_INPUT = MAX_INPUT_CHARS          # characters of input text accepted per item

# Attribute names this module understands (compared case-insensitively). Any other
# attribute is kept verbatim in ``attributes`` and noted as unrecognised.
_FLAG_ATTRS = frozenset({"secure", "httponly"})
_VALUE_ATTRS = frozenset({"domain", "path", "expires", "max-age", "samesite", "priority"})
KNOWN_ATTRIBUTES = _FLAG_ATTRS | _VALUE_ATTRS

# Every machine id that can start a note ("kind: message"). A note never contains
# a cookie name, value or attribute value — only structural facts and counts.
NOTE_KINDS = frozenset({
    # input handling, shared by parse and build
    "input-ignored", "empty-input", "input-truncated", "control-characters",
    "name-truncated", "value-truncated", "attribute-truncated", "attributes-truncated",
    # parse structure
    "no-separator", "empty-name", "quoted-value", "empty-attribute",
    "attribute-without-value", "flag-with-value", "duplicate-attribute", "unknown-attribute",
    # build structure
    "attribute-name-invalid",
    # Set-Cookie attribute hygiene (review priorities, never verdicts)
    "no-secure", "no-httponly", "samesite-none-insecure", "broad-domain", "broad-path",
})

# A cookie/attribute name that needs no quoting (RFC 9110 token).
_TOKEN_RE = re.compile(r"[!#$%&'*+\-.^_`|~0-9A-Za-z]+")
# Control characters including CR/LF/NUL, excluding TAB (0x09).
_CTL_RE = re.compile(r"[\x00-\x08\x0a-\x1f\x7f]")


# --------------------------------------------------------------------------- notes

class _Notes:
    """Ordered, de-duplicated and bounded list of ``kind: message`` strings.

    A cookie name, value or attribute value is never passed in here — only
    structural facts, so the notes stay safe to log.
    """

    _MAX = 128

    def __init__(self) -> None:
        self.items: list[str] = []
        self._seen: set[str] = set()

    def add(self, kind: str, message: str) -> None:
        text = f"{kind}: {message}"
        if text in self._seen or len(self.items) >= self._MAX:
            return
        self._seen.add(text)
        self.items.append(text)

    def result(self) -> tuple:
        return tuple(self.items)


# --------------------------------------------------------------------------- shared helpers

def _as_text(value: Any) -> str:
    """Lenient text view of any input; bytes are decoded UTF-8 with replacement."""
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value).decode("utf-8", "replace")
    return str(value)


def _strip_ctl(text: str) -> tuple:
    """Remove CR, LF, NUL and other control characters; report whether any went."""
    cleaned = _CTL_RE.sub("", text)
    return cleaned, cleaned != text


def _mask_value(value: str) -> str:
    """Fully mask a cookie value for safe display (the whole value is the secret)."""
    return redact(value, 0)


def _cap(text: str, limit: int, kind: str, where: str, notes: _Notes) -> str:
    if len(text) > limit:
        notes.add(f"{kind}-truncated", f"{where}: the {kind} was clipped to {limit} characters")
        return text[:limit]
    return text


# --------------------------------------------------------------------------- data shapes

@dataclass(frozen=True)
class CookiePair:
    """One ``name=value`` pair from a request ``Cookie`` header."""

    name: str = ""
    value: str = ""

    def to_dict(self, redact: bool = True) -> dict:
        return {"name": self.name, "value": _mask_value(self.value) if redact else self.value}


@dataclass(frozen=True)
class SetCookie:
    """One parsed ``Set-Cookie``: a name, a value, and ordered attributes.

    ``attributes`` is a tuple of ``(name, value)`` pairs in written order and
    case; ``value`` is ``None`` for a boolean flag such as ``Secure``. The typed
    accessors (:attr:`domain`, :attr:`secure`, …) read the attributes
    case-insensitively, last occurrence winning (RFC 6265). ``notes`` holds the
    neutral attribute-hygiene review notes for this cookie.
    """

    name: str = ""
    value: str = ""
    attributes: tuple = ()
    notes: tuple = ()

    def _attr(self, key: str) -> Optional[str]:
        found: Optional[str] = None
        for name, value in self.attributes:
            if str(name).lower() == key:
                found = value
        return found

    def _has(self, key: str) -> bool:
        return any(str(name).lower() == key for name, _ in self.attributes)

    @property
    def domain(self) -> Optional[str]:
        return self._attr("domain")

    @property
    def path(self) -> Optional[str]:
        return self._attr("path")

    @property
    def expires(self) -> Optional[str]:
        return self._attr("expires")

    @property
    def max_age(self) -> Optional[str]:
        return self._attr("max-age")

    @property
    def same_site(self) -> Optional[str]:
        return self._attr("samesite")

    @property
    def priority(self) -> Optional[str]:
        return self._attr("priority")

    @property
    def secure(self) -> bool:
        return self._has("secure")

    @property
    def http_only(self) -> bool:
        return self._has("httponly")

    def to_dict(self, redact: bool = True) -> dict:
        return {
            "name": self.name,
            "value": _mask_value(self.value) if redact else self.value,
            "domain": self.domain,
            "path": self.path,
            "expires": self.expires,
            "max_age": self.max_age,
            "secure": self.secure,
            "http_only": self.http_only,
            "same_site": self.same_site,
            "priority": self.priority,
            "attributes": [[name, value] for name, value in self.attributes],
            "notes": list(self.notes),
        }


@dataclass(frozen=True)
class SetCookieResult:
    """Result of :func:`parse_set_cookie`."""

    cookies: tuple = ()
    notes: tuple = ()

    def to_dict(self, redact: bool = True) -> dict:
        return {"cookies": [c.to_dict(redact) for c in self.cookies], "notes": list(self.notes)}


@dataclass(frozen=True)
class CookieResult:
    """Result of :func:`parse_cookie`."""

    pairs: tuple = ()
    notes: tuple = ()

    def to_dict(self, redact: bool = True) -> dict:
        return {"pairs": [p.to_dict(redact) for p in self.pairs], "notes": list(self.notes)}


@dataclass(frozen=True)
class BuildResult:
    """Result of :func:`build_cookie` / :func:`build_set_cookie`.

    ``header`` is the rebuilt header value the researcher pastes, kept verbatim
    (it is the deliverable, so it is not redacted).
    """

    header: str = ""
    notes: tuple = ()

    def to_dict(self) -> dict:
        return {"header": self.header, "notes": list(self.notes)}


# --------------------------------------------------------------------------- parse Set-Cookie

def _coerce_lines(src: Any, notes: _Notes) -> list:
    """Turn the input into a list of individual Set-Cookie value strings."""
    if src is None:
        return []
    if isinstance(src, (str, bytes, bytearray, memoryview)):
        items: Any = [src]
    elif isinstance(src, Mapping):
        notes.add("input-ignored", "a mapping is not a Set-Cookie header or a list of them")
        return []
    else:
        try:
            items = list(src)
        except TypeError:
            notes.add("input-ignored", "input is not a Set-Cookie header, bytes or a sequence of them")
            return []

    lines: list = []
    for item in items:
        text = _as_text(item)
        if len(text) > MAX_INPUT:
            text = text[:MAX_INPUT]
            notes.add("input-truncated", f"an input item was clipped to {MAX_INPUT} characters")
        for raw in text.split("\n"):
            raw = raw.rstrip("\r")
            if raw.strip(" \t"):
                lines.append(raw)
    return lines


def _parse_one_set_cookie(line: str, where: str, notes: _Notes) -> SetCookie:
    line, ctl = _strip_ctl(line.strip(" \t"))
    if ctl:
        notes.add("control-characters", f"{where}: control characters were removed")
    if line[:11].lower() == "set-cookie:":
        line = line[11:].lstrip(" \t")

    segments = line.split(";")
    first = segments[0]
    name, sep, value = first.partition("=")
    if sep:
        name = name.strip(" \t")
        value = value.strip(" \t")
    else:
        notes.add("no-separator", f"{where}: the name/value pair has no '='")
        name = first.strip(" \t")
        value = ""
    if not name:
        notes.add("empty-name", f"{where}: the cookie name is empty")
    if len(value) >= 2 and value[0] == '"' and value[-1] == '"':
        notes.add("quoted-value", f"{where}: the value is wrapped in double quotes")
    name = _cap(name, MAX_NAME_CHARS, "name", where, notes)
    value = _cap(value, MAX_VALUE_CHARS, "value", where, notes)

    attributes: list = []
    seen: set = set()
    for seg in segments[1:]:
        aname, asep, aval = seg.partition("=")
        aname = aname.strip(" \t")
        if not aname:
            notes.add("empty-attribute", f"{where}: an empty attribute segment was ignored")
            continue
        if len(attributes) >= MAX_ATTRIBUTES:
            notes.add("attributes-truncated",
                      f"{where}: more than {MAX_ATTRIBUTES} attributes; the rest were ignored")
            break
        aname = _cap(aname, MAX_NAME_CHARS, "name", where, notes)
        attr_value: Optional[str]
        if asep:
            attr_value = _cap(aval.strip(" \t"), MAX_ATTR_CHARS, "attribute", where, notes)
        else:
            attr_value = None
        low = aname.lower()
        if low in _FLAG_ATTRS and attr_value is not None:
            notes.add("flag-with-value", f"{where}: the {aname} flag was given a value")
        if low in _VALUE_ATTRS and attr_value is None:
            notes.add("attribute-without-value", f"{where}: the {aname} attribute has no value")
        if low not in KNOWN_ATTRIBUTES:
            notes.add("unknown-attribute", f"{where}: an unrecognised attribute was kept as written")
        if low in seen:
            notes.add("duplicate-attribute", f"{where}: an attribute is set more than once (last value wins)")
        seen.add(low)
        attributes.append((aname, attr_value))

    attrs = tuple(attributes)
    return SetCookie(name=name, value=value, attributes=attrs, notes=_hygiene_notes(attrs))


def _hygiene_notes(attributes: tuple) -> tuple:
    """Neutral attribute-hygiene review notes — priorities for a human, never verdicts."""
    notes = _Notes()
    present: set = set()
    last: dict = {}
    for name, value in attributes:
        low = str(name).lower()
        present.add(low)
        last[low] = value

    secure = "secure" in present
    if not secure:
        notes.add("no-secure", "the Secure attribute is not set; review against the transport in use")
    if "httponly" not in present:
        notes.add("no-httponly", "the HttpOnly attribute is not set")
    same = last.get("samesite")
    if isinstance(same, str) and same.strip().lower() == "none" and not secure:
        notes.add("samesite-none-insecure", "SameSite=None is set without the Secure attribute")
    if "domain" in present:
        notes.add("broad-domain", "a Domain attribute is set, so the cookie is also sent to subdomains")
    path = last.get("path")
    if isinstance(path, str) and path.strip() == "/":
        notes.add("broad-path", "the Path attribute is '/', so the cookie is sent for the whole origin")
    return notes.result()


def parse_set_cookie(lines: Any) -> SetCookieResult:
    """Parse one or more ``Set-Cookie`` header lines into structured cookies.

    ``lines`` may be a single header value, ``bytes``, or a sequence of either;
    each item may itself hold several lines separated by ``\\n``. An optional
    ``Set-Cookie:`` prefix is stripped. Each cookie carries its name, its value
    exactly as written, and its ordered attributes, plus neutral hygiene review
    notes. Never raises: unusable input yields an empty or partial result with a
    note saying why.
    """
    notes = _Notes()
    raw_lines = _coerce_lines(lines, notes)
    if not raw_lines and not notes.items:
        notes.add("empty-input", "no Set-Cookie header was given")
    if len(raw_lines) > MAX_COOKIES:
        notes.add("input-truncated", f"more than {MAX_COOKIES} Set-Cookie lines; the rest were ignored")
        raw_lines = raw_lines[:MAX_COOKIES]

    cookies: list = []
    for index, line in enumerate(raw_lines, start=1):
        where = f"cookie {index}"
        cookies.append(_parse_one_set_cookie(line, where, notes))
    return SetCookieResult(cookies=tuple(cookies), notes=notes.result())


# --------------------------------------------------------------------------- parse Cookie

def parse_cookie(header: Any) -> CookieResult:
    """Parse a request ``Cookie`` header into ``name=value`` pairs.

    An optional ``Cookie:`` prefix is stripped. Pairs keep their written order
    and duplicate names are preserved. Never raises: unusable input yields an
    empty or partial result with a note saying why.
    """
    notes = _Notes()
    if header is None:
        notes.add("empty-input", "no Cookie header was given")
        return CookieResult(pairs=(), notes=notes.result())
    if isinstance(header, Mapping):
        notes.add("input-ignored", "a mapping is not a Cookie header")
        return CookieResult(pairs=(), notes=notes.result())

    text = _as_text(header)
    if len(text) > MAX_INPUT:
        text = text[:MAX_INPUT]
        notes.add("input-truncated", f"the header was clipped to {MAX_INPUT} characters")
    text, ctl = _strip_ctl(text)
    if ctl:
        notes.add("control-characters", "control characters were removed from the header")
    if text[:7].lower() == "cookie:":
        text = text[7:]
    text = text.strip(" \t")
    if not text:
        notes.add("empty-input", "the Cookie header is empty")
        return CookieResult(pairs=(), notes=notes.result())

    pairs: list = []
    index = 0
    for seg in text.split(";"):
        if not seg.strip(" \t"):
            continue
        index += 1
        where = f"pair {index}"
        if len(pairs) >= MAX_PAIRS:
            notes.add("input-truncated", f"more than {MAX_PAIRS} cookie pairs; the rest were ignored")
            break
        name, sep, value = seg.partition("=")
        if sep:
            name = name.strip(" \t")
            value = value.strip(" \t")
        else:
            notes.add("no-separator", f"{where}: the cookie pair has no '='")
            name = seg.strip(" \t")
            value = ""
        if not name:
            notes.add("empty-name", f"{where}: the cookie name is empty")
        name = _cap(name, MAX_NAME_CHARS, "name", where, notes)
        value = _cap(value, MAX_VALUE_CHARS, "value", where, notes)
        pairs.append(CookiePair(name=name, value=value))
    return CookieResult(pairs=tuple(pairs), notes=notes.result())


# --------------------------------------------------------------------------- build Cookie

def _clean_build(raw: Any, limit: int, kind: str, where: str, notes: _Notes) -> str:
    text = _as_text(raw)
    cleaned, ctl = _strip_ctl(text)
    if ctl:
        notes.add("control-characters", f"{where}: control characters were removed from the {kind}")
    return _cap(cleaned, limit, kind, where, notes)


def _coerce_pairs(pairs: Any, notes: _Notes) -> list:
    """Normalise the input into a list of ``(name, value)`` rows."""
    if pairs is None:
        return []
    if isinstance(pairs, Mapping):
        rows: list = list(pairs.items())
    elif isinstance(pairs, (str, bytes, bytearray)):
        notes.add("input-ignored", "a string is not a sequence of cookie pairs")
        return []
    else:
        try:
            items = list(pairs)
        except TypeError:
            notes.add("input-ignored", "input is not a sequence of cookie pairs")
            return []
        rows = []
        for item in items:
            if isinstance(item, CookiePair):
                rows.append((item.name, item.value))
            elif isinstance(item, Mapping):
                rows.append((item.get("name", ""), item.get("value", "")))
            elif isinstance(item, (list, tuple)) and 1 <= len(item) <= 2:
                rows.append((item[0], item[1] if len(item) > 1 else ""))
            else:
                notes.add("input-ignored", "a pair entry was not a (name, value) row")
    if len(rows) > MAX_PAIRS:
        notes.add("input-truncated", f"more than {MAX_PAIRS} cookie pairs; the rest were dropped")
        rows = rows[:MAX_PAIRS]
    return rows


def build_cookie(pairs: Any) -> BuildResult:
    """Rebuild a request ``Cookie`` header from ``name=value`` pairs.

    ``pairs`` is a sequence of :class:`CookiePair` objects, mappings with
    ``name`` / ``value`` keys, or ``(name, value)`` rows, or a ``name -> value``
    mapping. CR, LF and NUL are removed from every field (and noted) so the
    header can carry no line break. Never raises; unusable rows are skipped and
    recorded in ``notes``.
    """
    notes = _Notes()
    rows = _coerce_pairs(pairs, notes)
    out: list = []
    for position, (raw_name, raw_value) in enumerate(rows, start=1):
        where = f"pair {position}"
        name = _clean_build(raw_name, MAX_NAME_CHARS, "name", where, notes)
        value = _clean_build(raw_value, MAX_VALUE_CHARS, "value", where, notes)
        if not name:
            notes.add("empty-name", f"{where}: a pair with an empty name was skipped")
            continue
        out.append(f"{name}={value}")
    return BuildResult(header="; ".join(out), notes=notes.result())


# --------------------------------------------------------------------------- build Set-Cookie

def _attrs_to_pairs(attributes: Any, notes: _Notes) -> list:
    """Normalise attributes into a list of ``(name, value)`` entries.

    A value of ``None`` or ``True`` means a flag (no ``=``); ``False`` means the
    attribute is omitted; any other value is written as ``name=value``.
    """
    if attributes is None:
        return []
    if isinstance(attributes, Mapping):
        return list(attributes.items())
    if isinstance(attributes, (str, bytes, bytearray)):
        notes.add("input-ignored", "attributes must be a mapping or a sequence of pairs")
        return []
    try:
        items = list(attributes)
    except TypeError:
        notes.add("input-ignored", "attributes must be a mapping or a sequence of pairs")
        return []
    out: list = []
    for item in items:
        if isinstance(item, Mapping):
            out.append((item.get("name", ""), item.get("value")))
        elif isinstance(item, (list, tuple)) and 1 <= len(item) <= 2:
            out.append((item[0], item[1] if len(item) > 1 else None))
        else:
            notes.add("input-ignored", "an attribute entry was ignored")
    return out


def _coerce_set_cookie(cookie: Any, value: Any, attributes: Any, notes: _Notes) -> tuple:
    if isinstance(cookie, SetCookie):
        return cookie.name, cookie.value, list(cookie.attributes)
    if isinstance(cookie, Mapping):
        name = cookie.get("name", "")
        val = cookie.get("value", "")
        attrs = cookie.get("attributes", attributes)
        return name, val, _attrs_to_pairs(attrs, notes)
    name = _as_text(cookie)
    val = value if value is not None else ""
    return name, val, _attrs_to_pairs(attributes, notes)


def build_set_cookie(cookie: Any, value: Any = None, attributes: Any = None) -> BuildResult:
    """Rebuild a ``Set-Cookie`` line from a name/value plus attributes.

    ``cookie`` may be a :class:`SetCookie` (its name, value and ordered
    attributes are used — an exact inverse of :func:`parse_set_cookie` for a
    canonical line), a mapping with ``name`` / ``value`` / ``attributes`` keys,
    or a cookie name string with ``value`` and an ``attributes`` argument.
    ``attributes`` is a ``name -> value`` mapping or a sequence of
    ``(name, value)`` pairs, where ``None`` / ``True`` is a flag, ``False`` omits
    the attribute, and any other value is written ``name=value``. CR, LF and NUL
    are removed from every field (and noted). Never raises.
    """
    notes = _Notes()
    name, val, attrs = _coerce_set_cookie(cookie, value, attributes, notes)
    name = _clean_build(name, MAX_NAME_CHARS, "name", "cookie", notes)
    val = _clean_build(val, MAX_VALUE_CHARS, "value", "cookie", notes)
    if not name:
        notes.add("empty-name", "the cookie name is empty; nothing was built")
        return BuildResult(header="", notes=notes.result())

    pieces: list = [f"{name}={val}"]
    emitted = 0
    for raw_name, raw_value in attrs:
        if raw_value is False:
            continue
        if emitted >= MAX_ATTRIBUTES:
            notes.add("attributes-truncated", f"more than {MAX_ATTRIBUTES} attributes; the rest were dropped")
            break
        aname, actl = _strip_ctl(_as_text(raw_name).strip(" \t"))
        if actl:
            notes.add("control-characters", "control characters were removed from an attribute name")
        if not aname:
            continue
        aname = _cap(aname, MAX_NAME_CHARS, "name", "attribute", notes)
        if not _TOKEN_RE.fullmatch(aname):
            notes.add("attribute-name-invalid", "an attribute name is not a valid token")
        emitted += 1
        if raw_value is None or raw_value is True:
            pieces.append(aname)
            continue
        aval, vctl = _strip_ctl(_as_text(raw_value))
        if vctl:
            notes.add("control-characters", "control characters were removed from an attribute value")
        aval = _cap(aval, MAX_ATTR_CHARS, "attribute", "attribute", notes)
        pieces.append(f"{aname}={aval}")
    return BuildResult(header="; ".join(pieces), notes=notes.result())
