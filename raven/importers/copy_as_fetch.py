"""Offline importer for a browser DevTools "Copy as fetch" snippet.

A researcher can right-click a request in a browser's network panel and choose
"Copy as fetch" or "Copy as Node.js fetch". The clipboard then holds a small
piece of JavaScript of the shape::

    fetch("https://host/path", {
      "headers": {"accept": "...", "authorization": "..."},
      "body": "a=1&b=2",
      "method": "POST",
      "credentials": "include"
    });

This module turns such a snippet the researcher already captured into
:class:`ImportedRequest` templates, the same output type the Postman and
other collection importers return. Signals and imports here are review
priorities for a human, never verdicts: the parsed text is the researcher's
own captured request and nothing is confirmed about it.

How it stays safe:

* The snippet is JavaScript, but it is never executed. There is no ``eval``,
  ``exec`` or ``compile`` anywhere; the text is scanned with the standard
  library (``json`` and ``re``) only. ``fetch`` is located by text, its
  argument list is read with a brace/quote-aware scanner, the first string
  argument becomes the URL, and the options object is parsed with
  :func:`json.loads` where it is valid JSON and with a tolerant string scan
  otherwise. No crafted value is ever invented.
* Nothing is fetched, no file is opened and no reference is followed. A URL
  that is not ``http``/``https`` is reported in ``skipped``; the string is only
  ever treated as text.
* ``require`` / ``import`` lines, ``await``, assignment and trailing ``);`` that
  a "Copy as Node.js fetch" snippet wraps around the call are ignored.
* Fetch-only options (``credentials``, ``mode``, ``referrer``,
  ``referrerPolicy``, ``next`` ...) are not acted on; a couple of short
  enum-valued ones are carried as neutral tags.
* Input is untrusted and bounded: total size, the number of ``fetch`` calls,
  header count, header/body/URL lengths and nesting are capped; anything past a
  cap is dropped and recorded in ``warnings`` / ``meta``.
* Credential headers are masked for display through the shared
  :class:`ImportedRequest` redaction (``to_dict`` / ``redacted_headers``); the
  real values are kept on the object so the researcher can replay the request.
"""
from __future__ import annotations

import json
import re
from typing import Any, Optional

from ..analyzers.base import MAX_INPUT_CHARS, bound, clip
from .base import (
    MAX_IMPORT_BYTES,
    MAX_ITEMS,
    SENSITIVE_HEADERS,
    ImportResult,
    ImportedRequest,
    in_scope,
)

__all__ = [
    "SOURCE",
    "MAX_SNIPPET_CHARS",
    "MAX_FETCH_CALLS",
    "MAX_HEADERS",
    "MAX_HEADER_VALUE_CHARS",
    "MAX_URL_CHARS",
    "MAX_BODY_CHARS",
    "import_copy_as_fetch",
]

SOURCE = "copy-as-fetch"

MAX_SNIPPET_CHARS = min(MAX_INPUT_CHARS, MAX_IMPORT_BYTES)   # whole input
MAX_FETCH_CALLS = min(2_000, MAX_ITEMS)                      # fetch(...) calls read
MAX_SCAN_DELIM = 5_000_000                                  # chars a scanner walks
MAX_HEADERS = 200
MAX_HEADER_VALUE_CHARS = 8_000
MAX_URL_CHARS = 8_000
MAX_BODY_CHARS = 1_000_000
MAX_NAME_CHARS = 200
MAX_STRINGS_SCANNED = 1_000                                 # literals in a fallback object

# Short, enum-valued fetch options worth keeping as a neutral tag. Nothing here
# is acted on; the value is only recorded so the researcher sees it.
_TAG_OPTIONS = ("method", "credentials", "mode", "cache", "redirect", "referrerPolicy")

# ``fetch`` as a call, not part of a longer identifier (``prefetch``, ``myfetch``).
_FETCH = re.compile(r"(?<![A-Za-z0-9_$])fetch\s*\(")
_TOKEN = re.compile(r"[A-Za-z0-9!#$%&'*+.^_`|~-]{1,128}")

_OPEN = {"(": ")", "[": "]", "{": "}"}
_CLOSE = frozenset(")]}")
_QUOTES = "\"'`"

_JS_ESCAPES = {
    "n": "\n", "t": "\t", "r": "\r", "b": "\b", "f": "\f", "v": "\v",
    "0": "\0", "\\": "\\", "'": "'", '"': '"', "`": "`", "/": "/", "\n": "",
}


# --------------------------------------------------------------------------- #
# Tolerant, non-executing scanners over the JavaScript text
# --------------------------------------------------------------------------- #

def _skip_string(text: str, i: int) -> int:
    """``text[i]`` opens a string/template; return the index just past its close.

    Escapes are honoured so an escaped quote does not end the literal. Template
    interpolation is not evaluated; it is walked as ordinary text.
    """
    quote = text[i]
    i += 1
    n = len(text)
    while i < n:
        c = text[i]
        if c == "\\":
            i += 2
            continue
        if c == quote:
            return i + 1
        i += 1
    return n


def _balanced(text: str, start: int) -> int:
    """``text[start]`` is one of ``([{``; return the index past its match, or -1.

    Strings are skipped so a bracket inside a literal never unbalances the scan.
    The number of characters walked is capped so hostile input stays linear.
    """
    if text[start] not in _OPEN:
        return -1
    stack = [_OPEN[text[start]]]
    i = start + 1
    n = min(len(text), start + 1 + MAX_SCAN_DELIM)
    while i < n and stack:
        c = text[i]
        if c in _QUOTES:
            i = _skip_string(text, i)
            continue
        if c in _OPEN:
            stack.append(_OPEN[c])
        elif c in _CLOSE:
            if c != stack[-1]:
                return -1
            stack.pop()
        i += 1
    return i if not stack else -1


def _decode_js_string(raw: str) -> str:
    """Decode a quoted JS string literal (with its quotes) to its text value."""
    if len(raw) < 2 or raw[0] not in _QUOTES:
        return ""
    body = raw[1:-1] if raw[-1] == raw[0] else raw[1:]
    out: list = []
    i = 0
    n = len(body)
    while i < n:
        c = body[i]
        if c != "\\":
            out.append(c)
            i += 1
            continue
        if i + 1 >= n:
            break
        nxt = body[i + 1]
        if nxt == "u" and i + 2 < n and body[i + 2] == "{":
            end = body.find("}", i + 3)
            if end != -1:
                out.append(_from_hex(body[i + 3:end]))
                i = end + 1
                continue
        if nxt == "u" and i + 6 <= n:
            out.append(_from_hex(body[i + 2:i + 6]))
            i += 6
            continue
        if nxt == "x" and i + 4 <= n:
            out.append(_from_hex(body[i + 2:i + 4]))
            i += 4
            continue
        out.append(_JS_ESCAPES.get(nxt, nxt))
        i += 2
    return "".join(out)


def _from_hex(digits: str) -> str:
    try:
        return chr(int(digits, 16))
    except (ValueError, OverflowError):
        return ""


def _first_string(region: str) -> Optional[str]:
    """The first argument of a call region when it is a string literal."""
    i = 0
    n = len(region)
    while i < n and region[i] in " \t\r\n":
        i += 1
    if i < n and region[i] in _QUOTES:
        return _decode_js_string(region[i:_skip_string(region, i)])
    return None


def _first_object(region: str, after: int = 0) -> Optional[str]:
    """The text of the first ``{...}`` object literal in ``region`` at/after ``after``."""
    depth_safe = 0
    i = max(after, 0)
    n = len(region)
    while i < n and depth_safe < MAX_SCAN_DELIM:
        c = region[i]
        if c in _QUOTES:
            i = _skip_string(region, i)
            continue
        if c == "{":
            end = _balanced(region, i)
            return region[i:end] if end != -1 else None
        i += 1
        depth_safe += 1
    return None


def _scan_strings(text: str, cap: int) -> list:
    """Every string literal in ``text``, decoded, in order (bounded count)."""
    out: list = []
    i = 0
    n = len(text)
    while i < n and len(out) < cap:
        c = text[i]
        if c in _QUOTES:
            end = _skip_string(text, i)
            out.append(_decode_js_string(text[i:end]))
            i = end
            continue
        i += 1
    return out


# --------------------------------------------------------------------------- #
# Options parsing (JSON first, tolerant string scan as a fallback)
# --------------------------------------------------------------------------- #

def _parse_options(obj_text: Optional[str]) -> dict:
    """Parse the fetch options object. Never executes it; never raises.

    Returns a mapping with, where present, ``method`` (str), ``headers``
    (dict of str->str), ``body`` (str) and any recognised tag options (str).
    """
    if not obj_text:
        return {}
    try:
        data = json.loads(obj_text)
        if isinstance(data, dict):
            return _from_mapping(data)
    except (ValueError, RecursionError):
        pass
    return _tolerant_options(obj_text)


def _from_mapping(data: dict) -> dict:
    out: dict = {}
    method = data.get("method")
    if isinstance(method, str):
        out["method"] = method
    headers = data.get("headers")
    if isinstance(headers, dict):
        pairs: list = []
        for key, value in headers.items():
            if isinstance(key, str):
                pairs.append((key, _scalar(value)))
        out["headers"] = pairs
    body = data.get("body")
    if isinstance(body, str):
        out["body"] = body
    elif isinstance(body, (dict, list)):
        out["body"] = _dump(body)
    elif isinstance(body, (int, float)) and not isinstance(body, bool):
        out["body"] = repr(body)
    for name in _TAG_OPTIONS:
        if name != "method" and isinstance(data.get(name), str):
            out[name] = data[name]
    return out


def _tolerant_options(obj_text: str) -> dict:
    """Recover method/headers/body from an options object that is not valid JSON."""
    out: dict = {}
    headers_obj = _member_object(obj_text, "headers")
    if headers_obj is not None:
        literals = _scan_strings(headers_obj, MAX_STRINGS_SCANNED)
        pairs = [(literals[j], literals[j + 1]) for j in range(0, len(literals) - 1, 2)]
        if pairs:
            out["headers"] = pairs
    for name in _TAG_OPTIONS:
        value = _member_string(obj_text, name)
        if value is not None:
            out[name] = value
    body = _member_string(obj_text, "body")
    if body is not None:
        out["body"] = body
    return out


def _member_string(obj_text: str, key: str) -> Optional[str]:
    """The string value of a top-level ``"key": "..."`` member, decoded."""
    for match in re.finditer(r"""["']%s["']\s*:\s*""" % re.escape(key), obj_text):
        pos = match.end()
        if pos < len(obj_text) and obj_text[pos] in _QUOTES:
            return _decode_js_string(obj_text[pos:_skip_string(obj_text, pos)])
    return None


def _member_object(obj_text: str, key: str) -> Optional[str]:
    """The ``{...}`` text of a top-level ``"key": {...}`` member."""
    for match in re.finditer(r"""["']%s["']\s*:\s*""" % re.escape(key), obj_text):
        return _first_object(obj_text, match.end())
    return None


def _scalar(value: Any) -> str:
    if isinstance(value, str):
        return value
    if isinstance(value, bool):
        return "true" if value else "false"
    if value is None:
        return ""
    if isinstance(value, (int, float)):
        return repr(value)
    return _dump(value)


def _dump(value: Any) -> str:
    try:
        return json.dumps(value, separators=(",", ":"))
    except (TypeError, ValueError, RecursionError):
        return ""


# --------------------------------------------------------------------------- #
# Request assembly
# --------------------------------------------------------------------------- #

def _clean_value(value: str) -> str:
    """A header value safe to replay: control characters that would split it removed."""
    return value.replace("\r", " ").replace("\n", " ").replace("\x00", " ").strip()


def _build_headers(pairs: Any, notes: set) -> dict:
    headers: dict = {}
    if not isinstance(pairs, list):
        return headers
    if len(pairs) > MAX_HEADERS:
        notes.add(f"headers beyond the {MAX_HEADERS} cap dropped")
    for key, value in pairs[:MAX_HEADERS]:
        name = str(key).strip()
        # Drop a browser HTTP/2 pseudo-header and any non-token header name.
        if name.startswith(":") or not _TOKEN.fullmatch(name):
            if name:
                notes.add("header with an invalid name dropped")
            continue
        clean = _clean_value(str(value))[:MAX_HEADER_VALUE_CHARS]
        lowered = name.lower()
        for existing in headers:
            if existing.lower() == lowered:
                headers[existing] = clean
                break
        else:
            headers[name] = clean
    return headers


def _valid_url(url: str) -> tuple:
    """``(url, "")`` for an http(s) URL within the cap, else ``(None, reason)``."""
    url = url.strip()
    if not url:
        return None, "fetch() call has no URL string"
    if len(url) > MAX_URL_CHARS:
        return None, "URL exceeds the length cap"
    if any(c.isspace() or ord(c) < 32 or ord(c) == 127 for c in url):
        return None, "URL contains invalid characters"
    head = url.split("?", 1)[0]
    if "://" not in head:
        return None, "URL is relative or has no scheme"
    scheme = head.split("://", 1)[0].lower()
    if scheme not in ("http", "https"):
        return None, "URL scheme is not http or https"
    return url, ""


def _tags(options: dict) -> tuple:
    out: list = []
    for name in _TAG_OPTIONS:
        if name == "method":
            continue
        value = options.get(name)
        if isinstance(value, str) and value.strip():
            token = clip(value.strip(), 40).replace(" ", "-")
            out.append(f"{name}:{token}")
    return tuple(out)


# --------------------------------------------------------------------------- #
# Public API
# --------------------------------------------------------------------------- #

def import_copy_as_fetch(text: Any, *, scope: Any = None) -> ImportResult:
    """Import requests from one or more "Copy as fetch" JavaScript snippets.

    ``text`` is the copied JavaScript (``str`` or ``bytes``); it is never treated
    as a path and never executed. Every ``fetch(...)`` call in the input becomes
    one :class:`ImportedRequest`: the first string argument is the URL, the
    options object supplies the method, headers and body, and fetch-only options
    are ignored or carried as neutral tags. With a ``scope``
    (:class:`raven.scope.Scope`), a call whose URL it does not allow is listed in
    ``skipped`` instead of imported. Returns an :class:`ImportResult`; it does
    not raise on malformed input.
    """
    result = ImportResult(source=SOURCE)
    result.meta["format"] = SOURCE
    result.meta["truncated"] = False

    snippet = bound(text, MAX_SNIPPET_CHARS)
    if isinstance(text, (str, bytes, bytearray)) and len(text) > len(snippet):
        result.meta["truncated"] = True
        result.warnings.append(
            f"input truncated to {MAX_SNIPPET_CHARS} characters; trailing content not parsed"
        )

    notes: set = set()
    found = 0
    imported = 0
    for match in _FETCH.finditer(snippet):
        if found >= MAX_FETCH_CALLS:
            result.meta["truncated"] = True
            notes.add(f"more than {MAX_FETCH_CALLS} fetch() calls; the rest were not parsed")
            break
        found += 1
        open_paren = match.end() - 1
        end = _balanced(snippet, open_paren)
        if end == -1:
            result.skip(f"fetch() call #{found}", "unbalanced fetch() call; could not parse")
            continue
        region = snippet[open_paren + 1:end - 1]

        url_literal = _first_string(region)
        if url_literal is None:
            result.skip(f"fetch() call #{found}", "first fetch() argument is not a string URL")
            continue
        url, reason = _valid_url(url_literal)
        if url is None:
            result.skip(clip(url_literal, 200) or f"fetch() call #{found}", reason)
            continue

        options = _parse_options(_first_object(region))
        method = options.get("method", "GET")
        method = method.strip().upper() if isinstance(method, str) and method.strip() else "GET"
        if not _TOKEN.fullmatch(method) or len(method) > 32:
            result.skip(clip(url, 200), "method is not a valid HTTP token")
            continue

        if not in_scope(url, scope):
            result.skip(clip(url, 200), "out of scope")
            continue

        headers = _build_headers(options.get("headers"), notes)
        body = options.get("body")
        if isinstance(body, str) and len(body) > MAX_BODY_CHARS:
            body = body[:MAX_BODY_CHARS]
            notes.add("request body truncated to the length cap")

        # Strip any URL userinfo (user:secret@host) from the display name so a
        # credential embedded in the URL never survives in the request name
        # field (the shared payload masks the url field but not the name).
        display_url = re.sub(r"//[^/@\s]*@", "//", url.split("?", 1)[0])
        name = clip(f"{method} {display_url}", MAX_NAME_CHARS)
        result.requests.append(ImportedRequest(
            method=method,
            url=url,
            headers=headers,
            body=body if isinstance(body, str) else None,
            name=name,
            source=SOURCE,
            tags=_tags(options),
        ))
        imported += 1

    result.warnings.extend(sorted(notes))
    result.meta.update({"fetch_calls": found, "imported": imported})
    return result
