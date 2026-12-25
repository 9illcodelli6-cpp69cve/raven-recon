"""Offline IIS / W3C Extended Log Format importer.

Turns a W3C extended log the researcher already captured against an authorized,
in-scope target into :class:`ImportedRequest` records for human review. These
records are observations for a human to review, never verdicts: the importer
labels nothing as vulnerable and confirms nothing. A fact the log does not
establish is left out, never guessed.

What it does:

* ``import_iis_log`` reads the ``#Fields:`` directive to learn which column
  holds which field, so logs written with a different column order are parsed by
  name rather than by position. For each data row it builds one
  :class:`ImportedRequest`: the method comes from ``cs-method``; the path from
  ``cs-uri-stem`` with ``"?" + cs-uri-query`` appended when the query is present
  (``"-"`` means empty and is dropped); the status from ``sc-status`` is stored
  in ``response_status``; and ``cs(User-Agent)`` / ``cs(Referer)`` are kept as
  request headers. The URL is reconstructed using the host from ``cs(Referer)``
  when it is an absolute origin, else from the server fields (``s-ip`` /
  ``s-port``); when neither is available the record is kept path-only.

Limits, by design:

* Nothing is fetched, resolved, opened or executed. A ``Referer`` is read for
  its scheme and host only; its target is never followed, and no path in the log
  is ever opened.
* The log is untrusted text. The number of lines and the length of each line are
  capped; anything past a cap is dropped and recorded.
* A comment / directive line (one starting with ``#``) carries no request; only
  ``#Fields:`` changes the column mapping. A data row whose column count does not
  match the active field list, or that has no field list yet, is skipped and
  counted; it is never interpreted further.
* Identical ``method`` + request-path pairs are merged (the first is kept and
  tagged ``count:N``).
* Credentials are redacted: URL userinfo and secret-named query parameters, in
  the request target and in the ``Referer``, are masked with ``[redacted]`` and
  the URL fragment is dropped, before anything is stored. A secret stored under
  an innocent parameter name, or inside the path, is not detected.
"""
from __future__ import annotations

import re
from typing import Any, Optional
from urllib.parse import unquote_plus

from ..analyzers.base import clip, redact
from .base import (
    MAX_IMPORT_BYTES,
    MAX_ITEMS,
    ImportResult,
    ImportedRequest,
    in_scope,
)

__all__ = [
    "SOURCE",
    "REDACTED",
    "MAX_LOG_CHARS",
    "MAX_LINES",
    "MAX_LINE_CHARS",
    "MAX_URL_CHARS",
    "import_iis_log",
]

SOURCE = "iis-log"
REDACTED = "[redacted]"

MAX_LOG_CHARS = MAX_IMPORT_BYTES
MAX_LINES = min(500_000, MAX_ITEMS)
MAX_LINE_CHARS = 16_384
MAX_URL_CHARS = 8_192
MAX_FIELDS = 128
MAX_HEADER_VALUE_CHARS = 2_000
MAX_SKIP_RECORDS = 200
MAX_WARNINGS = 50

_METHOD = re.compile(r"[A-Za-z0-9!#$%&'*+.^_`|~-]{1,32}")
_FIELDS_DIRECTIVE = re.compile(r"#\s*fields\s*:(?P<names>.*)", re.IGNORECASE)

# Credential-named parameters, matched against the alphanumeric-compacted name.
_SECRET_EXACT = frozenset({
    "auth", "key", "pin", "otp", "jwt", "sid", "sig", "pass", "pwd", "code",
    "token", "secret",
})
_SECRET_PARTS = (
    "password", "passwd", "passphrase", "secret", "token", "apikey", "accesskey",
    "privatekey", "credential", "authorization", "cookie", "session", "signature",
    "bearer",
)
# Pagination cursors end in "token" but are not credentials.
_NOT_SECRET = ("pagetoken", "nexttoken", "continuationtoken", "synctoken")


def _secret_name(name: str) -> bool:
    """True when a query-parameter name suggests a credential."""
    compact = "".join(c for c in str(name)[:256].lower() if c.isalnum())
    if not compact or compact.endswith(_NOT_SECRET):
        return False
    return compact in _SECRET_EXACT or any(part in compact for part in _SECRET_PARTS)


def _redact_query(query: str) -> str:
    out = []
    for piece in query.split("&"):
        name, eq, value = piece.partition("=")
        if eq and value and _secret_name(unquote_plus(name[:256])):
            out.append(name + "=" + REDACTED)
        else:
            out.append(piece)
    return "&".join(out)


def _redact_url(url: str) -> str:
    """Mask URL userinfo and secret-named query values; drop the fragment."""
    url = str(url)
    base, _hash, _fragment = url.partition("#")      # fragment dropped (may carry tokens)
    base, mark, query = base.partition("?")
    start = base.find("://")
    if 0 <= start <= 32:
        after = base[start + 3:]
        slash = after.find("/")
        authority = after if slash < 0 else after[:slash]
        rest = "" if slash < 0 else after[slash:]
        if "@" in authority:
            host = authority.rsplit("@", 1)[1]
            base = base[:start + 3] + REDACTED + "@" + host + rest
    if query:
        query = _redact_query(query)
    return base + (mark + query if mark else "")


def _referer_origin(referer: str) -> str:
    """``scheme://authority`` of an absolute http(s) referer, with userinfo removed."""
    start = referer.find("://")
    if start < 0 or start > 10:
        return ""
    scheme = referer[:start].lower()
    if scheme not in ("http", "https"):
        return ""
    after = referer[start + 3:]
    slash = after.find("/")
    authority = (after if slash < 0 else after[:slash]).rsplit("@", 1)[-1]
    if not authority or any(c.isspace() or c in "\\\"?#" for c in authority):
        return ""
    return scheme + "://" + authority


def _decode_w3c(text: str) -> str:
    """IIS writes spaces in a field as ``+``; restore them for display."""
    return text.replace("+", " ")


def _server_origin(s_ip: str, s_port: str) -> str:
    """``scheme://host[:port]`` from the server fields, or '' when host is unknown."""
    host = s_ip.strip()
    if not host or host == "-" or any(c.isspace() or c in "\\\"?#/@" for c in host):
        return ""
    port = s_port.strip()
    https = port == "443"
    scheme = "https" if https else "http"
    default = "443" if https else "80"
    if port and port != "-" and port.isdigit() and port != default:
        return scheme + "://" + host + ":" + port
    return scheme + "://" + host


def _coerce(text: Any) -> str:
    """Any input to text without raising (binary is decoded leniently)."""
    if isinstance(text, str):
        return text
    if isinstance(text, (bytes, bytearray)):
        return bytes(text).decode("utf-8", "replace")
    if text is None:
        return ""
    try:
        return str(text)
    except Exception:
        return ""


def _split_fields(names: str) -> dict:
    """Map each normalised field name to its column index (first wins)."""
    mapping: dict = {}
    for col, raw in enumerate(names.split()):
        if col >= MAX_FIELDS:
            break
        key = raw.strip().lower()
        if key and key not in mapping:
            mapping[key] = col
    return mapping


def _field(row: list, mapping: dict, name: str) -> str:
    """Value of field ``name`` for ``row`` ('' when unmapped or out of range)."""
    col = mapping.get(name)
    if col is None or col >= len(row):
        return ""
    value = row[col]
    return "" if value == "-" else value


def _build_url(path: str, referer: str, server: str, scope: Any,
               result, skip, label: str) -> Optional[tuple]:
    """``(url, has_host, origin_source)`` or None when the request is skipped."""
    low = path[:8].lower()
    origin_source = ""
    if low.startswith("http://") or low.startswith("https://"):
        url, has_host = _redact_url(path), True
    elif path.startswith("/"):
        ref_origin = _referer_origin(referer)
        if ref_origin:
            url, has_host, origin_source = ref_origin + _redact_url(path), True, "referer"
        elif server:
            url, has_host, origin_source = server + _redact_url(path), True, "server"
        else:
            url, has_host = _redact_url(path), False
    else:
        url, has_host = _redact_url(path), False
    if len(url) > MAX_URL_CHARS:
        skip(label, "URL exceeds the length cap")
        return None
    if scope is not None:
        if not has_host:
            skip(label, "relative request; host unknown, scope not checked")
            return None
        if not in_scope(url, scope):
            skip(label, "out of scope")
            return None
    return url, has_host, origin_source


def import_iis_log(text: Any, *, scope: Any = None) -> ImportResult:
    """Recover request records from an IIS / W3C extended-format log.

    ``text`` is the log as ``str`` or ``bytes`` (an already captured file's
    contents); it is never treated as a path and nothing in it is opened. Lines
    are parsed in file order, and a ``#Fields:`` directive sets the column layout
    for every data row that follows it (a later ``#Fields:`` replaces it).

    * ``scope``: a :class:`raven.scope.Scope`; a reconstructed request whose host
      it does not allow goes to ``skipped`` with the reason ``"out of scope"``. A
      path-only request (no absolute target, no usable ``Referer`` and no server
      host) cannot be scope-checked and is skipped when a scope is given.

    Requests with the same method and request path are merged: the first is kept
    and tagged ``count:N``. Tags also carry ``status:<code>`` and, when the host
    was rebuilt, ``url:from-referer`` or ``url:from-server``. ``response_status``
    holds the status code. ``meta['requests']`` holds one record per imported
    request (same order) with the line index, count, status and host source.

    Never raises on bad input: rows that do not match the active field list,
    rows seen before any ``#Fields:`` directive, comment/directive lines and a
    non-text input are handled without interpretation and counted.
    """
    text = _coerce(text)
    truncated = len(text) > MAX_LOG_CHARS
    if truncated:
        text = text[:MAX_LOG_CHARS]

    result = ImportResult(source=SOURCE)
    lines = text.splitlines()
    total = len(lines)

    seen: dict = {}
    infos: list = []
    tag_lists: list = []
    mapping: dict = {}
    have_fields = False
    directives = malformed = long_lines = duplicates = no_fields = 0

    def skip(label: str, reason: str) -> None:
        if len(result.skipped) < MAX_SKIP_RECORDS:
            result.skip(label, reason)

    for index, raw_line in enumerate(lines[:MAX_LINES]):
        line = raw_line.strip()
        if not line:
            continue
        if len(line) > MAX_LINE_CHARS:
            long_lines += 1
            skip(f"line {index}", "line exceeds the length cap")
            continue
        if line.startswith("#"):
            directive = _FIELDS_DIRECTIVE.fullmatch(line)
            if directive:
                mapping = _split_fields(directive.group("names"))
                have_fields = bool(mapping)
            else:
                directives += 1
            continue
        if not have_fields:
            no_fields += 1
            skip(clip(line, 120), "data row before any #Fields: directive")
            continue

        row = line.split()
        if len(row) != len(mapping):
            malformed += 1
            skip(clip(line, 120), "column count does not match the #Fields: list")
            continue

        method = _field(row, mapping, "cs-method").upper()
        if not method or not _METHOD.fullmatch(method):
            malformed += 1
            skip(clip(line, 120), "cs-method field missing or not a method token")
            continue

        stem = _field(row, mapping, "cs-uri-stem")
        query = _field(row, mapping, "cs-uri-query")
        path = stem + (("?" + query) if query else "")
        if not path:
            malformed += 1
            skip(clip(line, 120), "no cs-uri-stem or cs-uri-query to form a path")
            continue

        status_raw = _field(row, mapping, "sc-status")
        status = int(status_raw) if status_raw.isdigit() else None
        referer = _field(row, mapping, "cs(referer)")
        agent = _field(row, mapping, "cs(user-agent)")
        server = _server_origin(
            _field(row, mapping, "s-ip"), _field(row, mapping, "s-port"))

        label = clip(f"{method} {_redact_url(path)}", 160)
        built = _build_url(path, referer, server, scope, result, skip, label)
        if built is None:
            continue
        url, _has_host, origin_source = built

        key = (method, path)
        first = seen.get(key)
        if first is not None:
            infos[first]["count"] += 1
            duplicates += 1
            continue
        seen[key] = len(result.requests)

        headers: dict = {}
        if agent:
            headers["User-Agent"] = clip(_decode_w3c(agent), MAX_HEADER_VALUE_CHARS)
        if referer:
            headers["Referer"] = clip(_redact_url(referer), MAX_HEADER_VALUE_CHARS)

        tags = []
        if status is not None:
            tags.append("status:" + status_raw)
        if origin_source:
            tags.append("url:from-" + origin_source)

        info: dict = {"index": index, "count": 1}
        if status is not None:
            info["status"] = status
        if origin_source:
            info["url_origin"] = origin_source
        username = _field(row, mapping, "cs-username")
        if username:
            info["auth_user"] = redact(username)
        client = _field(row, mapping, "c-ip")
        if client:
            info["remote"] = clip(client, 64)

        result.requests.append(ImportedRequest(
            method=method, url=url, headers=headers, body=None,
            name=label, source=SOURCE, response_status=status,
        ))
        infos.append(info)
        tag_lists.append(tags)

    for request, info, tags in zip(result.requests, infos, tag_lists):
        if info["count"] > 1:
            tags.append(f"count:{info['count']}")
        request.tags = tuple(tags)

    warnings: list = []
    if total > MAX_LINES:
        warnings.append(f"{total - MAX_LINES} line(s) beyond the {MAX_LINES} line cap ignored")
    if truncated:
        warnings.append(f"log truncated to {MAX_LOG_CHARS} characters")
    if not have_fields and (no_fields or total):
        warnings.append("no #Fields: directive found; no rows could be mapped")
    if no_fields:
        warnings.append(f"{no_fields} row(s) seen before any #Fields: directive")
    if malformed:
        warnings.append(f"{malformed} row(s) could not be parsed")
    if long_lines:
        warnings.append(f"{long_lines} line(s) over {MAX_LINE_CHARS} characters skipped")
    if duplicates:
        warnings.append(
            f"{duplicates} duplicate request(s) merged (identical method and path)")
    result.warnings.extend(warnings[:MAX_WARNINGS])

    result.meta = {
        "format": "iis-log",
        "lines": total,
        "imported": len(result.requests),
        "skipped": len(result.skipped),
        "malformed": malformed,
        "duplicates": duplicates,
        "directives": directives,
        "no_fields": no_fields,
        "has_fields": have_fields,
        "fields": sorted(mapping) if have_fields else [],
        "truncated": truncated,
        "requests": infos,
    }
    return result
