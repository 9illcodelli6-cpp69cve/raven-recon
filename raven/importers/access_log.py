"""Offline web-server access-log importer (Common & Combined Log Format).

Turns an access log the researcher already captured against an authorized,
in-scope target into :class:`ImportedRequest` records for human review.

What it does:

* ``import_access_log`` parses each line with one regular expression covering
  the Apache / Nginx Common Log Format (CLF) and the Combined Log Format. From
  a line it recovers the request method and path, the response status and size,
  and (combined only) the ``Referer`` and ``User-Agent``. One
  :class:`ImportedRequest` is produced per parsed line: the URL is taken from an
  absolute request target, reconstructed from the ``Referer`` origin when the
  request path is relative, or kept as a path-only request when neither is
  available. The status is stored in ``response_status``; the response size, the
  log format and the protocol are kept as tags; the referer and user-agent are
  kept as request headers.

Limits, by design:

* Nothing is fetched, resolved, opened or executed. A ``Referer`` is read for
  its scheme and host only; its target is never followed, and no path found in
  the log is ever opened.
* The log is untrusted text. The number of lines and the length of each line
  are capped; anything past a cap is dropped and recorded.
* A line that does not match the log grammar is skipped and counted; it is never
  interpreted further.
* Identical ``method`` + request-path pairs are merged (the first is kept and
  tagged ``count:N``).
* Credentials are redacted: URL userinfo and secret-named query parameters, in
  the request target and in the ``Referer``, are masked with ``[redacted]`` and
  the URL fragment is dropped, before anything is stored. A secret stored under
  an innocent parameter name, or inside the path, is not detected.
* These records are observations for a human to review, never verdicts: the
  importer labels nothing as vulnerable and confirms nothing. A fact the log
  does not establish is left out, never guessed.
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
    "import_access_log",
]

SOURCE = "access-log"
REDACTED = "[redacted]"

MAX_LOG_CHARS = MAX_IMPORT_BYTES
MAX_LINES = min(500_000, MAX_ITEMS)
MAX_LINE_CHARS = 16_384
MAX_URL_CHARS = 8_192
MAX_HEADER_VALUE_CHARS = 2_000
MAX_SKIP_RECORDS = 200
MAX_WARNINGS = 50

# One line of CLF / combined format. Quoted fields allow Apache's "\"" and "\\"
# escapes; the alternation is unambiguous, so matching stays linear on a bounded
# line. The optional trailing pair is the combined format's referer + agent.
_LINE = re.compile(
    r'(?P<host>\S+)[ \t]+'
    r'(?P<ident>\S+)[ \t]+'
    r'(?P<user>\S+)[ \t]+'
    r'\[(?P<time>[^\]]{0,64})\][ \t]+'
    r'"(?P<request>(?:[^"\\]|\\.){0,8192})"[ \t]+'
    r'(?P<status>\d{3})[ \t]+'
    r'(?P<size>-|\d{1,19})'
    r'(?:[ \t]+"(?P<referer>(?:[^"\\]|\\.){0,8192})"'
    r'[ \t]+"(?P<agent>(?:[^"\\]|\\.){0,8192})")?'
    r'[ \t]*'
)

_METHOD = re.compile(r"[A-Za-z0-9!#$%&'*+.^_`|~-]{1,32}")
_PROTO = re.compile(r"HTTP/\d(?:\.\d)?", re.IGNORECASE)
_ESCAPE = re.compile(r"\\(.)")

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


def _unescape(text: str) -> str:
    """Undo Apache's ``\\"`` / ``\\\\`` field escaping; other escapes are left as text."""
    return _ESCAPE.sub(lambda m: m.group(1) if m.group(1) in '"\\' else m.group(0), text)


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


def _parse_request(field: str) -> Optional[tuple]:
    """``(method, path, protocol)`` from the request field, or None when malformed."""
    field = _unescape(field).strip()
    parts = field.split()
    if len(parts) < 2:
        return None
    method = parts[0]
    if not _METHOD.fullmatch(method):
        return None
    if _PROTO.fullmatch(parts[-1]):
        protocol = parts[-1].upper()
        path = " ".join(parts[1:-1])
    else:
        protocol = ""
        path = " ".join(parts[1:])
    if not path:
        return None
    return method.upper(), path, protocol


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


def _build_url(path: str, referer: str, scope: Any,
               result: ImportResult, label: str) -> Optional[tuple]:
    """``(url, has_host, from_referer)`` or None when the request is skipped."""
    low = path[:8].lower()
    from_referer = False
    if low.startswith("http://") or low.startswith("https://"):
        url, has_host = _redact_url(path), True
    elif path.startswith("/"):
        origin = _referer_origin(referer)
        if origin:
            url, has_host, from_referer = origin + _redact_url(path), True, True
        else:
            url, has_host = _redact_url(path), False
    else:
        url, has_host = _redact_url(path), False
    if len(url) > MAX_URL_CHARS:
        result.skip(label, "URL exceeds the length cap")
        return None
    if scope is not None:
        if not has_host:
            result.skip(label, "relative request; host unknown, scope not checked")
            return None
        if not in_scope(url, scope):
            result.skip(label, "out of scope")
            return None
    return url, has_host, from_referer


def import_access_log(text: Any, *, scope: Any = None) -> ImportResult:
    """Recover request records from an Apache / Nginx access log.

    ``text`` is the log as ``str`` or ``bytes`` (an already captured file's
    contents); it is never treated as a path and nothing in it is opened. Lines
    are parsed in file order.

    * ``scope``: a :class:`raven.scope.Scope`; a reconstructed request whose host
      it does not allow goes to ``skipped`` with the reason ``"out of scope"``. A
      relative request (no absolute target and no usable ``Referer``) cannot be
      scope-checked and is skipped when a scope is given.

    Requests with the same method and request path are merged: the first is kept
    and tagged ``count:N``. Tags also carry ``format:<common|combined>``,
    ``status:<code>``, ``size:<bytes|->``, ``proto:<HTTP/x>`` and, when the URL
    was rebuilt from the referer, ``url:from-referer``. ``response_status`` holds
    the status code. ``meta['requests']`` holds one record per imported request
    (same order) with the line index, count, status, size and other per-line
    fields.

    Never raises on bad input: unparsable lines are skipped and counted, and a
    non-text input is coerced to text.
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
    malformed = long_lines = duplicates = combined = common = 0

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
        match = _LINE.fullmatch(line)
        if match is None:
            malformed += 1
            skip(clip(line, 120), "line does not match the log format")
            continue
        parsed = _parse_request(match.group("request"))
        if parsed is None:
            malformed += 1
            skip(clip(line, 120), "request field is not 'METHOD path [HTTP/x]'")
            continue
        method, path, protocol = parsed

        status = match.group("status")
        size = match.group("size")
        referer_raw = match.group("referer")
        agent_raw = match.group("agent")
        is_combined = referer_raw is not None
        referer = _unescape(referer_raw) if referer_raw else ""
        agent = _unescape(agent_raw) if agent_raw else ""

        label = clip(f"{method} {_redact_url(path)}", 160)
        built = _build_url(path, referer, scope, result, label)
        if built is None:
            continue
        url, _has_host, from_referer = built

        key = (method, path)
        first = seen.get(key)
        if first is not None:
            infos[first]["count"] += 1
            duplicates += 1
            continue
        seen[key] = len(result.requests)

        if is_combined:
            combined += 1
        else:
            common += 1

        headers: dict = {}
        if agent and agent != "-":
            headers["User-Agent"] = clip(agent, MAX_HEADER_VALUE_CHARS)
        if referer and referer != "-":
            headers["Referer"] = clip(_redact_url(referer), MAX_HEADER_VALUE_CHARS)

        tags = [f"format:{'combined' if is_combined else 'common'}"]
        if protocol:
            tags.append("proto:" + protocol)
        tags.append("status:" + status)
        tags.append("size:" + size)
        if from_referer:
            tags.append("url:from-referer")

        info: dict = {"index": index, "count": 1,
                      "format": "combined" if is_combined else "common",
                      "status": int(status)}
        if size != "-":
            info["size"] = int(size)
        if protocol:
            info["proto"] = protocol
        if match.group("ident") != "-":
            info["ident"] = clip(match.group("ident"), 64)
        if match.group("user") != "-":
            info["auth_user"] = redact(match.group("user"))
        info["remote"] = clip(match.group("host"), 64)
        if from_referer:
            info["url_from_referer"] = True

        result.requests.append(ImportedRequest(
            method=method, url=url, headers=headers, body=None,
            name=label, source=SOURCE, response_status=int(status),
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
    if malformed:
        warnings.append(f"{malformed} line(s) could not be parsed")
    if long_lines:
        warnings.append(f"{long_lines} line(s) over {MAX_LINE_CHARS} characters skipped")
    if duplicates:
        warnings.append(
            f"{duplicates} duplicate request(s) merged (identical method and path)")
    result.warnings.extend(warnings[:MAX_WARNINGS])

    result.meta = {
        "format": "access-log",
        "lines": total,
        "imported": len(result.requests),
        "skipped": len(result.skipped),
        "malformed": malformed,
        "duplicates": duplicates,
        "combined": combined,
        "common": common,
        "truncated": truncated,
        "requests": infos,
    }
    return result
