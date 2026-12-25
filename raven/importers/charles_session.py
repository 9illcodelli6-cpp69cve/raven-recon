"""Offline importer for the researcher's own saved Charles Proxy session export.

A Charles Proxy JSON session export (``.chlsj`` or an exported JSON file) is a
capture of HTTP traffic the researcher already recorded against an authorized,
in-scope target. This module turns such an export into
:class:`ImportedRequest` objects, mirroring the output shape of the HAR and
mitmproxy importers so it plugs into the same registry pattern.

This is a parser, never a verdict engine: what it recovers is the researcher's
OWN captured input, to be reviewed by a human. Signals are review priorities,
never verdicts. Nothing here is labelled "vulnerable" or "exploitable"; a fact
the capture does not establish is left unstated.

What it accepts:

* A JSON array of transaction objects, ``[{...}, {...}]`` (the shape Charles
  writes).
* An already-parsed ``list`` of transaction mappings, or a single transaction
  ``dict``, or a wrapper object carrying the array under ``transactions`` /
  ``entries`` / ``data``.

Each transaction carries top-level ``method``, ``scheme`` / ``protocol``,
``host``, ``port``, ``path`` and ``query`` fields, a ``request`` object
(``header`` → ``headers`` as a list of ``{name, value}`` pairs, and ``body`` →
``text``) and, optionally, a ``response`` (``status``, ``header``, ``body``).
The request half is converted into an :class:`ImportedRequest`; the URL is
rebuilt from ``scheme``/``host``/``port``/``path``/``query``.

Limits, by design:

* Nothing is fetched, resolved or written. References are never followed.
* The document is untrusted. Total size, transaction count, header count and
  body length are capped; anything past a cap is dropped and noted in
  ``warnings``.
* Parsing never raises on bad input: a malformed document, a non-mapping
  transaction or a missing field is recorded in ``skipped`` / ``warnings`` and
  the rest is imported.
* Credential-bearing request and response headers (the names in
  :data:`raven.importers.base.SENSITIVE_HEADERS`, e.g. ``Authorization`` and
  ``Cookie``) are masked with ``"[redacted]"`` as each transaction is imported,
  so a credential value never appears in the result.
* ``include_responses=False`` drops response headers and bodies; the status
  code is still recorded.
"""
from __future__ import annotations

import itertools
import json
import re
from typing import Any, Optional
from urllib.parse import urlsplit

from ..analyzers.base import clip
from .base import (
    ImportResult,
    ImportedRequest,
    MAX_IMPORT_BYTES,
    MAX_ITEMS,
    SENSITIVE_HEADERS,
    in_scope,
)

__all__ = [
    "SOURCE",
    "REDACTED",
    "DEFAULT_MAX_BODY_CHARS",
    "MAX_SESSION_CHARS",
    "MAX_TRANSACTIONS",
    "import_charles_session",
]

SOURCE = "charles"
REDACTED = "[redacted]"
DEFAULT_MAX_BODY_CHARS = 262_144

MAX_SESSION_CHARS = MAX_IMPORT_BYTES
MAX_TRANSACTIONS = MAX_ITEMS
MAX_URL_CHARS = 8_192
MAX_HEADERS = 500
MAX_HEADER_VALUE_CHARS = 16_384
MAX_MERGED_HEADER_CHARS = 65_536
MAX_NAME_CHARS = 200
MAX_WARNINGS = 200
MAX_INT_BITS = 4_096

_TOKEN = re.compile(r"[A-Za-z0-9!#$%&'*+.^_`|~-]{1,256}")
_METHOD = re.compile(r"[A-Za-z0-9!#$%&'*+.^_`|~-]{1,32}")
_CTRL = re.compile(r"[\x00-\x08\x0a-\x1f\x7f]")

_SUPPORTED_SCHEMES = frozenset({"http", "https", "ws", "wss"})
_DEFAULT_PORTS = {"http": 80, "https": 443, "ws": 80, "wss": 443}
_WS_SCHEMES = {"ws": "http", "wss": "https"}
_STATIC_METHODS = frozenset({"GET", "HEAD"})
_STATIC_MAIN_TYPES = frozenset({"image", "font", "audio", "video"})
_STATIC_EXT = frozenset({
    "png", "jpg", "jpeg", "gif", "svg", "ico", "webp", "avif", "bmp", "tif", "tiff",
    "woff", "woff2", "ttf", "otf", "eot", "css",
    "mp4", "webm", "mp3", "ogg", "wav", "m4a", "m4v", "mov", "avi", "flac", "aac",
})
_PROTO_ALIASES = {
    "http/1.0": "http/1.0", "http/1.1": "http/1.1",
    "http/2": "h2", "http/2.0": "h2", "h2": "h2", "h2c": "h2",
    "http/3": "h3", "http/3.0": "h3", "h3": "h3",
}


# --------------------------------------------------------------------------- #
# Tolerant accessors
# --------------------------------------------------------------------------- #

def _dict(value: Any) -> dict:
    return value if isinstance(value, dict) else {}


def _text(value: Any) -> str:
    """``str(value)`` that cannot raise (huge integers exceed the digit limit)."""
    if isinstance(value, str):
        return value
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int) and value.bit_length() > MAX_INT_BITS:
        return ""
    try:
        return str(value)
    except Exception:  # a hostile __str__ on a non-JSON object
        return ""


def _clean(text: str) -> str:
    """Drop lone surrogates (legal in JSON escapes) so the text can be encoded."""
    if text.isascii():
        return text
    try:
        text.encode("utf-8")
        return text
    except UnicodeEncodeError:
        return text.encode("utf-8", "replace").decode("utf-8")


def _mime(value: Any) -> str:
    if not isinstance(value, str):
        return ""
    return value[:200].split(";", 1)[0].strip().lower()


def _port(value: Any) -> Optional[int]:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        number = value
    elif isinstance(value, str) and value.strip().isdigit() and len(value.strip()) <= 7:
        number = int(value.strip())
    else:
        return None
    return number if 1 <= number <= 65535 else None


def _body_limit(max_body_chars: Any) -> int:
    """A sane, bounded body cap; bad input falls back to the default (never raises)."""
    if isinstance(max_body_chars, bool) or not isinstance(max_body_chars, int) or max_body_chars < 0:
        max_body_chars = DEFAULT_MAX_BODY_CHARS
    return min(max_body_chars, MAX_SESSION_CHARS)


# --------------------------------------------------------------------------- #
# Loading (array / wrapper / already-parsed), never raising
# --------------------------------------------------------------------------- #

def _decode(text_or_obj: Any, result: ImportResult) -> Optional[str]:
    if isinstance(text_or_obj, (bytes, bytearray)):
        raw = bytes(text_or_obj[:MAX_SESSION_CHARS + 1])
        if len(text_or_obj) > MAX_SESSION_CHARS:
            result.warnings.append(
                f"session export exceeds {MAX_SESSION_CHARS} bytes; the excess was ignored")
            raw = raw[:MAX_SESSION_CHARS]
        codec = "utf-16" if raw[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8-sig"
        try:
            return raw.decode(codec)
        except (UnicodeDecodeError, LookupError):
            return raw.decode("utf-8", "replace")
    text = text_or_obj
    if len(text) > MAX_SESSION_CHARS:
        result.warnings.append(
            f"session export exceeds {MAX_SESSION_CHARS} characters; the excess was ignored")
        text = text[:MAX_SESSION_CHARS]
    if text.startswith("\ufeff"):
        text = text[1:]
    return text


def _transactions_from_value(value: Any) -> Optional[list]:
    """Pull the transaction list out of a parsed value, tolerating common wrappers."""
    if isinstance(value, list):
        return value
    if isinstance(value, dict):
        for key in ("transactions", "entries", "data"):
            inner = value.get(key)
            if isinstance(inner, list):
                return inner
        return [value]  # a single transaction object
    return None


def _load_transactions(text_or_obj: Any, result: ImportResult) -> tuple[list, int]:
    """Return (transactions, total_seen). Records any load problem; never raises."""
    if isinstance(text_or_obj, (list, dict)):
        txns = _transactions_from_value(text_or_obj) or []
        return txns[:MAX_TRANSACTIONS], len(txns)

    if not isinstance(text_or_obj, (str, bytes, bytearray)):
        result.warnings.append(
            "expected Charles session text (str/bytes), a list of transactions or a "
            f"transaction mapping; got {type(text_or_obj).__name__}")
        return [], 0

    text = _decode(text_or_obj, result)
    if text is None or not text.strip():
        result.warnings.append("session export is empty")
        return [], 0

    try:
        parsed = json.loads(text)
    except (ValueError, RecursionError):
        result.warnings.append("session export is not valid JSON")
        return [], 0

    txns = _transactions_from_value(parsed)
    if txns is None:
        result.warnings.append(
            f"session export root must be an array or object, got {type(parsed).__name__}")
        return [], 0
    return txns[:MAX_TRANSACTIONS], len(txns)


# --------------------------------------------------------------------------- #
# Headers
# --------------------------------------------------------------------------- #

def _pairs(value: Any, limit: int) -> list[tuple[str, Any]]:
    """Name/value pairs from the ``[{name, value}, ...]`` form Charles uses."""
    out: list[tuple[str, Any]] = []
    if isinstance(value, list):
        for item in value[:limit]:
            if isinstance(item, dict):
                name = item.get("name")
                if isinstance(name, str):
                    out.append((name, item.get("value")))
            elif isinstance(item, (list, tuple)) and len(item) == 2 and isinstance(item[0], str):
                out.append((item[0], item[1]))
    elif isinstance(value, dict):
        for name, item in itertools.islice(value.items(), limit):
            if isinstance(name, str):
                out.append((name, item))
    return out


def _header_pairs(section: dict, limit: int) -> list[tuple[str, Any]]:
    """Charles nests headers under ``header`` → ``headers``; tolerate a flat list too."""
    header = section.get("header")
    if isinstance(header, dict) and header.get("headers") is not None:
        return _pairs(header.get("headers"), limit)
    if header is not None and not isinstance(header, dict):
        return _pairs(header, limit)
    return _pairs(section.get("headers"), limit)


def _header_value(value: Any) -> Optional[str]:
    if value is None or isinstance(value, (bool, int, float)):
        return _text(value)
    if isinstance(value, str):
        return _clean(_CTRL.sub(" ", value[:MAX_HEADER_VALUE_CHARS]).strip())
    return None


def _lookup(pairs: list, wanted: str) -> str:
    for name, value in pairs:
        if name.strip().lower() == wanted:
            text = _header_value(value)
            if text:
                return text
    return ""


def _header_dict(pairs: list, stats: dict) -> dict:
    """Ordered header mapping; repeats merged, pseudo-headers dropped, secrets masked."""
    out: dict[str, str] = {}
    keys: dict[str, str] = {}
    for raw_name, raw_value in pairs:
        name = raw_name.strip()
        if name.startswith(":"):
            stats["pseudo_headers"] = stats.get("pseudo_headers", 0) + 1
            continue
        value = _header_value(raw_value)
        if value is None or not _TOKEN.fullmatch(name):
            stats["invalid_headers"] = stats.get("invalid_headers", 0) + 1
            continue
        low = name.lower()
        key = keys.get(low)
        if key is None:
            keys[low] = name
            out[name] = value
        elif not out[key]:
            out[key] = value
        elif value and len(out[key]) + len(value) < MAX_MERGED_HEADER_CHARS:
            joiner = "; " if low == "cookie" else "\n" if low == "set-cookie" else ", "
            out[key] = out[key] + joiner + value
    # Mask credential-bearing headers by name (base.SENSITIVE_HEADERS) so no
    # credential value is ever carried in the result.
    for name in list(out):
        if name.lower() in SENSITIVE_HEADERS:
            out[name] = REDACTED
    return out


# --------------------------------------------------------------------------- #
# URL
# --------------------------------------------------------------------------- #

def _build_url(txn: dict, stats: dict) -> tuple[str, str, Any]:
    """Rebuild the request URL from a Charles transaction; (url, reason, split)."""
    scheme = _text(txn.get("scheme")).strip().lower() or _text(txn.get("protocol")).strip().lower()
    path = _text(txn.get("path")).strip() or "/"

    # Some exports store an absolute-form target in ``path``.
    if path[:7].lower() == "http://" or path[:8].lower() == "https://" or path[:5].lower() == "ws://":
        url = path
    else:
        host = txn.get("host")
        if not isinstance(host, str) or not host.strip():
            return "", "missing host", None
        host = host.strip()
        if any(c in host for c in "/\\@?# \t"):
            return "", "invalid host", None
        if not scheme:
            scheme = "https"
            stats["schemes_defaulted"] = stats.get("schemes_defaulted", 0) + 1
        if scheme not in _SUPPORTED_SCHEMES:
            return "", f"unsupported URL scheme ({clip(scheme, 20)})", None
        port = _port(txn.get("port"))
        authority = host
        if port is not None and port != _DEFAULT_PORTS.get(scheme):
            authority = f"{host}:{port}"
        if not path.startswith("/"):
            path = "/" + path
        query = _text(txn.get("query")).strip()
        if query and "?" not in path:
            path = path + "?" + query
        url = f"{scheme}://{authority}{path}"

    if len(url) > MAX_URL_CHARS:
        return "", "URL too long", None
    if "\\" in url or any(c.isspace() or c < " " or c == "\x7f" for c in url):
        return "", "invalid URL", None
    try:
        split = urlsplit(url)
        _ = split.port  # validates the port (ValueError when malformed)
        hostname = split.hostname
        split_scheme = (split.scheme or "").lower()
    except ValueError:
        return "", "invalid URL", None
    if not hostname or split_scheme not in _SUPPORTED_SCHEMES:
        return "", "invalid URL", None
    return _clean(url), "", split


def _scope_url(url: str, scheme: str) -> str:
    mapped = _WS_SCHEMES.get(scheme)
    return mapped + url[len(scheme):] if mapped else url


def _static_reason(path: str, mime: str) -> str:
    if mime and (mime.partition("/")[0] in _STATIC_MAIN_TYPES or mime == "text/css"):
        return mime
    last = path.rsplit("/", 1)[-1]
    if "." in last:
        ext = last.rsplit(".", 1)[-1].lower()
        if ext in _STATIC_EXT:
            return "." + ext
    return ""


# --------------------------------------------------------------------------- #
# Bodies
# --------------------------------------------------------------------------- #

def _body(section: dict, limit: int) -> tuple[Optional[str], list[str]]:
    """A textual body bounded to ``limit`` chars from a Charles ``body`` holder."""
    holder = section.get("body")
    if isinstance(holder, dict):
        text = holder.get("text")
    elif isinstance(holder, str):
        text = holder
    else:
        text = None
    if text is None or text == "" or not isinstance(text, str):
        return None, []
    tags: list[str] = []
    body = text
    if len(body) > limit:
        body = body[:limit]
        tags.append("body-truncated")
    return _clean(body), tags


def _status(value: Any) -> Optional[int]:
    if isinstance(value, bool):
        return None
    if isinstance(value, str) and value.strip().isdigit() and len(value.strip()) <= 3:
        value = int(value.strip())
    if isinstance(value, int) and 100 <= value <= 999:
        return value
    return None


def _proto(value: Any) -> str:
    if not isinstance(value, str):
        return ""
    return _PROTO_ALIASES.get(value.strip().lower()[:16], "")


# --------------------------------------------------------------------------- #
# Per-transaction import
# --------------------------------------------------------------------------- #

def _import_transaction(index: int, txn: Any, scope: Any, limit: int, skip_static: bool,
                        include_responses: bool, stats: dict,
                        result: ImportResult) -> Optional[tuple[ImportedRequest, dict, list[str]]]:
    if not isinstance(txn, dict):
        stats["invalid"] = stats.get("invalid", 0) + 1
        result.skip(f"#{index}", "transaction is not an object")
        return None
    request = txn.get("request")
    if not isinstance(request, dict):
        # Charles always writes a request object; tolerate its absence defensively.
        request = {}

    raw_method = txn.get("method")
    if raw_method is None or raw_method == "":
        method = "GET"
        stats["methods_defaulted"] = stats.get("methods_defaulted", 0) + 1
    elif isinstance(raw_method, str) and _METHOD.fullmatch(raw_method.strip()):
        method = raw_method.strip().upper()
    else:
        stats["invalid"] = stats.get("invalid", 0) + 1
        result.skip(f"#{index}", "invalid method")
        return None

    url, reason, split = _build_url(txn, stats)
    if reason:
        stats["invalid"] = stats.get("invalid", 0) + 1
        result.skip(f"#{index} {method}", reason)
        return None
    scheme = split.scheme.lower()
    label = f"#{index} {method} {clip(url, 200)}"

    websocket = scheme in _WS_SCHEMES or isinstance(txn.get("webSocket"), dict)

    if not in_scope(_scope_url(url, scheme), scope):
        stats["out_of_scope"] = stats.get("out_of_scope", 0) + 1
        result.skip(label, "out of scope")
        return None

    response = _dict(txn.get("response"))
    response_pairs = _header_pairs(response, MAX_HEADERS)
    mime = _mime(_lookup(response_pairs, "content-type"))

    if skip_static and method in _STATIC_METHODS and not websocket:
        static = _static_reason(split.path, mime)
        if static:
            stats["static"] = stats.get("static", 0) + 1
            result.skip(label, f"static asset ({static})")
            return None

    headers = _header_dict(_header_pairs(request, MAX_HEADERS), stats)
    body, body_tags = _body(request, limit)
    if "body-truncated" in body_tags:
        stats["bodies_truncated"] = stats.get("bodies_truncated", 0) + 1

    status = _status(response.get("status"))
    response_headers: dict = {}
    response_body: Optional[str] = None
    response_tags: list[str] = []
    if status is None and not response:
        response_tags.append("no-response")
    if include_responses and response:
        response_headers = _header_dict(response_pairs, stats)
        response_body, rtags = _body(response, limit)
        if "body-truncated" in rtags:
            stats["responses_truncated"] = stats.get("responses_truncated", 0) + 1
            response_tags.append("response-truncated")

    proto = _proto(request.get("http_version") or request.get("httpVersion") or txn.get("protocolVersion"))
    name = clip(f"{method} {split.path or '/'}", 120)

    tags: list[str] = []
    if proto:
        tags.append("proto:" + proto)
    if websocket:
        tags.append("websocket")
        stats["websockets"] = stats.get("websockets", 0) + 1
    tags.extend(body_tags)
    tags.extend(response_tags)

    info: dict[str, Any] = {"index": index, "count": 1}
    if proto:
        info["proto"] = proto
    if mime:
        info["mime"] = mime

    req = ImportedRequest(
        method=method, url=url, headers=headers, body=body, name=name, source=SOURCE,
        response_status=status, response_headers=response_headers, response_body=response_body,
    )
    key = (method, url, body)
    return req, {"info": info, "tags": tags, "key": key}, tags


def _warnings(stats: dict, limit: int, total: int) -> list[str]:
    out: list[str] = []
    if total > MAX_TRANSACTIONS:
        out.append(
            f"{total - MAX_TRANSACTIONS} transaction(s) beyond the {MAX_TRANSACTIONS} "
            "transaction limit were ignored")
    notes = (
        ("duplicates", "duplicate transaction merged", "duplicate transactions merged",
         " (identical method, URL and body)"),
        ("bodies_truncated", "request body", "request bodies",
         f" truncated to {limit} characters"),
        ("responses_truncated", "response body", "response bodies",
         f" truncated to {limit} characters"),
        ("invalid_headers", "header", "headers", " with an invalid name or value dropped"),
        ("schemes_defaulted", "transaction", "transactions", " without a scheme treated as https"),
        ("methods_defaulted", "transaction", "transactions", " without a method treated as GET"),
    )
    for key, one, many, tail in notes:
        count = stats.get(key, 0)
        if count:
            out.append(f"{count} {one if count == 1 else many}{tail}")
    return out[:MAX_WARNINGS]


def import_charles_session(text_or_obj: Any, *, scope: Any = None,
                           include_responses: bool = True,
                           max_body_chars: int = DEFAULT_MAX_BODY_CHARS,
                           skip_static: bool = True) -> ImportResult:
    """Recover requests (and responses) from the researcher's own Charles session.

    ``text_or_obj`` is a Charles Proxy JSON session export (``.chlsj`` / exported
    JSON): a JSON array of transaction objects, an already-parsed ``list`` of
    transactions, a single transaction ``dict``, or a wrapper object carrying the
    array under ``transactions`` / ``entries`` / ``data``. It is never treated as
    a path and nothing is fetched. Transactions are imported in order.

    * ``scope``: a :class:`raven.scope.Scope`; transactions it does not allow go
      to ``skipped`` with the reason ``"out of scope"``. ``ws`` / ``wss`` URLs
      are checked as ``http`` / ``https``.
    * ``include_responses``: when false, response headers and bodies are left
      out (the status code is still recorded).
    * ``max_body_chars``: cap for each request and response body; invalid values
      fall back to the default.
    * ``skip_static``: move GET / HEAD transactions for images, fonts,
      stylesheets and media to ``skipped``.

    Transactions with the same method, URL and request body are merged: the
    first is kept and tagged ``count:N``. Tags also carry ``proto:<h2|...>``,
    ``websocket``, ``body-truncated``, ``no-response`` and ``response-truncated``
    where they apply. Credential-bearing headers (``base.SENSITIVE_HEADERS``) are
    masked with ``"[redacted]"``. ``meta['requests']`` holds one record per
    imported request, in order.

    Never raises: a malformed document, a non-mapping transaction or a missing
    field is recorded in ``skipped`` / ``warnings`` and the rest is imported.
    """
    limit = _body_limit(max_body_chars)
    result = ImportResult(source=SOURCE)
    stats: dict[str, int] = {}
    transactions, total = _load_transactions(text_or_obj, result)

    seen: dict[tuple, int] = {}
    infos: list[dict] = []
    tag_lists: list[list[str]] = []

    for index, txn in enumerate(itertools.islice(transactions, MAX_TRANSACTIONS)):
        parsed = _import_transaction(index, txn, scope, limit, bool(skip_static),
                                     bool(include_responses), stats, result)
        if parsed is None:
            continue
        req, extra, tags = parsed
        first = seen.get(extra["key"])
        if first is not None:
            infos[first]["count"] += 1
            stats["duplicates"] = stats.get("duplicates", 0) + 1
            continue
        seen[extra["key"]] = len(result.requests)
        result.requests.append(req)
        infos.append(extra["info"])
        tag_lists.append(tags)

    for req, info, tags in zip(result.requests, infos, tag_lists):
        if info["count"] > 1:
            tags.append(f"count:{info['count']}")
        req.tags = tuple(tags)

    result.warnings.extend(_warnings(stats, limit, total))
    result.meta = {
        "format": "charles",
        "transactions": total,
        "imported": len(result.requests),
        "duplicates": stats.get("duplicates", 0),
        "static": stats.get("static", 0),
        "out_of_scope": stats.get("out_of_scope", 0),
        "invalid": stats.get("invalid", 0),
        "websockets": stats.get("websockets", 0),
        "pseudo_headers_dropped": stats.get("pseudo_headers", 0),
        "requests": infos,
    }
    return result
