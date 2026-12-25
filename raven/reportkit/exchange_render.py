"""Render a captured request/response pair as a redacted HTTP exchange block.

Purpose
    The researcher has already captured one request (and optionally its
    response) against an authorised, in-scope target, and now writes the "steps
    to reproduce / HTTP exchange" part of a report. This module turns that
    captured pair into a clean, **redacted** block ready to paste:

    * a fenced request block -- ``METHOD target HTTP/1.1``, a ``Host`` line, the
      request headers, a blank line and the body;
    * when a response is given, a fenced response block -- ``HTTP/1.1 status
      reason``, the response headers, a blank line and the body;

    with credential-bearing headers (Authorization, Cookie, Set-Cookie,
    X-Api-Key, ...) masked via :data:`raven.importers.base.SENSITIVE_HEADERS`,
    URL userinfo masked, control characters stripped and long bodies clipped.
    The exchange is also exposed as structured fields (method, url, target,
    host, status and the request/response header counts) alongside the Markdown.

Distinct from its neighbours
    ``poc_scaffold`` writes numbered *steps* over a list of captured request
    items, with a named-placeholder legend; this module renders *one* pair as a single raw
    HTTP exchange. ``redaction_check`` *scans* a finished draft for things to
    mask; this module *produces* already-masked exchange text.

Golden rule
    This is a formatter. It reproduces, redacted, exactly what the researcher
    captured -- it makes no finding, crafts no new request and decides nothing;
    signals are review priorities, never verdicts.

Limits (read before relying on a result)
    * Pure text/data transform. Nothing is sent, resolved, fetched, run,
      compiled, opened or stored, and no clock or environment is read. Standard
      library (``json``, ``dataclasses``, ``typing``) plus
      ``raven.analyzers.base`` and ``raven.importers.base`` only.
    * Redaction masks credential headers (by :data:`SENSITIVE_HEADERS`) and URL
      userinfo with :func:`raven.analyzers.base.redact`. Query-string and body
      secrets are *not* inspected -- the body is the researcher's own captured
      bytes, clipped; read the text before sharing it.
    * Input is treated as hostile and bounded before any work: field lengths,
      the header count and the body size are capped, and anything past a cap is
      dropped and recorded in ``notes`` with the ``truncated`` flag. Missing
      fields are tolerated and junk input never raises -- it yields an empty or
      near-empty render.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any, List, Mapping, Optional, Tuple

from raven.analyzers.base import clip, redact
from raven.importers.base import SENSITIVE_HEADERS

__all__ = [
    "SOURCE",
    "MAX_INPUT_CHARS",
    "MAX_BODY_CHARS",
    "MAX_HEADERS",
    "MAX_HEADER_NAME_CHARS",
    "MAX_HEADER_VALUE_CHARS",
    "MAX_URL_CHARS",
    "MAX_OUTPUT_CHARS",
    "ExchangeRender",
    "exchange_render",
]

SOURCE = "exchange_render"

# --------------------------------------------------------------------------- caps
MAX_INPUT_CHARS = 2_000_000       # characters of any single field read before work
MAX_BODY_CHARS = 20_000           # characters of a body shown; the rest is cut
MAX_HEADERS = 200                 # header fields shown per message
MAX_HEADER_NAME_CHARS = 256       # characters of a header name kept
MAX_HEADER_VALUE_CHARS = 8_192    # characters of a header value kept
MAX_URL_CHARS = 8_192             # characters of the URL read
MAX_METHOD_CHARS = 64
MAX_REASON_CHARS = 200
MAX_OUTPUT_CHARS = 200_000        # size cap for the rendered Markdown

# Wording a neutral formatter must never use: it reproduces, it does not judge.
_BANNED = ("vulnerable", "exploitable")

# Characters kept as-is in a body; every other control / format character is removed.
_KEEP_CHARS = ("\n", "\t")

_STATIC_NOTES = (
    "Text for a human reader, reproduced from the researcher's own capture; "
    "nothing was sent, run or stored by this module.",
    "Credential-bearing headers and URL userinfo are masked; the body is shown "
    "as captured and is not inspected, so read the text before sharing it.",
    "This is a formatter: it reproduces the capture, redacted, and makes no finding.",
)


# --------------------------------------------------------------------------- text helpers

def _to_text(value: Any) -> str:
    """Any value as ``str``; bytes decode leniently. Never raises."""
    if value is None:
        return ""
    if isinstance(value, bool):
        return str(value)
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value).decode("utf-8", "replace")
    if isinstance(value, (int, float, str)):
        return str(value)
    try:
        return str(value)
    except Exception:  # pragma: no cover - str() of a hostile object
        return ""


def _clean(text: str) -> str:
    """Normalise line endings and drop control / bidi-override characters (keep \\n, \\t)."""
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    return "".join(c for c in text if c in _KEEP_CHARS or c.isprintable())


def _oneline(text: str) -> str:
    """Single-line, whitespace-collapsed form for a header name or value."""
    return " ".join(_clean(text).split())


def _longest_backtick_run(text: str) -> int:
    longest = run = 0
    for char in text:
        if char == "`":
            run += 1
            if run > longest:
                longest = run
        else:
            run = 0
    return longest


def _fenced(body: str, language: str = "http") -> str:
    """Fence ``body`` with a backtick run longer than any inside it, so it cannot break out."""
    fence = "`" * max(3, _longest_backtick_run(body) + 1)
    return f"{fence}{language}\n{body.rstrip(chr(10))}\n{fence}"


# --------------------------------------------------------------------------- input coercion

def _read(obj: Any) -> dict:
    """A message mapping, tolerating junk. Never raises."""
    if isinstance(obj, Mapping):
        return dict(obj)
    return {}


def _status(value: Any) -> Tuple[Optional[int], bool]:
    """``(code or None, unreadable)``; ``unreadable`` is true when a value was given but is not a code."""
    if value is None:
        return None, False
    if isinstance(value, bool):
        return None, True
    if isinstance(value, int):
        return (value, False) if 0 < value < 1000 else (None, True)
    if isinstance(value, str):
        stripped = value.strip()
        if stripped.isascii() and stripped.isdigit() and len(stripped) <= 3:
            number = int(stripped)
            return (number, False) if 0 < number < 1000 else (None, True)
    return None, True


def _read_headers(raw: Any) -> List[Tuple[str, str]]:
    """Header pairs from a mapping, a list of 2-item rows, or a list of ``{name,value}`` dicts."""
    if isinstance(raw, Mapping):
        rows: Any = list(raw.items())
    elif isinstance(raw, (list, tuple)):
        rows = raw
    else:
        return []
    out: List[Tuple[str, str]] = []
    for row in rows:
        if isinstance(row, Mapping):
            name, value = row.get("name"), row.get("value")
        elif isinstance(row, (list, tuple)) and len(row) == 2:
            name, value = row[0], row[1]
        else:
            continue
        if name is None:
            continue
        clean_name = _oneline(_to_text(name)[:MAX_HEADER_NAME_CHARS])
        if not clean_name:
            continue
        out.append((clean_name, _to_text(value)[:MAX_INPUT_CHARS]))
    return out


# --------------------------------------------------------------------------- redaction

def _is_sensitive(name: str) -> bool:
    return name.strip().lower() in SENSITIVE_HEADERS


def _mask_header_value(name: str, value: str) -> str:
    """Mask a credential-bearing header value; the auth scheme is kept, the credential is not."""
    if not value:
        return value
    low = name.strip().lower()
    if low in ("authorization", "proxy-authorization"):
        scheme, sep, rest = value.partition(" ")
        if sep and rest.strip() and len(scheme) <= 24:
            return f"{scheme} {redact(rest.strip())}"
    return redact(value)


def _split_url(url: str) -> Tuple[str, str, str]:
    """``(scheme, authority, origin-form target)`` by plain string parsing; the fragment is dropped."""
    url = url.strip()
    scheme = ""
    rest = url
    sep = url.find("://")
    if 0 < sep <= 8 and url[:sep].isalpha():
        scheme = url[:sep].lower()
        rest = url[sep + 3:]
    end = len(rest)
    for stop in "/?#":
        pos = rest.find(stop)
        if pos >= 0:
            end = min(end, pos)
    authority = rest[:end]
    remainder = rest[end:]
    hash_pos = remainder.find("#")
    if hash_pos >= 0:
        remainder = remainder[:hash_pos]
    if not remainder:
        target = "/"
    elif remainder[0] in "/*":
        target = remainder
    else:
        target = "/" + remainder          # e.g. a bare "?x=1" becomes "/?x=1"
    return scheme, authority, target


def _redact_url(url: str) -> str:
    """Mask any ``user:secret@`` userinfo in a URL, keeping the rest verbatim."""
    sep = url.find("://")
    if not (0 < sep <= 8 and url[:sep].isalpha()):
        return url
    start = sep + 3
    end = len(url)
    for stop in "/?#":
        pos = url.find(stop, start)
        if pos >= 0:
            end = min(end, pos)
    at = url.rfind("@", start, end)
    if at < 0:
        return url
    return f"{url[:start]}[redacted]@{url[at + 1:]}"


# --------------------------------------------------------------------------- body

def _body_text(body: Any) -> Optional[str]:
    """One captured body as display text, or ``None`` when no body was given."""
    if body is None:
        return None
    if isinstance(body, (dict, list)):
        try:
            return json.dumps(body, ensure_ascii=False, indent=2)[:MAX_INPUT_CHARS]
        except (TypeError, ValueError, RecursionError):
            return "[body is not JSON-serialisable]"
    if isinstance(body, (bytes, bytearray, memoryview)):
        data = bytes(body)
        try:
            return data[:MAX_INPUT_CHARS * 4].decode("utf-8")[:MAX_INPUT_CHARS]
        except UnicodeDecodeError:
            return f"[binary body not shown: {len(data)} bytes]"
    return _to_text(body)[:MAX_INPUT_CHARS]


def _clip_body(text: Optional[str]) -> Tuple[Optional[str], bool]:
    """Clean and clip a body; returns ``(text or None, clipped)``."""
    if text is None:
        return None, False
    cleaned = _clean(text)
    if len(cleaned) <= MAX_BODY_CHARS:
        return cleaned, False
    hidden = len(cleaned) - MAX_BODY_CHARS
    cut = cleaned[:MAX_BODY_CHARS] + f"\n[... body cut for display: {hidden} more characters not shown ...]"
    return cut, True


# --------------------------------------------------------------------------- result

@dataclass(frozen=True)
class ExchangeRender:
    """A captured request/response pair rendered as a redacted HTTP exchange.

    ``str(render)`` is the Markdown. The structured fields describe the exchange;
    nothing here is a finding -- the module reproduces the capture, redacted.
    """

    method: str = ""
    url: str = ""
    target: str = ""
    host: str = ""
    status: Optional[int] = None
    reason: str = ""
    has_response: bool = False
    request_header_count: int = 0
    response_header_count: int = 0
    request_body_clipped: bool = False
    response_body_clipped: bool = False
    notes: tuple = ()
    truncated: bool = False
    measured: dict = field(default_factory=dict)
    markdown: str = ""

    def __str__(self) -> str:
        return self.markdown

    def to_dict(self) -> dict:
        return {
            "method": self.method,
            "url": self.url,
            "target": self.target,
            "host": self.host,
            "status": self.status,
            "reason": self.reason,
            "has_response": self.has_response,
            "request_header_count": self.request_header_count,
            "response_header_count": self.response_header_count,
            "request_body_clipped": self.request_body_clipped,
            "response_body_clipped": self.response_body_clipped,
            "notes": list(self.notes),
            "truncated": self.truncated,
            "measured": dict(self.measured),
            "markdown": self.markdown,
        }


# --------------------------------------------------------------------------- rendering

def _render_headers(headers: List[Tuple[str, str]]) -> Tuple[List[str], bool]:
    """Header lines with credential values masked; returns ``(lines, capped)``."""
    capped = len(headers) > MAX_HEADERS
    lines: List[str] = []
    for name, value in headers[:MAX_HEADERS]:
        shown = _oneline(value)[:MAX_HEADER_VALUE_CHARS]
        if _is_sensitive(name):
            shown = _mask_header_value(name, shown)
        lines.append(f"{name}: {shown}" if shown else f"{name}:")
    return lines, capped


def _request_block(request: dict) -> Tuple[str, dict, List[str]]:
    """Render the request. Returns ``(fenced block, fields, notes)``."""
    notes: List[str] = []
    method = _oneline(_to_text(request.get("method"))[:MAX_METHOD_CHARS])
    method = method.split(" ")[0] if method else "GET"

    raw_url = _to_text(request.get("url"))[:MAX_URL_CHARS].strip()
    scheme, authority, target = _split_url(raw_url) if raw_url else ("", "", "/")
    host_from_url = _oneline(authority.rpartition("@")[2])[:MAX_HEADER_VALUE_CHARS]

    headers = _read_headers(request.get("headers"))
    host_value: Optional[str] = None
    rest: List[Tuple[str, str]] = []
    for name, value in headers:
        if name.lower() == "host" and host_value is None:
            host_value = _oneline(value)[:MAX_HEADER_VALUE_CHARS]
        else:
            rest.append((name, value))
    if host_value is None and host_from_url:
        host_value = host_from_url

    final_headers: List[Tuple[str, str]] = []
    if host_value:
        final_headers.append(("Host", host_value))
    final_headers.extend(rest)

    header_lines, capped = _render_headers(final_headers)
    if capped:
        notes.append(f"Only the first {MAX_HEADERS} request headers are shown.")

    body, clipped = _clip_body(_body_text(request.get("body")))
    if clipped:
        notes.append(f"The request body was clipped after {MAX_BODY_CHARS} characters.")

    lines = [f"{method} {target} HTTP/1.1", *header_lines]
    block = "\n".join(lines)
    if body is not None:
        block += "\n\n" + body

    fields = {
        "method": method,
        "url": _redact_url(raw_url),
        "target": target,
        "host": host_value or "",
        "request_header_count": len(header_lines),
        "request_body_clipped": clipped,
        "request_body_chars": len(body) if body is not None else 0,
    }
    return _fenced(block, "http"), fields, notes


def _response_block(response: dict) -> Tuple[str, dict, List[str]]:
    """Render the response. Returns ``(fenced block, fields, notes)``."""
    notes: List[str] = []
    status, unreadable = _status(response.get("status"))
    if unreadable:
        notes.append("The response status could not be read as a number and is not shown.")
    reason = _oneline(_to_text(response.get("reason"))[:MAX_REASON_CHARS])

    start = "HTTP/1.1"
    if status is not None:
        start += f" {status}"
    if reason:
        start += f" {reason}"

    headers = _read_headers(response.get("headers"))
    header_lines, capped = _render_headers(headers)
    if capped:
        notes.append(f"Only the first {MAX_HEADERS} response headers are shown.")

    body, clipped = _clip_body(_body_text(response.get("body")))
    if clipped:
        notes.append(f"The response body was clipped after {MAX_BODY_CHARS} characters.")

    lines = [start, *header_lines]
    block = "\n".join(lines)
    if body is not None:
        block += "\n\n" + body

    fields = {
        "status": status,
        "reason": reason,
        "response_header_count": len(header_lines),
        "response_body_clipped": clipped,
        "response_body_chars": len(body) if body is not None else 0,
    }
    return _fenced(block, "http"), fields, notes


def _markdown(request_block: str, response_block: Optional[str]) -> str:
    lines = [
        "# HTTP exchange",
        "> reproduced from the researcher's own capture, redacted; nothing was sent or run, "
        "and this is a formatter, not a conclusion",
        "",
        "## Request",
        "",
        request_block,
    ]
    if response_block is not None:
        lines += ["", "## Response", "", response_block]
    lines += ["", "## Notes", ""]
    return "\n".join(lines)


def _unique(notes: List[str]) -> tuple:
    seen: dict = {}
    for note in notes:
        seen.setdefault(note, None)
    return tuple(seen)


def exchange_render(request: Any, response: Any = None) -> ExchangeRender:
    """Render a captured request (and optional response) as a redacted HTTP exchange.

    ``request`` and ``response`` are mappings shaped like
    ``{"method", "url", "headers", "body", "status"}`` (``headers`` may be a
    mapping or a list of ``(name, value)`` / ``{"name", "value"}`` rows). All
    fields are optional and junk is tolerated; this never raises.

    Returns an :class:`ExchangeRender` whose ``markdown`` holds a fenced request
    block and, when ``response`` is given, a fenced response block, with
    credential headers and URL userinfo masked and long bodies clipped, plus the
    exchange as structured fields.
    """
    req_fields: dict
    req_block, req_fields, notes = _request_block(_read(request))

    resp_block: Optional[str] = None
    resp_fields: dict = {
        "status": None,
        "reason": "",
        "response_header_count": 0,
        "response_body_clipped": False,
        "response_body_chars": 0,
    }
    has_response = response is not None
    if has_response:
        resp_block, resp_fields, resp_notes = _response_block(_read(response))
        notes.extend(resp_notes)

    markdown = _markdown(req_block, resp_block)
    body_notes = list(notes)
    all_notes = list(notes) + list(_STATIC_NOTES)
    notes_text = "\n".join(f"- {note}" for note in all_notes)
    markdown = markdown + notes_text + "\n"

    truncated = bool(req_fields["request_body_clipped"] or resp_fields["response_body_clipped"]
                     or any("Only the first" in n for n in body_notes))

    if len(markdown) > MAX_OUTPUT_CHARS:
        truncated = True
        markdown = markdown[:MAX_OUTPUT_CHARS].rstrip() + "\n```\n\n_output cut: size cap reached_\n"

    measured = {
        "request_headers": req_fields["request_header_count"],
        "response_headers": resp_fields["response_header_count"],
        "request_body_chars": req_fields["request_body_chars"],
        "response_body_chars": resp_fields["response_body_chars"],
        "characters": len(markdown),
    }

    return ExchangeRender(
        method=req_fields["method"],
        url=req_fields["url"],
        target=req_fields["target"],
        host=req_fields["host"],
        status=resp_fields["status"],
        reason=resp_fields["reason"],
        has_response=has_response,
        request_header_count=req_fields["request_header_count"],
        response_header_count=resp_fields["response_header_count"],
        request_body_clipped=req_fields["request_body_clipped"],
        response_body_clipped=resp_fields["response_body_clipped"],
        notes=_unique(all_notes),
        truncated=truncated,
        measured=measured,
        markdown=markdown,
    )
