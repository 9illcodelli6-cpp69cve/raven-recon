"""Offline importer for a raw RFC 822 / ``.eml`` email message.

A researcher investigating a phishing or email-header case already has the raw
message. This module turns one such message into review material: the links the
message wants a reader to click become :class:`ImportedRequest` templates, and
the envelope headers that matter for a spoofing review are summarised as neutral
notes. Header notes and imported links here are review priorities for a human,
never verdicts: everything comes from the researcher's own captured message and
nothing about it is confirmed.

What it does:

* ``import_eml`` parses the message with the standard library ``email`` module
  and walks its ``text/plain`` and ``text/html`` parts. Every distinct
  ``http``/``https`` URL in a body becomes one ``GET`` :class:`ImportedRequest`
  the researcher can review. An ``<img>`` source is tagged ``image`` (and
  ``tracking-pixel`` when it is sized one pixel or less); an anchor, bare text
  URL or other link is tagged ``link``. Duplicates are merged.
* A HEADER SUMMARY is carried in ``meta['headers']`` and echoed as neutral
  review notes in ``warnings``: From, Reply-To (and whether the Reply-To domain
  differs from the From domain, a spoofing-review hint), To, a clipped Subject,
  the ``Received`` hop count, and any ``spf`` / ``dkim`` / ``dmarc`` results
  read from an ``Authentication-Results`` header. These are observations, not a
  judgement.

Limits, by design:

* OFFLINE and PURE. Nothing is fetched, no reference is followed and nothing is
  run. The ``email`` module parses the supplied text only; no part of it
  resolves or reads anything external. HTML is read with the standard library
  ``html.parser`` and ``re`` string scanners.
* The message is untrusted. Total size, the number of parts, the number of
  URLs, body length per part and URL length are capped; anything past a cap is
  dropped and recorded in ``warnings`` and ``meta['truncated']``.
* URLs are kept verbatim as the researcher captured them; no crafted string is
  ever invented. The shared :class:`ImportedRequest` redaction masks credential
  headers (there are none on a GET template) for display and export.
* A message that is not an email parses to a single empty body; it yields no
  requests and a header summary of what little could be read, never an error.
"""
from __future__ import annotations

import re
from email import message_from_string
from email.header import decode_header, make_header
from email.parser import Parser
from email.utils import parseaddr
from html.parser import HTMLParser
from typing import Any, Optional
from urllib.parse import urlsplit

from .base import (
    MAX_IMPORT_BYTES,
    MAX_ITEMS,
    ImportResult,
    ImportedRequest,
    in_scope,
)

__all__ = [
    "SOURCE",
    "MAX_EML_CHARS",
    "MAX_URLS",
    "MAX_PARTS",
    "MAX_BODY_CHARS",
    "MAX_URL_CHARS",
    "import_eml",
]

SOURCE = "eml"

MAX_EML_CHARS = min(2_000_000, MAX_IMPORT_BYTES)   # whole message
MAX_URLS = min(2_000, MAX_ITEMS)                   # requests produced
MAX_PARTS = 1_000                                  # MIME parts walked
MAX_BODY_CHARS = 1_000_000                         # chars scanned per part
MAX_URL_CHARS = 8_192
MAX_SUBJECT_CHARS = 500
MAX_HEADER_CHARS = 998
MAX_RECEIVED = 100
MAX_SCAN_LINKS = MAX_URLS * 8                      # raw candidates kept per part

# A URL run: scheme through the first delimiter. One greedy class keeps scanning
# linear on hostile text; trailing punctuation is trimmed afterwards.
_URL_RE = re.compile(r"https?://[^\s<>\"'()\[\]{}\\|^`]{1,2048}", re.IGNORECASE)
_TRIM = ".,;:!?\u00a0"
_URLINFO_RE = re.compile(r"//[^/@\s]*@")
_TEXT_TYPES = ("text/plain", "text/html")
_AUTH_MECHANISMS = ("spf", "dkim", "dmarc")
_AUTH_RE = {m: re.compile(r"(?:^|[\s;])" + m + r"=([A-Za-z]{1,20})", re.IGNORECASE)
            for m in _AUTH_MECHANISMS}


# --------------------------------------------------------------------------- #
# Small text helpers (local, so the module stays stdlib + importers.base only)
# --------------------------------------------------------------------------- #

def _clip(value: Any, limit: int) -> str:
    """Printable, single-line, length-bounded text."""
    text = str(value)[: max(limit * 4, 1024)]
    text = "".join(c if c.isprintable() else " " for c in text)
    text = " ".join(text.split())
    return text if len(text) <= limit else text[: max(limit - 1, 0)] + "\u2026"


def _bound(text: Any, limit: int) -> str:
    """``text`` as ``str`` cut to ``limit`` characters (bytes decoded leniently)."""
    if isinstance(text, (bytes, bytearray)):
        return bytes(text[:limit]).decode("utf-8", "replace")
    return str(text)[:limit]


def _decode_header(value: Any) -> str:
    """One header value with RFC 2047 encoded-words decoded, as plain text."""
    if value is None:
        return ""
    raw = str(value)
    try:
        decoded = str(make_header(decode_header(raw)))
    except Exception:
        decoded = raw
    return _clip(decoded, MAX_HEADER_CHARS)


def _domain_of(address_header: str) -> str:
    """The lower-case domain of the first address in a header, or ''."""
    _, addr = parseaddr(address_header or "")
    if "@" not in addr:
        return ""
    domain = addr.rsplit("@", 1)[1].strip().strip(".").lower()
    return _clip(domain, 253) if domain else ""


# --------------------------------------------------------------------------- #
# URL extraction
# --------------------------------------------------------------------------- #

def _clean_url(raw: Any) -> Optional[str]:
    """A bounded, validated http(s) URL with any userinfo stripped, or None.

    The string is only parsed, never fetched. ``user:secret@host`` userinfo is
    removed so a credential embedded in a captured link never reaches output.
    """
    if not isinstance(raw, str):
        return None
    url = raw.strip().strip("'\"").rstrip(_TRIM).strip("'\"")
    if len(url) > MAX_URL_CHARS or url[:4].lower() != "http":
        return None
    if any(c.isspace() or c < " " or c == "\x7f" for c in url):
        return None
    try:
        split = urlsplit(url)
        _ = split.port            # validates the port (ValueError when malformed)
    except ValueError:
        return None
    if split.scheme.lower() not in ("http", "https") or not split.hostname:
        return None
    return _URLINFO_RE.sub("//", url, count=1)


class _LinkExtractor(HTMLParser):
    """Collect (raw-url, kind) pairs from HTML without evaluating anything."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.found: list[tuple[str, str]] = []

    def _add(self, raw: Any, kind: str) -> None:
        if isinstance(raw, str) and raw and len(self.found) < MAX_SCAN_LINKS:
            self.found.append((raw, kind))

    def handle_starttag(self, tag: str, attrs: list) -> None:
        a = {name.lower(): (value or "") for name, value in attrs}
        if tag in ("a", "area"):
            self._add(a.get("href"), "link")
        elif tag == "img":
            self._add(a.get("src"), "tracking-pixel" if _is_pixel(a) else "image")
        elif tag in ("link", "iframe", "frame", "source"):
            self._add(a.get("href") or a.get("src"), "link")

    def error(self, message: str) -> None:  # pragma: no cover - never raised in 3.13
        return


def _is_pixel(attrs: dict) -> bool:
    """True when an image declares a dimension of one pixel or less."""
    for key in ("width", "height"):
        value = str(attrs.get(key, "")).strip().lower()
        if value.endswith("px"):
            value = value[:-2].strip()
        if value in ("0", "1", "0.0", "1.0"):
            return True
    return False


def _urls_from_part(content_type: str, body: str) -> list[tuple[str, str]]:
    """Ordered (url, kind) pairs from one text body."""
    pairs: list[tuple[str, str]] = []
    if content_type == "text/html":
        parser = _LinkExtractor()
        try:
            parser.feed(body)
            parser.close()
        except Exception:
            pass
        pairs.extend(parser.found)
    # A plain-text body, or bare URLs sitting in HTML text, are links by default.
    for match in _URL_RE.finditer(body):
        pairs.append((match.group(0), "link"))
        if len(pairs) >= MAX_SCAN_LINKS:
            break
    return pairs


# --------------------------------------------------------------------------- #
# Header summary
# --------------------------------------------------------------------------- #

def _auth_results(message: Any) -> dict:
    """``{mechanism: result}`` read from Authentication-Results headers."""
    out: dict = {}
    try:
        headers = message.get_all("Authentication-Results") or []
    except Exception:
        headers = []
    joined = " ".join(str(h) for h in headers[:20])[:MAX_HEADER_CHARS * 4]
    for mechanism in _AUTH_MECHANISMS:
        match = _AUTH_RE[mechanism].search(joined)
        if match:
            out[mechanism] = match.group(1).lower()
    return out


def _header_summary(message: Any) -> dict:
    """Neutral envelope-header notes for a spoofing / header review."""
    from_hdr = _decode_header(message.get("From"))
    reply_hdr = _decode_header(message.get("Reply-To"))
    from_domain = _domain_of(message.get("From", ""))
    reply_domain = _domain_of(message.get("Reply-To", "")) if message.get("Reply-To") else ""
    try:
        received = len(message.get_all("Received") or [])
    except Exception:
        received = 0
    summary: dict = {
        "from": from_hdr,
        "from_domain": from_domain,
        "reply_to": reply_hdr,
        "reply_to_domain": reply_domain,
        "to": _decode_header(message.get("To")),
        "subject": _clip(_decode_header(message.get("Subject")), MAX_SUBJECT_CHARS),
        "received_hops": min(received, MAX_RECEIVED),
        "authentication_results": _auth_results(message),
    }
    if reply_domain and from_domain:
        summary["reply_to_differs"] = reply_domain != from_domain
    else:
        summary["reply_to_differs"] = None
    return summary


def _summary_notes(summary: dict) -> list:
    """One-line neutral review notes derived from the header summary."""
    notes: list = []
    if summary.get("reply_to_differs") is True:
        notes.append(
            "review note: Reply-To domain "
            f"({_clip(summary['reply_to_domain'], 253)}) differs from From domain "
            f"({_clip(summary['from_domain'], 253)}); confirm by hand"
        )
    auth = summary.get("authentication_results") or {}
    if auth:
        reported = ", ".join(f"{m}={auth[m]}" for m in _AUTH_MECHANISMS if m in auth)
        notes.append(f"review note: Authentication-Results reported {reported}")
    if not summary.get("from"):
        notes.append("review note: message has no From header")
    return notes


# --------------------------------------------------------------------------- #
# Public API
# --------------------------------------------------------------------------- #

def import_eml(text: Any, *, scope: Any = None) -> ImportResult:
    """Import reviewable links and a header summary from a raw email message.

    ``text`` is the raw RFC 822 / ``.eml`` message (``str`` or ``bytes``); it is
    never treated as a path, never fetched and never run. Every distinct
    ``http``/``https`` URL found in the ``text/plain`` and ``text/html`` parts
    becomes one ``GET`` :class:`ImportedRequest` tagged ``link``, ``image`` or
    ``tracking-pixel``. ``meta['headers']`` carries the envelope summary (From,
    Reply-To, whether their domains differ, To, Subject, the ``Received`` hop
    count and any ``spf`` / ``dkim`` / ``dmarc`` results) and ``warnings``
    echoes the neutral review notes.

    With a ``scope`` (:class:`raven.scope.Scope`), a URL it does not allow is
    listed in ``skipped`` instead of imported. Returns an
    :class:`ImportResult`; it does not raise on malformed input.
    """
    result = ImportResult(source=SOURCE)
    result.meta["format"] = SOURCE
    result.meta["truncated"] = False

    raw = _bound(text, MAX_EML_CHARS)
    if isinstance(text, (str, bytes, bytearray)) and len(text) > len(raw):
        result.meta["truncated"] = True
        result.warnings.append(
            f"input truncated to {MAX_EML_CHARS} characters; trailing content not parsed"
        )

    try:
        message = Parser().parsestr(raw)
    except Exception:
        try:
            message = message_from_string(raw)
        except Exception:
            message = None

    if message is None:
        result.warnings.append("message could not be parsed as an email")
        result.meta.update({"headers": {}, "urls_found": 0, "imported": 0, "parts_scanned": 0})
        return result

    summary = _header_summary(message)
    notes = _summary_notes(summary)

    pairs: list[tuple[str, str]] = []
    parts_scanned = 0
    try:
        parts = list(message.walk())
    except Exception:
        parts = [message]
    for part in parts:
        if parts_scanned >= MAX_PARTS:
            result.meta["truncated"] = True
            notes.append(f"more than {MAX_PARTS} parts; the rest were not scanned")
            break
        try:
            content_type = (part.get_content_type() or "").lower()
        except Exception:
            content_type = ""
        if content_type not in _TEXT_TYPES:
            continue
        try:
            payload = part.get_payload(decode=True)
        except Exception:
            payload = None
        if payload is None:
            inner = part.get_payload()
            payload = inner if isinstance(inner, str) else ""
        if isinstance(payload, (bytes, bytearray)):
            charset = part.get_content_charset() or "utf-8"
            try:
                body = bytes(payload).decode(charset, "replace")
            except (LookupError, ValueError):
                body = bytes(payload).decode("utf-8", "replace")
        else:
            body = str(payload)
        parts_scanned += 1
        body = body[:MAX_BODY_CHARS]
        pairs.extend(_urls_from_part(content_type, body))

    # De-duplicate by URL, keeping the first tag seen (image/tracking-pixel win
    # over a later bare-text match of the same address).
    seen: dict[str, str] = {}
    out_of_scope = 0
    capped = False
    for raw_url, kind in pairs:
        url = _clean_url(raw_url)
        if url is None or url in seen:
            continue
        if not in_scope(url, scope):
            seen[url] = ""           # remember so it is not re-skipped
            result.skip(_clip(url, 200), "out of scope")
            out_of_scope += 1
            continue
        if len(result.requests) >= MAX_URLS:
            capped = True
            break
        seen[url] = kind
        result.requests.append(ImportedRequest(
            method="GET",
            url=url,
            headers={},
            body=None,
            name=_clip(f"GET {url.split('?', 1)[0]}", 200),
            source=SOURCE,
            tags=(kind,),
        ))

    if capped:
        result.meta["truncated"] = True
        notes.append(f"more than {MAX_URLS} URLs; the rest were not imported")

    result.warnings.extend(notes)
    result.meta.update({
        "headers": summary,
        "parts_scanned": parts_scanned,
        "urls_found": len(seen),
        "out_of_scope": out_of_scope,
        "imported": len(result.requests),
    })
    return result
