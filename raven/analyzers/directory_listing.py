"""Passive review of auto-generated DIRECTORY-INDEX (autoindex) pages.

Golden rule
-----------
Signals are review priorities, never verdicts. This module reads responses the
researcher has ALREADY captured against an authorized, in-scope target and
points a human at bodies whose *shape* is an auto-generated directory index — the
page a web server renders when no index file exists and directory listing is
left on. It never claims a listing is sensitive, misconfigured or exploitable,
only that the captured data leaves the question open "to be confirmed".

Scope
-----
This analyzer reads the response *body* and reports, by structure alone, that it
looks like an autoindex page. It flags four well-known shapes:

* ``directory_listing.apache-index`` — an Apache ``mod_autoindex`` page
  (a ``<title>Index of …`` or an ``<h1>Index of …`` header together with a
  parent-directory link).
* ``directory_listing.nginx-autoindex`` — an nginx ``autoindex`` page (a
  ``<pre>`` block holding a ``../`` parent link and file links trailed by the
  nginx date/size columns).
* ``directory_listing.iis-listing`` — a Microsoft IIS directory listing (the
  ``[To Parent Directory]`` marker / a dated file table).
* ``directory_listing.generic-listing`` — a bare listing of many relative
  file/dir links plus a ``../`` parent link and none of the usual page chrome
  (no forms, scripts, nav, and the like), when none of the server-specific
  shapes matched.

At most one shape is reported per response: the most specific match wins, so an
nginx page is not also counted as a generic one. This is deliberately distinct
from ``debug_endpoints.py``, which flags debug / management surfaces by their URL
*path*; here the path is not read, only the body shape decides.

What is shown as evidence
-------------------------
A short, clipped SAMPLE of a few of the listed entry names (anchor text or
``href``), never the whole listing, so a human can recognise the page at a
glance. Entry names are the researcher's OWN captured data, clipped and
credential-masked.

Limits
------
* Offline and pure: the function only transforms the data it is given; Python
  standard library (``re``, ``json``) plus the ``raven`` package only. Nothing is
  fetched, resolved, probed or run, and no path, URL or payload to try is ever
  generated — every ``evidence`` string is the researcher's OWN captured entry
  name, clipped and credential-masked.
* Detection-only (regex, no HTML parser): the markers are small, bounded,
  needle-gated patterns; a match is a place to look, not an established finding.
* Structure matching reads only the first ``MAX_SNIFF_CHARS`` of a bounded body
  and at most ``MAX_ANCHORS`` anchors, so a marker buried far down a very large
  listing can be missed.
* All input is bounded (responses, body characters via ``MAX_INPUT_CHARS``,
  anchors, header pairs); anything past a cap is dropped and recorded with a
  ``directory_listing.input-truncated`` signal, and an item that cannot be read
  as a response is recorded with ``directory_listing.input-ignored``.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any, Iterable, Mapping

from raven.analyzers.base import (
    MAX_INPUT_CHARS,
    SEVERITIES,
    Signal,
    bound,
    clip,
    redact,
    sort_signals,
)

__all__ = [
    "ANALYZER",
    "KINDS",
    "CapturedResponse",
    "MAX_RESPONSES",
    "MAX_INPUT_CHARS",
    "MAX_SNIFF_CHARS",
    "MAX_ANCHORS",
    "MAX_HEADER_PAIRS",
    "MAX_HEADER_VALUE_CHARS",
    "MAX_SAMPLE_ENTRIES",
    "MAX_SIGNALS",
    "MIN_GENERIC_ANCHORS",
    "analyze_directory_listing",
]

ANALYZER = "directory_listing"

#: Every ``directory_listing.*`` kind this analyzer can emit.
KINDS = (
    "directory_listing.apache-index",
    "directory_listing.nginx-autoindex",
    "directory_listing.iis-listing",
    "directory_listing.generic-listing",
    "directory_listing.input-truncated",
    "directory_listing.input-ignored",
)

# ------------------------------------------------------------------ input caps
MAX_RESPONSES = 2_000
MAX_SNIFF_CHARS = 65_536
MAX_ANCHORS = 500
MAX_HEADER_PAIRS = 2_000
MAX_HEADER_VALUE_CHARS = 8_192
MAX_SAMPLE_ENTRIES = 5
MAX_ENTRY_CHARS = 80
MAX_SIGNALS = 1_000
EVIDENCE_CHARS = 160
MIN_GENERIC_ANCHORS = 6

_DIGITS = frozenset("0123456789")
_RANK = list(SEVERITIES)   # ("info", "low", "medium", "high")

# Status codes that lower, rather than keep, the review priority.
_LOWER_STATUS = frozenset({401, 403, 404})

# --------------------------------------------------------------- references
_WSTG_PLATFORM = (
    "https://owasp.org/www-project-web-security-testing-guide/latest/"
    "4-Web_Application_Security_Testing/02-Configuration_and_Deployment_"
    "Management_Testing/02-Test_Application_Platform_Configuration"
)
_CWE_548 = "https://cwe.mitre.org/data/definitions/548.html"   # dir listing exposure
_CWE_200 = "https://cwe.mitre.org/data/definitions/200.html"   # information exposure

_REFS = (_WSTG_PLATFORM, _CWE_548, _CWE_200)


# --------------------------------------------------------------- ladder helpers

def _clamp_conf(value: float) -> float:
    return max(0.0, min(1.0, round(float(value), 3)))


def _status_adjust(base_severity: str, status: int | None) -> tuple[str, float]:
    """Return ``(severity, confidence delta)`` from the response status.

    A ``401`` / ``403`` / ``404`` lowers the review priority to ``info`` (the
    listing was not actually served), while still noting the body shape. A
    ``200`` (the listing was returned) keeps the base priority and nudges
    confidence up; any other status leaves both unchanged.
    """
    if status in _LOWER_STATUS:
        return "info", -0.1
    if status == 200:
        return base_severity, 0.1
    return base_severity, 0.0


# --------------------------------------------------------------- credential masking

_SECRET_PARAM_RE = re.compile(
    r"(?i)\b((?:access[_-]?token|refresh[_-]?token|api[_-]?key|apikey|auth|key|password|passwd|"
    r"pwd|secret|sig|signature|token|session|sid|bearer|client[_-]?secret)\s{0,2}[=:]\s{0,2})"
    r"([^\s&;,\"'<>)]+)"
)
_USERINFO_RE = re.compile(r"(://)([^/@\s]+)@")


def _mask(value: Any, limit: int = MAX_HEADER_VALUE_CHARS) -> str:
    text = bound(value, limit)
    text = _USERINFO_RE.sub(lambda mo: mo.group(1) + redact(mo.group(2), keep=0) + "@", text)
    return _SECRET_PARAM_RE.sub(lambda mo: mo.group(1) + redact(mo.group(2)), text)


def _show(value: Any, limit: int = EVIDENCE_CHARS) -> str:
    return clip(_mask(value), limit)


# --------------------------------------------------------------- detection patterns

# An anchor: href + its (bounded) link text. DOTALL is intentionally NOT used so
# a single match cannot run across the whole body.
_ANCHOR_RE = re.compile(
    r'<a\b[^>]*?\bhref\s*=\s*["\']([^"\'>\s]{0,400})["\'][^>]*>(.{0,200}?)</a>',
    re.IGNORECASE,
)

# A link that points back up to the parent directory.
_PARENT_HREF_RE = re.compile(r'^\.\.(?:/|%2f)?$', re.IGNORECASE)
# Schemes / targets that are NOT a relative file/dir entry.
_ABS_OR_SPECIAL_RE = re.compile(
    r'^(?:[a-z][a-z0-9+.\-]*:|//|#|\?)', re.IGNORECASE)

# Apache mod_autoindex header markers.
_APACHE_TITLE_RE = re.compile(r"<title>\s*Index of\s", re.IGNORECASE)
_APACHE_H1_RE = re.compile(r"<h1>\s*Index of\s", re.IGNORECASE)
_PARENT_MARK_RE = re.compile(
    r'href\s*=\s*["\']?\.\.(?:/|%2f)?["\']?|Parent Directory', re.IGNORECASE)

# nginx autoindex: a <pre> block carrying the parent link and date/size columns.
_PRE_BLOCK_RE = re.compile(r"<pre\b[^>]*>(.{0,60000}?)</pre>", re.IGNORECASE | re.DOTALL)
_NGINX_PARENT_RE = re.compile(r'<a\s+href\s*=\s*["\']\.\./?["\']', re.IGNORECASE)
# e.g. "</a>    07-Jan-2021 13:30   1234"  (or "-" for a directory).
_NGINX_ROW_RE = re.compile(
    r"</a>\s+\d{2}-[A-Za-z]{3}-\d{4}\s+\d{2}:\d{2}\s+(?:\d{1,20}|-)")

# IIS directory listing marker.
_IIS_PARENT_RE = re.compile(r"\[\s*To Parent Directory\s*\]", re.IGNORECASE)
# IIS dated row, e.g. "Monday, January 01, 2021 12:00 PM   1234 file.txt".
_IIS_ROW_RE = re.compile(
    r"\d{1,2}/\d{1,2}/\d{2,4}\s+\d{1,2}:\d{2}\s*(?:AM|PM)", re.IGNORECASE)

# Markers of ordinary application chrome (NOT a bare autoindex page).
_CHROME_NEEDLES = (
    "<form", "<script", "<nav", "<header", "<footer", "<button",
    "<input", "<select", "<textarea", "<iframe", "<svg", "onclick=",
    "stylesheet", "<main", "<article", "<section",
)


# --------------------------------------------------------------- input model

@dataclass(frozen=True)
class CapturedResponse:
    """One captured HTTP response, as the researcher already recorded it.

    ``url`` labels the signal. ``status`` lowers the review priority of a
    denied / missing (``401`` / ``403`` / ``404``) response. ``headers`` is a
    mapping or an iterable of ``(name, value)`` pairs; it is read only to note a
    declared content type. ``body`` is the captured response body as text, bytes,
    or already-parsed JSON (mapping / list). All fields are optional so a partial
    capture can still be analysed. Nothing here is sent anywhere.
    """

    url: str = ""
    status: Any = None
    headers: Any = ()
    body: Any = None


# --------------------------------------------------------------- normalisation

def _coerce_status(status: Any) -> int | None:
    if isinstance(status, bool):
        return None
    if isinstance(status, int):
        return status
    if isinstance(status, float) and status.is_integer():
        return int(status)
    if isinstance(status, (str, bytes, bytearray)):
        text = bound(status, 16).strip()
        if text and all(c in _DIGITS for c in text):
            return int(text)
    return None


def _content_type(headers: Any) -> str:
    """Declared media type (lower-case) from a bounded header read, or ''."""
    if isinstance(headers, Mapping):
        pairs: Iterable = headers.items()
    elif headers is None or isinstance(headers, (str, bytes, bytearray, int, float, bool)):
        return ""
    else:
        try:
            pairs = iter(headers)
        except TypeError:
            return ""
    for count, entry in enumerate(pairs):
        if count >= MAX_HEADER_PAIRS:
            break
        if isinstance(entry, (str, bytes, bytearray)):
            continue
        try:
            name, value = entry
        except (TypeError, ValueError):
            continue
        if isinstance(name, (bytes, bytearray)):
            key = bytes(name[:128]).decode("latin-1").strip().lower()
        elif isinstance(name, str):
            key = name.strip().lower()
        else:
            continue
        if key == "content-type":
            if isinstance(value, (list, tuple)):
                value = value[0] if value else ""
            return bound(value, 256).partition(";")[0].strip().lower()
    return ""


def _body_text(body: Any) -> tuple[str, bool]:
    """Return ``(sniffable text bounded to MAX_INPUT_CHARS, truncated)``."""
    if body is None:
        return "", False
    if isinstance(body, (Mapping, list, tuple)):
        try:
            text = json.dumps(body, ensure_ascii=False, default=str)
        except (TypeError, ValueError, RecursionError):
            try:
                text = str(body)
            except Exception:
                return "", False
        truncated = len(text) > MAX_INPUT_CHARS
        return text[:MAX_INPUT_CHARS], truncated
    if isinstance(body, (bytes, bytearray)):
        truncated = len(body) > MAX_INPUT_CHARS
        return bytes(body[:MAX_INPUT_CHARS]).decode("utf-8", "replace"), truncated
    if isinstance(body, bool) or not isinstance(body, (str, int, float)):
        return "", False
    text = str(body)
    truncated = len(text) > MAX_INPUT_CHARS
    return text[:MAX_INPUT_CHARS], truncated


# --------------------------------------------------------------- anchor scan

def _is_parent(href: str, text: str) -> bool:
    if _PARENT_HREF_RE.match(href.strip()):
        return True
    low = text.strip().lower()
    return low in ("..", "../", "parent directory", "[to parent directory]")


def _is_relative_entry(href: str) -> bool:
    h = href.strip()
    if not h:
        return False
    if _ABS_OR_SPECIAL_RE.match(h):
        return False
    return not _PARENT_HREF_RE.match(h)


def _entry_text(href: str, text: str) -> str:
    """Prefer the anchor's visible text as the entry name, else the href."""
    label = " ".join(text.split()).strip()
    # Strip any residual tags from the link text (regex-only, bounded).
    if "<" in label:
        label = re.sub(r"<[^>]{0,120}>", "", label).strip()
    if label:
        return label
    return href.strip()


def _scan_anchors(head: str) -> tuple[list[str], bool, int, bool]:
    """Return ``(sample entry names, has_parent_link, relative_entry_count, truncated)``."""
    sample: list[str] = []
    has_parent = False
    relative = 0
    truncated = False
    for count, match in enumerate(_ANCHOR_RE.finditer(head)):
        if count >= MAX_ANCHORS:
            truncated = True
            break
        href, text = match.group(1), match.group(2)
        if _is_parent(href, text):
            has_parent = True
            continue
        if _is_relative_entry(href):
            relative += 1
            if len(sample) < MAX_SAMPLE_ENTRIES:
                name = _entry_text(href, text)
                if name:
                    sample.append(_show(name, MAX_ENTRY_CHARS))
    return sample, has_parent, relative, truncated


def _has_chrome(low_head: str) -> bool:
    return any(n in low_head for n in _CHROME_NEEDLES)


# --------------------------------------------------------------- shape detection

@dataclass(frozen=True)
class _Shape:
    kind: str           # the directory_listing.* suffix
    severity: str
    description: str


def _detect_shape(head: str, low: str, has_parent: bool, relative: int) -> _Shape | None:
    """Pick the most specific autoindex shape, or ``None``.

    Order: IIS, nginx, Apache, then the generic fallback — so a server-specific
    page is never also counted as a generic listing.
    """
    # ---- IIS directory listing ----
    if "to parent directory" in low and _IIS_PARENT_RE.search(head):
        return _Shape("iis-listing", "medium",
                      "a Microsoft IIS directory listing")

    # ---- nginx autoindex ----
    if "<pre" in low and "../" in head:
        block = _PRE_BLOCK_RE.search(head)
        region = block.group(1) if block else ""
        if region and _NGINX_PARENT_RE.search(region) and _NGINX_ROW_RE.search(region):
            return _Shape("nginx-autoindex", "medium",
                          "an nginx autoindex directory listing")

    # ---- Apache mod_autoindex ----
    if "index of" in low:
        if _APACHE_TITLE_RE.search(head):
            return _Shape("apache-index", "medium",
                          "an Apache 'Index of' directory listing")
        if _APACHE_H1_RE.search(head) and _PARENT_MARK_RE.search(head):
            return _Shape("apache-index", "medium",
                          "an Apache 'Index of' directory listing")

    # ---- generic bare listing (fallback) ----
    if has_parent and relative >= MIN_GENERIC_ANCHORS and not _has_chrome(low):
        return _Shape("generic-listing", "low",
                      "a bare directory listing of relative file/dir links")

    return None


# --------------------------------------------------------------- signal build

_NOTE = (
    "Review priority only. Confirm by hand whether directory listing is actually "
    "on for this path and what it discloses before treating it as a finding; the "
    "entry names shown are your own captured data, not a conclusion."
)
_NEXT = (
    "Open this captured response by hand and read what the listing exposes; check "
    "whether an index file or server config should suppress it and whether any "
    "listed name points at a backup, source or config file."
)


def _loc(url_show: str, index: int, suffix: str) -> str:
    base = url_show or f"response[{index}]"
    return clip(f"{base} [{suffix}]", 300)


def _sig(shape: _Shape, *, confidence: float, severity: str, location: str,
         evidence: str, detail: dict) -> Signal:
    return Signal(
        analyzer=ANALYZER, kind=f"{ANALYZER}.{shape.kind}",
        title=clip(
            f"Review candidate: response body has the shape of {shape.description} "
            "(to be confirmed)", 200),
        severity=severity, confidence=_clamp_conf(confidence),
        evidence=evidence, location=location, detail=detail, references=_REFS,
    )


def _analyze_one(resp: CapturedResponse, index: int) -> tuple[list[Signal], bool]:
    status = _coerce_status(resp.status)
    ctype = _content_type(resp.headers)
    body_text, body_trunc = _body_text(resp.body)
    head = body_text[:MAX_SNIFF_CHARS]
    low = head.lower()
    url_text = resp.url if isinstance(resp.url, (str, bytes, bytearray)) else ""
    url_show = _show(url_text, 200) if url_text else ""

    if not head or "<" not in head:
        return [], body_trunc

    sample, has_parent, relative, anchors_trunc = _scan_anchors(head)
    shape = _detect_shape(head, low, has_parent, relative)
    if shape is None:
        return [], (body_trunc or anchors_trunc)

    severity, dconf = _status_adjust(shape.severity, status)
    evidence = ("; ".join(sample) if sample else "(listing; no entry names extracted)")
    detail = {
        "url": url_show,
        "status": status,
        "server_shape": shape.kind,
        "surface": shape.description,
        "content_type": ctype or "(none)",
        "sample_entries": list(sample),
        "entry_count_seen": relative,
        "has_parent_link": has_parent,
        "note": _NOTE,
        "next_steps": [_NEXT],
    }
    sig = _sig(
        shape, confidence=0.7 + dconf, severity=severity,
        location=_loc(url_show, index, f"body:{shape.kind}"),
        evidence=_show(evidence, EVIDENCE_CHARS), detail=detail,
    )
    return [sig], (body_trunc or anchors_trunc)


# --------------------------------------------------------------- entry point

def _as_items(responses: Any) -> tuple[list[Any], bool]:
    if responses is None:
        return [], False
    if isinstance(responses, (CapturedResponse, Mapping, str, bytes, bytearray)):
        return [responses], False
    try:
        iterator = iter(responses)
    except TypeError:
        return [responses], False
    items: list[Any] = []
    truncated = False
    for count, item in enumerate(iterator):
        if count >= MAX_RESPONSES:
            truncated = True
            break
        items.append(item)
    return items, truncated


def _coerce(item: Any) -> CapturedResponse | None:
    if isinstance(item, CapturedResponse):
        return item
    if isinstance(item, (str, bytes, bytearray)):
        # A bare string / bytes is treated as a captured body.
        return CapturedResponse(body=item)
    if isinstance(item, Mapping):
        low: dict[str, Any] = {}
        for key, value in item.items():
            name = key.lower() if isinstance(key, str) else key
            if name in ("url", "status", "headers", "body"):
                low[name] = value
        if low:
            return CapturedResponse(**low)
        # A mapping with none of the known keys: a parsed JSON body.
        return CapturedResponse(body=item)
    return None


def analyze_directory_listing(responses: Any) -> list[Signal]:
    """Flag auto-generated directory-index (autoindex) pages in captured responses.

    ``responses`` is a :class:`CapturedResponse`, a mapping (a response spec, or a
    parsed JSON body), a captured body string / bytes, or an iterable of those.
    Accepts one object or a list. Malformed items are skipped and recorded with a
    ``directory_listing.input-ignored`` signal; the function never raises on bad
    input. At most one shape is reported per response (the most specific match).
    Returns a deterministic, review-priority-sorted list of :class:`Signal`.
    Evidence is a clipped SAMPLE of the researcher's own captured entry names,
    credential-masked — no path, URL or payload to try is produced.
    """
    items, truncated = _as_items(responses)
    signals: list[Signal] = []
    ignored = 0
    capped = False
    for index, item in enumerate(items):
        resp = _coerce(item)
        if resp is None:
            ignored += 1
            continue
        try:
            produced, item_truncated = _analyze_one(resp, index)
        except Exception:
            ignored += 1
            continue
        truncated = truncated or item_truncated
        for signal in produced:
            if len(signals) >= MAX_SIGNALS:
                capped = True
                break
            signals.append(signal)
        if capped:
            break

    if ignored:
        signals.append(Signal(
            analyzer=ANALYZER, kind="directory_listing.input-ignored",
            title="Some supplied items could not be read as responses and were skipped",
            severity="info", confidence=1.0, location="input",
            detail={"ignored_items": ignored},
            references=(_WSTG_PLATFORM,),
        ))
    if truncated or capped:
        reasons = []
        if capped:
            reasons.append(f"the signal cap of {MAX_SIGNALS} was reached")
        if truncated:
            reasons.append("some input was dropped because an analysis bound was reached")
        signals.append(Signal(
            analyzer=ANALYZER, kind="directory_listing.input-truncated",
            title="Directory-listing review is incomplete: a cap was reached",
            severity="info", confidence=0.9, location="input",
            evidence="; ".join(reasons),
            detail={
                "max_responses": MAX_RESPONSES,
                "max_input_chars": MAX_INPUT_CHARS,
                "max_sniff_chars": MAX_SNIFF_CHARS,
                "max_anchors": MAX_ANCHORS,
                "signal_cap_reached": capped,
            },
            references=(_WSTG_PLATFORM,),
        ))

    # Stable pre-sort so output is order-independent, then by review priority.
    signals.sort(key=lambda s: (s.kind, s.location, s.evidence))
    return sort_signals(signals)
