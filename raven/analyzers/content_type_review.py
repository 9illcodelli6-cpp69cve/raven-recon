"""MIME / content-type handling review for a captured HTTP response.

Golden rule
-----------
Signals are review priorities, never verdicts. This module reads how a response
labels and serves its body and points a human at the content-type decisions
worth a closer look; it never claims a response is sniffable, mislabelled or
exploitable, only that the captured data leaves the question open "to be
confirmed".

Scope
-----
This module looks *narrowly* at MIME / content-type handling and deliberately
does NOT repeat the general security-header review in ``security_headers.py``
(``security_headers`` owns the blanket "X-Content-Type-Options is missing"
check, the full hardening-header set, HSTS, framing, CSP presence, and so on).
Here the three headers read are tied to how the *body* is typed and served:

* ``Content-Type`` (its media type, its ``charset`` parameter),
* ``X-Content-Type-Options`` (only its first token, which is what Fetch reads),
* ``Content-Disposition`` (inline vs attachment, for served user content),

compared against a lightweight sniff of the researcher's own captured body.

What is reported
----------------
* ``content_type_review.nosniff-missing`` — a response that serves active or
  user-influenced content (script, style, markup, JSON, a download, …) does not
  carry ``X-Content-Type-Options: nosniff`` as its first token.
* ``content_type_review.type-mismatch`` — the declared ``Content-Type`` disagrees
  with the body's apparent type by a lightweight sniff (for example an HTML body
  served as ``text/plain`` or ``application/json``, or JSON served as
  ``text/html``).
* ``content_type_review.inline-user-content`` — a downloadable / user-content
  response is served with ``Content-Disposition: inline`` (or none) while its
  body sniffs as HTML or SVG (a stored-XSS-via-upload place to review first).
* ``content_type_review.missing-charset`` — a ``text/html`` response declares no
  ``charset`` parameter.

Limits
------
* Offline and pure: the function only transforms the data it is given; stdlib
  plus the ``raven`` package only. Nothing is fetched, resolved or run.
* Detection-only: every ``evidence`` string is the researcher's OWN captured
  header value or body excerpt, clipped and credential-masked. No payload,
  mislabelled example or attack string is ever generated.
* The body "sniff" is a small structural heuristic (leading markup / JSON shape),
  not a full MIME detector and not the browser's sniffing algorithm. It only
  raises a review priority; a human confirms the real type.
* The status code, when supplied, lowers the priority of the header-posture
  signals on redirects and error pages.
* All input is bounded (responses, header pairs, header-value bytes, body bytes);
  anything past a cap is dropped and recorded with a
  ``content_type_review.input-truncated`` signal.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any, Iterable, Mapping

from raven.analyzers.base import Signal, bound, clip, redact, sort_signals

__all__ = [
    "ANALYZER",
    "KINDS",
    "CapturedResponse",
    "analyze_content_type_review",
]

ANALYZER = "content_type_review"

#: Every ``content_type_review.*`` kind this analyzer can emit.
KINDS = (
    "content_type_review.nosniff-missing",
    "content_type_review.type-mismatch",
    "content_type_review.inline-user-content",
    "content_type_review.missing-charset",
    "content_type_review.input-truncated",
    "content_type_review.input-ignored",
)

# Input bounds. Captured data is target-controlled, so all work is capped.
MAX_RESPONSES = 2000
MAX_HEADER_PAIRS = 20_000
MAX_HEADER_VALUE_CHARS = 8_192
MAX_VALUES_PER_HEADER = 20
MAX_LIST_ITEMS = 32
MAX_BODY_CHARS = 1_000_000
MAX_SNIFF_CHARS = 8_192
MAX_JSON_SNIFF = 131_072
MAX_URL_CHARS = 4096
EVIDENCE_CHARS = 160

_MDN = "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/"
_MDN_XCTO = _MDN + "X-Content-Type-Options"
_MDN_CT = _MDN + "Content-Type"
_MDN_CD = _MDN + "Content-Disposition"
_OWASP_HEADERS = "https://owasp.org/www-project-secure-headers/"
_OWASP_UPLOAD = (
    "https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html"
)
_RFC_CHARSET = "https://datatracker.ietf.org/doc/html/rfc6266"

_TRACKED = frozenset({"content-type", "x-content-type-options", "content-disposition"})
_DIGITS = frozenset("0123456789")

# Declared media -> coarse category used for comparison and relevance.
_HTML_TYPES = frozenset({"text/html", "application/xhtml+xml"})
_JSON_TYPES = frozenset({"application/json", "text/json"})
_XML_TYPES = frozenset({"text/xml", "application/xml"})
_JS_TYPES = frozenset({
    "application/javascript", "text/javascript", "application/x-javascript",
    "application/ecmascript", "text/ecmascript",
})

# Declared categories for which a missing nosniff token is a MIME-review priority.
_SNIFF_RELEVANT = frozenset({
    "html", "svg", "json", "xml", "plain", "javascript", "css", "octet",
})

# For each sniffed body type, the declared categories that disagree with it.
_MISMATCH: dict[str, frozenset] = {
    "html": frozenset({"json", "plain", "xml", "css", "javascript"}),
    "svg": frozenset({"json", "plain"}),
    "json": frozenset({"html", "xml"}),
    "xml": frozenset({"json"}),
}

# Early markup markers (lower-case) that mark a body as HTML.
_HTML_MARKERS = (
    "<!doctype html", "<html", "<head", "<body", "<script", "<div", "<span",
    "<table", "<title", "<meta", "<link", "<!--", "<p>", "<p ", "<a ",
    "<form", "<img", "<ul", "<ol", "<h1", "<h2", "<iframe",
)

# Credential masking: captured values are the researcher's own, but a
# Content-Disposition filename or a body excerpt could carry a token, so mask.
_SECRET_PARAM_RE = re.compile(
    r"(?i)\b((?:access[_-]?token|api[_-]?key|apikey|auth|key|password|passwd|pwd|secret|"
    r"sig|signature|token|session|sid|bearer)\s{0,2}[=:]\s{0,2})([^\s&;,\"'<>)]+)"
)
_USERINFO_RE = re.compile(r"(://)([^/@\s]+)@")


# --------------------------------------------------------------------------- input model

@dataclass(frozen=True)
class CapturedResponse:
    """One captured HTTP response, as the researcher already recorded it.

    ``url`` labels the signal; ``status`` lowers the priority of header-posture
    signals on redirects and error pages. ``headers`` is a mapping or an iterable
    of ``(name, value)`` pairs (names case-insensitive, a repeated header may be
    a list/tuple value). ``body`` is the captured response body as text, bytes,
    or already-parsed JSON (mapping / list). All fields are optional so a partial
    capture can still be analysed. Nothing here is sent anywhere.
    """

    url: str = ""
    status: Any = None
    headers: Any = ()
    body: Any = None


# --------------------------------------------------------------------------- masking

def _mask(value: Any) -> str:
    text = bound(value, MAX_HEADER_VALUE_CHARS)
    text = _USERINFO_RE.sub(lambda m: m.group(1) + redact(m.group(2), keep=0) + "@", text)
    return _SECRET_PARAM_RE.sub(lambda m: m.group(1) + redact(m.group(2)), text)


def _show(value: Any, limit: int = 120) -> str:
    return clip(_mask(value), limit)


# --------------------------------------------------------------------------- normalisation

def _norm_name(name: Any) -> str:
    if isinstance(name, (bytes, bytearray)):
        name = bytes(name[:256]).decode("latin-1")
    if not isinstance(name, str):
        return ""
    return name.strip().lower()


def _norm_value(value: Any) -> str | None:
    """One header value as bounded single-line text, or ``None`` for unusable types."""
    if value is None:
        return ""
    if isinstance(value, bool) or not isinstance(value, (str, bytes, bytearray, int, float)):
        return None
    text = bound(value, MAX_HEADER_VALUE_CHARS)
    return "".join(c if c >= " " and c != "\x7f" else " " for c in text).strip()


def _collect_headers(headers: Any) -> tuple[dict[str, list[str]], bool, bool]:
    """Group the tracked headers by lower-case name.

    Returns ``(values by name, truncated flag, usable flag)``. ``usable`` is
    ``False`` only when ``headers`` is a type that cannot be read as a header
    collection, so "missing" signals are suppressed rather than guessed.
    """
    if isinstance(headers, Mapping):
        pairs: Iterable = headers.items()
    elif headers is None or isinstance(headers, (str, bytes, bytearray, int, float, bool)):
        return {}, False, False
    else:
        try:
            pairs = iter(headers)
        except TypeError:
            return {}, False, False
    store: dict[str, list[str]] = {}
    truncated = False
    for count, entry in enumerate(pairs):
        if count >= MAX_HEADER_PAIRS:
            truncated = True
            break
        if isinstance(entry, (str, bytes, bytearray)):
            continue
        try:
            name, value = entry
        except (TypeError, ValueError):
            continue
        key = _norm_name(name)
        if key not in _TRACKED:
            continue
        values = value if isinstance(value, (list, tuple)) else (value,)
        if len(values) > MAX_VALUES_PER_HEADER:
            truncated = True
        bucket = store.setdefault(key, [])
        for raw in values[:MAX_VALUES_PER_HEADER]:
            if len(bucket) >= MAX_VALUES_PER_HEADER:
                truncated = True
                break
            if isinstance(raw, (str, bytes, bytearray)) and len(raw) > MAX_HEADER_VALUE_CHARS:
                truncated = True
            text = _norm_value(raw)
            if text is not None:
                bucket.append(text)
    return {k: v for k, v in store.items() if v}, truncated, True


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


# --------------------------------------------------------------------------- Content-Type

def _parse_content_type(values: list[str]) -> tuple[str, str | None, str]:
    """Return ``(media, charset, raw_shown)`` from the first Content-Type value."""
    if not values:
        return "", None, ""
    raw = values[0]
    media, _, params = raw.partition(";")
    media = media.strip().lower()
    charset: str | None = None
    for part in params.split(";", MAX_LIST_ITEMS)[:MAX_LIST_ITEMS]:
        key, sep, val = part.partition("=")
        if sep and key.strip().lower() == "charset":
            charset = val.strip().strip('"').lower()
            break
    return media, charset, _show(raw, 160)


def _declared_category(media: str) -> str:
    if not media:
        return ""
    if media in _HTML_TYPES:
        return "html"
    if media == "image/svg+xml":
        return "svg"
    if media in _JSON_TYPES or media.endswith("+json"):
        return "json"
    if media in _XML_TYPES or (media.endswith("+xml") and media != "application/xhtml+xml"):
        return "xml"
    if media in _JS_TYPES:
        return "javascript"
    if media == "text/css":
        return "css"
    if media == "text/plain":
        return "plain"
    if media == "application/octet-stream":
        return "octet"
    return "other"


# --------------------------------------------------------------------------- Content-Disposition

def _disposition(values: list[str]) -> str:
    """The disposition kind: 'inline', 'attachment', or '' when absent/unreadable."""
    if not values:
        return ""
    token = values[0].split(";", 1)[0].strip().lower()
    if token in ("inline", "attachment"):
        return token
    return ""


# --------------------------------------------------------------------------- X-Content-Type-Options

def _effective_nosniff(values: list[str]) -> tuple[bool, str]:
    """``(is nosniff by its first token, shown first token)``; Fetch reads only the first."""
    if not values:
        return False, ""
    first = values[0].split(",", 1)[0].strip().lower()
    return first == "nosniff", first


# --------------------------------------------------------------------------- body sniff

def _body_text(body: Any) -> tuple[str, bool, bool]:
    """Return ``(text, is_structured, truncated)`` for the captured body."""
    if isinstance(body, (Mapping, list, tuple)):
        return "", True, False
    if body is None:
        return "", False, False
    if isinstance(body, (bytes, bytearray)):
        truncated = len(body) > MAX_BODY_CHARS
        return bytes(body[:MAX_BODY_CHARS]).decode("utf-8", "replace"), False, truncated
    if isinstance(body, bool) or not isinstance(body, (str, int, float)):
        return "", False, False
    text = str(body)
    truncated = len(text) > MAX_BODY_CHARS
    return text[:MAX_BODY_CHARS], False, truncated


def _sniff(text: str, structured: bool) -> str:
    """Lightweight structural type sniff: 'html', 'svg', 'json', 'xml' or ''."""
    if structured:
        return "json"
    s = text.lstrip("\ufeff \t\r\n")
    if not s:
        return ""
    head = s[:MAX_SNIFF_CHARS].lower()
    first = s[0]
    if first == "<":
        # Drop a leading XML declaration before classifying the root element.
        if head.startswith("<?xml"):
            end = head.find("?>")
            if end != -1:
                head = head[end + 2:].lstrip()
        if head.startswith("<!doctype html") or head.startswith("<html"):
            return "html"
        if head.startswith("<svg"):
            return "svg"
        window = head[:512]
        if "<html" in window:
            return "html"
        if "<svg" in window:
            return "svg"
        if any(marker in window for marker in _HTML_MARKERS):
            return "html"
        return "xml"
    if first in "{[":
        try:
            doc = json.loads(s[:MAX_JSON_SNIFF])
        except (ValueError, RecursionError):
            doc = None
        if isinstance(doc, (dict, list)):
            return "json"
        # Truncated-but-shaped object: a leading brace with a quoted key.
        if first == "{" and '"' in s[:256]:
            return "json"
    return ""


def _body_excerpt(text: str, structured: bool) -> str:
    if structured:
        return "[parsed structured body]"
    return _show(text.lstrip("\ufeff \t\r\n")[:400], 120) or "[empty body]"


# --------------------------------------------------------------------------- per-response

def _loc_base(url: Any, index: int) -> str:
    if isinstance(url, (bytes, bytearray)):
        url = bound(url, MAX_URL_CHARS)
    if isinstance(url, str) and url.strip():
        return _show(url, 160)
    return f"response[{index}]"


def _posture_severity(base: str, status: int | None) -> str:
    if status is not None and not (200 <= status <= 299):
        return "info"
    return base


def _sig(kind: str, title: str, severity: str, confidence: float, *,
         location: str, evidence: str, detail: dict, refs: tuple) -> Signal:
    return Signal(
        analyzer=ANALYZER, kind=kind, title=title, severity=severity, confidence=confidence,
        evidence=evidence, location=location, detail=detail, references=refs,
    )


_NOTE_CONFIRM = (
    "Review priority only. Confirm the real content type and how a browser serves "
    "the body before treating this as a finding."
)


def _analyze_one(resp: CapturedResponse, index: int) -> tuple[list[Signal], bool]:
    store, truncated, usable = _collect_headers(resp.headers)
    ct_values = store.get("content-type", [])
    media, charset, ct_shown = _parse_content_type(ct_values)
    declared = _declared_category(media)
    disp = _disposition(store.get("content-disposition", []))
    nosniff, nosniff_token = _effective_nosniff(store.get("x-content-type-options", []))

    body_text, structured, body_trunc = _body_text(resp.body)
    truncated = truncated or body_trunc
    sniff = _sniff(body_text, structured)

    status = _coerce_status(resp.status)
    base = _loc_base(resp.url if isinstance(resp.url, (str, bytes, bytearray)) else "", index)
    url_show = _show(resp.url, 200) if isinstance(resp.url, (str, bytes, bytearray)) and resp.url else ""
    out: list[Signal] = []

    # 1. nosniff absent on a response that serves active / user-influenced content.
    sniff_relevant = usable and (declared in _SNIFF_RELEVANT or bool(disp))
    if sniff_relevant and not nosniff:
        out.append(_sig(
            "content_type_review.nosniff-missing",
            "X-Content-Type-Options: nosniff is absent on a response serving sniffable content "
            "(to be confirmed)",
            _posture_severity("low", status), 0.6,
            location=f"{base} header:X-Content-Type-Options",
            evidence=f"Content-Type: {ct_shown}" if ct_shown else "",
            detail={
                "url": url_show, "status": status,
                "content_type": media or "(none)",
                "declared_category": declared or "unknown",
                "content_disposition": disp or "(none)",
                "x_content_type_options": _show(nosniff_token) if nosniff_token else "(absent)",
                "note": "without nosniff a browser may MIME-sniff this response to a different, "
                        "active type; " + _NOTE_CONFIRM,
            },
            refs=(_MDN_XCTO, _OWASP_HEADERS),
        ))

    # 2. Declared Content-Type disagrees with the body's apparent type.
    if sniff and declared and declared in _MISMATCH.get(sniff, frozenset()):
        out.append(_sig(
            "content_type_review.type-mismatch",
            "Content-Type disagrees with the response body's apparent type (to be confirmed)",
            "low", 0.7 if status is None or 200 <= status <= 299 else 0.6,
            location=f"{base} header:Content-Type",
            evidence=f"Content-Type: {ct_shown} | body: {_body_excerpt(body_text, structured)}",
            detail={
                "url": url_show, "status": status,
                "content_type": media or "(none)",
                "declared_category": declared,
                "body_sniffed_as": sniff,
                "note": "the declared type and a lightweight body sniff do not agree; "
                        "handling differs between browsers and with/without nosniff. " + _NOTE_CONFIRM,
            },
            refs=(_MDN_CT, _MDN_XCTO),
        ))

    # 3. HTML/SVG body served inline as downloadable / user content.
    if sniff in ("html", "svg") and disp != "attachment" and (disp == "inline" or declared != "html"):
        out.append(_sig(
            "content_type_review.inline-user-content",
            "A response with an HTML/SVG-sniffable body is served inline (review for stored XSS)",
            "medium", 0.7 if status is None or 200 <= status <= 299 else 0.5,
            location=f"{base} header:Content-Disposition",
            evidence=(
                f"Content-Disposition: {_show(store.get('content-disposition', ['(none)'])[0])} | "
                f"body: {_body_excerpt(body_text, structured)}"
            ),
            detail={
                "url": url_show, "status": status,
                "content_type": media or "(none)",
                "declared_category": declared or "unknown",
                "content_disposition": disp or "(none)",
                "body_sniffed_as": sniff,
                "note": "an HTML or SVG body served inline (not as an attachment) can render in the "
                        "browser; if this body can be user-supplied (an upload), it is a "
                        "stored-XSS place to review first. " + _NOTE_CONFIRM,
            },
            refs=(_MDN_CD, _OWASP_UPLOAD),
        ))

    # 4. text/html response without a declared charset.
    if usable and declared == "html" and not charset:
        out.append(_sig(
            "content_type_review.missing-charset",
            "text/html response does not declare a charset",
            _posture_severity("low", status), 0.6,
            location=f"{base} header:Content-Type",
            evidence=f"Content-Type: {ct_shown}" if ct_shown else "Content-Type: (no charset)",
            detail={
                "url": url_show, "status": status,
                "content_type": media,
                "note": "without an explicit charset the browser may guess the encoding; "
                        "declare charset=utf-8. " + _NOTE_CONFIRM,
            },
            refs=(_MDN_CT, _RFC_CHARSET, _OWASP_HEADERS),
        ))

    return out, truncated


# --------------------------------------------------------------------------- entry point

def _as_items(responses: Any) -> tuple[list[Any], bool]:
    """Normalise the argument to a bounded list of candidate responses."""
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
    if isinstance(item, Mapping):
        low: dict[str, Any] = {}
        for key, value in item.items():
            name = key.lower() if isinstance(key, str) else key
            if name in ("url", "status", "headers", "body"):
                low[name] = value
        if low:
            return CapturedResponse(**low)
        return CapturedResponse(headers=item)
    return None


def analyze_content_type_review(responses: Any) -> list[Signal]:
    """Review the MIME / content-type handling of one or more captured responses.

    ``responses`` is a :class:`CapturedResponse`, a mapping (a response spec, or a
    bare headers mapping), or an iterable of those. Malformed items are skipped
    and reported with a ``content_type_review.input-ignored`` signal; the function
    never raises on bad input. Returns signals sorted by review priority. Evidence
    is the researcher's own captured data, clipped and redacted — no payload or
    mislabelled example is ever produced.
    """
    items, truncated = _as_items(responses)
    signals: list[Signal] = []
    ignored = 0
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
        signals.extend(produced)
        truncated = truncated or item_truncated

    if ignored:
        signals.append(Signal(
            analyzer=ANALYZER, kind="content_type_review.input-ignored",
            title="Some supplied items could not be read as responses and were skipped",
            severity="info", confidence=1.0, location="input",
            detail={"ignored_items": ignored},
            references=(_OWASP_HEADERS,),
        ))
    if truncated:
        signals.append(Signal(
            analyzer=ANALYZER, kind="content_type_review.input-truncated",
            title="Some input was dropped because an analysis bound was reached",
            severity="info", confidence=0.9, location="input",
            detail={
                "max_responses": MAX_RESPONSES,
                "max_header_pairs": MAX_HEADER_PAIRS,
                "max_header_value_chars": MAX_HEADER_VALUE_CHARS,
                "max_values_per_header": MAX_VALUES_PER_HEADER,
                "max_body_chars": MAX_BODY_CHARS,
            },
            references=(_OWASP_HEADERS,),
        ))
    return sort_signals(signals)
