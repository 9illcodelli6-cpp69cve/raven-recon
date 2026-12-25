"""ASP.NET ViewState shape review for a captured HTML response.

Golden rule
-----------
Signals are review priorities, never verdicts. This module reads which ViewState
hidden fields an already-captured HTML page ships and points a human at the
ViewState decisions worth a closer look; it never claims a page is sniffable,
mislabelled, unsigned or exploitable. Whether ViewState MAC and encryption are
enabled is a server-side setting that **cannot be determined from the client
response alone**, so every observation here stays "to be confirmed".

Scope
-----
A classic ASP.NET Web Forms page renders its state as hidden ``<input>`` fields:
``__VIEWSTATE`` (the serialised control tree), ``__VIEWSTATEGENERATOR`` (a stable
per-page id), ``__EVENTVALIDATION`` (the event-validation token) and sometimes
``__VIEWSTATEENCRYPTED``. This module locates those four fields by name with
``re`` only (no HTML/XML parser, nothing executed) and reports SHAPE-LEVEL review
hints:

* ``viewstate.present`` — the page ships a ``__VIEWSTATE`` field. The hint is to
  confirm server-side that ViewState MAC and encryption are enabled; this cannot
  be determined from the client response alone.
* ``viewstate.no-eventvalidation`` — a ``__VIEWSTATE`` field is present but no
  sibling ``__EVENTVALIDATION`` field is found alongside it.
* ``viewstate.large`` — the ``__VIEWSTATE`` value is unusually large (its length
  is over a review threshold); a page-weight / state-design review point.
* ``viewstate.generator-exposed`` — the page exposes ``__VIEWSTATEGENERATOR``, a
  stable per-page fingerprint that can aid identifying the application.
* ``viewstate.input-truncated`` / ``viewstate.input-ignored`` — a bound was hit,
  or an item could not be read as a response.

What it does NOT do
-------------------
The ``__VIEWSTATE`` value is **never decoded, deserialised, parsed or
cracked** — this is strictly presence + size + sibling-field review. The raw
``__VIEWSTATE`` value is **redacted**: only its length is reported, never the
value itself. The module is offline and pure (standard library ``re`` plus the
``raven`` package only): it opens no socket, reads no file, runs nothing, follows
no URL and decodes no state blob. It **invents no payload**: nothing shown in
``evidence`` is a crafted string. All input is bounded; anything past a cap is
dropped and recorded with a ``viewstate.input-truncated`` signal.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Iterable, Mapping

from raven.analyzers.base import (
    MAX_INPUT_CHARS,
    Signal,
    bound,
    clip,
    sort_signals,
)

__all__ = [
    "ANALYZER",
    "KINDS",
    "CapturedResponse",
    "MAX_RESPONSES",
    "MAX_HEADER_PAIRS",
    "MAX_BODY_CHARS",
    "MAX_INPUTS",
    "MAX_VIEWSTATE_SIZE",
    "analyze_viewstate",
]

ANALYZER = "viewstate"

#: Every ``viewstate.*`` kind this analyzer can emit.
KINDS = (
    "viewstate.present",
    "viewstate.no-eventvalidation",
    "viewstate.large",
    "viewstate.generator-exposed",
    "viewstate.input-truncated",
    "viewstate.input-ignored",
)

# ------------------------------------------------------------------- input caps
# Captured data is target-controlled, so all work is bounded.
MAX_RESPONSES = 2000
MAX_HEADER_PAIRS = 20_000
MAX_HEADER_VALUE_CHARS = 8_192
MAX_BODY_CHARS = MAX_INPUT_CHARS          # hard ceiling on bytes scanned per body
MAX_INPUTS = 50_000                       # hidden <input> tags examined per body
#: A ``__VIEWSTATE`` value longer than this (characters) is a review priority.
MAX_VIEWSTATE_SIZE = 20_000
EVIDENCE_CHARS = 160

# --------------------------------------------------------------------- references
_CWE_642 = "https://cwe.mitre.org/data/definitions/642.html"   # external control of state
_MS_VIEWSTATE = (
    "https://learn.microsoft.com/en-us/dotnet/api/"
    "system.web.ui.page.enableviewstatemac"
)
_OWASP_WSTG = (
    "https://owasp.org/www-project-web-security-testing-guide/latest/"
    "4-Web_Application_Security_Testing/06-Session_Management_Testing/README"
)
_REFS = (_CWE_642, _MS_VIEWSTATE, _OWASP_WSTG)

# ----------------------------------------------------------- ViewState fields
#: The ASP.NET hidden fields this module looks for, compared case-insensitively.
_FIELDS = frozenset({
    "__VIEWSTATE",
    "__VIEWSTATEGENERATOR",
    "__EVENTVALIDATION",
    "__VIEWSTATEENCRYPTED",
})

_HTML_MEDIA = frozenset({"text/html", "application/xhtml+xml"})

# A single hidden ``<input>`` tag. ``[^>]`` cannot match ``>`` so the scan stops at
# the first tag close in one linear pass — no backtracking even on long markup.
_INPUT_TAG_RE = re.compile(r"(?is)<input\b[^>]*>")
_NAME_ATTR_RE = re.compile(
    r"""(?is)\bname\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'>]+))""")
_VALUE_ATTR_RE = re.compile(
    r"""(?is)\bvalue\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'>]+))""")


# ------------------------------------------------------------------ review notes

_NOTE_PRESENT = (
    "A __VIEWSTATE field only shows ViewState is in use. Confirm server-side that "
    "ViewState MAC and encryption are enabled; this cannot be determined from the "
    "client response alone. Review priority only."
)
_NOTE_EV = (
    "A __VIEWSTATE field is present but no sibling __EVENTVALIDATION field was "
    "found. Event validation is often absent on pages that post no server "
    "controls, so this is a place to review, not a finding; whether it should be "
    "enabled here cannot be determined from the client response alone. Review "
    "priority only."
)
_NOTE_LARGE = (
    "The __VIEWSTATE value is large. This is a page-weight and state-management "
    "review point, not a finding. The value is not decoded, parsed or shown; only "
    "its length is reported. Review priority only."
)
_NOTE_GEN = (
    "The __VIEWSTATEGENERATOR value is a stable per-page fingerprint that can aid "
    "identifying the application. This is a fingerprinting / review note, not a "
    "finding. Review priority only."
)


# --------------------------------------------------------------------- input model

@dataclass(frozen=True)
class CapturedResponse:
    """One captured HTTP response, as the researcher already recorded it.

    ``url`` labels the signal; ``status`` is carried into ``detail`` for context.
    ``headers`` is a mapping or an iterable of ``(name, value)`` pairs (names
    case-insensitive); only ``Content-Type`` is read, to gate the review to HTML
    responses. ``body`` is the captured response body as text or bytes. All fields
    are optional so a partial capture can still be analysed. Nothing here is sent,
    fetched, decoded or executed.
    """

    url: str = ""
    status: Any = None
    headers: Any = ()
    body: Any = None


# --------------------------------------------------------------------- helpers

def _norm_name(name: Any) -> str:
    if isinstance(name, (bytes, bytearray)):
        name = bytes(name[:256]).decode("latin-1")
    if not isinstance(name, str):
        return ""
    return name.strip().lower()


def _content_type(headers: Any) -> str:
    """Lower-case media type from the first ``Content-Type`` header, or ``''``."""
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
        if _norm_name(name) == "content-type":
            if isinstance(value, (list, tuple)):
                value = value[0] if value else ""
            media = bound(value, MAX_HEADER_VALUE_CHARS).split(";", 1)[0]
            return media.strip().lower()
    return ""


def _body_text(body: Any) -> tuple[str, bool]:
    """Return ``(bounded text, truncated?)`` for the captured body."""
    if body is None:
        return "", False
    if isinstance(body, (bytes, bytearray)):
        full = len(body)
        text = bytes(body[:MAX_BODY_CHARS]).decode("utf-8", "replace")
        return text, full > MAX_BODY_CHARS
    if isinstance(body, bool) or not isinstance(body, (str, int, float)):
        # Mapping / list / other: not an HTML text body.
        return "", False
    text = str(body)
    return text[:MAX_BODY_CHARS], len(text) > MAX_BODY_CHARS


def _attr(tag: str, pattern: "re.Pattern[str]") -> str | None:
    match = pattern.search(tag)
    if not match:
        return None
    for group in match.groups():
        if group is not None:
            return group
    return ""


def _collect_fields(text: str) -> tuple[dict[str, int], bool]:
    """Map each ViewState field name found to its value length.

    Returns ``(fields, input_capped?)``. ``fields`` maps the upper-case field name
    to the length of its ``value`` attribute (never the value itself). The raw
    value is measured only; it is never retained.
    """
    fields: dict[str, int] = {}
    capped = False
    for count, match in enumerate(_INPUT_TAG_RE.finditer(text)):
        if count >= MAX_INPUTS:
            capped = True
            break
        tag = match.group(0)
        name = _attr(tag, _NAME_ATTR_RE)
        if name is None:
            continue
        upper = name.strip().upper()
        if upper not in _FIELDS:
            continue
        value = _attr(tag, _VALUE_ATTR_RE) or ""
        length = len(value)
        prev = fields.get(upper)
        if prev is None or length > prev:
            fields[upper] = length
    return fields, capped


def _loc_base(url: Any, index: int) -> str:
    if isinstance(url, (bytes, bytearray)):
        url = bound(url, 4096)
    if isinstance(url, str) and url.strip():
        return clip(url, 160)
    return f"response[{index}]"


def _status(value: Any) -> Any:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, float) and value.is_integer():
        return int(value)
    if isinstance(value, (str, bytes, bytearray)):
        text = bound(value, 16).strip()
        if text and text.isdigit():
            return int(text)
    return None


# --------------------------------------------------------------------- per-response

def _analyze_one(resp: CapturedResponse, index: int) -> tuple[list[Signal], bool]:
    media = _content_type(resp.headers)
    if media and media not in _HTML_MEDIA:
        return [], False

    text, truncated = _body_text(resp.body)
    if "__VIEW" not in text.upper() and "__EVENTVALIDATION" not in text.upper():
        # Cheap gate: nothing ViewState-shaped in the body.
        return [], truncated

    fields, input_capped = _collect_fields(text)
    truncated = truncated or input_capped
    if not fields:
        return [], truncated

    base = _loc_base(resp.url, index)
    url_show = clip(resp.url, 200) if isinstance(resp.url, (str, bytes, bytearray)) and resp.url else ""
    status = _status(resp.status)
    out: list[Signal] = []

    has_vs = "__VIEWSTATE" in fields
    has_ev = "__EVENTVALIDATION" in fields
    has_gen = "__VIEWSTATEGENERATOR" in fields
    has_enc = "__VIEWSTATEENCRYPTED" in fields

    if has_vs:
        vlen = fields["__VIEWSTATE"]
        out.append(Signal(
            analyzer=ANALYZER, kind="viewstate.present",
            title=("ASP.NET __VIEWSTATE hidden field is present; confirm ViewState "
                   "MAC/encryption server-side (to be confirmed)"),
            severity="info", confidence=0.5,
            evidence=clip(f"__VIEWSTATE hidden input present; value length {vlen} "
                          "chars (value redacted)", EVIDENCE_CHARS),
            location=f"{base} field:__VIEWSTATE",
            detail={
                "url": url_show, "status": status,
                "viewstate_value_length": vlen,
                "eventvalidation_present": has_ev,
                "viewstategenerator_present": has_gen,
                "viewstateencrypted_field_present": has_enc,
                "note": _NOTE_PRESENT,
            },
            references=_REFS))

        if not has_ev:
            out.append(Signal(
                analyzer=ANALYZER, kind="viewstate.no-eventvalidation",
                title=("__VIEWSTATE present without a sibling __EVENTVALIDATION "
                       "field (to be confirmed)"),
                severity="low", confidence=0.5,
                evidence=clip("__VIEWSTATE present; no __EVENTVALIDATION hidden "
                              "input found alongside", EVIDENCE_CHARS),
                location=f"{base} field:__EVENTVALIDATION",
                detail={
                    "url": url_show, "status": status,
                    "viewstate_value_length": vlen,
                    "eventvalidation_present": False,
                    "note": _NOTE_EV,
                },
                references=_REFS))

        if vlen > MAX_VIEWSTATE_SIZE:
            out.append(Signal(
                analyzer=ANALYZER, kind="viewstate.large",
                title=("ASP.NET __VIEWSTATE value is unusually large; review page "
                       "weight and state design (to be confirmed)"),
                severity="info", confidence=0.4,
                evidence=clip(f"__VIEWSTATE value length {vlen} chars exceeds the "
                              f"review threshold of {MAX_VIEWSTATE_SIZE} (value "
                              "redacted)", EVIDENCE_CHARS),
                location=f"{base} field:__VIEWSTATE",
                detail={
                    "url": url_show, "status": status,
                    "viewstate_value_length": vlen,
                    "threshold": MAX_VIEWSTATE_SIZE,
                    "note": _NOTE_LARGE,
                },
                references=_REFS))

    if has_gen:
        out.append(Signal(
            analyzer=ANALYZER, kind="viewstate.generator-exposed",
            title=("ASP.NET __VIEWSTATEGENERATOR field is exposed in the page "
                   "(fingerprinting aid; to be confirmed)"),
            severity="info", confidence=0.4,
            evidence=clip("__VIEWSTATEGENERATOR hidden input present in the page",
                          EVIDENCE_CHARS),
            location=f"{base} field:__VIEWSTATEGENERATOR",
            detail={
                "url": url_show, "status": status,
                "note": _NOTE_GEN,
            },
            references=_REFS))

    return out, truncated


# --------------------------------------------------------------------- entry point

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
    if isinstance(item, (str, bytes, bytearray)):
        return CapturedResponse(body=item)
    return None


def analyze_viewstate(responses: Any) -> list[Signal]:
    """Review the ASP.NET ViewState shape of one or more captured HTML responses.

    ``responses`` is a :class:`CapturedResponse`, a mapping (a response spec, or a
    bare headers mapping), a ``str``/``bytes`` HTML body, or an iterable of those.
    Only the presence, size and sibling fields of the ViewState hidden inputs are
    examined; the ``__VIEWSTATE`` value is never decoded, deserialised or shown —
    only its length is reported. Malformed items are skipped and reported with a
    ``viewstate.input-ignored`` signal; the function never raises on bad input.
    Returns a deterministic, review-priority-sorted list of :class:`Signal`.
    Evidence is the researcher's own captured data, clipped and redacted — no
    payload or example string is ever produced.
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
            analyzer=ANALYZER, kind="viewstate.input-ignored",
            title="Some supplied items could not be read as responses and were skipped",
            severity="info", confidence=1.0, location="input",
            evidence=clip(f"{ignored} item(s) could not be read as a response", 160),
            detail={"ignored_items": ignored},
            references=(_OWASP_WSTG,)))
    if truncated:
        signals.append(Signal(
            analyzer=ANALYZER, kind="viewstate.input-truncated",
            title="Some input was dropped because an analysis bound was reached",
            severity="info", confidence=0.9, location="input",
            evidence=clip("an input bound (responses, body length, or hidden-input "
                          "count) was reached", 160),
            detail={
                "max_responses": MAX_RESPONSES,
                "max_body_chars": MAX_BODY_CHARS,
                "max_inputs": MAX_INPUTS,
            },
            references=(_OWASP_WSTG,)))

    signals.sort(key=lambda s: (
        s.kind, s.location, s.evidence,
        repr(sorted(s.detail.items(), key=lambda kv: kv[0]))))
    return sort_signals(signals)
