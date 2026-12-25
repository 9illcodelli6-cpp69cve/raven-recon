"""Passive cross-document-messaging (``postMessage``) review map from captured HTML/JS.

This analyzer reads HTML or JavaScript the researcher has ALREADY captured against
an authorized, in-scope target (a saved page, one bundle, one string of markup) and
points a reviewer at the places where the browser messaging API is used in a way
worth a second look: a ``message`` event listener whose captured handler body shows
no ``event.origin`` / ``e.origin`` comparison, and a ``postMessage(data, "*")`` send
whose captured target origin is the wildcard ``"*"`` (so a message could be delivered
to any origin).

It is a sibling of :mod:`raven.analyzers.dom_sinks` and deliberately does NOT repeat
that module's general DOM-sink scan: it looks only at the ``postMessage`` surface
(``message`` listeners and wildcard sends) and recognises them by SHAPE in the
captured text with regular expressions alone.

It parses only — a bounded, shape-only regex pass over the captured text — and never
fetches, renders, resolves or executes anything. No JavaScript is run, compiled or
authored. A signal reports the SHAPE of the researcher's OWN captured code, clipped
and redacted; it never invents a message, an origin, a listener or any other string.
**Signals are review priorities, never verdicts.**
The analyzer only flags the researcher's own captured code so a human can confirm the
behaviour by hand; it does not decide that a page is wrong, and whether a listener is
reachable with attacker data, or a wildcard send actually carries anything sensitive,
is to be confirmed, never guessed.

What is reported
----------------
* ``postmessage_review.listener-no-origin-check`` — an ``addEventListener("message",
  handler)`` / ``onmessage`` handler whose captured, resolvable handler body shows no
  ``event.origin`` / ``e.origin`` comparison (a missing-origin-check place to review).
* ``postmessage_review.wildcard-target-origin`` — a ``postMessage(data, "*")`` send
  whose captured target-origin argument is the wildcard ``"*"`` (a message could reach
  any origin; whether the data is sensitive is to be confirmed).
* ``postmessage_review.listener-present`` (info) — a ``message`` event listener worth
  reviewing: either the captured handler body already shows an origin comparison, or
  the handler is a bare reference whose body is defined elsewhere and was not resolved.

Limits
------
* ``severity`` and ``confidence`` rank review effort, not exploitability; the analyzer
  never decides that a listener is reachable with attacker-controlled data or that a
  wildcard send leaks anything.
* Recognition is textual and shape-based. It is regex pattern matching, not a parser
  and not data-flow analysis: a handler passed as a bare identifier (or ``.bind(...)``)
  is reported as an unresolved listener, not as missing an origin check; an origin
  comparison that lives in a helper the handler calls is not followed, so a listener
  that delegates its check can still be flagged for review.
* The origin-comparison and wildcard scans read raw text, so a literal that merely
  contains the word ``origin`` or ``"*"`` inside a string or comment can read as a
  check or a wildcard; this is review guidance, confirmed by hand.
* Credentials are redacted from every snippet (key/value secrets, token-shaped and
  JWT-shaped runs) before it reaches ``evidence`` or ``detail``.
* Input is bounded (documents, bytes per document, listeners and sends per document,
  signals); anything past a cap is dropped and recorded with a
  ``postmessage_review.input-truncated`` signal, as is any item that is not a usable
  document.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Iterable

from raven.analyzers.base import (
    MAX_INPUT_CHARS,
    Signal,
    bound,
    clip,
    redact,
    sort_signals,
)

__all__ = [
    "ANALYZER",
    "CapturedDocument",
    "KINDS",
    "MAX_ARG_SCAN_CHARS",
    "MAX_DOCUMENTS",
    "MAX_HANDLER_CHARS",
    "MAX_HTML_CHARS",
    "MAX_LISTENERS_PER_DOC",
    "MAX_SENDS_PER_DOC",
    "MAX_SIGNALS",
    "MAX_URL_CHARS",
    "analyze_postmessage_review",
]

ANALYZER = "postmessage_review"

KINDS = (
    "postmessage_review.listener-no-origin-check",
    "postmessage_review.wildcard-target-origin",
    "postmessage_review.listener-present",
    "postmessage_review.input-truncated",
)

# ----------------------------------------------------------------- input caps
MAX_DOCUMENTS = 500
MAX_HTML_CHARS = MAX_INPUT_CHARS
MAX_LISTENERS_PER_DOC = 2_000
MAX_SENDS_PER_DOC = 2_000
MAX_SIGNALS = 1_000
MAX_URL_CHARS = 2_048
MAX_HANDLER_CHARS = 4_000           # chars of a resolved handler body scanned
MAX_ARG_SCAN_CHARS = 800            # chars scanned after "postMessage(" for its args
_ARROW_EXPR_WIN = 400               # chars of a concise-arrow handler body scanned
_REFERENCE_NEAR = 160               # chars kept after an unresolved handler reference
EVIDENCE_CHARS = 200
_HEAD_SNIPPET = 200                 # chars of a registration/send kept for evidence

# ----------------------------------------------------------------- references
_REFERENCES = (
    "https://developer.mozilla.org/en-US/docs/Web/API/Window/postMessage#security_concerns",
    "https://cheatsheetseries.owasp.org/cheatsheets/HTML5_Security_Cheat_Sheet.html",
    "https://cheatsheetseries.owasp.org/cheatsheets/DOM_based_XSS_Prevention_Cheat_Sheet.html",
)

# ----------------------------------------------------------------- redaction
_KV_SECRET = re.compile(
    r"(?i)((?:pass(?:word|wd)?|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key"
    r"|credential|bearer|jwt|sess(?:ion)?(?:[_-]?id)?|auth)[\w$-]{0,24}[\"'`]?\s{0,4}[:=,]\s{0,4})"
    r"([\"'`])((?:(?!\2)[^\n]){1,400})\2"
)
_SHAPED_SECRET = re.compile(
    r"eyJ[\w-]{8,}\.[\w-]{4,}(?:\.[\w-]{0,400})?"
    r"|(?:sk|pk|rk)_(?:live|test)_[0-9A-Za-z]{8,}"
    r"|AKIA[0-9A-Z]{12,}"
    r"|gh[pousr]_[0-9A-Za-z]{16,}"
    r"|xox[abprs]-[0-9A-Za-z-]{8,}"
    r"|AIza[\w-]{20,}"
)
_LONG_TOKEN = re.compile(r"[A-Za-z0-9+/=_\-]{24,}")


def _mask_kv(m: "re.Match") -> str:
    return f"{m.group(1)}{m.group(2)}{redact(m.group(3))}{m.group(2)}"


def _mask_long(m: "re.Match") -> str:
    value = m.group(0)
    # Only mask a long run that mixes letters and digits (a path word or a flat
    # identifier is evidence, not a credential).
    if any(c.isdigit() for c in value) and any(c.isalpha() for c in value):
        return redact(value)
    return value


def _redact_snippet(text: str) -> str:
    text = _KV_SECRET.sub(_mask_kv, text)
    text = _SHAPED_SECRET.sub(lambda m: redact(m.group(0)), text)
    return _LONG_TOKEN.sub(_mask_long, text)


def _safe(text: Any, limit: int = EVIDENCE_CHARS) -> str:
    return clip(_redact_snippet(str(text)), limit)


# ----------------------------------------------------------------- recognisers
# A listener registration for the "message" event. The receiver (window, self, an
# iframe handle, ...) is irrelevant and not captured; only the literal event name is.
_ADD_LISTENER = re.compile(r"(?i)\baddEventListener\s*\(\s*([\"'`])message\1\s*,\s*")
_ATTACH_EVENT = re.compile(r"(?i)\battachEvent\s*\(\s*([\"'`])onmessage\1\s*,\s*")
# An onmessage handler assignment (window.onmessage = ..., onmessage="..." attribute).
# A preceding "." is allowed (member assignment); a preceding word char is not, so
# "someonmessage" never matches. The trailing "(?!=)" rejects an equality comparison.
_ONMESSAGE = re.compile(r"(?i)(?<![\w$])onmessage\s*=\s*(?!=)")

_POST_MESSAGE = re.compile(r"(?i)\bpostMessage\s*\(")

# Applied with re.Pattern.match(text, pos), which already anchors at pos (so no
# leading \A: under match() \A would wrongly mean the start of the whole string).
_FUNC_HEAD = re.compile(r"(?i)(?:async\s+)?function\b")
_ARROW_PARENS = re.compile(r"(?i)(?:async\s+)?\([^()]{0,300}\)\s*=>")
_ARROW_IDENT = re.compile(r"(?i)(?:async\s+)?[A-Za-z_$][\w$]*\s*=>")

# A target-origin argument captured as the wildcard string "*".
_WILDCARD_ARG = re.compile(r"""\A(['"`])\*\1\Z""")

# An origin comparison / allow-list membership in the captured handler body. These
# are the shapes a human would read as "the handler checks event.origin"; a match
# only lowers review priority to info, it is never treated as proof of safety.
_ORIGIN_CHECK = re.compile(
    r"(?i)"
    r"\borigin\b\s*(?:===?|!==?)"
    r"|(?:===?|!==?)\s*[\w$.\[\]'\"` ]{0,40}\borigin\b"
    r"|\borigin\b\s*\.\s*(?:indexOf|includes|startsWith|endsWith|match|search|test)\s*\("
    r"|\.\s*(?:includes|indexOf|has|some|every|test|startsWith|endsWith|match)"
    r"\s*\([^()]{0,160}\borigin\b"
)

_WS = " \t\r\n\f\v"


# ----------------------------------------------------------------- tiny scanners
def _skip_ws(text: str, i: int, n: int) -> int:
    while i < n and text[i] in _WS:
        i += 1
    return i


def _string_end(text: str, i: int, n: int) -> int:
    """Offset just past the string literal opening at ``i`` (quote-agnostic, bounded)."""
    quote = text[i]
    j = i + 1
    while j < n:
        c = text[j]
        if c == "\\":
            j += 2
            continue
        if c == quote:
            return j + 1
        j += 1
    return n


def _match_pair(text: str, open_pos: int, n: int, opener: str, closer: str) -> int:
    """Offset just past the bracket matching ``opener`` at ``open_pos`` (skips strings)."""
    depth = 0
    j = open_pos
    while j < n:
        c = text[j]
        if c in "\"'`":
            j = _string_end(text, j, n)
            continue
        if c == opener:
            depth += 1
        elif c == closer:
            depth -= 1
            if depth == 0:
                return j + 1
        j += 1
    return n


def _expr_end(text: str, start: int, limit: int) -> int:
    """End of a concise-arrow / expression body (bounded; closes at the enclosing call)."""
    n = min(len(text), start + limit)
    depth = 0
    j = start
    while j < n:
        c = text[j]
        if c in "\"'`":
            j = _string_end(text, j, n)
            continue
        if c in "([{":
            depth += 1
        elif c in ")]}":
            if depth == 0:
                return j
            depth -= 1
        elif depth == 0 and c in ";,":
            return j
        j += 1
    return n


@dataclass(frozen=True)
class _Handler:
    form: str          # function | arrow | arrow-expr | string | reference
    body_start: int
    body_end: int
    resolved: bool     # the handler body could be read from the captured text


def _handler_region(text: str, i: int, hard_end: int) -> _Handler | None:
    """Classify the handler expression starting at ``i`` and bound its body."""
    n = min(len(text), hard_end)
    i = _skip_ws(text, i, n)
    if i >= n:
        return None
    c = text[i]
    if c in "\"'`":
        end = _string_end(text, i, n)
        return _Handler("string", i, end, True)
    if _FUNC_HEAD.match(text, i):
        paren = text.find("(", i, n)
        if paren != -1:
            pe = _match_pair(text, paren, n, "(", ")")
            b = _skip_ws(text, pe, n)
            if b < n and text[b] == "{":
                return _Handler("function", b, _match_pair(text, b, n, "{", "}"), True)
        return _Handler("reference", i, min(n, i + _REFERENCE_NEAR), False)
    if _ARROW_PARENS.match(text, i) or _ARROW_IDENT.match(text, i):
        arrow = text.find("=>", i, min(n, i + 320))
        if arrow != -1:
            k = _skip_ws(text, arrow + 2, n)
            if k < n and text[k] == "{":
                return _Handler("arrow", k, _match_pair(text, k, n, "{", "}"), True)
            return _Handler("arrow-expr", k, _expr_end(text, k, _ARROW_EXPR_WIN), True)
        return _Handler("reference", i, min(n, i + _REFERENCE_NEAR), False)
    return _Handler("reference", i, min(n, i + _REFERENCE_NEAR), False)


# ----------------------------------------------------------------- observations
@dataclass(frozen=True)
class _Listener:
    head: int          # offset of the registration in the captured text
    handler: _Handler
    origin_check: bool
    line: int


@dataclass(frozen=True)
class _Send:
    head: int          # offset of the postMessage call
    end: int           # offset just past the call's ")"
    line: int


def _line_of(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


def _scan(html: Any) -> tuple[list[_Listener], list[_Send], bool]:
    """Shape-only pass over one captured document. Reads text; runs nothing."""
    text = bound(html, MAX_HTML_CHARS)
    n = len(text)
    listeners: list[_Listener] = []
    sends: list[_Send] = []
    capped = False

    def add_listener(head: int, handler_at: int) -> bool:
        if len(listeners) >= MAX_LISTENERS_PER_DOC:
            return False
        region = _handler_region(text, handler_at, min(n, handler_at + MAX_HANDLER_CHARS))
        if region is None:
            return True
        origin = False
        if region.resolved:
            body = text[region.body_start:region.body_end]
            origin = _ORIGIN_CHECK.search(body) is not None
        listeners.append(_Listener(head, region, origin, _line_of(text, head)))
        return True

    for rx in (_ADD_LISTENER, _ATTACH_EVENT):
        for m in rx.finditer(text):
            if not add_listener(m.start(), m.end()):
                capped = True
                break
    for m in _ONMESSAGE.finditer(text):
        if not add_listener(m.start(), m.end()):
            capped = True
            break

    for m in _POST_MESSAGE.finditer(text):
        if len(sends) >= MAX_SENDS_PER_DOC:
            capped = True
            break
        spans, close, _closed = _call_args(text, m.end() - 1, n)
        if len(spans) >= 2:
            a, b = spans[1]
            if _WILDCARD_ARG.match(text[a:b].strip()):
                sends.append(_Send(m.start(), close, _line_of(text, m.start())))
    return listeners, sends, capped


def _call_args(text: str, open_pos: int, n: int) -> tuple[list[tuple[int, int]], int, bool]:
    """Top-level argument spans of the call whose ``(`` is at ``open_pos`` (bounded)."""
    stop = min(n, open_pos + 1 + MAX_ARG_SCAN_CHARS)
    spans: list[tuple[int, int]] = []
    depth = 0
    a = open_pos + 1
    j = a
    while j < stop:
        c = text[j]
        if c in "\"'`":
            j = _string_end(text, j, stop)
            continue
        if c in "([{":
            depth += 1
        elif c in ")]}":
            if c == ")" and depth == 0:
                spans.append((a, j))
                return spans, j + 1, True
            depth -= 1
        elif c == "," and depth == 0:
            spans.append((a, j))
            a = j + 1
        j += 1
    spans.append((a, stop))
    return spans, stop, False


# ----------------------------------------------------------------- input coercion
@dataclass(frozen=True)
class CapturedDocument:
    """One captured document reduced to what the postMessage review map reads.

    ``url`` is the address the document was served from (used only as a label; it is
    never fetched). ``html`` is the captured HTML or JavaScript text (``str`` or
    ``bytes``). ``content_type`` is the recorded type, used only to skip a saved
    response that is plainly neither HTML nor script. Nothing here is sent anywhere.
    """

    url: str | None = None
    html: Any = None
    content_type: str | None = None


def _as_document(item: Any) -> CapturedDocument | None:
    if isinstance(item, CapturedDocument):
        return item
    if isinstance(item, (str, bytes, bytearray)):
        return CapturedDocument(url=None, html=item, content_type=None)
    if isinstance(item, dict):
        return CapturedDocument(
            url=item.get("url"),
            html=item.get("html"),
            content_type=item.get("content_type"),
        )
    return None


def _is_scannable(content_type: Any) -> bool:
    """True for HTML / XML / JavaScript / any text type, or when the type is unknown."""
    if content_type is None:
        return True
    text = str(content_type).strip().lower()
    if not text:
        return True
    return any(token in text for token in
               ("html", "xml", "javascript", "ecmascript", "text/", "json"))


# ----------------------------------------------------------------- signal shaping
_NOT_ESTABLISHED = (
    "Whether a message event reaches this handler with attacker-controlled data, or "
    "whether a wildcard send actually carries anything sensitive, is not established "
    "here; this signal is a review priority only."
)
_NEXT_LISTENER = (
    "Review the captured handler by hand: confirm whether it compares event.origin "
    "(and, where present, event.source) before trusting event.data, and whether a "
    "check lives in a function it calls. The code shown is your own captured input."
)
_NEXT_WILDCARD = (
    "Review the captured send by hand: confirm what the message contains and whether "
    "a specific target origin can be used instead of the wildcard. The code shown is "
    "your own captured input, not a verdict."
)


def _send_signal(doc_label: str, content_type: str, snippet: str, line: int) -> Signal:
    location = clip(f"{doc_label} line {line}", 300)
    detail = {
        "line": line,
        "target_origin": "*",
        "content_type": clip(content_type, 120),
        "observed": [
            "A postMessage send is observed whose captured target-origin argument is "
            "the wildcard \"*\".",
            "A send with a wildcard target origin can be delivered to any origin that "
            "holds a reference to the receiving window.",
        ],
        "inferred": [
            "If the message carries sensitive data, a specific target origin is the "
            "place to review; whether the data is sensitive is to be confirmed.",
        ],
        "not_established": [_NOT_ESTABLISHED],
        "next_steps": [_NEXT_WILDCARD],
    }
    return Signal(
        analyzer=ANALYZER,
        kind=f"{ANALYZER}.wildcard-target-origin",
        title="postMessage send with target origin \"*\" observed",
        severity="low",
        confidence=0.5,
        evidence=snippet,
        location=location,
        detail=detail,
        references=_REFERENCES,
    )


def _safe_url(url: str) -> str:
    return clip(_redact_snippet(url), EVIDENCE_CHARS) if url else "(no url)"


def analyze_postmessage_review(
    documents: "CapturedDocument | Iterable[CapturedDocument] | str | bytes | dict | None",
) -> list[Signal]:
    """Map the postMessage review surface of captured HTML/JS. Sends nothing.

    Accepts one :class:`CapturedDocument` (or raw text / a mapping) or an iterable of
    them. Returns a deterministic, review-priority-sorted list of :class:`Signal`, one
    per ``message`` listener or wildcard ``postMessage`` send worth a review. Evidence
    is redacted and no JavaScript, message or origin is ever produced. Bad input never
    raises: unusable items are counted and reported with an ``input-truncated`` signal.
    """
    if documents is None:
        return []
    if isinstance(documents, (CapturedDocument, str, bytes, bytearray, dict)):
        items: Iterable[Any] = [documents]
    else:
        try:
            items = list(documents)
        except TypeError:
            items = [documents]

    signals: list[Signal] = []
    seen: set[tuple] = set()
    dropped_docs = 0
    ignored = 0
    skipped = 0
    capped = False

    for index, item in enumerate(items):
        if index >= MAX_DOCUMENTS:
            dropped_docs += 1
            continue
        doc = _as_document(item)
        if doc is None:
            ignored += 1
            continue
        if not _is_scannable(doc.content_type):
            skipped += 1
            continue

        text = bound(doc.html, MAX_HTML_CHARS)
        doc_url = "" if doc.url is None else str(doc.url)[:MAX_URL_CHARS].strip()
        doc_label = _safe_url(doc_url)
        content_type = "" if doc.content_type is None else str(doc.content_type)

        listeners, sends, scan_capped = _scan(text)
        if scan_capped:
            capped = True

        for obs in listeners:
            snippet = _safe(text[obs.head:obs.head + _HEAD_SNIPPET], _HEAD_SNIPPET)
            sig = _make_listener_signal(doc_label, content_type, obs, snippet)
            key = (sig.kind, index, obs.line, obs.head)
            if key in seen:
                continue
            seen.add(key)
            if len(signals) >= MAX_SIGNALS:
                capped = True
                break
            signals.append(sig)
        if len(signals) >= MAX_SIGNALS:
            break

        for snd in sends:
            snippet = _safe(text[snd.head:snd.end], _HEAD_SNIPPET)
            key = ("wildcard-target-origin", index, snd.line, snd.head)
            if key in seen:
                continue
            seen.add(key)
            if len(signals) >= MAX_SIGNALS:
                capped = True
                break
            signals.append(_send_signal(doc_label, content_type, snippet, snd.line))
        if len(signals) >= MAX_SIGNALS:
            break

    if dropped_docs or ignored or skipped or capped:
        reasons: list[str] = []
        if dropped_docs:
            reasons.append(f"{dropped_docs} document(s) beyond the first {MAX_DOCUMENTS} were ignored")
        if ignored:
            reasons.append(f"{ignored} input item(s) were not usable documents and were ignored")
        if skipped:
            reasons.append(f"{skipped} document(s) were skipped as a non-HTML/JS content type")
        if capped:
            reasons.append(f"a per-document or signal cap was reached ({MAX_SIGNALS} signals)")
        signals.append(Signal(
            analyzer=ANALYZER,
            kind=f"{ANALYZER}.input-truncated",
            title="postMessage review map is incomplete: input was bounded",
            severity="info",
            confidence=1.0,
            evidence="; ".join(reasons),
            location="input",
            detail={
                "dropped_documents": dropped_docs,
                "ignored_items": ignored,
                "skipped_non_scannable": skipped,
                "cap_reached": capped,
            }))

    signals.sort(key=lambda s: (
        s.kind, s.location, s.evidence,
        repr(sorted(s.detail.items(), key=lambda kv: kv[0]))))
    return sort_signals(signals)


def _make_listener_signal(doc_label: str, content_type: str, obs: _Listener,
                          snippet: str) -> Signal:
    """Build a listener signal from an observation and its already-redacted snippet."""
    handler = obs.handler
    location = clip(f"{doc_label} line {obs.line}", 300)

    if handler.resolved and not obs.origin_check:
        kind = "listener-no-origin-check"
        severity = "medium"
        confidence = 0.5 if handler.form in ("function", "arrow", "string") else 0.4
        title = ("message event listener observed with no origin check in the "
                 "captured handler body")
        observed = [
            "A 'message' event listener is registered in the captured code.",
            f"Its handler is an inline {handler.form.replace('-', ' ')} whose captured "
            "body shows no event.origin / e.origin comparison.",
        ]
        inferred = [
            "A message listener that does not compare the sender origin is a place to "
            "review for cross-origin message handling; this is a priority, not a finding.",
        ]
    else:
        kind = "listener-present"
        severity = "info"
        confidence = 0.3
        title = "message event listener observed; review the handler"
        if not handler.resolved:
            observed = [
                "A 'message' event listener is registered in the captured code.",
                "Its handler is a bare reference whose body is defined elsewhere and was "
                "not resolved from the captured text, so its origin handling is unknown.",
            ]
        else:
            observed = [
                "A 'message' event listener is registered in the captured code.",
                "Its captured handler body already shows an origin comparison; it is "
                "noted for a manual read of how that check is performed.",
            ]
        inferred = [
            "Message listeners are a common place for cross-origin issues and are worth a "
            "manual read regardless; this is a priority, not a finding.",
        ]

    detail = {
        "handler_form": handler.form,
        "handler_resolved": handler.resolved,
        "origin_check_seen": obs.origin_check,
        "line": obs.line,
        "content_type": clip(content_type, 120),
        "observed": observed,
        "inferred": inferred,
        "not_established": [_NOT_ESTABLISHED],
        "next_steps": [_NEXT_LISTENER],
    }
    return Signal(
        analyzer=ANALYZER,
        kind=f"{ANALYZER}.{kind}",
        title=title,
        severity=severity,
        confidence=confidence,
        evidence=snippet,
        location=location,
        detail=detail,
        references=_REFERENCES,
    )
