"""Passive reverse-tabnabbing review map from captured HTML documents.

This analyzer reads HTML the researcher has ALREADY captured against an
authorized, in-scope target (a saved page, one string of markup) and points a
reviewer at the places where a new browsing context is opened in a way that is
worth a reverse-tabnabbing look: an ``<a target="_blank">`` (or a form with
``target="_blank"``) that navigates to an off-origin address without a
``rel`` attribute containing ``noopener``/``noreferrer``, and inline
``window.open(...)`` calls whose captured text carries no ``noopener`` window
feature.

It parses only — with the standard-library HTML tokeniser for the markup and a
bounded, shape-only scan for the inline ``window.open`` calls — and never
fetches, renders, resolves or executes anything. It never authors, rewrites or
suggests JavaScript; a ``window.open`` signal reports the SHAPE of the
researcher's own captured call, clipped and redacted.
**Signals are review priorities, never verdicts.**
The analyzer only flags the researcher's own captured markup so a human can
confirm the opener behaviour by hand; it does not decide that a page is wrong,
and everything shown in ``evidence`` is a captured tag/URL/snippet, clipped and
redacted, never a crafted string the module invented.

What is reported
----------------
* ``tabnabbing.blank-target-no-noopener`` — an ``<a target="_blank">`` or form
  ``target="_blank"`` whose href/action is off-origin and whose ``rel`` does
  not contain ``noopener`` or ``noreferrer`` (a reverse-tabnabbing place to
  review, not an established finding).
* ``tabnabbing.blank-target-cross-origin`` (info) — a ``target="_blank"`` link
  to a different origin, noted for context.
* ``tabnabbing.window-open-no-opener`` (info) — an inline ``window.open(...)``
  call in the captured HTML/script whose captured text shows no ``noopener``
  window feature; flagged by shape only.

Limits
------
* ``severity`` and ``confidence`` rank review effort, not exploitability; the
  analyzer never decides that a page actually leaks ``window.opener`` or that a
  reference is attacker-influenced.
* Cross-origin is judged by *host* only (``urllib.parse``); there is no
  public-suffix list and no port/scheme comparison. When the document URL
  carries no host the relation is "unknown" and said so.
* The ``window.open`` scan is textual and shape-based: it reads the captured
  call text to see whether ``noopener`` appears, it does not parse or run the
  JavaScript, and it never rewrites or proposes a safer call.
* Parsing is tokenisation, not tree construction: anything a script injects at
  runtime is invisible, and malformed markup never raises; it is read as far as
  it tokenises.
* Credentials are redacted from every URL and snippet (userinfo and
  token-shaped parts) before it reaches ``evidence`` or ``detail``.
* Input is bounded (documents, bytes per document, links per document,
  ``window.open`` calls per document, signals); anything past a cap is dropped
  and recorded with a ``tabnabbing.input-truncated`` signal, as is any item
  that is not a usable document.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from html.parser import HTMLParser
from typing import Any, Iterable
from urllib.parse import unquote_plus, urlsplit, urlunsplit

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
    "MAX_DOCUMENTS",
    "MAX_HTML_CHARS",
    "MAX_LINKS_PER_DOC",
    "MAX_SIGNALS",
    "MAX_URL_CHARS",
    "MAX_WINDOW_OPEN_PER_DOC",
    "analyze_tabnabbing",
]

ANALYZER = "tabnabbing"

KINDS = (
    "tabnabbing.blank-target-no-noopener",
    "tabnabbing.blank-target-cross-origin",
    "tabnabbing.window-open-no-opener",
    "tabnabbing.input-truncated",
)

# ----------------------------------------------------------------- input caps
MAX_DOCUMENTS = 500
MAX_HTML_CHARS = MAX_INPUT_CHARS
MAX_LINKS_PER_DOC = 2_000
MAX_WINDOW_OPEN_PER_DOC = 1_000
MAX_SIGNALS = 1_000
MAX_URL_CHARS = 2_048
MAX_ATTRS_PER_TAG = 100
EVIDENCE_CHARS = 200
_WINDOW_OPEN_ARG_SCAN = 600          # chars scanned after "window.open(" for the args

# References ------------------------------------------------------------------------
_REF_TABNAB = (
    "https://owasp.org/www-community/attacks/Reverse_Tabnabbing",
    "https://developer.mozilla.org/en-US/docs/Web/HTML/Attributes/rel/noopener",
)
_REF_WINDOW_OPEN = (
    "https://developer.mozilla.org/en-US/docs/Web/API/Window/open",
    "https://owasp.org/www-community/attacks/Reverse_Tabnabbing",
)

# A rel token that keeps the opened context from reaching window.opener.
_OPENER_GUARDS = frozenset({"noopener", "noreferrer"})

# --------------------------------------------------------------- redaction shapes
_SENSITIVE_QUERY_KEY = re.compile(
    r"(?i)(?:access|refresh|id)?[_\-]?token|api[_\-]?key|secret|passw(?:ord|d)?|pwd"
    r"|session(?:[_\-]?id)?|sessid|auth(?:orization)?|signature|\bsig\b|\bcode\b|jwt"
    r"|bearer|\bkey\b|credential"
)
_TOKEN_RUN = re.compile(r"[A-Za-z0-9+/_\-=.~%]+")


def _token_like(text: str) -> bool:
    """A single value shaped like a credential rather than a path word or slug."""
    t = text.strip()
    if len(t) < 20:
        return False
    has_digit = any(c.isdigit() for c in t)
    has_alpha = any(c.isalpha() for c in t)
    return has_digit and has_alpha and len(set(t)) >= 8


def _safe_query(query: str) -> str:
    if not query:
        return query
    out: list[str] = []
    pairs = query.split("&", 100)
    for pair in pairs[:100]:
        key, sep, value = pair.partition("=")
        if sep and value and (_SENSITIVE_QUERY_KEY.search(key) or _token_like(unquote_plus(value))):
            value = redact(value, 0)
        out.append(key + sep + value)
    if len(query.split("&", 101)) > 100:
        out.append("…")
    return "&".join(out)


def _safe_segment(segment: str) -> str:
    plain = unquote_plus(segment)
    return redact(segment, 0) if _token_like(plain) else segment


def _safe_url(raw: Any, limit: int = EVIDENCE_CHARS) -> str:
    """A captured URL fit for evidence: userinfo dropped, token-like parts masked."""
    text = str(raw)[:MAX_URL_CHARS].strip()
    if not text:
        return ""
    scheme = ""
    head = text.split(":", 1)[0].lower() if ":" in text else ""
    if head and re.fullmatch(r"[a-z][a-z0-9+.\-]*", head) and not text.startswith("//"):
        scheme = head
    if scheme == "data":
        return clip(text.split(",", 1)[0], 60) + ",…"
    if scheme in ("javascript", "vbscript"):
        return clip(scheme + ":…", limit)
    if scheme in ("mailto", "tel", "sms", "callto"):
        return clip(scheme + ":…", limit)
    try:
        parts = urlsplit(text)
    except ValueError:
        return clip(_TOKEN_RUN.sub(lambda m: _safe_segment(m.group(0)), text), limit)
    netloc = parts.netloc
    if "@" in netloc:
        netloc = "…@" + netloc.rsplit("@", 1)[1]
    path = "/".join(_safe_segment(seg) for seg in parts.path.split("/"))
    fragment = parts.fragment
    if "=" in fragment:
        fragment = _safe_query(fragment)
    elif _token_like(unquote_plus(fragment)):
        fragment = redact(fragment, 0)
    try:
        rebuilt = urlunsplit((parts.scheme, netloc, path, _safe_query(parts.query), fragment))
    except ValueError:
        rebuilt = text
    return clip(rebuilt, limit)


def _safe_text(raw: Any, limit: int = EVIDENCE_CHARS) -> str:
    """A captured text snippet fit for evidence: token-like runs masked, clipped."""
    text = str(raw)
    masked = _TOKEN_RUN.sub(lambda m: _safe_segment(m.group(0)), text)
    return clip(masked, limit)


# --------------------------------------------------------------- host comparison

def _host_of(url: str) -> str:
    """Host of an absolute or scheme-relative URL, lower-cased, else ''."""
    candidate = url.strip()
    if candidate.startswith("//"):
        candidate = "https:" + candidate
    try:
        host = urlsplit(candidate).hostname
    except ValueError:
        return ""
    return (host or "").rstrip(".").lower()


def _relation(doc_host: str, res_host: str) -> str:
    """same-origin | cross-origin | unknown, judged by host only."""
    if not res_host:
        return "same-origin"            # relative or hostless (#frag, javascript:, mailto:)
    if not doc_host:
        return "unknown"                # cannot establish same/cross origin
    return "same-origin" if res_host == doc_host else "cross-origin"


# ----------------------------------------------------------------- captured input

@dataclass(frozen=True)
class CapturedDocument:
    """One captured HTML document reduced to what the tabnabbing map reads.

    ``url`` is the address the document was served from (used only to decide the
    document host; it is never fetched). ``html`` is the captured markup
    (``str`` or ``bytes``). ``content_type`` is the recorded type, used only to
    skip a saved response that is plainly not HTML. Nothing here is sent
    anywhere.
    """

    url: str | None = None
    html: Any = None
    content_type: str | None = None


@dataclass(frozen=True)
class _Link:
    tag: str           # a | form
    attr: str          # attribute carrying the navigation target (href | action)
    raw: str           # as written (bounded)
    rel_guard: bool    # rel contains noopener/noreferrer
    line: int


@dataclass(frozen=True)
class _WindowOpen:
    args: str          # captured args text (bounded, redacted later)
    has_guard: bool    # the captured call text shows noopener/noreferrer
    line: int


def _is_html(content_type: Any) -> bool:
    if content_type is None:
        return True
    text = str(content_type).strip().lower()
    if not text:
        return True
    return "html" in text or "xml" in text or text.startswith("text/")


def _is_blank_target(value: Any) -> bool:
    return (str(value or "").strip().lower()) == "_blank"


def _rel_guard(value: Any) -> bool:
    tokens = {t for t in str(value or "").lower().split() if t}
    return bool(tokens & _OPENER_GUARDS)


# --------------------------------------------------------------------- collector

class _Collector(HTMLParser):
    """Tokenise one document and collect its target=_blank navigations."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.links: list[_Link] = []
        self.capped = False

    def handle_startendtag(self, tag, attrs):
        self.handle_starttag(tag, attrs)

    def handle_starttag(self, tag, attrs):
        if len(self.links) >= MAX_LINKS_PER_DOC:
            self.capped = True
            return
        tag = (tag or "").lower()
        if tag not in ("a", "form"):
            return
        amap: dict[str, str | None] = {}
        for name, value in attrs[:MAX_ATTRS_PER_TAG]:
            key = (name or "").lower()
            if key not in amap:          # first occurrence wins, like a browser
                amap[key] = value
        if not _is_blank_target(amap.get("target")):
            return
        attr = "href" if tag == "a" else "action"
        raw = (amap.get(attr) or "").strip()
        if not raw:
            return
        self.links.append(_Link(
            tag=tag,
            attr=attr,
            raw=raw[:MAX_URL_CHARS],
            rel_guard=_rel_guard(amap.get("rel")),
            line=self.getpos()[0],
        ))


_WINDOW_OPEN_HEAD = re.compile(r"(?i)\bwindow\s*\.\s*open\s*\(")


def _window_open_calls(text: str) -> tuple[list[_WindowOpen], bool]:
    """Shape-only scan for inline window.open(...) calls in captured text.

    Reads the captured call text to see whether a ``noopener`` window feature is
    present; it never parses, executes, rewrites or proposes JavaScript.
    """
    out: list[_WindowOpen] = []
    capped = False
    n = len(text)
    for m in _WINDOW_OPEN_HEAD.finditer(text):
        if len(out) >= MAX_WINDOW_OPEN_PER_DOC:
            capped = True
            break
        i = m.end()
        depth = 1
        limit = min(n, i + _WINDOW_OPEN_ARG_SCAN)
        j = i
        while j < limit and depth > 0:
            c = text[j]
            if c == "(":
                depth += 1
            elif c == ")":
                depth -= 1
            j += 1
        end = j - 1 if depth == 0 else j
        args = text[i:end]
        has_guard = bool(_OPENER_GUARDS & {t for t in re.findall(r"[a-z]+", args.lower())})
        out.append(_WindowOpen(
            args=args[:MAX_URL_CHARS],
            has_guard=has_guard,
            line=text.count("\n", 0, m.start()) + 1,
        ))
    return out, capped


def _scan(html: Any) -> tuple[list[_Link], list[_WindowOpen], bool]:
    text = bound(html, MAX_HTML_CHARS)
    collector = _Collector()
    try:
        collector.feed(text)
        collector.close()
    except Exception:                    # noqa: BLE001 - tokeniser never aborts the scan
        pass
    wopen, wcapped = _window_open_calls(text)
    return collector.links, wopen, collector.capped or wcapped


# ------------------------------------------------------------------- signals

_NOT_ESTABLISHED = (
    "Whether the opened context can actually reach window.opener, whether the "
    "navigation target is attacker-influenced, and whether the browser already "
    "severs the opener by default; this signal is a review priority only."
)
_NEXT_LINK = (
    "Confirm by hand whether this target=_blank navigation should carry "
    "rel=noopener (or noreferrer) for the page's threat model; the value shown "
    "is your own captured markup, not a verdict."
)
_NEXT_CROSS = (
    "Review by hand which other origin this new tab opens and whether the page "
    "should open it in a new browsing context at all."
)
_NEXT_WINDOW = (
    "Confirm by hand whether this window.open call should pass a noopener window "
    "feature; the snippet shown is your own captured text, read by shape only, "
    "not a rewritten or suggested call."
)


@dataclass(frozen=True)
class _Decision:
    kind: str
    severity: str
    confidence: float


def _link_decisions(link: _Link, relation: str) -> list[_Decision]:
    out: list[_Decision] = []
    if relation == "same-origin":
        return out                       # same-origin new tab is not a reverse-tabnabbing concern
    if not link.rel_guard:
        if relation == "cross-origin":
            out.append(_Decision("blank-target-no-noopener", "medium", 0.6))
        else:                            # unknown document host
            out.append(_Decision("blank-target-no-noopener", "low", 0.4))
    if relation == "cross-origin":
        out.append(_Decision("blank-target-cross-origin", "info", 0.5))
    return out


_KIND_WORD = {"a": "link", "form": "form"}


def _link_signal(doc_label: str, doc_host: str, content_type: str,
                 link: _Link, dec: _Decision) -> Signal:
    res_host = _host_of(link.raw)
    relation = _relation(doc_host, res_host)
    safe = _safe_url(link.raw)
    tagword = _KIND_WORD.get(link.tag, link.tag)

    observed = [
        f"A <{link.tag}> element carries target=\"_blank\" and navigates via its "
        f"'{link.attr}' attribute.",
    ]
    if res_host:
        observed.append(f"The target host '{clip(res_host, 120)}' is {relation} to "
                        f"the document host '{clip(doc_host, 120) or '(unknown)'}'.")
    if dec.kind == "blank-target-no-noopener":
        observed.append("No rel attribute containing noopener or noreferrer was "
                        "captured on the element.")

    inferred = {
        "blank-target-no-noopener":
            "An off-origin target=_blank navigation without rel=noopener is a place "
            "to review whether the opened context could reach window.opener; this is "
            "not an established finding.",
        "blank-target-cross-origin":
            "A target=_blank navigation to a different origin is noted for context "
            "when reviewing the opener relationship.",
    }[dec.kind]
    next_step = {
        "blank-target-no-noopener": _NEXT_LINK,
        "blank-target-cross-origin": _NEXT_CROSS,
    }[dec.kind]
    title = {
        "blank-target-no-noopener":
            f"Reverse-tabnabbing review: target=_blank {tagword} to an off-origin "
            f"address with no rel=noopener",
        "blank-target-cross-origin":
            f"New-tab context review: target=_blank {tagword} to a different origin",
    }[dec.kind]

    location = clip(f"{doc_label} <{link.tag} {link.attr}> line {link.line}", 300)
    evidence = clip(f"<{link.tag} target=\"_blank\" {link.attr}=\"{safe}\">", EVIDENCE_CHARS)
    detail = {
        "tag": link.tag,
        "attribute": link.attr,
        "target_url": safe,
        "target_host": clip(res_host, 253),
        "document_url": doc_label,
        "document_host": clip(doc_host, 253),
        "relation": relation,
        "rel_has_opener_guard": link.rel_guard,
        "content_type": clip(content_type, 120),
        "line": link.line,
        "observed": observed,
        "inferred": [inferred],
        "not_established": [_NOT_ESTABLISHED],
        "next_steps": [next_step],
    }
    return Signal(
        analyzer=ANALYZER,
        kind=f"{ANALYZER}.{dec.kind}",
        title=clip(title, 200),
        severity=dec.severity,
        confidence=dec.confidence,
        evidence=evidence,
        location=location,
        detail=detail,
        references=_REF_TABNAB,
    )


def _window_open_signal(doc_label: str, content_type: str, call: _WindowOpen) -> Signal:
    safe_args = _safe_text(call.args, EVIDENCE_CHARS)
    evidence = clip(f"window.open({safe_args})", EVIDENCE_CHARS)
    observed = [
        "An inline window.open(...) call was captured in the document text.",
        "The captured call text shows no noopener (or noreferrer) window feature.",
    ]
    inferred = (
        "A window.open call whose captured text carries no noopener feature is a "
        "place to review whether the opened context could reach window.opener; "
        "this is read by shape only and is not an established finding."
    )
    location = clip(f"{doc_label} window.open(...) line {call.line}", 300)
    detail = {
        "call_args": safe_args,
        "has_opener_guard": call.has_guard,
        "document_url": doc_label,
        "content_type": clip(content_type, 120),
        "line": call.line,
        "observed": observed,
        "inferred": [inferred],
        "not_established": [_NOT_ESTABLISHED],
        "next_steps": [_NEXT_WINDOW],
    }
    return Signal(
        analyzer=ANALYZER,
        kind=f"{ANALYZER}.window-open-no-opener",
        title="New-tab context review: inline window.open with no noopener feature",
        severity="info",
        confidence=0.4,
        evidence=evidence,
        location=location,
        detail=detail,
        references=_REF_WINDOW_OPEN,
    )


# ------------------------------------------------------------- input coercion

def _as_document(item: Any) -> CapturedDocument | None:
    """Coerce one input item to a CapturedDocument, or None when it is unusable."""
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


def analyze_tabnabbing(
    documents: "CapturedDocument | Iterable[CapturedDocument] | str | bytes | dict | None",
) -> list[Signal]:
    """Map the reverse-tabnabbing review surface of captured HTML. Sends nothing.

    Accepts one :class:`CapturedDocument` (or raw markup / a mapping) or an
    iterable of them. Returns a deterministic, review-priority-sorted list of
    :class:`Signal`, one per target=_blank navigation or inline ``window.open``
    worth an opener review. Evidence is redacted and no payload or JavaScript is
    ever produced. Bad input never raises: unusable items are counted and
    reported with an ``input-truncated`` signal.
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
    skipped_non_html = 0
    capped = False

    for index, item in enumerate(items):
        if index >= MAX_DOCUMENTS:
            dropped_docs += 1
            continue
        doc = _as_document(item)
        if doc is None:
            ignored += 1
            continue
        if not _is_html(doc.content_type):
            skipped_non_html += 1
            continue

        doc_url = "" if doc.url is None else str(doc.url)[:MAX_URL_CHARS].strip()
        doc_label = _safe_url(doc_url) if doc_url else "(no url)"
        doc_host = _host_of(doc_url) if doc_url else ""
        content_type = "" if doc.content_type is None else str(doc.content_type)

        links, wopen, scan_capped = _scan(doc.html)
        if scan_capped:
            capped = True

        for link in links:
            relation = _relation(doc_host, _host_of(link.raw))
            for dec in _link_decisions(link, relation):
                key = (dec.kind, index, link.tag, link.attr, _safe_url(link.raw), link.line)
                if key in seen:
                    continue
                seen.add(key)
                if len(signals) >= MAX_SIGNALS:
                    capped = True
                    break
                signals.append(_link_signal(doc_label, doc_host, content_type, link, dec))
            if len(signals) >= MAX_SIGNALS:
                capped = True
                break

        if len(signals) < MAX_SIGNALS:
            for call in wopen:
                if call.has_guard:
                    continue
                key = ("window-open-no-opener", index, call.line, _safe_text(call.args))
                if key in seen:
                    continue
                seen.add(key)
                if len(signals) >= MAX_SIGNALS:
                    capped = True
                    break
                signals.append(_window_open_signal(doc_label, content_type, call))

        if len(signals) >= MAX_SIGNALS:
            break

    if dropped_docs or ignored or capped or skipped_non_html:
        reasons: list[str] = []
        if dropped_docs:
            reasons.append(f"{dropped_docs} document(s) beyond the first {MAX_DOCUMENTS} were ignored")
        if ignored:
            reasons.append(f"{ignored} input item(s) were not usable documents and were ignored")
        if skipped_non_html:
            reasons.append(f"{skipped_non_html} document(s) were skipped as a non-HTML content type")
        if capped:
            reasons.append(f"a per-document or signal cap was reached ({MAX_SIGNALS} signals)")
        signals.append(Signal(
            analyzer=ANALYZER,
            kind=f"{ANALYZER}.input-truncated",
            title="Tabnabbing map is incomplete: input was bounded",
            severity="info",
            confidence=1.0,
            evidence="; ".join(reasons),
            location="input",
            detail={
                "dropped_documents": dropped_docs,
                "ignored_items": ignored,
                "skipped_non_html": skipped_non_html,
                "cap_reached": capped,
            }))

    signals.sort(key=lambda s: (
        s.kind, s.location, s.evidence,
        repr(sorted(s.detail.items(), key=lambda kv: kv[0]))))
    return sort_signals(signals)
