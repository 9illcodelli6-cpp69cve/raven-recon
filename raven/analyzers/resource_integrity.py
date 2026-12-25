"""Passive subresource-trust review map from captured HTML documents.

This analyzer reads HTML the researcher has ALREADY captured against an
authorized, in-scope target (a saved page, one string of markup) and points a
reviewer at the subresources whose *trust posture* is worth a look: external
``<script>`` / ``<link rel=stylesheet>`` references loaded cross-origin without
Subresource Integrity (SRI), ``http://`` subresources on an ``https`` page
(mixed content), third-party resources served from a different host, and
elements that carry an ``integrity`` attribute but no ``crossorigin``.

It parses only — with the standard-library HTML tokeniser — and never fetches,
renders, resolves or executes anything.
**Signals are review priorities, never verdicts.**
The analyzer only flags the researcher's own captured markup so a
human can confirm the loading behaviour by hand; it does not decide that a page
is wrong, and everything shown in ``evidence`` is a captured URL, clipped and
redacted, never a crafted string the module invented.

What is reported
----------------
* ``resource_integrity.sri-missing`` — an external ``<script src>`` or
  ``<link rel=stylesheet href>`` loaded cross-origin with no ``integrity``
  attribute (a place to review, not an established finding).
* ``resource_integrity.mixed-content`` — an ``https`` page (per the document
  URL) references an ``http://`` subresource (script / link / img / iframe /
  form action).
* ``resource_integrity.offsite-resource`` (info) — a subresource host differs
  from the document host (a third-party resource worth noting).
* ``resource_integrity.sri-no-crossorigin`` — an element carries an
  ``integrity`` attribute but no ``crossorigin`` attribute.

Limits
------
* ``severity`` and ``confidence`` rank review effort, not exploitability; the
  analyzer never decides that a browser trusts, blocks or upgrades a resource.
* Cross-origin is judged by *host* only (``urllib.parse``); there is no
  public-suffix list and no port/scheme comparison for the offsite label. When
  the document URL carries no host the relation is "unknown" and said so.
* Parsing is tokenisation, not tree construction: anything a script injects is
  invisible, and the standard tokeniser's recovery differs between Python patch
  levels. Malformed markup never raises; it is parsed as far as it reads.
* Credentials are redacted from every URL (userinfo and token-shaped query
  values) before it reaches ``evidence`` or ``detail``.
* Input is bounded (documents, bytes per document, resources per document,
  signals); anything past a cap is dropped and recorded with a
  ``resource_integrity.input-truncated`` signal, as is any item that is not a
  usable document.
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
    "MAX_RESOURCES_PER_DOC",
    "MAX_SIGNALS",
    "MAX_URL_CHARS",
    "analyze_resource_integrity",
]

ANALYZER = "resource_integrity"

KINDS = (
    "resource_integrity.sri-missing",
    "resource_integrity.mixed-content",
    "resource_integrity.offsite-resource",
    "resource_integrity.sri-no-crossorigin",
    "resource_integrity.input-truncated",
)

# ----------------------------------------------------------------- input caps
MAX_DOCUMENTS = 500
MAX_HTML_CHARS = MAX_INPUT_CHARS
MAX_RESOURCES_PER_DOC = 2_000
MAX_SIGNALS = 1_000
MAX_URL_CHARS = 2_048
MAX_ATTRS_PER_TAG = 100
EVIDENCE_CHARS = 200

# References --------------------------------------------------------------------------
_REF_SRI = ("https://developer.mozilla.org/en-US/docs/Web/Security/Subresource_Integrity",)
_REF_MIXED = ("https://developer.mozilla.org/en-US/docs/Web/Security/Mixed_content",)
_REF_OFFSITE = (
    "https://cheatsheetseries.owasp.org/cheatsheets/"
    "Third_Party_Javascript_Management_Cheat_Sheet.html",
)

# Subresource kinds this map reads, keyed by the attribute that carries the URL.
# "sri" marks the kinds for which Subresource Integrity is meaningful; "active"
# marks the kinds whose mixed-content load is the higher review priority.
_SRIABLE = frozenset({"script", "stylesheet"})
_ACTIVE_MIXED = frozenset({"script", "stylesheet", "iframe", "form-action"})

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


def _scheme_of(url: str) -> str:
    """Explicit scheme of a URL, lower-cased, else '' (scheme-relative/relative)."""
    text = url.strip()
    if text.startswith("//"):
        return ""
    try:
        return urlsplit(text).scheme.lower()
    except ValueError:
        return ""


def _relation(doc_host: str, res_host: str) -> str:
    """same-origin | cross-origin | unknown, judged by host only."""
    if not res_host:
        return "same-origin"            # relative or hostless (data:, blob:, #frag)
    if not doc_host:
        return "unknown"                # cannot establish same/cross origin
    return "same-origin" if res_host == doc_host else "cross-origin"


# ----------------------------------------------------------------- captured input

@dataclass(frozen=True)
class CapturedDocument:
    """One captured HTML document reduced to what the subresource map reads.

    ``url`` is the address the document was served from (used only to decide the
    document host and scheme; it is never fetched). ``html`` is the captured
    markup (``str`` or ``bytes``). ``content_type`` is the recorded type, used
    only to skip a saved response that is plainly not HTML. Nothing here is sent
    anywhere.
    """

    url: str | None = None
    html: Any = None
    content_type: str | None = None


@dataclass(frozen=True)
class _Resource:
    kind: str          # script | stylesheet | link | image | iframe | form-action
    tag: str
    attr: str          # attribute that carried the reference
    raw: str           # as written (bounded)
    has_integrity: bool
    has_crossorigin: bool
    line: int


def _is_html(content_type: Any) -> bool:
    if content_type is None:
        return True
    text = str(content_type).strip().lower()
    if not text:
        return True
    return "html" in text or "xml" in text or text.startswith("text/")


# --------------------------------------------------------------------- collector

class _Collector(HTMLParser):
    """Tokenise one document and collect its trust-relevant subresources."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.resources: list[_Resource] = []
        self.capped = False

    def handle_startendtag(self, tag, attrs):
        self.handle_starttag(tag, attrs)

    def handle_starttag(self, tag, attrs):
        if len(self.resources) >= MAX_RESOURCES_PER_DOC:
            self.capped = True
            return
        tag = (tag or "").lower()
        if tag not in ("script", "link", "img", "iframe", "form"):
            return
        amap: dict[str, str | None] = {}
        for name, value in attrs[:MAX_ATTRS_PER_TAG]:
            key = (name or "").lower()
            if key not in amap:          # first occurrence wins, like a browser
                amap[key] = value
        line = self.getpos()[0]
        has_integrity = bool((amap.get("integrity") or "").strip())
        has_crossorigin = "crossorigin" in amap
        rec: _Resource | None = None

        if tag == "script":
            src = (amap.get("src") or "").strip()
            if src:
                rec = _Resource("script", "script", "src", src[:MAX_URL_CHARS],
                                has_integrity, has_crossorigin, line)
        elif tag == "link":
            href = (amap.get("href") or "").strip()
            if href:
                rel = (amap.get("rel") or "").lower().split()
                kind = "stylesheet" if "stylesheet" in rel else "link"
                rec = _Resource(kind, "link", "href", href[:MAX_URL_CHARS],
                                has_integrity, has_crossorigin, line)
        elif tag == "img":
            src = (amap.get("src") or "").strip()
            if src:
                rec = _Resource("image", "img", "src", src[:MAX_URL_CHARS],
                                has_integrity, has_crossorigin, line)
        elif tag == "iframe":
            src = (amap.get("src") or "").strip()
            if src:
                rec = _Resource("iframe", "iframe", "src", src[:MAX_URL_CHARS],
                                has_integrity, has_crossorigin, line)
        elif tag == "form":
            action = (amap.get("action") or "").strip()
            if action:
                rec = _Resource("form-action", "form", "action", action[:MAX_URL_CHARS],
                                has_integrity, has_crossorigin, line)

        if rec is not None:
            self.resources.append(rec)


def _collect(html: Any) -> tuple[list[_Resource], bool]:
    text = bound(html, MAX_HTML_CHARS)
    collector = _Collector()
    try:
        collector.feed(text)
        collector.close()
    except Exception:                    # noqa: BLE001 - tokeniser never aborts the scan
        pass
    return collector.resources, collector.capped


# ------------------------------------------------------------------- signals

_NOT_ESTABLISHED = (
    "Whether the browser actually trusts, blocks or upgrades this resource, and "
    "whether the reference is attacker-influenced; this signal is a review "
    "priority only."
)
_NEXT_SRI = (
    "Confirm by hand whether this cross-origin resource should carry an "
    "integrity (and crossorigin) attribute for the page's threat model; the "
    "value shown is your own captured markup, not a verdict."
)
_NEXT_MIXED = (
    "Confirm by hand how the page loads over https whether this http reference "
    "is reached and how the browser treats it."
)
_NEXT_OFFSITE = (
    "Review by hand what this third-party host is and whether the page should "
    "depend on it."
)


@dataclass(frozen=True)
class _Decision:
    kind: str
    severity: str
    confidence: float
    references: tuple


def _decisions(res: _Resource, doc_host: str, doc_scheme: str) -> list[_Decision]:
    res_host = _host_of(res.raw)
    res_scheme = _scheme_of(res.raw)
    relation = _relation(doc_host, res_host)
    out: list[_Decision] = []

    # Mixed content: https document, explicit http:// subresource.
    if doc_scheme == "https" and res_scheme == "http":
        if res.kind in _ACTIVE_MIXED:
            out.append(_Decision("mixed-content", "medium", 0.8, _REF_MIXED))
        else:
            out.append(_Decision("mixed-content", "low", 0.6, _REF_MIXED))

    if res.kind in _SRIABLE:
        if relation in ("cross-origin", "unknown") and not res.has_integrity:
            if relation == "cross-origin":
                out.append(_Decision("sri-missing", "medium", 0.6, _REF_SRI))
            else:
                out.append(_Decision("sri-missing", "low", 0.4, _REF_SRI))
        if res.has_integrity and not res.has_crossorigin:
            out.append(_Decision("sri-no-crossorigin", "low", 0.5, _REF_SRI))
    elif relation == "cross-origin":
        # Non-SRI subresources: note the third-party host for review.
        out.append(_Decision("offsite-resource", "info", 0.5, _REF_OFFSITE))

    return out


_TITLE = {
    "sri-missing":
        "Subresource integrity review: cross-origin {kind} with no integrity attribute",
    "mixed-content":
        "Mixed-content review: https page references an http {kind}",
    "offsite-resource":
        "Third-party resource review: {kind} served from a different host",
    "sri-no-crossorigin":
        "Subresource integrity review: {kind} has integrity but no crossorigin attribute",
}
_KIND_WORD = {
    "script": "script", "stylesheet": "stylesheet", "link": "link",
    "image": "image", "iframe": "iframe", "form-action": "form action",
}


def _make_signal(doc_label: str, doc_host: str, doc_scheme: str, content_type: str,
                 res: _Resource, dec: _Decision) -> Signal:
    res_host = _host_of(res.raw)
    res_scheme = _scheme_of(res.raw)
    relation = _relation(doc_host, res_host)
    safe = _safe_url(res.raw)
    word = _KIND_WORD.get(res.kind, res.kind)

    observed = [
        f"A <{res.tag}> element references a {word} via its '{res.attr}' attribute.",
    ]
    if res_host:
        observed.append(f"The reference host '{clip(res_host, 120)}' is "
                        f"{relation} to the document host "
                        f"'{clip(doc_host, 120) or '(unknown)'}'.")
    if dec.kind == "mixed-content":
        observed.append("The reference uses an http scheme while the document "
                        "URL uses https.")
    if dec.kind == "sri-missing":
        observed.append("No integrity (SRI) attribute was captured on the element.")
    if dec.kind == "sri-no-crossorigin":
        observed.append("An integrity attribute was captured, but no crossorigin "
                        "attribute was.")

    inferred = {
        "sri-missing": "A cross-origin script or stylesheet with no SRI is a place "
                       "to review the page's trust in that host; this is not an "
                       "established finding.",
        "mixed-content": "An http reference on an https page is a place to review "
                         "how the browser loads or blocks it; this is not an "
                         "established finding.",
        "offsite-resource": "A resource from a different host is a third-party "
                            "dependency worth noting for review.",
        "sri-no-crossorigin": "An integrity check needs a crossorigin attribute to "
                             "apply to a cross-origin fetch; this is a place to "
                             "review, not a verdict.",
    }[dec.kind]
    next_step = {
        "sri-missing": _NEXT_SRI,
        "sri-no-crossorigin": _NEXT_SRI,
        "mixed-content": _NEXT_MIXED,
        "offsite-resource": _NEXT_OFFSITE,
    }[dec.kind]

    location = clip(f"{doc_label} <{res.tag} {res.attr}> line {res.line}", 300)
    evidence = clip(f"<{res.tag} {res.attr}=\"{safe}\">", EVIDENCE_CHARS)
    title = clip(_TITLE[dec.kind].format(kind=word), 200)
    detail = {
        "kind": res.kind,
        "tag": res.tag,
        "attribute": res.attr,
        "resource_url": safe,
        "resource_host": clip(res_host, 253),
        "resource_scheme": clip(res_scheme, 24),
        "document_url": doc_label,
        "document_host": clip(doc_host, 253),
        "document_scheme": clip(doc_scheme, 24),
        "relation": relation,
        "has_integrity": res.has_integrity,
        "has_crossorigin": res.has_crossorigin,
        "content_type": clip(content_type, 120),
        "line": res.line,
        "observed": observed,
        "inferred": [inferred],
        "not_established": [_NOT_ESTABLISHED],
        "next_steps": [next_step],
    }
    return Signal(
        analyzer=ANALYZER,
        kind=f"{ANALYZER}.{dec.kind}",
        title=title,
        severity=dec.severity,
        confidence=dec.confidence,
        evidence=evidence,
        location=location,
        detail=detail,
        references=dec.references,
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


def analyze_resource_integrity(
    documents: "CapturedDocument | Iterable[CapturedDocument] | str | bytes | dict | None",
) -> list[Signal]:
    """Map the subresource-trust review surface of captured HTML. Sends nothing.

    Accepts one :class:`CapturedDocument` (or raw markup / a mapping) or an
    iterable of them. Returns a deterministic, review-priority-sorted list of
    :class:`Signal`, one per subresource worth a trust review. Evidence is
    redacted and no payload is ever produced. Bad input never raises: unusable
    items are counted and reported with an ``input-truncated`` signal.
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
        doc_scheme = _scheme_of(doc_url) if doc_url else ""
        content_type = "" if doc.content_type is None else str(doc.content_type)

        resources, res_capped = _collect(doc.html)
        if res_capped:
            capped = True
        for res in resources:
            for dec in _decisions(res, doc_host, doc_scheme):
                key = (dec.kind, index, res.tag, res.attr, _safe_url(res.raw), res.line)
                if key in seen:
                    continue
                seen.add(key)
                if len(signals) >= MAX_SIGNALS:
                    capped = True
                    break
                signals.append(_make_signal(doc_label, doc_host, doc_scheme,
                                             content_type, res, dec))
            if len(signals) >= MAX_SIGNALS:
                capped = True
                break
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
            title="Subresource map is incomplete: input was bounded",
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
