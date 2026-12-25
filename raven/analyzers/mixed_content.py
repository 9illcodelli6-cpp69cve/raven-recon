"""Passive mixed-content review map from captured HTML documents.

Golden rule
-----------
**Signals are review priorities, never verdicts.** This analyzer reads HTML the
researcher has ALREADY captured against an authorized, in-scope target (a saved
page, one string of markup) and, *only when the document was served over
``https``*, points a reviewer at the subresources the markup loads over plain
``http://`` — classic mixed content. It never claims a page is insecure or that
a browser loads, blocks or upgrades anything; it only flags the researcher's own
captured markup so a human can confirm the loading behaviour by hand.

Scope
-----
This module reviews one thing and one thing only: ``http://`` (and
protocol-relative ``//host``) subresources referenced by an ``https`` document.
It deliberately does **not** repeat ``resource_integrity.py`` (which reviews
Subresource-Integrity hashes and third-party hosts) or ``iframe_embed.py``
(which reviews embedded-frame sandbox / allow posture). Every kind here lives in
its own ``mixed_content.*`` namespace and carries no SRI, host-trust or
frame-capability judgement.

What is reported
----------------
* ``mixed_content.active`` — an ``https`` page references an ``http://`` resource
  the browser treats as *active* content: ``<script src>``,
  ``<link rel=stylesheet href>``, ``<iframe src>``, or a ``<form action>``
  (the higher review priority).
* ``mixed_content.passive`` — an ``https`` page references an ``http://``
  resource the browser treats as *passive* content: ``<img>`` / ``<audio>`` /
  ``<video>`` / ``<source>`` ``src`` (the lower review priority).
* ``mixed_content.protocol-relative`` (info) — an ``https`` page references a
  protocol-relative (``//host``) subresource, which resolves to the page scheme;
  noted for review, informational.

Limits
------
* Offline and pure: ``re`` and ``urllib.parse`` (string parsing) plus the
  ``raven`` package only. There is NO HTML/XML parser here — the markup is
  scanned with regular expressions on bounded text. Nothing is fetched,
  rendered, resolved or executed.
* Detection-only: every ``evidence`` string is the researcher's own captured
  markup, clipped and credential-masked. No payload is ever generated.
* The subject is the subresource *scheme* only, compared with ``urllib.parse``;
  host is never used to decide mixed content (an ``http`` reference is mixed
  content whatever its host). Relative, ``https``, ``data:``, ``blob:`` and
  ``mailto:`` references are not mixed content and are not flagged.
* Only an ``https`` document is in scope: an ``http`` page (or one with no
  recorded URL) is not mixed content, so it yields no signals.
* ``severity`` / ``confidence`` rank review effort, not exploitability; the
  analyzer never decides that a browser actually loads or blocks a resource.
* Scanning is regex tokenisation, not tree construction: anything a script
  injects is invisible, and malformed markup never raises — it is scanned as far
  as it reads.
* All input is bounded (documents, bytes per document, resources per document,
  signals); anything past a cap is dropped and recorded with a
  ``mixed_content.input-truncated`` signal, as is any item that is not a usable
  document.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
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
    "KINDS",
    "MAX_DOCUMENTS",
    "MAX_HTML_CHARS",
    "MAX_RESOURCES_PER_DOC",
    "MAX_SIGNALS",
    "MAX_URL_CHARS",
    "CapturedDocument",
    "analyze_mixed_content",
]

ANALYZER = "mixed_content"

#: Every ``mixed_content.*`` kind this analyzer can emit.
KINDS = (
    "mixed_content.active",
    "mixed_content.passive",
    "mixed_content.protocol-relative",
    "mixed_content.input-truncated",
)

# ----------------------------------------------------------------- input caps
MAX_DOCUMENTS = 500
MAX_HTML_CHARS = MAX_INPUT_CHARS
MAX_RESOURCES_PER_DOC = 2_000
MAX_SIGNALS = 1_000
MAX_URL_CHARS = 2_048
EVIDENCE_CHARS = 200

# References --------------------------------------------------------------------------
_REF_MIXED = ("https://developer.mozilla.org/en-US/docs/Web/Security/Mixed_content",)
_REF_TLS = (
    "https://cheatsheetseries.owasp.org/cheatsheets/"
    "Transport_Layer_Protection_Cheat_Sheet.html",
)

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


# --------------------------------------------------------------- scheme / host parsing

def _scheme_of(url: str) -> str:
    """Explicit scheme of a URL, lower-cased, else '' (scheme-relative/relative)."""
    text = url.strip()
    if text.startswith("//"):
        return ""
    try:
        return urlsplit(text).scheme.lower()
    except ValueError:
        return ""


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


def _is_protocol_relative(url: str) -> bool:
    """A protocol-relative reference (``//host/…``), which adopts the page scheme."""
    return url.strip().startswith("//")


# ----------------------------------------------------------------- captured input

@dataclass(frozen=True)
class CapturedDocument:
    """One captured HTML document reduced to what the mixed-content map reads.

    ``url`` is the address the document was served from (used only to decide the
    document scheme/host; it is never fetched). ``html`` is the captured markup
    (``str`` or ``bytes``). ``content_type`` is the recorded type, used only to
    skip a saved response that is plainly not HTML. Nothing here is sent
    anywhere.
    """

    url: str | None = None
    html: Any = None
    content_type: str | None = None


@dataclass(frozen=True)
class _Resource:
    kind: str          # script | stylesheet | iframe | form-action | img | audio | video | source
    tag: str           # tag name as matched
    attr: str          # attribute that carried the reference
    raw: str           # as written (bounded)
    priority: str      # "active" | "passive"
    line: int


def _is_html(content_type: Any) -> bool:
    if content_type is None:
        return True
    text = str(content_type).strip().lower()
    if not text:
        return True
    return "html" in text or "xml" in text or text.startswith("text/")


# --------------------------------------------------------------------- regex scan
# Open tags for the elements that carry a subresource reference. The body matcher
# allows quoted strings so a '>' inside an attribute value does not end the tag.
_TAG_RE = re.compile(
    r"<\s*(script|link|iframe|form|img|audio|video|source)\b"
    r"((?:[^>\"']|\"[^\"]*\"|'[^']*')*)>",
    re.IGNORECASE | re.DOTALL,
)

# active = higher review priority, passive = lower. ``link`` needs rel=stylesheet.
_ACTIVE_SRC = {"script": "src", "iframe": "src"}
_PASSIVE_SRC = {"img": "src", "audio": "src", "video": "src", "source": "src"}


def _attr_value(body: str, name: str) -> str | None:
    """First value of attribute ``name`` in a tag body, or ``None`` when absent.

    Matches ``name="v"`` / ``name='v'`` / ``name=v``; a bare attribute yields
    ``""``. The preceding character must be the start, whitespace or a slash so
    that ``data-src`` does not match ``src``.
    """
    m = re.search(
        r"(?is)(?:^|[\s/])" + re.escape(name) +
        r"(?:\s*=\s*(?:\"([^\"]*)\"|'([^']*)'|([^\s\"'`=<>]+)))?(?=[\s/>]|$)",
        body,
    )
    if not m:
        return None
    for group in m.groups():
        if group is not None:
            return group
    return ""


def _resource_from(tag: str, body: str, line: int) -> _Resource | None:
    if tag in _ACTIVE_SRC:
        raw = (_attr_value(body, _ACTIVE_SRC[tag]) or "").strip()
        if raw:
            return _Resource(tag, tag, _ACTIVE_SRC[tag], raw[:MAX_URL_CHARS], "active", line)
    elif tag == "form":
        raw = (_attr_value(body, "action") or "").strip()
        if raw:
            return _Resource("form-action", "form", "action", raw[:MAX_URL_CHARS], "active", line)
    elif tag == "link":
        rel = (_attr_value(body, "rel") or "").lower().split()
        if "stylesheet" in rel:
            raw = (_attr_value(body, "href") or "").strip()
            if raw:
                return _Resource("stylesheet", "link", "href", raw[:MAX_URL_CHARS], "active", line)
    elif tag in _PASSIVE_SRC:
        raw = (_attr_value(body, _PASSIVE_SRC[tag]) or "").strip()
        if raw:
            return _Resource(tag, tag, _PASSIVE_SRC[tag], raw[:MAX_URL_CHARS], "passive", line)
    return None


def _collect(html: Any) -> tuple[list[_Resource], bool]:
    """Scan bounded markup with regex, returning its subresources and a cap flag."""
    text = bound(html, MAX_HTML_CHARS)
    resources: list[_Resource] = []
    capped = False
    for m in _TAG_RE.finditer(text):
        if len(resources) >= MAX_RESOURCES_PER_DOC:
            capped = True
            break
        tag = (m.group(1) or "").lower()
        body = m.group(2) or ""
        line = text.count("\n", 0, m.start()) + 1
        rec = _resource_from(tag, body, line)
        if rec is not None:
            resources.append(rec)
    return resources, capped


# ------------------------------------------------------------------- decision

def _decision(res: _Resource) -> str | None:
    """Which ``mixed_content`` kind this subresource is, or ``None`` when clean.

    Called only for a document already known to be ``https``.
    """
    raw = res.raw.strip()
    if _is_protocol_relative(raw):
        return "protocol-relative"
    if _scheme_of(raw) == "http":
        return res.priority          # "active" | "passive"
    return None


# --------------------------------------------------------------------- signals

_NOT_ESTABLISHED = (
    "Whether the browser actually loads, blocks or upgrades this reference on the "
    "https page, and whether the reference is attacker-influenced; this signal is "
    "a review priority only."
)

_KIND_WORD = {
    "script": "script",
    "stylesheet": "stylesheet",
    "iframe": "iframe",
    "form-action": "form action",
    "img": "image",
    "audio": "audio resource",
    "video": "video resource",
    "source": "media source",
}

_META = {
    "active": {
        "severity": "medium",
        "confidence": 0.8,
        "title": "Mixed-content review: https page references an http {word} as active content",
        "scheme_note": "The reference uses an http scheme while the document URL uses https.",
        "inferred": (
            "An http reference the browser treats as active content on an https "
            "page is a place to review how it is loaded or blocked; this is not an "
            "established finding."
        ),
        "next": (
            "Confirm by hand whether this http reference is reached from the https "
            "page and how the browser treats it; the value shown is your own "
            "captured markup, not an attack string."
        ),
        "refs": _REF_MIXED + _REF_TLS,
    },
    "passive": {
        "severity": "low",
        "confidence": 0.6,
        "title": "Mixed-content review: https page references an http {word} as passive content",
        "scheme_note": "The reference uses an http scheme while the document URL uses https.",
        "inferred": (
            "An http reference the browser treats as passive content on an https "
            "page is a place to review how it is loaded or blocked; this is not an "
            "established finding."
        ),
        "next": (
            "Confirm by hand whether this http reference is reached from the https "
            "page and how the browser treats it; the value shown is your own "
            "captured markup, not an attack string."
        ),
        "refs": _REF_MIXED,
    },
    "protocol-relative": {
        "severity": "info",
        "confidence": 0.5,
        "title": "Mixed-content review: https page references a protocol-relative {word}",
        "scheme_note": "The reference is protocol-relative (//host) and adopts the page scheme.",
        "inferred": (
            "A protocol-relative reference resolves to the scheme the page is "
            "served over, so it loads over http when the page is reached over "
            "http; this is a place to note for review, not an established finding."
        ),
        "next": (
            "Review by hand whether this reference should name an explicit https "
            "scheme; the value shown is your own captured markup, not an attack "
            "string."
        ),
        "refs": _REF_MIXED,
    },
}

_DECISION_KIND = {
    "active": "mixed_content.active",
    "passive": "mixed_content.passive",
    "protocol-relative": "mixed_content.protocol-relative",
}


def _make_signal(doc_label: str, doc_host: str, doc_scheme: str, content_type: str,
                 res: _Resource, decision: str) -> Signal:
    meta = _META[decision]
    word = _KIND_WORD.get(res.kind, res.kind)
    safe = _safe_url(res.raw)
    res_scheme = _scheme_of(res.raw)
    protocol_relative = _is_protocol_relative(res.raw)

    tag_repr = f'<{res.tag} {res.attr}="{safe}">'
    evidence = clip(f"{tag_repr} on {doc_label}", EVIDENCE_CHARS)
    location = clip(f"{doc_label} <{res.tag} {res.attr}> line {res.line}", 300)
    title = clip(meta["title"].format(word=word), 200)

    observed = [
        f"A <{res.tag}> element references a {word} via its '{res.attr}' attribute.",
        meta["scheme_note"],
    ]
    detail = {
        "kind": res.kind,
        "tag": res.tag,
        "attribute": res.attr,
        "priority": res.priority,
        "resource_url": safe,
        "resource_scheme": clip(res_scheme, 24),
        "protocol_relative": protocol_relative,
        "document_url": doc_label,
        "document_host": clip(doc_host, 253),
        "document_scheme": clip(doc_scheme, 24),
        "content_type": clip(content_type, 120),
        "line": res.line,
        "observed": observed,
        "inferred": [meta["inferred"]],
        "not_established": [_NOT_ESTABLISHED],
        "next_steps": [meta["next"]],
    }
    return Signal(
        analyzer=ANALYZER,
        kind=_DECISION_KIND[decision],
        title=title,
        severity=meta["severity"],
        confidence=meta["confidence"],
        evidence=evidence,
        location=location,
        detail=detail,
        references=meta["refs"],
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


def analyze_mixed_content(
    documents: "CapturedDocument | Iterable[CapturedDocument] | str | bytes | dict | None",
) -> list[Signal]:
    """Map the mixed-content review surface of captured HTML. Sends nothing.

    Accepts one :class:`CapturedDocument` (or raw markup / a mapping) or an
    iterable of them. For every ``https`` document, returns a deterministic,
    review-priority-sorted list of :class:`Signal`, one per ``http://`` or
    protocol-relative subresource worth a review. A non-``https`` document (or
    one with no recorded URL) is not mixed content and yields no signals.
    Evidence is redacted and no payload is ever produced. Bad input never raises:
    unusable items are counted and reported with an ``input-truncated`` signal.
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
        doc_scheme = _scheme_of(doc_url) if doc_url else ""
        # Only an https document can carry mixed content; everything else is
        # not applicable and is skipped silently (no signal).
        if doc_scheme != "https":
            continue

        doc_label = _safe_url(doc_url)
        doc_host = _host_of(doc_url)
        content_type = "" if doc.content_type is None else str(doc.content_type)

        try:
            resources, res_capped = _collect(doc.html)
        except Exception:                # noqa: BLE001 - never raise on bad input
            ignored += 1
            continue
        if res_capped:
            capped = True

        for res in resources:
            decision = _decision(res)
            if decision is None:
                continue
            safe = _safe_url(res.raw)
            key = (_DECISION_KIND[decision], index, res.tag, res.attr, safe, res.line)
            if key in seen:
                continue
            seen.add(key)
            if len(signals) >= MAX_SIGNALS:
                capped = True
                break
            signals.append(_make_signal(doc_label, doc_host, doc_scheme,
                                         content_type, res, decision))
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
            kind="mixed_content.input-truncated",
            title="Mixed-content map is incomplete: input was bounded",
            severity="info",
            confidence=1.0,
            evidence="; ".join(reasons),
            location="input",
            detail={
                "dropped_documents": dropped_docs,
                "ignored_items": ignored,
                "skipped_non_html": skipped_non_html,
                "cap_reached": capped,
                "max_documents": MAX_DOCUMENTS,
                "max_resources_per_doc": MAX_RESOURCES_PER_DOC,
                "max_signals": MAX_SIGNALS,
            },
            references=_REF_MIXED,
        ))

    signals.sort(key=lambda s: (
        s.kind, s.location, s.evidence,
        repr(sorted(s.detail.items(), key=lambda kv: kv[0]))))
    return sort_signals(signals)
