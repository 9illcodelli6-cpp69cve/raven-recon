"""Client-side / DOM redirect review surface from captured documents.

This analyzer reads documents the operator has ALREADY captured (a page's HTML or
a JavaScript bundle's text, with the URL it was served from) and points out the
*client-side* redirect surface a reviewer should look at first: JavaScript that
drives a navigation sink (``location`` / ``location.href`` assignment,
``location.assign(...)``, ``location.replace(...)``, ``window.open(...)``) from a
user-controllable source shape (``location.search``, ``location.hash``,
``document.URL``, ``URLSearchParams`` / ``.searchParams.get(...)``, a query-param
getter, ``window.name`` ...), and ``<meta http-equiv="refresh">`` tags that carry
a URL target.

It is deliberately distinct from two neighbours:

* ``open_redirect`` reads captured *requests* and reviews the SERVER redirect
  surface (redirect-named parameters and response ``Location`` headers).
* ``dom_sinks`` is a general DOM-XSS source/sink tokenizer with flow analysis over
  JavaScript text.

This module reads a :class:`CapturedDocument` with a lightweight, regex-only pass
focused only on *client-side redirect* review priorities.

It sends nothing, fetches nothing, resolves nothing and never executes any
JavaScript. Signals are review priorities, never verdicts: the analyzer only
flags the researcher's OWN captured markup / script, clipped and redacted, so a
human can read it by hand and decide whether a source value actually reaches a
navigation without host validation. It never invents a redirect payload or an
example off-site URL to try; a value shown in ``evidence`` is one the operator
already captured.

What is reported
----------------
* ``client_redirect.dom-redirect-from-input`` — a client-side navigation sink
  whose value, in the same statement, reads a user-controllable source shape.
* ``client_redirect.meta-refresh`` — a ``<meta http-equiv="refresh">`` tag with a
  URL target (detail notes whether the target is off-site and whether the URL
  looks parameter-derived / templated).
* ``client_redirect.redirect-sink`` — a client-side navigation sink whose value is
  non-constant but no recognised source shape was seen in the same statement
  (info: a sink worth reviewing).
* ``client_redirect.input-truncated`` — a cap was reached (documents, matches or
  signals); the map is incomplete.
* ``client_redirect.input-ignored`` — one or more inputs were not
  CapturedDocument-shaped and were skipped.

Limits
------
* This is pattern recognition with regular expressions, not a parser and not
  data-flow analysis. A sink and a source are linked only by same-statement
  proximity: no aliasing, no cross-statement flow, no object tracking. A sink
  reached through a window/iframe reference other than the global
  ``location`` / ``window`` is not recognised.
* Patterns may match text inside comments or string literals; evidence is clipped
  and redacted and every signal is a review priority a human confirms.
* ``severity`` and ``confidence`` rank review effort, not exploitability; the
  analyzer never decides that the application actually redirects.
* Host comparison uses :mod:`urllib.parse` string parsing only; nothing is
  resolved or fetched.
* Credential-shaped values and credential-named query keys are redacted before
  anything reaches ``evidence`` or ``detail``.
* Input is bounded (documents, bytes per document, matches, signals); anything
  past a cap is dropped and recorded with an ``input-truncated`` signal.

Signals are review priorities, never verdicts.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Iterable, Mapping
from urllib.parse import urlsplit

from raven.analyzers.base import Signal, bound, clip, redact, sort_signals

__all__ = [
    "ANALYZER",
    "CapturedDocument",
    "KINDS",
    "MAX_ARG_CHARS",
    "MAX_DOCUMENTS",
    "MAX_HTML_CHARS",
    "MAX_MATCHES_PER_DOC",
    "MAX_SIGNALS",
    "MAX_VALUE_CHARS",
    "SOURCE_SHAPES",
    "analyze_client_redirect",
]

ANALYZER = "client_redirect"

KINDS = (
    "client_redirect.dom-redirect-from-input",
    "client_redirect.meta-refresh",
    "client_redirect.redirect-sink",
    "client_redirect.input-truncated",
    "client_redirect.input-ignored",
)

# ----------------------------------------------------------------- input caps
MAX_DOCUMENTS = 1_000
MAX_HTML_CHARS = 2_000_000
MAX_SIGNALS = 500
MAX_MATCHES_PER_DOC = 2_000
MAX_META_PER_DOC = 500
MAX_VALUE_CHARS = 400          # characters of an assignment right-hand side scanned
MAX_ARG_CHARS = 400            # characters of a call argument list scanned
EVIDENCE_CHARS = 160

# ------------------------------------------------------- sink recognisers (regex)
# Whitespace runs are bounded so hostile whitespace floods cannot slow the scan.
_GLOBAL_RECV = r"(?:(?:window|self|top|parent|document|globalThis)\s{0,6}\.\s{0,6})?"
_WINDOWISH_RECV = r"(?:window|self|top|parent|globalThis)\s{0,6}\.\s{0,6}"

# `location = ...` or `location.href = ...` on a global receiver (not == / =>).
_SINK_ASSIGN = re.compile(
    r"(?<![\w$.])" + _GLOBAL_RECV
    + r"location(?:\s{0,6}\.\s{0,6}href)?\s{0,6}=(?![=>])"
)
# `location.assign(` / `location.replace(` on a global receiver.
_SINK_LOC_CALL = re.compile(
    r"(?<![\w$.])" + _GLOBAL_RECV
    + r"location\s{0,6}\.\s{0,6}(?P<method>assign|replace)\s{0,6}\("
)
# `window.open(` and friends (bare `open(` is too ambiguous and is left out).
_SINK_OPEN_CALL = re.compile(
    r"(?<![\w$.])" + _WINDOWISH_RECV + r"open\s{0,6}\("
)

# ------------------------------------------------------ user-controllable sources
# label -> recogniser run inside a sink's value region only.
SOURCE_SHAPES = (
    "location.search", "location.hash", "location.href", "location.pathname",
    "location", "document.URL", "document.documentURI", "document.baseURI",
    "document.referrer", "URLSearchParams", "searchParams", "window.name",
    "url-param-getter",
)
_SOURCES = (
    ("location.search", re.compile(r"location\s{0,6}\.\s{0,6}search\b")),
    ("location.hash", re.compile(r"location\s{0,6}\.\s{0,6}hash\b")),
    ("location.href", re.compile(r"location\s{0,6}\.\s{0,6}href\b")),
    ("location.pathname", re.compile(r"location\s{0,6}\.\s{0,6}pathname\b")),
    ("location", re.compile(r"(?<![\w$.])(?:document\s{0,6}\.\s{0,6})?location\b(?!\s{0,6}[.\[])")),
    ("document.URL", re.compile(r"document\s{0,6}\.\s{0,6}URL\b")),
    ("document.documentURI", re.compile(r"document\s{0,6}\.\s{0,6}documentURI\b")),
    ("document.baseURI", re.compile(r"document\s{0,6}\.\s{0,6}baseURI\b")),
    ("document.referrer", re.compile(r"document\s{0,6}\.\s{0,6}referrer\b")),
    ("URLSearchParams", re.compile(r"\bURLSearchParams\b")),
    ("searchParams", re.compile(r"\.\s{0,6}searchParams\b")),
    ("window.name", re.compile(r"\b(?:window|self|top|parent)\s{0,6}\.\s{0,6}name\b")),
    ("url-param-getter", re.compile(
        r"\b(?:getParameterByName|getQueryParam(?:eter)?|getUrlParam(?:eter)?|getParam)\s{0,6}\(")),
)

# ------------------------------------------------------------- meta refresh (HTML)
_META_REFRESH = re.compile(
    r"(?is)<meta\b[^>]*?\bhttp-equiv\s{0,6}=\s{0,6}(['\"]?)\s{0,6}refresh\s{0,6}\1[^>]*>")
_META_CONTENT = re.compile(
    r"(?is)\bcontent\s{0,6}=\s{0,6}(?:(['\"])(?P<q>.*?)\1|(?P<u>[^\s>]+))")
_REFRESH_URL = re.compile(
    r"(?is)\burl\s{0,6}=\s{0,6}(?:(['\"])(?P<q>[^'\"]*)\1|(?P<u>[^;'\"\s>]+))")
_TEMPLATE_MARK = re.compile(r"\{\{|\}\}|<\?|<%|%>|\$\{|%7[bd]", re.I)

# -------------------------------------------------------------------- constants
_CONST_STR = re.compile(r"""(['"`])(?:(?!\1)[^\\]|\\.)*\1""")
_HAS_IDENT = re.compile(r"[A-Za-z_$]")

# ---------------------------------------------------------------- redaction
_SECRET_SHAPED = re.compile(
    r"eyJ[\w-]{6,}\.[\w-]{4,}(?:\.[\w-]{0,200})?"
    r"|(?:sk|pk|rk)_(?:live|test)_[0-9A-Za-z]{6,}"
    r"|AKIA[0-9A-Z]{10,}"
    r"|gh[pousr]_[0-9A-Za-z]{10,}"
    r"|AIza[\w-]{10,}"
)
_SECRET_QUERY = re.compile(
    r"(?i)(access[_-]?token|refresh[_-]?token|id[_-]?token|token|api[_-]?key|apikey|secret"
    r"|session(?:id)?|sig|signature|password|passwd|pwd|auth|jwt|key)=([^&#\s\"'`<>]+)")


def _redact_snippet(text: str) -> str:
    text = _SECRET_SHAPED.sub(lambda m: redact(m.group(0), 0), text)
    text = _SECRET_QUERY.sub(
        lambda m: m.group(1) + "=" + redact(m.group(2), 0), text)
    return text


# ---------------------------------------------------------------- captured input

@dataclass(frozen=True)
class CapturedDocument:
    """One captured document reduced to its client-side redirect surface.

    ``url`` is the address the document was served from (used only for off-site
    comparison and as a review label). ``html`` is the captured markup or
    JavaScript text (``str`` or ``bytes``). ``content_type`` is optional and only
    decides whether ``<meta http-equiv=refresh>`` is scanned. Nothing here is sent
    anywhere.
    """

    url: str | None = None
    html: Any = None
    content_type: str | None = None


# --------------------------------------------------------------- small helpers

def _as_text(value: Any, limit: int) -> str:
    if value is None:
        return ""
    if isinstance(value, (bytes, bytearray)):
        return bytes(value[:limit]).decode("utf-8", "replace")
    return str(value)[:limit]


def _doc_host(url: Any) -> str:
    text = _as_text(url, 16_384).strip()
    if not text:
        return ""
    try:
        host = urlsplit(text).hostname or ""
    except ValueError:
        host = ""
    return host.rstrip(".").lower()


def _doc_label(url: Any) -> str:
    text = _as_text(url, 16_384).strip()
    if not text:
        return "(captured document)"
    try:
        parts = urlsplit(text)
        scheme = (parts.scheme or "").lower()
        host = parts.hostname or ""
    except ValueError:
        parts, scheme, host = None, "", ""
    if parts is not None and scheme in ("http", "https") and host:
        authority = f"[{host}]" if ":" in host else host
        return clip(f"{scheme}://{authority}{parts.path or '/'}", 200)
    return clip(text.split("?", 1)[0].split("#", 1)[0] or "(captured document)", 200)


def _is_htmlish(content_type: Any, text: str) -> bool:
    ctype = _as_text(content_type, 256).lower()
    if ctype:
        if "html" in ctype or "xml" in ctype:
            return True
        if "javascript" in ctype or "ecmascript" in ctype or "json" in ctype:
            return False
    low = text[:4096].lower()
    return "<meta" in low or "<html" in low or "<!doctype" in low or "http-equiv" in low


def _call_first_arg(text: str, open_pos: int, limit: int) -> tuple[int, int]:
    """Span of the first top-level argument of the call whose ``(`` is at ``open_pos``."""
    stop = min(len(text), open_pos + 1 + limit)
    depth = 0
    start = open_pos + 1
    i = start
    while i < stop:
        c = text[i]
        if c in "([{":
            depth += 1
        elif c in ")]}":
            if depth == 0:
                return start, i
            depth -= 1
        elif c == "," and depth == 0:
            return start, i
        i += 1
    return start, stop


def _stmt_rhs_end(text: str, start: int, limit: int) -> int:
    """End of the right-hand side that starts at ``start`` (bounded)."""
    stop = min(len(text), start + limit)
    depth = 0
    i = start
    while i < stop:
        c = text[i]
        if c in "([{":
            depth += 1
        elif c in ")]}":
            if depth == 0:
                return i
            depth -= 1
        elif depth == 0 and (c == ";" or c == "\n" or c == "}"):
            return i
        i += 1
    return stop


def _is_constant_value(segment: str) -> bool:
    seg = segment.strip()
    if seg.endswith(","):
        seg = seg[:-1].strip()
    if not seg or "${" in seg:
        return False
    return _CONST_STR.fullmatch(seg) is not None


def _find_sources(segment: str) -> list[str]:
    hits: list[str] = []
    for label, pattern in _SOURCES:
        if pattern.search(segment) and label not in hits:
            hits.append(label)
    return hits


def _locate(text: str, offsets: Iterable[int]) -> dict[int, tuple[int, int]]:
    out: dict[int, tuple[int, int]] = {}
    line = 1
    line_start = 0
    last = 0
    for off in sorted({o for o in offsets if 0 <= o <= len(text)}):
        if off > last:
            newlines = text.count("\n", last, off)
            if newlines:
                line += newlines
                line_start = text.rfind("\n", last, off) + 1
            last = off
        out[off] = (line, off - line_start + 1)
    return out


# --------------------------------------------------------------- raw findings

@dataclass(frozen=True)
class _Finding:
    kind: str
    severity: str
    confidence: float
    offset: int
    sink: str
    sources: tuple
    snippet: str
    extra: dict


def _meta_target_facts(url_target: str, doc_host: str) -> tuple[bool, bool, bool]:
    """(off_site, has_query, template_marker) for a meta-refresh URL target."""
    t = url_target.strip()
    host = ""
    try:
        if t[:2] == "//":
            host = urlsplit("//" + t[2:]).hostname or ""
        elif re.match(r"(?i)^[a-z][a-z0-9+.\-]*://", t):
            host = urlsplit(t).hostname or ""
    except ValueError:
        host = ""
    host = (host or "").rstrip(".").lower()
    off_site = bool(host) and (not doc_host or host != doc_host)
    has_query = "?" in t
    template = bool(_TEMPLATE_MARK.search(t))
    return off_site, has_query, template


def _scan_sinks(text: str, findings: list[_Finding], budget: list[int]) -> None:
    for pattern in (_SINK_ASSIGN, _SINK_LOC_CALL, _SINK_OPEN_CALL):
        for m in pattern.finditer(text):
            if budget[0] <= 0:
                return
            budget[0] -= 1
            if pattern is _SINK_ASSIGN:
                sink = ("location.href assignment" if "href" in m.group()
                        else "location assignment")
                v_start = m.end()
                v_end = _stmt_rhs_end(text, v_start, MAX_VALUE_CHARS)
            elif pattern is _SINK_LOC_CALL:
                sink = f"location.{m.group('method')} call"
                v_start, v_end = _call_first_arg(text, m.end() - 1, MAX_ARG_CHARS)
            else:
                sink = "window.open call"
                v_start, v_end = _call_first_arg(text, m.end() - 1, MAX_ARG_CHARS)

            segment = text[v_start:v_end]
            trimmed = segment.strip()
            if not trimmed or not _HAS_IDENT.search(trimmed):
                continue
            sources = _find_sources(segment)
            if sources:
                kind, sev, conf = "dom-redirect-from-input", "medium", 0.55
            elif _is_constant_value(segment):
                continue                      # static constant redirect: nothing to review
            else:
                kind, sev, conf = "redirect-sink", "info", 0.3
            snippet = clip(_redact_snippet(text[m.start():min(v_end, m.start()
                           + EVIDENCE_CHARS + 240)]), EVIDENCE_CHARS)
            findings.append(_Finding(
                kind, sev, conf, m.start(), sink, tuple(sources), snippet, {}))


def _scan_meta(text: str, findings: list[_Finding], doc_host: str) -> None:
    seen = 0
    for m in _META_REFRESH.finditer(text):
        if seen >= MAX_META_PER_DOC:
            break
        seen += 1
        tag = m.group(0)
        cm = _META_CONTENT.search(tag)
        content = ""
        if cm:
            content = cm.group("q") if cm.group("q") is not None else (cm.group("u") or "")
        um = _REFRESH_URL.search(content)
        if not um:
            continue
        url_target = um.group("q") if um.group("q") is not None else (um.group("u") or "")
        if not url_target.strip():
            continue
        off_site, has_query, template = _meta_target_facts(url_target, doc_host)
        parameter_derived = has_query or template
        sev = "low" if (off_site or template) else "info"
        conf = 0.45 if off_site else 0.4
        snippet = clip(_redact_snippet(tag), EVIDENCE_CHARS)
        findings.append(_Finding(
            "meta-refresh", sev, conf, m.start(), "meta-refresh", (), snippet,
            {"off_site": off_site, "has_query": has_query,
             "template_marker": template, "parameter_derived": parameter_derived}))


# ---------------------------------------------------------------- signals

_NOT_ESTABLISHED = (
    "Whether the application actually navigates to an attacker-chosen destination, "
    "and whether a host allowlist is applied first; this signal is a review "
    "priority only."
)
_NEXT_REVIEW = (
    "Read the captured document by hand and check whether this source value reaches "
    "the navigation sink without being restricted to an allowed host."
)
_NEXT_TRACE = (
    "Trace, in the captured script, whether the value is validated or normalised "
    "before it reaches the redirect sink; the text shown is your own captured "
    "input, not a verdict."
)
_NEXT_META = (
    "Confirm by hand where the captured refresh tag's target comes from and whether "
    "it can be influenced; the text shown is your own captured markup."
)

_REFERENCES = (
    "https://cheatsheetseries.owasp.org/cheatsheets/"
    "Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html",
    "https://cheatsheetseries.owasp.org/cheatsheets/"
    "DOM_based_XSS_Prevention_Cheat_Sheet.html",
    "https://cwe.mitre.org/data/definitions/601.html",
    "https://developer.mozilla.org/en-US/docs/Web/HTML/Element/meta",
)

_KIND_WORDS = {
    "dom-redirect-from-input":
        "A client-side navigation sink reads a user-controllable source shape in the "
        "same statement.",
    "redirect-sink":
        "A client-side navigation sink is driven by a non-constant value with no "
        "recognised source shape in the same statement.",
    "meta-refresh":
        "A <meta http-equiv=refresh> tag carries a URL target the browser follows.",
}


def _make_signal(label: str, line: int, col: int, fnd: _Finding) -> Signal:
    location = clip(f"{label} {line}:{col}", 300)
    if fnd.kind == "dom-redirect-from-input":
        title = clip(
            "Client-side redirect review candidate: "
            f"{fnd.sink} reads a user-controllable source "
            f"({', '.join(fnd.sources)})", 200)
        next_steps = [_NEXT_REVIEW, _NEXT_TRACE]
    elif fnd.kind == "redirect-sink":
        title = clip(
            f"Client-side redirect sink to review: {fnd.sink} with a non-constant "
            "value", 200)
        next_steps = [_NEXT_REVIEW, _NEXT_TRACE]
    else:
        where = "an off-site host" if fnd.extra.get("off_site") else "a URL"
        title = clip(
            f"Meta-refresh redirect review candidate: a refresh tag targets {where}",
            200)
        next_steps = [_NEXT_META]

    observed = [f"{fnd.sink}: {_KIND_WORDS[fnd.kind]}"]
    if fnd.sources:
        observed.append("Source shape(s) seen in the same statement: "
                        + ", ".join(fnd.sources) + ".")
    if fnd.kind == "meta-refresh":
        observed.append(
            "Target host differs from the document host."
            if fnd.extra.get("off_site")
            else "Target host matches the document host or is relative.")
        if fnd.extra.get("parameter_derived"):
            observed.append("The target URL carries a query string or a templating "
                            "marker, so it may be parameter-derived.")
    inferred = [
        "If this value reaches the navigation without host validation, a reviewer "
        "can check by hand whether an off-allowlist destination is accepted; this "
        "is a place to look, not an established finding."
    ]
    detail = {
        "sink": fnd.sink,
        "sources": list(fnd.sources),
        "line": line,
        "column": col,
        "observed": observed,
        "inferred": inferred,
        "not_established": [_NOT_ESTABLISHED],
        "next_steps": next_steps,
    }
    detail.update(fnd.extra)
    return Signal(
        analyzer=ANALYZER,
        kind=f"{ANALYZER}.{fnd.kind}",
        title=title,
        severity=fnd.severity,
        confidence=fnd.confidence,
        evidence=fnd.snippet,
        location=location,
        detail=detail,
        references=_REFERENCES,
    )


def _coerce(item: Any) -> CapturedDocument | None:
    if isinstance(item, CapturedDocument):
        return item
    if isinstance(item, (str, bytes, bytearray)):
        return CapturedDocument(html=item)
    if isinstance(item, Mapping):
        html = item.get("html")
        if html is None:
            html = item.get("body", item.get("content", item.get("text")))
        ctype = item.get("content_type", item.get("contentType", item.get("mime")))
        return CapturedDocument(url=item.get("url"), html=html, content_type=ctype)
    return None


def analyze_client_redirect(
    documents: "CapturedDocument | Iterable[CapturedDocument] | str | None",
) -> list[Signal]:
    """Map the client-side redirect review surface of captured documents.

    Accepts one :class:`CapturedDocument` (or a ``str`` / ``bytes`` / mapping that
    is coerced into one), or an iterable of them. Returns a deterministic,
    review-priority-sorted list of :class:`Signal`. Evidence is the researcher's
    own captured markup / script, clipped and redacted; no payload or off-site URL
    to try is ever produced. Bad input never raises: items that are not
    document-shaped are skipped and reported with an ``input-ignored`` signal.
    """
    if documents is None:
        return []
    if isinstance(documents, (CapturedDocument, str, bytes, bytearray, Mapping)):
        iterator: Iterable[Any] = [documents]
    else:
        try:
            iterator = iter(documents)
        except TypeError:
            iterator = [documents]

    signals: list[Signal] = []
    seen: set[tuple] = set()
    dropped_docs = 0
    ignored = 0
    match_capped = False
    signal_capped = False

    for index, item in enumerate(iterator):
        if index >= MAX_DOCUMENTS:
            dropped_docs += 1
            continue
        doc = _coerce(item)
        if doc is None:
            ignored += 1
            continue
        text = _as_text(doc.html, MAX_HTML_CHARS)
        if not text:
            continue
        label = _doc_label(doc.url)
        doc_host = _doc_host(doc.url)

        findings: list[_Finding] = []
        budget = [MAX_MATCHES_PER_DOC]
        _scan_sinks(text, findings, budget)
        if budget[0] <= 0:
            match_capped = True
        if _is_htmlish(doc.content_type, text):
            _scan_meta(text, findings, doc_host)

        positions = _locate(text, (f.offset for f in findings))
        for fnd in findings:
            line, col = positions.get(fnd.offset, (1, 1))
            sig = _make_signal(label, line, col, fnd)
            key = (sig.kind, sig.location, sig.evidence)
            if key in seen:
                continue
            seen.add(key)
            if len(signals) >= MAX_SIGNALS:
                signal_capped = True
                break
            signals.append(sig)
        if signal_capped:
            break

    if dropped_docs or match_capped or signal_capped:
        reasons = []
        if dropped_docs:
            reasons.append(f"{dropped_docs} document(s) beyond the first "
                           f"{MAX_DOCUMENTS} were ignored")
        if match_capped:
            reasons.append(f"a document hit the per-document match cap of "
                           f"{MAX_MATCHES_PER_DOC}")
        if signal_capped:
            reasons.append(f"the signal cap of {MAX_SIGNALS} was reached")
        signals.append(Signal(
            analyzer=ANALYZER, kind=f"{ANALYZER}.input-truncated",
            title="Client-side redirect surface map is incomplete: a cap was reached",
            severity="info", confidence=1.0, evidence="; ".join(reasons),
            location="input",
            detail={"dropped_documents": dropped_docs,
                    "match_cap_reached": match_capped,
                    "signal_cap_reached": signal_capped}))
    if ignored:
        signals.append(Signal(
            analyzer=ANALYZER, kind=f"{ANALYZER}.input-ignored",
            title="Some inputs were not CapturedDocument-shaped and were skipped",
            severity="info", confidence=1.0,
            evidence=f"{ignored} input item(s) were skipped",
            location="input", detail={"ignored_items": ignored}))

    signals.sort(key=lambda s: (
        s.kind, s.location, s.evidence,
        repr(sorted(s.detail.items(), key=lambda kv: kv[0]))))
    return sort_signals(signals)
