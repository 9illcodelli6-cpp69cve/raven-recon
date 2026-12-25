"""Passive ``<meta http-equiv="refresh">`` redirect review surface from captured HTML.

This analyzer reads documents the operator has ALREADY captured (a page's HTML
with the URL it was served from) and points out the ``<meta http-equiv=refresh>``
redirect targets a reviewer should look at first: a refresh whose target is
OFF-ORIGIN relative to the document URL, one whose target carries a query string
or a templating marker (so it may be parameter-derived / reflected), one that is
protocol-relative (``//host``) or uses a non-http(s) scheme, and a 0-second
refresh that bounces straight to an external host.

It is deliberately distinct from two neighbours and keeps its kinds in a separate
``meta_refresh.*`` namespace:

* ``client_redirect`` reviews the *client-side JavaScript* redirect surface
  (``location`` assignments, ``location.assign/replace``, ``window.open``).
* ``open_redirect`` reviews the *server* redirect surface (redirect-named request
  parameters and response ``Location`` headers).

This module looks only at the ``<meta>`` mechanism, with a lightweight, regex-only
pass (no HTML/XML parser). It sends nothing, fetches nothing, resolves nothing and
never follows a refresh. Signals are review priorities, never verdicts: the
analyzer only flags the researcher's OWN captured markup, clipped and redacted, so
a human can read the tag by hand and decide whether the target can be influenced.
It never invents a redirect payload or an example off-site URL to try; a value
shown in ``evidence`` is one the operator already captured.

What is reported
----------------
* ``meta_refresh.off-origin`` — a refresh target that resolves to a different
  origin than the document it was captured from (a possible redirect).
* ``meta_refresh.param-target`` — a refresh target that carries a query string or
  a templating marker, so it may be parameter-derived / reflected.
* ``meta_refresh.scheme-target`` — a refresh target that is protocol-relative
  (``//host``) or uses a non-http(s) scheme (allowlist-confusing shapes).
* ``meta_refresh.immediate-offsite`` — a 0-second refresh whose target is an
  off-origin host (an immediate off-origin bounce).
* ``meta_refresh.input-truncated`` — a cap was reached (documents, tags or
  signals); the map is incomplete.
* ``meta_refresh.input-ignored`` — one or more inputs were not
  CapturedDocument-shaped and were skipped.

Limits
------
* This is pattern recognition with regular expressions, not an HTML parser: a tag
  inside a comment or a string literal may match; every signal is a review
  priority a human confirms.
* ``severity`` and ``confidence`` rank review effort, not exploitability; the
  analyzer never decides that the application actually redirects off-origin.
* Origin comparison uses :mod:`urllib.parse` string parsing only; nothing is
  resolved or fetched. A document without a URL cannot be proved same-origin, so
  a target with an explicit host is treated as off-origin for review.
* Credential-shaped values and credential-named query keys are redacted before
  anything reaches ``evidence`` or ``detail``.
* Input is bounded (documents, bytes per document, tags, signals); anything past a
  cap is dropped and recorded with an ``input-truncated`` signal.

Signals are review priorities, never verdicts.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Iterable, Mapping
from urllib.parse import urlsplit

from raven.analyzers.base import (
    MAX_INPUT_CHARS,
    Signal,
    bound,
    clip,
    redact,
    sort_signals,
)

# The captured-document contract is shared with the client_redirect analyzer; this
# module reuses the SAME dataclass (fields: url, html, content_type) rather than
# inventing its own.
from raven.analyzers.client_redirect import CapturedDocument

__all__ = [
    "ANALYZER",
    "CapturedDocument",
    "KINDS",
    "MAX_DOCUMENTS",
    "MAX_HTML_CHARS",
    "MAX_SIGNALS",
    "MAX_TAGS_PER_DOC",
    "MAX_URL_CHARS",
    "analyze_meta_refresh",
]

ANALYZER = "meta_refresh"

KINDS = (
    "meta_refresh.off-origin",
    "meta_refresh.param-target",
    "meta_refresh.scheme-target",
    "meta_refresh.immediate-offsite",
    "meta_refresh.input-truncated",
    "meta_refresh.input-ignored",
)

# ----------------------------------------------------------------- input caps
MAX_DOCUMENTS = 1_000
MAX_HTML_CHARS = MAX_INPUT_CHARS        # 2,000,000 characters scanned per document
MAX_TAGS_PER_DOC = 500                  # <meta refresh> tags examined per document
MAX_SIGNALS = 500
MAX_URL_CHARS = 16_384
MAX_TARGET_CHARS = 4_096                # characters of a refresh target examined
EVIDENCE_CHARS = 160

_DEFAULT_PORTS = {"http": 80, "https": 443, "ftp": 21, "ws": 80, "wss": 443}

# --------------------------------------------------------- meta refresh (regex)
# Whitespace runs around '=' are bounded so hostile whitespace floods cannot slow
# the scan; [^>] never matches '>' so the tag match cannot run away.
_META_REFRESH = re.compile(
    r"(?is)<meta\b[^>]*?\bhttp-equiv\s{0,6}=\s{0,6}"
    r"(['\"]?)\s{0,6}refresh\s{0,6}\1[^>]*>")
_META_CONTENT = re.compile(
    r"(?is)\bcontent\s{0,6}=\s{0,6}(?:(['\"])(?P<q>.*?)\1|(?P<u>[^\s>]+))")
_REFRESH_URL = re.compile(
    r"(?is)\burl\s{0,6}=\s{0,6}(?:(['\"])(?P<q>[^'\"]*)\1|(?P<u>[^;'\"\s>]+))")
_LEADING_DELAY = re.compile(r"^\s{0,16}(\d{1,9})")
_TEMPLATE_MARK = re.compile(r"\{\{|\}\}|<\?|<%|%>|\$\{|%7[bd]", re.I)

# Leading shapes that are protocol-relative / allowlist-confusing (two chars).
_PROTO_PREFIXES = ("//", "/\\", "\\/", "\\\\")
_SCHEME_AUTHORITY = re.compile(r"(?i)^[a-z][a-z0-9+.\-]*://")
_SCHEME_ONLY = re.compile(r"(?i)^([a-z][a-z0-9+.\-]*):(?![0-9/])")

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


# --------------------------------------------------------------- small helpers

def _as_text(value: Any, limit: int) -> str:
    if value is None:
        return ""
    if isinstance(value, (bytes, bytearray)):
        return bytes(value[:limit]).decode("utf-8", "replace")
    return str(value)[:limit]


def _doc_origin(url: Any) -> tuple[str, str, Any]:
    """(scheme, host, port) parsed from the document URL (string parsing only)."""
    text = _as_text(url, MAX_URL_CHARS).strip()
    if not text:
        return ("", "", None)
    try:
        parts = urlsplit(text)
        scheme = (parts.scheme or "").lower()
        host = (parts.hostname or "").rstrip(".").lower()
        port = parts.port
    except ValueError:
        return ("", "", None)
    if port is None:
        port = _DEFAULT_PORTS.get(scheme)
    return (scheme, host, port)


def _doc_label(url: Any) -> str:
    text = _as_text(url, MAX_URL_CHARS).strip()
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


# --------------------------------------------------------------- target facts

@dataclass(frozen=True)
class _TargetFacts:
    off_origin: bool
    has_query: bool
    template: bool
    protocol_relative: bool
    non_http_scheme: bool
    scheme: str
    host: str


def _target_host_scheme(target: str, doc_scheme: str) -> tuple[str, str, Any, bool, bool]:
    """(host, scheme, port, protocol_relative, non_http_scheme) for a refresh target."""
    t = target.strip()
    proto_relative = t[:2] in _PROTO_PREFIXES
    host = ""
    scheme = ""
    port: Any = None
    non_http = False
    try:
        if proto_relative:
            scheme = doc_scheme                       # inherited from the document
            split = urlsplit("//" + t[2:])
            host = (split.hostname or "").rstrip(".").lower()
            port = split.port
        elif _SCHEME_AUTHORITY.match(t):
            split = urlsplit(t)
            scheme = (split.scheme or "").lower()
            host = (split.hostname or "").rstrip(".").lower()
            port = split.port
            non_http = scheme not in ("http", "https")
        else:
            sm = _SCHEME_ONLY.match(t)
            if sm:                                    # javascript:, mailto:, data: ...
                scheme = sm.group(1).lower()
                non_http = scheme not in ("http", "https")
    except ValueError:
        host, scheme, port, non_http = "", "", None, False
    if port is None and scheme:
        port = _DEFAULT_PORTS.get(scheme)
    return host, scheme, port, proto_relative, non_http


def _target_facts(target: str, doc_origin: tuple[str, str, Any]) -> _TargetFacts:
    doc_scheme, doc_host, doc_port = doc_origin
    host, scheme, port, proto_relative, non_http = _target_host_scheme(target, doc_scheme)
    if host:
        if doc_host:
            off_origin = (scheme, host, port) != (doc_scheme, doc_host, doc_port)
        else:
            off_origin = True                         # cannot prove same-origin
    else:
        off_origin = False
    has_query = "?" in target
    template = bool(_TEMPLATE_MARK.search(target))
    return _TargetFacts(off_origin, has_query, template, proto_relative,
                        non_http, scheme, host)


# --------------------------------------------------------------- raw findings

@dataclass(frozen=True)
class _Finding:
    kind: str
    severity: str
    confidence: float
    offset: int
    snippet: str
    facts: _TargetFacts
    delay: Any


def _decisions(facts: _TargetFacts, delay: Any) -> list[tuple[str, str, float]]:
    """(kind, severity, confidence) tuples a target earns; empty means nothing to review."""
    out: list[tuple[str, str, float]] = []
    if facts.off_origin:
        out.append(("off-origin", "low", 0.5))
        if delay == 0:
            out.append(("immediate-offsite", "medium", 0.6))
    if facts.has_query or facts.template:
        out.append(("param-target", "low", 0.45))
    if facts.protocol_relative or facts.non_http_scheme:
        out.append(("scheme-target", "medium", 0.55))
    return out


def _scan(text: str, doc_origin: tuple[str, str, Any],
          findings: list[_Finding]) -> bool:
    """Append findings for every reviewable refresh tag. Returns True if capped."""
    seen = 0
    for m in _META_REFRESH.finditer(text):
        if seen >= MAX_TAGS_PER_DOC:
            return True
        seen += 1
        tag = m.group(0)
        cm = _META_CONTENT.search(tag)
        if not cm:
            continue
        content = cm.group("q") if cm.group("q") is not None else (cm.group("u") or "")
        um = _REFRESH_URL.search(content)
        if not um:
            continue
        target = um.group("q") if um.group("q") is not None else (um.group("u") or "")
        target = target[:MAX_TARGET_CHARS]
        if not target.strip():
            continue
        dm = _LEADING_DELAY.match(content)
        delay = int(dm.group(1)) if dm else None
        facts = _target_facts(target, doc_origin)
        decisions = _decisions(facts, delay)
        if not decisions:
            continue
        snippet = clip(_redact_snippet(tag), EVIDENCE_CHARS)
        for kind, severity, confidence in decisions:
            findings.append(_Finding(kind, severity, confidence, m.start(),
                                     snippet, facts, delay))
    return False


# ---------------------------------------------------------------- signals

_NOT_ESTABLISHED = (
    "Whether the application genuinely serves this refresh tag to a user, and "
    "whether the target can be influenced to point off an intended allowlist; this "
    "signal is a review priority only."
)
_NEXT_REVIEW = (
    "Read the captured markup by hand and check where this refresh target comes "
    "from and whether its host can be influenced; the text shown is your own "
    "captured input, a place to look rather than a conclusion."
)
_NEXT_TRACE = (
    "Trace, in the captured page or its generator, whether the target is a fixed "
    "constant or is built from a request value before it reaches the refresh tag."
)

_REFERENCES = (
    "https://cheatsheetseries.owasp.org/cheatsheets/"
    "Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html",
    "https://cwe.mitre.org/data/definitions/601.html",
    "https://developer.mozilla.org/en-US/docs/Web/HTML/Element/meta",
    "https://html.spec.whatwg.org/multipage/semantics.html#attr-meta-http-equiv-refresh",
)

_TITLE_PHRASE = {
    "off-origin": "a <meta refresh> target resolves to a different origin than the document",
    "param-target": "a <meta refresh> target carries a query string or templating marker",
    "scheme-target": "a <meta refresh> target is protocol-relative or uses a non-http(s) scheme",
    "immediate-offsite": "a 0-second <meta refresh> bounces to an off-origin host",
}

_KIND_WORDS = {
    "off-origin": "The refresh target's origin differs from the document's origin.",
    "param-target": "The refresh target carries a query string or a templating marker, "
                    "so it may be parameter-derived.",
    "scheme-target": "The refresh target is protocol-relative or uses a non-http(s) "
                     "scheme, a shape that can confuse a host allowlist.",
    "immediate-offsite": "The refresh delay is 0 seconds and the target host is "
                         "off-origin, an immediate off-origin bounce.",
}


def _make_signal(label: str, line: int, col: int, fnd: _Finding) -> Signal:
    location = clip(f"{label} {line}:{col}", 300)
    title = clip(f"Meta-refresh redirect review candidate: {_TITLE_PHRASE[fnd.kind]}", 200)
    facts = fnd.facts
    observed = [_KIND_WORDS[fnd.kind]]
    if facts.host:
        observed.append(f"Target host parsed from the captured tag: "
                        f"'{clip(facts.host, 120)}' (string parsing only, not resolved).")
    observed.append("Target origin differs from the document origin."
                    if facts.off_origin
                    else "Target is same-origin or relative to the document.")
    if facts.has_query or facts.template:
        observed.append("The target carries a query string or a templating marker, "
                        "so it may be parameter-derived.")
    if facts.protocol_relative:
        observed.append("The target begins with a protocol-relative shape.")
    if facts.non_http_scheme and facts.scheme:
        observed.append(f"The target uses the '{clip(facts.scheme, 24)}' scheme "
                        "rather than http(s).")
    if fnd.delay is not None:
        observed.append(f"The captured refresh delay is {fnd.delay} second(s).")
    inferred = [
        "If this target is built from a request value and reaches the refresh "
        "without host validation, a reviewer can check by hand whether an "
        "off-allowlist destination is accepted; this is a place to look, not an "
        "established finding."
    ]
    detail = {
        "line": line,
        "column": col,
        "off_origin": facts.off_origin,
        "has_query": facts.has_query,
        "template_marker": facts.template,
        "parameter_derived": facts.has_query or facts.template,
        "protocol_relative": facts.protocol_relative,
        "non_http_scheme": facts.non_http_scheme,
        "scheme": clip(facts.scheme, 24),
        "target_host": clip(facts.host, 120),
        "delay": fnd.delay,
        "observed": observed,
        "inferred": inferred,
        "not_established": [_NOT_ESTABLISHED],
        "next_steps": [_NEXT_REVIEW, _NEXT_TRACE],
    }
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


def analyze_meta_refresh(
    documents: "CapturedDocument | Iterable[CapturedDocument] | str | None",
) -> list[Signal]:
    """Map the ``<meta http-equiv=refresh>`` redirect review surface of captured HTML.

    Accepts one :class:`CapturedDocument` (or a ``str`` / ``bytes`` / mapping that
    is coerced into one), or an iterable of them. Returns a deterministic,
    review-priority-sorted list of :class:`Signal`. Evidence is the researcher's
    own captured markup, clipped and redacted; no payload or off-site URL to try is
    ever produced. Bad input never raises: items that are not document-shaped are
    skipped and reported with an ``input-ignored`` signal.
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
    tag_capped = False
    signal_capped = False

    for index, item in enumerate(iterator):
        if index >= MAX_DOCUMENTS:
            dropped_docs += 1
            continue
        doc = _coerce(item)
        if doc is None:
            ignored += 1
            continue
        text = "" if doc.html is None else bound(doc.html, MAX_HTML_CHARS)
        if not text:
            continue
        if not _is_htmlish(doc.content_type, text):
            continue
        label = _doc_label(doc.url)
        doc_origin = _doc_origin(doc.url)

        findings: list[_Finding] = []
        if _scan(text, doc_origin, findings):
            tag_capped = True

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

    if dropped_docs or tag_capped or signal_capped:
        reasons = []
        if dropped_docs:
            reasons.append(f"{dropped_docs} document(s) beyond the first "
                           f"{MAX_DOCUMENTS} were ignored")
        if tag_capped:
            reasons.append(f"a document hit the per-document tag cap of "
                           f"{MAX_TAGS_PER_DOC}")
        if signal_capped:
            reasons.append(f"the signal cap of {MAX_SIGNALS} was reached")
        signals.append(Signal(
            analyzer=ANALYZER, kind=f"{ANALYZER}.input-truncated",
            title="Meta-refresh redirect surface map is incomplete: a cap was reached",
            severity="info", confidence=1.0, evidence="; ".join(reasons),
            location="input",
            detail={"dropped_documents": dropped_docs,
                    "tag_cap_reached": tag_capped,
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
