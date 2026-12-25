"""Service worker registration / importScripts review surface from captured documents.

This analyzer reads documents the operator has ALREADY captured (a page's HTML or
a JavaScript bundle's text, with the URL it was served from) and points out the
*service worker* surface a reviewer should look at first. A service worker sits in
front of every request its scope covers, so a registration — especially one scoped
at the site root, one whose script URL or scope is derived from a user-controllable
source shape, or worker code that imports script from another host — is worth a
careful look by hand.

It reads a :class:`CapturedDocument` with a lightweight, regex-only pass. It sends
nothing, fetches nothing, resolves nothing and never executes any JavaScript.
Signals are review priorities, never verdicts: the analyzer only flags the
researcher's OWN captured markup / script, clipped and redacted, so a human can
read it by hand and decide whether a registration is actually reachable with a
controlled value. It never invents a service worker script, a scope value or an
off-origin URL to try; a value shown in ``evidence`` is one the operator already
captured.

What is reported
----------------
* ``service_worker.broad-scope`` — a ``navigator.serviceWorker.register(...)`` call
  that requests a site-root scope, either with an explicit ``{scope: "/"}`` option
  or, with no scope option, a root-level script path whose default scope is the
  origin root (``detail["via"]`` says which). Full-origin control, review first.
* ``service_worker.registration-from-input`` — the ``register()`` script URL or the
  ``scope`` option reads a user-controllable source SHAPE (``location.*``, a query
  param getter, ``URLSearchParams``, ``window.name`` ...) in the same call.
* ``service_worker.offsite-importscripts`` — an ``importScripts(...)`` call inside
  captured worker code names a script on a host other than the document's.
* ``service_worker.registration-present`` — a ``register()`` call that is neither
  root-scoped nor source-derived (info: a registration worth reviewing).
* ``service_worker.input-truncated`` — a cap was reached (documents, matches or
  signals); the map is incomplete.
* ``service_worker.input-ignored`` — one or more inputs were not
  CapturedDocument-shaped and were skipped.

Limits
------
* This is pattern recognition with regular expressions, not a parser and not
  data-flow analysis. A source is linked to a registration only by being present
  in the same call's script-URL or scope value: no aliasing, no cross-statement
  flow, no object tracking. A registration through a ``serviceWorker`` reference
  stored in another variable is not recognised.
* Patterns may match text inside comments or string literals; evidence is clipped
  and redacted and every signal is a review priority a human confirms.
* ``severity`` and ``confidence`` rank review effort, not exploitability; the
  analyzer never decides that a registration is actually reachable.
* Host comparison uses :mod:`urllib.parse` string parsing only; nothing is
  resolved or fetched. When the document URL is unknown the off-host observation
  carries lower confidence and ``detail`` says so.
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

from raven.analyzers.base import MAX_INPUT_CHARS, Signal, clip, redact, sort_signals

__all__ = [
    "ANALYZER",
    "CapturedDocument",
    "KINDS",
    "MAX_ARG_CHARS",
    "MAX_DOCUMENTS",
    "MAX_HTML_CHARS",
    "MAX_LITERALS_PER_CALL",
    "MAX_MATCHES_PER_DOC",
    "MAX_SIGNALS",
    "MAX_VALUE_CHARS",
    "SOURCE_SHAPES",
    "analyze_service_worker",
]

ANALYZER = "service_worker"

KINDS = (
    "service_worker.broad-scope",
    "service_worker.registration-from-input",
    "service_worker.offsite-importscripts",
    "service_worker.registration-present",
    "service_worker.input-truncated",
    "service_worker.input-ignored",
)

# ----------------------------------------------------------------- input caps
MAX_DOCUMENTS = 1_000
MAX_HTML_CHARS = MAX_INPUT_CHARS          # 2_000_000
MAX_SIGNALS = 500
MAX_MATCHES_PER_DOC = 2_000               # register + importScripts calls scanned
MAX_VALUE_CHARS = 400                     # characters of a scope value scanned
MAX_ARG_CHARS = 600                       # characters of a call argument list scanned
MAX_LITERALS_PER_CALL = 50                # string literals read from one importScripts call
EVIDENCE_CHARS = 160

# -------------------------------------------------- service-worker recognisers
# Whitespace runs are bounded so hostile whitespace floods cannot slow the scan.
# `navigator.serviceWorker.register(` (navigator optional), on a global receiver.
_REGISTER = re.compile(
    r"(?<![\w$.])(?:navigator\s{0,6}\.\s{0,6})?serviceWorker\s{0,6}\.\s{0,6}"
    r"register\s{0,6}\("
)
# `importScripts(` inside worker code.
_IMPORT_SCRIPTS = re.compile(r"(?<![\w$.])importScripts\s{0,6}\(")

# ------------------------------------------------------ user-controllable sources
# label -> recogniser run inside a script-URL / scope value only. (Shared shapes
# with the client-side redirect surface; this is the catalogue of SOURCE shapes,
# never a payload.)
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

# ------------------------------------------------------- scope option / literals
_SCOPE_KEY = re.compile(r"(?<![\w$.])scope\s{0,6}:\s{0,6}")
_STRING_LIT = re.compile(r"""(['"])(?P<v>(?:(?!\1)[^\\\n]|\\.){0,2048})\1""")
_CONST_STR = re.compile(r"""(['"`])(?:(?!\1)[^\\]|\\.)*\1""")
_HAS_IDENT = re.compile(r"[A-Za-z_$]")
_SCHEME = re.compile(r"(?i)^[a-z][a-z0-9+.\-]*://")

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
    text = _SECRET_QUERY.sub(lambda m: m.group(1) + "=" + redact(m.group(2), 0), text)
    return text


# ---------------------------------------------------------------- captured input

@dataclass(frozen=True)
class CapturedDocument:
    """One captured document reduced to its service-worker surface.

    ``url`` is the address the document was served from (used only for off-host
    comparison of ``importScripts`` targets and as a review label). ``html`` is the
    captured markup or JavaScript text (``str`` or ``bytes``). ``content_type`` is
    optional and kept only as a review label. Nothing here is sent anywhere.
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


def _target_host(target: str) -> str:
    """Host named by a URL literal, or "" for a relative / host-less reference."""
    t = target.strip()
    host = ""
    try:
        if t[:2] == "//":
            host = urlsplit("//" + t[2:]).hostname or ""
        elif _SCHEME.match(t):
            host = urlsplit(t).hostname or ""
    except ValueError:
        host = ""
    return (host or "").rstrip(".").lower()


def _is_root_scope_script(url_literal: str) -> bool:
    """A root-absolute script path (``/sw.js``) whose default scope is the origin root.

    Only a host-less, root-absolute path with no further directory counts. An
    absolute (cross-host) URL or a directory-nested path does not, so the default
    scope is never over-claimed.
    """
    t = url_literal.strip().split("?", 1)[0].split("#", 1)[0]
    if not t or t[:2] == "//" or _SCHEME.match(t):
        return False
    return t.startswith("/") and t != "/" and "/" not in t[1:]


def _find_sources(segment: str) -> list[str]:
    hits: list[str] = []
    for label, pattern in _SOURCES:
        if pattern.search(segment) and label not in hits:
            hits.append(label)
    return hits


def _call_args(text: str, open_pos: int, limit: int = MAX_ARG_CHARS):
    """Top-level argument spans and the end offset of the call whose ``(`` is at ``open_pos``.

    Bounded: an argument list longer than ``limit`` is returned truncated.
    """
    stop = min(len(text), open_pos + 1 + limit)
    depth = 0
    spans: list[tuple[int, int]] = []
    a = open_pos + 1
    i = open_pos + 1
    while i < stop:
        c = text[i]
        if c in "([{":
            depth += 1
        elif c in ")]}":
            if depth == 0:
                spans.append((a, i))
                return spans, i
            depth -= 1
        elif c == "," and depth == 0:
            spans.append((a, i))
            a = i + 1
        i += 1
    spans.append((a, stop))
    return spans, stop


def _first_string_literal(segment: str) -> str | None:
    m = _STRING_LIT.search(segment)
    return m.group("v") if m is not None else None


def _scope_value(options_text: str) -> tuple[str | None, list[str], bool]:
    """``(literal_value, source_shapes, scope_option_present)`` from an options span."""
    m = _SCOPE_KEY.search(options_text)
    if m is None:
        return (None, [], False)
    start = m.end()
    stop = min(len(options_text), start + MAX_VALUE_CHARS)
    depth = 0
    i = start
    end = stop
    while i < stop:
        c = options_text[i]
        if c in "([{":
            depth += 1
        elif c in ")]}":
            if depth == 0:
                end = i
                break
            depth -= 1
        elif c == "," and depth == 0:
            end = i
            break
        i += 1
    value = options_text[start:end].strip()
    literal = None
    if value and _CONST_STR.fullmatch(value) is not None:
        literal = _first_string_literal(value)
    return (literal, _find_sources(value), True)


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
    snippet: str
    sources: tuple
    extra: dict


def _scan_registrations(text: str, doc_host: str, findings: list[_Finding],
                        budget: list[int]) -> None:
    for m in _REGISTER.finditer(text):
        if budget[0] <= 0:
            return
        budget[0] -= 1
        spans, call_end = _call_args(text, m.end() - 1)
        url_seg = text[spans[0][0]:spans[0][1]] if spans else ""
        url_sources = _find_sources(url_seg)
        url_literal = _first_string_literal(url_seg)
        script_off_host = ""
        if url_literal is not None:
            script_off_host = _target_host(url_literal)
        scope_literal = None
        scope_sources: list[str] = []
        scope_present = False
        if len(spans) >= 2:
            scope_literal, scope_sources, scope_present = _scope_value(
                text[spans[1][0]:spans[1][1]])

        snippet = clip(_redact_snippet(
            text[m.start():min(call_end + 1, m.start() + EVIDENCE_CHARS + 240)]),
            EVIDENCE_CHARS)

        emitted_specific = False

        # ---- site-root scope -------------------------------------------------
        if scope_literal is not None and scope_literal.strip() == "/":
            emitted_specific = True
            findings.append(_Finding(
                "broad-scope", "medium", 0.5, m.start(), snippet, (),
                {"via": "explicit-scope", "scope": "/",
                 "script_off_host": script_off_host}))
        elif not scope_present and url_literal is not None and _is_root_scope_script(url_literal):
            emitted_specific = True
            findings.append(_Finding(
                "broad-scope", "medium", 0.35, m.start(), snippet, (),
                {"via": "default-scope", "script": clip(_redact_snippet(url_literal), 200),
                 "script_off_host": script_off_host}))

        # ---- script URL / scope derived from a source shape ------------------
        if scope_sources:
            emitted_specific = True
            findings.append(_Finding(
                "registration-from-input", "medium", 0.5, m.start(), snippet,
                tuple(scope_sources),
                {"via": "scope", "script_off_host": script_off_host}))
        if url_sources:
            emitted_specific = True
            findings.append(_Finding(
                "registration-from-input", "medium", 0.5, m.start(), snippet,
                tuple(url_sources),
                {"via": "script-url", "script_off_host": script_off_host}))

        # ---- otherwise: a registration worth reviewing (info) ----------------
        if not emitted_specific:
            findings.append(_Finding(
                "registration-present", "info", 0.3, m.start(), snippet, (),
                {"script": clip(_redact_snippet(url_literal), 200) if url_literal is not None else "",
                 "script_off_host": script_off_host}))


def _scan_importscripts(text: str, doc_host: str, findings: list[_Finding],
                        budget: list[int]) -> None:
    for m in _IMPORT_SCRIPTS.finditer(text):
        if budget[0] <= 0:
            return
        budget[0] -= 1
        spans, call_end = _call_args(text, m.end() - 1)
        off_hosts: list[str] = []
        literals = 0
        for a, b in spans:
            if literals >= MAX_LITERALS_PER_CALL:
                break
            for lm in _STRING_LIT.finditer(text, a, b):
                if literals >= MAX_LITERALS_PER_CALL:
                    break
                literals += 1
                host = _target_host(lm.group("v"))
                if host and host != doc_host and host not in off_hosts:
                    off_hosts.append(host)
        if not off_hosts:
            continue
        snippet = clip(_redact_snippet(
            text[m.start():min(call_end + 1, m.start() + EVIDENCE_CHARS + 240)]),
            EVIDENCE_CHARS)
        findings.append(_Finding(
            "offsite-importscripts", "medium", 0.5 if doc_host else 0.4, m.start(),
            snippet, (),
            {"off_hosts": off_hosts[:20], "document_host_known": bool(doc_host),
             "document_host": doc_host}))


# ---------------------------------------------------------------- signals

_NOT_ESTABLISHED = (
    "Whether this registration is actually reachable with a controlled value, and "
    "whether the scope and script source are constrained; this signal is a review "
    "priority only."
)
_NEXT_REGISTER = (
    "Read the captured script by hand and check how the service worker is registered "
    "and whether its script URL or scope can be influenced; the text shown is your "
    "own captured input, not a verdict."
)
_NEXT_SCOPE = (
    "Confirm the scope the registration requests and what requests it intercepts; a "
    "root scope places the worker in front of the whole origin."
)
_NEXT_IMPORT = (
    "Confirm, in the captured worker code, which host the imported script is served "
    "from and whether that host is in scope and trusted; the text shown is your own "
    "captured input."
)

_REFERENCES = (
    "https://developer.mozilla.org/en-US/docs/Web/API/ServiceWorkerContainer/register",
    "https://developer.mozilla.org/en-US/docs/Web/API/WorkerGlobalScope/importScripts",
    "https://cheatsheetseries.owasp.org/cheatsheets/"
    "DOM_based_XSS_Prevention_Cheat_Sheet.html",
    "https://w3c.github.io/ServiceWorker/",
)

_KIND_WORDS = {
    "broad-scope":
        "A service worker registration requests a site-root scope, so the worker "
        "sits in front of every request on the origin.",
    "registration-from-input":
        "A service worker registration reads a user-controllable source shape in its "
        "script URL or scope in the same call.",
    "offsite-importscripts":
        "Captured worker code imports a script from a host other than the document's.",
    "registration-present":
        "A navigator.serviceWorker.register() call worth a manual look.",
}


def _make_signal(label: str, line: int, col: int, fnd: _Finding) -> Signal:
    location = clip(f"{label} {line}:{col}", 300)
    if fnd.kind == "broad-scope":
        where = ("an explicit root scope" if fnd.extra.get("via") == "explicit-scope"
                 else "a root-level script whose default scope is the origin root")
        title = clip(
            "Service worker registration review candidate: a registration requests "
            f"{where}", 200)
        next_steps = [_NEXT_SCOPE, _NEXT_REGISTER]
    elif fnd.kind == "registration-from-input":
        part = "scope" if fnd.extra.get("via") == "scope" else "script URL"
        title = clip(
            "Service worker registration review candidate: the register() "
            f"{part} reads a user-controllable source "
            f"({', '.join(fnd.sources)})", 200)
        next_steps = [_NEXT_REGISTER, _NEXT_SCOPE]
    elif fnd.kind == "offsite-importscripts":
        title = clip(
            "Service worker importScripts review candidate: worker code imports "
            "script from another host", 200)
        next_steps = [_NEXT_IMPORT]
    else:
        title = clip(
            "Service worker registration to review: a navigator.serviceWorker."
            "register() call", 200)
        next_steps = [_NEXT_REGISTER, _NEXT_SCOPE]

    observed = [_KIND_WORDS[fnd.kind]]
    if fnd.sources:
        observed.append("Source shape(s) seen in the same call: "
                        + ", ".join(fnd.sources) + ".")
    if fnd.kind == "offsite-importscripts":
        observed.append("Imported host(s): " + ", ".join(fnd.extra.get("off_hosts", [])) + ".")
        if not fnd.extra.get("document_host_known"):
            observed.append("The document URL is unknown, so the off-host observation "
                            "is lower-confidence.")
    elif fnd.extra.get("script_off_host"):
        observed.append("The registration script URL names another host "
                        f"({fnd.extra['script_off_host']}).")
    inferred = [
        "If the script URL or scope can be influenced, or the worker runs code from "
        "an untrusted host, a reviewer can check by hand what the worker then "
        "controls; this is a place to look, not an established finding."
    ]
    detail = {
        "line": line,
        "column": col,
        "sources": list(fnd.sources),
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


def analyze_service_worker(
    documents: "CapturedDocument | Iterable[CapturedDocument] | str | None",
) -> list[Signal]:
    """Map the service-worker review surface of captured documents.

    Accepts one :class:`CapturedDocument` (or a ``str`` / ``bytes`` / mapping that
    is coerced into one), or an iterable of them. Returns a deterministic,
    review-priority-sorted list of :class:`Signal`. Evidence is the researcher's
    own captured markup / script, clipped and redacted; no service worker script,
    scope value or off-origin URL to try is ever produced. Bad input never raises:
    items that are not document-shaped are skipped and reported with an
    ``input-ignored`` signal.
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
        _scan_registrations(text, doc_host, findings, budget)
        _scan_importscripts(text, doc_host, findings, budget)
        if budget[0] <= 0:
            match_capped = True

        positions = _locate(text, (f.offset for f in findings))
        for fnd in findings:
            line, col = positions.get(fnd.offset, (1, 1))
            sig = _make_signal(label, line, col, fnd)
            key = (sig.kind, sig.location, sig.evidence, tuple(sorted(sig.detail.get("sources", []))),
                   sig.detail.get("via", ""))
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
            title="Service worker surface map is incomplete: a cap was reached",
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
