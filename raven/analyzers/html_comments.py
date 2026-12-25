"""Detection-only review map of sensitive content left inside HTML comments.

Signals are review priorities, never verdicts. A hunter doing an authorised
review often keeps a pile of rendered HTML documents they ALREADY captured
against an in-scope target. A cheap question worth answering first is: *do any of
those captured pages ship ``<!-- ... -->`` comments that leak something a
reviewer should look at* — an internal hostname or address, a secret-shaped
token, a developer note that points at an endpoint, or commented-out code that
still references a live URL or a debug flag? Source comments are a classic place
for that kind of leftover to survive into production markup, so this module
points a reviewer straight at the comments worth reading by hand.

It answers that from HTML the operator **already captured**. Comment blocks are
located by their ``<!--`` / ``-->`` delimiters (plain delimiter scanning plus
``re`` for the content checks — no HTML or XML parser is used, nothing is
executed) and only the text *inside* a comment is examined. It is deliberately
kept distinct from any general secrets scan: its whole concern is the
*comment context*, so every ``KIND`` lives in the ``html_comments.*`` namespace
and it never re-flags a secret that sits outside a comment.

What is reported
----------------
* ``html_comments.secret-in-comment`` — a comment holds a secret-shaped value: a
  credential assignment (``password``/``secret``/``token``/``api_key`` …), a
  ``Bearer``/``Basic`` scheme token, or a long high-entropy base64/hex run. The
  value is REDACTED to a shape before anything is emitted.
* ``html_comments.internal-host`` — a comment names an internal host or address
  shape: an RFC1918 / loopback / link-local address, a ``.internal`` /
  ``.local`` / ``.lan`` / ``.corp`` name, ``localhost``, or a ``host:port``.
* ``html_comments.commented-code`` — a comment is commented-out markup/script
  that still references a URL, an endpoint path, or a debug flag.
* ``html_comments.dev-note`` — a developer note (``TODO`` / ``FIXME`` / ``HACK``
  / ``XXX`` / ``DEBUG`` / ``BUG``) that also names a path, an endpoint or a flag.
* ``html_comments.input-truncated`` — a count/length cap was reached and some
  captured input was not examined.

What it does NOT do
-------------------
**Signals are review priorities, never verdicts.** A comment that names an
internal host or carries a token-shaped string is a place to read by hand, not a
finding and not proof that anything is reachable or still live; a human confirms
that. The module is offline and pure (standard library + ``raven`` only): it
opens no socket, reads no file, runs nothing, follows no URL it finds and
executes no JavaScript. It **invents no payload**: every string shown in
``evidence`` is the researcher's OWN captured comment text, clipped and redacted,
never a crafted string the module built. All input is bounded; anything past a
cap is dropped and recorded with an ``html_comments.input-truncated`` signal.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Iterable, Mapping
from urllib.parse import urlsplit

from raven.analyzers.base import (
    MAX_INPUT_CHARS,
    Signal,
    clip,
    redact,
    sort_signals,
)

__all__ = [
    "ANALYZER",
    "CapturedDocument",
    "KINDS",
    "MAX_COMMENTS",
    "MAX_COMMENT_CHARS",
    "MAX_DOCUMENTS",
    "MAX_HTML_CHARS",
    "MAX_SCAN_CHARS",
    "MAX_SIGNALS",
    "MAX_TOKENS",
    "analyze_html_comments",
]

ANALYZER = "html_comments"

KINDS = (
    "html_comments.secret-in-comment",
    "html_comments.internal-host",
    "html_comments.commented-code",
    "html_comments.dev-note",
    "html_comments.input-truncated",
)

# ----------------------------------------------------------------- input caps
MAX_DOCUMENTS = 2_000
MAX_HTML_CHARS = MAX_INPUT_CHARS        # hard ceiling on bytes scanned per document
MAX_SCAN_CHARS = 262_144                # region of a document scanned for comments
MAX_COMMENTS = 2_000                    # comment blocks examined per document
MAX_COMMENT_CHARS = 1_024               # characters of a single comment examined
MAX_TOKENS = 20                         # distinct matched tokens kept per concern
MAX_SIGNALS = 500
EVIDENCE_CHARS = 200

# --------------------------------------------------------------------- references
_CWE_615 = "https://cwe.mitre.org/data/definitions/615.html"   # info in comments
_CWE_540 = "https://cwe.mitre.org/data/definitions/540.html"   # info in source code
_OWASP_WSTG = (
    "https://owasp.org/www-project-web-security-testing-guide/latest/"
    "4-Web_Application_Security_Testing/01-Information_Gathering/"
    "05-Review_Webpage_Content_for_Information_Leakage"
)
_SECRET_REFS = (_CWE_615, _CWE_540)
_INFO_REFS = (_CWE_615, _OWASP_WSTG)


# ----------------------------------------------------- comment block extraction
# Possessive ``{0,N}+`` consumes the bounded inner span without backtracking, so a
# ``<!--`` with no closing ``-->`` within the cap fails in one pass and the match
# stays linear even on a long run of opening sequences.
_COMMENT_RE = re.compile(
    r"<!--((?:(?!-->).){0,%d}+)-->" % MAX_COMMENT_CHARS, re.DOTALL)


def _extract_comments(region: str) -> tuple[list[str], bool, bool]:
    """Return (comment inner texts, count-capped?, length-capped?).

    Terminated ``<!-- ... -->`` blocks are read by regex; a trailing unterminated
    ``<!--`` (no closing delimiter) is picked up by a bounded scan so malformed
    markup never loses data or crashes.
    """
    comments: list[str] = []
    count_capped = False
    length_capped = False
    last_end = 0
    for match in _COMMENT_RE.finditer(region):
        comments.append(match.group(1))
        last_end = match.end()
        if len(comments) >= MAX_COMMENTS:
            if _COMMENT_RE.search(region, match.end()):
                count_capped = True
            return comments, count_capped, length_capped
    # A trailing, unterminated comment (or one longer than the per-comment cap).
    tail = region.find("<!--", last_end)
    if tail != -1:
        inner_start = tail + 4
        inner = region[inner_start:inner_start + MAX_COMMENT_CHARS]
        if len(region) - inner_start > MAX_COMMENT_CHARS:
            length_capped = True
        comments.append(inner)
    return comments, count_capped, length_capped


# -------------------------------------------------------- internal-host shapes
_RFC1918_RE = re.compile(
    r"\b(?:10(?:\.\d{1,3}){3}"
    r"|192\.168(?:\.\d{1,3}){2}"
    r"|172\.(?:1[6-9]|2\d|3[01])(?:\.\d{1,3}){2}"
    r"|127(?:\.\d{1,3}){3}"
    r"|169\.254(?:\.\d{1,3}){2})\b")
_INTERNAL_NAME_RE = re.compile(
    r"(?i)\b(?:localhost"
    r"|[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9-]+)*"
    r"\.(?:internal|local|lan|intranet|intra|corp|localdomain))\b")
_HOST_PORT_RE = re.compile(
    r"(?i)(?<![\w.])(?:localhost"
    r"|\d{1,3}(?:\.\d{1,3}){3}"
    r"|[a-z0-9-]+(?:\.[a-z0-9-]+)+)"
    r":\d{2,5}(?!\d)")


def _internal_hosts(text: str) -> list[str]:
    hits: list[str] = []
    for pattern in (_RFC1918_RE, _INTERNAL_NAME_RE, _HOST_PORT_RE):
        for match in pattern.finditer(text):
            token = match.group(0)
            if token not in hits:
                hits.append(token)
            if len(hits) >= MAX_TOKENS:
                return hits
    return hits


# ------------------------------------------------------------- secret shapes
_SECRET_NAME = (
    r"(?:password|passwd|pwd|passphrase|secret[_-]?key|client[_-]?secret|secret"
    r"|api[_-]?key|apikey|access[_-]?token|refresh[_-]?token|id[_-]?token"
    r"|auth[_-]?token|bearer[_-]?token|session[_-]?key|private[_-]?key|token|auth)")
_SECRET_ASSIGN_RE = re.compile(
    r"(?i)(\b" + _SECRET_NAME + r"\b)(\s*[:=]\s*)"
    r"(\"[^\"]{3,}\"|'[^']{3,}'|[^\s\"'<>;,]{4,})")
_BEARER_RE = re.compile(r"(?i)\b(bearer|basic)\s+([A-Za-z0-9._~+/=-]{8,})")
_TOKEN_CAND_RE = re.compile(r"[A-Za-z0-9+/_=-]{32,}")

# Assignment values that are not secrets (state flags / placeholders).
_VALUE_PLACEHOLDERS = frozenset({
    "true", "false", "null", "none", "nil", "undefined", "yes", "no", "on", "off",
    "0", "1", "changeme", "redacted", "example", "test", "demo", "placeholder",
})


def _unquote(value: str) -> str:
    if len(value) >= 2 and value[0] in "\"'" and value[-1] == value[0]:
        return value[1:-1]
    return value


def _assignment_values(text: str) -> list[tuple[str, str]]:
    """(name, raw value) assignment pairs whose value is not a placeholder."""
    out: list[tuple[str, str]] = []
    for match in _SECRET_ASSIGN_RE.finditer(text):
        name = match.group(1)
        raw = match.group(3)
        inner = _unquote(raw).strip()
        if not inner or inner.lower() in _VALUE_PLACEHOLDERS:
            continue
        out.append((name.lower(), raw))
        if len(out) >= MAX_TOKENS:
            break
    return out


def _looks_secret_token(token: str) -> bool:
    if len(token) < 32:
        return False
    if token.count("/") >= 2:            # a long path, not a token
        return False
    if re.fullmatch(r"[0-9a-fA-F]+", token):
        return len(token) >= 32
    if not re.fullmatch(r"[A-Za-z0-9+/_=-]+", token):
        return False
    has_lower = any(c.islower() for c in token)
    has_upper = any(c.isupper() for c in token)
    has_digit = any(c.isdigit() for c in token)
    return has_digit and (has_lower or has_upper)


def _standalone_tokens(text: str) -> list[str]:
    hits: list[str] = []
    for match in _TOKEN_CAND_RE.finditer(text):
        token = match.group(0)
        if _looks_secret_token(token) and token not in hits:
            hits.append(token)
        if len(hits) >= MAX_TOKENS:
            break
    return hits


def _secret_reasons(text: str) -> list[str]:
    reasons: list[str] = []
    if _assignment_values(text):
        reasons.append("credential-shaped assignment")
    if _BEARER_RE.search(text):
        reasons.append("authorization-scheme token")
    if _standalone_tokens(text):
        reasons.append("long high-entropy token")
    return reasons


def _mask_value(value: str) -> str:
    if len(value) >= 2 and value[0] in "\"'" and value[-1] == value[0]:
        return value[0] + redact(value[1:-1], 0) + value[0]
    return redact(value, 0)


def _redact_comment(text: str) -> str:
    """Mask any secret-shaped substring in a captured comment before it is shown."""
    v = _SECRET_ASSIGN_RE.sub(
        lambda m: m.group(1) + m.group(2) + _mask_value(m.group(3)), text)
    v = _BEARER_RE.sub(lambda m: f"{m.group(1)} {redact(m.group(2), 0)}", v)
    v = _TOKEN_CAND_RE.sub(
        lambda m: redact(m.group(0), 0) if _looks_secret_token(m.group(0))
        else m.group(0), v)
    return v


# ----------------------------------------------------- endpoints / notes / code
_ENDPOINT_RE = re.compile(
    r"(?i)(?:https?://[^\s\"'<>]{3,}"
    r"|(?<![\w.])/[a-z0-9][\w./-]{2,}"
    r"|\?[a-z_][\w-]*=[^\s\"'<>&]+)")
_FLAG_RE = re.compile(
    r"(?i)(?:(?<![\w-])--[a-z][\w-]{2,}"
    r"|\b[\w.]*(?:debug|verbose|staging|flag|enabled?|disabled?|mock|bypass)"
    r"[\w.]*\s*[:=]\s*(?:true|false|1|0|on|off|\"?[a-z0-9]+\"?)"
    r"|\bfeature[_-]?flag\b)")
_DEV_NOTE_RE = re.compile(r"(?i)(?<![\w])(TODO|FIXME|HACK|XXX|DEBUG|BUG)(?![\w])")
_CODE_RE = re.compile(
    r"(?i)(?:</?(?:a|img|script|iframe|link|form|div|span|input|button)\b"
    r"|\b(?:function|return|var|let|const|async|await|import|export)\b"
    r"|console\.\w+|=>|fetch\s*\(|\.ajax\b|XMLHttpRequest|document\.\w+)")


def _match_tokens(pattern: "re.Pattern[str]", text: str) -> list[str]:
    hits: list[str] = []
    for match in pattern.finditer(text):
        token = match.group(0)
        if token not in hits:
            hits.append(token)
        if len(hits) >= MAX_TOKENS:
            break
    return hits


# ------------------------------------------------------------- captured input

@dataclass(frozen=True)
class CapturedDocument:
    """One captured HTML document reduced to what the comment-review map reads.

    ``url`` may be an absolute URL or a path (used only to label where a comment
    was seen; stored with the scheme, host and path only). ``html`` is the
    captured response markup (text or bytes). ``content_type`` is the recorded
    content type, kept for context only. Nothing here is sent, fetched or
    executed.
    """

    url: str | None = None
    html: Any = None
    content_type: str | None = None


def _coerce(item: Any) -> CapturedDocument | None:
    if isinstance(item, CapturedDocument):
        return item
    if isinstance(item, Mapping):
        get = item.get
        return CapturedDocument(
            url=get("url"),
            html=get("html", get("body")),
            content_type=get("content_type", get("contentType")))
    if isinstance(item, (str, bytes, bytearray)):
        return CapturedDocument(html=item)
    return None


def _doc_html(value: Any) -> tuple[str, bool]:
    """Return (bounded text, truncated?) for a captured HTML body."""
    if value is None:
        return "", False
    if isinstance(value, (bytes, bytearray)):
        full = len(value)
        text = bytes(value[:MAX_HTML_CHARS]).decode("utf-8", "replace")
        return text, full > MAX_HTML_CHARS
    text = str(value)
    return text[:MAX_HTML_CHARS], len(text) > MAX_HTML_CHARS


def _target(url: Any, content_type: Any) -> str:
    if url is None:
        base = ""
    else:
        base = str(url)[:MAX_HTML_CHARS].strip()
    if not base:
        ct = str(content_type).strip() if content_type else ""
        return clip(ct, 120) if ct else "(no url)"
    try:
        parts = urlsplit(base)
        host = parts.hostname or ""
        port = parts.port
        scheme = parts.scheme.lower()
    except ValueError:
        parts, host, port, scheme = None, "", None, ""
    if parts is not None and scheme in ("http", "https") and host:
        authority = f"[{host}]" if ":" in host else host
        if port is not None and port not in (80, 443):
            authority += f":{port}"
        return clip(f"{scheme}://{authority}{parts.path or '/'}", 200)
    path = base.split("?", 1)[0].split("#", 1)[0]
    return clip(path or "/", 200) or "/"


# ------------------------------------------------------------------- signals

_NOT_ESTABLISHED = (
    "Whether anything named here is still live or reachable, and whether it "
    "matters in context; this signal is a review priority only."
)
_NEXT_SECRET = (
    "Read the comment by hand to judge whether the value is a real credential and "
    "whether it must be removed from the shipped markup; the value shown is your "
    "own capture, redacted, not a conclusion."
)
_NEXT_HOST = (
    "Read the comment by hand to judge whether the internal host or address should "
    "be exposed in shipped markup; the text shown is your own capture, not a "
    "conclusion."
)
_NEXT_CODE = (
    "Read the commented-out code by hand to see whether the URL, endpoint or flag "
    "it references is still active and should ship; the snippet shown is your own "
    "captured markup, not a conclusion."
)
_NEXT_NOTE = (
    "Read the developer note by hand to see whether the path, endpoint or flag it "
    "names points at something a reviewer should follow up; the note shown is your "
    "own capture, not a conclusion."
)


def _common_detail(target: str, index: int, extra: dict) -> dict:
    detail = {
        "target": target,
        "comment_index": index,
        "where": "html-comment",
    }
    detail.update(extra)
    return detail


def _secret_signal(target: str, index: int, reasons: list[str],
                   snippet: str) -> Signal:
    observed = [
        f"An HTML comment holds a secret-shaped value "
        f"({', '.join(reasons)}); the value is redacted here.",
    ]
    inferred = [
        "A secret-shaped value left in a shipped comment is a place to review for "
        "a leaked credential; this is a place to look, not an established finding.",
    ]
    detail = _common_detail(target, index, {
        "match": reasons,
        "observed": observed,
        "inferred": inferred,
        "not_established": [_NOT_ESTABLISHED],
        "next_steps": [_NEXT_SECRET],
    })
    return Signal(
        analyzer=ANALYZER, kind=f"{ANALYZER}.secret-in-comment",
        title=clip("HTML-comment review candidate: secret-shaped value in a "
                   f"comment on {target}", 200),
        severity="medium", confidence=0.6,
        evidence=snippet,
        location=clip(f"{target} comment#{index}", 300),
        detail=detail, references=_SECRET_REFS)


def _host_signal(target: str, index: int, hosts: list[str],
                 snippet: str) -> Signal:
    observed = [
        f"An HTML comment names an internal host or address shape "
        f"(e.g. {clip(', '.join(hosts[:5]), 120)}).",
    ]
    inferred = [
        "An internal host or address left in a shipped comment is a place to "
        "review for infrastructure disclosure; this is a place to look, not an "
        "established finding.",
    ]
    detail = _common_detail(target, index, {
        "hosts": [clip(h, 120) for h in hosts[:MAX_TOKENS]],
        "observed": observed,
        "inferred": inferred,
        "not_established": [_NOT_ESTABLISHED],
        "next_steps": [_NEXT_HOST],
    })
    return Signal(
        analyzer=ANALYZER, kind=f"{ANALYZER}.internal-host",
        title=clip("HTML-comment review candidate: internal host/address in a "
                   f"comment on {target}", 200),
        severity="low", confidence=0.5,
        evidence=snippet,
        location=clip(f"{target} comment#{index}", 300),
        detail=detail, references=_INFO_REFS)


def _code_signal(target: str, index: int, refs: list[str],
                 snippet: str) -> Signal:
    observed = [
        "An HTML comment contains commented-out code that references "
        f"{clip(', '.join(refs[:5]), 120)}.",
    ]
    inferred = [
        "Commented-out code that still references a URL, endpoint or debug flag is "
        "a place to review for a disabled or hidden path; this is a place to look, "
        "not an established finding.",
    ]
    detail = _common_detail(target, index, {
        "references_found": [clip(r, 120) for r in refs[:MAX_TOKENS]],
        "observed": observed,
        "inferred": inferred,
        "not_established": [_NOT_ESTABLISHED],
        "next_steps": [_NEXT_CODE],
    })
    return Signal(
        analyzer=ANALYZER, kind=f"{ANALYZER}.commented-code",
        title=clip("HTML-comment review candidate: commented-out code references "
                   f"a URL/endpoint/flag on {target}", 200),
        severity="low", confidence=0.45,
        evidence=snippet,
        location=clip(f"{target} comment#{index}", 300),
        detail=detail, references=_INFO_REFS)


def _note_signal(target: str, index: int, notes: list[str], refs: list[str],
                 snippet: str) -> Signal:
    observed = [
        f"An HTML comment carries a developer note ({', '.join(notes[:5])}) that "
        f"also names {clip(', '.join(refs[:5]), 120)}.",
    ]
    inferred = [
        "A developer note that points at a path, endpoint or flag is a place to "
        "review for an unfinished or risky area; this is a place to look, not an "
        "established finding.",
    ]
    detail = _common_detail(target, index, {
        "note_markers": notes[:MAX_TOKENS],
        "references_found": [clip(r, 120) for r in refs[:MAX_TOKENS]],
        "observed": observed,
        "inferred": inferred,
        "not_established": [_NOT_ESTABLISHED],
        "next_steps": [_NEXT_NOTE],
    })
    return Signal(
        analyzer=ANALYZER, kind=f"{ANALYZER}.dev-note",
        title=clip("HTML-comment review candidate: developer note naming a "
                   f"path/endpoint/flag on {target}", 200),
        severity="info", confidence=0.4,
        evidence=snippet,
        location=clip(f"{target} comment#{index}", 300),
        detail=detail, references=_INFO_REFS)


def analyze_html_comments(
    documents: "CapturedDocument | Iterable[CapturedDocument] | None",
) -> list[Signal]:
    """Map the sensitive-HTML-comment review surface of captured documents.

    Accepts one :class:`CapturedDocument` (or a ``dict``/``str``/``bytes`` coerced
    into one) or an iterable of them. Only the text inside ``<!-- ... -->`` blocks
    is examined. Returns a deterministic, review-priority-sorted list of
    :class:`Signal`: secret-shaped values (redacted), internal host/address
    shapes, commented-out code referencing a URL/endpoint/flag, and developer
    notes naming a path/endpoint/flag. Nothing is executed, no URL found is
    followed and no payload is produced. Bad input is never fatal — uncoercible
    items are counted and reported, not raised.
    """
    if documents is None:
        return []
    if isinstance(documents, (CapturedDocument, str, bytes, bytearray, Mapping)):
        documents = [documents]
    try:
        iterator = iter(documents)
    except TypeError:
        iterator = iter([documents])

    signals: list[Signal] = []
    seen: set[tuple] = set()
    dropped = 0
    ignored = 0
    truncated = 0
    comment_capped = 0
    capped = False

    def add(sig: Signal, key: tuple) -> bool:
        if key in seen:
            return True
        seen.add(key)
        if len(signals) >= MAX_SIGNALS:
            return False
        signals.append(sig)
        return True

    for index, item in enumerate(iterator):
        if index >= MAX_DOCUMENTS:
            dropped += 1
            continue
        doc = _coerce(item)
        if doc is None:
            ignored += 1
            continue
        html, was_truncated = _doc_html(doc.html)
        region = html[:MAX_SCAN_CHARS]
        if was_truncated or len(html) > MAX_SCAN_CHARS:
            truncated += 1
        if "<!--" not in region:
            continue
        target = _target(doc.url, doc.content_type)

        comments, count_capped, length_capped = _extract_comments(region)
        if count_capped or length_capped:
            comment_capped += 1

        for c_index, inner in enumerate(comments):
            if not inner.strip():
                continue
            snippet = clip(_redact_comment(inner), EVIDENCE_CHARS)

            hosts = _internal_hosts(inner)
            secret_reasons = _secret_reasons(inner)
            endpoints = _match_tokens(_ENDPOINT_RE, inner)
            flags = _match_tokens(_FLAG_RE, inner)
            notes = _match_tokens(_DEV_NOTE_RE, inner)
            is_code = bool(_CODE_RE.search(inner))
            refs = endpoints + flags

            if secret_reasons:
                key = ("secret", target, c_index, snippet, tuple(secret_reasons))
                if not add(_secret_signal(target, c_index, secret_reasons, snippet),
                           key):
                    capped = True
                    break
            if hosts:
                key = ("host", target, c_index, snippet, tuple(hosts))
                if not add(_host_signal(target, c_index, hosts, snippet), key):
                    capped = True
                    break
            if is_code and refs:
                key = ("code", target, c_index, snippet, tuple(refs))
                if not add(_code_signal(target, c_index, refs, snippet), key):
                    capped = True
                    break
            if notes and refs:
                key = ("note", target, c_index, snippet, tuple(notes), tuple(refs))
                if not add(_note_signal(target, c_index, notes, refs, snippet),
                           key):
                    capped = True
                    break
        if capped:
            break

    if dropped or ignored or truncated or comment_capped or capped:
        reasons = []
        kind = f"{ANALYZER}.input-truncated"
        if dropped:
            reasons.append(f"{dropped} document(s) beyond the first {MAX_DOCUMENTS} "
                           "were ignored")
        if truncated:
            reasons.append(f"{truncated} document(s) longer than the scan cap were "
                           "clipped")
        if comment_capped:
            reasons.append(f"{comment_capped} document(s) had comments beyond a "
                           "per-document cap")
        if capped:
            reasons.append(f"the signal cap of {MAX_SIGNALS} was reached")
        if ignored:
            reasons.append(f"{ignored} item(s) could not be read as a document")
        signals.append(Signal(
            analyzer=ANALYZER, kind=kind,
            title="HTML-comment review map is incomplete: some input was not read",
            severity="info", confidence=1.0,
            evidence=clip("; ".join(reasons), 200),
            location="input",
            detail={"dropped_documents": dropped, "ignored_items": ignored,
                    "truncated_documents": truncated,
                    "comment_capped_documents": comment_capped,
                    "signal_cap_reached": capped}))

    signals.sort(key=lambda s: (
        s.kind, s.location, s.evidence,
        repr(sorted(s.detail.items(), key=lambda kv: kv[0]))))
    return sort_signals(signals)
