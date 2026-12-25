"""Offline pattern-extractor for mining a captured body or JS bundle.

Signals are review priorities, never verdicts: this module emits no signals at
all. Like :mod:`raven.reqlab.encoders` and :mod:`raven.reqlab.query_builder` it
is a pure text/data transform — a bench where a researcher sweeps a response
body, a JavaScript bundle or any blob they ALREADY captured against an
authorized, in-scope target and surfaces the review targets buried in it
(absolute URLs, relative endpoint shapes, hosts, e-mail addresses,
credential-shaped tokens, parameter names and code comments). It directly
supports a "harvest the JS bundles, map every endpoint" workflow.

It is an extractor/formatter, not a judge. It makes no security claim about any
match: a match is a place for a human to look, never a statement that anything
is wrong. Nothing is ever sent, fetched, resolved, read from disk or written,
and no string is ever invented — every value returned is a slice of the
researcher's OWN captured input, clipped, and (for the ``secrets`` kind) masked
so no raw credential is ever placed in the output.

What it does

* :func:`extract` runs a set of built-in regular-expression extractors over the
  supplied text and returns a frozen :class:`ExtractResult`. Per kind it reports
  the deduplicated, stably sorted matches, bounded to :data:`MAX_MATCHES` with a
  per-kind ``truncated`` flag.
* ``kinds=None`` runs every extractor; otherwise only the named kinds run (a bare
  string names one). The built-in kinds are in :data:`KINDS`:

  - ``urls``      absolute ``http(s)://`` URLs (userinfo credentials stripped)
  - ``endpoints`` relative API path shapes (``/api/...``, ``/v1/...``,
    ``fetch``/``axios`` string paths) — for endpoint mapping
  - ``hosts``     host names and ``host:port`` pairs
  - ``emails``    e-mail addresses
  - ``secrets``   credential-SHAPED tokens (JWTs, long base64/hex blobs,
    ``api_key=``/``bearer`` assignments, AWS-key-shaped ids). Every match is
    REDACTED with the base ``redact`` helper: the output carries only a masked
    preview plus which pattern matched, never the raw token.
  - ``params``    query-string and JSON/body parameter *names* (names only)
  - ``comments``  ``//`` line, ``/* */`` block and ``<!-- -->`` comment bodies

Limits, by design

* Pure standard library (``re``, ``json``, ``dataclasses``, ``typing``) plus the
  ``raven`` package (``clip``/``redact`` from :mod:`raven.analyzers.base`). No
  sockets, no filesystem, no subprocess, no ``eval``/``exec``, no ``pickle``, no
  XML, no network.
* **Defensive: nothing here raises on bad input.** Wrongly typed, junk, binary or
  oversized input is coerced to what can be handled and the reason is recorded as
  a ``kind: message`` note (kinds come from :data:`NOTE_KINDS`); an
  :class:`ExtractResult` is always returned.
* Everything is bounded: :data:`MAX_INPUT` characters of input text,
  :data:`MAX_MATCHES` matches per kind and :data:`MAX_MATCH_CHARS` characters per
  match. Anything past a cap is dropped or clipped and a note records it.
* Output is deterministic: matches are deduplicated and sorted before the cap is
  applied, so the same input always yields the same result.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Iterable, Optional, Union

from raven.analyzers.base import clip, redact

__all__ = [
    "DISCLAIMER",
    "KINDS",
    "MAX_INPUT",
    "MAX_MATCHES",
    "MAX_MATCH_CHARS",
    "NOTE_KINDS",
    "SECRET_PATTERNS",
    "ExtractMatch",
    "ExtractResult",
    "extract",
]

Text = Union[str, bytes, bytearray, memoryview]

# Hard ceiling on the input text, in characters (shared with the analyzers).
MAX_INPUT = 2_000_000
# Most matches kept per kind; anything past this is dropped and flagged.
MAX_MATCHES = 256
# Most characters kept in one match (also the clip budget for comment bodies).
MAX_MATCH_CHARS = 300

# Built-in extractor kinds, in their canonical output order.
KINDS = ("urls", "endpoints", "hosts", "emails", "secrets", "params", "comments")

# Names of the credential-shaped sub-patterns surfaced under the ``secrets`` kind.
SECRET_PATTERNS = ("jwt", "aws_key", "assignment", "base64", "hex")

DISCLAIMER = (
    "Pattern matches extracted from captured input, as review targets for a "
    "human; each is a place to look, not a judgement about anything found."
)

# Every machine id that can start a note ("kind: message"). A note never contains
# any matched text — only structural facts and counts — so notes stay safe to log.
NOTE_KINDS = frozenset({
    "empty-input", "input-ignored", "input-truncated",
    "unknown-kind", "matches-truncated",
})


# --------------------------------------------------------------------------- patterns

# Absolute http(s) URL; stops at whitespace, quotes and closing brackets.
_URL_RE = re.compile(r"https?://[^\s'\"`<>\\)\]}]+", re.IGNORECASE)
# userinfo (user:pass@) written into a URL, so it can be dropped before output.
_USERINFO_RE = re.compile(r"(https?://)[^/?#@\s]*@", re.IGNORECASE)
# Trailing punctuation that is almost always sentence noise, not part of the URL.
_URL_TRAILING = ".,;:!?\"'`)]}>"

# Relative API path shapes by a well-known first segment.
_ENDPOINT_PREFIX_RE = re.compile(
    r"/(?:api|v\d{1,3}|rest|graphql|gql|oauth|auth|admin|internal|public|rpc"
    r"|users?|accounts?|sessions?|services?|webhooks?)"
    r"(?:/[\w\-.~%{}:]+)*/?",
    re.IGNORECASE,
)
# A relative path handed to fetch()/axios/HTTP-verb calls or assigned to a url.
_ENDPOINT_CALL_RE = re.compile(
    r"""(?:\bfetch\s*\(|\baxios\s*(?:\.\s*\w+\s*)?\(|"""
    r"""\b(?:get|post|put|patch|delete|head|options|request)\s*\(|"""
    r"""\burl\s*[:=])\s*['"`]\s*(/[^'"`\s)]+)""",
    re.IGNORECASE,
)
_ENDPOINT_TRAILING = ".,;:'\"`)]}>"

# Host name / host:port. Validated further against a file-extension suffix list.
_HOST_RE = re.compile(
    r"\b(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,24}"
    r"(?::\d{1,5})?\b"
)
# Last labels that read as a filename/extension rather than a real host.
_HOST_SKIP_SUFFIX = frozenset({
    "js", "mjs", "cjs", "jsx", "ts", "tsx", "css", "scss", "less", "html", "htm",
    "json", "xml", "yml", "yaml", "md", "txt", "csv", "map", "png", "jpg", "jpeg",
    "gif", "svg", "webp", "ico", "woff", "woff2", "ttf", "eot", "php", "py", "rb",
    "go", "rs", "java", "class", "pdf", "zip", "gz",
})

# E-mail address.
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,24}\b")

# Query-string and JSON/object parameter *names* (names only, never values).
_PARAM_QUERY_RE = re.compile(r"[?&]([A-Za-z_][\w.\-\[\]]{0,127})=")
_PARAM_JSON_RE = re.compile(r"""["']([A-Za-z_][\w.\-]{0,127})["']\s*:""")

# Comment bodies. The line form excludes ``://`` and ``///`` so URLs do not match.
_COMMENT_BLOCK_RE = re.compile(r"/\*(.*?)\*/", re.DOTALL)
_COMMENT_HTML_RE = re.compile(r"<!--(.*?)-->", re.DOTALL)
_COMMENT_LINE_RE = re.compile(r"(?<![:/])//([^\n\r]*)")

# Credential-SHAPED token patterns. Each either matches a whole token, or (for an
# assignment) captures group 1, the right-hand value, so only that span is masked.
_SECRET_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}")
_SECRET_AWS_RE = re.compile(r"\b(?:AKIA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|A3T[A-Z0-9])[A-Z0-9]{16}\b")
_SECRET_ASSIGN_RE = re.compile(
    r"""(?:api[_-]?key|secret|token|password|passwd|pwd|access[_-]?token"""
    r"""|refresh[_-]?token|client[_-]?secret|authorization|auth[_-]?token|bearer)"""
    r"""["']?\s*[:=]\s*["']?([A-Za-z0-9._\-+/=]{8,})""",
    re.IGNORECASE,
)
_SECRET_B64_RE = re.compile(r"\b[A-Za-z0-9+/]{40,}={0,2}")
_SECRET_HEX_RE = re.compile(r"\b[0-9a-fA-F]{32,}\b")


# --------------------------------------------------------------------------- notes

class _Notes:
    """Ordered, de-duplicated, bounded list of ``kind: message`` strings.

    Matched text is never passed in here — only structural facts and counts.
    """

    _MAX = 64

    def __init__(self) -> None:
        self.items: list = []
        self._seen: set = set()

    def add(self, kind: str, message: str) -> None:
        text = f"{kind}: {message}"
        if text in self._seen or len(self.items) >= self._MAX:
            return
        self._seen.add(text)
        self.items.append(text)

    def result(self) -> tuple:
        return tuple(self.items)


# --------------------------------------------------------------------------- data shapes

@dataclass(frozen=True)
class ExtractMatch:
    """One extracted review target.

    ``value`` is the clipped matched text — except for the ``secrets`` kind,
    where it is already a redacted, masked preview and the raw token never
    appears. ``pattern`` names the sub-pattern that matched (used by ``secrets``;
    empty for the other kinds).
    """

    kind: str = ""
    value: str = ""
    pattern: str = ""

    def to_dict(self) -> dict:
        data = {"kind": self.kind, "value": self.value}
        if self.pattern:
            data["pattern"] = self.pattern
        return data


@dataclass(frozen=True)
class ExtractResult:
    """Result of :func:`extract`.

    ``matches`` maps each kind that ran to its tuple of :class:`ExtractMatch`
    objects (deduplicated, sorted, capped). ``truncated`` maps a kind to ``True``
    when its matches hit :data:`MAX_MATCHES` and the rest were dropped. ``kinds``
    lists the kinds that actually ran, in canonical order. ``notes`` records any
    structural ``kind: message`` observations.
    """

    matches: dict
    truncated: dict
    kinds: tuple = ()
    notes: tuple = ()
    disclaimer: str = DISCLAIMER

    def values(self, kind: str) -> tuple:
        """The plain ``value`` strings for one kind (empty if the kind did not run)."""
        return tuple(m.value for m in self.matches.get(kind, ()))

    def count(self, kind: str) -> int:
        return len(self.matches.get(kind, ()))

    @property
    def total(self) -> int:
        return sum(len(v) for v in self.matches.values())

    def to_dict(self) -> dict:
        return {
            "kinds": list(self.kinds),
            "matches": {k: [m.to_dict() for m in v] for k, v in self.matches.items()},
            "counts": {k: len(v) for k, v in self.matches.items()},
            "truncated": {k: bool(self.truncated.get(k, False)) for k in self.matches},
            "total": self.total,
            "notes": list(self.notes),
            "disclaimer": self.disclaimer,
        }


# --------------------------------------------------------------------------- helpers

def _as_text(value: Any) -> Optional[str]:
    """Lenient text view of any input; bytes are decoded UTF-8 with replacement.

    Returns ``None`` for input that is not text-like at all.
    """
    if isinstance(value, str):
        return value
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value).decode("utf-8", "replace")
    return None


def _clean(value: str) -> str:
    """Printable, single-line, length-bounded view of one matched slice."""
    return clip(value, MAX_MATCH_CHARS)


def _resolve_kinds(kinds: Any, notes: _Notes) -> tuple:
    """Work out which built-in kinds to run; record any unknown name as a note."""
    if kinds is None:
        return KINDS
    if isinstance(kinds, str):
        requested: Iterable = [kinds]
    elif isinstance(kinds, (bytes, bytearray)):
        notes.add("input-ignored", "kinds must be names, not a byte string")
        return ()
    else:
        try:
            requested = list(kinds)
        except TypeError:
            notes.add("input-ignored", "kinds is not a name or a sequence of names")
            return ()
    chosen: list = []
    for name in requested:
        key = name.strip().lower() if isinstance(name, str) else ""
        if key in KINDS:
            if key not in chosen:
                chosen.append(key)
        else:
            notes.add("unknown-kind", "a requested kind was not recognised")
    # Keep canonical order regardless of how they were requested.
    return tuple(k for k in KINDS if k in chosen)


# --------------------------------------------------------------------------- extractors

def _extract_urls(text: str) -> list:
    out = []
    for match in _URL_RE.finditer(text):
        url = _USERINFO_RE.sub(r"\1", match.group(0))
        url = url.rstrip(_URL_TRAILING)
        if len(url) > len("https://"):
            out.append(ExtractMatch(kind="urls", value=_clean(url)))
    return out


def _extract_endpoints(text: str) -> list:
    out = []
    for match in _ENDPOINT_PREFIX_RE.finditer(text):
        path = match.group(0).rstrip(_ENDPOINT_TRAILING)
        if len(path) > 1:
            out.append(ExtractMatch(kind="endpoints", value=_clean(path)))
    for match in _ENDPOINT_CALL_RE.finditer(text):
        path = match.group(1).rstrip(_ENDPOINT_TRAILING)
        if len(path) > 1:
            out.append(ExtractMatch(kind="endpoints", value=_clean(path)))
    return out


def _extract_hosts(text: str) -> list:
    out = []
    for match in _HOST_RE.finditer(text):
        host = match.group(0)
        last_label = host.split(":", 1)[0].rsplit(".", 1)[-1].lower()
        if last_label in _HOST_SKIP_SUFFIX:
            continue
        out.append(ExtractMatch(kind="hosts", value=_clean(host)))
    return out


def _extract_emails(text: str) -> list:
    return [ExtractMatch(kind="emails", value=_clean(m.group(0)))
            for m in _EMAIL_RE.finditer(text)]


def _extract_params(text: str) -> list:
    out = []
    for regex in (_PARAM_QUERY_RE, _PARAM_JSON_RE):
        for match in regex.finditer(text):
            name = match.group(1)
            if name:
                out.append(ExtractMatch(kind="params", value=_clean(name)))
    return out


def _extract_comments(text: str) -> list:
    out = []
    for regex in (_COMMENT_BLOCK_RE, _COMMENT_HTML_RE, _COMMENT_LINE_RE):
        for match in regex.finditer(text):
            body = _clean(match.group(1))
            if body:
                out.append(ExtractMatch(kind="comments", value=body))
    return out


def _secret_spans(text: str) -> list:
    """Collect ``(start, end, pattern, raw)`` for every credential-shaped match.

    For an assignment the span is the right-hand value (group 1), so redaction
    targets only the value; for the other patterns it is the whole token.
    """
    spans: list = []
    for match in _SECRET_JWT_RE.finditer(text):
        spans.append((match.start(), match.end(), "jwt", match.group(0)))
    for match in _SECRET_AWS_RE.finditer(text):
        spans.append((match.start(), match.end(), "aws_key", match.group(0)))
    for match in _SECRET_ASSIGN_RE.finditer(text):
        spans.append((match.start(1), match.end(1), "assignment", match.group(1)))
    for match in _SECRET_B64_RE.finditer(text):
        spans.append((match.start(), match.end(), "base64", match.group(0)))
    for match in _SECRET_HEX_RE.finditer(text):
        spans.append((match.start(), match.end(), "hex", match.group(0)))
    return spans


def _extract_secrets(text: str) -> list:
    """Masked previews of credential-shaped tokens; no raw token ever leaves here."""
    # Earliest start first, then longest, then by pattern priority — so a token is
    # claimed by one pattern and overlapping matches (a JWT segment also looking
    # like base64, etc.) are not reported twice.
    priority = {name: rank for rank, name in enumerate(SECRET_PATTERNS)}
    spans = sorted(_secret_spans(text),
                   key=lambda s: (s[0], -(s[1] - s[0]), priority.get(s[2], 99)))
    claimed_end = -1
    out: list = []
    for start, end, pattern, raw in spans:
        if start < claimed_end:
            continue
        claimed_end = end
        # redact() keeps at most 4 leading characters; the raw token never appears.
        preview = redact(raw, 4)
        out.append(ExtractMatch(kind="secrets", value=preview, pattern=pattern))
    return out


_EXTRACTORS = {
    "urls": _extract_urls,
    "endpoints": _extract_endpoints,
    "hosts": _extract_hosts,
    "emails": _extract_emails,
    "secrets": _extract_secrets,
    "params": _extract_params,
    "comments": _extract_comments,
}


# --------------------------------------------------------------------------- public

def _dedupe_sort_cap(matches: list, kind: str, notes: _Notes) -> tuple:
    """Deduplicate, stably sort and cap one kind's matches; flag any overflow."""
    seen: set = set()
    unique: list = []
    for match in matches:
        key = (match.value, match.pattern)
        if key in seen:
            continue
        seen.add(key)
        unique.append(match)
    unique.sort(key=lambda m: (m.value, m.pattern))
    truncated = False
    if len(unique) > MAX_MATCHES:
        truncated = True
        unique = unique[:MAX_MATCHES]
        notes.add("matches-truncated",
                  f"{kind}: more than {MAX_MATCHES} matches; the rest were dropped")
    return tuple(unique), truncated


def extract(text: Any, kinds: Any = None) -> ExtractResult:
    """Extract review targets from captured ``text`` with the built-in extractors.

    ``text`` is a response body, a JavaScript bundle or any blob the researcher
    already captured (``str`` or ``bytes``). ``kinds`` selects which extractors to
    run: ``None`` runs them all, a name or a sequence of names runs only those
    (see :data:`KINDS`). Returns an :class:`ExtractResult` holding, per kind, the
    deduplicated, sorted, capped matches. ``secrets`` matches are redacted. Never
    raises: unusable input yields an empty result with a note saying why.
    """
    notes = _Notes()
    run_kinds = _resolve_kinds(kinds, notes)

    body = _as_text(text)
    if body is None:
        notes.add("input-ignored", "input is not text or bytes")
        body = ""
    if len(body) > MAX_INPUT:
        body = body[:MAX_INPUT]
        notes.add("input-truncated", f"the input was clipped to {MAX_INPUT} characters")
    if not body:
        notes.add("empty-input", "no text was given to scan")

    matches: dict = {}
    truncated: dict = {}
    for kind in run_kinds:
        found = _EXTRACTORS[kind](body) if body else []
        matches[kind], truncated[kind] = _dedupe_sort_cap(found, kind, notes)

    return ExtractResult(matches=matches, truncated=truncated,
                         kinds=run_kinds, notes=notes.result())
