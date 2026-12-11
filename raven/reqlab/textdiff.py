"""Comparer backend: what really differs between two HTTP responses or texts.

``raven.analyzers.json_diff`` answers "which JSON paths differ".  This module
is its text/HTTP counterpart for the Request Lab: it takes two responses that
were *already captured* (or any two texts) and shows a reviewer the real
difference without the noise that changes on every request.

What it provides:

* ``diff_text`` - line, word or character diff built on ``difflib`` with
  opcodes, line numbers, intra-line word highlights and a similarity ratio.
* ``normalise_volatile`` - masks values that change per request (timestamps,
  UUIDs, long hex/base64 runs, CSRF and form tokens, nonces, request ids,
  cache busters, ``Set-Cookie`` values, ``Date``/``ETag``-style headers) with
  typed placeholders such as ``«uuid»`` and counts every replacement.
* ``diff_headers`` - order-insensitive, case-insensitive header comparison
  with multi-valued headers compared as multisets.
* ``diff_responses`` - status, headers and body (JSON through
  ``json_diff.diff_json``, HTML split into visible text and markup with
  ``html.parser``, anything else as text) plus a neutral ``verdict``.
* ``fingerprint_response`` / ``cluster_responses`` - group many responses of
  a finished run into behavioural classes.
* ``render_unified`` / ``render_side_by_side`` / ``render_html``.

Limits, stated plainly:

* Every result is a **measurement for a human reviewer**.  ``verdict`` says
  how much two responses differ; it is never an access-control or
  vulnerability verdict.  Identical responses do not prove a flaw and
  different responses do not prove its absence.
* Offline and pure: nothing is sent, resolved, read from disk or written.
* All input is treated as hostile.  Texts are cut at ``MAX_TEXT_CHARS``,
  lines longer than ``MAX_LINE_CHARS`` are split into chunks, at most
  ``MAX_UNITS`` units per side are aligned and every ``difflib`` search is
  charged to a fixed work budget.  When the budget runs out ``char`` falls
  back to ``word`` and ``word`` to ``line``; in ``line`` mode the affected
  region is reported as one whole replacement (``coarse``).  Cuts and
  fallbacks are always stated in ``notes`` / ``truncated``.
* Line endings (CRLF, CR, LF) and a missing final newline are not reported as
  differences; ``identical`` still tells whether the inputs were equal as
  given.
* Volatile masking works by shape and by name.  A UUID, hash or date that is
  the thing under review is masked too, so the raw comparison is always
  available (``ignore_volatile=False`` / no ``"volatile"`` in ``ignore``)
  and ``identical-ignoring-volatile`` is reported separately from
  ``identical``.
* For JSON bodies the verdict follows the semantic ``json_diff`` result,
  which keeps identifiers such as UUIDs as real changes; the text view of
  the same body (``ResponseDiff.body``) is a rendering aid and masks them.
  A reason line says so when the two views disagree.
* ``bytes`` bodies are read as UTF-8 unless ``Content-Type`` declares one of
  a few single-byte charsets; other encodings may show replacement
  characters.
* Credential redaction is heuristic (key names and value shapes).  Each
  distinct masked value gets an ordinal (``#1``, ``#2``) so a reviewer still
  sees *that* a token changed without seeing the token.
  ``redact_secrets=False`` shows raw text and is meant for deliberately
  comparing two tokens.
* The HTML view is a tokeniser-level extraction, not a rendering engine:
  CSS-hidden text counts as visible, attribute text (``alt``, ``value``)
  counts as markup, and markup that leaves the parser waiting for a
  terminator is treated as text.
* Side-by-side output assumes one column per character (no East Asian
  width handling).
* ``cluster_responses`` is a greedy, approximate grouping over a sample of
  each body (see its docstring); it is a reading aid, not a classifier.
"""
from __future__ import annotations

import difflib
import hashlib
import html
import json
import re
import zlib
from bisect import bisect_left, insort
from collections import Counter
from dataclasses import dataclass, field
from html.parser import HTMLParser
from itertools import islice, zip_longest
from typing import Any, Mapping, Optional

from raven.analyzers.base import MAX_INPUT_CHARS, bound, clip, redact
from raven.analyzers.json_diff import (
    DiffOptions,
    JsonDiff,
    JsonDiffError,
    diff_json,
    parse_json_lenient,
)

__all__ = [
    "DISCLAIMER",
    "IGNORE_OPTIONS",
    "MAX_CLUSTER_RESPONSES",
    "MAX_LINE_CHARS",
    "MAX_TEXT_CHARS",
    "MAX_UNITS",
    "MODES",
    "VERDICTS",
    "VOLATILE_RULES",
    "DiffOp",
    "HeaderChange",
    "HeaderDiff",
    "HtmlDiff",
    "LinePair",
    "ResponseDiff",
    "ResponseDiffOptions",
    "TextDiff",
    "TextDiffError",
    "cluster_responses",
    "diff_headers",
    "diff_responses",
    "diff_text",
    "fingerprint_response",
    "normalise_volatile",
    "render_html",
    "render_side_by_side",
    "render_unified",
]

MODES = ("line", "word", "char")
IGNORE_OPTIONS = ("volatile", "whitespace", "case")
VERDICTS = (
    "identical",
    "identical-ignoring-volatile",
    "minor-differences",
    "different",
    "not-comparable",
)
VOLATILE_RULES = (
    "header", "set-cookie", "csrf", "form-token", "nonce", "request-id",
    "cache-buster", "epoch", "uuid", "timestamp", "jwt", "hex", "base64",
)
DISCLAIMER = (
    "Measurement of how two responses differ, for a human reviewer; "
    "not an access-control or vulnerability verdict."
)

MAX_TEXT_CHARS = min(MAX_INPUT_CHARS, 1_000_000)   # per input text
MAX_LINE_CHARS = 2_000            # longer lines are split into chunks
MAX_UNITS = 100_000               # lines (or chunks) aligned per side
MAX_CLUSTER_RESPONSES = 2_000     # responses accepted by cluster_responses

_CHAR_MODE_MAX_CHARS = 20_000     # both texts together; above this: word mode
_WORD_MODE_MAX_CHARS = 400_000    # both texts together; above this: line mode
_WORD_MODE_MAX_UNITS = 60_000     # tokens per side; above this: line mode
_ALIGN_BUDGET = 1_500_000         # difflib search steps per alignment attempt
_REFINE_BUDGET = 400_000          # difflib search steps for intra-line highlights
_REFINE_CHARS = 400_000           # characters of replaced lines that are refined
_REFINE_LINE_COST = 100
_PAIR_CELLS = 64                  # replace blocks up to this size are paired by DP
_PAIR_MIN_SIM = 0.2               # word-set overlap needed to pair two lines
_MAX_INTRALINE_TOKENS = 600
_MAX_RENDER_ROWS = 4_000
_MAX_RENDER_CHARS = 2_000_000
_MAX_RENDER_LINE = 2_000
_MAX_DICT_OPS = 2_000
_MAX_DICT_UNITS = 200
_MAX_NOTES = 20
_MAX_HEADERS = 2_000
_MAX_HEADER_VALUE = 16_384
_MAX_HTML_CHARS = 500_000         # larger bodies get no tag-aware view
_MAX_HTML_NODES = 100_000
_HTML_FEED_CHARS = 32_768
_MAX_JSON_NODES = 200_000
_CLUSTER_SAMPLE_CHARS = 8_192     # head and tail sample of each body
_CLUSTER_SKETCH = 128
_CLUSTER_LEADER_CHECKS = 48
_MASK_OPEN = "\ue000"             # private-use sentinels around a pending mask
_MASK_CLOSE = "\ue001"


class TextDiffError(ValueError):
    """Input or option that cannot be used (never carries body content)."""


# ---------------------------------------------------------------------------
# Result types
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class DiffOp:
    """One opcode: ``a[a_start:a_end]`` relates to ``b[b_start:b_end]``.

    Indices count units of the diff's ``mode`` (lines or chunks, words,
    characters), 0-based and half-open.  ``a_line`` / ``b_line`` are the
    1-based line numbers of the first unit of each span (for an empty span:
    the line where the change sits).  ``refined`` is set on a ``replace`` whose
    lines were paired for intra-line highlights.
    """

    tag: str
    a_start: int
    a_end: int
    b_start: int
    b_end: int
    a_line: int
    b_line: int
    refined: bool = False

    def to_dict(self) -> dict:
        return {
            "tag": self.tag,
            "a_start": self.a_start,
            "a_end": self.a_end,
            "b_start": self.b_start,
            "b_end": self.b_end,
            "a_line": self.a_line,
            "b_line": self.b_line,
            "refined": self.refined,
        }


@dataclass(frozen=True)
class LinePair:
    """Two replaced lines that belong together, with word-level segments.

    Segments are ``(changed, text)`` tuples that concatenate to the unit.
    """

    a_index: int
    b_index: int
    a_segments: tuple
    b_segments: tuple
    similarity: float

    def to_dict(self) -> dict:
        return {
            "a_index": self.a_index,
            "b_index": self.b_index,
            "a_segments": [{"changed": c, "text": t} for c, t in self.a_segments],
            "b_segments": [{"changed": c, "text": t} for c, t in self.b_segments],
            "similarity": self.similarity,
        }


@dataclass(frozen=True)
class TextDiff:
    """Result of ``diff_text``.

    ``identical`` - the two inputs were equal as given.  ``has_changes`` -
    at least one non-equal opcode after the ``ignore`` options were applied.
    ``similarity`` is the share of characters that are matched, in 0..1,
    counting matched words inside paired replaced lines.  ``mode`` is the
    mode actually used, ``requested_mode`` the one asked for.  The units
    hold the text that was compared for display: volatile values and
    credentials are already replaced when those options are on.
    """

    mode: str = "line"
    requested_mode: str = "line"
    context: int = 3
    ops: tuple = ()
    a_units: tuple = field(default=(), repr=False)
    b_units: tuple = field(default=(), repr=False)
    a_lines: tuple = field(default=(), repr=False)
    b_lines: tuple = field(default=(), repr=False)
    highlights: tuple = field(default=(), repr=False)
    similarity: float = 1.0
    identical: bool = True
    counts: dict = field(default_factory=lambda: {
        "equal": 0, "insert": 0, "delete": 0, "replace": 0})
    units_added: int = 0
    units_removed: int = 0
    stats: dict = field(default_factory=dict)
    ignore: tuple = ()
    volatile: dict = field(default_factory=lambda: {"a": {}, "b": {}})
    redactions: int = 0
    truncated: bool = False
    coarse: int = 0
    notes: tuple = ()

    @property
    def has_changes(self) -> bool:
        return bool(self.counts.get("insert") or self.counts.get("delete")
                    or self.counts.get("replace"))

    def to_dict(self, *, max_ops: int = _MAX_DICT_OPS) -> dict:
        """JSON-ready form.  Unit text is included for non-equal opcodes only,
        for at most ``max_ops`` opcodes and ``200`` units per side each."""
        max_ops = max(0, min(int(max_ops), 100_000))
        ops = []
        for op in self.ops[:max_ops]:
            entry = op.to_dict()
            if op.tag != "equal":
                entry["a"] = list(self.a_units[op.a_start:min(op.a_end, op.a_start + _MAX_DICT_UNITS)])
                entry["b"] = list(self.b_units[op.b_start:min(op.b_end, op.b_start + _MAX_DICT_UNITS)])
            ops.append(entry)
        return {
            "mode": self.mode,
            "requested_mode": self.requested_mode,
            "context": self.context,
            "similarity": self.similarity,
            "identical": self.identical,
            "has_changes": self.has_changes,
            "counts": dict(self.counts),
            "units_added": self.units_added,
            "units_removed": self.units_removed,
            "stats": dict(self.stats),
            "ignore": list(self.ignore),
            "volatile": {"a": dict(self.volatile.get("a", {})),
                         "b": dict(self.volatile.get("b", {}))},
            "redactions": self.redactions,
            "truncated": self.truncated,
            "coarse": self.coarse,
            "notes": list(self.notes),
            "ops": ops,
            "ops_truncated": len(self.ops) > max_ops,
            "highlights": [pair.to_dict() for pair in self.highlights[:max_ops]],
        }


@dataclass(frozen=True)
class HeaderChange:
    """One header that was added, removed or changed (values are display-safe)."""

    name: str
    kind: str                 # added | removed | changed
    old: tuple = ()
    new: tuple = ()
    redacted: bool = False

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "kind": self.kind,
            "old": list(self.old),
            "new": list(self.new),
            "redacted": self.redacted,
        }


@dataclass(frozen=True)
class HeaderDiff:
    """Result of ``diff_headers``.

    ``ignored`` lists headers whose values differ but were suppressed as
    volatile.  ``equivalent`` means nothing was reported; ``identical`` also
    requires that nothing was suppressed.
    """

    added: tuple = ()
    removed: tuple = ()
    changed: tuple = ()
    ignored: tuple = ()
    unchanged: int = 0
    notes: tuple = ()

    @property
    def total(self) -> int:
        return len(self.added) + len(self.removed) + len(self.changed)

    @property
    def equivalent(self) -> bool:
        return self.total == 0

    @property
    def identical(self) -> bool:
        return self.total == 0 and not self.ignored

    def to_dict(self) -> dict:
        return {
            "added": [c.to_dict() for c in self.added],
            "removed": [c.to_dict() for c in self.removed],
            "changed": [c.to_dict() for c in self.changed],
            "ignored": list(self.ignored),
            "unchanged": self.unchanged,
            "total": self.total,
            "equivalent": self.equivalent,
            "identical": self.identical,
            "notes": list(self.notes),
        }


@dataclass(frozen=True)
class HtmlDiff:
    """Tag-aware view of two HTML bodies.

    ``visible`` compares the text a reader sees (text nodes outside
    ``script``/``style``), ``markup`` compares tags, attributes, comments and
    a digest of inline script/style content.
    """

    visible: TextDiff
    markup: TextDiff
    title_a: str = ""
    title_b: str = ""
    notes: tuple = ()

    @property
    def visible_changed(self) -> bool:
        return self.visible.has_changes

    @property
    def markup_changed(self) -> bool:
        return self.markup.has_changes

    def to_dict(self) -> dict:
        return {
            "visible": self.visible.to_dict(),
            "markup": self.markup.to_dict(),
            "visible_changed": self.visible_changed,
            "markup_changed": self.markup_changed,
            "title_a": self.title_a,
            "title_b": self.title_b,
            "notes": list(self.notes),
        }


@dataclass(frozen=True)
class ResponseDiffOptions:
    """How ``diff_responses`` compares two responses."""

    ignore_volatile: bool = True
    mode: str = "line"
    context: int = 3
    minor_threshold: float = 0.9          # body similarity at or above: "minor-differences"
    volatile_rules: Optional[tuple] = None
    redact_secrets: bool = True
    json_options: Optional[DiffOptions] = None

    def __post_init__(self):
        if self.mode not in MODES:
            raise TextDiffError(f"mode must be one of {MODES}")
        _check_context(self.context)
        value = self.minor_threshold
        if isinstance(value, bool) or not isinstance(value, (int, float)) or not 0.0 <= value <= 1.0:
            raise TextDiffError("minor_threshold must be a number between 0 and 1")
        if self.volatile_rules is not None:
            object.__setattr__(self, "volatile_rules", _rule_names(self.volatile_rules))
        if self.json_options is not None and not isinstance(self.json_options, DiffOptions):
            raise TextDiffError("json_options must be a json_diff.DiffOptions instance")

    def to_dict(self) -> dict:
        return {
            "ignore_volatile": bool(self.ignore_volatile),
            "mode": self.mode,
            "context": self.context,
            "minor_threshold": self.minor_threshold,
            "volatile_rules": list(self.volatile_rules) if self.volatile_rules is not None else None,
            "redact_secrets": bool(self.redact_secrets),
            "json_options": self.json_options.to_dict() if self.json_options is not None else None,
        }


@dataclass(frozen=True)
class ResponseDiff:
    """Result of ``diff_responses``.

    ``verdict`` is one of ``VERDICTS`` and describes how much the two
    responses differ.  It is a measurement to prioritise human review and
    never an access-control or vulnerability verdict (see ``disclaimer``).
    ``body`` is a renderable text diff when the bodies are text; ``json`` and
    ``html`` carry the structured views when both bodies are of that kind.
    """

    verdict: str
    reasons: tuple = ()
    status_a: Optional[int] = None
    status_b: Optional[int] = None
    status_changed: bool = False
    headers: Optional[HeaderDiff] = None
    body_kind: str = "empty"              # json | html | text | binary | empty
    body_identical: bool = True           # bodies equal as given
    body: Optional[TextDiff] = None
    json: Optional[JsonDiff] = None
    html: Optional[HtmlDiff] = None
    similarity: float = 1.0
    length_a: int = 0
    length_b: int = 0
    words_a: int = 0
    words_b: int = 0
    disclaimer: str = DISCLAIMER

    @property
    def length_delta(self) -> int:
        return self.length_b - self.length_a

    @property
    def word_delta(self) -> int:
        return self.words_b - self.words_a

    def to_dict(self) -> dict:
        return {
            "verdict": self.verdict,
            "reasons": list(self.reasons),
            "status_a": self.status_a,
            "status_b": self.status_b,
            "status_changed": self.status_changed,
            "headers": self.headers.to_dict() if self.headers is not None else None,
            "body_kind": self.body_kind,
            "body_identical": self.body_identical,
            "body": self.body.to_dict() if self.body is not None else None,
            "json": self.json.to_dict() if self.json is not None else None,
            "html": self.html.to_dict() if self.html is not None else None,
            "similarity": self.similarity,
            "length_a": self.length_a,
            "length_b": self.length_b,
            "length_delta": self.length_delta,
            "words_a": self.words_a,
            "words_b": self.words_b,
            "word_delta": self.word_delta,
            "disclaimer": self.disclaimer,
        }


# ---------------------------------------------------------------------------
# Input handling
# ---------------------------------------------------------------------------

def _check_context(context: Any) -> int:
    if isinstance(context, bool) or not isinstance(context, int) or not 0 <= context <= 100_000:
        raise TextDiffError("context must be an integer between 0 and 100000")
    return context


def _take(value: Any, limit: int = MAX_TEXT_CHARS) -> tuple:
    """(bounded text, whether it was cut) for ``str``/``bytes``/``None`` input."""
    if value is None:
        return "", False
    if isinstance(value, memoryview):
        value = bytes(value[:limit + 1])
    if not isinstance(value, (str, bytes, bytearray)):
        raise TextDiffError(f"expected str or bytes, got {type(value).__name__}")
    return bound(value, limit), len(value) > limit


def _unify_newlines(text: str) -> str:
    if "\r" in text:
        text = text.replace("\r\n", "\n").replace("\r", "\n")
    if _MASK_OPEN in text or _MASK_CLOSE in text:
        text = text.replace(_MASK_OPEN, "\ufffd").replace(_MASK_CLOSE, "\ufffd")
    return text


def _ignore_set(ignore: Any) -> tuple:
    if ignore is None:
        return ()
    if isinstance(ignore, str):
        ignore = (ignore,)
    try:
        names = [name for name in ignore]
    except TypeError:
        raise TextDiffError(f"ignore must be a sequence of {IGNORE_OPTIONS}") from None
    for name in names:
        if not isinstance(name, str) or name not in IGNORE_OPTIONS:
            raise TextDiffError(f"ignore accepts only {IGNORE_OPTIONS}")
    return tuple(name for name in IGNORE_OPTIONS if name in names)


def _rule_names(rules: Any) -> tuple:
    if rules is None:
        return VOLATILE_RULES
    if isinstance(rules, str):
        rules = (rules,)
    try:
        names = [name for name in rules]
    except TypeError:
        raise TextDiffError(f"rules must be a sequence of {VOLATILE_RULES}") from None
    for name in names:
        if not isinstance(name, str) or name not in VOLATILE_RULES:
            raise TextDiffError(f"unknown volatile rule; expected some of {VOLATILE_RULES}")
    return tuple(name for name in VOLATILE_RULES if name in names)


# ---------------------------------------------------------------------------
# Volatile values
# ---------------------------------------------------------------------------
#
# Every pattern below is linear on hostile input: quantifiers are bounded or
# apply to one character class, and patterns that could otherwise restart
# inside a long run are anchored with a look-behind at the start of the run.

def _ph(kind: str) -> str:
    return f"«{kind}»"


_PLACEHOLDER_RE = re.compile(r"[ \t]{0,8}«[a-z0-9-]{1,20}»[ \t]{0,8}")


def _is_placeholder(value: str) -> bool:
    """An already masked value: masking again must not count it a second time."""
    return len(value) <= 40 and _PLACEHOLDER_RE.fullmatch(value) is not None


# Header name -> placeholder kind, for headers that differ on every response.
_VOLATILE_HEADERS = {
    "date": "date", "expires": "date", "last-modified": "date",
    "age": "age", "etag": "etag",
    "x-request-id": "request-id", "request-id": "request-id",
    "x-correlation-id": "request-id", "x-trace-id": "request-id",
    "traceparent": "request-id", "tracestate": "request-id",
    "x-amzn-requestid": "request-id", "x-amzn-trace-id": "request-id",
    "x-amz-request-id": "request-id", "x-amz-id-2": "request-id",
    "x-amz-cf-id": "request-id", "cf-ray": "request-id",
    "x-b3-traceid": "request-id", "x-b3-spanid": "request-id",
    "x-cloud-trace-context": "request-id", "x-github-request-id": "request-id",
    "x-vcap-request-id": "request-id", "x-azure-ref": "request-id",
    "x-runtime": "timing", "x-response-time": "timing", "server-timing": "timing",
    "x-envoy-upstream-service-time": "timing", "x-timer": "timing",
    "x-served-by": "cache-node", "x-cache-hits": "cache-node",
}
_VOLATILE_HEADER_SUFFIXES = ("-request-id", "-requestid", "-trace-id", "-traceid",
                             "-correlation-id", "-span-id")
# Derived from the body; a changed length is reported once, as the length delta.
_DERIVED_HEADERS = frozenset({"content-length"})


def _volatile_header_kind(name: str) -> str:
    kind = _VOLATILE_HEADERS.get(name)
    if kind:
        return kind
    if len(name) <= 64 and name.endswith(_VOLATILE_HEADER_SUFFIXES):
        return "request-id"
    return ""


_HEADER_LINE_RE = re.compile(
    r"^(set-cookie|date|expires|last-modified|age|etag|traceparent|tracestate"
    r"|server-timing|request-id|cf-ray|x-[a-z0-9-]{1,60})"
    r"([ \t]{0,8}:[ \t]{0,8})([^\r\n]{0,8192})",
    re.IGNORECASE | re.MULTILINE,
)
_FORM_TAG_RE = re.compile(r"<(?:input|meta)\b[^<>]{0,4000}>", re.IGNORECASE)
_ATTR_RE = re.compile(
    r"""([A-Za-z_:@][-A-Za-z0-9_:.]{0,63})[ \t\r\n]{0,8}=[ \t\r\n]{0,8}"""
    r"""(?:"([^"<>\n]{0,4096})"|'([^'<>\n]{0,4096})'|([^\s"'<>=`]{1,4096}))"""
)
_CSRF_KV_RE = re.compile(
    r"""((?:csrf|xsrf|authenticity_token|__requestverificationtoken)[-_A-Za-z]{0,24}"""
    r"""["']?[ \t]{0,4}[:=][ \t]{0,4}["']?)([A-Za-z0-9+/=_.%-]{8,1024})""",
    re.IGNORECASE,
)
_NONCE_KV_RE = re.compile(
    r"""(nonce["']?[ \t]{0,4}[:=][ \t]{0,4}["']?)([A-Za-z0-9+/=_-]{4,512})""",
    re.IGNORECASE,
)
_NONCE_CSP_RE = re.compile(r"('nonce-)([A-Za-z0-9+/=_-]{4,512})(?=')")
_REQID_KV_RE = re.compile(
    r"""((?:request|req|trace|span|correlation|transaction|ray)[-_]?id["']?"""
    r"""[ \t]{0,4}[:=][ \t]{0,4}["']?)([A-Za-z0-9._:/+=-]{4,256})""",
    re.IGNORECASE,
)
_CACHE_BUSTER_RE = re.compile(
    r"([?&](?:amp;)?(?:_|v|ver|version|cb|cache[-_]?bust(?:er)?|nocache|no_cache|rev|ts|t"
    r"|timestamp|bust|build|hash|rnd|rand|random)=)([A-Za-z0-9._-]{1,64})",
    re.IGNORECASE,
)
_EPOCH_RE = re.compile(
    r"(?<![0-9A-Za-z.])1[0-9]{9}(?:[0-9]{3})?(?:\.[0-9]{1,6})?(?![0-9A-Za-z.])")
# The key that must precede a bare number for it to count as an epoch time.
_EPOCH_KEY_RE = re.compile(
    r"""(?:time|timestamp|ts|iat|exp|nbf|expires|expiry|created|updated|modified"""
    r"""|generated|now|date|_at|_on|_)["']?[ \t]{0,4}[:=][ \t]{0,4}["']?\Z""",
    re.IGNORECASE,
)
_UUID_RE = re.compile(
    r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
_MONTH = r"(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)[a-z]{0,6}"
_DAY = r"(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun)[a-z]{0,6}"
_YMD = r"(?:19|20)[0-9]{2}-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12][0-9]|3[01])"
_HMS = r"(?:[01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9]"
_TIME_RE = re.compile(
    # The look-ahead lets the scan skip punctuation and blanks cheaply.
    r"(?<![0-9A-Za-z])(?=[0-9A-Za-z])(?:"
    rf"(?P<timestamp>{_YMD}[T ][0-9]{{2}}:[0-9]{{2}}(?::[0-9]{{2}}(?:[.,][0-9]{{1,9}})?)?"
    r"(?:Z| ?[+-][0-9]{2}:?[0-9]{2}| UTC| GMT)?"
    rf"|{_DAY},? [0-9]{{1,2}}[ -]{_MONTH}[ -][0-9]{{2,4}} {_HMS}(?: (?:GMT|UTC|[+-][0-9]{{4}}))?"
    rf"|{_DAY} {_MONTH} {{1,2}}[0-9]{{1,2}} {_HMS} [0-9]{{4}}"
    rf"|[0-9]{{2}}/{_MONTH}/[0-9]{{4}}:{_HMS}(?: [+-][0-9]{{4}})?)"
    rf"|(?P<date>{_YMD}"
    rf"|{_MONTH}\.? [0-9]{{1,2}},? (?:19|20)[0-9]{{2}}"
    rf"|[0-9]{{1,2}} {_MONTH}\.? (?:19|20)[0-9]{{2}}"
    r"|(?:0?[1-9]|[12][0-9]|3[01])[/.](?:0?[1-9]|[12][0-9]|3[01])[/.](?:19|20)[0-9]{2})"
    rf"|(?P<time>{_HMS}(?:[.,][0-9]{{1,9}})?(?: ?[AaPp][Mm])?"
    r"|(?:0?[1-9]|1[0-2]):[0-5][0-9] ?[AaPp][Mm])"
    r")(?![0-9A-Za-z])"
)
# One maximal run of token characters; the callback decides what it is.
_RUN_RE = re.compile(r"(?<![A-Za-z0-9+/=_.-])[A-Za-z0-9+/=_.-]{32,}")
_HEX_PART_RE = re.compile(r"(?<![0-9A-Za-z])[0-9a-fA-F]{32,}(?![0-9A-Za-z])")
_JWT_PART_RE = re.compile(r"[A-Za-z0-9_-]{8,}\Z")

_CSRF_NAMES = frozenset({
    "authenticitytoken", "requestverificationtoken", "token", "antiforgerytoken",
    "csrfmiddlewaretoken",
})
_FORM_TOKEN_NAMES = frozenset({
    "viewstate", "viewstategenerator", "eventvalidation", "previouspage",
    "javaxfacesviewstate", "formbuildid", "formtoken", "formkey", "wpnonce",
    "sesskey", "logintoken", "lt", "execution", "state", "samlrequest",
    "samlresponse", "relaystate",
})
_ALWAYS_FORM_TOKENS = frozenset({"viewstate", "viewstategenerator", "eventvalidation"})
_NOT_A_TOKEN_SUFFIXES = ("param", "header", "headername", "name")
_KEY_STRIP = {code: None for code in range(128) if not chr(code).isalnum()}


def _norm_name(name: str) -> str:
    return name[:96].lower().translate(_KEY_STRIP)


def _is_csrf_name(norm: str) -> bool:
    if not norm or norm.endswith(_NOT_A_TOKEN_SUFFIXES):
        return False
    return "csrf" in norm or "xsrf" in norm or norm in _CSRF_NAMES


def _is_hex_token(text: str) -> bool:
    return any(c.isdigit() for c in text) and any(c.isalpha() for c in text)


def _is_base64_token(text: str) -> bool:
    """Shape test for an opaque Base64 value (not a path, word or identifier)."""
    if len(text) < 40:
        return False
    digits = sum(1 for c in text if c.isdigit())
    if digits < 2 or text.islower() or text.isupper():
        return False
    if not any(c.islower() for c in text) or not any(c.isupper() for c in text):
        return False
    # A "/" every few characters is a path, not Base64.
    return text.count("/") * 12 <= len(text) and "." not in text


def _split_jwt(run: str) -> bool:
    if not run.startswith("eyJ"):
        return False
    parts = run.split(".")
    if len(parts) != 3:
        return False
    return bool(_JWT_PART_RE.match(parts[0]) and _JWT_PART_RE.match(parts[1])
                and (not parts[2] or _JWT_PART_RE.match(parts[2])))


def _rewrite_form_tags(text: str, decide) -> str:
    """Replace one attribute value in ``<input>``/``<meta>`` tags.

    ``decide(tag, attrs)`` returns ``(attribute name, replacement function)``
    or ``None``.  Only the value is replaced, so line numbers are kept.
    """
    def fix(match: "re.Match") -> str:
        tag = match.group(0)
        attrs: dict = {}
        spans: dict = {}
        for found in islice(_ATTR_RE.finditer(tag), 64):
            name = found.group(1).lower()
            if name in attrs:
                continue
            index = 2 if found.group(2) is not None else 3 if found.group(3) is not None else 4
            attrs[name] = found.group(index)
            spans[name] = found.span(index)
        choice = decide(tag[1:6].lower(), attrs)
        if choice is None:
            return tag
        target, replace = choice
        if target not in spans or not attrs[target] or _is_placeholder(attrs[target]):
            return tag
        start, end = spans[target]
        return tag[:start] + replace(attrs[target]) + tag[end:]

    return _FORM_TAG_RE.sub(fix, text)


def _apply_volatile(text: str, rules: tuple, counts: dict) -> str:
    """Run the selected rules over ``text``; ``counts`` collects kind -> count."""
    if not text:
        return text
    active = set(rules)
    low = text.lower()

    def hit(kind: str) -> str:
        counts[kind] = counts.get(kind, 0) + 1
        return _ph(kind)

    if active & {"header", "set-cookie"}:
        def header_line(match: "re.Match") -> str:
            name = match.group(1).lower()
            value = match.group(3)
            if name == "set-cookie":
                if "set-cookie" not in active or not value:
                    return match.group(0)
                head, sep, rest = value.partition(";")
                cookie, eq, secret = head.partition("=")
                if _is_placeholder(secret if eq else head):
                    return match.group(0)
                shown = cookie + eq + hit("cookie") if eq else hit("cookie")
                return match.group(1) + match.group(2) + shown + sep + rest
            kind = _volatile_header_kind(name) if "header" in active else ""
            if not kind or not value or _is_placeholder(value):
                return match.group(0)
            return match.group(1) + match.group(2) + hit(kind)
        text = _HEADER_LINE_RE.sub(header_line, text)

    if active & {"csrf", "form-token"} and ("<input" in low or "<meta" in low):
        def decide(tag: str, attrs: dict):
            if tag.startswith("meta"):
                norm = _norm_name(attrs.get("name") or attrs.get("property") or "")
                if "csrf" in active and _is_csrf_name(norm) and norm != "token":
                    return "content", lambda _value: hit("csrf")
                return None
            norm = _norm_name(attrs.get("name") or attrs.get("id") or "")
            hidden = (attrs.get("type") or "").lower() == "hidden"
            if "csrf" in active and _is_csrf_name(norm):
                return "value", lambda _value: hit("csrf")
            if "form-token" in active and (
                    norm in _ALWAYS_FORM_TOKENS
                    or (hidden and (norm in _FORM_TOKEN_NAMES
                                    or norm.endswith(("token", "nonce"))))):
                return "value", lambda _value: hit("form-token")
            return None
        text = _rewrite_form_tags(text, decide)

    if "csrf" in active and ("csrf" in low or "xsrf" in low or "authenticity" in low
                             or "requestverification" in low):
        text = _CSRF_KV_RE.sub(lambda m: m.group(1) + hit("csrf"), text)

    if "nonce" in active and "nonce" in low:
        def nonce(match: "re.Match") -> str:
            start = match.start()
            source = match.string
            # "announce=" is a word; "_wpnonce=" and "nonce=" are tokens.
            if start and source[start - 1].isalpha() and not source.startswith("wp", start - 2):
                return match.group(0)
            return match.group(1) + hit("nonce")
        text = _NONCE_KV_RE.sub(nonce, text)
        text = _NONCE_CSP_RE.sub(lambda m: m.group(1) + hit("nonce"), text)

    if "request-id" in active and "id" in low:
        text = _REQID_KV_RE.sub(lambda m: m.group(1) + hit("request-id"), text)

    if "cache-buster" in active and ("?" in text or "&" in text):
        def buster(match: "re.Match") -> str:
            if not any(c.isdigit() for c in match.group(2)):
                return match.group(0)
            return match.group(1) + hit("cache-buster")
        text = _CACHE_BUSTER_RE.sub(buster, text)

    if "epoch" in active:
        def epoch(match: "re.Match") -> str:
            start = match.start()
            source = match.string
            cursor = start - 1
            while cursor >= 0 and start - cursor <= 6 and source[cursor] in " \t\"'":
                cursor -= 1
            if cursor < 0 or source[cursor] not in ":=":
                return match.group(0)
            if not _EPOCH_KEY_RE.search(source, max(0, start - 24), start):
                return match.group(0)
            return hit("epoch")
        text = _EPOCH_RE.sub(epoch, text)

    if "uuid" in active and "-" in text:
        def uuid(match: "re.Match") -> str:
            source = match.string
            start, end = match.span()
            if (start and source[start - 1].isalnum()) or (end < len(source) and source[end].isalnum()):
                return match.group(0)
            return hit("uuid")
        text = _UUID_RE.sub(uuid, text)

    if "timestamp" in active:
        text = _TIME_RE.sub(lambda m: hit(m.lastgroup), text)

    if active & {"jwt", "hex", "base64"}:
        def run(match: "re.Match") -> str:
            token = match.group(0)
            if "jwt" in active and _split_jwt(token):
                return hit("jwt")
            if "." in token:
                return ".".join(part(piece) for piece in token.split("."))
            return part(token)

        def part(piece: str) -> str:
            if len(piece) < 32:
                return piece
            if "base64" in active and _is_base64_token(piece.rstrip("=")):
                return hit("b64")
            if "hex" in active:
                return _HEX_PART_RE.sub(
                    lambda m: hit("hex") if _is_hex_token(m.group(0)) else m.group(0), piece)
            return piece
        text = _RUN_RE.sub(run, text)
    return text


def normalise_volatile(text: Any, *, rules: Any = None) -> tuple:
    """Mask values that change on every request; return ``(text, replacements)``.

    Each masked value becomes a typed placeholder (``«uuid»``, ``«timestamp»``,
    ``«date»``, ``«time»``, ``«epoch»``, ``«hex»``, ``«b64»``, ``«jwt»``,
    ``«csrf»``, ``«form-token»``, ``«nonce»``, ``«request-id»``,
    ``«cache-buster»``, ``«cookie»``, ``«etag»``, ``«age»``, ``«timing»``,
    ``«cache-node»``).  ``replacements`` maps the placeholder kind to how often
    it was used.  ``rules`` selects a subset of ``VOLATILE_RULES`` (default:
    all).  Replacements never add or remove a line break.

    Input beyond ``MAX_TEXT_CHARS`` is cut.  Masking is by shape and by name:
    a UUID or digest that identifies a resource is masked as well, so compare
    the raw text when identifiers are the thing under review.
    """
    names = _rule_names(rules)
    value, _cut = _take(text)
    counts: dict = {}
    value = _apply_volatile(value, names, counts)
    return value, dict(sorted(counts.items()))


# ---------------------------------------------------------------------------
# Credential masking
# ---------------------------------------------------------------------------

_SECRET_HEADER_LINE_RE = re.compile(
    r"^(authorization|proxy-authorization|cookie|set-cookie|x-api-key|api-key"
    r"|x-auth-token|x-csrf-token|x-xsrf-token|x-amz-security-token)"
    r"([ \t]{0,8}:[ \t]{0,8})([^\r\n]{1,8192})",
    re.IGNORECASE | re.MULTILINE,
)
_SECRET_KV_RE = re.compile(
    r"""((?:pass(?:word|wd|phrase)?|pwd|secret|api[-_]?key|token|session[-_]?id|sessid"""
    r"""|private[-_]?key|signature|credential)["']?[ \t]{0,4}(?:=>|[:=])[ \t]{0,4})(["']?)"""
    r"""([^\s"'&;,<>{}()\[\]«»\ue000\ue001]{1,2048})""",
    re.IGNORECASE,
)
_SECRET_KV_WORDS = ("pass", "pwd", "secret", "key", "token", "sess", "signature", "credential")
_AUTH_SCHEME_RE = re.compile(
    r"((?:bearer|basic|digest|negotiate)[ \t]{1,4})([A-Za-z0-9._~+/=-]{8,4096})",
    re.IGNORECASE,
)
_TOKEN_PREFIX_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(?:"
    r"(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,255}"
    r"|github_pat_[A-Za-z0-9_]{20,255}"
    r"|glpat-[A-Za-z0-9_-]{16,255}"
    r"|xox[abprs]-[A-Za-z0-9-]{10,255}"
    r"|sk-[A-Za-z0-9_-]{16,255}"
    r"|sk_(?:live|test)_[A-Za-z0-9]{10,255}"
    r"|AIza[0-9A-Za-z_-]{30,60}"
    r"|(?:AKIA|ASIA)[0-9A-Z]{16}"
    r")"
)
_SENSITIVE_HEADERS = frozenset({
    "authorization", "proxy-authorization", "cookie", "set-cookie", "x-api-key",
    "api-key", "x-auth-token", "x-csrf-token", "x-xsrf-token", "x-amz-security-token",
})
_SENSITIVE_NAME_PARTS = ("token", "secret", "passw", "apikey", "api-key", "session",
                         "cookie", "credential", "signature", "authorization")
_SECRET_INPUT_PARTS = ("password", "passwd", "secret", "token", "apikey", "session",
                       "csrf", "xsrf", "viewstate", "nonce")


def _redact_cookie_pairs(value: str, show) -> str:
    """``a=1; b=2`` -> ``a=<masked>; b=<masked>`` (attribute-only parts kept)."""
    out = []
    for piece in value.split(";")[:200]:
        name, eq, secret = piece.partition("=")
        out.append(name + eq + show(secret.strip()) if eq and secret.strip() else piece)
    return ";".join(out)


def _redact_set_cookie(value: str, show) -> str:
    head, sep, rest = value.partition(";")
    name, eq, secret = head.partition("=")
    if eq:
        head = name + eq + (show(secret) if secret else "")
    else:
        head = show(head)
    return head + sep + rest


class _SecretMasker:
    """Replaces credential-shaped values with ``redact()`` output plus an ordinal.

    One instance is shared by both sides of a diff so that equal secrets get
    the same ordinal and different secrets a different one: the reader sees
    that a token changed without seeing either token.
    """

    def __init__(self):
        self.ordinals: dict = {}
        self.count = 0
        self._pending: list = []

    def _final(self, secret: str) -> str:
        ordinal = self.ordinals.get(secret)
        if ordinal is None:
            ordinal = len(self.ordinals) + 1
            if ordinal <= 50_000:
                self.ordinals[secret] = ordinal
        return f"{redact(secret)}#{ordinal}"

    def _hide(self, secret: str) -> str:
        # A sentinel keeps later patterns from matching inside a masked value.
        self.count += 1
        self._pending.append(self._final(secret))
        return f"{_MASK_OPEN}{len(self._pending) - 1}{_MASK_CLOSE}"

    def mask(self, text: str) -> str:
        if not text:
            return text
        self._pending = []
        hide = self._hide
        low = text.lower()

        def header_line(match: "re.Match") -> str:
            name = match.group(1).lower()
            value = match.group(3)
            if name == "set-cookie":
                value = _redact_set_cookie(value, hide)
            elif name == "cookie":
                value = _redact_cookie_pairs(value, hide)
            else:
                value = hide(value)
            return match.group(1) + match.group(2) + value
        text = _SECRET_HEADER_LINE_RE.sub(header_line, text)

        if "<input" in low:
            def decide(tag: str, attrs: dict):
                if not tag.startswith("input"):
                    return None
                norm = _norm_name(attrs.get("name") or attrs.get("id") or "")
                kind = (attrs.get("type") or "").lower()
                if kind == "password" or any(p in norm for p in _SECRET_INPUT_PARTS):
                    return "value", hide
                return None
            text = _rewrite_form_tags(text, decide)

        if any(word in low for word in _SECRET_KV_WORDS):
            def pair(match: "re.Match") -> str:
                value = match.group(3)
                assigned = "=" in match.group(1)
                if not (assigned or match.group(2) or len(value) >= 16
                        or any(c.isdigit() for c in value)):
                    return match.group(0)       # "password: required" is prose
                return match.group(1) + match.group(2) + hide(value)
            text = _SECRET_KV_RE.sub(pair, text)

        if "bearer" in low or "basic" in low or "digest" in low or "negotiate" in low:
            def scheme(match: "re.Match") -> str:
                start = match.start()
                if start and match.string[start - 1].isalnum():
                    return match.group(0)
                value = match.group(2)
                if not any(c.isdigit() for c in value) and len(value) < 16:
                    return match.group(0)       # "Basic authentication" is prose
                return match.group(1) + hide(value)
            text = _AUTH_SCHEME_RE.sub(scheme, text)

        text = _TOKEN_PREFIX_RE.sub(lambda m: hide(m.group(0)), text)

        def run(match: "re.Match") -> str:
            token = match.group(0)
            if _split_jwt(token):
                return hide(token)
            if "." in token:
                return ".".join(part(piece) for piece in token.split("."))
            return part(token)

        def part(piece: str) -> str:
            if len(piece) < 32:
                return piece
            if _is_base64_token(piece.rstrip("=")):
                return hide(piece)
            return _HEX_PART_RE.sub(
                lambda m: hide(m.group(0)) if _is_hex_token(m.group(0)) else m.group(0), piece)
        text = _RUN_RE.sub(run, text)

        if self._pending:
            pending = self._pending
            text = _PENDING_RE.sub(lambda m: pending[int(m.group(1))], text)
            self._pending = []
        return text


_PENDING_RE = re.compile(f"{_MASK_OPEN}([0-9]{{1,9}}){_MASK_CLOSE}")


# ---------------------------------------------------------------------------
# Alignment engine (difflib under a work budget)
# ---------------------------------------------------------------------------

class _OverBudget(Exception):
    """Internal: the alignment work budget was used up."""


class _Budget:
    __slots__ = ("left",)

    def __init__(self, steps: int):
        self.left = steps

    def spend(self, steps: int):
        self.left -= steps
        if self.left < 0:
            raise _OverBudget()


class _BudgetedMatcher(difflib.SequenceMatcher):
    """``SequenceMatcher`` that charges every longest-match search to a budget.

    ``find_longest_match`` walks, for each element of the ``a`` range, every
    position of that element in ``b``.  That count is known up front from
    ``b2j``, so the cost of a search is charged *before* it runs and a
    hostile input cannot make ``get_matching_blocks`` run unbounded.
    """

    def __init__(self, a: list, b: list, budget: _Budget, autojunk: bool = True):
        budget.spend(len(a) + len(b))
        super().__init__(None, a, b, autojunk=autojunk)
        self._budget = budget
        b2j = self.b2j
        total = 0
        cost = [0]
        for item in a:
            hits = b2j.get(item)
            total += (len(hits) if hits else 0) + 1
            cost.append(total)
        self._cost = cost

    def find_longest_match(self, alo=0, ahi=None, blo=0, bhi=None):
        if ahi is None:
            ahi = len(self.a)
        if bhi is None:
            bhi = len(self.b)
        self._budget.spend(self._cost[ahi] - self._cost[alo])
        return super().find_longest_match(alo, ahi, blo, bhi)


def _unique_anchors(a: list, b: list, alo: int, ahi: int, blo: int, bhi: int) -> list:
    """Longest increasing chain of elements that occur exactly once on each side.

    This is the first step of a patience diff.  It costs O(n log n), splits a
    large comparison into small gaps and is what keeps big, mostly similar
    documents cheap for ``difflib``.
    """
    count_a = Counter(a[alo:ahi])
    count_b = Counter(b[blo:bhi])
    where = {}
    for j in range(blo, bhi):
        item = b[j]
        if count_b[item] == 1 and count_a.get(item) == 1:
            where[item] = j
    if not where:
        return []
    pairs = [(i, where[a[i]]) for i in range(alo, ahi) if a[i] in where]
    tails: list = []            # smallest last b-index of a chain of each length
    tail_pos: list = []         # index into pairs of that chain's end
    previous = [-1] * len(pairs)
    for k, (_i, j) in enumerate(pairs):
        slot = bisect_left(tails, j)
        if slot == len(tails):
            tails.append(j)
            tail_pos.append(k)
        else:
            tails[slot] = j
            tail_pos[slot] = k
        previous[k] = tail_pos[slot - 1] if slot else -1
    chain = []
    k = tail_pos[-1]
    while k >= 0:
        chain.append(pairs[k])
        k = previous[k]
    chain.reverse()
    return chain


def _gap_blocks(part_a: list, part_b: list, budget: _Budget, autojunk: bool) -> list:
    """Matching blocks of one gap, charged to ``budget``."""
    if autojunk and len(part_b) >= 200:
        # From 200 elements on difflib drops "popular" elements, which loses
        # every match when a gap has few distinct elements.  Try the exact
        # search first, on half of what is left.
        share = budget.left // 2
        trial = _Budget(share)
        try:
            found = _BudgetedMatcher(part_a, part_b, trial, False).get_matching_blocks()
            budget.left -= share - trial.left
            return found
        except _OverBudget:
            budget.left -= share
    return _BudgetedMatcher(part_a, part_b, budget, autojunk).get_matching_blocks()


def _match_blocks(a: list, b: list, budget: _Budget, autojunk: bool, coarse_ok: bool) -> tuple:
    """(monotone equal blocks ``(i, j, size)``, number of gaps left unaligned).

    Raises ``_OverBudget`` when the budget runs out and ``coarse_ok`` is
    false; otherwise such a gap is left without matches (a whole replacement).
    """
    n, m = len(a), len(b)
    limit = min(n, m)
    lo = 0
    while lo < limit and a[lo] == b[lo]:
        lo += 1
    limit -= lo
    hi = 0
    while hi < limit and a[n - 1 - hi] == b[m - 1 - hi]:
        hi += 1
    blocks: list = []
    coarse = 0
    if lo:
        blocks.append((0, 0, lo))
    if lo < n - hi and lo < m - hi:
        ci, cj = lo, lo
        for ai, aj in _unique_anchors(a, b, lo, n - hi, lo, m - hi) + [(n - hi, m - hi)]:
            # Extend the neighbouring matches into the gap first.
            x0, y0, x1, y1 = ci, cj, ai, aj
            while x0 < x1 and y0 < y1 and a[x0] == b[y0]:
                x0 += 1
                y0 += 1
            if x0 > ci:
                blocks.append((ci, cj, x0 - ci))
            tail = 0
            while x0 < x1 - tail and y0 < y1 - tail and a[x1 - 1 - tail] == b[y1 - 1 - tail]:
                tail += 1
            x1 -= tail
            y1 -= tail
            if x0 < x1 and y0 < y1 and not (x1 - x0 == 1 and y1 - y0 == 1):
                part_a = a[x0:x1]
                part_b = b[y0:y1]
                if not set(part_a).isdisjoint(part_b):
                    try:
                        for i, j, size in _gap_blocks(part_a, part_b, budget, autojunk):
                            if size:
                                blocks.append((x0 + i, y0 + j, size))
                    except _OverBudget:
                        if not coarse_ok:
                            raise
                        coarse += 1
            if tail:
                blocks.append((x1, y1, tail))
            if ai < n - hi:
                blocks.append((ai, aj, 1))
            ci, cj = ai + 1, aj + 1
    if hi:
        blocks.append((n - hi, m - hi, hi))
    merged: list = []
    for i, j, size in blocks:
        if merged and merged[-1][0] + merged[-1][2] == i and merged[-1][1] + merged[-1][2] == j:
            merged[-1] = (merged[-1][0], merged[-1][1], merged[-1][2] + size)
        else:
            merged.append((i, j, size))
    return merged, coarse


def _opcodes(blocks: list, n: int, m: int) -> list:
    ops = []
    i = j = 0
    for bi, bj, size in blocks + [(n, m, 0)]:
        if i < bi and j < bj:
            ops.append(("replace", i, bi, j, bj))
        elif i < bi:
            ops.append(("delete", i, bi, j, bj))
        elif j < bj:
            ops.append(("insert", i, bi, j, bj))
        if size:
            ops.append(("equal", bi, bi + size, bj, bj + size))
        i, j = bi + size, bj + size
    return ops


# ---------------------------------------------------------------------------
# Units
# ---------------------------------------------------------------------------

# A word or punctuation mark owns the blanks after it, so a run of blanks is not
# a token of its own (it would be the most frequent one and swamp the matcher).
_WORD_RE = re.compile(r"\n|[^\S\n]+|\w+[^\S\n]*|[^\w\s][^\S\n]*")
_PLAIN_WORD_RE = re.compile(r"\w+")
# A long line is cut after markup and statement delimiters, which resynchronises
# after an edit (fixed-size chunks would shift and all differ).
_CHUNK_RE = re.compile(r"[^>;},]*[>;},]|[^>;},]+")


def _chunk_line(line: str):
    for piece in _CHUNK_RE.finditer(line):
        text = piece.group(0)
        if len(text) <= MAX_LINE_CHARS:
            yield text
        else:
            for start in range(0, len(text), MAX_LINE_CHARS):
                yield text[start:start + MAX_LINE_CHARS]


def _line_units(text: str) -> tuple:
    """(units, line number per unit, chunked?, cut?) for line mode."""
    if not text:
        return [], [], False, False
    raw = text.split("\n")
    if raw[-1] == "":
        raw.pop()
    if len(raw) <= MAX_UNITS and (not raw or max(map(len, raw)) <= MAX_LINE_CHARS):
        return raw, list(range(1, len(raw) + 1)), False, False
    units: list = []
    lines: list = []
    chunked = False
    for number, line in enumerate(raw, 1):
        room = MAX_UNITS - len(units)
        if room <= 0:
            return units, lines, chunked, True
        if len(line) <= MAX_LINE_CHARS:
            units.append(line)
            lines.append(number)
            continue
        chunked = True
        pieces = list(islice(_chunk_line(line), room + 1))
        if len(pieces) > room:
            units.extend(pieces[:room])
            lines.extend([number] * room)
            return units, lines, chunked, True
        units.extend(pieces)
        lines.extend([number] * len(pieces))
    return units, lines, chunked, False


def _token_units(text: str, mode: str) -> tuple:
    units = _WORD_RE.findall(text) if mode == "word" else list(text)
    lines = []
    number = 1
    for unit in units:
        lines.append(number)
        if unit == "\n":
            number += 1
    return units, lines


def _keys(units: list, mode: str, ignore: tuple) -> list:
    """Comparison keys: the units themselves unless an ignore option applies."""
    if "whitespace" in ignore:
        if mode == "line":
            units = [" ".join(unit.split()) for unit in units]
        else:
            units = [unit if unit == "\n" else (unit.rstrip() or " ") for unit in units]
    if "case" in ignore:
        units = [unit.casefold() for unit in units]
    return units


# ---------------------------------------------------------------------------
# Intra-line refinement
# ---------------------------------------------------------------------------

def _merge_segments(segments: list) -> tuple:
    out: list = []
    for changed, text in segments:
        if not text:
            continue
        if out and out[-1][0] == changed:
            out[-1] = (changed, out[-1][1] + text)
        else:
            out.append((changed, text))
    return tuple(out)


def _pair_block(block_a: list, block_b: list) -> list:
    """Monotone pairing of the lines of one replace block by shared words."""
    words_a = [frozenset(_PLAIN_WORD_RE.findall(line)) for line in block_a]
    words_b = [frozenset(_PLAIN_WORD_RE.findall(line)) for line in block_b]

    def overlap(i: int, j: int) -> float:
        left, right = words_a[i], words_b[j]
        if not left or not right:
            return 0.0
        shared = len(left & right)
        return shared / (len(left) + len(right) - shared)

    n, m = len(block_a), len(block_b)
    if n * m > _PAIR_CELLS:
        return [(k, k) for k in range(min(n, m)) if overlap(k, k) >= _PAIR_MIN_SIM]
    sims = [[overlap(i, j) for j in range(m)] for i in range(n)]
    score = [[0.0] * (m + 1) for _ in range(n + 1)]
    for i in range(1, n + 1):
        for j in range(1, m + 1):
            best = max(score[i - 1][j], score[i][j - 1])
            sim = sims[i - 1][j - 1]
            if sim >= _PAIR_MIN_SIM and score[i - 1][j - 1] + sim > best:
                best = score[i - 1][j - 1] + sim
            score[i][j] = best
    pairs = []
    i, j = n, m
    while i and j:
        up, left = score[i - 1][j], score[i][j - 1]
        if score[i][j] > max(up, left):
            pairs.append((i - 1, j - 1))
            i -= 1
            j -= 1
        elif up >= left:
            i -= 1
        else:
            j -= 1
    pairs.reverse()
    return pairs


def _word_edge(text: str, index: int) -> bool:
    """True when ``index`` does not fall inside a run of word characters."""
    if index <= 0 or index >= len(text):
        return True
    return not (_is_word_char(text[index - 1]) and _is_word_char(text[index]))


def _is_word_char(char: str) -> bool:
    return char.isalnum() or char == "_"


def _split_common(text_a: str, text_b: str) -> tuple:
    """(prefix, rest of a, rest of b, suffix), cut only at word edges.

    A word token owns the blanks after it, so ``"gamma"`` at the end of a
    line and ``"gamma "`` before an appended word are different tokens.
    Trimming what the two sides of a replacement share keeps the highlight
    on the part that really changed.
    """
    limit = min(len(text_a), len(text_b))
    head = 0
    while head < limit and text_a[head] == text_b[head]:
        head += 1
    while head > 0 and not (_word_edge(text_a, head) and _word_edge(text_b, head)):
        head -= 1
    rest_a, rest_b = text_a[head:], text_b[head:]
    limit = min(len(rest_a), len(rest_b))
    tail = 0
    while tail < limit and rest_a[-1 - tail] == rest_b[-1 - tail]:
        tail += 1
    while tail > 0 and not (_word_edge(rest_a, len(rest_a) - tail)
                            and _word_edge(rest_b, len(rest_b) - tail)):
        tail -= 1
    if tail:
        return text_a[:head], rest_a[:-tail], rest_b[:-tail], rest_a[-tail:]
    return text_a[:head], rest_a, rest_b, ""


def _intraline(line_a: str, line_b: str, budget: _Budget) -> Optional[tuple]:
    """(a segments, b segments, matched characters) or None when out of budget."""
    tokens_a = _WORD_RE.findall(line_a)
    tokens_b = _WORD_RE.findall(line_b)
    if len(tokens_a) + len(tokens_b) > _MAX_INTRALINE_TOKENS:
        return None
    try:
        opcodes = _BudgetedMatcher(tokens_a, tokens_b, budget, autojunk=False).get_opcodes()
    except _OverBudget:
        return None
    seg_a: list = []
    seg_b: list = []
    matched = 0
    for tag, i1, i2, j1, j2 in opcodes:
        if tag == "equal":
            text = "".join(tokens_a[i1:i2])
            matched += len(text)
            seg_a.append((False, text))
            seg_b.append((False, text))
        else:
            head, rest_a, rest_b, tail = _split_common(
                "".join(tokens_a[i1:i2]), "".join(tokens_b[j1:j2]))
            matched += len(head) + len(tail)
            seg_a.extend(((False, head), (True, rest_a), (False, tail)))
            seg_b.extend(((False, head), (True, rest_b), (False, tail)))
    return _merge_segments(seg_a), _merge_segments(seg_b), matched


def _refine(ops: list, units_a: list, units_b: list) -> tuple:
    """Pair the lines of replace blocks; returns (refined op indices, pairs, skipped)."""
    refined: set = set()
    pairs: list = []
    chars_left = _REFINE_CHARS
    budget = _Budget(_REFINE_BUDGET)
    skipped = 0
    for index, (tag, i1, i2, j1, j2) in enumerate(ops):
        if tag != "replace":
            continue
        if chars_left <= 0:
            skipped += 1
            continue
        block_a = units_a[i1:i2]
        block_b = units_b[j1:j2]
        # Every line also costs a fixed amount, so many short lines stay bounded.
        chars_left -= (sum(map(len, block_a)) + sum(map(len, block_b))
                       + _REFINE_LINE_COST * (len(block_a) + len(block_b)))
        if chars_left < 0:
            skipped += 1
            continue
        refined.add(index)
        for ka, kb in _pair_block(block_a, block_b):
            line_a, line_b = block_a[ka], block_b[kb]
            detail = _intraline(line_a, line_b, budget)
            if detail is None:
                seg_a, seg_b, matched = ((True, line_a),), ((True, line_b),), 0
            else:
                seg_a, seg_b, matched = detail
            total = len(line_a) + len(line_b)
            pairs.append(LinePair(
                a_index=i1 + ka, b_index=j1 + kb, a_segments=seg_a, b_segments=seg_b,
                similarity=round(2 * matched / total, 4) if total else 1.0,
            ))
    return refined, pairs, skipped


# ---------------------------------------------------------------------------
# diff_text
# ---------------------------------------------------------------------------

def _diff_core(a: Any, b: Any, mode: str, context: int, ignore: Any,
               redact_secrets: bool, volatile_rules: Any) -> tuple:
    """(TextDiff, processed a, processed b)."""
    if mode not in MODES:
        raise TextDiffError(f"mode must be one of {MODES}")
    _check_context(context)
    ignored = _ignore_set(ignore)
    rules = _rule_names(volatile_rules)
    raw_a, cut_a = _take(a)
    raw_b, cut_b = _take(b)
    identical = raw_a == raw_b
    notes: list = []
    truncated = cut_a or cut_b
    if truncated:
        notes.append(f"input was cut at {MAX_TEXT_CHARS} characters")
    text_a = _unify_newlines(raw_a)
    text_b = _unify_newlines(raw_b)
    volatile: dict = {"a": {}, "b": {}}
    if "volatile" in ignored:
        text_a = _apply_volatile(text_a, rules, volatile["a"])
        text_b = _apply_volatile(text_b, rules, volatile["b"])
        volatile = {"a": dict(sorted(volatile["a"].items())),
                    "b": dict(sorted(volatile["b"].items()))}
    redactions = 0
    if redact_secrets:
        masker = _SecretMasker()
        text_a = masker.mask(text_a)
        text_b = masker.mask(text_b)
        redactions = masker.count

    total_chars = len(text_a) + len(text_b)
    chain = MODES[:MODES.index(mode) + 1][::-1]         # char -> word -> line
    used = "line"
    units_a: list = []
    units_b: list = []
    lines_a: list = []
    lines_b: list = []
    blocks: list = []
    coarse = 0
    for current in chain:
        if current == "char" and total_chars > _CHAR_MODE_MAX_CHARS:
            notes.append(f"char mode handles at most {_CHAR_MODE_MAX_CHARS} characters "
                         "in total; word mode was used")
            continue
        if current == "word" and total_chars > _WORD_MODE_MAX_CHARS:
            notes.append(f"word mode handles at most {_WORD_MODE_MAX_CHARS} characters "
                         "in total; line mode was used")
            continue
        if current == "line":
            units_a, lines_a, chunked_a, over_a = _line_units(text_a)
            units_b, lines_b, chunked_b, over_b = _line_units(text_b)
            if chunked_a or chunked_b:
                notes.append(f"lines longer than {MAX_LINE_CHARS} characters were split into "
                             "chunks; positions count chunks, line numbers stay exact")
            if over_a or over_b:
                truncated = True
                notes.append(f"only the first {MAX_UNITS} lines or chunks of each text were compared")
        else:
            units_a, lines_a = _token_units(text_a, current)
            units_b, lines_b = _token_units(text_b, current)
            if current == "word" and max(len(units_a), len(units_b)) > _WORD_MODE_MAX_UNITS:
                notes.append(f"word mode handles at most {_WORD_MODE_MAX_UNITS} tokens per "
                             "text; line mode was used")
                continue
        table: dict = {}
        keys_a = [table.setdefault(key, len(table)) for key in _keys(units_a, current, ignored)]
        keys_b = [table.setdefault(key, len(table)) for key in _keys(units_b, current, ignored)]
        try:
            blocks, coarse = _match_blocks(
                keys_a, keys_b, _Budget(_ALIGN_BUDGET),
                autojunk=current != "char", coarse_ok=current == "line")
        except _OverBudget:
            notes.append(f"the alignment work budget was reached in {current} mode; "
                         "a coarser mode was used")
            continue
        used = current
        break
    if coarse:
        notes.append(f"the alignment work budget was reached; {coarse} region(s) are shown "
                     "as whole replacements")

    raw_ops = _opcodes(blocks, len(units_a), len(units_b))
    refined: set = set()
    pairs: list = []
    if used == "line":
        refined, pairs, skipped = _refine(raw_ops, units_a, units_b)
        if skipped:
            notes.append(f"{skipped} replaced block(s) were not refined to word level "
                         "(highlight budget)")

    pad = 1 if used == "line" else 0        # a line also owns its line break
    last_a = (lines_a[-1] + pad) if lines_a else 1
    last_b = (lines_b[-1] + pad) if lines_b else 1
    counts = {"equal": 0, "insert": 0, "delete": 0, "replace": 0}
    added = removed = matched = 0
    ops = []
    for index, (tag, i1, i2, j1, j2) in enumerate(raw_ops):
        counts[tag] += 1
        if tag == "equal":
            matched += 2 * (sum(map(len, units_a[i1:i2])) + pad * (i2 - i1))
        else:
            removed += i2 - i1
            added += j2 - j1
            if tag == "replace" and used == "word":
                text_a, text_b = "".join(units_a[i1:i2]), "".join(units_b[j1:j2])
                if "\n" not in text_a and "\n" not in text_b:
                    head, _rest_a, _rest_b, tail = _split_common(text_a, text_b)
                    matched += 2 * (len(head) + len(tail))
        ops.append(DiffOp(
            tag=tag, a_start=i1, a_end=i2, b_start=j1, b_end=j2,
            a_line=lines_a[i1] if i1 < len(lines_a) else last_a,
            b_line=lines_b[j1] if j1 < len(lines_b) else last_b,
            refined=index in refined,
        ))
    for pair in pairs:
        matched += sum(2 * len(text) for changed, text in pair.a_segments if not changed)
    total = (sum(map(len, units_a)) + sum(map(len, units_b))
             + pad * (len(units_a) + len(units_b)))
    similarity = 1.0 if total <= 0 else round(min(1.0, matched / total), 4)
    has_changes = bool(added or removed)
    if has_changes and similarity >= 1.0:
        similarity = 0.9999
    if not has_changes and not identical and not truncated:
        notes.append("the texts differ only in line endings or in content covered by "
                     "the ignore options")
    diff = TextDiff(
        mode=used,
        requested_mode=mode,
        context=context,
        ops=tuple(ops),
        a_units=tuple(units_a),
        b_units=tuple(units_b),
        a_lines=tuple(lines_a),
        b_lines=tuple(lines_b),
        highlights=tuple(pairs),
        similarity=similarity,
        identical=identical,
        counts=counts,
        units_added=added,
        units_removed=removed,
        stats={
            "a_chars": len(text_a), "b_chars": len(text_b),
            "a_lines": text_a.count("\n") + (1 if text_a and not text_a.endswith("\n") else 0),
            "b_lines": text_b.count("\n") + (1 if text_b and not text_b.endswith("\n") else 0),
            "a_units": len(units_a), "b_units": len(units_b),
        },
        ignore=ignored,
        volatile=volatile,
        redactions=redactions,
        truncated=truncated,
        coarse=coarse,
        notes=tuple(notes[:_MAX_NOTES]),
    )
    return diff, text_a, text_b


def diff_text(a: Any, b: Any, *, mode: str = "line", context: int = 3, ignore: Any = None,
              redact_secrets: bool = True, volatile_rules: Any = None) -> TextDiff:
    """Diff two texts (``a`` = first/old, ``b`` = second/new).

    ``mode`` is ``"line"``, ``"word"`` or ``"char"``.  ``context`` is the
    number of unchanged rows the renderers keep around a change.  ``ignore``
    takes any of ``IGNORE_OPTIONS``: ``"volatile"`` masks per-request noise
    first (``normalise_volatile`` with ``volatile_rules``), ``"whitespace"``
    ignores the amount of whitespace, ``"case"`` ignores letter case.

    Credential-shaped values are masked by default before the comparison
    (see the module limits); pass ``redact_secrets=False`` to compare raw
    text, for example two tokens character by character.

    Raises ``TextDiffError`` for input that is not ``str``/``bytes``/``None``
    or for an unknown option.  Never raises on the content of the texts.
    """
    return _diff_core(a, b, mode, context, ignore, bool(redact_secrets), volatile_rules)[0]


# ---------------------------------------------------------------------------
# Rows (shared by the renderers)
# ---------------------------------------------------------------------------
#
# A row is (tag, a line number, a segments, b line number, b segments); a side
# that is absent has ``None`` segments.  Segments are (changed, text) tuples.

_NEWLINE_MARK = "⏎"


def _line_rows(diff: TextDiff) -> list:
    units_a, units_b = diff.a_units, diff.b_units
    lines_a, lines_b = diff.a_lines, diff.b_lines
    by_a = {pair.a_index: pair for pair in diff.highlights}
    rows: list = []

    def gone(i: int):
        rows.append(("delete", lines_a[i], ((True, units_a[i]),), None, None))

    def new(j: int):
        rows.append(("insert", None, None, lines_b[j], ((True, units_b[j]),)))

    for op in diff.ops:
        if op.tag == "equal":
            for i, j in zip(range(op.a_start, op.a_end), range(op.b_start, op.b_end)):
                # Both sides are shown: they can differ under an ignore option.
                rows.append(("equal", lines_a[i], ((False, units_a[i]),),
                             lines_b[j], ((False, units_b[j]),)))
        elif op.tag == "delete":
            for i in range(op.a_start, op.a_end):
                gone(i)
        elif op.tag == "insert":
            for j in range(op.b_start, op.b_end):
                new(j)
        elif op.refined:
            ci, cj = op.a_start, op.b_start
            for i in range(op.a_start, op.a_end):
                pair = by_a.get(i)
                if pair is None or not op.b_start <= pair.b_index < op.b_end:
                    continue
                for k in range(ci, i):
                    gone(k)
                for k in range(cj, pair.b_index):
                    new(k)
                rows.append(("replace", lines_a[i], pair.a_segments,
                             lines_b[pair.b_index], pair.b_segments))
                ci, cj = i + 1, pair.b_index + 1
            for k in range(ci, op.a_end):
                gone(k)
            for k in range(cj, op.b_end):
                new(k)
        else:
            for i, j in zip_longest(range(op.a_start, op.a_end), range(op.b_start, op.b_end)):
                if i is None:
                    new(j)
                elif j is None:
                    gone(i)
                else:
                    rows.append(("replace", lines_a[i], ((True, units_a[i]),),
                                 lines_b[j], ((True, units_b[j]),)))
    return rows


def _token_rows(diff: TextDiff) -> list:
    """Rows for word/char diffs: both texts re-cut into lines at shared line breaks."""
    units_a, units_b = diff.a_units, diff.b_units
    rows: list = []
    done_a: list = []       # finished lines since the last shared line break
    done_b: list = []
    cur_a: list = []
    cur_b: list = []
    no_a = no_b = 1

    def sync():
        for left, right in zip_longest(done_a, done_b):
            if left is None:
                rows.append(("insert", None, None, right[0], right[1]))
            elif right is None:
                rows.append(("delete", left[0], left[1], None, None))
            else:
                changed = any(c for c, _t in left[1]) or any(c for c, _t in right[1])
                rows.append(("replace" if changed else "equal",
                             left[0], left[1], right[0], right[1]))
        done_a.clear()
        done_b.clear()

    for op in diff.ops:
        if op.tag == "equal":
            for i, j in zip(range(op.a_start, op.a_end), range(op.b_start, op.b_end)):
                unit = units_a[i]
                if unit == "\n":
                    done_a.append((no_a, _merge_segments(cur_a)))
                    done_b.append((no_b, _merge_segments(cur_b)))
                    cur_a, cur_b = [], []
                    no_a += 1
                    no_b += 1
                    sync()
                else:
                    cur_a.append((False, unit))
                    cur_b.append((False, units_b[j]))
            continue
        if op.tag == "replace" and diff.mode == "word":
            text_a = "".join(units_a[op.a_start:op.a_end])
            text_b = "".join(units_b[op.b_start:op.b_end])
            if "\n" not in text_a and "\n" not in text_b:
                head, rest_a, rest_b, tail = _split_common(text_a, text_b)
                cur_a.extend(((False, head), (True, rest_a), (False, tail)))
                cur_b.extend(((False, head), (True, rest_b), (False, tail)))
                continue
        for i in range(op.a_start, op.a_end):
            unit = units_a[i]
            if unit == "\n":
                cur_a.append((True, _NEWLINE_MARK))
                done_a.append((no_a, _merge_segments(cur_a)))
                cur_a = []
                no_a += 1
            else:
                cur_a.append((True, unit))
        for j in range(op.b_start, op.b_end):
            unit = units_b[j]
            if unit == "\n":
                cur_b.append((True, _NEWLINE_MARK))
                done_b.append((no_b, _merge_segments(cur_b)))
                cur_b = []
                no_b += 1
            else:
                cur_b.append((True, unit))
    if cur_a:
        done_a.append((no_a, _merge_segments(cur_a)))
    if cur_b:
        done_b.append((no_b, _merge_segments(cur_b)))
    sync()
    return rows


def _rows(diff: TextDiff) -> list:
    return _line_rows(diff) if diff.mode == "line" else _token_rows(diff)


def _hunks(rows: list, context: int) -> list:
    """Row ranges ``(start, end)`` around changed rows, with ``context`` rows each side."""
    hunks: list = []
    for index, row in enumerate(rows):
        if row[0] == "equal":
            continue
        start = max(0, index - context)
        end = min(len(rows), index + context + 1)
        if hunks and start <= hunks[-1][1]:
            hunks[-1][1] = max(hunks[-1][1], end)
        else:
            hunks.append([start, end])
    return [(start, end) for start, end in hunks]


def _as_text_diff(diff: Any) -> Optional[TextDiff]:
    if isinstance(diff, ResponseDiff):
        return diff.body
    if isinstance(diff, TextDiff):
        return diff
    raise TextDiffError("expected a TextDiff or a ResponseDiff")


def _printable(text: str) -> str:
    """Text safe for a terminal: no control, format or line-breaking characters."""
    if text.isprintable():
        return text
    return "".join(c if c.isprintable() else "    " if c == "\t" else "\ufffd" for c in text)


def _plain(segments: tuple) -> str:
    return "".join(text for _changed, text in segments)


def _marked(segments: tuple, opener: str, closer: str) -> str:
    """Segments as text, with markers around the changed part of a partly changed line."""
    if all(changed for changed, _text in segments) or not any(c for c, _t in segments):
        return _plain(segments)
    out = []
    for changed, text in segments:
        core = text.rstrip() if changed else ""
        out.append(opener + core + closer + text[len(core):] if core else text)
    return "".join(out)


def _cut(text: str, limit: int) -> str:
    return text if len(text) <= limit else text[:max(limit - 1, 0)] + "…"


# ---------------------------------------------------------------------------
# Renderers
# ---------------------------------------------------------------------------

def _plan(diff: TextDiff) -> tuple:
    """(rows, hunks cut to the output caps, whether a cap was reached)."""
    rows = _rows(diff)
    planned: list = []
    rows_left = _MAX_RENDER_ROWS
    chars_left = _MAX_RENDER_CHARS
    limited = False
    for start, end in _hunks(rows, diff.context):
        stop = start
        while stop < end and rows_left > 0 and chars_left > 0:
            for segments in (rows[stop][2], rows[stop][4]):
                if segments:
                    chars_left -= min(_MAX_RENDER_LINE, sum(len(text) for _c, text in segments))
            rows_left -= 1
            stop += 1
        if stop > start:
            planned.append((start, stop))
        if stop < end:
            limited = True
            break
    return rows, planned, limited


_LIMIT_NOTE = (f"output limited to {_MAX_RENDER_ROWS} rows or {_MAX_RENDER_CHARS} "
               "characters; more differences follow")


def render_unified(diff: Any) -> str:
    """Unified diff of a ``TextDiff`` (or of a ``ResponseDiff`` body).

    Line diffs are rendered in the standard format.  Word and character
    diffs mark the changed part of a line as ``[-removed-]`` / ``{+added+}``
    and show a removed or added line break as ``⏎``.  Returns ``""`` when
    there is no difference.  Control characters are replaced and the output
    is capped (a final ``#`` line says so).
    """
    diff = _as_text_diff(diff)
    if diff is None:
        return ""
    rows, hunks, limited = _plan(diff)
    if not hunks:
        return ""
    inline = diff.mode != "line"
    out = ["--- a", "+++ b"]
    seen_a = seen_b = 0             # last line number seen on each side
    cursor = 0
    for start, end in hunks:
        for row in rows[cursor:start]:
            seen_a = row[1] or seen_a
            seen_b = row[3] or seen_b
        cursor = end
        part = rows[start:end]
        count_a = sum(1 for row in part if row[2] is not None)
        count_b = sum(1 for row in part if row[4] is not None)
        first_a = next((row[1] for row in part if row[2] is not None), seen_a)
        first_b = next((row[3] for row in part if row[4] is not None), seen_b)
        out.append(f"@@ -{first_a},{count_a} +{first_b},{count_b} @@")
        minus: list = []
        plus: list = []
        for tag, no_a, seg_a, no_b, seg_b in part:
            seen_a = no_a or seen_a
            seen_b = no_b or seen_b
            if tag == "equal":
                out.extend(minus)
                out.extend(plus)
                minus, plus = [], []
                out.append(" " + _cut(_printable(_plain(seg_a)), _MAX_RENDER_LINE))
                continue
            if seg_a is not None:
                text = _marked(seg_a, "[-", "-]") if inline else _plain(seg_a)
                minus.append("-" + _cut(_printable(text), _MAX_RENDER_LINE))
            if seg_b is not None:
                text = _marked(seg_b, "{+", "+}") if inline else _plain(seg_b)
                plus.append("+" + _cut(_printable(text), _MAX_RENDER_LINE))
        out.extend(minus)
        out.extend(plus)
    if limited:
        out.append("# " + _LIMIT_NOTE)
    return "\n".join(out) + "\n"


_GUTTER = {"equal": " ", "replace": "|", "delete": "<", "insert": ">"}


def render_side_by_side(diff: Any, *, width: int = 160) -> str:
    """Two-column text view (``a`` left, ``b`` right) with line numbers.

    The gutter shows ``|`` for a changed line, ``<`` for a line only in
    ``a`` and ``>`` for a line only in ``b``; the changed part of a partly
    changed line is marked ``[-...-]`` / ``{+...+}``.  ``width`` is clamped to
    60..400 columns and long lines are cut with ``…``.  Control characters
    are replaced and the output is capped.  Notes of the diff follow as
    ``#`` lines.  Returns ``"(no differences)"`` when there is nothing to show.
    """
    if isinstance(width, bool) or not isinstance(width, int):
        raise TextDiffError("width must be an integer")
    width = max(60, min(width, 400))
    diff = _as_text_diff(diff)
    if diff is None:
        return "(no differences)\n"
    rows, hunks, limited = _plan(diff)
    notes = [f"# {_printable(note)}" for note in diff.notes]
    if not hunks:
        return "\n".join(["(no differences)"] + notes) + "\n"
    top = max(max(diff.a_lines, default=1), max(diff.b_lines, default=1))
    digits = max(3, len(str(top)))
    column = (width - 2 * digits - 5) // 2
    out = []
    for position, (start, end) in enumerate(hunks):
        if position:
            out.append(f"{'':>{digits}} {'⋮':<{column}}   {'':>{digits}} ⋮")
        for tag, no_a, seg_a, no_b, seg_b in rows[start:end]:
            left = right = ""
            if seg_a is not None:
                left = _cut(_printable(_marked(seg_a, "[-", "-]")), column)
            if seg_b is not None:
                right = _cut(_printable(_marked(seg_b, "{+", "+}")), column)
            num_a = "" if no_a is None else str(no_a)
            num_b = "" if no_b is None else str(no_b)
            out.append(f"{num_a:>{digits}} {left:<{column}} {_GUTTER[tag]} "
                       f"{num_b:>{digits}} {right}".rstrip())
    if limited:
        out.append("# " + _LIMIT_NOTE)
    return "\n".join(out + notes) + "\n"


def _html_text(text: str) -> str:
    if not text.isprintable():
        text = "".join(c if c.isprintable() or c == "\t" else "\ufffd" for c in text)
    return html.escape(text, quote=True)


def _html_cell(segments: Optional[tuple], element: str) -> str:
    if segments is None:
        return ""
    partial = any(c for c, _t in segments) and not all(c for c, _t in segments)
    out = []
    room = _MAX_RENDER_LINE
    for changed, text in segments:
        if room <= 0:
            out.append("…")
            break
        text = _cut(text, room)
        room -= len(text)
        core = text.rstrip() if changed and partial else ""
        if core:
            out.append(f"<{element}>{_html_text(core)}</{element}>{_html_text(text[len(core):])}")
        else:
            out.append(_html_text(text))
    return "".join(out)


def render_html(diff: Any) -> str:
    """HTML fragment (a ``div`` with one table) for the web UI.

    Every character that comes from the compared texts is HTML-escaped, so
    markup in a response body is shown as text and never becomes markup of
    the page.  The fragment carries only fixed class names (``raven-diff``,
    ``rd-equal``, ``rd-replace``, ``rd-delete``, ``rd-insert``, ``rd-skip``,
    ``rd-no``, ``rd-a``, ``rd-b``, ``rd-note``) and ``<del>`` / ``<ins>`` for the
    changed part of a line; it contains no script and no inline style.  The
    output is capped like the text renderers.
    """
    diff = _as_text_diff(diff)
    if diff is None:
        return '<div class="raven-diff"><p class="rd-note">no text diff available</p></div>'
    rows, hunks, limited = _plan(diff)
    out = [f'<div class="raven-diff" data-mode="{diff.mode}" '
           f'data-similarity="{diff.similarity:.4f}">']
    if not hunks:
        out.append('<p class="rd-note">no differences</p>')
    else:
        out.append("<table><tbody>")
        for position, (start, end) in enumerate(hunks):
            if position:
                out.append('<tr class="rd-skip"><td colspan="4">…</td></tr>')
            for tag, no_a, seg_a, no_b, seg_b in rows[start:end]:
                out.append(
                    f'<tr class="rd-{tag}">'
                    f'<td class="rd-no">{"" if no_a is None else no_a}</td>'
                    f'<td class="rd-a">{_html_cell(seg_a, "del")}</td>'
                    f'<td class="rd-no">{"" if no_b is None else no_b}</td>'
                    f'<td class="rd-b">{_html_cell(seg_b, "ins")}</td></tr>')
        out.append("</tbody></table>")
        if limited:
            out.append(f'<p class="rd-note">{_html_text(_LIMIT_NOTE)}</p>')
    out.extend(f'<p class="rd-note">{_html_text(note)}</p>' for note in diff.notes)
    out.append("</div>")
    return "\n".join(out)


# ---------------------------------------------------------------------------
# Headers
# ---------------------------------------------------------------------------

_HEADER_VALUE_RULES = ("nonce", "request-id", "cache-buster", "epoch", "timestamp")
_HEADER_NAME_RE = re.compile(r"[!#$%&'*+.^_`|~0-9A-Za-z-]{1,256}\Z")


def _header_text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, (bytes, bytearray)):
        value = bytes(value[:_MAX_HEADER_VALUE]).decode("latin-1")
    return bound(value, _MAX_HEADER_VALUE).strip()


def _parse_header_block(block: str) -> list:
    pairs: list = []
    for line in block[:MAX_TEXT_CHARS].replace("\r\n", "\n").replace("\r", "\n").split("\n"):
        if not line.strip():
            if pairs:
                break                   # end of the header block
            continue
        if line[0] in " \t" and pairs:
            pairs[-1] = (pairs[-1][0], pairs[-1][1] + " " + line.strip())
            continue
        name, sep, value = line.partition(":")
        if not sep or not _HEADER_NAME_RE.match(name.strip()):
            continue                    # status line or garbage
        pairs.append((name, value))
        if len(pairs) > _MAX_HEADERS:
            break
    return pairs


def _parse_headers(headers: Any, notes: list) -> list:
    """Normalised ``[(lower-case name, value)]`` from a mapping, pairs or a raw block."""
    if headers is None:
        return []
    if isinstance(headers, (bytes, bytearray)):
        headers = bytes(headers[:MAX_TEXT_CHARS]).decode("latin-1")
    if isinstance(headers, str):
        raw = _parse_header_block(headers)
    elif isinstance(headers, Mapping):
        raw = []
        for name, value in islice(headers.items(), _MAX_HEADERS + 1):
            if isinstance(value, (list, tuple)):
                raw.extend((name, item) for item in islice(value, _MAX_HEADERS + 1))
            else:
                raw.append((name, value))
    else:
        try:
            items = list(islice(iter(headers), _MAX_HEADERS + 1))
        except TypeError:
            raise TextDiffError(
                "headers must be a mapping, a list of pairs or a raw header block") from None
        raw = []
        for item in items:
            if isinstance(item, (list, tuple)) and len(item) == 2:
                raw.append((item[0], item[1]))
            elif "malformed header entries were skipped" not in notes:
                notes.append("malformed header entries were skipped")
    if len(raw) > _MAX_HEADERS:
        raw = raw[:_MAX_HEADERS]
        note = f"only the first {_MAX_HEADERS} header lines were compared"
        if note not in notes:
            notes.append(note)
    out = []
    for name, value in raw:
        key = _header_text(name).lower()[:256]
        if key:
            out.append((key, _header_text(value)))
    return out


def _is_sensitive_header(name: str) -> bool:
    return name in _SENSITIVE_HEADERS or any(part in name for part in _SENSITIVE_NAME_PARTS)


def _show_header(name: str, value: str, masker: _SecretMasker) -> tuple:
    """(display-safe value, whether anything was masked)."""
    if name == "set-cookie":
        return clip(_redact_set_cookie(value, redact)), True
    if name == "cookie":
        return clip(_redact_cookie_pairs(value, redact)), True
    if _is_sensitive_header(name):
        return (clip(redact(value)), True) if value else ("", False)
    before = masker.count
    return clip(masker.mask(value)), masker.count != before


def _comparable_header(name: str, value: str) -> str:
    """Header value with per-response noise masked (for comparison only)."""
    scratch: dict = {}
    if name == "set-cookie":
        head, sep, rest = value.partition(";")
        cookie, eq, _secret = head.partition("=")
        head = cookie.strip() + eq + _ph("cookie") if eq else _ph("cookie")
        return head + sep + _apply_volatile(rest, ("timestamp",), scratch)
    return _apply_volatile(value, _HEADER_VALUE_RULES, scratch)


def diff_headers(a: Any, b: Any, *, ignore_volatile: bool = True) -> HeaderDiff:
    """Compare two header sets.

    ``a`` and ``b`` may be a mapping (values may be lists), a list of
    ``(name, value)`` pairs or a raw header block.  Names are compared
    case-insensitively, order is ignored and a header that occurs several
    times is compared as a multiset of values.

    With ``ignore_volatile`` headers that differ on every response
    (``Date``, ``Age``, ``ETag``, ``Expires``, ``Last-Modified``,
    ``X-Request-Id``-style ids, timing headers) and ``Content-Length`` are
    not reported; ``Set-Cookie`` is compared by cookie name and attributes
    with the value masked, and nonces and timestamps inside other values are
    masked before comparing.  Suppressed names are listed in ``ignored``.

    Values of credential-bearing headers are redacted in the result.  Raises
    ``TextDiffError`` when a header set has an unsupported type.
    """
    notes: list = []
    pairs_a = _parse_headers(a, notes)
    pairs_b = _parse_headers(b, notes)
    values_a: dict = {}
    values_b: dict = {}
    for target, pairs in ((values_a, pairs_a), (values_b, pairs_b)):
        for name, value in pairs:
            target.setdefault(name, []).append(value)
    masker = _SecretMasker()
    added: list = []
    removed: list = []
    changed: list = []
    ignored: list = []
    unchanged = 0

    def shown(name: str, values: list) -> tuple:
        out = []
        flagged = False
        for value in sorted(values)[:10]:
            text, masked = _show_header(name, value, masker)
            out.append(text)
            flagged = flagged or masked
        if len(values) > 10:
            out.append(f"… {len(values) - 10} more value(s)")
        return tuple(out), flagged

    for name in sorted(set(values_a) | set(values_b)):
        left = values_a.get(name)
        right = values_b.get(name)
        if left is not None and right is not None and Counter(left) == Counter(right):
            unchanged += 1
            continue
        if ignore_volatile:
            if name in _DERIVED_HEADERS or _volatile_header_kind(name):
                ignored.append(name)
                continue
            if left is not None and right is not None and (
                    Counter(_comparable_header(name, v) for v in left)
                    == Counter(_comparable_header(name, v) for v in right)):
                ignored.append(name)
                continue
        label = clip(name, 80)
        if left is None:
            new, flag = shown(name, right)
            added.append(HeaderChange(label, "added", (), new, flag))
        elif right is None:
            old, flag = shown(name, left)
            removed.append(HeaderChange(label, "removed", old, (), flag))
        else:
            old, flag_a = shown(name, left)
            new, flag_b = shown(name, right)
            changed.append(HeaderChange(label, "changed", old, new, flag_a or flag_b))
    return HeaderDiff(
        added=tuple(added), removed=tuple(removed), changed=tuple(changed),
        ignored=tuple(ignored), unchanged=unchanged, notes=tuple(notes),
    )


# ---------------------------------------------------------------------------
# HTML: visible text, markup and tag skeleton
# ---------------------------------------------------------------------------

_BLOCK_TAGS = frozenset(
    "address article aside blockquote body br caption dd details dialog div dl dt "
    "fieldset figcaption figure footer form h1 h2 h3 h4 h5 h6 head header hr html li "
    "main nav ol option p pre section select summary table tbody td textarea tfoot th "
    "thead title tr ul".split())
_VOID_TAGS = frozenset(
    "area base br col embed hr img input link meta param source track wbr".split())
_RAW_TAGS = frozenset(("script", "style"))
_MAX_TAG_DEPTH = 64
_MAX_TAG_PATHS = 20_000


class _HtmlView(HTMLParser):
    """Collects visible text lines, markup lines, the title and tag paths."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.text_lines: list = []
        self.markup_lines: list = []
        self.title = ""
        self.paths: set = set()
        self.nodes = 0
        self.truncated = False
        self._stack: list = []
        self._text: list = []
        self._raw_tag = ""
        self._raw_chars = 0
        self._raw_hash = None
        self._in_title = False
        self._title: list = []

    def _room(self) -> bool:
        self.nodes += 1
        if self.nodes > _MAX_HTML_NODES:
            self.truncated = True
            return False
        return True

    def _flush_text(self):
        if self._text:
            line = " ".join("".join(self._text).split())
            self._text = []
            if line:
                self.text_lines.append(line)

    def _close_raw(self):
        if self._raw_tag and self._raw_chars:
            self.markup_lines.append(
                f"#{self._raw_tag} content: {self._raw_chars} chars, "
                f"sha256 {self._raw_hash.hexdigest()[:12]}")
        self._raw_tag = ""
        self._raw_chars = 0
        self._raw_hash = None

    def handle_starttag(self, tag, attrs):
        if not self._room():
            return
        tag = tag[:64]
        if tag in _BLOCK_TAGS:
            self._flush_text()
        parts = []
        for name, value in sorted((str(n)[:64], v) for n, v in attrs[:64]):
            if value is None:
                parts.append(f" {name}")
            else:
                shown = " ".join(str(value).split())
                if len(shown) > 200:
                    shown = shown[:199] + "…"
                parts.append(f' {name}="{shown}"')
        self.markup_lines.append(f"<{tag}{''.join(parts)}>")
        path = "/".join(self._stack + [tag])
        if len(self.paths) < _MAX_TAG_PATHS:
            self.paths.add(path)
        if tag in _VOID_TAGS:
            return
        if len(self._stack) < _MAX_TAG_DEPTH:
            self._stack.append(tag)
        if tag in _RAW_TAGS:
            self._close_raw()
            self._raw_tag = tag
            self._raw_hash = hashlib.sha256()
        elif tag == "title":
            self._in_title = True

    def handle_endtag(self, tag):
        if not self._room():
            return
        tag = tag[:64]
        if tag in _BLOCK_TAGS:
            self._flush_text()
        if tag == self._raw_tag:
            self._close_raw()
        if tag == "title" and self._in_title:
            self._in_title = False
            if not self.title:
                self.title = " ".join("".join(self._title).split())
        self.markup_lines.append(f"</{tag}>")
        for depth in range(len(self._stack) - 1, -1, -1):
            if self._stack[depth] == tag:
                del self._stack[depth:]
                break

    def handle_data(self, data):
        if self._raw_tag:
            self._raw_chars += len(data)
            self._raw_hash.update(data.encode("utf-8", "replace"))
            return
        if self._in_title and len(self._title) < 64:
            self._title.append(data[:1000])
        self._text.append(data)

    def _aside(self, opener: str, data: str, closer: str):
        if self._room():
            shown = " ".join(data[:400].split())
            self.markup_lines.append(f"{opener}{shown[:200]}{closer}")

    def handle_comment(self, data):
        self._aside("<!--", data, "-->")

    def handle_decl(self, decl):
        self._aside("<!", decl, ">")

    def handle_pi(self, data):
        self._aside("<?", data, ">")

    def unknown_decl(self, data):
        self._aside("<![", data, "]>")

    def finish(self):
        self._flush_text()
        self._close_raw()
        if self._in_title and not self.title:
            self.title = " ".join("".join(self._title).split())


def _html_view(text: str) -> Optional[_HtmlView]:
    """Tokenise ``text`` with ``html.parser``; ``None`` when it cannot be used.

    The parser is fed in slices and ``close()`` is never called.  In that mode
    it stops at the first construct it cannot finish and waits for more
    input, so malformed markup costs one rescan per slice instead of one per
    ``<`` (the end-of-input path of older ``html.parser`` versions is
    quadratic on unterminated constructs).  Whatever is still pending at the
    end is taken as text.
    """
    if len(text) > _MAX_HTML_CHARS:
        return None
    view = _HtmlView()
    try:
        for start in range(0, len(text), _HTML_FEED_CHARS):
            view.feed(text[start:start + _HTML_FEED_CHARS])
        pending = getattr(view, "rawdata", "")
        if pending:
            view.handle_data(pending)
        view.finish()
    except (AssertionError, ValueError, IndexError, RecursionError):
        # html.parser of some versions raises on unknown marked sections.
        return None
    return view


def _looks_like_html(text: str, content_type: str) -> bool:
    if "html" in content_type:
        return True
    head = text[:2048].lstrip().lower()
    return head.startswith(("<!doctype html", "<html")) or "<body" in head or "<head" in head


# ---------------------------------------------------------------------------
# Responses
# ---------------------------------------------------------------------------

def _status(value: Any) -> Optional[int]:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value if 0 <= value <= 999 else None
    if isinstance(value, str) and value.strip().isdigit() and len(value.strip()) <= 3:
        return int(value.strip())
    return None


def _is_binary(body: bytes) -> bool:
    sample = body[:4096]
    if not sample:
        return False
    if b"\x00" in sample:
        return True
    control = sum(1 for byte in sample if byte < 9 or 13 < byte < 32)
    return control * 10 > len(sample)


@dataclass
class _Response:
    status: Optional[int]
    headers: list
    body_text: str
    body_raw: Any
    length: int
    binary: bool
    content_type: str
    cut: bool


_CHARSET_RE = re.compile(r"charset\s{0,4}=\s{0,4}[\"']?([A-Za-z0-9._:-]{1,40})", re.IGNORECASE)
# Declared charsets honoured for ``bytes`` bodies; anything else is read as UTF-8.
_CHARSETS = {
    "iso-8859-1": "latin-1", "iso8859-1": "latin-1", "latin-1": "latin-1", "latin1": "latin-1",
    "windows-1252": "cp1252", "cp1252": "cp1252", "iso-8859-15": "iso8859-15",
    "iso-8859-2": "iso8859-2", "windows-1250": "cp1250", "windows-1251": "cp1251",
    "koi8-r": "koi8-r",
}


def _coerce_response(value: Any, label: str) -> _Response:
    if not isinstance(value, Mapping):
        raise TextDiffError(f"response {label} must be a mapping with status, headers and body")
    notes: list = []
    headers = _parse_headers(value.get("headers"), notes)
    body = value.get("body")
    if body is None:
        body = ""
    if isinstance(body, memoryview):
        body = bytes(body)
    if isinstance(body, bytearray):
        body = bytes(body)
    if not isinstance(body, (str, bytes)):
        raise TextDiffError(f"body of response {label} must be str, bytes or None")
    content_type = ""
    charset = ""
    for name, item in headers:
        if name == "content-type":
            content_type = item.split(";")[0].strip().lower()[:100]
            found = _CHARSET_RE.search(item[:300])
            charset = _CHARSETS.get(found.group(1).lower(), "") if found else ""
            break
    binary = isinstance(body, bytes) and _is_binary(body)
    if binary:
        text, cut = "", False
    elif isinstance(body, bytes) and charset:
        # Single-byte charsets only: one byte is one character, so the slice is exact.
        text, cut = _take(body[:MAX_TEXT_CHARS + 1].decode(charset, "replace"))
    else:
        text, cut = _take(body)
    return _Response(
        status=_status(value.get("status")), headers=headers, body_text=text, body_raw=body,
        length=len(body), binary=binary, content_type=content_type, cut=cut,
    )


def _maybe_json(response: _Response) -> Any:
    """Parsed JSON body, or ``_NO_JSON`` when the body is not JSON."""
    text = response.body_text
    head = text[:64].lstrip("\ufeff \t\r\n")
    if not head or response.cut:
        return _NO_JSON
    if "json" not in response.content_type and head[0] not in "{[)":
        if not head.startswith(("while", "for", "throw", "&&&START&&&")):
            return _NO_JSON
    try:
        return parse_json_lenient(text)
    except JsonDiffError:
        return _NO_JSON


_NO_JSON = object()


def _pretty_json(value: Any) -> Optional[str]:
    try:
        text = json.dumps(value, indent=1, sort_keys=True, ensure_ascii=False)
    except (TypeError, ValueError, RecursionError, OverflowError):
        return None
    return text if len(text) <= MAX_TEXT_CHARS else None


def _options(options: Any) -> ResponseDiffOptions:
    if options is None:
        return ResponseDiffOptions()
    if not isinstance(options, ResponseDiffOptions):
        raise TextDiffError("options must be a ResponseDiffOptions instance")
    return options


def _volatile_summary(volatile: dict) -> str:
    merged: Counter = Counter()
    for side in ("a", "b"):
        merged.update(volatile.get(side, {}))
    if not merged:
        return ""
    return ", ".join(f"{kind} x{count}" for kind, count in sorted(merged.items()))


def diff_responses(a: Any, b: Any, *, options: Optional[ResponseDiffOptions] = None) -> ResponseDiff:
    """Compare two captured responses ``{"status": ..., "headers": ..., "body": ...}``.

    Reports the status change, the header diff and a body diff chosen by
    kind: JSON through ``json_diff.diff_json`` when both bodies parse, HTML
    through a tag-aware split into visible text and markup, anything else as
    a text diff.  Also reports the length and word-count deltas.

    ``verdict`` is one of ``VERDICTS``:

    * ``identical`` - same status, same headers, same body;
    * ``identical-ignoring-volatile`` - they differ only in per-request
      noise (timestamps, tokens, request ids, ...);
    * ``minor-differences`` - same status and a body similarity at or above
      ``options.minor_threshold``;
    * ``different`` - the status differs or the bodies are less similar;
    * ``not-comparable`` - malformed input, or binary bodies that differ.

    The verdict and its ``reasons`` are a measurement for a human reviewer.
    They are never an access-control or vulnerability verdict: "identical"
    does not mean access was wrongly granted and "different" does not mean
    it was correctly denied.

    Malformed responses give ``not-comparable`` instead of an exception;
    only a wrong ``options`` type raises ``TextDiffError``.
    """
    opts = _options(options)
    try:
        left = _coerce_response(a, "a")
        right = _coerce_response(b, "b")
    except TextDiffError as exc:
        return ResponseDiff(verdict="not-comparable", reasons=(str(exc),), similarity=0.0)

    reasons: list = []
    status_changed = left.status != right.status
    if status_changed:
        reasons.append(f"status {left.status} -> {right.status}")
    elif left.status is None:
        reasons.append("no usable status code on either response")
    header_diff = diff_headers(left.headers, right.headers, ignore_volatile=opts.ignore_volatile)
    headers_same = diff_headers(left.headers, right.headers, ignore_volatile=False).equivalent
    if header_diff.total:
        names = [c.name for c in header_diff.added + header_diff.removed + header_diff.changed]
        reasons.append(f"{header_diff.total} header(s) differ: " + ", ".join(names[:8])
                       + (" …" if len(names) > 8 else ""))
    elif header_diff.ignored:
        reasons.append(f"{len(header_diff.ignored)} volatile header(s) differ and were ignored")

    body_identical = left.body_raw == right.body_raw
    if not body_identical and not left.binary and not right.binary:
        body_identical = left.body_text == right.body_text and not (left.cut or right.cut)
    words_a = 0 if left.binary else len(left.body_text.split())
    words_b = 0 if right.binary else len(right.body_text.split())
    common = dict(
        status_a=left.status, status_b=right.status, status_changed=status_changed,
        headers=header_diff, body_identical=body_identical,
        length_a=left.length, length_b=right.length, words_a=words_a, words_b=words_b,
    )
    if left.length != right.length:
        reasons.append(f"body length {left.length} -> {right.length} "
                       f"({right.length - left.length:+d})")

    if left.binary or right.binary:
        if body_identical:
            reasons.append("binary bodies are byte-identical")
            verdict = "different" if status_changed else (
                "identical" if headers_same else
                "identical-ignoring-volatile" if header_diff.equivalent and opts.ignore_volatile
                else "minor-differences")
            return ResponseDiff(verdict=verdict, reasons=tuple(reasons), body_kind="binary",
                                similarity=1.0, **common)
        reasons.append("binary body: only length and bytes were compared, and they differ")
        return ResponseDiff(verdict="different" if status_changed else "not-comparable",
                            reasons=tuple(reasons), body_kind="binary", similarity=0.0, **common)

    ignore = ("volatile",) if opts.ignore_volatile else None
    kind = "text"
    json_diff: Optional[JsonDiff] = None
    html_diff: Optional[HtmlDiff] = None
    text_a, text_b = left.body_text, right.body_text
    if not text_a and not text_b:
        kind = "empty"
    else:
        parsed_a = _maybe_json(left)
        parsed_b = _maybe_json(right) if parsed_a is not _NO_JSON else _NO_JSON
        if parsed_b is not _NO_JSON:
            json_options = opts.json_options or DiffOptions(ignore_volatile=opts.ignore_volatile)
            try:
                json_diff = diff_json(parsed_a, parsed_b, options=json_options)
                kind = "json"
            except JsonDiffError:
                json_diff = None
            if json_diff is not None:
                pretty_a, pretty_b = _pretty_json(parsed_a), _pretty_json(parsed_b)
                if pretty_a is not None and pretty_b is not None:
                    text_a, text_b = pretty_a, pretty_b
        elif (_looks_like_html(text_a, left.content_type)
              and _looks_like_html(text_b, right.content_type)):
            kind = "html"

    body_diff, shown_a, shown_b = _diff_core(
        text_a, text_b, opts.mode, opts.context, ignore, opts.redact_secrets, opts.volatile_rules)
    if left.cut or right.cut:
        reasons.append(f"a body was cut at {MAX_TEXT_CHARS} characters before comparing")

    if kind == "html":
        view_a, view_b = _html_view(shown_a), _html_view(shown_b)
        if view_a is None or view_b is None:
            reasons.append("no tag-aware HTML view: a body is too large or its markup "
                           "could not be tokenised; compared as text")
        else:
            html_notes = []
            if view_a.truncated or view_b.truncated:
                html_notes.append(f"only the first {_MAX_HTML_NODES} tags were inspected")
            visible = _diff_core("\n".join(view_a.text_lines), "\n".join(view_b.text_lines),
                                 "line", opts.context, None, False, None)[0]
            markup = _diff_core("\n".join(view_a.markup_lines), "\n".join(view_b.markup_lines),
                                "line", opts.context, None, False, None)[0]
            html_diff = HtmlDiff(visible=visible, markup=markup,
                                 title_a=clip(view_a.title, 200), title_b=clip(view_b.title, 200),
                                 notes=tuple(html_notes))
            if visible.has_changes:
                reasons.append(f"visible text differs ({visible.units_removed} line(s) removed, "
                               f"{visible.units_added} added)")
            elif markup.has_changes:
                reasons.append("markup or attributes differ; visible text is the same")

    if json_diff is not None:
        similarity = json_diff.similarity
        body_equivalent = json_diff.total == 0 and not json_diff.incomplete
        suppressed = json_diff.ignored_volatile + json_diff.ignored_by_path
        if json_diff.incomplete and json_diff.total == 0:
            reasons.append("JSON comparison stopped at a work bound before any difference was found")
            return ResponseDiff(verdict="different" if status_changed else "not-comparable",
                                reasons=tuple(reasons), body_kind=kind, body=body_diff,
                                json=json_diff, similarity=0.0, **common)
        if json_diff.total:
            counts = json_diff.counts
            reasons.append(
                f"JSON: {counts['changed']} changed, {counts['added']} added, "
                f"{counts['removed']} removed, {counts['type-changed']} type-changed; "
                f"similarity {similarity:.4f}")
            if not body_diff.has_changes and not body_diff.truncated:
                # The JSON diff keeps identifiers such as UUIDs; the text view masks them.
                reasons.append("the changed JSON value(s) are masked as volatile in the text "
                               "view of the body; see the JSON diff for them")
        elif suppressed:
            reasons.append(f"JSON bodies differ only in {suppressed} volatile or ignored value(s)")
        elif not body_identical:
            reasons.append("JSON bodies are semantically equal (formatting or key order differs)")
        body_same = body_equivalent and not suppressed
    else:
        similarity = body_diff.similarity
        body_equivalent = not body_diff.has_changes
        body_same = body_identical
        if body_diff.has_changes:
            reasons.append(
                f"body ({body_diff.mode} diff): {body_diff.units_removed} removed, "
                f"{body_diff.units_added} added; similarity {similarity:.4f}")
        elif not body_identical:
            summary = _volatile_summary(body_diff.volatile)
            reasons.append("bodies differ only in volatile values: " + summary if summary
                           else "bodies differ only in line endings")

    if status_changed:
        verdict = "different"
    elif body_same and headers_same:
        verdict = "identical"
        reasons.append("same status, headers and body")
    elif body_equivalent and header_diff.equivalent:
        verdict = "identical-ignoring-volatile" if opts.ignore_volatile else "minor-differences"
    elif similarity >= opts.minor_threshold:
        verdict = "minor-differences"
    else:
        verdict = "different"
    return ResponseDiff(verdict=verdict, reasons=tuple(reasons), body_kind=kind, body=body_diff,
                        json=json_diff, html=html_diff, similarity=similarity, **common)


# ---------------------------------------------------------------------------
# Fingerprints and clustering
# ---------------------------------------------------------------------------

_LETTERS_RE = re.compile(r"[A-Za-z]+")
_DIGITS_RE = re.compile(r"[0-9]+")
_NOT_ALNUM_RE = re.compile(r"[^A-Za-z0-9]+")


def _length_bucket(length: int) -> str:
    if length <= 0:
        return "0"
    low = 1 << (length.bit_length() - 1)
    return f"{low}-{2 * low - 1}"


def _digest(parts) -> str:
    sha = hashlib.sha256()
    for part in parts:
        sha.update(part.encode("utf-8", "replace"))
        sha.update(b"\n")
    return sha.hexdigest()[:16]


def _json_skeleton(value: Any) -> str:
    """Digest of the set of key paths and value types (array indices collapsed)."""
    shapes: set = set()
    stack = [(value, 0, 0)]
    nodes = 0
    while stack and nodes < _MAX_JSON_NODES:
        item, path, depth = stack.pop()
        nodes += 1
        if isinstance(item, dict):
            kind = "object"
            if depth < _MAX_TAG_DEPTH:
                for key, child in islice(item.items(), 5000):
                    token = str(key)[:128].encode("utf-8", "replace")
                    stack.append((child, zlib.crc32(token, path), depth + 1))
        elif isinstance(item, list):
            kind = "array"
            if depth < _MAX_TAG_DEPTH:
                below = zlib.crc32(b"[]", path)
                stack.extend((child, below, depth + 1) for child in islice(item, 5000))
        elif isinstance(item, bool):
            kind = "boolean"
        elif isinstance(item, (int, float)):
            kind = "number"
        elif item is None:
            kind = "null"
        else:
            kind = "string"
        if len(shapes) < _MAX_TAG_PATHS:
            shapes.add(f"{path:08x}:{kind}")
    return _digest(sorted(shapes))


def _text_skeleton(text: str) -> str:
    """Digest of the distinct line shapes (letters and digits collapsed)."""
    shapes: set = set()
    for line in text[:200_000].split("\n")[:20_000]:
        shape = _DIGITS_RE.sub("0", _LETTERS_RE.sub("a", " ".join(line[:300].split())))
        if len(shapes) < _MAX_TAG_PATHS:
            shapes.add(shape)
    return _digest(sorted(shapes))


def fingerprint_response(resp: Any) -> dict:
    """Cheap description of one response for grouping and triage.

    Returns ``status``, ``kind`` (json | html | text | binary | empty),
    ``content_type``, ``length`` and its power-of-two ``length_bucket``,
    ``words`` and ``lines``, the HTML ``title`` (clipped, credentials
    masked), ``structure`` (which skeleton was hashed: ``tags`` = the set of
    tag paths, ``json-keys`` = the set of key paths and value types,
    ``line-shapes`` for other text) with its ``structure_hash``, and
    ``normalised_hash``, a digest of the body after ``normalise_volatile``.
    Hashes are truncated SHA-256 values; no body text is returned.

    Raises ``TextDiffError`` when ``resp`` is not a response mapping.
    """
    response = _coerce_response(resp, "resp")
    text = response.body_text
    out = {
        "status": response.status,
        "kind": "empty",
        "content_type": clip(response.content_type, 100),
        "length": response.length,
        "length_bucket": _length_bucket(response.length),
        "words": 0 if response.binary else len(text.split()),
        "lines": 0 if response.binary else text.count("\n") + (1 if text and not text.endswith("\n") else 0),
        "title": "",
        "structure": "none",
        "structure_hash": "",
        "normalised_hash": "",
    }
    if response.binary:
        out["kind"] = "binary"
        out["normalised_hash"] = hashlib.sha256(response.body_raw).hexdigest()[:16]
        return out
    if not text:
        return out
    out["normalised_hash"] = _digest([_apply_volatile(text, VOLATILE_RULES, {})])
    parsed = _maybe_json(response)
    if parsed is not _NO_JSON:
        out.update(kind="json", structure="json-keys", structure_hash=_json_skeleton(parsed))
        return out
    if _looks_like_html(text, response.content_type):
        view = _html_view(text)
        if view is not None:
            out.update(kind="html", structure="tags", structure_hash=_digest(sorted(view.paths)),
                       title=clip(_SecretMasker().mask(view.title[:2000]), 200))
            return out
        out["kind"] = "html"
    else:
        out["kind"] = "text"
    out.update(structure="line-shapes", structure_hash=_text_skeleton(text))
    return out


def _cluster_features(resp: Any, index: int) -> tuple:
    """(status, length, sketch of the words in a head-and-tail sample of the body)."""
    if not isinstance(resp, Mapping):
        raise TextDiffError(f"response {index} must be a mapping with status, headers and body")
    body = resp.get("body")
    if body is None:
        body = ""
    if isinstance(body, (bytearray, memoryview)):
        body = bytes(body)
    if not isinstance(body, (str, bytes)):
        raise TextDiffError(f"body of response {index} must be str, bytes or None")
    length = len(body)
    if length > 2 * _CLUSTER_SAMPLE_CHARS:
        head, tail = body[:_CLUSTER_SAMPLE_CHARS], body[-_CLUSTER_SAMPLE_CHARS:]
    else:
        head, tail = body, body[:0]
    if isinstance(body, bytes):
        sample = head.decode("utf-8", "replace") + " " + tail.decode("utf-8", "replace")
    else:
        sample = head + " " + tail
    # Whole alphabetic tokens only: ids, hashes and tokens carry digits and drop out.
    words = {word for word in set(_NOT_ALNUM_RE.split(sample)) if 2 <= len(word) <= 24 and word.isalpha()}
    hashes = sorted(zlib.crc32(word.encode("utf-8", "replace")) for word in words)
    return _status(resp.get("status")), length, frozenset(hashes[:_CLUSTER_SKETCH])


def cluster_responses(responses: Any, *, threshold: float = 0.9) -> list:
    """Group responses into behavioural classes; returns lists of indices.

    Meant for reading the results of a run that has already finished: which
    responses look like the baseline and which form their own class.  Two
    responses can share a class only when their status is the same.  Their
    likeness is ``0.75 * word overlap + 0.25 * length ratio``, where the word
    overlap is the Jaccard index of a 128-word sketch taken from the first
    and last 8192 characters of each body (tokens containing digits are
    left out, so ids, hashes and timestamps do not count).  A response joins
    the best matching class at or above ``threshold`` (compared with the
    first member of that class), otherwise it starts a new one.

    The grouping is greedy and approximate.  It is deterministic for a given
    order, and classes are returned in order of their first member.  Each
    response is compared with at most 48 classes of similar body length.
    At most ``MAX_CLUSTER_RESPONSES`` (2000) responses are accepted; more
    raise ``TextDiffError``, as does an item that is not a response mapping.
    It is a reading aid: class membership is never a finding by itself.
    """
    if isinstance(threshold, bool) or not isinstance(threshold, (int, float)) or not 0.0 <= threshold <= 1.0:
        raise TextDiffError("threshold must be a number between 0 and 1")
    if isinstance(responses, (str, bytes, Mapping)):
        raise TextDiffError("responses must be a sequence of response mappings")
    try:
        items = list(islice(iter(responses), MAX_CLUSTER_RESPONSES + 1))
    except TypeError:
        raise TextDiffError("responses must be a sequence of response mappings") from None
    if len(items) > MAX_CLUSTER_RESPONSES:
        raise TextDiffError(f"at most {MAX_CLUSTER_RESPONSES} responses can be clustered")
    clusters: list = []
    known: dict = {}                    # identical features -> cluster index
    leaders: dict = {}                  # status -> sorted [(length, cluster index)]
    sketches: list = []                 # per cluster: (length, sketch) of its first member
    # Length ratio a candidate needs before the word overlap can reach the threshold.
    min_ratio = max(0.0, (threshold - 0.75) / 0.25)
    for index, item in enumerate(items):
        features = _cluster_features(item, index)
        slot = known.get(features)
        if slot is not None:
            clusters[slot].append(index)
            continue
        status, length, sketch = features
        ranked = leaders.setdefault(status, [])
        position = bisect_left(ranked, (length, -1))
        below, above = position - 1, position
        best, best_slot = -1.0, -1
        for _ in range(_CLUSTER_LEADER_CHECKS):
            gap_below = length - ranked[below][0] if below >= 0 else None
            gap_above = ranked[above][0] - length if above < len(ranked) else None
            if gap_below is None and gap_above is None:
                break
            if gap_above is None or (gap_below is not None and gap_below <= gap_above):
                candidate = ranked[below][1]
                below -= 1
            else:
                candidate = ranked[above][1]
                above += 1
            other_length, other_sketch = sketches[candidate]
            longest = max(length, other_length)
            ratio = 1.0 if longest == 0 else min(length, other_length) / longest
            if ratio < min_ratio:
                continue
            union = len(sketch | other_sketch)
            overlap = 1.0 if union == 0 else len(sketch & other_sketch) / union
            score = 0.75 * overlap + 0.25 * ratio
            if score >= threshold and (score > best or (score == best and candidate < best_slot)):
                best, best_slot = score, candidate
        if best_slot < 0:
            best_slot = len(clusters)
            clusters.append([])
            sketches.append((length, sketch))
            insort(ranked, (length, best_slot))
        clusters[best_slot].append(index)
        known[features] = best_slot
    return clusters
