"""De-duplication and clustering of review signals and candidate findings.

One root cause is usually observed many times: a missing header on every page of
a host, the same reflected parameter on 400 product URLs, the same candidate
written up twice with slightly different wording. This module folds those
repeats together so a reviewer sees one item per root cause.

Signals
    * :func:`fingerprint_signal` gives a stable SHA-256 id over analyzer, kind,
      normalised location, page context and normalised evidence. Volatile parts
      (numbers, hex ids, UUIDs, timestamps, opaque tokens, query values) are
      normalised out first.
    * :func:`dedupe_signals` removes exact duplicates (same fingerprint).
    * :func:`cluster_signals` groups signals (by analyzer and kind per host by
      default) into :class:`Cluster` objects; :func:`is_site_wide` marks
      template-level clusters; :func:`summarise_clusters` gives totals.

Candidate findings
    * :func:`similar_findings` scores two finding dicts in 0..1 with weighted
      token-set and character n-gram similarity over title, weakness, asset,
      endpoint and parameter.
    * :func:`find_duplicates` checks one new candidate against earlier ones.
    * :func:`group_findings` single-link clusters a list of findings with a
      bounded number of comparisons.

Limits
    * Offline and pure: only the data passed in is transformed.
    * Similarity is a review aid. A high score means "look at the earlier
      report before submitting", never "this is a duplicate"; a low score does
      not prove a finding is new.
    * Sibling hosts are recognised with a naive registrable-domain rule (last
      two labels plus a short list of two-level suffixes), not the Public
      Suffix List, so multi-tenant suffixes look like siblings.
    * URL locations follow :func:`raven.analysis.family` exactly: only numeric
      and UUID path segments are generalised. Other volatile path segments
      (slugs, hashes) stay distinct families, although clustering still groups
      them.
    * :func:`group_findings` compares all pairs only up to ``PAIRWISE_CAP``
      findings. Above it, candidates are blocked by host and weakness tokens,
      which trades some recall for a linear bound on work.
    * Evidence written to cluster output is scrubbed again for common
      credential shapes. That is defence in depth, not a guarantee: analyzers
      remain responsible for redacting what they emit.
"""
from __future__ import annotations

import hashlib
import json
import math
import re
from dataclasses import dataclass
from typing import Any, Iterable, Mapping
from urllib.parse import urlsplit

from ..analysis import family
from .base import SEVERITIES, Signal, bound, clip, redact

__all__ = [
    "BLOCK_WINDOW",
    "CLUSTER_FIELDS",
    "Cluster",
    "DEFAULT_THRESHOLD",
    "FIELD_WEIGHTS",
    "MAX_CLUSTER_HOSTS",
    "MAX_CLUSTER_PATHS",
    "MAX_EVIDENCE_SAMPLES",
    "MAX_EXISTING_FINDINGS",
    "MAX_LOCATION_CHARS",
    "MAX_REPEAT_BOOST",
    "MAX_TEXT_CHARS",
    "PAIRWISE_CAP",
    "cluster_signals",
    "dedupe_signals",
    "find_duplicates",
    "fingerprint_signal",
    "group_findings",
    "is_site_wide",
    "normalise_location",
    "similar_findings",
    "summarise_clusters",
]

# ----------------------------------------------------------------------------
# Bounds
# ----------------------------------------------------------------------------
MAX_LOCATION_CHARS = 4096      # a location or URL is cut here before any parsing
MAX_TEXT_CHARS = 2000          # evidence and free text are cut here before any regex
MAX_FIELD_TOKENS = 64          # tokens kept per finding field
MAX_PARAMETERS = 20            # parameter names kept per finding

MAX_CLUSTER_HOSTS = 25
MAX_CLUSTER_PATHS = 25
MAX_EVIDENCE_SAMPLES = 5

# Merged confidence: max member confidence plus a small bonus for repetition.
MAX_REPEAT_BOOST = 0.10
REPEAT_BOOST_STEP = 0.025      # added per doubling of independent observations

SITE_WIDE_RATIO = 0.6          # share of a host's pages that makes a cluster site-wide
SITE_WIDE_MIN_PAGES = 3

DEFAULT_THRESHOLD = 0.82
FIELD_WEIGHTS = {
    "title": 0.30,
    "weakness": 0.20,
    "asset": 0.20,
    "endpoint": 0.20,
    "parameter": 0.10,
}
MAX_EXISTING_FINDINGS = 20_000  # find_duplicates looks at this many earlier findings
PAIRWISE_CAP = 200              # group_findings compares all pairs up to this many findings
BLOCK_EXACT = 32                # a block this small is compared pairwise
BLOCK_WINDOW = 12               # larger blocks: sorted-neighbourhood window
MAX_BLOCK_TOKENS = 2            # weakness tokens used as blocking keys per finding

CLUSTER_FIELDS = ("analyzer", "kind", "severity", "title", "location", "host", "path", "evidence")

_FINGERPRINT_VERSION = "raven.dedupe.v1"
_SEVERITY_RANK = {name: rank for rank, name in enumerate(SEVERITIES)}
_URL_SCHEMES = {"http": 80, "https": 443, "ws": 80, "wss": 443}
_FAMILY_PREFIX = "http://x"

# ----------------------------------------------------------------------------
# Volatile text normalisation
# ----------------------------------------------------------------------------
_MONTHS = "jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec"
_DAYS = "mon|tue|wed|thu|fri|sat|sun"
# One pass, first alternative wins. Every quantifier is bounded and every run is
# anchored by a lookbehind, so a long hostile run costs one bounded attempt.
_VOLATILE = re.compile(
    r"(?P<ts>(?<![a-z0-9])(?:(?:" + _DAYS + r")[a-z]{0,6},? )?[0-9]{1,2}[ -](?:" + _MONTHS + r")[a-z]{0,6}"
    r"[ -][0-9]{2,4} [0-9]{2}:[0-9]{2}(?::[0-9]{2})?(?: (?:gmt|utc))?"
    r"|(?<![a-z0-9])[0-9]{4}-[0-9]{2}-[0-9]{2}"
    r"(?:[t ][0-9]{2}:[0-9]{2}(?::[0-9]{2}(?:\.[0-9]{1,9})?)?(?:z|[+-][0-9]{2}:?[0-9]{2})?)?(?![0-9]))"
    r"|(?P<uuid>(?<![a-z0-9])[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}(?![a-z0-9]))"
    r"|(?P<qk>[?&][a-z0-9_.\-\[\]%]{1,64}=)[^&\s#\"'<>]{0,1024}"
    r"|(?P<tok>(?<![a-z0-9_-])[a-z0-9_-]{24,512}(?![a-z0-9_-]))"
    r"|(?P<hex>(?<![a-z0-9])(?:0x[0-9a-f]{1,512}|[0-9a-f]{8,512})(?![a-z0-9]))"
    r"|(?P<num>(?<![a-z0-9])[0-9]+(?![a-z0-9]))"
)
_HEX_CHARS = frozenset("0123456789abcdef")


def _volatile_class(match: "re.Match[str]") -> str:
    """Placeholder name for a volatile match, or "" when the text is kept.

    Decimal numbers and hex ids share the ``n`` placeholder on purpose: a hex id
    that happens to contain only digits must normalise like its siblings.
    """
    group = match.lastgroup or ""
    if group in ("ts", "uuid"):
        return group
    if group == "num":
        return "n"
    if group == "qk":
        return "v"
    text = match.group()
    if group == "tok":
        if not any(c.isdigit() for c in text):
            return ""                      # long plain words and header names stay
        return "n" if _HEX_CHARS.issuperset(text) or not any(c.isalpha() for c in text) else "tok"
    if group == "hex":
        if text.startswith("0x") or len(text) >= 16 or any(c.isdigit() for c in text):
            return "n"
        return ""                          # short all-letter words such as "deadbeef"
    return ""


def _volatile_placeholder(match: "re.Match[str]") -> str:
    name = _volatile_class(match)
    if not name:
        return match.group()
    if name == "v":
        return match.group("qk") + "{v}"
    return "{" + name + "}"


def _volatile_blank(match: "re.Match[str]") -> str:
    name = _volatile_class(match)
    if not name:
        return match.group()
    return match.group("qk") + " " if name == "v" else " "


def _printable(text: str) -> str:
    if text.isprintable():
        return text
    return "".join(c if c.isprintable() else " " for c in text)


def _normalise_text(value: Any, limit: int = MAX_TEXT_CHARS) -> str:
    """Lower-case, single-spaced text with volatile parts replaced by placeholders."""
    if value is None:
        return ""
    text = _printable(bound(value, limit)).lower()
    text = _VOLATILE.sub(_volatile_placeholder, text)
    return " ".join(text.split())


# ----------------------------------------------------------------------------
# Locations
# ----------------------------------------------------------------------------
class _Location:
    """A normalised location: text form plus host, path family and page when it is a URL."""

    __slots__ = ("normalised", "host", "path", "page")

    def __init__(self, normalised: str = "", host: str = "", path: str = "", page: str = ""):
        self.normalised = normalised
        self.host = host
        self.path = path
        self.page = page


# Necessary condition for either rewrite in raven.analysis.family: a segment that
# starts with a digit, or with eight hex characters and a dash.
_FAMILY_HINT = re.compile(r"/(?:[0-9]|[a-fA-F0-9]{8}-)")
_ASCII_HOST = re.compile(r"[a-z0-9._:-]{1,253}")


def _path_family(path: str) -> str:
    """Path family by the rule of :func:`raven.analysis.family` (query already removed)."""
    if _FAMILY_HINT.search(path) is None:
        return path                        # nothing the family rule could rewrite
    try:
        result = family(_FAMILY_PREFIX + path)
    except ValueError:
        return path
    return result[len(_FAMILY_PREFIX):] if result.startswith(_FAMILY_PREFIX) else path


def _safe_host(host: str) -> bool:
    if _ASCII_HOST.fullmatch(host):
        return True
    return 0 < len(host) <= 253 and all(c.isalnum() or c in "._-:" for c in host)


def _split_url(text: str) -> "tuple[str, str, str] | None":
    """``(scheme, authority, path)`` for an absolute http(s)/ws(s) URL, else ``None``.

    Userinfo, query and fragment are dropped; default ports are removed.
    """
    if "://" not in text[:8]:
        return None
    try:
        parts = urlsplit(text)
        host = parts.hostname or ""
    except ValueError:
        return None
    scheme = parts.scheme.lower()
    if scheme not in _URL_SCHEMES:
        return None
    host = host.rstrip(".").lower()
    if not _safe_host(host):
        return None
    try:
        port = parts.port
    except ValueError:
        port = None
    authority = "[" + host + "]" if ":" in host else host
    if port and port != _URL_SCHEMES[scheme]:
        authority += ":" + str(port)
    return scheme, authority, parts.path or "/"


def _locate(value: Any) -> _Location:
    if value is None:
        return _Location()
    text = " ".join(_printable(bound(value, MAX_LOCATION_CHARS)).split())
    text = text.rstrip("…").rstrip()       # clip() leaves an ellipsis on cut URLs
    if not text:
        return _Location()
    head, _, rest = text.partition(" ")
    suffix = " " + _normalise_text(rest) if rest else ""
    url = _split_url(head)
    if url is not None:
        scheme, authority, path = url
        origin = scheme + "://" + authority
        fam = _path_family(path)
        return _Location(origin + fam + suffix, authority, fam, origin + path)
    if head.startswith("/") and not head.startswith("//"):
        path = head.split("#", 1)[0].split("?", 1)[0]
        fam = _path_family(path)
        return _Location(fam + suffix, "", fam, "")
    return _Location(_normalise_text(text))


def normalise_location(url_or_text: Any) -> str:
    """Normalise a signal location so repeats of one place compare equal.

    * An absolute URL becomes ``scheme://host/path-family``: scheme and host are
      lower-cased, userinfo, default port, query and fragment are dropped, and
      the path follows :func:`raven.analysis.family` (numeric segments become
      ``{id}``, UUID segments ``{uuid}``). An empty path becomes ``/``.
    * A URL followed by text (``"https://a/x/1 header:Vary"``) keeps the
      normalised text after the URL.
    * A bare path gets the same family rule with its query dropped.
    * Anything else (header name, JSON path, ``line:col``) is lower-cased and
      has numbers and hex ids (``{n}``), UUIDs (``{uuid}``), timestamps
      (``{ts}``), long opaque tokens (``{tok}``) and query values (``{v}``)
      replaced by placeholders.

    Input is cut to ``MAX_LOCATION_CHARS`` first. ``None`` gives ``""``.
    """
    return _locate(url_or_text).normalised


# ----------------------------------------------------------------------------
# Signals
# ----------------------------------------------------------------------------
_CONTEXT_URL_KEYS = ("url", "page_url", "request_url", "endpoint")
_CONTEXT_HOST_KEYS = ("host", "hostname")
_HOST_LIKE = re.compile(r"(?:[a-z0-9_-]{1,63}\.){1,20}[a-z0-9-]{1,63}")


class _View:
    """Everything derived from one signal, computed once."""

    __slots__ = ("signal", "analyzer", "kind", "location", "host", "path", "page", "evidence", "fingerprint")


def _as_signal(item: Any) -> "Signal | None":
    """A :class:`Signal`, a mapping shaped like ``Signal.to_dict()``, or ``None``."""
    if isinstance(item, Signal):
        return item
    if not isinstance(item, Mapping):
        return None
    try:
        detail = item.get("detail")
        references = item.get("references")
        return Signal(
            analyzer=item.get("analyzer"),
            kind=item.get("kind"),
            title=item.get("title"),
            severity=item.get("severity", "info"),
            confidence=item.get("confidence", 0.5),
            evidence=item.get("evidence", ""),
            location=item.get("location", ""),
            detail=dict(detail) if isinstance(detail, Mapping) else {},
            references=tuple(references) if isinstance(references, (list, tuple)) else (),
        )
    except (TypeError, ValueError):
        return None


def _iter_signals(signals: Any) -> Iterable[Signal]:
    if signals is None:
        return
    if isinstance(signals, (Signal, Mapping)):
        signals = (signals,)
    try:
        iterator = iter(signals)
    except TypeError:
        raise TypeError("signals must be an iterable of Signal") from None
    for item in iterator:
        signal = _as_signal(item)
        if signal is not None:
            yield signal


def _context(detail: Any) -> "tuple[_Location | None, str]":
    """Page URL and/or host an analyzer recorded in ``detail``."""
    if not isinstance(detail, Mapping):
        return None, ""
    for key in _CONTEXT_URL_KEYS:
        value = detail.get(key)
        if isinstance(value, str) and value:
            located = _locate(value)
            if located.host:
                return located, located.host
    for key in _CONTEXT_HOST_KEYS:
        value = detail.get(key)
        if isinstance(value, str):
            host = value.strip().rstrip(".").lower()[:253]
            if _HOST_LIKE.fullmatch(host):
                return None, host
    return None, ""


def _view(signal: Signal) -> _View:
    view = _View()
    view.signal = signal
    view.analyzer = " ".join(_printable(bound(signal.analyzer, 200)).lower().split())
    view.kind = " ".join(_printable(bound(signal.kind, 200)).lower().split())
    located = _locate(signal.location)
    view.location = located.normalised
    view.host, view.path, view.page = located.host, located.path, located.page
    context = ""
    if not view.host:
        page, host = _context(signal.detail)
        if page is not None:
            context = page.normalised
            view.page = page.page
            if not view.path:
                view.path = page.path
        elif host:
            context = host
        view.host = host
    view.evidence = _normalise_text(signal.evidence)
    digest = hashlib.sha256()
    digest.update("\x1f".join((
        _FINGERPRINT_VERSION, view.analyzer, view.kind, view.location, context, view.evidence,
    )).encode("utf-8", "replace"))
    view.fingerprint = digest.hexdigest()
    return view


def fingerprint_signal(signal: Any) -> str:
    """Stable 64-character SHA-256 id for "the same observation in the same place".

    The digest covers the analyzer, the kind, :func:`normalise_location` of the
    location, the page context (a URL or host an analyzer put in ``detail`` under
    ``url``/``page_url``/``request_url``/``endpoint``/``host`` when the location
    itself is not a URL) and the evidence with volatile parts normalised out.
    Severity, confidence, title and other detail are *not* part of it, so two
    observations that differ only in those are exact duplicates.

    Raises ``TypeError`` when ``signal`` is neither a :class:`Signal` nor a
    mapping shaped like ``Signal.to_dict()``.
    """
    coerced = _as_signal(signal)
    if coerced is None:
        raise TypeError("fingerprint_signal needs a Signal or a Signal-shaped mapping")
    return _view(coerced).fingerprint


def _stable_detail(signal: Signal) -> str:
    try:
        return json.dumps(signal.detail, sort_keys=True, default=str)[:MAX_TEXT_CHARS]
    except (TypeError, ValueError, RecursionError):
        return clip(repr(signal.detail), MAX_TEXT_CHARS)


def _cheap_key(view: _View) -> tuple:
    signal = view.signal
    return (-signal.rank, -signal.confidence, view.fingerprint, str(signal.location), str(signal.title),
            signal.evidence)


def _confidence_key(view: _View) -> tuple:
    signal = view.signal
    return (-signal.confidence, -signal.rank, str(signal.location), str(signal.title), signal.evidence)


def _full_key(view: _View) -> tuple:
    signal = view.signal
    return (_stable_detail(signal), tuple(str(r) for r in signal.references))


def _pick(views: list, key=_cheap_key) -> _View:
    """Deterministic choice that does not depend on input order.

    The expensive tie-break (serialised detail) runs only for members the cheap
    key cannot tell apart.
    """
    best = min(views, key=key)
    if len(views) > 1:
        best_key = key(best)
        tied = [v for v in views if key(v) == best_key]
        if len(tied) > 1:
            best = min(tied, key=_full_key)
    return best


def _output_key(view: _View) -> tuple:
    signal = view.signal
    return (-signal.rank, -signal.confidence, str(signal.kind), str(signal.location), view.fingerprint)


def dedupe_signals(signals: Any) -> list[Signal]:
    """Drop exact duplicates (same :func:`fingerprint_signal`), keeping the highest confidence.

    Ties on confidence keep the higher severity. The result is ordered like
    :func:`raven.analyzers.base.sort_signals` and does not depend on the order of
    the input. Items that are not signals are ignored; a non-iterable argument
    raises ``TypeError``.
    """
    groups: dict[str, list] = {}
    for signal in _iter_signals(signals):
        view = _view(signal)
        groups.setdefault(view.fingerprint, []).append(view)
    kept = [_pick(members, _confidence_key) for members in groups.values()]
    kept.sort(key=_output_key)
    return [view.signal for view in kept]


# ----------------------------------------------------------------------------
# Output scrubbing (defence in depth; analyzers redact first)
# ----------------------------------------------------------------------------
_SECRET_WORDS = (
    "password|passwd|pwd|secret|token|apikey|api[_-]?key|access[_-]?key|key|session(?:id)?|sid"
    "|cookie|authorization|auth|signature|sig|credential"
)
_KV_SECRET = re.compile(
    r"(?i)(?<![a-z0-9])((?:[a-z0-9_-]{0,32}?)(?:" + _SECRET_WORDS + r")(?:[_-]?(?:id|value|secret|token|key))?)"
    r"(\"?\s{0,4}[:=]\s{0,4}\"?)((?:bearer|basic|digest|token)\s{1,4})?([^\s\"'&;,<>]{1,2048})"
)
_BEARER = re.compile(r"(?i)(?<![a-z0-9])(bearer\s{1,4})([a-z0-9._~+/=-]{8,2048})")
_JWT = re.compile(r"eyJ[A-Za-z0-9_-]{8,2048}\.[A-Za-z0-9_-]{4,4096}(?:\.[A-Za-z0-9_-]{0,1024})?")
# Prefixes are assembled from pieces so no credential-shaped literal exists in this file.
_KNOWN_PREFIXES = (
    "sk_" + "live_", "sk_" + "test_", "rk_" + "live_", "AK" + "IA", "AS" + "IA", "gh" + "p_", "gh" + "o_",
    "gh" + "s_", "github_" + "pat_", "xox" + "b-", "xox" + "p-", "xox" + "a-", "xox" + "s-", "AI" + "za",
    "gl" + "pat-",
)
_PREFIXED = re.compile(
    r"(?<![A-Za-z0-9])(?:" + "|".join(re.escape(p) for p in _KNOWN_PREFIXES) + r")[A-Za-z0-9_\-]{8,512}"
)
_QUERY_SECRET = re.compile(
    r"(?i)([?&][a-z0-9_.\-\[\]%]{0,32}?(?:" + _SECRET_WORDS + r")[a-z0-9_.\-\[\]%]{0,16}=)([^&\s#\"'<>]{1,2048})"
)
_PEM = re.compile(r"(-----BEGIN" + r" [A-Z ]{0,40}PRIV" + r"ATE KEY-----)[^-]{0,8192}")
_USERINFO = re.compile(r"(://)[^/@\s]{1,512}@")
_REDACTED_MARK = "[redacted"


def _kv_repl(match: "re.Match[str]") -> str:
    value = match.group(4)
    if _REDACTED_MARK in match.group(0) or not value.strip("*"):
        return match.group(0)
    return match.group(1) + match.group(2) + (match.group(3) or "") + redact(value)


def _whole_repl(match: "re.Match[str]") -> str:
    return redact(match.group(0))


def _query_repl(match: "re.Match[str]") -> str:
    value = match.group(2)
    if _REDACTED_MARK in value or not value.strip("*"):
        return match.group(0)
    return match.group(1) + redact(value)


def _scrub(value: Any, limit: int = 300, *, key_values: bool = True) -> str:
    """Clip text for output and mask common credential shapes in it.

    ``key_values`` also masks ``name: value`` pairs whose name looks sensitive.
    It is off for titles and locations, where such a pair is usually a label
    (``set-cookie:<name>``) and only URL query values are masked.
    """
    # Mask before cutting to ``limit`` so a credential that straddles the cut is
    # still recognised as a whole.
    text = clip(bound(value, MAX_TEXT_CHARS), MAX_TEXT_CHARS)
    text = _PEM.sub(lambda m: m.group(1) + "[redacted]", text)
    text = _USERINFO.sub(r"\1", text)
    text = _JWT.sub(_whole_repl, text)
    text = _PREFIXED.sub(_whole_repl, text)
    text = _KV_SECRET.sub(_kv_repl, text) if key_values else _QUERY_SECRET.sub(_query_repl, text)
    text = _BEARER.sub(lambda m: m.group(1) + redact(m.group(2)), text)
    return text if len(text) <= limit else text[: max(limit - 1, 0)] + "\u2026"


_SECRET_KEY = re.compile(r"(?i)(?:" + _SECRET_WORDS + r")")


def _scrub_detail(value: Any, depth: int = 0) -> Any:
    """JSON-safe, bounded copy of a detail value with secrets masked."""
    if value is None or isinstance(value, (bool, int)):
        return value
    if isinstance(value, float):
        return value if math.isfinite(value) else None
    if isinstance(value, str):
        return _scrub(value, 1000)
    if depth >= 4:
        return "…"
    if isinstance(value, Mapping):
        out = {}
        for index, (key, item) in enumerate(value.items()):
            if index >= 50:
                break
            name = clip(key, 80)
            if isinstance(item, str) and _SECRET_KEY.search(name) and _REDACTED_MARK not in item:
                out[name] = redact(item)
            else:
                out[name] = _scrub_detail(item, depth + 1)
        return out
    if isinstance(value, (list, tuple, set, frozenset)):
        items = sorted(value, key=repr) if isinstance(value, (set, frozenset)) else list(value)
        return [_scrub_detail(item, depth + 1) for item in items[:50]]
    return _scrub(value, 1000)


def _signal_dict(signal: Signal) -> dict:
    return {
        "analyzer": clip(signal.analyzer, 120),
        "kind": clip(signal.kind, 200),
        "title": _scrub(signal.title, key_values=False),
        "severity": signal.severity,
        "confidence": round(signal.confidence, 3),
        "evidence": _scrub(signal.evidence),
        "location": _scrub(signal.location, 500, key_values=False),
        "detail": _scrub_detail(signal.detail if isinstance(signal.detail, Mapping) else {}),
        "references": [clip(r, 300) for r in signal.references[:20]],
    }


# ----------------------------------------------------------------------------
# Clusters
# ----------------------------------------------------------------------------
@dataclass(frozen=True)
class Cluster:
    """Signals that share one probable root cause, folded into one reviewable item.

    ``hosts`` and ``path_families`` are sorted and bounded
    (``MAX_CLUSTER_HOSTS`` / ``MAX_CLUSTER_PATHS``); the ``total_*`` fields carry
    the real counts. ``pages`` is the number of distinct page URLs (query
    ignored) the members were seen on.

    ``confidence`` is the merged confidence::

        n          = max(distinct fingerprints, distinct pages, 1)
        boost      = min(MAX_REPEAT_BOOST, REPEAT_BOOST_STEP * log2(n))
        confidence = min(1.0, max_confidence + boost)

    so it is never below the best member, never more than ``MAX_REPEAT_BOOST``
    above it, and a single observation gets no boost. It stays a review
    priority, not a verdict.
    """

    cluster_id: str
    by: tuple
    key: tuple
    host_scope: bool
    representative: Signal
    count: int
    distinct: int
    pages: int
    hosts: tuple
    total_hosts: int
    path_families: tuple
    total_path_families: int
    max_severity: str
    max_confidence: float
    confidence: float
    evidence_samples: tuple

    def to_dict(self) -> dict:
        fields = self.by + (("host",) if self.host_scope else ())
        return {
            "id": self.cluster_id,
            "key": {name: clip(value, 300) for name, value in zip(fields, self.key)},
            "host_scope": self.host_scope,
            "representative": _signal_dict(self.representative),
            "count": self.count,
            "distinct": self.distinct,
            "pages": self.pages,
            "hosts": list(self.hosts),
            "total_hosts": self.total_hosts,
            "path_families": [clip(p, 300) for p in self.path_families],
            "total_path_families": self.total_path_families,
            "max_severity": self.max_severity,
            "max_confidence": round(self.max_confidence, 4),
            "confidence": round(self.confidence, 4),
            "evidence_samples": list(self.evidence_samples),
        }


_GROUPERS = {
    "analyzer": lambda v: v.analyzer,
    "kind": lambda v: v.kind,
    "severity": lambda v: v.signal.severity,
    "title": lambda v: _normalise_text(v.signal.title, 300),
    "location": lambda v: v.location,
    "host": lambda v: v.host,
    "path": lambda v: v.path,
    "evidence": lambda v: v.evidence,
}


def _merged_confidence(max_confidence: float, observations: int) -> float:
    boost = min(MAX_REPEAT_BOOST, REPEAT_BOOST_STEP * math.log2(max(observations, 1)))
    return min(1.0, max_confidence + boost)


def _build_cluster(by: tuple, key: tuple, host_scope: bool, members: list) -> Cluster:
    hosts = sorted({v.host for v in members if v.host})
    paths = sorted({v.path for v in members if v.path})
    pages = len({v.page for v in members if v.page})
    distinct = len({v.fingerprint for v in members})
    max_rank = max(v.signal.rank for v in members)
    max_confidence = max(v.signal.confidence for v in members)

    # "First few" evidence samples must not depend on input order: one best
    # member per distinct normalised evidence, then the best few of those.
    by_evidence: dict[str, _View] = {}
    for view in members:
        if not view.evidence:
            continue
        current = by_evidence.get(view.evidence)
        if current is None or _cheap_key(view) < _cheap_key(current):
            by_evidence[view.evidence] = view
    samples = []
    for view in sorted(by_evidence.values(), key=_cheap_key):
        sample = _scrub(view.signal.evidence)
        if sample and sample not in samples:
            samples.append(sample)
        if len(samples) >= MAX_EVIDENCE_SAMPLES:
            break

    digest = hashlib.sha256()
    digest.update("\x1f".join((_FINGERPRINT_VERSION, "cluster", str(int(host_scope))) + by + key)
                  .encode("utf-8", "replace"))
    return Cluster(
        cluster_id=digest.hexdigest()[:16],
        by=by,
        key=key,
        host_scope=host_scope,
        representative=_pick(members).signal,
        count=len(members),
        distinct=distinct,
        pages=pages,
        hosts=tuple(hosts[:MAX_CLUSTER_HOSTS]),
        total_hosts=len(hosts),
        path_families=tuple(paths[:MAX_CLUSTER_PATHS]),
        total_path_families=len(paths),
        max_severity=SEVERITIES[max_rank],
        max_confidence=max_confidence,
        confidence=_merged_confidence(max_confidence, max(distinct, pages)),
        evidence_samples=tuple(samples),
    )


def _cluster_order(cluster: Cluster) -> tuple:
    return (-_SEVERITY_RANK[cluster.max_severity], -cluster.confidence, -cluster.count, cluster.key,
            cluster.cluster_id)


def cluster_signals(signals: Any, *, by: Iterable[str] = ("analyzer", "kind"),
                    host_scope: bool = True) -> list[Cluster]:
    """Group signals that share the ``by`` fields into :class:`Cluster` objects.

    ``by`` may name any of ``CLUSTER_FIELDS`` (location, path and evidence are
    compared in their normalised forms). With ``host_scope`` each host gets its
    own cluster, so the same issue on two hosts is two items; signals without a
    host share one cluster. Clusters come back highest severity first, then
    merged confidence, then size; the result does not depend on input order.

    Raises ``ValueError`` for an unknown ``by`` field and ``TypeError`` for a
    non-iterable ``signals``. Items that are not signals are ignored.
    """
    if isinstance(by, str):
        by = (by,)
    fields = tuple(by)
    unknown = [name for name in fields if name not in _GROUPERS]
    if unknown or len(set(fields)) != len(fields):
        raise ValueError(f"by must be distinct names from {CLUSTER_FIELDS}")
    getters = [_GROUPERS[name] for name in fields]
    scoped = bool(host_scope)
    groups: dict[tuple, list] = {}
    for signal in _iter_signals(signals):
        view = _view(signal)
        key = tuple(getter(view) for getter in getters)
        if scoped:
            key += (view.host,)
        groups.setdefault(key, []).append(view)
    clusters = [_build_cluster(fields, key, scoped, members) for key, members in groups.items()]
    clusters.sort(key=_cluster_order)
    return clusters


def is_site_wide(cluster: Cluster, *, total_pages: int, ratio: float = SITE_WIDE_RATIO,
                 min_pages: int = SITE_WIDE_MIN_PAGES) -> bool:
    """True when the cluster was seen on most pages of its host (a template-level issue).

    ``total_pages`` is the number of distinct pages captured for the cluster's
    scope: the one host for a host-scoped cluster, all hosts otherwise. The
    cluster qualifies when it covers at least ``min_pages`` pages and at least
    ``ratio`` of ``total_pages``. A missing, non-integer or non-positive
    ``total_pages`` gives ``False``; a non-:class:`Cluster` raises ``TypeError``.
    """
    if not isinstance(cluster, Cluster):
        raise TypeError("is_site_wide needs a Cluster")
    if isinstance(total_pages, bool) or not isinstance(total_pages, int) or total_pages <= 0:
        return False
    if cluster.pages < max(int(min_pages), 1):
        return False
    return min(cluster.pages, total_pages) / total_pages >= float(ratio)


def summarise_clusters(clusters: Any) -> dict:
    """Totals for a list of clusters, for a run summary or an API response.

    ``hosts`` is built from the bounded per-cluster host lists, so
    ``hosts_truncated`` is set when any cluster had more hosts than it lists.
    Entries that are not :class:`Cluster` objects are ignored.
    """
    if isinstance(clusters, Cluster):
        clusters = (clusters,)
    try:
        items = [c for c in (clusters or ()) if isinstance(c, Cluster)]
    except TypeError:
        items = []
    signals = sum(c.count for c in items)
    by_severity = {name: 0 for name in SEVERITIES}
    by_analyzer: dict[str, dict] = {}
    hosts: set = set()
    truncated = False
    for cluster in items:
        by_severity[cluster.max_severity] += 1
        row = by_analyzer.setdefault(clip(cluster.representative.analyzer, 120), {"clusters": 0, "signals": 0})
        row["clusters"] += 1
        row["signals"] += cluster.count
        hosts.update(cluster.hosts)
        truncated = truncated or cluster.total_hosts > len(cluster.hosts)
    largest = sorted(items, key=lambda c: (-c.count, _cluster_order(c)))[:10]
    host_list = sorted(hosts)
    return {
        "clusters": len(items),
        "signals": signals,
        "distinct_signals": sum(c.distinct for c in items),
        "reduction": round(1.0 - len(items) / signals, 4) if signals else 0.0,
        "by_severity": by_severity,
        "by_analyzer": {name: by_analyzer[name] for name in sorted(by_analyzer)},
        "hosts": host_list[:MAX_CLUSTER_HOSTS],
        "total_hosts": len(host_list),
        "hosts_truncated": truncated,
        "largest": [
            {
                "id": c.cluster_id,
                "analyzer": clip(c.representative.analyzer, 120),
                "kind": clip(c.representative.kind, 200),
                "title": _scrub(c.representative.title, key_values=False),
                "max_severity": c.max_severity,
                "count": c.count,
                "total_hosts": c.total_hosts,
            }
            for c in largest
        ],
    }


# ----------------------------------------------------------------------------
# Candidate findings
# ----------------------------------------------------------------------------
_FIELD_ALIASES = {
    "title": ("title", "name", "summary"),
    "weakness": ("weakness", "weakness_type", "cwe", "vulnerability_type", "vuln_type", "category"),
    "asset": ("asset", "host", "hostname", "domain", "target", "asset_id"),
    "endpoint": ("endpoint", "url", "path", "uri", "location"),
    "parameter": ("parameter", "param", "parameters", "params"),
}
_STOPWORDS = frozenset(
    "a an the in on of to via for and or at by with is are be from that this it as into through "
    "allows allow leads lead due can could which using when".split()
)
# Phrase -> canonical weakness token. Keys are lower-case, single-spaced, alphanumeric.
_WEAKNESS_ALIASES = {
    "cross site scripting": "xss", "cwe79": "xss",
    "cross site request forgery": "csrf", "xsrf": "csrf", "cwe352": "csrf",
    "sql injection": "sqli", "cwe89": "sqli",
    "insecure direct object reference": "idor", "insecure direct object references": "idor",
    "broken object level authorization": "idor", "bola": "idor", "cwe639": "idor",
    "server side request forgery": "ssrf", "cwe918": "ssrf",
    "remote code execution": "rce", "cwe94": "rce",
    "os command injection": "cmdi", "command injection": "cmdi", "cwe78": "cmdi",
    "open redirect": "openredirect", "open redirection": "openredirect",
    "unvalidated redirect": "openredirect", "cwe601": "openredirect",
    "path traversal": "traversal", "directory traversal": "traversal", "cwe22": "traversal",
    "local file inclusion": "lfi",
    "information disclosure": "infoleak", "information exposure": "infoleak",
    "information leak": "infoleak", "cwe200": "infoleak",
    "subdomain takeover": "takeover",
    "account takeover": "ato",
    "server side template injection": "ssti", "cwe1336": "ssti",
    "xml external entity": "xxe", "xml external entities": "xxe", "cwe611": "xxe",
    "broken access control": "accesscontrol", "improper access control": "accesscontrol",
    "missing authorization": "accesscontrol", "improper authorization": "accesscontrol",
    "cwe284": "accesscontrol", "cwe285": "accesscontrol", "cwe862": "accesscontrol",
    "cross origin resource sharing": "cors",
    "content security policy": "csp",
}
_WEAKNESS_VOCAB = frozenset(_WEAKNESS_ALIASES.values()) | frozenset(
    "xss csrf sqli idor ssrf rce cmdi lfi xxe ssti cors csp ato takeover traversal".split()
)
_ALIAS_RE = re.compile(
    r"(?<![a-z0-9])(?:" + "|".join(sorted((re.escape(k) for k in _WEAKNESS_ALIASES), key=len, reverse=True))
    + r")(?![a-z0-9])"
)
_CWE_RE = re.compile(r"cwe[-_ :#]{0,3}([0-9]{1,5})(?![0-9])")
_NON_ALNUM = re.compile(r"[^a-z0-9]+")
_METHOD_RE = re.compile(r"(?i)^(?:get|post|put|patch|delete|head|options)\s{1,4}")
_PORT_RE = re.compile(r":[0-9]{1,5}$")
_TWO_LEVEL_SUFFIXES = frozenset(
    "co.uk org.uk gov.uk ac.uk com.au net.au org.au co.jp co.in co.il co.nz co.za co.kr com.br com.cn "
    "com.mx com.tr com.sg com.hk com.ar".split()
)


class _TextKey:
    """Pre-computed comparison key for one text field."""

    __slots__ = ("text", "tokens", "grams")

    def __init__(self, text: str, tokens: Iterable[str]):
        self.text = text
        self.tokens = frozenset(tokens)
        padded = " " + text + " "
        self.grams = frozenset(padded[i:i + 3] for i in range(max(len(padded) - 2, 0))) if text else frozenset()


def _words(value: str) -> list[str]:
    """Canonical tokens of free text: volatile parts dropped, weakness names unified."""
    text = _printable(value[:MAX_TEXT_CHARS]).lower()
    text = _CWE_RE.sub(r"cwe\1", text)            # keep "CWE-79" away from the number rule
    text = _VOLATILE.sub(_volatile_blank, text)
    text = " ".join(_NON_ALNUM.sub(" ", text).split())
    text = _ALIAS_RE.sub(lambda m: _WEAKNESS_ALIASES[m.group()], text)
    tokens = []
    for token in text.split():
        if token in _STOPWORDS or token.isdigit():
            continue
        if len(token) > 3 and token.endswith("s") and not token.endswith("ss") and token not in _WEAKNESS_VOCAB:
            token = token[:-1]
        tokens.append(token[:64])
        if len(tokens) >= MAX_FIELD_TOKENS:
            break
    return tokens


def _free_key(value: str) -> "_TextKey | None":
    """Key for free text, or ``None`` when nothing comparable is left of it."""
    tokens = _words(value)
    return _TextKey(" ".join(tokens), tokens) if tokens else None


def _as_text(value: Any, depth: int = 0) -> str:
    """Bounded text for a finding field that may be a string, number, list or small mapping."""
    if value is None or isinstance(value, bool):
        return ""
    if isinstance(value, (bytes, bytearray)):
        return bound(value, MAX_TEXT_CHARS)
    if isinstance(value, str):
        return value[:MAX_TEXT_CHARS]
    if isinstance(value, (int, float)):
        return str(value)
    if depth >= 2:
        return ""
    if isinstance(value, Mapping):
        parts = [_as_text(value.get(k), depth + 1) for k in ("name", "title", "id", "value", "url", "host")]
        return " ".join(p for p in parts if p)[:MAX_TEXT_CHARS]
    if isinstance(value, (list, tuple, set, frozenset)):
        items = sorted(value, key=repr) if isinstance(value, (set, frozenset)) else value
        parts = [_as_text(item, depth + 1) for item in list(items)[:MAX_PARAMETERS]]
        return " ".join(p for p in parts if p)[:MAX_TEXT_CHARS]
    return ""


def _raw_field(finding: Any, name: str) -> Any:
    for alias in _FIELD_ALIASES[name]:
        if isinstance(finding, Mapping):
            value = finding.get(alias)
        else:
            value = getattr(finding, alias, None)
        if value not in (None, "", [], (), {}):
            return value
    return None


def _registrable(host: str) -> str:
    labels = host.split(".")
    if len(labels) <= 2 or host.replace(".", "").isdigit():
        return host
    if ".".join(labels[-2:]) in _TWO_LEVEL_SUFFIXES:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def _host_form(text: str) -> str:
    """Lower-case host for an asset given as a host, wildcard or URL; "" when it is not one."""
    candidate = " ".join(_printable(text[:MAX_LOCATION_CHARS]).split()).lower()
    url = _split_url(candidate)
    if url is not None:
        candidate = url[1]
    candidate = _PORT_RE.sub("", candidate).rstrip(".")
    for prefix in ("*.", "www."):
        if candidate.startswith(prefix):
            candidate = candidate[len(prefix):]
    return candidate if _HOST_LIKE.fullmatch(candidate) else ""


def _query_keys(text: str) -> list[str]:
    query = text.partition("?")[2].split("#", 1)[0]
    keys = []
    for pair in query.split("&", 50)[:50]:
        key = pair.split("=", 1)[0].strip().lower()[:64]
        if key and key not in keys:
            keys.append(key)
    return keys[:MAX_PARAMETERS]


class _Profile:
    """Comparison keys for one candidate finding."""

    __slots__ = ("title", "weakness", "asset", "host", "endpoint", "parameters", "sort_key")


def _profile(finding: Any) -> _Profile:
    profile = _Profile()
    title = _as_text(_raw_field(finding, "title"))
    profile.title = _free_key(title)

    weakness = _as_text(_raw_field(finding, "weakness"))
    profile.weakness = _free_key(weakness)
    if profile.weakness is None:
        # No explicit weakness: use the weakness names the title mentions, if any.
        named = sorted(profile.title.tokens & _WEAKNESS_VOCAB) if profile.title else []
        profile.weakness = _TextKey(" ".join(named), named) if named else None

    endpoint_text = " ".join(_printable(_as_text(_raw_field(finding, "endpoint"))[:MAX_LOCATION_CHARS]).split())
    endpoint_text = _METHOD_RE.sub("", endpoint_text)
    endpoint_host = ""
    query_keys: list[str] = []
    if endpoint_text:
        located = _locate(endpoint_text)
        endpoint_host = located.host
        query_keys = _query_keys(endpoint_text.partition(" ")[0])
        path = (located.path or located.normalised).lower()
        profile.endpoint = _TextKey(path, [seg for seg in path.split("/") if seg][:MAX_FIELD_TOKENS])
    else:
        profile.endpoint = None

    asset = _as_text(_raw_field(finding, "asset")).strip()
    profile.host = _host_form(asset) if asset else _host_form(endpoint_host)
    if profile.host:
        profile.asset = _TextKey(profile.host, profile.host.split("."))
    elif asset:
        profile.asset = _free_key(asset)
    else:
        profile.asset = None

    raw_parameter = _raw_field(finding, "parameter")
    if isinstance(raw_parameter, (list, tuple, set, frozenset)):
        names = [_as_text(item) for item in sorted(raw_parameter, key=repr)[:MAX_PARAMETERS]]
    else:
        names = re.split(r"[\s,;&]+", _as_text(raw_parameter)[:1000])[:MAX_PARAMETERS + 1]
    parameters = frozenset(n.strip().lower()[:64] for n in names if n and n.strip())
    profile.parameters = parameters or frozenset(query_keys) or None

    profile.sort_key = (
        profile.asset.text if profile.asset else "",
        profile.endpoint.text if profile.endpoint else "",
        profile.weakness.text if profile.weakness else "",
        profile.title.text if profile.title else "",
    )
    return profile


def _set_similarity(a: frozenset, b: frozenset) -> float:
    """Token-set similarity: mean of Jaccard and the overlap coefficient."""
    if not a or not b:
        return 0.0
    shared = len(a & b)
    if not shared:
        return 0.0
    return 0.5 * (shared / (len(a) + len(b) - shared) + shared / min(len(a), len(b)))


def _gram_similarity(a: frozenset, b: frozenset) -> float:
    """Dice coefficient over character trigram sets."""
    if not a or not b:
        return 0.0
    return 2.0 * len(a & b) / (len(a) + len(b))


def _text_similarity(a: _TextKey, b: _TextKey) -> float:
    if a.text == b.text:
        return 1.0
    return 0.6 * _set_similarity(a.tokens, b.tokens) + 0.4 * _gram_similarity(a.grams, b.grams)


def _asset_similarity(a: _Profile, b: _Profile) -> float:
    if a.asset.text == b.asset.text:
        return 1.0
    if a.host and b.host:
        base_a, base_b = _registrable(a.host), _registrable(b.host)
        if base_a != base_b:
            return 0.0
        left = frozenset(a.host[: -len(base_a)].split(".")) - {""}
        right = frozenset(b.host[: -len(base_b)].split(".")) - {""}
        union = left | right
        return 0.6 + 0.4 * (len(left & right) / len(union) if union else 1.0)
    if a.host or b.host:
        return 0.0
    return _text_similarity(a.asset, b.asset)


def _field_similarity(name: str, a: _Profile, b: _Profile) -> float:
    if name == "asset":
        return _asset_similarity(a, b)
    if name == "parameter":
        union = a.parameters | b.parameters
        return len(a.parameters & b.parameters) / len(union) if union else 0.0
    return _text_similarity(getattr(a, name), getattr(b, name))


_FIELD_ORDER = ("asset", "endpoint", "parameter", "weakness", "title")   # cheapest first
_ATTR = {"title": "title", "weakness": "weakness", "asset": "asset", "endpoint": "endpoint",
         "parameter": "parameters"}


def _score(a: _Profile, b: _Profile, reasons: "list | None" = None) -> float:
    """Weighted similarity of two profiles in 0..1.

    A field absent from both sides is left out. A field present on one side
    only cannot be compared: it adds half its weight to the denominator, a mild
    penalty for the unknown.
    """
    gained = 0.0
    weight_sum = 0.0
    compared = 0
    for name in _FIELD_ORDER:
        left, right = getattr(a, _ATTR[name]), getattr(b, _ATTR[name])
        if left is None and right is None:
            continue
        weight = FIELD_WEIGHTS[name]
        if left is None or right is None:
            weight_sum += weight * 0.5
            continue
        similarity = _field_similarity(name, a, b)
        gained += weight * similarity
        weight_sum += weight
        compared += 1
        if reasons is not None:
            if similarity >= 0.999:
                reasons.append(f"{name}: identical")
            elif similarity >= 0.5:
                reasons.append(f"{name}: similar ({similarity:.2f})")
            else:
                reasons.append(f"{name}: differs ({similarity:.2f})")
    if not compared or weight_sum <= 0.0:
        return 0.0
    return max(0.0, min(1.0, gained / weight_sum))


def _check_threshold(threshold: Any) -> float:
    if isinstance(threshold, bool) or not isinstance(threshold, (int, float)) or not 0.0 <= threshold <= 1.0:
        raise ValueError("threshold must be a number between 0.0 and 1.0")
    return float(threshold)


def similar_findings(a: Any, b: Any) -> float:
    """Similarity in 0..1 of two candidate-finding dicts.

    Fields (with accepted aliases): ``title`` (name, summary), ``weakness``
    (weakness_type, cwe, vulnerability_type, category), ``asset`` (host, domain,
    target, asset_id), ``endpoint`` (url, path, uri, location) and ``parameter``
    (param, parameters, params). Objects with those attributes work too. When
    there is no asset the host of the endpoint URL is used; with no weakness the
    weakness names in the title are; with no parameter the query keys of the
    endpoint are.

    Text fields blend token-set similarity (mean of Jaccard and overlap, 60%)
    with character-trigram Dice (40%) after volatile parts are dropped and
    weakness names are unified ("cross-site scripting", "CWE-79" and "XSS"
    match). Endpoints are compared as path families, hosts by equality or
    sibling sub-domain, parameters as name sets. Fields are weighted by
    ``FIELD_WEIGHTS``; a field missing on both sides is skipped and one missing
    on a single side costs half its weight. Two findings with no comparable
    field score ``0.0``. Never raises on malformed input.
    """
    return round(_score(_profile(a), _profile(b)), 4)


def find_duplicates(new: Any, existing: Any, *, threshold: float = DEFAULT_THRESHOLD) -> list[tuple]:
    """Earlier findings that look like ``new``: ``[(index, score, reasons), ...]``.

    ``existing`` is the list of findings already reported or in review; ``index``
    is the position in it. Results are sorted by score, highest first, and only
    scores at or above ``threshold`` are returned. ``reasons`` names each
    compared field and how it matched; it never contains field text. At most
    ``MAX_EXISTING_FINDINGS`` entries of ``existing`` are examined.

    Raises ``ValueError`` for a threshold outside 0..1.
    """
    limit = _check_threshold(threshold)
    if existing is None or isinstance(existing, (str, bytes, Mapping)):
        return []
    try:
        iterator = iter(existing)
    except TypeError:
        return []
    target = _profile(new)
    matches = []
    for index, candidate in enumerate(iterator):
        if index >= MAX_EXISTING_FINDINGS:
            break
        reasons: list = []
        score = round(_score(target, _profile(candidate), reasons), 4)
        if score >= limit and score > 0.0:
            matches.append((index, score, reasons))
    matches.sort(key=lambda row: (-row[1], row[0]))
    return matches


def _block_keys(profile: _Profile) -> list[tuple]:
    keys = []
    if profile.host:
        keys.append(("h", _registrable(profile.host)))
    elif profile.asset is not None and profile.asset.text:
        keys.append(("a", profile.asset.text))
    if profile.weakness is not None:
        named = sorted(profile.weakness.tokens & _WEAKNESS_VOCAB) or sorted(profile.weakness.tokens)
        keys.extend(("w", token) for token in named[:MAX_BLOCK_TOKENS])
    if not keys and profile.title is not None:
        keys.extend(("t", token) for token in sorted(profile.title.tokens)[:MAX_BLOCK_TOKENS])
    return keys


def group_findings(findings: Any, *, threshold: float = DEFAULT_THRESHOLD) -> list[list[int]]:
    """Single-link groups of similar findings as lists of input indices.

    Every index appears in exactly one group (singletons included); indices are
    ascending inside a group and groups are ordered by their first index. Two
    findings are linked when :func:`similar_findings` is at or above
    ``threshold``, and links are transitive.

    Up to ``PAIRWISE_CAP`` findings every pair is compared. Above that,
    findings are blocked by registrable host and by weakness token (title
    tokens when a finding has neither); small blocks are compared pairwise and
    large ones with a sorted-neighbourhood window of ``BLOCK_WINDOW``, so the
    number of comparisons grows linearly, at the cost of possibly missing a
    link between findings that share neither host nor weakness.

    Raises ``ValueError`` for a threshold outside 0..1.
    """
    limit = _check_threshold(threshold)
    if findings is None or isinstance(findings, (str, bytes, Mapping)):
        return []
    try:
        profiles = [_profile(item) for item in findings]
    except TypeError:
        return []
    count = len(profiles)
    parent = list(range(count))

    def find(index: int) -> int:
        while parent[index] != index:
            parent[index] = parent[parent[index]]
            index = parent[index]
        return index

    def link(left: int, right: int) -> None:
        root_left, root_right = find(left), find(right)
        if root_left == root_right:
            return
        score = _score(profiles[left], profiles[right])
        if score > 0.0 and round(score, 4) >= limit:
            if root_right < root_left:
                root_left, root_right = root_right, root_left
            parent[root_right] = root_left

    if count <= PAIRWISE_CAP:
        for left in range(count):
            for right in range(left + 1, count):
                link(left, right)
    else:
        blocks: dict[tuple, list] = {}
        for index, profile in enumerate(profiles):
            for key in _block_keys(profile):
                blocks.setdefault(key, []).append(index)
        for key in sorted(blocks):
            members = blocks[key]
            if len(members) < 2:
                continue
            if len(members) <= BLOCK_EXACT:
                for offset, left in enumerate(members):
                    for right in members[offset + 1:]:
                        link(left, right)
                continue
            members.sort(key=lambda i: (profiles[i].sort_key, i))
            for offset, left in enumerate(members):
                for right in members[offset + 1: offset + 1 + BLOCK_WINDOW]:
                    link(left, right)

    groups: dict[int, list] = {}
    for index in range(count):
        groups.setdefault(find(index), []).append(index)
    return sorted(groups.values(), key=lambda group: group[0])
