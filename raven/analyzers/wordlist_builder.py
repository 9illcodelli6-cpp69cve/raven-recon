"""Target-specific word lists built from content RAVEN has already captured.

The module reads content that is already in the workspace (URLs, HTML, JavaScript
bundles, JSON bodies and API specifications that RAVEN captured inside scope) and
produces small, target-shaped word lists for the researcher's own content and
parameter discovery, run at the pace the program allows.

What it is, and what it is not

* It only turns captured text into lists of strings. It sends nothing, builds no
  requests, resolves no names and has no notion of a host to hit. Every list is a
  suggestion for a human to feed into RAVEN's own scoped, rate-limited sender.
* It deliberately produces no password or user-name lists and no credential
  material. Tokens, keys, cookies, e-mail addresses and long random identifiers
  are dropped, never emitted. Only structured identifiers are read (path
  segments, parameter names, JSON keys, form field names and ids, JavaScript
  identifiers and route-like literals, GraphQL names, header names, subdomain
  labels, API-spec paths); arbitrary visible prose is never scanned, so personal
  names written in page text do not enter the lists.

How words are formed

Each captured token is split on ``camelCase``, ``PascalCase``, ``snake_case``,
``kebab-case`` and dotted boundaries into component words; the original token is
kept as well. Words are NFKC-normalised, lower-cased (a lower-case variant is
always kept), length-bounded and restricted to a URL-safe character set.

Limits, stated plainly

* Classification of a word's provenance is a heuristic for ordering a review
  queue, never a verdict. Common web words are down-weighted, not removed.
* JavaScript variables are not followed and GraphQL is only read shallowly
  (operation names and the field tokens inside a detected selection block).
* An API specification is parsed as JSON, or as YAML when PyYAML is present, with
  a size/nesting pre-check; a regular-expression fallback over the raw text runs
  either way, so paths are still recovered without PyYAML. XML is never parsed
  and external entities are never expanded.
* ``backup_name_candidates`` returns a small fixed set of editor/archive leftover
  names for files that were actually observed, hard-capped per URL and overall,
  so it can never be used to generate a large request burst.

All work is bounded before any regular expression runs and is linear in the
input size.
"""
from __future__ import annotations

import json
import re
import unicodedata
from dataclasses import dataclass, field
from typing import Any, Iterable, Iterator
from urllib.parse import parse_qsl, unquote, urlsplit

from .base import bound

try:  # endpoint extraction is reused when the sibling analyzer is importable
    from .js_endpoints import extract_endpoints as _extract_endpoints
except ImportError:  # pragma: no cover - js_endpoints ships in the same package
    _extract_endpoints = None

try:  # optional; a regex fallback covers the YAML subset we need without it
    import yaml as _yaml
except ImportError:  # pragma: no cover - PyYAML is present in some installs only
    _yaml = None

__all__ = [
    "SOURCE_KINDS",
    "PROVENANCE",
    "Options",
    "WordSource",
    "WordStat",
    "WordBank",
    "RankedWord",
    "BackupCandidate",
    "collect_words",
    "path_wordlist",
    "param_wordlist",
    "subdomain_wordlist",
    "extension_list",
    "api_resource_wordlist",
    "variants",
    "backup_name_candidates",
    "rank",
    "stats",
    "to_text",
    "merge",
]

# Input categories a WordSource may declare. Unknown kinds are skipped cleanly.
SOURCE_KINDS = ("url", "html", "js", "json", "api_spec", "headers", "graphql", "text")

# Provenance labels recorded on every word (where it was seen).
PROVENANCE = (
    "path", "file", "ext", "param", "json_key", "form_field",
    "js_route", "js_ident", "graphql", "header", "subdomain", "api_path",
)

# Which provenance labels feed which generated list.
_PATH_KINDS = frozenset({"path", "file", "api_path", "js_route", "graphql", "json_key", "form_field"})
_PARAM_KINDS = frozenset({"param", "json_key", "form_field", "graphql", "js_ident"})
_SUBDOMAIN_KINDS = frozenset({"subdomain"})
_EXT_KINDS = frozenset({"ext"})
_API_KINDS = frozenset({"api_path", "path"})

# ── Bounds (all input is hostile, target-controlled data) ─────────────────────
_MAX_SOURCES = 20_000
_MAX_WORDS = 200_000          # distinct words kept across a whole run
_MAX_RAW_CHARS = 256          # longest single token that becomes words
_MAX_PATH_CHARS = 4_096
_MAX_SEGMENTS = 128
_MAX_QS_PAIRS = 500
_MAX_MATCHES = 20_000         # matches taken from one regex pass over one source
_MAX_IDENTS = 20_000          # distinct JS identifiers taken from one source
_MAX_HOST_LABELS = 16
_MAX_SPEC_NODES = 50_000
_MAX_SPEC_DEPTH = 40
_MAX_SPEC_ARRAY = 200
_MAX_YAML_BYTES = 4_000_000
_MAX_BACKUP_TOTAL = 400       # hard overall cap on backup candidates

# ── Patterns ──────────────────────────────────────────────────────────────────
_SEP_RE = re.compile(r"[^0-9A-Za-z]+")
_ACRONYM_RE = re.compile(r"([A-Z]+)([A-Z][a-z])")      # HTTPResponse -> HTTP Response
_CAMEL_LOWER_UP_RE = re.compile(r"([a-z0-9])([A-Z])")  # getUser -> get User
_SAFE_WORD_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,62}")

_UUID_RE = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
_HEX_RE = re.compile(r"[0-9a-fA-F]{16,}")
_ALNUMSET_RE = re.compile(r"[A-Za-z0-9_\-+/=.]+")
# Credential shapes that are dropped whole, never tokenised. Built from pieces so
# no contiguous credential-like literal exists in this file.
_TOKEN_RE = re.compile(
    r"eyJ[\w-]{6,}\.[\w-]{6,}"
    r"|(?:sk|pk|rk)_(?:live|test)_\w{6,}"
    r"|AK" r"IA[0-9A-Z]{12,}"
    r"|gh[pousr]_\w{16,}"
    r"|xox[abprs]-[\w-]{8,}"
    r"|AI" r"za[\w-]{20,}"
)
_EXT_RE = re.compile(r"[A-Za-z][A-Za-z0-9]{0,5}")
_ROUTEISH_RE = re.compile(r"/[A-Za-z0-9_{][A-Za-z0-9_\-./{}:~%]{0,220}")
_JS_IDENT_RE = re.compile(r"[A-Za-z_$][A-Za-z0-9_$]{1,63}")
_HTML_ATTR_RE = re.compile(
    r"\b(name|id|action|href|src|data-[A-Za-z0-9-]{1,40})\s*=\s*"
    r"(?:\"([^\"\r\n]{0,512})\"|'([^'\r\n]{0,512})'|([^\s\"'>]{1,512}))",
    re.I,
)
_HEADER_NAME_RE = re.compile(r"^[ \t]*([A-Za-z][A-Za-z0-9-]{0,63})[ \t]*:", re.M)
_GQL_OP_RE = re.compile(r"\b(query|mutation|subscription)\b[ \t]*([A-Za-z_][A-Za-z0-9_]{0,63})?[ \t]*[({]")
_GQL_FIELD_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,63}")
_SPEC_NAME_RE = re.compile(
    r"(?:\"name\"|'name'|\bname)[ \t]*:[ \t]*[\"']?([A-Za-z_][A-Za-z0-9_\-]{0,63})",
    re.I,
)

# JavaScript reserved words / very common globals that are not useful identifiers.
_JS_NOISE = frozenset("""
var let const function return if else for while do switch case break continue new
this typeof instanceof void delete in of class extends super import export default
from as async await yield try catch finally throw null true false undefined
window document console module exports require process global length prototype
then catch finally map filter reduce forEach push pop slice splice call apply bind
""".split())

# OpenAPI/JSON-Schema structural keywords dropped from api_spec key harvesting.
_SPEC_NOISE = frozenset("""
openapi swagger info paths components definitions schemas schema properties
parameters parameter responses response requestbody content required type format
items example examples description summary operationid tags servers host basepath
security securityschemes enum default ref in out produces consumes title version
contact license externaldocs allof anyof oneof not nullable readonly writeonly
""".split())

# Small built-in list of very common web words, down-weighted (never removed).
_COMMON = frozenset("""
api apis rest v1 v2 v3 v4 www app apps web http https html htm js css json xml
index home main get post put delete patch id ids url uri href src name type value
data list item items page pages user users admin login logout auth com org net io
co dev test prod static assets public img image images style styles script scripts
vendor bundle chunk node modules dist build src lib new edit view show create update
""".split())

_HTTP_METHODS = frozenset({"get", "post", "put", "delete", "patch", "head", "options", "trace", "connect"})

# Deterministic editor/archive leftover suffixes for an observed file.
_BACKUP_SUFFIXES = ("~", ".bak", ".old", ".orig", ".save", ".swp", ".swo", ".tmp", ".1")
_BACKUP_NOTE = "Request only through RAVEN's scoped sender, within the program's rate limit."


# ── Public dataclasses ────────────────────────────────────────────────────────
@dataclass(frozen=True)
class Options:
    """Collection options. Lengths clamp to 1..128; stop words are removed."""

    min_length: int = 2
    max_length: int = 40
    stop_words: frozenset = frozenset()
    keep_numeric: bool = False

    def __post_init__(self):
        lo = min(max(int(self.min_length), 1), 128)
        hi = min(max(int(self.max_length), lo), 128)
        stop = frozenset(str(w).strip().lower() for w in self.stop_words if str(w).strip())
        object.__setattr__(self, "min_length", lo)
        object.__setattr__(self, "max_length", hi)
        object.__setattr__(self, "stop_words", stop)
        object.__setattr__(self, "keep_numeric", bool(self.keep_numeric))


_DEFAULT_OPTIONS = Options()


@dataclass(frozen=True)
class WordSource:
    """One piece of already-captured content to harvest words from."""

    kind: str                     # one of SOURCE_KINDS; other kinds are skipped
    text: str = ""                # the captured content
    url: str = ""                 # context URL (page for js, the URL itself for url)

    def to_dict(self) -> dict:
        return {"kind": self.kind, "url": self.url, "chars": len(self.text or "")}


@dataclass(frozen=True)
class WordStat:
    """Everything recorded about one harvested word."""

    word: str
    count: int = 0                # total occurrences across sources
    sources: int = 0             # number of distinct sources it was seen in
    kinds: frozenset = frozenset()  # provenance labels (subset of PROVENANCE)

    def to_dict(self) -> dict:
        return {
            "word": self.word,
            "count": self.count,
            "sources": self.sources,
            "kinds": sorted(self.kinds),
        }


@dataclass(frozen=True)
class WordBank:
    """The harvested words with counts and provenance; the input to every list."""

    entries: dict = field(default_factory=dict)   # word -> WordStat
    n_sources: int = 0

    def to_dict(self) -> dict:
        return {
            "n_sources": self.n_sources,
            "words": {w: s.to_dict() for w, s in self.entries.items()},
        }


@dataclass(frozen=True)
class RankedWord:
    """A word with its review score and a plain explanation of the score."""

    word: str
    score: int = 0                # 1..99 review priority
    count: int = 0
    sources: int = 0
    kinds: tuple = ()
    reason: str = ""

    def to_dict(self) -> dict:
        return {
            "word": self.word,
            "score": self.score,
            "count": self.count,
            "sources": self.sources,
            "kinds": list(self.kinds),
            "reason": self.reason,
        }


@dataclass(frozen=True)
class BackupCandidate:
    """One leftover file-name variant for an observed file (a lead to review)."""

    source_url: str
    candidate: str
    note: str = _BACKUP_NOTE

    def to_dict(self) -> dict:
        return {"source_url": self.source_url, "candidate": self.candidate, "note": self.note}


# ── Tokenisation and filtering ────────────────────────────────────────────────
def _components(raw: str) -> list:
    """Split one token into component words (camel/Pascal/snake/kebab/dotted)."""
    out: list = []
    for part in _SEP_RE.split(raw):
        if not part:
            continue
        spaced = _ACRONYM_RE.sub(r"\1 \2", part)
        spaced = _CAMEL_LOWER_UP_RE.sub(r"\1 \2", spaced)
        for piece in spaced.split(" "):
            if piece:
                out.append(piece)
    return out


def _lower_tokens(raw: str) -> list:
    """Lower-cased component tokens, letters/digits only, in order (for variants)."""
    return [p.lower() for p in _components(raw) if p]


def _looks_random(text: str) -> bool:
    """True for a long, high-entropy identifier that must not become a word."""
    if len(text) < 16:
        return False
    if not _ALNUMSET_RE.fullmatch(text):
        return False
    if len(text) >= 16 and _HEX_RE.fullmatch(text):
        return True
    if len(text) < 24:
        return False
    digits = sum(c.isdigit() for c in text)
    has_upper = any(c.isupper() for c in text)
    has_lower = any(c.islower() for c in text)
    return digits >= 2 and has_upper and has_lower


def _is_credential_shaped(text: str) -> bool:
    """True for a value whose shape alone says secret/token/e-mail/random id."""
    if not text:
        return False
    if "@" in text:
        return True
    if _TOKEN_RE.search(text):
        return True
    return _looks_random(text)


def _looks_identifier(segment: str) -> bool:
    """True for a path segment that is an identifier or hash, never a word."""
    if not segment:
        return True
    if segment.isdigit():
        return True
    if _UUID_RE.fullmatch(segment):
        return True
    if _HEX_RE.fullmatch(segment):
        return True
    return _looks_random(segment)


class _Collector:
    """Mutable accumulator used while harvesting; frozen into a WordBank at the end."""

    __slots__ = ("acc", "opt", "src_id")

    def __init__(self, opt: Options):
        self.acc: dict = {}
        self.opt = opt
        self.src_id = -1

    def emit(self, kind: str, raw: Any) -> None:
        if not isinstance(raw, str):
            raw = "" if raw is None else str(raw)
        raw = raw.strip()
        if not raw or len(raw) > _MAX_RAW_CHARS:
            return
        if _is_credential_shaped(raw):
            return
        opt = self.opt
        candidates = {raw, raw.lower()}
        for comp in _components(raw):
            candidates.add(comp.lower())
        for word in candidates:
            norm = unicodedata.normalize("NFKC", word)
            length = len(norm)
            if length < opt.min_length or length > opt.max_length:
                continue
            if not _SAFE_WORD_RE.fullmatch(norm):
                continue
            if not any(c.isalpha() for c in norm) and not opt.keep_numeric:
                continue
            low = norm.lower()
            if low in opt.stop_words:
                continue
            if _is_credential_shaped(norm):
                continue
            rec = self.acc.get(norm)
            if rec is None:
                if len(self.acc) >= _MAX_WORDS:
                    continue
                rec = self.acc[norm] = [0, set(), set()]
            rec[0] += 1
            rec[1].add(kind)
            rec[2].add(self.src_id)


# ── Per-source harvesting ─────────────────────────────────────────────────────
def _bounded(regex: re.Pattern, text: str, cap: int = _MAX_MATCHES) -> Iterator[re.Match]:
    taken = 0
    for match in regex.finditer(text):
        yield match
        taken += 1
        if taken >= cap:
            return


def _harvest_url(col: _Collector, url: str, path_kind: str = "path") -> None:
    """Harvest subdomain labels, path words, file names, extensions, query keys."""
    if not url:
        return
    try:
        parts = urlsplit(url[:_MAX_PATH_CHARS])
    except ValueError:
        return
    host = parts.hostname or ""
    if host and not host.replace(".", "").isdigit():
        labels = host.split(".")[:_MAX_HOST_LABELS]
        for label in labels[:-2]:  # drop the registrable domain and the TLD
            col.emit("subdomain", label)
    path = parts.path
    if not parts.scheme and not parts.netloc and "/" not in url and ":" not in url:
        path = url  # a bare relative reference such as "config.php"
    _harvest_path(col, path, path_kind)
    for key, _ in parse_qsl(parts.query, keep_blank_values=True)[:_MAX_QS_PAIRS]:
        col.emit("param", key)


def _harvest_path(col: _Collector, path: str, path_kind: str = "path") -> None:
    """Harvest words from a URL path (decoded; identifiers and hashes dropped)."""
    if not path:
        return
    try:
        decoded = unquote(path[:_MAX_PATH_CHARS])
    except (ValueError, UnicodeError):
        decoded = path[:_MAX_PATH_CHARS]
    for raw in decoded.split("/", _MAX_SEGMENTS + 1)[:_MAX_SEGMENTS]:
        seg = raw.split(";", 1)[0].strip()
        if not seg:
            continue
        if "." in seg and not seg.startswith("."):
            stem, _, ext = seg.rpartition(".")
            name0 = stem.split(".", 1)[0]
            if name0 and not _looks_identifier(name0):
                col.emit("file", name0)
            if ext and _EXT_RE.fullmatch(ext):
                col.emit("ext", ext.lower())
            continue
        if _looks_identifier(seg):
            continue
        col.emit(path_kind, seg)


def _harvest_html(col: _Collector, text: str) -> None:
    for match in _bounded(_HTML_ATTR_RE, text):
        attr = match.group(1).lower()
        value = match.group(2) or match.group(3) or match.group(4) or ""
        if not value:
            continue
        if attr in ("name", "id") or attr.startswith("data-"):
            col.emit("form_field", value)
        else:  # action / href / src: a reference to a resource
            _harvest_reference(col, value)


def _harvest_reference(col: _Collector, value: str) -> None:
    value = value.strip()
    if not value or value[0] in "#?":
        return
    if value.startswith("//"):
        _harvest_url(col, "https:" + value)
        return
    if "://" in value:
        _harvest_url(col, value)
        return
    # Reject non-path scheme references (javascript:, mailto:, tel:, data:).
    if ":" in value.split("/", 1)[0]:
        return
    _harvest_url(col, value)


def _harvest_js(col: _Collector, text: str, base_url: str) -> None:
    if _extract_endpoints is not None:
        try:
            endpoints = _extract_endpoints(text, base_url=base_url or "")
        except Exception:  # defensive: extractor must never break harvesting
            endpoints = []
        for ep in endpoints:
            kind = "graphql" if ep.kind == "graphql-path" else "js_route"
            _harvest_url(col, ep.url_or_path, kind)
            for name in ep.params:
                col.emit("param", name)
            for name in ep.path_params:
                col.emit("param", name)
    else:  # fallback: scan for route-like literals directly
        for match in _bounded(_ROUTEISH_RE, text):
            _harvest_path(col, match.group(0), "js_route")
    _harvest_identifiers(col, text)
    _harvest_graphql(col, text)


def _harvest_identifiers(col: _Collector, text: str) -> None:
    seen: set = set()
    for match in _bounded(_JS_IDENT_RE, text, _MAX_IDENTS * 4):
        ident = match.group(0).lstrip("$")
        if not ident or ident in seen:
            continue
        seen.add(ident)
        if len(seen) > _MAX_IDENTS:
            break
        if ident.lower() in _JS_NOISE:
            continue
        col.emit("js_ident", ident)


def _harvest_graphql(col: _Collector, text: str) -> None:
    for match in _bounded(_GQL_OP_RE, text, 2_000):
        op_name = match.group(2)
        if op_name:
            col.emit("graphql", op_name)
        # Field tokens inside a bounded window after the operation head; selection
        # depth is not tracked, which is why only a small window is scanned.
        block = text[match.end():match.end() + 2_000]
        for field_match in _GQL_FIELD_RE.finditer(block):
            token = field_match.group(0)
            if token in ("query", "mutation", "subscription", "fragment", "on"):
                continue
            col.emit("graphql", token)


def _harvest_headers(col: _Collector, text: str) -> None:
    for match in _bounded(_HEADER_NAME_RE, text):
        name = match.group(1)
        if name and name.lower() not in _HTTP_METHODS:
            col.emit("header", name)


def _harvest_json_text(col: _Collector, text: str, spec: bool) -> None:
    obj = _parse_structured(text, spec)
    if obj is not None:
        _walk_structured(col, obj, spec)
    # Regex fallback always runs: recovers routes a strict parse would miss and
    # handles YAML specs when PyYAML is absent.
    for match in _bounded(_ROUTEISH_RE, text):
        _harvest_path(col, match.group(0), "api_path" if spec else "path")
    if spec:
        for match in _bounded(_SPEC_NAME_RE, text):
            col.emit("param", match.group(1))


def _parse_structured(text: str, spec: bool) -> Any:
    stripped = text.lstrip()
    if stripped[:1] in ("{", "["):
        try:
            return json.loads(text)
        except (ValueError, RecursionError):
            return None
    if spec and _yaml is not None and _safe_for_yaml(text):
        try:
            return _yaml.safe_load(text)
        except Exception:  # yaml raises many error types; never crash harvesting
            return None
    return None


def _safe_for_yaml(text: str) -> bool:
    """Size and nesting pre-check before handing text to the YAML parser."""
    if len(text) > _MAX_YAML_BYTES:
        return False
    low = text.lower()
    if "!!python" in low or "!!binary" in low:
        return False
    indent = 0
    for line in text.split("\n", 20_000)[:20_000]:
        stripped = line.lstrip(" ")
        indent = max(indent, len(line) - len(stripped))
        if indent > 400:
            return False
    return True


def _walk_structured(col: _Collector, obj: Any, spec: bool) -> None:
    stack = [(obj, 0)]
    nodes = 0
    while stack and nodes < _MAX_SPEC_NODES:
        cur, depth = stack.pop()
        nodes += 1
        if depth > _MAX_SPEC_DEPTH:
            continue
        if isinstance(cur, dict):
            for key, value in cur.items():
                if isinstance(key, str):
                    if key.startswith("/"):
                        _harvest_path(col, key, "api_path" if spec else "path")
                    elif key == "name" and isinstance(value, str):
                        col.emit("param", value)
                    elif not spec:
                        col.emit("json_key", key)
                    elif key.lower() not in _SPEC_NOISE and not key.isdigit():
                        col.emit("json_key", key)
                if isinstance(value, (dict, list)):
                    stack.append((value, depth + 1))
                elif isinstance(value, str) and value.startswith("/"):
                    _harvest_path(col, value, "api_path" if spec else "path")
        elif isinstance(cur, list):
            for item in cur[:_MAX_SPEC_ARRAY]:
                if isinstance(item, (dict, list)):
                    stack.append((item, depth + 1))


_HARVESTERS = {
    "url": lambda col, s: _harvest_url(col, s.text or s.url),
    "html": lambda col, s: _harvest_html(col, s.text),
    "js": lambda col, s: _harvest_js(col, s.text, s.url),
    "graphql": lambda col, s: _harvest_graphql(col, s.text),
    "headers": lambda col, s: _harvest_headers(col, s.text),
    "json": lambda col, s: _harvest_json_text(col, s.text, False),
    "api_spec": lambda col, s: _harvest_json_text(col, s.text, True),
}


# ── Collection ────────────────────────────────────────────────────────────────
def collect_words(sources: Any, *, options: Any = None) -> WordBank:
    """Harvest words from already-captured content into a :class:`WordBank`.

    ``sources`` is a :class:`WordSource` or an iterable of them. ``options`` is an
    :class:`Options` (length bounds, stop words, numeric handling); ``None`` uses
    the defaults. Malformed input is skipped, never raised on. Output ordering is
    deterministic: words sorted by descending count then alphabetically.
    """
    opt = options if isinstance(options, Options) else _DEFAULT_OPTIONS
    col = _Collector(opt)
    if isinstance(sources, WordSource):
        sources = [sources]
    try:
        iterator = iter(sources)
    except TypeError:
        return WordBank({}, 0)
    seen_sources = 0
    for index, source in enumerate(iterator):
        if index >= _MAX_SOURCES:
            break
        if not isinstance(source, WordSource):
            continue
        kind = (source.kind or "").strip().lower()
        harvester = _HARVESTERS.get(kind)
        if harvester is None:
            continue
        col.src_id = index
        seen_sources += 1
        text = bound(source.text or "")
        harvester(col, WordSource(kind, text, source.url or ""))
    ordered = sorted(col.acc.items(), key=lambda kv: (-kv[1][0], kv[0]))
    entries = {
        word: WordStat(word, rec[0], len(rec[2]), frozenset(rec[1]))
        for word, rec in ordered
    }
    return WordBank(entries, seen_sources)


# ── Generated lists ───────────────────────────────────────────────────────────
def _ordered_words(bank: WordBank, kinds: frozenset, limit: int) -> list:
    items = [(w, s) for w, s in bank.entries.items() if s.kinds & kinds]
    items.sort(key=lambda t: (-t[1].count, t[0]))
    out = [w for w, _ in items]
    return out[:limit] if limit and limit > 0 else []


def path_wordlist(bank: WordBank, *, max_words: int = 5000) -> list:
    """Words for path/content discovery (paths, file names, routes, keys, fields)."""
    return _ordered_words(bank, _PATH_KINDS, max_words)


def param_wordlist(bank: WordBank, *, max_words: int = 3000) -> list:
    """Words for parameter discovery (query/body params, keys, fields, identifiers)."""
    return _ordered_words(bank, _PARAM_KINDS, max_words)


def subdomain_wordlist(bank: WordBank, *, max_words: int = 2000) -> list:
    """Subdomain labels only; no permutation, so the list cannot explode."""
    return _ordered_words(bank, _SUBDOMAIN_KINDS, max_words)


def extension_list(bank: WordBank) -> list:
    """File extensions observed on the target, frequency-ranked."""
    return _ordered_words(bank, _EXT_KINDS, 500)


def _singular(word: str) -> str:
    if len(word) <= 3 or not word.isalpha():
        return ""
    low = word
    if low.endswith("ies") and len(low) > 4:
        return low[:-3] + "y"
    if low.endswith(("ses", "xes", "zes", "ches", "shes")):
        return low[:-2]
    if low.endswith("s") and not low.endswith("ss"):
        return low[:-1]
    return ""


def _plural(word: str) -> str:
    if len(word) < 2 or not word.isalpha():
        return ""
    low = word
    if low.endswith(("s", "x", "z", "ch", "sh")):
        return low + "es"
    if low.endswith("y") and low[-2:-1] not in "aeiou":
        return low[:-1] + "ies"
    return low + "s"


# REST-style suffix resource words; included only when observed on the target.
_REST_SUFFIXES = frozenset({
    "count", "search", "export", "import", "list", "detail", "details", "create",
    "update", "delete", "bulk", "batch", "status", "history", "summary", "metadata",
    "config", "settings", "profile", "preview", "download", "upload", "validate",
})


def api_resource_wordlist(bank: WordBank) -> list:
    """Resource names from observed API/path words, with singular/plural variants.

    Appends the REST-style suffix words actually observed on the target. Bounded
    and de-duplicated; no large combinatorial expansion.
    """
    bases = _ordered_words(bank, _API_KINDS, 2000)
    out: list = []
    seen: set = set()
    for word in bases:
        if word in _HTTP_METHODS:
            continue
        forms = [word]
        singular = _singular(word)
        if singular:                 # word looks plural -> add its singular
            forms.append(singular)
        else:                        # word looks singular -> add its plural
            forms.append(_plural(word))
        for form in forms:
            if form and form not in seen and _SAFE_WORD_RE.fullmatch(form):
                seen.add(form)
                out.append(form)
    for suffix in sorted(_REST_SUFFIXES):
        if suffix in bank.entries and suffix not in seen:
            seen.add(suffix)
            out.append(suffix)
    return out[:3000]


_VARIANT_STYLES = ("lower", "snake", "kebab", "camel", "pascal", "dot", "screaming")


def variants(word: Any, *, styles: Iterable = ("lower", "snake", "kebab", "camel")) -> list:
    """Case/separator variants of ``word`` in the requested ``styles`` order."""
    if not isinstance(word, str):
        word = "" if word is None else str(word)
    tokens = _lower_tokens(word)
    if not tokens:
        return []
    out: list = []
    seen: set = set()
    for style in styles:
        style = str(style).lower()
        if style == "lower":
            value = "".join(tokens)
        elif style == "snake":
            value = "_".join(tokens)
        elif style == "kebab":
            value = "-".join(tokens)
        elif style == "camel":
            value = tokens[0] + "".join(t.capitalize() for t in tokens[1:])
        elif style == "pascal":
            value = "".join(t.capitalize() for t in tokens)
        elif style == "dot":
            value = ".".join(tokens)
        elif style == "screaming":
            value = "_".join(t.upper() for t in tokens)
        else:
            continue
        if value and value not in seen and _SAFE_WORD_RE.fullmatch(value):
            seen.add(value)
            out.append(value)
    return out


def backup_name_candidates(urls: Any, *, max_per_url: int = 6) -> list:
    """Editor/archive leftover names for files that were actually observed.

    Returns at most ``max_per_url`` :class:`BackupCandidate` per URL and never more
    than ``_MAX_BACKUP_TOTAL`` overall, so it cannot drive a large request burst.
    Each candidate carries the note that requests must go through RAVEN's scoped
    sender within the program's rate limit.
    """
    try:
        cap = min(max(int(max_per_url), 0), len(_BACKUP_SUFFIXES))
    except (TypeError, ValueError):
        cap = 6
    if isinstance(urls, (str, bytes)):
        urls = [urls]
    try:
        iterator = iter(urls)
    except TypeError:
        return []
    out: list = []
    seen: set = set()
    for raw in iterator:
        if len(out) >= _MAX_BACKUP_TOTAL:
            break
        if not isinstance(raw, str) or not raw:
            continue
        try:
            parts = urlsplit(raw[:_MAX_PATH_CHARS])
        except ValueError:
            continue
        segment = unquote(parts.path).rstrip("/").rsplit("/", 1)[-1]
        if not segment or "." not in segment or segment.startswith("."):
            continue
        if not _SAFE_WORD_RE.fullmatch(segment):
            continue
        for suffix in _BACKUP_SUFFIXES[:cap]:
            candidate = segment + suffix
            if candidate in seen:
                continue
            seen.add(candidate)
            out.append(BackupCandidate(raw, candidate))
            if len(out) >= _MAX_BACKUP_TOTAL:
                break
    return out


# ── Scoring, stats and serialisation ──────────────────────────────────────────
def _score(stat: WordStat) -> tuple:
    frequency = stat.count
    sources = stat.sources
    specificity = len(stat.kinds)
    raw = frequency * 2 + sources * 5 + specificity * 3
    common = stat.word.lower() in _COMMON
    if common:
        raw = max(1, raw // 4)
    score = max(1, min(99, raw))
    parts = ["frequency={0}".format(frequency), "sources={0}".format(sources),
             "provenance={0}".format(specificity)]
    if common:
        parts.append("down-weighted: common web word")
    return score, "; ".join(parts)


def rank(bank: WordBank) -> list:
    """Every word with a 1..99 review score and an explanation, strongest first."""
    ranked: list = []
    for word, stat in bank.entries.items():
        score, reason = _score(stat)
        ranked.append(RankedWord(word, score, stat.count, stat.sources,
                                 tuple(sorted(stat.kinds)), reason))
    ranked.sort(key=lambda r: (-r.score, -r.count, r.word))
    return ranked


def stats(bank: WordBank) -> dict:
    """Summary counts over a :class:`WordBank`."""
    by_kind: dict = {name: 0 for name in PROVENANCE}
    occurrences = 0
    for stat in bank.entries.values():
        occurrences += stat.count
        for kind in stat.kinds:
            if kind in by_kind:
                by_kind[kind] += 1
    return {
        "words": len(bank.entries),
        "occurrences": occurrences,
        "n_sources": bank.n_sources,
        "by_kind": by_kind,
        "extensions": by_kind["ext"],
        "subdomains": by_kind["subdomain"],
        "params": by_kind["param"],
    }


def to_text(words: Any) -> str:
    """Render words one per line, URL-safe characters only, order preserved."""
    out: list = []
    seen: set = set()
    if isinstance(words, (str, bytes)):
        words = [words]
    else:
        try:
            iter(words)
        except TypeError:
            words = [words]
    for word in words:
        if not isinstance(word, str):
            word = "" if word is None else str(word)
        word = word.strip()
        if word and word not in seen and _SAFE_WORD_RE.fullmatch(word):
            seen.add(word)
            out.append(word)
    return "\n".join(out)


def merge(bank_a: WordBank, bank_b: WordBank) -> WordBank:
    """Combine two banks: counts and source counts sum, provenance unions."""
    acc: dict = {}
    for bank in (bank_a, bank_b):
        if not isinstance(bank, WordBank):
            continue
        for word, stat in bank.entries.items():
            rec = acc.get(word)
            if rec is None:
                acc[word] = [stat.count, stat.sources, set(stat.kinds)]
            else:
                rec[0] += stat.count
                rec[1] += stat.sources
                rec[2] |= set(stat.kinds)
    ordered = sorted(acc.items(), key=lambda kv: (-kv[1][0], kv[0]))
    entries = {
        word: WordStat(word, rec[0], rec[1], frozenset(rec[2]))
        for word, rec in ordered
    }
    n = (bank_a.n_sources if isinstance(bank_a, WordBank) else 0) + \
        (bank_b.n_sources if isinstance(bank_b, WordBank) else 0)
    return WordBank(entries, n)
